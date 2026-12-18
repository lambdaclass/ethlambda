//! Disseminates PQ aggregates on the `beacon_aggregate_and_proof` waggle topic (leanVM proof
//! broadcast).
//!
//! The proof of an aggregate is split into chunks, which the signed `AggregateHeader` of the
//! aggregate commits to. Peers push chunks to each other, announce and request them until each
//! of them holds every chunk. The header travels with the first chunk a peer gets.
//!
//! This follows the dissemination of execution payload chunks over waggle (EIP-8411). What
//! differs comes from the commitment: the chunks of a payload are verified against the bid of a
//! block we know before we accept the first chunk, while nothing commits to a proof before it is
//! broadcast. So an aggregate is tracked from the first message about it, and its chunks are
//! only kept once a header arrived with one of them and was checked.
//!
//! Ported from Lighthouse's `beacon_node/network/src/waggle_handlers/aggregate.rs`
//! (`kamilsa/lighthouse`, branch `leanvm-proof-broadcast`, at `9ab5e2e7f`;
//! Apache-2.0, Copyright Sigma Prime Pty Ltd), and brought to what EIP-8529
//! and `sigp/lighthouse`'s `pq-devnet-2-waggle` branch (`54ccb90b`) do since:
//! a complete aggregate is announced at once and an announcement a full queue
//! refused is made again, a peer that reconnects is not sent the chunks it was
//! sent before, chunks are requested from every peer while no header is held,
//! and a header longer than the largest valid one does not decode. What we
//! have is announced in rounds [`ANNOUNCE_INTERVAL`] apart, each to at most
//! [`ANNOUNCE_PEERS`] peers not told it yet, taken in turn from a random peer
//! per aggregate (EIP-8529 at `2d8a5963`), a peer's own announcement included:
//! it is answered in its turn rather than at once.
//! The dissemination itself (what is pushed, announced, requested and served,
//! and when) is kept; what changed is how the service reaches the rest of the
//! node, which is [`Host`] here: Lighthouse's beacon processor, slot clock and
//! peer manager are this crate's blocking checks, wall clock and
//! [`PeerPenalties`]. A header is checked by
//! `gossip::pq::aggregate_header_checks` and a complete aggregate by the P2P
//! actor, which writes the seen cache. As Lighthouse and Grandine do, the
//! service asks the node whether it would ignore an aggregate once complete
//! before it asks peers for its chunks ([`Host::is_aggregate_covered`]), and
//! ranks the peers it asks by how many of its requests each left unanswered,
//! across aggregates (`Peer::unanswered_requests`). A message about an
//! aggregate of a slot whose aggregators the node is still reading waits until
//! it has ([`Eligibility::Pending`]).
//!
//! [`PUSH_PHASE`] and [`REQUEST_DELAY`] are what the two Waggle devnets
//! differ in: `pq-devnet-2-waggle` pushes for 250 ms and waits 100 ms before
//! requesting, `pq-devnet-2-wap` sets both to zero, so that
//! only the aggregator pushes and every other node announces and is asked.

use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::ops::{Bound, RangeInclusive};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use ethlambda_metrics::*;
use ethlambda_state_transition::beacon::gossip::pq::CheckedHeader;
use ethlambda_telemetry::pq_events::waggle as telemetry;
use ethlambda_types::beacon::containers::pq::SignedAggregateHeader;
use ethlambda_types::beacon::containers::proof_chunks::{
    AggregateId, AggregatePiece, ProofChunk, ProofChunkBitmap, ProofChunkMetadata,
    TOTAL_PROOF_CHUNKS, max_signed_aggregate_header_size,
};
use ethlambda_types::beacon::preset::MIN_ATTESTATION_INCLUSION_DELAY_PQ;
use ethlambda_types::beacon::primitives::{Root, Slot, ValidatorIndex};
use ethlambda_types::primitives::HashTreeRoot as _;
use libp2p::PeerId;
use libp2p::swarm::ConnectionId;
use libssz::{SszDecode, SszEncode};
use rand::seq::{IteratorRandom, SliceRandom};
use tokio::select;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::coop::consume_budget;
use tokio::time::{Instant, sleep_until};
use tracing::{debug, error, warn};

use crate::waggle::handler::{ObjectPieces, PieceSender, TopicEvent};

/// What the service needs from the rest of the node.
pub(crate) trait Host: Send + 'static {
    /// The fork digest of the epoch of `slot`.
    fn fork_digest_at(&self, slot: Slot) -> ForkDigest;

    /// Whether `aggregator_index` can aggregate at `slot`, by the head state,
    /// advanced to the start of the slot's epoch if that is past its lookahead.
    ///
    /// Asked for a message that just arrived, or that is `replayed`, as what
    /// [`Eligibility::Pending`] told it to wait for ended. A read that failed
    /// is tried again for the former only, which waits for the retry.
    fn is_eligible_aggregator(
        &self,
        slot: Slot,
        aggregator_index: ValidatorIndex,
        replayed: bool,
    ) -> Eligibility;

    /// Notified whenever what [`Eligibility::Pending`] told to wait for ended,
    /// also if it ended without an answer. A notification nobody waits for yet
    /// is kept.
    fn aggregators_read(&self) -> Arc<Notify>;

    /// The slots whose aggregates are in their tracking window, see
    /// [`tracked_slots`], if the clock is past genesis.
    fn tracked_slots(&self) -> Option<RangeInclusive<Slot>>;

    /// How long until the tracking window moves on, see
    /// [`time_to_next_tracking_window`].
    fn time_to_next_tracking_window(&self) -> Duration;

    /// Has the header of the aggregate `id` that `peer_id` sent checked. The
    /// result comes back as [`AggregateDisseminationMessage::HeaderVerified`].
    fn check_header(
        &self,
        id: AggregateId,
        peer_id: PeerId,
        signed_header: Arc<SignedAggregateHeader>,
    ) -> Result<(), HostError>;

    /// Has the aggregate of `header` checked, complete with its chunks, the
    /// last of which `peer_id` sent. The result comes back as
    /// [`AggregateDisseminationMessage::AggregateVerified`]. `delivery` is
    /// what telemetry observed of the aggregate's tracking, for the receipt
    /// the application records; `None` while that family is off.
    fn check_aggregate(
        &self,
        header: Arc<CheckedHeader>,
        chunks: Vec<Arc<ProofChunk>>,
        peer_id: PeerId,
        delivery: Option<telemetry::Delivery>,
    ) -> Result<(), HostError>;

    /// Whether the node would ignore the aggregate of `header` once complete,
    /// for an aggregate it saw or holds outside the service, as one of its
    /// own aggregators proved before broadcasting it. Its chunks are then not
    /// requested anymore. Asked once its header is held, and before each
    /// request for its chunks.
    fn is_aggregate_covered(&self, header: &CheckedHeader) -> bool;

    /// Reports `peer_id` for misbehaving on the topic.
    fn report_peer(&self, peer_id: PeerId, penalty: Penalty, reason: &'static str);
}

/// What the [`Host`] knows of a validator as an aggregator of a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Eligibility {
    /// It is in the aggregation committee of some committee of the slot.
    Eligible,
    /// It is in none of them.
    Ineligible,
    /// The head state is being read for it. To be asked again once that ended, see
    /// [`Host::aggregators_read`].
    Pending,
    /// The head state does not reach the slot, as while syncing, or the read that a replayed
    /// message waited for failed.
    Unknown,
}

/// Why the [`Host`] could not take a check.
#[derive(Debug, Clone, thiserror::Error)]
pub(crate) enum HostError {
    #[error("no permit left for the check")]
    Overloaded,
    #[error("the node is shutting down")]
    ShuttingDown,
}

/// How bad a peer's misbehaviour is, as Lighthouse's peer actions grade it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Penalty {
    /// Lighthouse's `LowToleranceError`: invalid data, a handful gets a peer
    /// dropped.
    LowTolerance,
    /// Lighthouse's `MidToleranceError`: protocol misuse that a buggy but
    /// honest peer could commit.
    MidTolerance,
}

/// Per-peer penalty scores, decaying over time, that drop a peer once its
/// score crosses [`PeerPenalties::DISCONNECT_AT`]. A stand-in for the peer
/// manager Lighthouse reports to: this node scores peers through gossipsub
/// only, which knows nothing of Waggle.
#[derive(Default)]
pub(crate) struct PeerPenalties {
    scores: HashMap<PeerId, (f64, Instant)>,
}

impl PeerPenalties {
    /// The score that gets a peer disconnected: five low-tolerance or ten
    /// mid-tolerance penalties in quick succession, as Lighthouse's.
    pub(crate) const DISCONNECT_AT: f64 = 50.0;
    /// How long a penalty takes to decay to half.
    const HALF_LIFE: Duration = Duration::from_secs(600);

    /// Adds `penalty` to `peer_id`'s score. Returns whether the peer is now to
    /// be disconnected, which forgets its score.
    pub(crate) fn add(&mut self, peer_id: PeerId, penalty: Penalty, now: Instant) -> bool {
        let points = match penalty {
            Penalty::LowTolerance => 10.0,
            Penalty::MidTolerance => 5.0,
        };
        let (score, at) = self.scores.entry(peer_id).or_insert((0.0, now));
        let halvings =
            now.saturating_duration_since(*at).as_secs_f64() / Self::HALF_LIFE.as_secs_f64();
        *score = *score * 0.5f64.powf(halvings) + points;
        *at = now;
        if *score >= Self::DISCONNECT_AT {
            self.scores.remove(&peer_id);
            return true;
        }
        false
    }
}

/// A set of chunk indices, below [`TOTAL_PROOF_CHUNKS`]: the 64 bits of a
/// [`ProofChunkBitmap`], whose SSZ bit `i` is bit `i` of this little-endian
/// word.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ChunkSet(u64);

const _: () = assert!(TOTAL_PROOF_CHUNKS == u64::BITS as usize);

impl ChunkSet {
    pub(crate) fn new() -> Self {
        Self(0)
    }

    /// Whether `index` is in the set, or `None` past the last chunk.
    pub(crate) fn get(&self, index: usize) -> Option<bool> {
        (index < TOTAL_PROOF_CHUNKS).then(|| self.0 >> index & 1 == 1)
    }

    pub(crate) fn set(&mut self, index: usize, value: bool) -> Result<(), ()> {
        if index >= TOTAL_PROOF_CHUNKS {
            return Err(());
        }
        if value {
            self.0 |= 1 << index;
        } else {
            self.0 &= !(1 << index);
        }
        Ok(())
    }

    /// Whether every one of the `TOTAL_PROOF_CHUNKS` chunks is in the set.
    pub(crate) fn is_full(&self) -> bool {
        self.0 == u64::MAX
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.0 == 0
    }

    pub(crate) fn union(&self, other: &Self) -> Self {
        Self(self.0 | other.0)
    }

    pub(crate) fn intersection(&self, other: &Self) -> Self {
        Self(self.0 & other.0)
    }

    pub(crate) fn difference(&self, other: &Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Every bit, in index order. Takes a copy, so iterating holds no
    /// borrow of where the set lives.
    pub(crate) fn iter(self) -> impl Iterator<Item = bool> {
        let bits = self.0;
        (0..TOTAL_PROOF_CHUNKS).map(move |index| bits >> index & 1 == 1)
    }
}

impl From<&ProofChunkBitmap> for ChunkSet {
    fn from(bitmap: &ProofChunkBitmap) -> Self {
        let bytes: [u8; 8] = bitmap
            .as_bytes()
            .try_into()
            .expect("a 64-bit bitvector is eight bytes");
        Self(u64::from_le_bytes(bytes))
    }
}

impl From<ChunkSet> for ProofChunkBitmap {
    fn from(set: ChunkSet) -> Self {
        let mut bitmap = ProofChunkBitmap::new();
        for index in 0..TOTAL_PROOF_CHUNKS {
            if set.get(index) == Some(true) {
                let _ = bitmap.set(index, true);
            }
        }
        bitmap
    }
}

/// The service's metrics, under Lighthouse's names with this node's
/// `lean_beacon_` prefix, so the two clients' dashboards line up.
mod metrics {
    use super::*;

    pub(super) static AGGREGATE_DISSEMINATION_AGGREGATES_TRACKED: LazyLock<IntCounter> =
        LazyLock::new(|| {
            register_int_counter!(
                "lean_beacon_aggregate_dissemination_aggregates_tracked_total",
                "Aggregates the Waggle dissemination started tracking"
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_SECOND_IDS_REJECTED: LazyLock<IntCounter> =
        LazyLock::new(|| {
            register_int_counter!(
                "lean_beacon_aggregate_dissemination_second_ids_rejected_total",
                "Waggle messages dropped for naming a second aggregate of a slot and aggregator \
                 from one peer"
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_HEADERS: LazyLock<IntCounterVec> =
        LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_beacon_aggregate_dissemination_headers_total",
                "Aggregate headers received over Waggle, by result",
                &["result"]
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_AGGREGATES_COMPLETED: LazyLock<IntCounterVec> =
        LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_beacon_aggregate_dissemination_aggregates_completed_total",
                "Aggregates whose every chunk is held, by how",
                &["source"]
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_AGGREGATES_INCOMPLETE: LazyLock<IntCounterVec> =
        LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_beacon_aggregate_dissemination_aggregates_incomplete_total",
                "Aggregates dropped at the end of their tracking window while incomplete",
                &["header"]
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_AGGREGATES_VERIFIED: LazyLock<IntCounterVec> =
        LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_beacon_aggregate_dissemination_aggregates_verified_total",
                "Reassembled aggregates checked, by result",
                &["result"]
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_REASSEMBLY_SECONDS: LazyLock<Histogram> =
        LazyLock::new(|| {
            register_histogram!(
                "lean_beacon_aggregate_dissemination_reassembly_seconds",
                "Time from tracking an aggregate to holding every chunk",
                vec![
                    0.05, 0.1, 0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0, 8.0, 12.0
                ]
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_CHUNKS_RECEIVED: LazyLock<IntCounterVec> =
        LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_beacon_aggregate_dissemination_chunks_received_total",
                "Proof chunks received over Waggle, by what became of them",
                &["result"]
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_CHUNKS_SENT: LazyLock<IntCounterVec> =
        LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_beacon_aggregate_dissemination_chunks_sent_total",
                "Proof chunks queued for peers, pushed or served",
                &["kind"]
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_HEADERS_SENT: LazyLock<IntCounter> =
        LazyLock::new(|| {
            register_int_counter!(
                "lean_beacon_aggregate_dissemination_headers_sent_total",
                "Chunks sent with the aggregate's header"
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_ANNOUNCEMENTS_SENT: LazyLock<IntCounter> =
        LazyLock::new(|| {
            register_int_counter!(
                "lean_beacon_aggregate_dissemination_announcements_sent_total",
                "Metadata-only announcements queued for peers"
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_ANNOUNCEMENTS_OMITTED: LazyLock<IntCounter> =
        LazyLock::new(|| {
            register_int_counter!(
                "lean_beacon_aggregate_dissemination_announcements_omitted_total",
                "Metadata-only announcements not sent, their peer having told us it holds every chunk"
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_CHUNKS_REQUESTED: LazyLock<IntCounter> =
        LazyLock::new(|| {
            register_int_counter!(
                "lean_beacon_aggregate_dissemination_chunks_requested_total",
                "Proof chunks requested from peers"
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_CHUNK_REQUESTS_RETRIED: LazyLock<IntCounter> =
        LazyLock::new(|| {
            register_int_counter!(
                "lean_beacon_aggregate_dissemination_chunk_requests_retried_total",
                "Chunk requests made again after the previous one timed out"
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_SEND_ERRORS: LazyLock<IntCounterVec> =
        LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_beacon_aggregate_dissemination_send_errors_total",
                "Messages that could not be queued for a peer, by kind",
                &["kind"]
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_BYTES_SENT: LazyLock<IntCounter> =
        LazyLock::new(|| {
            register_int_counter!(
                "lean_beacon_aggregate_dissemination_bytes_sent_total",
                "Bytes of Waggle messages queued for peers"
            )
            .unwrap()
        });
    /// Not one of Lighthouse's: its `bytes_sent_total` above counts neither the object ID nor
    /// what a message is for, so it can't tell what announcing costs.
    pub(super) static AGGREGATE_DISSEMINATION_MESSAGE_BYTES_SENT: LazyLock<IntCounterVec> =
        LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_beacon_aggregate_dissemination_message_bytes_sent_total",
                "Bytes of Waggle messages queued for peers, object ID included, by kind",
                &["kind"]
            )
            .unwrap()
        });
    pub(super) static AGGREGATE_DISSEMINATION_BYTES_RECEIVED: LazyLock<IntCounter> =
        LazyLock::new(|| {
            register_int_counter!(
                "lean_beacon_aggregate_dissemination_bytes_received_total",
                "Bytes of Waggle messages received from peers"
            )
            .unwrap()
        });

    pub(super) fn inc_counter(counter: &IntCounter) {
        counter.inc();
    }

    pub(super) fn inc_counter_by(counter: &IntCounter, by: u64) {
        counter.inc_by(by);
    }

    pub(super) fn inc_counter_vec(counter: &IntCounterVec, labels: &[&str]) {
        counter.with_label_values(labels).inc();
    }

    pub(super) fn inc_counter_vec_by(counter: &IntCounterVec, labels: &[&str], by: u64) {
        counter.with_label_values(labels).inc_by(by);
    }

    pub(super) fn observe_duration(histogram: &Histogram, duration: Duration) {
        histogram.observe(duration.as_secs_f64());
    }
}

/// The number of peers each valid chunk is pushed to, if as many peers aren't known to have the
/// chunk. The other peers learn about the chunk from our metadata, and may request it.
///
/// A peer need not have announced the aggregate: the first chunk a peer gets brings the header.
const PUSH_PEERS: usize = 2;

/// How long after the first chunk of an aggregate arrived we push its chunks on. Later ones are
/// only announced, and peers request them. An aggregate we publish is pushed whenever.
const PUSH_PHASE: Duration = Duration::ZERO;

/// How many times its share of our pushes of an aggregate a peer may get at most, where its share
/// is what it would get if the pushes were spread evenly over our peers, see
/// `max_pushes_per_peer`.
///
/// Without a limit, the `PUSH_PEERS` peers with the shortest send queues would get all the
/// chunks of an aggregate we have every chunk of, as when we publish it, and the others none.
const MAX_PUSH_SHARE: usize = 2;

/// How long to wait after we start tracking an aggregate before requesting the chunks we lack.
/// Chunks are still being pushed to us in the meantime, and requesting them would waste the
/// bandwidth of our peers.
const REQUEST_DELAY: Duration = Duration::ZERO;

/// The settings above that decide between pushing and pulling, as telemetry's context states
/// them: a build that pushes for a while and one that only announces differ in nothing else.
pub fn dissemination_policy() -> String {
    format!(
        "push_peers={PUSH_PEERS}, push_phase_ms={}, request_delay_ms={}, announce_interval_ms={}, \
         announce_peers={ANNOUNCE_PEERS}",
        PUSH_PHASE.as_millis(),
        REQUEST_DELAY.as_millis(),
        ANNOUNCE_INTERVAL.as_millis(),
    )
}

/// `PUSH_PHASE` and `REQUEST_DELAY` in milliseconds, the two settings telemetry's context states
/// as numbers: the networks that compare pushing with pulling differ in them alone.
pub fn dissemination_policy_ms() -> (u32, u32) {
    let ms = |setting: Duration| u32::try_from(setting.as_millis()).unwrap_or(u32::MAX);
    (ms(PUSH_PHASE), ms(REQUEST_DELAY))
}

/// How long to wait for a requested chunk before requesting it again, from another peer if one
/// announced it, not counting the time it takes to send the chunk, see
/// `REQUEST_TIMEOUT_PER_BYTE`.
const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);

/// The time added to `REQUEST_TIMEOUT` for every byte of the chunks of an aggregate, see
/// `request_timeout`: a peer needs longer to send a long chunk than a short one.
const REQUEST_TIMEOUT_PER_BYTE: Duration = Duration::from_micros(16);

/// The time between rounds of announcements of an aggregate, so that one announcement covers
/// several chunks. The first round is at most this long after a chunk becomes valid, see
/// `Aggregate::announce`.
const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(50);

/// The maximum number of peers what we have of an aggregate is announced to in each round of
/// announcements, see `ANNOUNCE_INTERVAL`. The peers an announcement is omitted for, as they
/// hold every chunk, do not count toward it. With `P` peers, each of them is told within
/// `ceil(P / ANNOUNCE_PEERS)` rounds.
const ANNOUNCE_PEERS: usize = 6;

/// How long to wait before trying again to request chunks from a peer whose send queue was full,
/// so that the request could not be queued.
const REQUEST_RETRY_DELAY: Duration = Duration::from_millis(100);

/// The number of slots after its own that an aggregate is tracked for, i.e. disseminated.
///
/// A block includes attestations from at least `MIN_ATTESTATION_INCLUSION_DELAY_PQ` slots before
/// it, so the aggregates of a slot are first included that many slots later. Nodes that didn't
/// get an aggregate during its own slot can so still get it from us in time for that block.
const TRACKED_SLOTS_AFTER_OWN: u64 = MIN_ATTESTATION_INCLUSION_DELAY_PQ;

/// The maximum number of chunks of an aggregate requested from a peer at a time.
const MAX_REQUESTS_PER_PEER: usize = 1;

/// The number of messages and events the service handles in a row before it does what it
/// leaves until there is none to handle: wake up for what is due, request chunks, and announce
/// news.
///
/// Leaving these until then requests no chunk that is about to be handled, and announces the
/// chunks that arrive in a burst at once. But peers can send messages faster than we handle
/// them, also ones that are ignored without a penalty. Without a limit, we would then request
/// and announce nothing, and never stop tracking an aggregate, for as long as they do.
const MAX_HANDLED_IN_A_ROW: usize = 128;

/// The maximum number of pieces of an aggregate kept while its header is being checked. They are
/// handled once it is. Further ones are dropped, like chunks that arrive without a header while
/// we hold none.
const MAX_PENDING_PIECES: usize = TOTAL_PROOF_CHUNKS;

/// The maximum number of messages kept while the host reads who aggregates at their slots, see
/// `AggregateDisseminationService::deferred`. Further ones are dropped.
///
/// A message is at most as long as the topic's limit, so they are 28 MiB at worst.
const MAX_DEFERRED_MESSAGES: usize = 1024;

/// The maximum number of those messages kept of one peer, so that a single one can't take the
/// place of the others'. It is twice the chunks of a proof: an aggregator with few peers pushes
/// each of them every chunk.
const MAX_DEFERRED_PER_PEER: usize = 2 * TOTAL_PROOF_CHUNKS;

/// How long we wait for the beacon processor to check a header before we give up on it, and
/// have the next one checked that arrived with a chunk.
///
/// The beacon processor drops work when its queues are full, and does not tell. Without a
/// limit, the aggregate would wait for the result forever, and no chunk of it would be kept.
const HEADER_VERIFICATION_TIMEOUT: Duration = Duration::from_secs(2);

/// The fork digest of a topic.
pub(crate) type ForkDigest = [u8; 4];

/// The peers on the topic, ordered by peer ID: the order in which the rounds of announcements of
/// an aggregate take them in turn, see `Aggregate::announce`. A peer that leaves or joins between
/// two rounds keeps the others' order.
type TopicPeers = BTreeMap<PeerId, Peer>;

/// A message to the aggregate dissemination service of a topic.
#[derive(Debug)]
pub(crate) enum AggregateDisseminationMessage {
    /// A peer subscribed to the topic on the connection `connection_id`. Pieces queued on `sender`
    /// are sent to it.
    PeerSubscribed {
        peer_id: PeerId,
        connection_id: ConnectionId,
        sender: PieceSender,
    },
    /// An aggregate of a local aggregator, to publish.
    NewAggregate(NewAggregate),
    /// The beacon processor checked the header of the aggregate `id`, which `peer_id` sent.
    HeaderVerified {
        id: AggregateId,
        peer_id: PeerId,
        result: Result<Arc<CheckedHeader>, HeaderRejection>,
    },
    /// The beacon processor checked the aggregate `id`, complete with its proof.
    AggregateVerified {
        id: AggregateId,
        outcome: AggregateOutcome,
    },
}

/// An aggregate to disseminate: one of a local aggregator, which was checked completely.
#[derive(Debug)]
pub(crate) struct NewAggregate {
    pub header: Arc<CheckedHeader>,
    /// Every chunk of the proof, in order.
    pub chunks: Vec<Arc<ProofChunk>>,
    /// Telemetry's record of the publication, which the service resolves and
    /// closes; `None` while that family is off.
    pub publication: Option<Box<telemetry::Publication>>,
}

/// Why a header did not pass the checks of the beacon processor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderRejection {
    /// The header failed a check, and its sender is penalized.
    Invalid,
    /// The header could not be checked, or is not to be considered. Its sender is not penalized.
    Ignored,
}

/// What became of an aggregate the beacon processor checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AggregateOutcome {
    /// The aggregate passed every check and was imported.
    Valid,
    /// The proof does not match the header, or the aggregate failed a check. Peers are not
    /// penalized for it: every chunk was committed to by the aggregator.
    Invalid,
    /// The aggregate was not judged: an aggregate seen before covers it, or
    /// there was no capacity to check it. Its chunks are still served.
    Ignored,
}

/// Disseminates the aggregates of one topic, i.e. of one fork digest, for as long as we are
/// subscribed to the topic.
pub(crate) struct AggregateDisseminationService<H: Host> {
    /// The fork digest of the topic.
    fork_digest: ForkDigest,
    /// The topic's name, as telemetry names the aggregates on it.
    topic: String,
    message_recv: mpsc::Receiver<AggregateDisseminationMessage>,
    /// The events of the topic. Dropping the receiver unsubscribes from the topic.
    topic_events: async_channel::Receiver<TopicEvent>,
    /// Resolves once we are to unsubscribe from the topic.
    unsubscribe: oneshot::Receiver<()>,
    host: H,
    /// When to next clean up: once the tracking window moved on, see `clean_up`.
    next_clean_up: Instant,
    /// Whether a peer may have made chunks requestable since we last requested any, see
    /// `request_missing_chunks`.
    requests_pending: bool,
    /// The peers on the topic.
    peers: TopicPeers,
    /// The aggregates we track.
    aggregates: HashMap<AggregateId, Aggregate>,
    /// The header root of the aggregate whose header we hold, by slot and aggregator. We hold the
    /// header of at most one aggregate per slot and aggregator, the first valid one we received,
    /// and track no other aggregate of that slot and aggregator.
    held: HashMap<(Slot, u64), Root>,
    /// The aggregate each peer sent us a message about first, by slot and aggregator. A peer
    /// sends one aggregate per slot and aggregator, see `note_received_id`. Kept by peer rather
    /// than by connection, so that connecting again does not let a peer name another one, and
    /// for as long as the slot is tracked.
    received_ids: HashMap<(Slot, u64), HashMap<PeerId, Root>>,
    /// The messages about aggregates that we can't tell yet whether to track, in the order they
    /// arrived, see `Eligibility::Pending`: at most `MAX_DEFERRED_MESSAGES`, of which
    /// `MAX_DEFERRED_PER_PEER` of each peer. They are handled once the host read who aggregates
    /// at their slots, see `replay_deferred`.
    deferred: Vec<DeferredMessage>,
    /// Whether the message being handled is one that was deferred, see `replay_deferred`.
    replaying: bool,
}

/// A message that waits for the host to tell who aggregates at its slot.
struct DeferredMessage {
    peer_id: PeerId,
    /// The connection the message was sent on, which the peer may have left when it is handled.
    connection_id: ConnectionId,
    message: Message,
}

/// A peer on the topic, as of its newest connection.
///
/// The two subscriptions with a peer, ours to it and its to us, are reported on different channels,
/// so their events are not ordered relative to each other: those of a previous connection can
/// arrive after those of the current one. The connection tells them apart. A peer has one
/// connection at a time, and libp2p assigns connection IDs from a counter, so the higher ID is the
/// newer connection. Events of a newer connection replace what we know about the peer, and events
/// of an older one are ignored, see `peer_on_connection`.
struct Peer {
    /// The newest connection of the peer we heard of, which the fields below are about.
    connection_id: ConnectionId,
    /// Queues pieces for the peer, if it is subscribed to us.
    sender: Option<PieceSender>,
    /// Whether our subscription stream to the peer is open.
    subscribed: bool,
    /// How many of our chunk requests the peer left unanswered, across
    /// aggregates: one more for each that timed out, whether or not it was
    /// answered late, one fewer for each it answered in time, unless the
    /// answer may be to an earlier request of the same chunk, and halved
    /// whenever the tracking window moves on, see
    /// `AggregateDisseminationService::clean_up`. Of the peers that have a
    /// chunk we lack, the ones with the fewest are asked first, so a peer that
    /// keeps stalling is asked last, and one that stalled once is asked as
    /// before a few slots later.
    unanswered_requests: u32,
}

impl Peer {
    fn new(connection_id: ConnectionId) -> Self {
        Self {
            connection_id,
            sender: None,
            subscribed: false,
            unanswered_requests: 0,
        }
    }

    /// Whether either subscription is alive. The other one may still be established, or again:
    /// the peer can subscribe to us again on the same connection.
    fn keep(&self) -> bool {
        self.subscribed
            || self
                .sender
                .as_ref()
                .is_some_and(|sender| !sender.is_closed())
    }

    fn sender(&self) -> Option<&PieceSender> {
        // Ignore peers with a closed sender or if the subscription isn't mutual.
        if self.subscribed
            && let Some(sender) = self.sender.as_ref()
            && !sender.is_closed()
        {
            Some(sender)
        } else {
            None
        }
    }
}

/// Returns what we know about `peer_id` on the connection `connection_id`, to apply an event of
/// that connection to. Returns `None` if the event is stale, as the peer has a newer connection.
///
/// If the connection is newer than the one we know, what we know is replaced, which drops the
/// sender of the previous connection.
fn peer_on_connection(
    peers: &mut TopicPeers,
    peer_id: PeerId,
    connection_id: ConnectionId,
) -> Option<&mut Peer> {
    match peers.entry(peer_id) {
        Entry::Vacant(entry) => Some(entry.insert(Peer::new(connection_id))),
        Entry::Occupied(entry) => {
            let peer = entry.into_mut();
            match connection_id.cmp(&peer.connection_id) {
                Ordering::Greater => {
                    *peer = Peer::new(connection_id);
                    Some(peer)
                }
                Ordering::Equal => Some(peer),
                Ordering::Less => None,
            }
        }
    }
}

/// Removes `peer_id`, as our subscription stream to it on the connection `connection_id` ended,
/// unless the peer has a newer connection.
///
/// Waggle does not subscribe again on the same connection, so the peer is of no use until it
/// connects again. Removing it drops its sender, which ends its subscription to us too.
fn remove_peer_on_connection(peers: &mut TopicPeers, peer_id: PeerId, connection_id: ConnectionId) {
    if peers
        .get(&peer_id)
        .is_some_and(|peer| peer.connection_id == connection_id)
    {
        peers.remove(&peer_id);
    }
}

/// An aggregate we track.
struct Aggregate {
    id: AggregateId,
    /// The ID as the object ID of our messages about the aggregate, which share it.
    object_id: Bytes,
    /// Our metadata without requests, encoded, for what we have: the messages that announce the
    /// same to several peers share it.
    announcement: Option<(ChunkSet, Bytes)>,
    header: HeaderState,
    /// The chunks of the proof. Only valid while we hold the header they were verified against.
    chunks: Vec<Chunk>,
    /// When we started to track the aggregate, see `REQUEST_DELAY`.
    tracked_since: Instant,
    peers: HashMap<PeerId, AggregatePeer>,
    /// Whether the application has the complete aggregate, either because it gave it to us or
    /// because we handed it over after collecting every chunk.
    complete: bool,
    /// Whether the aggregate was found invalid once it was complete. Its chunks are then neither
    /// pushed, announced, requested nor served anymore.
    invalid: bool,
    /// Whether the aggregate passed every check.
    valid: bool,
    /// Whether we hold a valid aggregate with the same attestation data and committee whose
    /// attesters include all of the attesters of this one, which would be ignored if we
    /// completed it. Its chunks are not requested anymore. The ones we hold are still served.
    covered: bool,
    /// Whether we have news for our peers, which the next round of announcements is to tell
    /// them, see `AggregateDisseminationService::flush_announcements`.
    announcement_pending: bool,
    /// Whether a round of announcements was made since we came to have every chunk, which
    /// starts a round right away, once.
    complete_announced: bool,
    /// When the last round of announcements was made, see `ANNOUNCE_INTERVAL`.
    last_announced: Option<Instant>,
    /// The peer the rounds of announcements take their turn after: the last one told in a round,
    /// or a random one before the first round. See `Aggregate::announce`.
    announce_cursor: Option<PeerId>,
    /// When the first chunk a peer sent us became valid, see `PUSH_PHASE`.
    first_chunk_at: Option<Instant>,
    /// When to request chunks though no request timed out: `REQUEST_DELAY` after we started to
    /// track the aggregate, until we first do, and then when to try again, if a request could not
    /// be queued for its peer, see `REQUEST_RETRY_DELAY`.
    request_at: Option<Instant>,
    /// Telemetry's record of our tracking the aggregate to receive it, from the first message
    /// a peer sent about it. `None` for an aggregate we only ever published, and while
    /// telemetry's `pq` family is off.
    tracker: Option<Box<telemetry::Tracker>>,
    /// Telemetry's record of our publishing the aggregate, which stays open until a peer's
    /// send queue first takes a chunk or an announcement of it.
    publication: Option<Box<telemetry::Publication>>,
}

/// What we have of the header of an aggregate.
enum HeaderState {
    /// None. Chunks that arrive without one are dropped, as they can't be verified.
    Unknown,
    /// A header that arrived with a valid chunk is being checked by the beacon processor.
    Verifying {
        /// The peer that sent the header.
        from: PeerId,
        /// When the header was sent to the beacon processor, see `HEADER_VERIFICATION_TIMEOUT`.
        since: Instant,
        /// The header, to verify the chunks that wait against once it passed.
        signed_header: Arc<SignedAggregateHeader>,
        /// The pieces that wait for the header to be checked, in the order they arrived, at most
        /// `MAX_PENDING_PIECES`. The first one is the piece the header arrived with.
        pending: Vec<PendingPiece>,
    },
    /// A header that passed the checks. The chunks we hold are verified against it.
    Held(HeldHeader),
}

/// A piece that waits for the header of its aggregate to be checked.
struct PendingPiece {
    peer_id: PeerId,
    /// The header the piece carried, if any, which is checked instead if the one being checked
    /// fails.
    signed_header: Option<Arc<SignedAggregateHeader>>,
    chunk: Arc<ProofChunk>,
    /// When the piece arrived, which is when it answers our request of the chunk.
    received_at: Instant,
}

struct HeldHeader {
    verified: Arc<CheckedHeader>,
    /// The header as we send it along with a chunk.
    signed_header: Arc<SignedAggregateHeader>,
}

/// A chunk of the proof of an aggregate. We only keep valid chunks, as each chunk is validated
/// on receipt.
#[derive(Clone)]
enum Chunk {
    Unknown {
        /// Our last request for the chunk.
        requested: ChunkRequest,
    },
    Valid {
        chunk: Arc<ProofChunk>,
        /// The chunk as we send it without the header, encoded with `encode_piece`, once we sent
        /// it. Kept, as we send each chunk to several peers, whose messages share it: cloning it
        /// does not copy it.
        ///
        /// This is always our own encoding, also of the chunks we received: a peer may compress a
        /// chunk badly on purpose, and forwarding its bytes would pass them on to our peers.
        encoded: Option<Bytes>,
        /// The chunk as we send it with the header.
        encoded_with_header: Option<Bytes>,
        /// The number of peers we pushed the chunk to, see `PUSH_PEERS`.
        pushes: usize,
    },
}

/// Our last request for a chunk we lack, see `Aggregate::request_missing_chunks`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkRequest {
    /// Not requested, or the request was forgotten as its peer was penalized.
    None,
    /// Requested from `peer_id`, and not found timed out yet. It times out at `deadline`, which
    /// is settled as the request is sent: what we learn of the chunks' length afterwards gives
    /// the peer no more time, see `Aggregate::request_timeout`. An answer at the deadline is late
    /// already, as that is when the chunk is requested again.
    Pending { peer_id: PeerId, deadline: Instant },
    /// The request to `peer_id` timed out, which was counted against the peer
    /// once, see `Peer::unanswered_requests`. Kept so that the peer is asked
    /// last when the chunk is requested again. Nothing is due for it: the
    /// chunk is requested again once a peer can be asked for it.
    TimedOut { peer_id: PeerId },
}

impl ChunkRequest {
    /// The peer we asked for the chunk, if we did.
    fn peer_id(&self) -> Option<PeerId> {
        match self {
            ChunkRequest::None => None,
            ChunkRequest::Pending { peer_id, .. } | ChunkRequest::TimedOut { peer_id } => {
                Some(*peer_id)
            }
        }
    }
}

impl Chunk {
    /// Returns a chunk we don't have and did not request yet.
    fn unknown() -> Self {
        Chunk::Unknown {
            requested: ChunkRequest::None,
        }
    }

    /// Returns the valid `chunk`, which was not sent to any peer yet.
    fn valid(chunk: Arc<ProofChunk>) -> Self {
        Chunk::Valid {
            chunk,
            encoded: None,
            encoded_with_header: None,
            pushes: 0,
        }
    }
}

/// What we know about a peer regarding an aggregate.
#[derive(Default)]
struct AggregatePeer {
    /// The chunks the peer last told us it has, if it told us anything yet.
    has: Option<ChunkSet>,
    sent_to: ChunkSet,
    received_from: ChunkSet,
    /// The chunks a request of which to the peer timed out. One of them that arrives while it is
    /// requested from the peer again may answer the earlier request, late.
    timed_out: ChunkSet,
    /// The chunks we last told the peer we have, if we told it anything yet.
    announced: Option<ChunkSet>,
    /// What we had when a round of announcements last omitted the peer, as it holds every chunk,
    /// so that the omission is counted once for each `have`, however many rounds pass it over.
    omitted_for: Option<ChunkSet>,
    /// The number of chunks we pushed to the peer, i.e. sent without it requesting them, which is
    /// limited, see `max_pushes_per_peer`.
    pushes: usize,
    banned: bool,
    /// Whether the peer is known to hold the header: it announced a `have` that is not empty,
    /// sent us a valid chunk, or we sent it the header. A chunk we send it carries the header
    /// unless it is.
    knows_header: bool,
}

impl AggregatePeer {
    /// Whether the peer is known to have the chunk at `index`: it told us it has it, we sent it
    /// the chunk, or it sent us the chunk.
    fn knows(&self, index: usize) -> bool {
        self.has
            .iter()
            .chain([&self.sent_to, &self.received_from])
            .any(|bitmap| bitmap.get(index).unwrap_or(true))
    }

    /// Returns the chunks the peer is known to have, see `knows`.
    fn known_chunks(&self) -> ChunkSet {
        let known = self.sent_to.union(&self.received_from);
        match &self.has {
            Some(has) => known.union(has),
            None => known,
        }
    }

    /// Whether the peer told us it holds every chunk. What we sent it does not count: a chunk
    /// in its send queue is not one it holds yet.
    fn holds_every_chunk(&self) -> bool {
        self.has.as_ref().is_some_and(ChunkSet::is_full)
    }

    /// Whether the peer sent us the chunk at `index`, or the index is out of bounds.
    fn sent_us(&self, index: usize) -> bool {
        self.received_from.get(index).unwrap_or(true)
    }
}

/// A peer to push chunks of an aggregate to, see `Aggregate::push_chunks`.
struct PushCandidate<'a> {
    peer_id: PeerId,
    sender: &'a PieceSender,
    /// The length of the send queue of the peer when we looked, plus what we queued since. Kept
    /// here, as reading it from the queue for every chunk and candidate is slow.
    queued: usize,
    /// The number of chunks we may still push to the peer, see `max_pushes_per_peer`.
    remaining_pushes: usize,
    /// The chunks not to push to the peer: the ones it is known to have, and the ones we tried to
    /// push to it since.
    skip: ChunkSet,
}

/// A peer that may be asked for chunks of an aggregate, see `Aggregate::request_missing_chunks`.
///
/// What is looked at for every missing chunk and candidate is kept here, as looking it up by
/// peer ID each time is slow.
struct RequestCandidate<'a> {
    peer_id: PeerId,
    sender: &'a PieceSender,
    /// The chunks the peer told us it has.
    has: ChunkSet,
    /// The number of our requests the peer left unanswered, see `Peer::unanswered_requests`.
    unanswered: u32,
    /// The number of requests outstanding with the peer, including the ones of `request`.
    outstanding: usize,
    /// The chunks to request from the peer now.
    request: ChunkSet,
}

impl RequestCandidate<'_> {
    /// Whether the peer told us that it has the chunk at `index`.
    fn has_chunk(&self, index: usize) -> bool {
        self.has.get(index).unwrap_or(false)
    }
}

/// Whether to track an aggregate we received a message about, see
/// `AggregateDisseminationService::check_aggregate_id`.
#[derive(Debug, PartialEq, Eq)]
enum IdCheck {
    /// The ID passed its checks, and we start tracking its aggregate.
    Track,
    /// The ID passed its checks, so its sender is held to it, see `note_received_id`, but we
    /// hold the header of another aggregate of its slot and aggregator. The message is dropped.
    OtherHeld,
    /// Whether the aggregator is eligible is being read. The message is kept until that is
    /// known, see `AggregateDisseminationService::deferred`.
    Defer,
    /// The ID did not pass its checks. The message is dropped.
    Ignore,
}

impl<H: Host> AggregateDisseminationService<H> {
    /// Spawns the service of the topic of `fork_digest`, which we subscribed to.
    ///
    /// The events of the topic arrive on `topic_events`. The service runs until `unsubscribe`
    /// resolves, and unsubscribes from the topic as it ends. `subscribed_peers` are the peers
    /// that subscribed to the topic before us, with the connections they did so on.
    pub(crate) fn spawn(
        fork_digest: ForkDigest,
        message_recv: mpsc::Receiver<AggregateDisseminationMessage>,
        topic_events: async_channel::Receiver<TopicEvent>,
        unsubscribe: oneshot::Receiver<()>,
        subscribed_peers: HashMap<PeerId, (ConnectionId, PieceSender)>,
        host: H,
    ) {
        let service = Self::new(fork_digest, message_recv, topic_events, unsubscribe, host);
        let mut service = service;
        for (peer_id, (connection_id, sender)) in subscribed_peers {
            let peer = Peer {
                sender: Some(sender),
                ..Peer::new(connection_id)
            };
            service.peers.insert(peer_id, peer);
        }
        tokio::spawn(service.start());
    }

    fn new(
        fork_digest: ForkDigest,
        message_recv: mpsc::Receiver<AggregateDisseminationMessage>,
        topic_events: async_channel::Receiver<TopicEvent>,
        unsubscribe: oneshot::Receiver<()>,
        host: H,
    ) -> Self {
        AggregateDisseminationService {
            fork_digest,
            topic: super::topics::topic_name(
                fork_digest,
                super::topics::BEACON_AGGREGATE_AND_PROOF,
            ),
            message_recv,
            topic_events,
            unsubscribe,
            host,
            // Due right away, which sets the time of the next one.
            next_clean_up: Instant::now(),
            requests_pending: false,
            peers: TopicPeers::new(),
            aggregates: HashMap::new(),
            held: HashMap::new(),
            received_ids: HashMap::new(),
            deferred: Vec::new(),
            replaying: false,
        }
    }

    async fn start(mut self) {
        let fork_digest = hex::encode(self.fork_digest);
        debug!(fork_digest, "Aggregate dissemination service starting");
        let aggregators_read = self.host.aggregators_read();

        // The number of messages and events handled since there was last none to handle.
        let mut handled_in_a_row = 0usize;
        loop {
            // Yield to the runtime once the budget of the task is used up. Otherwise the task
            // would keep its worker for as long as there are events: taking them uses none of
            // the budget, as `topic_events` is no Tokio channel.
            consume_budget().await;

            // What is left until there is nothing else to do is not left for ever.
            if handled_in_a_row >= MAX_HANDLED_IN_A_ROW {
                handled_in_a_row = 0;
                self.catch_up();
            }

            let wake_at = self.next_wake(Instant::now());
            let result = select! {
                // Biased, so that chunks are only requested and announcements only made once
                // there is nothing else to do, see `MAX_HANDLED_IN_A_ROW`.
                biased;
                // Also resolves if the sender is dropped, which is how we are told to unsubscribe.
                _ = &mut self.unsubscribe => break,
                // Before further messages, which peers may not stop sending.
                _ = aggregators_read.notified() => {
                    handled_in_a_row = handled_in_a_row.saturating_add(1);
                    self.replay_deferred();
                    Ok(())
                }
                message = self.message_recv.recv() => {
                    let Some(message) = message else {
                        // Shutting down.
                        break;
                    };
                    handled_in_a_row = handled_in_a_row.saturating_add(1);
                    self.handle_application_message(message)
                },
                topic_event = self.topic_events.recv() => {
                    let Ok(topic_event) = topic_event else {
                        // Shutting down.
                        break;
                    };
                    handled_in_a_row = handled_in_a_row.saturating_add(1);
                    self.handle_waggle_event(topic_event)
                },
                _ = sleep_until(wake_at) => {
                    handled_in_a_row = 0;
                    self.on_wake();
                    Ok(())
                }
                _ = std::future::ready(()),
                    if self.requests_pending || self.announcements_pending() =>
                {
                    handled_in_a_row = 0;
                    self.request_and_announce();
                    Ok(())
                }
            };

            if let Err(err) = result {
                error!(%err, "Error in aggregate dissemination");
            }
        }
        // Dropping `self.topic_events` unsubscribes from the topic.
        debug!(fork_digest, "Aggregate dissemination service shutting down");
    }

    /// Returns when there is next something to do that no message or event makes us do, see
    /// `on_wake`: clean up, request chunks, or announce news that is held back.
    ///
    /// Of what is due already, only what `on_wake` gets done counts. The service would wake up
    /// for anything else over and over.
    fn next_wake(&self, now: Instant) -> Instant {
        self.aggregates
            .values()
            .filter_map(|aggregate| aggregate.next_wake(now))
            .fold(self.next_clean_up, Instant::min)
    }

    /// Does what is due, see `next_wake`. News that is no longer held back is announced by
    /// `flush_announcements`, once there is nothing else to do.
    fn on_wake(&mut self) {
        let now = Instant::now();
        if now >= self.next_clean_up {
            self.clean_up();
            let wait = self.host.time_to_next_tracking_window();
            self.next_clean_up = now.checked_add(wait).unwrap_or(now);
        }
        self.give_up_on_unchecked_headers(now);
        self.request_missing_chunks();
    }

    /// Requests the chunks that peers may have made requestable, and announces the news that is
    /// due, which is done once there is nothing else to do.
    fn request_and_announce(&mut self) {
        // Requests first: they carry our metadata, which saves announcing it to the peers we
        // request from.
        if std::mem::take(&mut self.requests_pending) {
            self.request_missing_chunks();
        }
        self.flush_announcements();
    }

    /// Does what is otherwise left until there is no message or event to handle, though there
    /// may be some: wakes up if that is due, requests chunks, and announces news, see
    /// `MAX_HANDLED_IN_A_ROW`.
    fn catch_up(&mut self) {
        let now = Instant::now();
        if self.next_wake(now) <= now {
            self.on_wake();
        }
        self.request_and_announce();
    }

    /// Gives up on the headers that the beacon processor did not check within
    /// `HEADER_VERIFICATION_TIMEOUT`, as if they could not be checked: their senders are not
    /// penalized, and the next header that arrived with a chunk is checked instead.
    fn give_up_on_unchecked_headers(&mut self, now: Instant) {
        let unchecked = self
            .aggregates
            .iter()
            .filter_map(|(id, aggregate)| match &aggregate.header {
                HeaderState::Verifying { from, since, .. }
                    if now.saturating_duration_since(*since) >= HEADER_VERIFICATION_TIMEOUT =>
                {
                    Some((*id, *from))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        for (id, from) in unchecked {
            debug!(
                slot = %id.slot,
                aggregator_index = id.aggregator_index,
                "Header of aggregate was not checked in time"
            );
            self.on_header_verified(id, from, Err(HeaderRejection::Ignored));
        }
    }

    fn handle_application_message(
        &mut self,
        message: AggregateDisseminationMessage,
    ) -> Result<(), Error> {
        match message {
            AggregateDisseminationMessage::PeerSubscribed {
                peer_id,
                connection_id,
                sender,
            } => {
                // If the subscription is of a previous connection, dropping `sender` ends it.
                if let Some(peer) = peer_on_connection(&mut self.peers, peer_id, connection_id) {
                    peer.sender = Some(sender);
                    self.try_inform_new_peer(peer_id);
                }
                Ok(())
            }
            AggregateDisseminationMessage::NewAggregate(new_aggregate) => {
                self.publish(new_aggregate)
            }
            AggregateDisseminationMessage::HeaderVerified {
                id,
                peer_id,
                result,
            } => {
                self.on_header_verified(id, peer_id, result);
                Ok(())
            }
            AggregateDisseminationMessage::AggregateVerified { id, outcome } => {
                self.on_aggregate_verified(id, outcome);
                Ok(())
            }
        }
    }

    /// Tracks an aggregate of a local aggregator with its header and all chunks valid, and
    /// disseminates the chunks.
    fn publish(&mut self, new_aggregate: NewAggregate) -> Result<(), Error> {
        let NewAggregate {
            header,
            chunks,
            mut publication,
        } = new_aggregate;
        if let Some(publication) = &mut publication {
            publication.invoked();
        }
        // What telemetry's publication record ends with when the aggregate is not taken up.
        let refuse = |publication: Option<Box<telemetry::Publication>>, admission| {
            if let Some(mut publication) = publication {
                publication.resolved(admission);
                publication.close("resolved");
            }
        };
        let id = id_of(&header);
        // We only track aggregates during their tracking window.
        if !self.is_tracked_slot(id.slot) {
            refuse(publication, telemetry::Admission::Stale);
            return Ok(());
        }
        let signed_header = Arc::new(header.signed_header.clone());
        if chunks.len() != TOTAL_PROOF_CHUNKS {
            refuse(publication, telemetry::Admission::Failed("invalid"));
            return Err(Error::UnexpectedPiecesLen(chunks.len()));
        }
        if chunks
            .iter()
            .enumerate()
            .any(|(index, chunk)| chunk.index as usize != index)
        {
            refuse(publication, telemetry::Admission::Failed("invalid"));
            return Err(Error::ChunkIndexMismatch);
        }
        // We hold the header of one aggregate per slot and aggregator, the first one.
        if self
            .held
            .get(&(id.slot, id.aggregator_index))
            .is_some_and(|header_root| *header_root != id.header_root)
        {
            warn!(
                slot = %id.slot,
                aggregator_index = id.aggregator_index,
                "Not publishing aggregate, as we hold another one of its aggregator"
            );
            refuse(publication, telemetry::Admission::Failed("other"));
            return Ok(());
        }

        let aggregate = self.aggregates.entry(id).or_insert_with(|| {
            metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_AGGREGATES_TRACKED);
            Aggregate::new(id)
        });
        // Peers sent us part of it, and the rest now comes from here: no receipt.
        aggregate.end_tracking("cancelled", "cancelled");
        // Pieces that wait for a header to be checked are dropped: we have every chunk.
        aggregate.header = HeaderState::Held(HeldHeader {
            verified: header,
            signed_header,
        });
        let mut new_chunks = vec![];
        for (index, (chunk, new_chunk)) in aggregate.chunks.iter_mut().zip(chunks).enumerate() {
            if let Chunk::Valid { .. } = chunk {
                // We already have this chunk, nothing to do.
                continue;
            }
            *chunk = Chunk::valid(new_chunk);
            new_chunks.push(index);
        }
        // No need to hand the complete aggregate to the application, we got it from there, and
        // it checked the aggregate before.
        aggregate.valid = true;
        // Whatever covered it before, we disseminate it now.
        aggregate.covered = false;
        if aggregate.complete {
            // We held all of it already, and disseminate it as we did before.
            refuse(publication, telemetry::Admission::Duplicate);
        } else {
            aggregate.complete = true;
            metrics::inc_counter_vec(
                &metrics::AGGREGATE_DISSEMINATION_AGGREGATES_COMPLETED,
                &["published"],
            );
            // We are its origin from here on. The record stays with the aggregate until a
            // peer's send queue takes something of it, which the sends below may do.
            if let Some(publication) = &mut publication {
                publication.resolved(telemetry::Admission::Accepted);
            }
            aggregate.publication = publication;
        }
        // Before anything is sent: it tells which peers are sent nothing of this aggregate.
        self.on_header_held(id);
        if let Some(aggregate) = self.aggregates.get_mut(&id) {
            aggregate.push_chunks(new_chunks, &self.peers);
            // Start telling our peers what we have right away, so that they request what we
            // don't push. The ones the first round leaves out, being past `ANNOUNCE_PEERS` or
            // with a full send queue, are told in the rounds after it.
            aggregate.announcement_pending = !aggregate.announce(&self.peers, Instant::now());
        }
        self.mark_covered_by(id);
        Ok(())
    }

    fn handle_waggle_event(&mut self, event: TopicEvent) -> Result<(), Error> {
        match event {
            TopicEvent::Opened {
                peer_id,
                connection_id,
            } => {
                if let Some(peer) = peer_on_connection(&mut self.peers, peer_id, connection_id) {
                    peer.subscribed = true;
                    self.try_inform_new_peer(peer_id);
                }
            }
            TopicEvent::Pieces {
                peer_id,
                connection_id,
                pieces,
            } => {
                let received_bytes = [&pieces.metadata, &pieces.pieces]
                    .into_iter()
                    .flatten()
                    .fold(0usize, |bytes, data| bytes.saturating_add(data.len()));
                metrics::inc_counter_by(
                    &metrics::AGGREGATE_DISSEMINATION_BYTES_RECEIVED,
                    received_bytes as u64,
                );
                let message = match Message::try_from(pieces) {
                    Ok(message) => message,
                    Err(_) if self.is_of_previous_connection(peer_id, connection_id) => {
                        return Ok(());
                    }
                    Err(err) => {
                        // The peer sent garbage, this is not an error on our side.
                        debug!(%err, %peer_id, "Malformed waggle message");
                        self.penalize_peer(
                            peer_id,
                            None,
                            Penalty::LowTolerance,
                            "waggle_malformed_message",
                        );
                        return Ok(());
                    }
                };
                self.handle_message(peer_id, connection_id, message)?;
            }
            TopicEvent::Closed {
                peer_id,
                connection_id,
            } => {
                remove_peer_on_connection(&mut self.peers, peer_id, connection_id);
            }
        }
        Ok(())
    }

    /// Whether to start tracking the aggregate `id`, which a peer sent a message about and we
    /// don't track.
    ///
    /// Its slot and aggregator let us drop messages about aggregates that no eligible aggregator
    /// can have signed, before we hold a header. The header root can't be checked yet.
    ///
    /// The sender of an aggregate of an aggregator that is not eligible is not penalized, unlike
    /// the EIP's _[REJECT]_: the aggregation committees of an epoch depend on the RANDAO mix of
    /// two epochs before, so peers on another fork can see other aggregators, and announce their
    /// aggregates honestly. Penalizing them split a devnet whose forks crossed epoch boundaries.
    fn check_aggregate_id(&self, id: &AggregateId) -> IdCheck {
        // Not from a future slot, and the tracking window has not ended.
        if !self.is_tracked_slot(id.slot) {
            return IdCheck::Ignore;
        }
        // On the topic of the fork digest of the epoch of its slot.
        if self.host.fork_digest_at(id.slot) != self.fork_digest {
            return IdCheck::Ignore;
        }
        // The aggregator is in the aggregation committee of one of the committees of the slot.
        match self
            .host
            .is_eligible_aggregator(id.slot, id.aggregator_index, self.replaying)
        {
            Eligibility::Eligible => {}
            Eligibility::Pending => return IdCheck::Defer,
            Eligibility::Ineligible => {
                debug!(
                    slot = %id.slot,
                    aggregator_index = id.aggregator_index,
                    "Ignoring aggregate of an aggregator not eligible at its slot"
                );
                return IdCheck::Ignore;
            }
            Eligibility::Unknown => {
                // The head state doesn't reach the slot, as when we are syncing, or can't be read.
                debug!(slot = %id.slot, "Unable to tell the aggregators of slot");
                return IdCheck::Ignore;
            }
        }
        // We don't hold the header of another aggregate with the same slot and aggregator.
        if self.held.contains_key(&(id.slot, id.aggregator_index)) {
            return IdCheck::OtherHeld;
        }
        IdCheck::Track
    }

    /// Notes that `peer_id` sent a message about the aggregate `id`, whose ID passed its checks.
    /// Returns whether the message is to be handled.
    ///
    /// A peer sends us one aggregate per slot and aggregator: an honest aggregator signs one,
    /// and a node holds the header of one. A message about another one is dropped and its
    /// sender penalized, the EIP's _[REJECT]_ of a second `AggregateID`. This also bounds what
    /// we remember about aggregates whose header we don't hold, of which a peer could otherwise
    /// name one per message.
    ///
    /// If we hold the header of another aggregate of the slot and aggregator, the peer is sent
    /// nothing more about that one, as `on_header_held` does for the peers that sent theirs
    /// before we held it.
    fn note_received_id(&mut self, peer_id: PeerId, id: &AggregateId) -> bool {
        let slot_and_aggregator = (id.slot, id.aggregator_index);
        let first = *self
            .received_ids
            .entry(slot_and_aggregator)
            .or_default()
            .entry(peer_id)
            .or_insert(id.header_root);
        if first == id.header_root {
            if let Some(held_root) = self.held.get(&slot_and_aggregator)
                && *held_root != id.header_root
            {
                let held_id = AggregateId {
                    header_root: *held_root,
                    ..*id
                };
                if let Some(held) = self.aggregates.get_mut(&held_id) {
                    held.peers.entry(peer_id).or_default().banned = true;
                }
            }
            return true;
        }
        debug!(
            slot = %id.slot,
            aggregator_index = id.aggregator_index,
            %peer_id,
            "Peer sent a second aggregate of a slot and aggregator"
        );
        metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_SECOND_IDS_REJECTED);
        self.penalize_peer(
            peer_id,
            None,
            Penalty::MidTolerance,
            "waggle_second_aggregate_id",
        );
        false
    }

    /// Whether `peer_id` has a newer connection than `connection_id`.
    fn is_of_previous_connection(&self, peer_id: PeerId, connection_id: ConnectionId) -> bool {
        self.peers
            .get(&peer_id)
            .is_some_and(|peer| peer.connection_id > connection_id)
    }

    /// Whether a message of `peer_id` about the slot and aggregator of `id` is deferred. A further
    /// one waits behind it, though it could be handled by now: what a peer tells us of an
    /// aggregate only makes sense in order. An older `have` would read as chunks it lost.
    fn waits_behind_deferred(&self, peer_id: PeerId, id: &AggregateId) -> bool {
        self.deferred.iter().any(|deferred| {
            let other = &deferred.message.id;
            deferred.peer_id == peer_id
                && other.slot == id.slot
                && other.aggregator_index == id.aggregator_index
        })
    }

    /// Keeps `message` until the host told who aggregates at its slot, see `deferred`, or drops
    /// it if too many are kept.
    fn defer(&mut self, peer_id: PeerId, connection_id: ConnectionId, message: Message) {
        let of_peer = self
            .deferred
            .iter()
            .filter(|deferred| deferred.peer_id == peer_id)
            .count();
        if self.deferred.len() >= MAX_DEFERRED_MESSAGES || of_peer >= MAX_DEFERRED_PER_PEER {
            debug!(%peer_id, "Too many messages wait for the aggregators of their slots");
            if message.piece.is_some() {
                count_received_chunk("untracked");
            }
            return;
        }
        self.deferred.push(DeferredMessage {
            peer_id,
            connection_id,
            message,
        });
    }

    /// Handles the deferred messages, in the order they arrived, as the host read the aggregators
    /// they waited for. One is deferred again if those of its slot are still being read, as when
    /// the head moved meanwhile, and dropped if they could not be read: one that arrives later has
    /// them read again.
    fn replay_deferred(&mut self) {
        self.replaying = true;
        for deferred in std::mem::take(&mut self.deferred) {
            let DeferredMessage {
                peer_id,
                connection_id,
                message,
            } = deferred;
            // One that fails does not keep the ones after it from being handled.
            let _ = self
                .handle_message(peer_id, connection_id, message)
                .inspect_err(|err| error!(%err, "Error in aggregate dissemination"));
        }
        self.replaying = false;
    }

    /// Starts telemetry's record of our tracking the aggregate `id`, which a peer sent the
    /// first message about. `None` while telemetry's `pq` family is off.
    fn open_tracker(&self, id: &AggregateId) -> Option<Box<telemetry::Tracker>> {
        if !ethlambda_telemetry::pq_events::is_enabled() {
            return None;
        }
        let message =
            telemetry::message(&self.topic, id.slot, id.aggregator_index, &id.header_root.0);
        telemetry::Tracker::open(message, telemetry_key(id))
    }

    /// Handles `message`, which `peer_id` sent on the connection `connection_id`, or defers it.
    fn handle_message(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        message: Message,
    ) -> Result<(), Error> {
        let id = message.id;
        if self.waits_behind_deferred(peer_id, &id) {
            self.defer(peer_id, connection_id, message);
            return Ok(());
        }
        // The ID of an aggregate we track passed its checks when we started to.
        let check = (!self.aggregates.contains_key(&id)).then(|| self.check_aggregate_id(&id));
        if check == Some(IdCheck::Defer) {
            self.defer(peer_id, connection_id, message);
            return Ok(());
        }
        if self.is_of_previous_connection(peer_id, connection_id) {
            // Sent on a previous connection of the peer, and delivered late. The peer starts over
            // on its new connection, so this is no longer of use, except for the aggregate it
            // names, if its ID passed its checks: the peer is held to it on every connection, or
            // it could name another aggregate of the slot and aggregator on the new one.
            debug!(%peer_id, "Ignoring waggle message of a previous connection");
            if check != Some(IdCheck::Ignore) {
                self.note_received_id(peer_id, &id);
            }
            return Ok(());
        }
        // Whatever the peer tells us may make chunks requestable: it has more chunks, or sent
        // one we requested, so that it can be asked for another.
        self.requests_pending = true;

        let Message {
            metadata, piece, ..
        } = message;
        if check == Some(IdCheck::Ignore) {
            if piece.is_some() {
                count_received_chunk("untracked");
            }
            return Ok(());
        }
        // Before the header of another aggregate we may hold is looked at, as in the EIP: the
        // sender is held to the ID though we drop the message.
        if !self.note_received_id(peer_id, &id) {
            if piece.is_some() {
                count_received_chunk("second_id");
            }
            return Ok(());
        }
        match check {
            None => {}
            Some(IdCheck::Track) => {
                metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_AGGREGATES_TRACKED);
                let mut aggregate = Aggregate::new(id);
                aggregate.tracker = self.open_tracker(&id);
                self.aggregates.insert(id, aggregate);
            }
            Some(IdCheck::OtherHeld | IdCheck::Defer | IdCheck::Ignore) => {
                if piece.is_some() {
                    count_received_chunk("untracked");
                }
                return Ok(());
            }
        }

        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return Ok(());
        };
        if aggregate.peers.entry(peer_id).or_default().banned {
            debug!(%peer_id, "Message from banned peer");
            if piece.is_some() {
                count_received_chunk("ignored");
            }
            return Ok(());
        }

        if let Some(piece) = piece
            && !self.handle_piece(peer_id, id, piece)
        {
            // The message is dropped, and nothing from it is used.
            return Ok(());
        }

        if let Some(metadata) = metadata {
            self.handle_metadata(peer_id, id, metadata);
        }
        Ok(())
    }

    /// Handles the piece `peer_id` sent of the aggregate `id`, which we track. Returns whether
    /// the rest of the message is to be handled, i.e. whether the message is not dropped.
    fn handle_piece(&mut self, peer_id: PeerId, id: AggregateId, piece: AggregatePiece) -> bool {
        let AggregatePiece {
            signed_header,
            chunk,
        } = piece;
        let chunk = Arc::new(chunk);
        let index = chunk.index as usize;
        let signed_header = signed_header.into_iter().next().map(Arc::new);
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return false;
        };

        // The index bound is load-bearing: the inclusion proof only covers its low bits.
        if index >= TOTAL_PROOF_CHUNKS {
            count_received_chunk("invalid");
            self.penalize_peer(
                peer_id,
                Some(id),
                Penalty::LowTolerance,
                "waggle_chunk_index_out_of_bounds",
            );
            return false;
        }

        match &mut aggregate.header {
            HeaderState::Held(_) => self.handle_chunk(peer_id, id, chunk, Instant::now(), false),
            HeaderState::Unknown => {
                let Some(signed_header) = signed_header else {
                    // We can't verify the chunk without the header, and the peer isn't at fault:
                    // it had reason to believe that we hold it. We get the header with the first
                    // chunk of another peer.
                    count_received_chunk("no_header");
                    return false;
                };
                if aggregate.peers.entry(peer_id).or_default().sent_us(index) {
                    count_received_chunk("repeated");
                    self.penalize_peer(
                        peer_id,
                        Some(id),
                        Penalty::MidTolerance,
                        "waggle_duplicate_chunk",
                    );
                    return false;
                }
                if !header_matches_id(&signed_header, &id) {
                    metrics::inc_counter_vec(
                        &metrics::AGGREGATE_DISSEMINATION_HEADERS,
                        &["mismatch"],
                    );
                    self.penalize_peer(
                        peer_id,
                        Some(id),
                        Penalty::LowTolerance,
                        "waggle_header_mismatch",
                    );
                    return false;
                }
                // A header is only kept if the chunk it arrived with is valid, so check the
                // chunk first: it is cheap, unlike the signature of the header.
                if !chunk.verify_inclusion_proof(signed_header.message.proof_chunks_root) {
                    count_received_chunk("invalid");
                    self.penalize_peer(
                        peer_id,
                        Some(id),
                        Penalty::LowTolerance,
                        "waggle_invalid_chunk",
                    );
                    return false;
                }
                if let Err(error) = self.host.check_header(id, peer_id, signed_header.clone()) {
                    warn!(%error, "Unable to have an aggregate header checked");
                    count_received_chunk("ignored");
                    return false;
                }
                if aggregate.first_chunk_at.is_none() {
                    debug!(
                        slot = id.slot,
                        aggregator_index = id.aggregator_index,
                        %peer_id,
                        "First piece of an aggregate"
                    );
                }
                let aggregate_peer = aggregate.peers.entry(peer_id).or_default();
                let _ = aggregate_peer.received_from.set(index, true);
                aggregate.header = HeaderState::Verifying {
                    from: peer_id,
                    since: Instant::now(),
                    signed_header: signed_header.clone(),
                    pending: vec![PendingPiece {
                        peer_id,
                        signed_header: Some(signed_header),
                        chunk,
                        received_at: Instant::now(),
                    }],
                };
                true
            }
            HeaderState::Verifying { pending, .. } => {
                let aggregate_peer = aggregate.peers.entry(peer_id).or_default();
                if aggregate_peer.sent_us(index) {
                    count_received_chunk("repeated");
                    self.penalize_peer(
                        peer_id,
                        Some(id),
                        Penalty::MidTolerance,
                        "waggle_duplicate_chunk",
                    );
                    return false;
                }
                if let Some(signed_header) = &signed_header
                    && !header_matches_id(signed_header, &id)
                {
                    metrics::inc_counter_vec(
                        &metrics::AGGREGATE_DISSEMINATION_HEADERS,
                        &["mismatch"],
                    );
                    self.penalize_peer(
                        peer_id,
                        Some(id),
                        Penalty::LowTolerance,
                        "waggle_header_mismatch",
                    );
                    return false;
                }
                if pending.len() >= MAX_PENDING_PIECES {
                    count_received_chunk("ignored");
                    return false;
                }
                let _ = aggregate_peer.received_from.set(index, true);
                pending.push(PendingPiece {
                    peer_id,
                    signed_header,
                    chunk,
                    received_at: Instant::now(),
                });
                true
            }
        }
    }

    /// Handles the chunk `peer_id` sent of the aggregate `id`, whose header we hold. Returns
    /// whether the chunk is valid.
    ///
    /// The chunk arrived at `received_at`, which is before now if it waited for the header to be
    /// checked. `noted` is whether it was noted as received from the peer already, as it then was.
    fn handle_chunk(
        &mut self,
        peer_id: PeerId,
        id: AggregateId,
        chunk: Arc<ProofChunk>,
        received_at: Instant,
        noted: bool,
    ) -> bool {
        let index = chunk.index as usize;
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return false;
        };
        let HeaderState::Held(header) = &aggregate.header else {
            return false;
        };
        let proof_chunks_root = header.verified.proof_chunks_root();
        let aggregate_peer = aggregate.peers.entry(peer_id).or_default();
        if aggregate_peer.banned {
            count_received_chunk("ignored");
            return false;
        }
        if !noted {
            if aggregate_peer.sent_us(index) {
                // This peer sent this chunk already.
                count_received_chunk("repeated");
                self.penalize_peer(
                    peer_id,
                    Some(id),
                    Penalty::MidTolerance,
                    "waggle_duplicate_chunk",
                );
                return false;
            }
            let _ = aggregate_peer.received_from.set(index, true);
        }
        let Some(local_chunk) = aggregate.chunks.get_mut(index) else {
            // The caller checked the index.
            return false;
        };

        let valid = match local_chunk {
            Chunk::Valid { chunk: local, .. } => **local == *chunk,
            // The index is in bounds, as `verify_inclusion_proof` requires.
            Chunk::Unknown { .. } => chunk.verify_inclusion_proof(proof_chunks_root),
        };
        if !valid {
            count_received_chunk("invalid");
            self.penalize_peer(
                peer_id,
                Some(id),
                Penalty::LowTolerance,
                "waggle_invalid_chunk",
            );
            return false;
        }
        // A peer that holds a chunk verified it against the header.
        aggregate_peer.knows_header = true;

        if let Chunk::Unknown { requested } = local_chunk {
            // The chunk settles our request of it. The peer we asked answered it before it timed
            // out, which makes up for one it left unanswered, or left it to time out, which
            // counts against it here if no wake-up got to it before: once the chunk is held,
            // nothing is left of the request. A chunk of a peer we did not ask for it makes up
            // for nothing, nor does one we asked the peer for before, in vain: it may be the late
            // answer to that.
            let answers_the_first_request = !aggregate_peer.timed_out.get(index).unwrap_or(true);
            if let ChunkRequest::Pending {
                peer_id: asked,
                deadline,
            } = *requested
                && let Some(peer) = self.peers.get_mut(&asked)
            {
                if received_at >= deadline {
                    peer.unanswered_requests = peer.unanswered_requests.saturating_add(1);
                } else if asked == peer_id && answers_the_first_request {
                    peer.unanswered_requests = peer.unanswered_requests.saturating_sub(1);
                }
            }
            count_received_chunk("valid");
            *local_chunk = Chunk::valid(chunk);
            aggregate.on_chunk_valid(index, peer_id, &self.peers, &self.host);
        } else {
            count_received_chunk("duplicate");
        }
        true
    }

    /// Handles the metadata `peer_id` sent about the aggregate `id`, which we track.
    fn handle_metadata(&mut self, peer_id: PeerId, id: AggregateId, metadata: Metadata) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };
        let aggregate_peer = aggregate.peers.entry(peer_id).or_default();
        if aggregate_peer.banned {
            return;
        }
        if let Some(has) = &aggregate_peer.has
            && !has.difference(&metadata.have).is_zero()
        {
            // The peer no longer has a chunk it announced.
            self.penalize_peer(
                peer_id,
                Some(id),
                Penalty::MidTolerance,
                "waggle_lost_chunk",
            );
            return;
        }
        aggregate_peer.has = Some(metadata.have);
        if !metadata.have.is_zero() {
            // A peer that holds a chunk verified it against the header.
            aggregate_peer.knows_header = true;
        }

        // Serve the requests right away.
        let mut send = Vec::new();
        for ((((requested, has), sent_to), received_from), chunk) in metadata
            .request
            .iter()
            .zip(metadata.have.iter())
            .zip(aggregate_peer.sent_to.iter())
            .zip(aggregate_peer.received_from.iter())
            .zip(aggregate.chunks.iter())
        {
            if requested {
                if has || received_from {
                    // The peer requests a chunk it has.
                    self.penalize_peer(
                        peer_id,
                        Some(id),
                        Penalty::MidTolerance,
                        "waggle_request_for_held_chunk",
                    );
                    return;
                }
                // We never send a peer a chunk twice.
                if let Chunk::Valid { chunk, .. } = chunk
                    && !sent_to
                {
                    send.push(chunk.index as usize);
                }
            }
        }

        // The chunks of an invalid aggregate are not served.
        if aggregate.invalid {
            return;
        }
        if !send.is_empty()
            && let Some(sender) = self.peers.get(&peer_id).and_then(Peer::sender)
        {
            let have = aggregate.have();
            for index in send {
                if !aggregate.send_chunk(index, peer_id, sender, &have) {
                    break;
                }
                metrics::inc_counter_vec(
                    &metrics::AGGREGATE_DISSEMINATION_CHUNKS_SENT,
                    &["served"],
                );
            }
        }

        // The peer is told what we have, if it doesn't know yet, in its turn in the rounds of
        // announcements, which are limited to `ANNOUNCE_PEERS` peers each. Answering it right
        // away would announce to every peer that tells us anything, however many, and to a peer
        // that pushes chunks once for each of them. A chunk we served it above carried what we
        // have already.
        let have = aggregate.have();
        if self.peers.get(&peer_id).and_then(Peer::sender).is_some()
            && aggregate.peer_needs_announcement(&peer_id, &have)
        {
            aggregate.announcement_pending = true;
        }
    }

    /// Handles the result of the checks of the header of the aggregate `id`, which `peer_id`
    /// sent.
    fn on_header_verified(
        &mut self,
        id: AggregateId,
        peer_id: PeerId,
        result: Result<Arc<CheckedHeader>, HeaderRejection>,
    ) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            // We stopped tracking the aggregate in the meantime.
            return;
        };
        let HeaderState::Verifying { from, .. } = &aggregate.header else {
            // We got the header otherwise in the meantime, as when we published the aggregate.
            return;
        };
        if *from != peer_id {
            // The result of a header we gave up on.
            return;
        }
        let HeaderState::Verifying {
            signed_header,
            mut pending,
            ..
        } = std::mem::replace(&mut aggregate.header, HeaderState::Unknown)
        else {
            return;
        };

        match result {
            Ok(verified) => {
                if self
                    .held
                    .get(&(id.slot, id.aggregator_index))
                    .is_some_and(|header_root| *header_root != id.header_root)
                {
                    // We hold the header of another aggregate of this slot and aggregator by now.
                    if let Some(mut superseded) = self.aggregates.remove(&id) {
                        superseded.end_tracking("expired", "evicted");
                    }
                    return;
                }
                metrics::inc_counter_vec(&metrics::AGGREGATE_DISSEMINATION_HEADERS, &["valid"]);
                aggregate.header = HeaderState::Held(HeldHeader {
                    verified,
                    signed_header,
                });
                if let Some(tracker) = &mut aggregate.tracker {
                    tracker.header_held();
                }
                // The peers whose chunks waited hold the header: they sent it, or sent a chunk
                // without it as they took us to hold it. So the chunks pushed on below don't
                // bring it to them again. A peer whose chunk turns out invalid is ignored anyway.
                for piece in &pending {
                    aggregate
                        .peers
                        .entry(piece.peer_id)
                        .or_default()
                        .knows_header = true;
                }
                self.on_header_held(id);
                // The chunks that waited for the header, which are verified against it now.
                for piece in pending {
                    self.handle_chunk(piece.peer_id, id, piece.chunk, piece.received_at, true);
                }
                self.mark_covered(id);
            }
            Err(rejection) => {
                let result = match rejection {
                    HeaderRejection::Invalid => "invalid",
                    HeaderRejection::Ignored => "ignored",
                };
                metrics::inc_counter_vec(&metrics::AGGREGATE_DISSEMINATION_HEADERS, &[result]);
                // The pieces of the peer are dropped with its header.
                pending.retain(|piece| piece.peer_id != peer_id);
                if let Some(aggregate_peer) = aggregate.peers.get_mut(&peer_id) {
                    // It did not send us chunks we could use.
                    aggregate_peer.received_from = ChunkSet::new();
                }
                if rejection == HeaderRejection::Invalid {
                    self.penalize_peer(
                        peer_id,
                        Some(id),
                        Penalty::LowTolerance,
                        "waggle_invalid_header",
                    );
                }
                self.verify_next_pending_header(id, pending);
            }
        }
        // Nothing was requested while the header was checked. Now the chunks we lack may be, from
        // the peers that announced them meanwhile, unless another header is checked next: they
        // told us what they have already, and may not tell us again.
        self.requests_pending = true;
    }

    /// Has the next header among `pending` checked, the pieces that waited for a header of the
    /// aggregate `id` that did not pass. If none of them carries a header, they are dropped, as
    /// chunks that arrive without a header while we hold none are.
    fn verify_next_pending_header(&mut self, id: AggregateId, mut pending: Vec<PendingPiece>) {
        loop {
            let Some(aggregate) = self.aggregates.get_mut(&id) else {
                return;
            };
            let Some(position) = pending.iter().position(|piece| {
                piece.signed_header.is_some()
                    && !aggregate
                        .peers
                        .get(&piece.peer_id)
                        .is_some_and(|aggregate_peer| aggregate_peer.banned)
            }) else {
                // No header left. The peers whose pieces are dropped did not send us chunks we
                // could use.
                for piece in pending {
                    count_received_chunk("no_header");
                    if let Some(aggregate_peer) = aggregate.peers.get_mut(&piece.peer_id) {
                        let _ = aggregate_peer
                            .received_from
                            .set(piece.chunk.index as usize, false);
                    }
                }
                return;
            };
            let Some(piece) = pending.get(position) else {
                return;
            };
            let (from, chunk) = (piece.peer_id, piece.chunk.clone());
            let Some(signed_header) = piece.signed_header.clone() else {
                return;
            };

            // As for the first header: it is only checked if the chunk it arrived with is valid.
            if !chunk.verify_inclusion_proof(signed_header.message.proof_chunks_root) {
                count_received_chunk("invalid");
                pending.retain(|piece| piece.peer_id != from);
                self.penalize_peer(
                    from,
                    Some(id),
                    Penalty::LowTolerance,
                    "waggle_invalid_chunk",
                );
                continue;
            }
            if let Err(error) = self.host.check_header(id, from, signed_header.clone()) {
                warn!(%error, "Unable to have an aggregate header checked");
                for piece in pending {
                    count_received_chunk("ignored");
                    if let Some(aggregate_peer) = aggregate.peers.get_mut(&piece.peer_id) {
                        let _ = aggregate_peer
                            .received_from
                            .set(piece.chunk.index as usize, false);
                    }
                }
                return;
            }
            aggregate.header = HeaderState::Verifying {
                from,
                since: Instant::now(),
                signed_header,
                pending,
            };
            return;
        }
    }

    /// Notes that we hold the header of the aggregate `id` from now on, and stops tracking the
    /// other aggregates with its slot and aggregator.
    ///
    /// The peers that sent us another aggregate of the slot and aggregator are sent nothing
    /// about this one. We may have requested chunks of theirs from them, and a peer drops and
    /// penalizes a second aggregate of a slot and aggregator from us as we do from it, see
    /// `note_received_id`. They have no use for this one: a peer sends messages about an
    /// aggregate it holds the header of, or to the peers that announced it, which we did not.
    /// So this is to be called before anything of the aggregate is pushed or announced. A peer
    /// that sends us another one later is sent nothing from then on, see `note_received_id`.
    fn on_header_held(&mut self, id: AggregateId) {
        let slot_and_aggregator = (id.slot, id.aggregator_index);
        self.held.insert(slot_and_aggregator, id.header_root);
        if let Some(received) = self.received_ids.get(&slot_and_aggregator)
            && let Some(aggregate) = self.aggregates.get_mut(&id)
        {
            for (peer_id, header_root) in received {
                if *header_root != id.header_root {
                    aggregate.peers.entry(*peer_id).or_default().banned = true;
                }
            }
        }
        self.aggregates.retain(|other_id, other| {
            let keep = *other_id == id
                || other_id.slot != id.slot
                || other_id.aggregator_index != id.aggregator_index;
            if !keep {
                other.end_tracking("expired", "evicted");
            }
            keep
        });
    }

    /// Handles the result of the checks of the complete aggregate `id`.
    fn on_aggregate_verified(&mut self, id: AggregateId, outcome: AggregateOutcome) {
        let Some(aggregate) = self.aggregates.get_mut(&id) else {
            return;
        };
        match outcome {
            AggregateOutcome::Valid => {
                metrics::inc_counter_vec(
                    &metrics::AGGREGATE_DISSEMINATION_AGGREGATES_VERIFIED,
                    &["valid"],
                );
                aggregate.valid = true;
                self.mark_covered_by(id);
            }
            AggregateOutcome::Ignored => {
                metrics::inc_counter_vec(
                    &metrics::AGGREGATE_DISSEMINATION_AGGREGATES_VERIFIED,
                    &["ignored"],
                );
            }
            AggregateOutcome::Invalid => {
                metrics::inc_counter_vec(
                    &metrics::AGGREGATE_DISSEMINATION_AGGREGATES_VERIFIED,
                    &["invalid"],
                );
                debug!(
                    slot = %id.slot,
                    aggregator_index = id.aggregator_index,
                    header_root = ?id.header_root,
                    "Aggregate is invalid, its chunks are no longer disseminated"
                );
                aggregate.invalid = true;
                aggregate.announcement_pending = false;
            }
        }
    }

    /// Stops requesting the chunks of the aggregates that the valid aggregate `id` covers: the
    /// ones with the same attestation data and committee whose attesters are all among its
    /// attesters. They would be ignored once complete.
    fn mark_covered_by(&mut self, id: AggregateId) {
        let Some(valid) = self
            .aggregates
            .get(&id)
            .filter(|aggregate| aggregate.valid)
            .and_then(Aggregate::held_header)
            .cloned()
        else {
            return;
        };
        for (other_id, other) in &mut self.aggregates {
            if *other_id != id
                && !other.complete
                && other
                    .held_header()
                    .is_some_and(|header| covers(&valid, header))
            {
                other.covered = true;
            }
        }
    }

    /// Stops requesting the chunks of the aggregate `id`, whose header we now hold, if a valid
    /// aggregate we hold covers it, see `mark_covered_by`, or one the node saw or holds does, see
    /// `Host::is_aggregate_covered`.
    fn mark_covered(&mut self, id: AggregateId) {
        let Some(header) = self
            .aggregates
            .get(&id)
            .filter(|aggregate| !aggregate.complete)
            .and_then(Aggregate::held_header)
        else {
            return;
        };
        let covered = self.aggregates.iter().any(|(other_id, other)| {
            *other_id != id
                && other.valid
                && other
                    .held_header()
                    .is_some_and(|valid| covers(valid, header))
        }) || self.host.is_aggregate_covered(header);
        if covered && let Some(aggregate) = self.aggregates.get_mut(&id) {
            aggregate.covered = true;
        }
    }

    /// Returns the slots whose aggregates are in their tracking window, see `tracked_slots`.
    fn tracked_slots(&self) -> Option<RangeInclusive<Slot>> {
        self.host.tracked_slots()
    }

    /// Whether an aggregate of `slot` is in its tracking window.
    fn is_tracked_slot(&self, slot: Slot) -> bool {
        self.tracked_slots()
            .is_some_and(|tracked_slots| tracked_slots.contains(&slot))
    }

    /// Stops tracking aggregates once their tracking window is over, and drops the peers neither
    /// of whose subscriptions is alive anymore.
    ///
    /// This is done whenever the tracking window moved on, see `time_to_next_tracking_window`,
    /// as a window that is over is all there is to clean up for. The peers are dropped along
    /// with it: until then, they are of no harm, as nothing is sent to them.
    fn clean_up(&mut self) {
        let tracked_slots = self.tracked_slots();
        let is_tracked = |slot: &Slot| {
            tracked_slots
                .as_ref()
                .is_some_and(|tracked_slots| tracked_slots.contains(slot))
        };
        self.aggregates.retain(|id, aggregate| {
            let tracked = is_tracked(&id.slot);
            if !tracked && !aggregate.complete {
                let header = if aggregate.held_header().is_some() {
                    "held"
                } else {
                    "none"
                };
                metrics::inc_counter_vec(
                    &metrics::AGGREGATE_DISSEMINATION_AGGREGATES_INCOMPLETE,
                    &[header],
                );
            }
            if !tracked {
                // The window closed on what was still open: an aggregate we never held all
                // of, and a publication no peer's send queue took anything of.
                aggregate.end_tracking("expired", "timeout");
                if let Some(publication) = aggregate.publication.take() {
                    publication.close("expired");
                }
            }
            tracked
        });
        self.held.retain(|(slot, _), _| is_tracked(slot));
        self.received_ids.retain(|(slot, _), _| is_tracked(slot));
        self.deferred
            .retain(|deferred| is_tracked(&deferred.message.id.slot));

        self.peers.retain(|_, peer| {
            // The subscription of the peer to us ended. It may subscribe again.
            if peer.sender.as_ref().is_some_and(PieceSender::is_closed) {
                peer.sender = None;
            }
            // A stall is forgiven over a few slots, unless the peer keeps stalling.
            peer.unanswered_requests /= 2;
            peer.keep()
        });
        // What we know of a peer about an aggregate is kept though the peer left: if it comes
        // back, it must not be sent the chunks it was sent again.
    }

    fn try_inform_new_peer(&mut self, peer_id: PeerId) {
        if self.peers.get(&peer_id).and_then(Peer::sender).is_none() {
            // This peer either has no sender yet or the sub isn't yet mutual.
            return;
        }
        for aggregate in self.aggregates.values_mut() {
            // The peer may have reconnected. What we queued for it on its previous connection
            // may not have reached it: what we announced, and the header.
            if let Some(aggregate_peer) = aggregate.peers.get_mut(&peer_id) {
                aggregate_peer.announced = None;
                aggregate_peer.omitted_for = None;
                aggregate_peer.knows_header = aggregate_peer
                    .has
                    .as_ref()
                    .is_some_and(|has| !has.is_zero())
                    || !aggregate_peer.received_from.is_zero();
            }
            // What we have is announced in the peer's turn in the rounds of announcements rather
            // than right away: the send queue of the peer may not hold an announcement of every
            // aggregate at once.
            aggregate.announcement_pending = true;
            // The chunks that were not pushed to enough peers yet, as when we published an
            // aggregate with few peers.
            aggregate.push_chunks((0..TOTAL_PROOF_CHUNKS).collect(), &self.peers);
        }
        // The peer may have chunks we lack, as it told us before.
        self.requests_pending = true;
    }

    /// Whether any aggregate has news for our peers that is due to be announced.
    fn announcements_pending(&self) -> bool {
        let now = Instant::now();
        self.aggregates
            .values()
            .any(|aggregate| aggregate.announcement_pending && aggregate.announcement_due(now))
    }

    /// Makes a round of announcements of each aggregate with news for our peers, see
    /// `Aggregate::announce`: to at most `ANNOUNCE_PEERS` peers each.
    ///
    /// Announcing as soon as a chunk becomes valid would send a message per chunk to every peer,
    /// filling their send queues. Instead, we wait until there is nothing else to do, which
    /// coalesces the announcements of chunks received in a burst.
    ///
    /// News that is not due yet, see `Aggregate::announcement_due`, is held back until it is. The
    /// service wakes up for it by then, see `next_wake`. So is news that a round left for the
    /// next one, as it was owed to more than `ANNOUNCE_PEERS` peers, or could not be queued for a
    /// peer, as its send queue was full.
    fn flush_announcements(&mut self) {
        let now = Instant::now();
        for aggregate in self.aggregates.values_mut() {
            if aggregate.announcement_pending && aggregate.announcement_due(now) {
                aggregate.announcement_pending = !aggregate.announce(&self.peers, now);
            }
        }
    }

    /// Requests the chunks we lack of the aggregates we started to track at least
    /// `REQUEST_DELAY` ago, see `Aggregate::request_missing_chunks`.
    ///
    /// Chunks become requestable as time passes, which the service wakes up for, see
    /// `Aggregate::next_request_at`, or as peers tell us more, see `requests_pending`.
    fn request_missing_chunks(&mut self) {
        let now = Instant::now();
        for aggregate in self.aggregates.values_mut() {
            aggregate.request_missing_chunks(&mut self.peers, now, &self.host);
        }
    }

    /// Reports `peer_id` to the peer manager, and ignores it for the rest of the aggregate `id`,
    /// if any.
    fn penalize_peer(
        &mut self,
        peer_id: PeerId,
        id: Option<AggregateId>,
        penalty: Penalty,
        msg: &'static str,
    ) {
        if let Some(id) = id
            && let Some(aggregate) = self.aggregates.get_mut(&id)
        {
            aggregate.peers.entry(peer_id).or_default().banned = true;
            // Request the chunks we requested from the peer elsewhere.
            aggregate.forget_requests_to(peer_id);
        };
        self.host.report_peer(peer_id, penalty, msg);
    }
}

/// Whether `signed_header` is the header of the aggregate `id`: its root is the header root of
/// the ID, and it is of the slot and the aggregator of the ID.
fn header_matches_id(signed_header: &SignedAggregateHeader, id: &AggregateId) -> bool {
    signed_header.message.aggregate.data.slot == id.slot
        && signed_header.message.aggregator_index == id.aggregator_index
        && signed_header.message.hash_tree_root() == id.header_root
}

/// Whether the aggregate of the header `valid` covers the one of `other`: they have the same
/// attestation data and committee, and the attesters of `other` are all attesters of `valid`.
fn covers(valid: &CheckedHeader, other: &CheckedHeader) -> bool {
    let (valid, other) = (valid.aggregate(), other.aggregate());
    valid.data == other.data
        && valid.committee_bits == other.committee_bits
        && valid.aggregation_bits.len() == other.aggregation_bits.len()
        && (0..valid.aggregation_bits.len()).all(|index| {
            valid.aggregation_bits.get(index).unwrap_or(false)
                || !other.aggregation_bits.get(index).unwrap_or(false)
        })
}

/// Returns how long to wait for a requested chunk of an aggregate whose chunks are `chunk_len`
/// bytes long: `REQUEST_TIMEOUT`, and `REQUEST_TIMEOUT_PER_BYTE` for every byte.
fn request_timeout(chunk_len: usize) -> Duration {
    let chunk_len = u32::try_from(chunk_len).unwrap_or(u32::MAX);
    REQUEST_TIMEOUT.saturating_add(REQUEST_TIMEOUT_PER_BYTE.saturating_mul(chunk_len))
}

/// Returns the maximum number of chunks of an aggregate to push to one peer, if we can push to
/// `peer_count` peers: `MAX_PUSH_SHARE` times what each of them would get if we spread our
/// pushes, `PUSH_PEERS` per chunk, evenly over them.
///
/// With few peers, this is more than a proof has chunks, and so no limit.
fn max_pushes_per_peer(peer_count: usize) -> usize {
    TOTAL_PROOF_CHUNKS
        .saturating_mul(PUSH_PEERS)
        .saturating_mul(MAX_PUSH_SHARE)
        .div_ceil(peer_count.max(1))
}

/// Returns the slots whose aggregates are in their tracking window at `now`,
/// the time since genesis, if the clock is past genesis: the current slot and
/// the `TRACKED_SLOTS_AFTER_OWN` slots before it, allowing for a clock
/// disparity of `disparity`.
pub(crate) fn tracked_slots(
    now: Duration,
    slot_duration: Duration,
    disparity: Duration,
) -> Option<RangeInclusive<Slot>> {
    let earliest_current_slot = slot_at(now.checked_sub(disparity)?, slot_duration);
    let latest_current_slot = slot_at(now.saturating_add(disparity), slot_duration);
    Some(earliest_current_slot.saturating_sub(TRACKED_SLOTS_AFTER_OWN)..=latest_current_slot)
}

/// Returns how long it takes from `now`, the time since genesis, until the
/// tracking window moves on, i.e. until the first of the `tracked_slots` is
/// over: until the next slot starts, allowing for a clock disparity of
/// `disparity`. A slot, if the clock is not past genesis.
pub(crate) fn time_to_next_tracking_window(
    now: Duration,
    slot_duration: Duration,
    disparity: Duration,
) -> Duration {
    let time_to_next_window = || {
        let earliest_current_slot = slot_at(now.checked_sub(disparity)?, slot_duration);
        let next_slot = u32::try_from(earliest_current_slot.saturating_add(1)).ok()?;
        slot_duration
            .checked_mul(next_slot)?
            .checked_add(disparity)?
            .checked_sub(now)
    };
    time_to_next_window().unwrap_or(slot_duration)
}

fn slot_at(since_genesis: Duration, slot_duration: Duration) -> Slot {
    let slot_ms = slot_duration.as_millis().max(1);
    (since_genesis.as_millis() / slot_ms) as Slot
}

impl Aggregate {
    fn new(id: AggregateId) -> Self {
        let now = Instant::now();
        Aggregate {
            id,
            object_id: Bytes::from(id.to_ssz()),
            announcement: None,
            header: HeaderState::Unknown,
            chunks: vec![Chunk::unknown(); TOTAL_PROOF_CHUNKS],
            tracked_since: now,
            peers: HashMap::new(),
            complete: false,
            invalid: false,
            valid: false,
            covered: false,
            announcement_pending: false,
            complete_announced: false,
            last_announced: None,
            announce_cursor: None,
            first_chunk_at: None,
            request_at: now.checked_add(REQUEST_DELAY),
            tracker: None,
            publication: None,
        }
    }

    /// Ends telemetry's record of our tracking the aggregate without its complete delivery,
    /// if it is still open: nothing for an aggregate handed to the application, or one we only
    /// published.
    fn end_tracking(&mut self, outcome: &'static str, reason: &'static str) {
        if let Some(tracker) = &mut self.tracker {
            tracker.end(outcome, reason);
        }
    }

    /// Returns the header of the aggregate, if we hold it.
    fn held_header(&self) -> Option<&Arc<CheckedHeader>> {
        match &self.header {
            HeaderState::Held(header) => Some(&header.verified),
            HeaderState::Unknown | HeaderState::Verifying { .. } => None,
        }
    }

    /// Whether a round of announcements may be made at `now`, see `announce`: `ANNOUNCE_INTERVAL`
    /// after the last one, or right away if we have every chunk and made no round since, so
    /// that peers stop sending us any.
    fn announcement_due(&self, now: Instant) -> bool {
        (self.complete && !self.complete_announced)
            || self
                .last_announced
                .is_none_or(|last| now.saturating_duration_since(last) >= ANNOUNCE_INTERVAL)
    }

    /// Returns when the service is to wake up for the aggregate after `now`, if nothing else
    /// happens, see `AggregateDisseminationService::next_wake`: to announce news that is held
    /// back, or to request chunks.
    fn next_wake(&self, now: Instant) -> Option<Instant> {
        let announce_at = self
            .last_announced
            .filter(|_| self.announcement_pending && !self.announcement_due(now))
            .and_then(|last| last.checked_add(ANNOUNCE_INTERVAL));
        // To give up on a header that is not checked in time.
        let header_timeout_at = match &self.header {
            HeaderState::Verifying { since, .. } => since.checked_add(HEADER_VERIFICATION_TIMEOUT),
            HeaderState::Unknown | HeaderState::Held(_) => None,
        };
        [announce_at, header_timeout_at, self.next_request_at()]
            .into_iter()
            .flatten()
            .min()
    }

    /// Whether the chunks we lack are to be requested: not once we have every chunk, nor if the
    /// aggregate is of no use, nor while its header is being checked.
    fn requests_chunks(&self) -> bool {
        !self.complete
            && !self.invalid
            && !self.covered
            && !matches!(self.header, HeaderState::Verifying { .. })
    }

    /// Returns when `request_missing_chunks` is next to be called, if no peer tells us anything
    /// until then: once `REQUEST_DELAY` passed, and from then on whenever a request times out,
    /// or is to be tried again as it could not be queued.
    ///
    /// That may be in the past, if the service was busy as a timer ran out: it is due until the
    /// call, which leaves nothing that is due already. Each request that timed out is then no
    /// longer pending, and one that can't be queued is tried again only later.
    ///
    /// A chunk whose request timed out and that no peer can be asked for is requested once a
    /// peer tells us more, so there is nothing to wake up for: only a request that is pending
    /// is waited on.
    fn next_request_at(&self) -> Option<Instant> {
        if !self.requests_chunks() {
            return None;
        }
        self.chunks
            .iter()
            .filter_map(|chunk| match chunk {
                Chunk::Unknown {
                    requested: ChunkRequest::Pending { deadline, .. },
                } => Some(*deadline),
                _ => None,
            })
            .chain(self.request_at)
            .min()
    }

    /// Returns the chunks we have, i.e. the valid ones.
    fn have(&self) -> ChunkSet {
        let mut have = ChunkSet::new();
        for (index, chunk) in self.chunks.iter().enumerate() {
            // Can't fail, we have exactly as many chunks as bits.
            let _ = have.set(index, matches!(chunk, Chunk::Valid { .. }));
        }
        have
    }

    /// Returns all chunks if every one of them is valid.
    fn valid_chunks(&self) -> Option<Vec<Arc<ProofChunk>>> {
        self.chunks
            .iter()
            .map(|chunk| match chunk {
                Chunk::Valid { chunk, .. } => Some(chunk.clone()),
                Chunk::Unknown { .. } => None,
            })
            .collect()
    }

    /// Forgets the requests we made of `peer_id`, outstanding or timed out, so that their chunks
    /// are requested from other peers.
    fn forget_requests_to(&mut self, peer_id: PeerId) {
        for chunk in &mut self.chunks {
            if let Chunk::Unknown { requested } = chunk
                && requested.peer_id() == Some(peer_id)
            {
                *requested = ChunkRequest::None;
            }
        }
    }

    /// Disseminates the chunk at `index`, which just became valid, and hands the aggregate to the
    /// beacon processor once every chunk is valid. `peer_id` is the peer that sent the chunk.
    fn on_chunk_valid(
        &mut self,
        index: usize,
        peer_id: PeerId,
        peers: &TopicPeers,
        host: &impl Host,
    ) {
        self.first_chunk_at.get_or_insert_with(Instant::now);
        if self.tracker.is_some() {
            // The chunk is retained from here on, and the aggregate can be reassembled once
            // the last one is, under the header its chunks were verified against.
            let completes = !self.complete
                && self.held_header().is_some()
                && self
                    .chunks
                    .iter()
                    .all(|chunk| matches!(chunk, Chunk::Valid { .. }));
            if let Some(tracker) = &mut self.tracker {
                tracker.piece_retained(index, completes);
            }
        }
        self.push_chunk(index, peers);
        self.announcement_pending = !self.invalid;

        if !self.complete
            && let Some(chunks) = self.valid_chunks()
            && let Some(header) = self.held_header().cloned()
        {
            // We are complete, send to the beacon processor to reassemble and check the proof.
            self.complete = true;
            metrics::inc_counter_vec(
                &metrics::AGGREGATE_DISSEMINATION_AGGREGATES_COMPLETED,
                &["reassembled"],
            );
            metrics::observe_duration(
                &metrics::AGGREGATE_DISSEMINATION_REASSEMBLY_SECONDS,
                self.tracked_since.elapsed(),
            );
            // Telemetry's record of the tracking goes with the aggregate from here: a
            // delivery that never reaches the P2P actor, refused now or dropped with the
            // actor's mailbox later, ends it as failed.
            let delivery = self.tracker.as_mut().and_then(|tracker| tracker.deliver());
            if let Err(err) = host.check_aggregate(header, chunks, peer_id, delivery) {
                warn!(
                    %err,
                    slot = %self.id.slot,
                    aggregator_index = self.id.aggregator_index,
                    "Unable to have a reassembled aggregate checked"
                );
            }
        }
    }

    /// Returns the valid chunk at `index` as we send it, encoded with `encode_piece`, with the
    /// header of the aggregate if `with_header`.
    ///
    /// Each of the two is encoded when it is first sent, and the encoding kept with the chunk.
    fn encoded_chunk(&mut self, index: usize, with_header: bool) -> Option<Bytes> {
        let HeaderState::Held(header) = &self.header else {
            return None;
        };
        let Some(Chunk::Valid {
            chunk,
            encoded,
            encoded_with_header,
            ..
        }) = self.chunks.get_mut(index)
        else {
            return None;
        };
        let (encoded, signed_header) = if with_header {
            (encoded_with_header, Some(&*header.signed_header))
        } else {
            (encoded, None)
        };
        if encoded.is_none() {
            match encode_piece(signed_header, chunk) {
                Ok(encoded_piece) => *encoded = Some(encoded_piece.into()),
                Err(err) => {
                    error!(
                        ?err,
                        slot = %self.id.slot,
                        aggregator_index = self.id.aggregator_index,
                        index,
                        "Unable to encode proof chunk"
                    );
                    return None;
                }
            }
        }
        encoded.clone()
    }

    /// Queues a message about the aggregate for `peer_id`, and returns when it was queued, `None`
    /// if it was not: the valid chunk at `chunk`, if any, and our metadata, i.e. that we have
    /// `have`, which is what we have now, and that we request the chunks of `request`, if any.
    ///
    /// The chunk carries the header unless the peer is known to hold it. The metadata is left
    /// out if it is no news to the peer: it knows that we have `have`, and we request nothing.
    /// `kind` is what the message is for, to tell the send errors apart.
    fn send(
        &mut self,
        peer_id: PeerId,
        sender: &PieceSender,
        have: &ChunkSet,
        request: Option<&ChunkSet>,
        chunk: Option<usize>,
        kind: &'static str,
    ) -> Option<Instant> {
        let with_header = chunk.is_some()
            && !self
                .peers
                .get(&peer_id)
                .is_some_and(|aggregate_peer| aggregate_peer.knows_header);
        let encoded_chunk = match chunk {
            Some(index) => Some(self.encoded_chunk(index, with_header)?),
            None => None,
        };
        let aggregate_peer = self.peers.entry(peer_id).or_default();

        // A node that holds no chunk has nothing to announce, and only sends metadata to request.
        let announce = request.is_some()
            || (!have.is_zero() && aggregate_peer.announced.as_ref() != Some(have));
        // Like gossipsub control messages, the metadata is not compressed, as it is too small to
        // benefit.
        let metadata = announce.then(|| match (request, &self.announcement) {
            // What we announced to another peer already.
            (None, Some((announced, metadata))) if announced == have => metadata.clone(),
            _ => {
                let metadata = ProofChunkMetadata {
                    have: (*have).into(),
                    request: request.copied().unwrap_or_default().into(),
                };
                let metadata = Bytes::from(metadata.to_ssz());
                if request.is_none() {
                    self.announcement = Some((*have, metadata.clone()));
                }
                metadata
            }
        });
        if metadata.is_none() && encoded_chunk.is_none() {
            // Nothing to tell the peer.
            return None;
        }
        let sent_bytes = [&metadata, &encoded_chunk]
            .into_iter()
            .flatten()
            .fold(0usize, |bytes, data| bytes.saturating_add(data.len()));
        let message = ObjectPieces {
            object_id: self.object_id.clone(),
            metadata,
            pieces: encoded_chunk,
        };
        if let Err(err) = sender.try_send(message) {
            debug!(%err, %peer_id, kind, index = ?chunk, "Unable to send message");
            metrics::inc_counter_vec(&metrics::AGGREGATE_DISSEMINATION_SEND_ERRORS, &[kind]);
            return None;
        }
        // Before the bookkeeping below, which is not the peer's to make up for.
        let queued_at = Instant::now();
        count_sent_bytes(kind, sent_bytes, self.object_id.len());
        // The first thing of an aggregate we publish that a peer's send queue takes is its
        // dispatch, which is all its publication record was kept for.
        if let Some(mut publication) = self.publication.take() {
            publication.dispatched();
            publication.close("resolved");
        }

        if let Some(index) = chunk {
            let _ = aggregate_peer.sent_to.set(index, true);
            if with_header {
                // The stream delivers in order, so the peer has the header before anything we
                // send it next.
                aggregate_peer.knows_header = true;
                metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_HEADERS_SENT);
            }
        }
        if announce {
            aggregate_peer.announced = Some(*have);
        }
        Some(queued_at)
    }

    /// Sends the valid chunk at `index` to `peer_id`, and returns whether it was queued for
    /// sending.
    ///
    /// Our metadata is sent along if the peer doesn't know that we have `have`, which is what we
    /// have now. This saves announcing it in a message of its own. It carries no requests, those
    /// are made by `request_missing_chunks`.
    fn send_chunk(
        &mut self,
        index: usize,
        peer_id: PeerId,
        sender: &PieceSender,
        have: &ChunkSet,
    ) -> bool {
        self.send(peer_id, sender, have, None, Some(index), "chunk")
            .is_some()
    }

    /// Pushes the valid chunk at `index` to peers that aren't known to have the chunk, until it
    /// was pushed to `PUSH_PEERS` peers, preferring peers with a short send queue. No peer gets
    /// more of the chunks of the aggregate pushed than `max_pushes_per_peer`.
    fn push_chunk(&mut self, index: usize, peers: &TopicPeers) {
        self.push_chunks(vec![index], peers);
    }

    /// Pushes the valid chunks at `indices` like `push_chunk`, one peer at a time: every chunk is
    /// pushed to a first peer before any is pushed to a second one. The chunks pushed to the
    /// fewest peers so far go first, in random order among them.
    ///
    /// The send queue of a peer is sent in order. Pushing one chunk to all of its peers before
    /// the next would queue the chunks in the same order for every peer, and the last one would
    /// leave us only after all the others did, to every peer. A proof is only of use with all
    /// of its chunks, so it would reach the network as late as possible. For the same reason, a
    /// peer that may only get some of the chunks gets the ones we pushed the least.
    fn push_chunks(&mut self, mut indices: Vec<usize>, peers: &TopicPeers) {
        if self.invalid {
            return;
        }
        // Past the time we push the chunks we received for, see `PUSH_PHASE`.
        if let Some(first_chunk_at) = self.first_chunk_at
            && first_chunk_at.elapsed() >= PUSH_PHASE
        {
            return;
        }
        indices.retain(|index| {
            matches!(
                self.chunks.get(*index),
                Some(Chunk::Valid { pushes, .. }) if *pushes < PUSH_PEERS
            )
        });
        if indices.is_empty() {
            return;
        }

        // The peers we can push to share our pushes.
        let peer_count = peers
            .values()
            .filter(|peer| peer.sender().is_some())
            .count();
        let max_pushes = max_pushes_per_peer(peer_count);

        // Look up what the peers know once, rather than for every push.
        let single_index = match indices.as_slice() {
            [index] => Some(*index),
            _ => None,
        };
        let unknown_peer = AggregatePeer::default();
        let mut candidates = peers
            .iter()
            .filter_map(|(peer_id, peer)| {
                let sender = peer.sender()?;
                // A peer need not have told us anything about the aggregate.
                let aggregate_peer = self.peers.get(peer_id).unwrap_or(&unknown_peer);
                if aggregate_peer.banned {
                    return None;
                }
                let remaining_pushes = max_pushes.saturating_sub(aggregate_peer.pushes);
                if remaining_pushes == 0 {
                    return None;
                }
                let skip = match single_index {
                    // A single chunk is checked right away, which spares collecting what the
                    // peer knows. This is the common case: a chunk we received.
                    Some(index) => {
                        if aggregate_peer.knows(index) {
                            return None;
                        }
                        ChunkSet::new()
                    }
                    None => aggregate_peer.known_chunks(),
                };
                Some(PushCandidate {
                    peer_id: *peer_id,
                    sender,
                    queued: sender.len(),
                    remaining_pushes,
                    skip,
                })
            })
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return;
        }
        // Random order, so that ties between peers with equally long send queues are broken
        // randomly.
        let mut rng = rand::thread_rng();
        candidates.shuffle(&mut rng);

        let have = self.have();
        for _ in 0..PUSH_PEERS {
            // The chunks pushed to the fewest peers first, in random order among them.
            indices.shuffle(&mut rng);
            let chunks = &self.chunks;
            indices.sort_by_key(|index| match chunks.get(*index) {
                Some(Chunk::Valid { pushes, .. }) => *pushes,
                _ => usize::MAX,
            });
            // A chunk that can't be pushed to another peer now can't be later in this call.
            indices.retain(|index| self.push_chunk_to_one(*index, &mut candidates, &have));
            if indices.is_empty() {
                break;
            }
        }
    }

    /// Pushes the valid chunk at `index` to the candidate with the shortest send queue that may
    /// get another push, unless the chunk was pushed to `PUSH_PEERS` peers already. Returns
    /// whether it was pushed.
    fn push_chunk_to_one(
        &mut self,
        index: usize,
        candidates: &mut [PushCandidate<'_>],
        have: &ChunkSet,
    ) -> bool {
        if !matches!(
            self.chunks.get(index),
            Some(Chunk::Valid { pushes, .. }) if *pushes < PUSH_PEERS
        ) {
            return false;
        }

        loop {
            // The first of the candidates with the shortest queue, which are in random order.
            let Some(candidate) = candidates
                .iter_mut()
                .filter(|candidate| {
                    candidate.remaining_pushes > 0 && !candidate.skip.get(index).unwrap_or(true)
                })
                .min_by_key(|candidate| candidate.queued)
            else {
                return false;
            };
            let _ = candidate.skip.set(index, true);
            // If the chunk can't be sent to the peer, it is pushed to another one instead.
            if self.send_chunk(index, candidate.peer_id, candidate.sender, have) {
                metrics::inc_counter_vec(
                    &metrics::AGGREGATE_DISSEMINATION_CHUNKS_SENT,
                    &["pushed"],
                );
                candidate.queued = candidate.queued.saturating_add(1);
                candidate.remaining_pushes = candidate.remaining_pushes.saturating_sub(1);
                if let Some(aggregate_peer) = self.peers.get_mut(&candidate.peer_id) {
                    aggregate_peer.pushes = aggregate_peer.pushes.saturating_add(1);
                }
                if let Some(Chunk::Valid { pushes, .. }) = self.chunks.get_mut(index) {
                    *pushes = pushes.saturating_add(1);
                }
                return true;
            }
        }
    }

    /// Makes a round of announcements at `now` (EIP-8529, "Announce"): sends our metadata, what
    /// we have now, to at most `ANNOUNCE_PEERS` of the peers we are mutually subscribed with that
    /// were not told it yet. It carries no requests, those are made by `request_missing_chunks`.
    /// Returns whether the rounds can stop: every peer that is owed what we have was told it.
    /// They resume once what we have changes, or a peer joins.
    ///
    /// The peers are taken in turn, in the order of `peers`, each round after the last peer the
    /// previous one told, and the first round after a peer picked at random for the aggregate, so
    /// that the aggregates of an aggregator are not announced to the same peers first. With `P`
    /// peers, every one of them is so told within `ceil(P / ANNOUNCE_PEERS)` rounds. The turn
    /// does not start over when what we have changes: a peer told what we had is told what we
    /// have once its turn comes again, so that one that was not told yet is not passed over for
    /// as long as chunks keep arriving.
    ///
    /// A peer that is ignored, or knows what we have already, is passed over and does not count
    /// toward `ANNOUNCE_PEERS`. Nor does a peer that told us it holds every chunk, which is not
    /// announced anything (EIP-8529, "Why an announcement may be omitted only for a peer that
    /// holds every chunk"): an announcement tells a peer what it can request of us and what not
    /// to push us, and that peer has nothing left to request, nor to push, each of its chunks
    /// having become valid already. A peer that holds what we hold and no more is still told,
    /// since it is still pushing, and would otherwise push us a chunk we have. A request we make
    /// of the peer carries what we have all the same. Nor does a peer whose send queue is full
    /// count: the round goes on to the next peer, and the full one is told in a later round.
    ///
    /// A node that holds no chunk has nothing to announce, nor does one whose aggregate is
    /// invalid.
    fn announce(&mut self, peers: &TopicPeers, now: Instant) -> bool {
        self.last_announced = Some(now);
        self.complete_announced |= self.complete;

        let have = self.have();
        if self.invalid || have.is_zero() {
            return true;
        }
        let cursor = match self.announce_cursor {
            Some(cursor) => cursor,
            None => {
                let subscribed = peers
                    .iter()
                    .filter(|(_, peer)| peer.sender().is_some())
                    .map(|(peer_id, _)| *peer_id);
                let Some(start) = subscribed.choose(&mut rand::thread_rng()) else {
                    // No peer to tell. The start is picked among the ones there are then.
                    return true;
                };
                *self.announce_cursor.insert(start)
            }
        };

        // Every peer once, starting after the cursor, which need not be a peer anymore.
        let ring = peers
            .range((Bound::Excluded(cursor), Bound::Unbounded))
            .chain(peers.range((Bound::Unbounded, Bound::Included(cursor))));
        let mut told = 0;
        let mut owed = false;
        for (peer_id, peer) in ring {
            let Some(sender) = peer.sender() else {
                continue;
            };
            // A peer that told us nothing yet is owed what we have.
            if let Some(aggregate_peer) = self.peers.get_mut(peer_id) {
                if aggregate_peer.banned || aggregate_peer.announced.as_ref() == Some(&have) {
                    continue;
                }
                if aggregate_peer.holds_every_chunk() {
                    if aggregate_peer.omitted_for.replace(have) != Some(have) {
                        metrics::inc_counter(
                            &metrics::AGGREGATE_DISSEMINATION_ANNOUNCEMENTS_OMITTED,
                        );
                    }
                    continue;
                }
            }
            if told == ANNOUNCE_PEERS {
                // This peer, and those after it, are told in the next rounds.
                owed = true;
                break;
            }
            // On error: if closed, the peer is cleaned up. If full, it is told in a later round.
            if self
                .send(*peer_id, sender, &have, None, None, "announcement")
                .is_some()
            {
                metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_ANNOUNCEMENTS_SENT);
                told += 1;
                self.announce_cursor = Some(*peer_id);
            } else if !sender.is_closed() {
                owed = true;
            }
        }
        !owed
    }

    /// Whether `peer_id` is owed what we have, `have`, in a round of announcements: the
    /// aggregate is valid as far as we know, we hold a chunk, and the peer is not ignored, was not
    /// told `have` yet, and did not tell us it holds every chunk. See `announce`.
    fn peer_needs_announcement(&self, peer_id: &PeerId, have: &ChunkSet) -> bool {
        !self.invalid
            && !have.is_zero()
            && self.peers.get(peer_id).is_none_or(|aggregate_peer| {
                !aggregate_peer.banned
                    && aggregate_peer.announced.as_ref() != Some(have)
                    && !aggregate_peer.holds_every_chunk()
            })
    }

    /// How long to wait for a chunk requested now before requesting it again, see
    /// `request_timeout`. The chunks of a proof are equally long, but for the last ones, which
    /// can be shorter. Until we have one of them, the chunks count as empty.
    fn request_timeout(&self) -> Duration {
        let chunk_len = self
            .chunks
            .iter()
            .filter_map(|chunk| match chunk {
                Chunk::Valid { chunk, .. } => Some(chunk.chunk.len()),
                Chunk::Unknown { .. } => None,
            })
            .max()
            .unwrap_or_default();
        request_timeout(chunk_len)
    }

    /// Requests the chunks we lack from the peers that announced them, if we started to track
    /// the aggregate at least `REQUEST_DELAY` before `now`.
    ///
    /// Each chunk is requested from one peer, and again once it was not received within the
    /// timeout, see `request_timeout`, from another peer if one announced it. No peer is asked
    /// beyond `MAX_REQUESTS_PER_PEER` outstanding requests. Among the peers that have a chunk,
    /// the one that just timed out on it is asked last, and the others by the fewest requests
    /// they left unanswered across aggregates, see `Peer::unanswered_requests`, then by the
    /// fewest outstanding, which spreads the requests. Ties are broken randomly. The chunks that
    /// the fewest peers have are requested first.
    ///
    /// A request that timed out counts against its peer here, once. Before anything is
    /// requested, `host` is asked whether the node would ignore the aggregate once complete,
    /// which stops requesting its chunks for good, see `Host::is_aggregate_covered`. It is asked
    /// only when a request is about to be made, rather than on every call: this runs whenever a
    /// peer told us anything, and asking takes locks the P2P actor and block production share.
    ///
    /// While we hold no header, chunks are requested as once we hold it. Each peer asked sends
    /// the header along, so it arrives several times, but a single request would leave us
    /// without the aggregate for a whole timeout whenever its one answer is lost: a peer that
    /// believes we hold the header sends a chunk we cannot verify.
    ///
    /// A request is our metadata with the requested chunks set, so it tells the peer what we have
    /// as well. If it can't be queued for the peer, it is tried again after `REQUEST_RETRY_DELAY`.
    fn request_missing_chunks(&mut self, peers: &mut TopicPeers, now: Instant, host: &impl Host) {
        if !self.requests_chunks()
            || now.saturating_duration_since(self.tracked_since) < REQUEST_DELAY
        {
            return;
        }
        self.request_at = None;

        // The chunks to request, and the number of requests outstanding with each peer.
        let mut missing = vec![];
        let mut outstanding = HashMap::<PeerId, usize>::new();
        for (index, chunk) in self.chunks.iter_mut().enumerate() {
            let Chunk::Unknown { requested } = chunk else {
                continue;
            };
            if let ChunkRequest::Pending { peer_id, deadline } = *requested {
                if now < deadline {
                    let requests = outstanding.entry(peer_id).or_default();
                    *requests = requests.saturating_add(1);
                    continue;
                }
                // Timed out: counted against the peer now, and never again for this request.
                *requested = ChunkRequest::TimedOut { peer_id };
                let aggregate_peer = self.peers.entry(peer_id).or_default();
                let _ = aggregate_peer.timed_out.set(index, true);
                if let Some(peer) = peers.get_mut(&peer_id) {
                    peer.unanswered_requests = peer.unanswered_requests.saturating_add(1);
                }
            }
            missing.push(index);
        }
        if missing.is_empty() {
            return;
        }
        let peers = &*peers;
        let mut missing_chunks = ChunkSet::new();
        for index in &missing {
            let _ = missing_chunks.set(*index, true);
        }

        // Look up the peers that can be asked once, rather than for every chunk.
        let mut candidates = peers
            .iter()
            .filter_map(|(peer_id, peer)| {
                let sender = peer.sender()?;
                let aggregate_peer = self.peers.get(peer_id)?;
                if aggregate_peer.banned {
                    return None;
                }
                // A peer that told us nothing yet has no chunk to ask for.
                let has = aggregate_peer.has.as_ref()?;
                if has.intersection(&missing_chunks).is_zero() {
                    return None;
                }
                Some(RequestCandidate {
                    peer_id: *peer_id,
                    sender,
                    has: *has,
                    unanswered: peer.unanswered_requests,
                    outstanding: outstanding.get(peer_id).copied().unwrap_or_default(),
                    request: ChunkSet::new(),
                })
            })
            .collect::<Vec<_>>();
        // Usually, every peer that has chunks we lack is busy with a request, as this is called
        // whenever a peer told us anything.
        if candidates
            .iter()
            .all(|candidate| candidate.outstanding >= MAX_REQUESTS_PER_PEER)
        {
            return;
        }
        // The node may have come to hold an aggregate that covers this one since we held its
        // header.
        if let Some(header) = self.held_header()
            && host.is_aggregate_covered(header)
        {
            self.covered = true;
            return;
        }
        // Random order, so that ties between peers and between chunks are broken randomly.
        candidates.shuffle(&mut rand::thread_rng());
        missing.shuffle(&mut rand::thread_rng());
        // Request the chunks first that the fewest peers have. Otherwise, a peer that has them
        // could be asked for chunks that other peers have too, and have no requests left.
        missing.sort_by_cached_key(|index| {
            candidates
                .iter()
                .filter(|candidate| candidate.has_chunk(*index))
                .count()
        });

        for index in missing {
            // The peer that did not send the chunk in time, if we requested it before.
            let timed_out = match self.chunks.get(index) {
                Some(Chunk::Unknown {
                    requested: ChunkRequest::TimedOut { peer_id },
                }) => Some(*peer_id),
                _ => None,
            };
            let chosen = candidates
                .iter_mut()
                .filter(|candidate| {
                    candidate.outstanding < MAX_REQUESTS_PER_PEER && candidate.has_chunk(index)
                })
                .min_by_key(|candidate| {
                    (
                        Some(candidate.peer_id) == timed_out,
                        candidate.unanswered,
                        candidate.outstanding,
                    )
                });
            let Some(candidate) = chosen else {
                continue;
            };
            candidate.outstanding = candidate.outstanding.saturating_add(1);
            let _ = candidate.request.set(index, true);
        }

        let have = self.have();
        let timeout = self.request_timeout();
        for candidate in &candidates {
            let (peer_id, request) = (candidate.peer_id, &candidate.request);
            if request.is_zero() {
                continue;
            }
            let queued = self.send(
                peer_id,
                candidate.sender,
                &have,
                Some(request),
                None,
                "request",
            );
            let Some(queued_at) = queued else {
                // No peer tells us once the queue has room again, so try again in a while.
                self.request_at = now.checked_add(REQUEST_RETRY_DELAY);
                continue;
            };
            // From when the request was queued rather than from `now`: a sweep over many
            // aggregates takes a while, which is not the peer's to make up for.
            let deadline = queued_at.checked_add(timeout).unwrap_or(queued_at);
            for (requested, chunk) in request.iter().zip(&mut self.chunks) {
                if requested
                    && let Chunk::Unknown {
                        requested: previous_request,
                    } = chunk
                {
                    metrics::inc_counter(&metrics::AGGREGATE_DISSEMINATION_CHUNKS_REQUESTED);
                    // A chunk is only requested again once its previous request timed out.
                    if let ChunkRequest::TimedOut { .. } = previous_request {
                        metrics::inc_counter(
                            &metrics::AGGREGATE_DISSEMINATION_CHUNK_REQUESTS_RETRIED,
                        );
                    }
                    *previous_request = ChunkRequest::Pending { peer_id, deadline };
                }
            }
        }
    }
}

/// Counts a chunk received from a peer, by what became of it.
fn count_received_chunk(result: &str) {
    metrics::inc_counter_vec(&metrics::AGGREGATE_DISSEMINATION_CHUNKS_RECEIVED, &[result]);
}

/// Counts the bytes of a message queued for a peer: `bytes` of metadata and chunk, and
/// `object_id_bytes` of object ID. `kind` is what the message is for.
///
/// The object ID is only counted by kind. It is most of an announcement, which is 16 bytes of
/// metadata under a 48 byte ID, so leaving it out there would understate what announcing costs
/// next to sending chunks.
fn count_sent_bytes(kind: &'static str, bytes: usize, object_id_bytes: usize) {
    metrics::inc_counter_by(&metrics::AGGREGATE_DISSEMINATION_BYTES_SENT, bytes as u64);
    let message_bytes = bytes.saturating_add(object_id_bytes);
    metrics::inc_counter_vec_by(
        &metrics::AGGREGATE_DISSEMINATION_MESSAGE_BYTES_SENT,
        &[kind],
        message_bytes as u64,
    );
}

/// This is just named error as it is private to this module.
#[derive(Debug, Clone, thiserror::Error)]
enum Error {
    #[error("unexpected number of pieces: {0}")]
    UnexpectedPiecesLen(usize),
    #[error("chunk index mismatch")]
    ChunkIndexMismatch,
    #[error("invalid object id size")]
    InvalidObjectIdSize,
    #[error("SSZ decode error: {0:?}")]
    SszDecode(libssz::DecodeError),
    #[error("a piece carries at most one header")]
    TooManyHeaders,
    #[error("snappy error: {0}")]
    Snappy(snap::Error),
    /// A piece decompresses to more bytes than the largest valid piece has.
    #[error("piece decompresses to {0} bytes, more than the largest valid piece")]
    DecompressedTooLarge(usize),
    /// A piece is longer than Snappy compresses its uncompressed length to, at worst.
    #[error("compressed piece of {0} bytes is longer than its worst case compression")]
    CompressedTooLarge(usize),
    /// A header is longer than the largest valid `SignedAggregateHeader`
    /// (`MAX_SIGNED_AGGREGATE_HEADER_SIZE`).
    #[error("header of {0} bytes is longer than the largest valid header")]
    HeaderTooLarge(usize),
}

/// A waggle message about an aggregate, decoded.
struct Message {
    id: AggregateId,
    metadata: Option<Metadata>,
    piece: Option<AggregatePiece>,
}

/// A [`ProofChunkMetadata`], decoded into chunk sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Metadata {
    have: ChunkSet,
    request: ChunkSet,
}

impl From<ProofChunkMetadata> for Metadata {
    fn from(metadata: ProofChunkMetadata) -> Self {
        Self {
            have: (&metadata.have).into(),
            request: (&metadata.request).into(),
        }
    }
}

/// The network id of the aggregate `header` describes.
/// The name telemetry tracks the receipt and the processing of the aggregate `id` under: its
/// `AggregateID`, where a gossipsub message has its message ID.
pub(crate) fn telemetry_key(id: &AggregateId) -> String {
    format!("0x{}", hex::encode(id.to_ssz()))
}

fn id_of(header: &CheckedHeader) -> AggregateId {
    AggregateId {
        slot: header.aggregate().data.slot,
        aggregator_index: header.aggregator_index(),
        header_root: header.header_root,
    }
}

/// The length of an SSZ serialized `AggregateId`.
const AGGREGATE_ID_LEN: usize = 48;

/// Encodes a piece for a waggle message: `chunk`, with the header `signed_header` if any, as
/// snappy compressed SSZ, like gossipsub message data.
fn encode_piece(
    signed_header: Option<&SignedAggregateHeader>,
    chunk: &ProofChunk,
) -> Result<Vec<u8>, Error> {
    let piece = AggregatePiece {
        signed_header: signed_header
            .cloned()
            .into_iter()
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| Error::TooManyHeaders)?,
        chunk: chunk.clone(),
    };
    snap::raw::Encoder::new()
        .compress_vec(&piece.to_ssz())
        .map_err(Error::Snappy)
}

/// Decodes a piece encoded with `encode_piece`.
fn decode_piece(data: &[u8]) -> Result<AggregatePiece, Error> {
    // Check the length before decompressing, so that peers can't make us allocate more than the
    // largest piece takes.
    let len = snap::raw::decompress_len(data).map_err(Error::Snappy)?;
    if len > AggregatePiece::max_ssz_len() {
        return Err(Error::DecompressedTooLarge(len));
    }
    // Snappy never compresses this badly.
    if data.len() > snap::raw::max_compress_len(len) {
        return Err(Error::CompressedTooLarge(data.len()));
    }
    let ssz_bytes = snap::raw::Decoder::new()
        .decompress_vec(data)
        .map_err(Error::Snappy)?;
    let piece = AggregatePiece::from_ssz_bytes(&ssz_bytes).map_err(Error::SszDecode)?;
    // The piece fits the largest one, but a short chunk leaves room for a header beyond its
    // own bound. The aggregation bits' bound already keeps every header that decodes within
    // it; this holds the header to its bound should that and
    // `MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE_PQ` ever disagree.
    if let Some(header_len) = piece
        .header()
        .map(|header| header.to_ssz().len())
        .filter(|header_len| *header_len > max_signed_aggregate_header_size())
    {
        return Err(Error::HeaderTooLarge(header_len));
    }
    Ok(piece)
}

impl TryFrom<ObjectPieces> for Message {
    type Error = Error;

    fn try_from(value: ObjectPieces) -> Result<Self, Self::Error> {
        if value.object_id.len() != AGGREGATE_ID_LEN {
            return Err(Error::InvalidObjectIdSize);
        }
        Ok(Self {
            id: AggregateId::from_ssz_bytes(&value.object_id).map_err(Error::SszDecode)?,
            metadata: value
                .metadata
                .map(|metadata| ProofChunkMetadata::from_ssz_bytes(&metadata).map(Metadata::from))
                .transpose()
                .map_err(Error::SszDecode)?,
            piece: value.pieces.map(|piece| decode_piece(&piece)).transpose()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use ethlambda_types::beacon::containers::pq::{AggregateHeader, Attestation, AttestationProof};
    use ethlambda_types::beacon::containers::proof_chunks::{ProofChunkBytes, build_proof_chunks};
    use ethlambda_types::beacon::containers::shared::AttestationData;
    use libssz_types::ProgressiveBitlist;
    /// The slot of the aggregates of the tests.
    const SLOT: Slot = 3;

    /// An aggregate as its aggregator disseminates it.
    #[derive(Clone)]
    struct TestAggregate {
        id: AggregateId,
        signed_header: Arc<SignedAggregateHeader>,
        verified: Arc<CheckedHeader>,
        /// The chunks of the proof, with their inclusion proofs.
        chunks: Vec<Arc<ProofChunk>>,
    }

    /// Returns an aggregate of `aggregator_index` whose attesters are the committee members at
    /// `attesters`, of a committee of eight. The bytes of its proof depend on `seed`, so that
    /// aggregates differ, and vary, so that no two chunks are equal.
    fn test_aggregate(aggregator_index: u64, attesters: &[usize], seed: u8) -> TestAggregate {
        let proof = AttestationProof::try_from(
            (0..10_000usize)
                .map(|i| (i % 251) as u8 ^ seed)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let (chunks, proof_chunks_root) = build_proof_chunks(&proof).unwrap();
        let mut aggregation_bits = ProgressiveBitlist::with_length(8);
        for attester in attesters {
            aggregation_bits.set(*attester, true).unwrap();
        }
        let mut committee_bits = ethlambda_types::beacon::containers::pq::CommitteeBits::default();
        committee_bits.set(0, true).unwrap();
        let signed_header = SignedAggregateHeader {
            message: AggregateHeader {
                aggregator_index,
                aggregate: Attestation {
                    aggregation_bits: aggregation_bits.into(),
                    data: AttestationData {
                        slot: SLOT,
                        ..Default::default()
                    },
                    committee_bits,
                },
                proof_chunks_root,
            },
            signature: Default::default(),
        };
        let header_root = signed_header.message.hash_tree_root();
        let verified = Arc::new(CheckedHeader {
            signed_header: signed_header.clone(),
            header_root,
            committee_index: 0,
            attesting_indices: attesters.iter().map(|attester| *attester as u64).collect(),
            signers: attesters.iter().map(|attester| *attester as u64).collect(),
            statements: vec![],
        });
        TestAggregate {
            id: AggregateId {
                slot: SLOT,
                aggregator_index,
                header_root,
            },
            signed_header: Arc::new(signed_header),
            verified,
            chunks: chunks.into_iter().map(Arc::new).collect(),
        }
    }

    impl TestAggregate {
        /// Returns the piece carrying the chunk at `index`, with the header if `with_header`.
        fn piece(&self, index: usize, with_header: bool) -> AggregatePiece {
            AggregatePiece {
                signed_header: with_header
                    .then(|| (*self.signed_header).clone())
                    .into_iter()
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap(),
                chunk: (*self.chunks[index]).clone(),
            }
        }

        /// Returns the chunk at `index` with other content, which its inclusion proof doesn't
        /// fit.
        fn altered_piece(&self, index: usize, with_header: bool) -> AggregatePiece {
            let mut piece = self.piece(index, with_header);
            let len = piece.chunk.chunk.len();
            piece.chunk.chunk = ProofChunkBytes::try_from(vec![0xee; len]).unwrap();
            piece
        }

        /// Returns the aggregate as we track it once we hold its header and the chunks at
        /// `valid`, none of which was pushed yet.
        fn tracked(&self, valid: &[usize]) -> Aggregate {
            let mut aggregate = Aggregate::new(self.id);
            aggregate.header = HeaderState::Held(HeldHeader {
                verified: self.verified.clone(),
                signed_header: self.signed_header.clone(),
            });
            for index in valid {
                aggregate.chunks[*index] = Chunk::valid(self.chunks[*index].clone());
            }
            aggregate
        }
    }

    fn bitmap(indices: &[usize]) -> ChunkSet {
        let mut bitmap = ChunkSet::new();
        for index in indices {
            bitmap.set(*index, true).unwrap();
        }
        bitmap
    }

    /// Returns the indices set in `bitmap`.
    fn indices(bitmap: &ChunkSet) -> Vec<usize> {
        bitmap
            .iter()
            .enumerate()
            .filter_map(|(index, bit)| bit.then_some(index))
            .collect()
    }

    /// Returns metadata of a peer that has the chunks at `have`, and requests the ones at
    /// `request`.
    fn wire_metadata(metadata: &Metadata) -> ProofChunkMetadata {
        ProofChunkMetadata {
            have: metadata.have.into(),
            request: metadata.request.into(),
        }
    }

    fn metadata(have: &[usize], request: &[usize]) -> Metadata {
        Metadata {
            have: bitmap(have),
            request: bitmap(request),
        }
    }

    fn connection(id: usize) -> ConnectionId {
        ConnectionId::new_unchecked(id)
    }

    /// Adds a peer we are mutually subscribed with to `peers`, returning its ID and the receiver
    /// of the messages we send it.
    fn add_peer(peers: &mut TopicPeers) -> (PeerId, async_channel::Receiver<ObjectPieces>) {
        let (sender, receiver) = async_channel::unbounded();
        let peer_id = PeerId::random();
        peers.insert(
            peer_id,
            Peer {
                sender: Some(sender),
                subscribed: true,
                ..Peer::new(connection(0))
            },
        );
        (peer_id, receiver)
    }

    /// A peer we are mutually subscribed with, and the receiver of the messages we send it.
    type RingPeer = (PeerId, async_channel::Receiver<ObjectPieces>);

    /// Adds `count` peers to `peers`, see `add_peer`, and returns them in the order the rounds of
    /// announcements take them in: by peer ID. Their positions are their positions in that ring
    /// if `peers` was empty.
    fn add_peers(peers: &mut TopicPeers, count: usize) -> Vec<RingPeer> {
        let mut added = (0..count).map(|_| add_peer(peers)).collect::<Vec<_>>();
        added.sort_by_key(|(peer_id, _)| *peer_id);
        added
    }

    /// Returns the positions in `ring` of the peers that were sent anything since the last call,
    /// in ring order, checking that each was sent an announcement of `have` and nothing else.
    fn told(ring: &[RingPeer], have: &ChunkSet) -> Vec<usize> {
        let announcement = Metadata {
            have: *have,
            request: ChunkSet::new(),
        };
        let mut positions = vec![];
        for (position, (_, receiver)) in ring.iter().enumerate() {
            for message in sent(receiver) {
                assert!(message.piece.is_none(), "an announcement carries no chunk");
                assert_eq!(message.metadata, Some(announcement));
                positions.push(position);
            }
        }
        positions
    }

    /// The positions of `count` peers in a row in a ring of `len` peers, from `start` on, in
    /// ring order.
    fn in_turn(start: usize, count: usize, len: usize) -> Vec<usize> {
        let mut positions = (start..start + count)
            .map(|position| position % len)
            .collect::<Vec<_>>();
        positions.sort_unstable();
        positions
    }

    /// The position the peers at `positions` start at in a ring of `len` peers, which they are
    /// a run of.
    fn start_of(positions: &[usize], len: usize) -> usize {
        (0..len)
            .find(|start| in_turn(*start, positions.len(), len) == positions)
            .expect("a round tells peers in a row")
    }

    /// Notes that `peer_id` announced that it has the chunks at `have` of `aggregate`.
    fn announced(aggregate: &mut Aggregate, peer_id: PeerId, have: &[usize]) {
        let aggregate_peer = aggregate.peers.entry(peer_id).or_default();
        aggregate_peer.has = Some(bitmap(have));
        aggregate_peer.knows_header = !have.is_empty();
    }

    /// Returns the messages sent to a peer so far.
    fn sent(receiver: &async_channel::Receiver<ObjectPieces>) -> Vec<Message> {
        let mut messages = vec![];
        while let Ok(message) = receiver.try_recv() {
            messages.push(Message::try_from(message).unwrap());
        }
        messages
    }

    /// Returns the indices of the chunks sent to a peer so far, each with whether it carried the
    /// header.
    fn sent_chunks(receiver: &async_channel::Receiver<ObjectPieces>) -> Vec<(u8, bool)> {
        sent(receiver)
            .into_iter()
            .filter_map(|message| message.piece)
            .map(|piece| (piece.chunk.index, !piece.signed_header.is_empty()))
            .collect()
    }

    /// Returns the chunks requested from a peer so far.
    fn requested_chunks(receiver: &async_channel::Receiver<ObjectPieces>) -> Vec<usize> {
        sent(receiver)
            .into_iter()
            .filter_map(|message| message.metadata)
            .flat_map(|metadata| indices(&metadata.request))
            .collect()
    }

    /// What a peer is pushed of the chunks another peer sent us: `chunks` during the push phase,
    /// and nothing on a build without one (`PUSH_PHASE` of zero, announce and pull), where only
    /// the aggregate we publish is pushed and received chunks are announced.
    fn pushed_on(chunks: Vec<(u8, bool)>) -> Vec<(u8, bool)> {
        if PUSH_PHASE.is_zero() {
            Vec::new()
        } else {
            chunks
        }
    }

    /// The time `REQUEST_DELAY` after we started to track `aggregate`, from which on its chunks
    /// are requested.
    fn after_request_delay(aggregate: &Aggregate) -> Instant {
        aggregate.tracked_since + REQUEST_DELAY
    }

    #[test]
    fn encoded_messages_decode() {
        let aggregate = test_aggregate(7, &[0, 1], 0);
        let metadata = metadata(&[3], &[5]);
        for with_header in [true, false] {
            let piece = aggregate.piece(3, with_header);
            let encoded = encode_piece(
                with_header.then_some(&*aggregate.signed_header),
                &aggregate.chunks[3],
            )
            .unwrap();

            let message = Message::try_from(ObjectPieces {
                object_id: Bytes::from(aggregate.id.to_ssz()),
                metadata: Some(wire_metadata(&metadata).to_ssz().into()),
                pieces: Some(encoded.into()),
            })
            .unwrap();
            assert_eq!(message.id, aggregate.id);
            assert_eq!(message.metadata.unwrap(), metadata);
            assert_eq!(message.piece.unwrap(), piece);
        }
    }

    #[test]
    fn malformed_messages_dont_decode() {
        let aggregate = test_aggregate(7, &[0], 0);
        let object_id = Bytes::from(aggregate.id.to_ssz());
        let decode = |object_id: &Bytes, metadata: Option<Vec<u8>>, pieces: Option<Vec<u8>>| {
            Message::try_from(ObjectPieces {
                object_id: object_id.clone(),
                metadata: metadata.map(Bytes::from),
                pieces: pieces.map(Bytes::from),
            })
            .map(|_| ())
        };
        assert!(decode(&object_id, None, None).is_ok());

        // An object ID that is no `AggregateId`.
        assert!(matches!(
            decode(&object_id.slice(..32), None, None),
            Err(Error::InvalidObjectIdSize)
        ));
        // Metadata of the wrong length.
        assert!(matches!(
            decode(&object_id, Some(vec![0; 15]), None),
            Err(Error::SszDecode(_))
        ));
        // A piece that claims to decompress to more than the largest valid piece. The length is
        // checked before anything is decompressed.
        let too_long = snap::raw::Encoder::new()
            .compress_vec(&vec![0; AggregatePiece::max_ssz_len() + 1])
            .unwrap();
        assert!(matches!(
            decode(&object_id, None, Some(too_long)),
            Err(Error::DecompressedTooLarge(_))
        ));
        // A piece that is longer than snappy compresses its claimed length to.
        let mut padded = snap::raw::Encoder::new().compress_vec(&[1, 2, 3]).unwrap();
        padded.extend_from_slice(&[0; 1_000]);
        assert!(matches!(
            decode(&object_id, None, Some(padded)),
            Err(Error::CompressedTooLarge(_))
        ));
        // A piece whose header is longer than the largest valid header, though the piece fits
        // the largest piece, as its chunk is short. Its aggregation bits are past their bound
        // too, and the bound refuses them as the piece decodes, before the header's length is
        // looked at.
        let mut oversized = (*aggregate.signed_header).clone();
        oversized.message.aggregate.aggregation_bits =
            ProgressiveBitlist::with_length(100_000).into();
        assert!(oversized.to_ssz().len() > max_signed_aggregate_header_size());
        let piece = encode_piece(Some(&oversized), &aggregate.chunks[0]).unwrap();
        assert!(snap::raw::decompress_len(&piece).unwrap() <= AggregatePiece::max_ssz_len());
        assert!(matches!(
            decode(&object_id, None, Some(piece)),
            Err(Error::SszDecode(_))
        ));
        // A piece that is no snappy, and one that is no `AggregatePiece`.
        assert!(decode(&object_id, None, Some(vec![0xff; 10])).is_err());
        let garbage = snap::raw::Encoder::new().compress_vec(&[1, 2, 3]).unwrap();
        assert!(matches!(
            decode(&object_id, None, Some(garbage)),
            Err(Error::SszDecode(_))
        ));
    }

    #[test]
    fn events_of_a_newer_connection_replace_the_peer() {
        let mut peers = TopicPeers::new();
        let peer_id = PeerId::random();

        // Both subscriptions are established on a connection.
        let (old_sender, old_receiver) = async_channel::unbounded::<ObjectPieces>();
        peer_on_connection(&mut peers, peer_id, connection(1))
            .unwrap()
            .subscribed = true;
        peer_on_connection(&mut peers, peer_id, connection(1))
            .unwrap()
            .sender = Some(old_sender);
        assert!(peers[&peer_id].sender().is_some());

        // The peer subscribes on a newer connection, which starts over and ends the subscription
        // on the previous one.
        let (new_sender, _new_receiver) = async_channel::unbounded::<ObjectPieces>();
        peer_on_connection(&mut peers, peer_id, connection(2))
            .unwrap()
            .sender = Some(new_sender);
        assert!(old_receiver.is_closed());
        assert_eq!(peers[&peer_id].connection_id, connection(2));
        assert!(!peers[&peer_id].subscribed);
        assert!(peers[&peer_id].sender().is_none());

        // The events of the previous connection are stale. Its `Closed` in particular, which can
        // be delivered late, does not remove the peer.
        assert!(peer_on_connection(&mut peers, peer_id, connection(1)).is_none());
        remove_peer_on_connection(&mut peers, peer_id, connection(1));
        assert_eq!(peers[&peer_id].connection_id, connection(2));

        // The `Closed` of the newest connection does.
        remove_peer_on_connection(&mut peers, peer_id, connection(2));
        assert!(peers.is_empty());
    }

    #[test]
    fn peers_are_kept_while_a_subscription_is_alive() {
        let (sender, receiver) = async_channel::unbounded::<ObjectPieces>();
        let mut peer = Peer {
            sender: Some(sender),
            ..Peer::new(connection(1))
        };
        // The peer is subscribed to us, and we may still subscribe to it.
        assert!(peer.keep());
        assert!(peer.sender().is_none());

        // Its subscription ended, and we never subscribed.
        drop(receiver);
        assert!(!peer.keep());

        // We are subscribed to the peer, and it may subscribe to us again.
        peer.subscribed = true;
        assert!(peer.keep());
        assert!(peer.sender().is_none());
    }

    /// A chunk set's bit `i` is the SSZ bitvector's bit `i`, both ways, so
    /// metadata means the same chunks on the wire as in the service.
    #[test]
    fn chunk_sets_and_bitvectors_name_the_same_chunks() {
        let indices = [0, 1, 9, 31, 32, 63];
        let set = bitmap(&indices);
        let wire = ProofChunkBitmap::from(set);
        for index in 0..TOTAL_PROOF_CHUNKS {
            assert_eq!(wire.get(index), Some(indices.contains(&index)), "{index}");
        }
        assert_eq!(ChunkSet::from(&wire), set);
        // Bit 9 is the second byte's second bit on the wire.
        assert_eq!(wire.as_bytes()[1], 0b10);
        assert_eq!(set.get(TOTAL_PROOF_CHUNKS), None);
        assert!(set.clone().set(TOTAL_PROOF_CHUNKS, true).is_err());
    }

    #[test]
    fn a_peer_is_dropped_once_its_penalties_add_up_and_forgiven_as_they_decay() {
        let mut penalties = PeerPenalties::default();
        let peer = PeerId::random();
        let start = Instant::now();
        for _ in 0..4 {
            assert!(!penalties.add(peer, Penalty::LowTolerance, start));
        }
        assert!(penalties.add(peer, Penalty::LowTolerance, start));

        // Nine mid-tolerance penalties are not enough; the score was forgotten
        // with the disconnect, so this starts over.
        for _ in 0..9 {
            assert!(!penalties.add(peer, Penalty::MidTolerance, start));
        }
        // An hour later most of it has decayed.
        let later = start + Duration::from_secs(3600);
        assert!(!penalties.add(peer, Penalty::MidTolerance, later));
    }

    #[test]
    fn aggregates_are_tracked_until_the_first_block_that_can_include_them() {
        let slot_duration = Duration::from_secs(12);
        let disparity = Duration::from_millis(500);
        let tracked_at = |time: Duration| tracked_slots(time, slot_duration, disparity).unwrap();
        let start_of = |slot: u64| slot_duration * slot as u32;

        // During its own slot and the two after it, as a block includes attestations from at
        // least two slots before it.
        for slot in [10, 11, 12] {
            assert!(tracked_at(start_of(slot)).contains(&10));
        }
        // Until the clock disparity after the end of that slot.
        assert!(tracked_at(start_of(13) + disparity - Duration::from_millis(1)).contains(&10));
        assert!(!tracked_at(start_of(13) + disparity).contains(&10));
        // Not from a future slot, but for the clock disparity.
        assert!(!tracked_at(start_of(10) - disparity - Duration::from_millis(1)).contains(&10));
        assert!(tracked_at(start_of(10) - disparity).contains(&10));
        // Nothing before genesis.
        assert!(tracked_slots(Duration::ZERO, slot_duration, disparity).is_none());

        // The service cleans up as the window moves on.
        assert_eq!(
            time_to_next_tracking_window(start_of(13), slot_duration, disparity),
            disparity
        );
    }

    #[test]
    fn the_header_matches_the_id_it_is_sent_under() {
        let aggregate = test_aggregate(7, &[0], 0);
        assert!(header_matches_id(&aggregate.signed_header, &aggregate.id));
        for id in [
            AggregateId {
                slot: SLOT + 1,
                ..aggregate.id
            },
            AggregateId {
                aggregator_index: 8,
                ..aggregate.id
            },
            AggregateId {
                header_root: Root::repeat_byte(1),
                ..aggregate.id
            },
        ] {
            assert!(!header_matches_id(&aggregate.signed_header, &id));
        }
    }

    #[test]
    fn an_aggregate_covers_the_ones_whose_attesters_it_includes() {
        let valid = test_aggregate(7, &[0, 1, 2], 0);
        // The same attesters count, as an identical aggregate would be ignored.
        for attesters in [&[0][..], &[1, 2], &[0, 1, 2]] {
            let other = test_aggregate(8, attesters, 1);
            assert!(covers(&valid.verified, &other.verified), "{attesters:?}");
        }
        for attesters in [&[3][..], &[0, 3], &[0, 1, 2, 3]] {
            let other = test_aggregate(8, attesters, 1);
            assert!(!covers(&valid.verified, &other.verified), "{attesters:?}");
        }
    }

    #[test]
    fn a_chunk_is_pushed_to_peers_that_are_not_known_to_have_it() {
        let test = test_aggregate(7, &[0], 0);
        let mut aggregate = test.tracked(&[3]);
        let mut peers = TopicPeers::new();
        // Peers need not have told us anything about the aggregate to be pushed to.
        let (_, silent_1) = add_peer(&mut peers);
        let (_, silent_2) = add_peer(&mut peers);
        let (holder, holder_receiver) = add_peer(&mut peers);
        announced(&mut aggregate, holder, &[3]);
        let (sender, sender_receiver) = add_peer(&mut peers);
        aggregate
            .peers
            .entry(sender)
            .or_default()
            .received_from
            .set(3, true)
            .unwrap();

        aggregate.push_chunk(3, &peers);

        // To `PUSH_PEERS` peers, with the header, as they are not known to hold it.
        assert_eq!(sent_chunks(&silent_1), vec![(3, true)]);
        assert_eq!(sent_chunks(&silent_2), vec![(3, true)]);
        // Not to the peer that announced it, nor to the one that sent it to us.
        assert!(sent(&holder_receiver).is_empty());
        assert!(sent(&sender_receiver).is_empty());

        // It was pushed to enough peers, so it is not pushed to another one.
        let (_, late_receiver) = add_peer(&mut peers);
        aggregate.push_chunk(3, &peers);
        assert!(sent(&late_receiver).is_empty());
    }

    #[test]
    fn the_header_is_sent_with_the_first_chunk_only() {
        let test = test_aggregate(7, &[0], 0);
        let mut aggregate = test.tracked(&[1, 2, 3]);
        let mut peers = TopicPeers::new();
        let (peer_id, receiver) = add_peer(&mut peers);
        let sender = peers[&peer_id].sender().unwrap();
        let have = aggregate.have();

        for index in [1, 2, 3] {
            assert!(aggregate.send_chunk(index, peer_id, sender, &have));
        }

        // The stream delivers in order, so the peer has the header before the later chunks.
        assert_eq!(
            sent_chunks(&receiver),
            vec![(1, true), (2, false), (3, false)]
        );
        assert!(aggregate.peers[&peer_id].knows_header);

        // A peer that is known to hold the header gets none: it announced a chunk, which it
        // verified against the header.
        let (announcer, announcer_receiver) = add_peer(&mut peers);
        announced(&mut aggregate, announcer, &[1]);
        let sender = peers[&announcer].sender().unwrap();
        assert!(aggregate.send_chunk(2, announcer, sender, &have));
        assert_eq!(sent_chunks(&announcer_receiver), vec![(2, false)]);

        // A peer that only requests, with an empty `have`, is not known to hold it.
        let (requester, requester_receiver) = add_peer(&mut peers);
        announced(&mut aggregate, requester, &[]);
        let sender = peers[&requester].sender().unwrap();
        assert!(aggregate.send_chunk(2, requester, sender, &have));
        assert_eq!(sent_chunks(&requester_receiver), vec![(2, true)]);
    }

    #[test]
    fn every_chunk_is_pushed_once_before_any_is_pushed_twice() {
        let test = test_aggregate(7, &[0], 0);
        let all = (0..TOTAL_PROOF_CHUNKS).collect::<Vec<_>>();
        let mut aggregate = test.tracked(&all);
        let mut peers = TopicPeers::new();
        let receivers = (0..4).map(|_| add_peer(&mut peers).1).collect::<Vec<_>>();

        aggregate.push_chunks(all.clone(), &peers);

        let pushed = receivers.iter().map(sent_chunks).collect::<Vec<_>>();
        // Every chunk was pushed to `PUSH_PEERS` peers, and never twice to the same one.
        let mut pushes = vec![0; TOTAL_PROOF_CHUNKS];
        for chunks in &pushed {
            let mut seen = std::collections::HashSet::new();
            for (index, _) in chunks {
                assert!(seen.insert(*index));
                pushes[*index as usize] += 1;
            }
            // No peer got more than its share.
            assert!(chunks.len() <= max_pushes_per_peer(4));
            // The header came with the first chunk each peer got.
            assert!(
                chunks
                    .iter()
                    .enumerate()
                    .all(|(position, (_, with_header))| { *with_header == (position == 0) })
            );
        }
        assert!(pushes.iter().all(|pushes| *pushes == PUSH_PEERS));
    }

    #[test]
    fn chunks_are_not_pushed_after_the_push_phase() {
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let (_, receiver) = add_peer(&mut peers);

        // A chunk a peer sent us long after the first one arrived is only announced.
        let mut aggregate = test.tracked(&[3]);
        aggregate.first_chunk_at = Instant::now().checked_sub(PUSH_PHASE);
        aggregate.push_chunk(3, &peers);
        assert!(sent(&receiver).is_empty());

        // The aggregate we publish received no chunk, and is pushed whenever.
        let mut aggregate = test.tracked(&[3]);
        aggregate.push_chunk(3, &peers);
        assert_eq!(sent_chunks(&receiver), vec![(3, true)]);
    }

    #[test]
    fn what_we_have_is_announced_once_it_changed() {
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let (_, receiver) = add_peer(&mut peers);

        // A node that holds no chunk has nothing to announce.
        let mut aggregate = test.tracked(&[]);
        aggregate.announce(&peers, Instant::now());
        assert!(sent(&receiver).is_empty());

        let mut aggregate = test.tracked(&[3]);
        aggregate.announce(&peers, Instant::now());
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 1);
        assert!(messages[0].piece.is_none());
        assert_eq!(messages[0].metadata, Some(metadata(&[3], &[])));

        // Not again while nothing changed.
        aggregate.announce(&peers, Instant::now());
        assert!(sent(&receiver).is_empty());

        aggregate.chunks[4] = Chunk::valid(test.chunks[4].clone());
        aggregate.announce(&peers, Instant::now());
        assert_eq!(sent(&receiver)[0].metadata, Some(metadata(&[3, 4], &[])));
    }

    /// A peer that told us it holds every chunk is announced nothing: it has nothing left to
    /// request, and nothing left to push. A peer that holds the chunks we hold and no more, or
    /// all but one, is still told, and so is one we merely sent every chunk to.
    #[test]
    fn a_peer_that_holds_every_chunk_is_announced_nothing() {
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let (complete, to_complete) = add_peer(&mut peers);
        let (same, to_same) = add_peer(&mut peers);
        let (all_but_one, to_all_but_one) = add_peer(&mut peers);
        let (sent_everything, to_sent_everything) = add_peer(&mut peers);
        // A peer that told us nothing yet.
        let (_, to_silent) = add_peer(&mut peers);
        let every: Vec<usize> = (0..TOTAL_PROOF_CHUNKS).collect();

        let mut aggregate = test.tracked(&[3]);
        announced(&mut aggregate, complete, &every);
        announced(&mut aggregate, same, &[3]);
        announced(&mut aggregate, all_but_one, &every[1..]);
        aggregate.peers.entry(sent_everything).or_default().sent_to = bitmap(&every);
        assert!(aggregate.peers[&complete].holds_every_chunk());
        for peer in [same, all_but_one, sent_everything] {
            assert!(!aggregate.peers[&peer].holds_every_chunk());
        }

        // Nothing is owed to the peer left out: the announcement is not kept pending for it.
        assert!(aggregate.announce(&peers, Instant::now()));
        assert!(sent(&to_complete).is_empty());
        for receiver in [&to_same, &to_all_but_one, &to_sent_everything, &to_silent] {
            let messages = sent(receiver);
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0].metadata, Some(metadata(&[3], &[])));
        }

        // Nor when what we have changes again, up to every chunk.
        for index in &every {
            aggregate.chunks[*index] = Chunk::valid(test.chunks[*index].clone());
        }
        aggregate.complete = true;
        assert!(aggregate.announce(&peers, Instant::now()));
        assert!(sent(&to_complete).is_empty());
        for receiver in [&to_same, &to_all_but_one, &to_sent_everything, &to_silent] {
            let messages = sent(receiver);
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0].metadata, Some(metadata(&every, &[])));
        }

        // A peer that completes later is left out from then on.
        let mut aggregate = test.tracked(&[3]);
        announced(&mut aggregate, complete, &every);
        announced(&mut aggregate, all_but_one, &every[1..]);
        aggregate.announce(&peers, Instant::now());
        assert_eq!(sent(&to_all_but_one).len(), 1);
        announced(&mut aggregate, all_but_one, &every);
        aggregate.chunks[4] = Chunk::valid(test.chunks[4].clone());
        assert!(aggregate.announce(&peers, Instant::now()));
        assert!(sent(&to_all_but_one).is_empty());

        // A request we make of such a peer still carries what we have.
        let sender = peers[&complete].sender().unwrap();
        let have = aggregate.have();
        let request = bitmap(&[5]);
        assert!(
            aggregate
                .send(complete, sender, &have, Some(&request), None, "request")
                .is_some()
        );
        assert_eq!(
            sent(&to_complete)[0].metadata,
            Some(metadata(&[3, 4], &[5]))
        );
    }

    /// The bytes queued for peers are counted by what the message is for, each message with its
    /// object ID. Other tests send too, so the counters are only known to have grown by at
    /// least what this one sent.
    #[test]
    fn sent_bytes_are_counted_by_kind_with_the_object_id() {
        let sent_by_kind = |kind: &str| {
            metrics::AGGREGATE_DISSEMINATION_MESSAGE_BYTES_SENT
                .with_label_values(&[kind])
                .get()
        };
        let message_bytes = |receiver: &async_channel::Receiver<ObjectPieces>| {
            let message = receiver.try_recv().unwrap();
            let parts = [message.metadata, message.pieces];
            let bytes: usize = parts.iter().flatten().map(Bytes::len).sum();
            (message.object_id.len(), bytes as u64)
        };
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let (peer_id, receiver) = add_peer(&mut peers);
        let sender = peers[&peer_id].sender().unwrap();
        let mut aggregate = test.tracked(&[3]);
        let have = aggregate.have();
        let id_bytes = test.id.to_ssz().len();

        // An announcement is the object ID and our metadata, and the ID is most of it.
        let before = sent_by_kind("announcement");
        assert!(aggregate.announce(&peers, Instant::now()));
        let (object_id_bytes, bytes) = message_bytes(&receiver);
        assert_eq!(object_id_bytes, id_bytes);
        assert!(bytes < id_bytes as u64);
        assert!(sent_by_kind("announcement") >= before + bytes + id_bytes as u64);

        let before = sent_by_kind("request");
        let request = bitmap(&[5]);
        assert!(
            aggregate
                .send(peer_id, sender, &have, Some(&request), None, "request")
                .is_some()
        );
        let (_, bytes) = message_bytes(&receiver);
        assert!(sent_by_kind("request") >= before + bytes + id_bytes as u64);

        let before = sent_by_kind("chunk");
        assert!(aggregate.send_chunk(3, peer_id, sender, &have));
        let (_, bytes) = message_bytes(&receiver);
        assert!(sent_by_kind("chunk") >= before + bytes + id_bytes as u64);
    }

    /// News that could not be queued for a peer, as its send queue was full, is still owed to
    /// it: the caller keeps the announcement pending, and the next one tells the peer.
    #[test]
    fn announcements_are_made_again_if_a_send_queue_is_full() {
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let (sender, receiver) = async_channel::bounded(1);
        peers.insert(
            PeerId::random(),
            Peer {
                sender: Some(sender.clone()),
                subscribed: true,
                ..Peer::new(connection(0))
            },
        );
        // Something else fills the queue of the peer.
        let filler = ObjectPieces {
            object_id: Bytes::from(test.id.to_ssz()),
            metadata: None,
            pieces: None,
        };
        sender.try_send(filler).unwrap();

        let mut aggregate = test.tracked(&[3]);
        assert!(!aggregate.announce(&peers, Instant::now()));
        assert_eq!(sent(&receiver).len(), 1, "only what filled the queue");

        // The queue has room again.
        assert!(aggregate.announce(&peers, Instant::now()));
        assert_eq!(sent(&receiver)[0].metadata, Some(metadata(&[3], &[])));
        // And the peer is not told twice.
        assert!(aggregate.announce(&peers, Instant::now()));
        assert!(sent(&receiver).is_empty());
    }

    /// That we have every chunk is announced right away, once. Were it due for as long as the
    /// aggregate is complete, an announcement a full queue keeps pending would be due at every
    /// turn of the service.
    #[test]
    fn a_complete_aggregate_is_announced_right_away_once() {
        let test = test_aggregate(7, &[0], 0);
        let peers = TopicPeers::new();
        let mut aggregate = test.tracked(&[3]);
        let now = Instant::now();
        aggregate.announce(&peers, now);
        assert!(
            !aggregate.announcement_due(now),
            "the interval has not passed"
        );

        aggregate.complete = true;
        assert!(aggregate.announcement_due(now));
        aggregate.announce(&peers, now);
        assert!(!aggregate.announcement_due(now));
        assert!(aggregate.announcement_due(now + ANNOUNCE_INTERVAL));
    }

    /// A round of announcements tells `ANNOUNCE_PEERS` peers in a row, the next round the ones
    /// after them, and so on, until every peer was told, in `ceil(P / ANNOUNCE_PEERS)` rounds.
    /// The rounds then stop, and no peer is told twice.
    #[test]
    fn each_round_announces_to_the_next_announce_peers_peers() {
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let count = 2 * ANNOUNCE_PEERS + 2;
        let ring = add_peers(&mut peers, count);
        let mut aggregate = test.tracked(&[0]);
        let have = aggregate.have();
        let now = Instant::now();

        assert!(!aggregate.announce(&peers, now), "peers are left to tell");
        let first = told(&ring, &have);
        assert_eq!(first.len(), ANNOUNCE_PEERS);
        let start = start_of(&first, count);
        // The next round is made once the interval has passed.
        assert!(!aggregate.announcement_due(now));
        assert!(aggregate.announcement_due(now + ANNOUNCE_INTERVAL));

        let now = now + ANNOUNCE_INTERVAL;
        assert!(!aggregate.announce(&peers, now), "peers are left to tell");
        let second = in_turn(start + ANNOUNCE_PEERS, ANNOUNCE_PEERS, count);
        assert_eq!(told(&ring, &have), second);

        // The last round tells the two peers left, and the rounds stop.
        let now = now + ANNOUNCE_INTERVAL;
        assert!(aggregate.announce(&peers, now));
        let third = in_turn(start + 2 * ANNOUNCE_PEERS, 2, count);
        assert_eq!(told(&ring, &have), third);
        assert_eq!(count.div_ceil(ANNOUNCE_PEERS), 3);

        // Every peer was told once.
        let mut every = [first, second, third].concat();
        every.sort_unstable();
        assert_eq!(every, (0..count).collect::<Vec<_>>());
        assert!(aggregate.announce(&peers, now + ANNOUNCE_INTERVAL));
        assert!(told(&ring, &have).is_empty());
    }

    /// With as many peers as a round tells or fewer, one round tells them all, and the rounds
    /// stop at once rather than waking the service up again.
    #[test]
    fn a_round_that_tells_every_peer_stops_the_rounds() {
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let ring = add_peers(&mut peers, ANNOUNCE_PEERS);
        let mut aggregate = test.tracked(&[0]);
        let have = aggregate.have();

        assert!(aggregate.announce(&peers, Instant::now()));
        assert_eq!(told(&ring, &have), (0..ANNOUNCE_PEERS).collect::<Vec<_>>());
    }

    /// The turn does not start over when what we have changes: the peers not told yet are told
    /// before the ones told what we had are told what we have, so that no peer goes untold while
    /// chunks keep arriving.
    #[test]
    fn peers_not_told_yet_come_first_when_what_we_have_changes() {
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let count = 2 * ANNOUNCE_PEERS;
        let ring = add_peers(&mut peers, count);
        let mut aggregate = test.tracked(&[0]);
        let now = Instant::now();

        assert!(!aggregate.announce(&peers, now));
        let first = told(&ring, &bitmap(&[0]));
        let start = start_of(&first, count);

        // A chunk becomes valid before the next round.
        aggregate.chunks[1] = Chunk::valid(test.chunks[1].clone());
        let have = bitmap(&[0, 1]);
        assert!(!aggregate.announce(&peers, now + ANNOUNCE_INTERVAL));
        let second = in_turn(start + ANNOUNCE_PEERS, ANNOUNCE_PEERS, count);
        assert_eq!(told(&ring, &have), second);

        // The first ones are told the news in the round after.
        assert!(aggregate.announce(&peers, now + 2 * ANNOUNCE_INTERVAL));
        assert_eq!(told(&ring, &have), first);
    }

    /// Each aggregate's rounds start at a peer of their own, picked at random, so that the same
    /// peers are not told first of every aggregate.
    #[test]
    fn the_rounds_of_each_aggregate_start_at_a_random_peer() {
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let count = 2 * ANNOUNCE_PEERS;
        let ring = add_peers(&mut peers, count);
        let have = bitmap(&[0]);

        // All 32 starting at the same peer has a chance of 12^-31.
        let starts = (0..32)
            .map(|_| {
                let mut aggregate = test.tracked(&[0]);
                aggregate.announce(&peers, Instant::now());
                start_of(&told(&ring, &have), count)
            })
            .collect::<std::collections::HashSet<_>>();
        assert!(starts.len() > 1, "every aggregate started at the same peer");
    }

    /// A peer that leaves between two rounds, the one the turn is to go on after included, does
    /// not disturb the turn: the next round goes on with the peer after it.
    #[test]
    fn the_turn_goes_on_when_a_peer_leaves() {
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let count = 2 * ANNOUNCE_PEERS + 2;
        let ring = add_peers(&mut peers, count);
        let mut aggregate = test.tracked(&[0]);
        let have = aggregate.have();
        let now = Instant::now();

        assert!(!aggregate.announce(&peers, now));
        let start = start_of(&told(&ring, &have), count);
        let last_told = (start + ANNOUNCE_PEERS - 1) % count;
        assert_eq!(aggregate.announce_cursor, Some(ring[last_told].0));
        peers.remove(&ring[last_told].0);

        assert!(!aggregate.announce(&peers, now + ANNOUNCE_INTERVAL));
        let second = in_turn(start + ANNOUNCE_PEERS, ANNOUNCE_PEERS, count);
        assert_eq!(told(&ring, &have), second);
        assert!(aggregate.announce(&peers, now + 2 * ANNOUNCE_INTERVAL));
        let third = in_turn(start + 2 * ANNOUNCE_PEERS, 2, count);
        assert_eq!(told(&ring, &have), third);

        // With every peer gone, there is no one to tell. One that joins then is told.
        peers.clear();
        aggregate.chunks[1] = Chunk::valid(test.chunks[1].clone());
        assert!(aggregate.announce(&peers, now + 3 * ANNOUNCE_INTERVAL));
        let newcomer = add_peers(&mut peers, 1);
        assert!(aggregate.announce(&peers, now + 4 * ANNOUNCE_INTERVAL));
        assert_eq!(told(&newcomer, &aggregate.have()), vec![0]);
    }

    /// A peer whose send queue is full does not count toward `ANNOUNCE_PEERS`: the round goes on
    /// to the next peers, and the full one is told in a later round, once its queue has room.
    #[test]
    fn a_full_send_queue_does_not_use_up_a_round() {
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let count = ANNOUNCE_PEERS + 2;
        let ring = add_peers(&mut peers, count);
        // The first peer of the ring gets a queue of one message, which something else fills.
        // What it is sent is read off that queue rather than through `ring`.
        let (sender, receiver) = async_channel::bounded(1);
        let filler = ObjectPieces {
            object_id: Bytes::from(test.id.to_ssz()),
            metadata: None,
            pieces: None,
        };
        sender.try_send(filler).unwrap();
        let full = Peer {
            sender: Some(sender),
            subscribed: true,
            ..Peer::new(connection(0))
        };
        peers.insert(ring[0].0, full);
        let mut aggregate = test.tracked(&[0]);
        let have = aggregate.have();
        // The first round starts at the first peer of the ring.
        aggregate.announce_cursor = Some(ring[count - 1].0);
        let now = Instant::now();

        assert!(!aggregate.announce(&peers, now));
        assert_eq!(receiver.len(), 1, "only what filled the queue");
        assert_eq!(told(&ring, &have), in_turn(1, ANNOUNCE_PEERS, count));

        // The queue is still full when the turn comes back to it.
        assert!(!aggregate.announce(&peers, now + ANNOUNCE_INTERVAL));
        assert_eq!(receiver.len(), 1, "only what filled the queue");
        assert_eq!(told(&ring, &have), vec![count - 1]);

        // It has room again.
        receiver.try_recv().unwrap();
        assert!(aggregate.announce(&peers, now + 2 * ANNOUNCE_INTERVAL));
        assert_eq!(told(&[(ring[0].0, receiver)], &have), vec![0]);
        assert!(told(&ring, &have).is_empty());
    }

    /// A peer that holds every chunk is passed over by every round, without counting toward
    /// `ANNOUNCE_PEERS` or keeping the rounds going, and its omission is counted once for each
    /// `have`, not once for each round that passes it over.
    ///
    /// The counters are one per process, and other tests here count omissions too. So the test
    /// runs itself alone in a child process, where the counts are its own.
    #[test]
    fn a_peer_that_holds_every_chunk_does_not_count_toward_a_round() {
        const CHILD: &str = "ETHLAMBDA_WAGGLE_OMISSION_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let name = "beacon::waggle_aggregates::tests::\
                        a_peer_that_holds_every_chunk_does_not_count_toward_a_round";
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success(), "the test failed in its own process");
            return;
        }
        let omitted = || metrics::AGGREGATE_DISSEMINATION_ANNOUNCEMENTS_OMITTED.get();
        let sent_count = || metrics::AGGREGATE_DISSEMINATION_ANNOUNCEMENTS_SENT.get();
        let (omitted_before, sent_before) = (omitted(), sent_count());

        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let count = ANNOUNCE_PEERS + 4;
        let ring = add_peers(&mut peers, count);
        let mut aggregate = test.tracked(&[0]);
        // The first two peers of the ring hold every chunk, and the first round starts at them.
        let every = (0..TOTAL_PROOF_CHUNKS).collect::<Vec<_>>();
        for (peer_id, _) in &ring[..2] {
            announced(&mut aggregate, *peer_id, &every);
        }
        aggregate.announce_cursor = Some(ring[count - 1].0);
        let now = Instant::now();

        // The round passes them over, and tells as many peers after them as any round.
        let have = aggregate.have();
        assert!(!aggregate.announce(&peers, now));
        assert_eq!(told(&ring, &have), in_turn(2, ANNOUNCE_PEERS, count));
        assert_eq!(omitted() - omitted_before, 2);
        // The next one tells the rest, and nothing keeps the rounds going after it, though the
        // two were never told.
        assert!(aggregate.announce(&peers, now + ANNOUNCE_INTERVAL));
        assert_eq!(
            told(&ring, &have),
            in_turn(2 + ANNOUNCE_PEERS, count - 2 - ANNOUNCE_PEERS, count)
        );
        assert!(aggregate.announce(&peers, now + 2 * ANNOUNCE_INTERVAL));
        assert!(told(&ring, &have).is_empty());
        // Each omission was counted once, though every round passed over the two.
        assert_eq!(omitted() - omitted_before, 2);
        assert_eq!(sent_count() - sent_before, (count - 2) as u64);

        // What we have changes: each is omitted once more.
        aggregate.chunks[1] = Chunk::valid(test.chunks[1].clone());
        let have = aggregate.have();
        assert!(!aggregate.announce(&peers, now + 3 * ANNOUNCE_INTERVAL));
        assert!(aggregate.announce(&peers, now + 4 * ANNOUNCE_INTERVAL));
        let mut renewed = told(&ring, &have);
        renewed.sort_unstable();
        assert_eq!(renewed, (2..count).collect::<Vec<_>>());
        assert_eq!(omitted() - omitted_before, 4);
        assert_eq!(sent_count() - sent_before, 2 * (count - 2) as u64);
    }

    #[test]
    fn a_chunk_carries_our_metadata_if_it_is_news_to_the_peer() {
        let test = test_aggregate(7, &[0], 0);
        let mut aggregate = test.tracked(&[3, 4]);
        let mut peers = TopicPeers::new();
        let (peer_id, receiver) = add_peer(&mut peers);
        let sender = peers[&peer_id].sender().unwrap();
        let have = aggregate.have();

        assert!(aggregate.send_chunk(3, peer_id, sender, &have));
        assert!(aggregate.send_chunk(4, peer_id, sender, &have));
        let messages = sent(&receiver);
        assert_eq!(messages[0].metadata, Some(metadata(&[3, 4], &[])));
        assert!(messages[1].metadata.is_none());
    }

    #[test]
    fn missing_chunks_are_requested_from_the_peers_that_announced_them() {
        let test = test_aggregate(7, &[0], 0);
        let mut aggregate = test.tracked(&[0]);
        let mut peers = TopicPeers::new();
        let (has_1, has_1_receiver) = add_peer(&mut peers);
        announced(&mut aggregate, has_1, &[0, 1]);
        let (has_1_2, has_1_2_receiver) = add_peer(&mut peers);
        announced(&mut aggregate, has_1_2, &[1, 2]);
        let (_, silent_receiver) = add_peer(&mut peers);

        // Not within `REQUEST_DELAY` after we start to track the aggregate, on a build with one.
        if !REQUEST_DELAY.is_zero() {
            aggregate.request_missing_chunks(&mut peers, aggregate.tracked_since, &host());
            assert!(sent(&has_1_receiver).is_empty());
        }

        let now = after_request_delay(&aggregate);
        aggregate.request_missing_chunks(&mut peers, now, &host());
        // The chunk that the fewest peers announced first, and one request per peer at a time.
        assert_eq!(requested_chunks(&has_1_2_receiver), vec![2]);
        assert_eq!(requested_chunks(&has_1_receiver), vec![1]);
        assert!(sent(&silent_receiver).is_empty());

        // Nothing more while the requests are outstanding.
        aggregate.request_missing_chunks(&mut peers, now, &host());
        assert!(sent(&has_1_receiver).is_empty());
        assert!(sent(&has_1_2_receiver).is_empty());

        // A chunk that was not received in time is requested from another peer that announced
        // it.
        aggregate.chunks[2] = Chunk::valid(test.chunks[2].clone());
        let timed_out = aggregate.next_request_at().expect("a pending request");
        aggregate.request_missing_chunks(&mut peers, timed_out, &host());
        assert_eq!(requested_chunks(&has_1_2_receiver), vec![1]);
        assert!(sent(&has_1_receiver).is_empty());
    }

    #[test]
    fn a_request_tells_the_peer_what_we_have() {
        let test = test_aggregate(7, &[0], 0);
        let mut aggregate = test.tracked(&[0]);
        let mut peers = TopicPeers::new();
        let (peer_id, receiver) = add_peer(&mut peers);
        announced(&mut aggregate, peer_id, &[1]);

        let now = after_request_delay(&aggregate);
        aggregate.request_missing_chunks(&mut peers, now, &host());
        assert_eq!(sent(&receiver)[0].metadata, Some(metadata(&[0], &[1])));
        // So what we have is not announced to the peer again.
        aggregate.announce(&peers, Instant::now());
        assert!(sent(&receiver).is_empty());
    }

    #[test]
    fn chunks_are_requested_from_every_peer_while_we_hold_no_header() {
        let test = test_aggregate(7, &[0], 0);
        let mut aggregate = Aggregate::new(test.id);
        let mut peers = TopicPeers::new();
        let receivers = (0..3)
            .map(|_| {
                let (peer_id, receiver) = add_peer(&mut peers);
                announced(&mut aggregate, peer_id, &[0, 1, 2, 3]);
                receiver
            })
            .collect::<Vec<_>>();

        let now = after_request_delay(&aggregate);
        aggregate.request_missing_chunks(&mut peers, now, &host());
        aggregate.request_missing_chunks(&mut peers, now, &host());

        // Every peer is asked for a chunk of its own, as once we hold the header: were a single
        // one asked, and its answer lost, nothing would arrive for a whole timeout. Each request
        // has an empty `have`, so the peer knows to send the header along.
        let requests = receivers
            .iter()
            .flat_map(sent)
            .filter_map(|message| message.metadata)
            .collect::<Vec<_>>();
        assert_eq!(requests.len(), 3);
        let mut requested = vec![];
        for request in &requests {
            assert!(request.have.is_zero());
            let chunks = indices(&request.request);
            assert_eq!(chunks.len(), MAX_REQUESTS_PER_PEER);
            requested.extend(chunks);
        }
        requested.sort_unstable();
        requested.dedup();
        assert_eq!(requested.len(), 3, "no chunk is requested twice");

        // No chunks are requested while a header is being checked: the ones that wait for it may
        // be all we lack.
        let mut aggregate = Aggregate::new(test.id);
        aggregate.header = HeaderState::Verifying {
            from: PeerId::random(),
            since: Instant::now(),
            signed_header: test.signed_header.clone(),
            pending: vec![],
        };
        for peer_id in peers.keys() {
            announced(&mut aggregate, *peer_id, &[0, 1, 2, 3]);
        }
        let now = after_request_delay(&aggregate);
        aggregate.request_missing_chunks(&mut peers, now, &host());
        assert!(receivers.iter().all(|receiver| sent(receiver).is_empty()));
        assert!(aggregate.next_request_at().is_none());
        // The service wakes up to give up on the header if it is not checked in time.
        assert!(aggregate.next_wake(now).is_some());
    }

    #[test]
    fn chunks_of_aggregates_of_no_use_are_not_requested() {
        let test = test_aggregate(7, &[0], 0);
        let mut peers = TopicPeers::new();
        let (peer_id, receiver) = add_peer(&mut peers);

        for make_useless in [
            (|aggregate| aggregate.invalid = true) as fn(&mut Aggregate),
            |aggregate| aggregate.covered = true,
            |aggregate| aggregate.complete = true,
        ] {
            let mut aggregate = test.tracked(&[0]);
            announced(&mut aggregate, peer_id, &[1]);
            make_useless(&mut aggregate);
            let now = after_request_delay(&aggregate);
            aggregate.request_missing_chunks(&mut peers, now, &host());
            assert!(sent(&receiver).is_empty());
            assert!(aggregate.next_request_at().is_none());
        }

        // An invalid aggregate is not pushed nor announced either.
        let mut aggregate = test.tracked(&[0]);
        aggregate.invalid = true;
        aggregate.push_chunk(0, &peers);
        aggregate.announce(&peers, Instant::now());
        assert!(sent(&receiver).is_empty());
    }

    /// A peer that left a request of one aggregate unanswered is asked after the peers that
    /// left none, for the chunks of every other aggregate too.
    #[test]
    fn a_peer_that_left_a_request_unanswered_is_asked_last_across_aggregates() {
        let mut peers = TopicPeers::new();
        let (slow, slow_receiver) = add_peer(&mut peers);
        let (fresh, fresh_receiver) = add_peer(&mut peers);

        // The slow peer is asked for a chunk of one aggregate, and does not send it in time.
        let first = test_aggregate(7, &[0], 0);
        let mut aggregate = first.tracked(&[0]);
        announced(&mut aggregate, slow, &[1]);
        let now = after_request_delay(&aggregate);
        aggregate.request_missing_chunks(&mut peers, now, &host());
        assert_eq!(requested_chunks(&slow_receiver), vec![1]);
        let timed_out = aggregate.next_request_at().expect("a pending request");
        aggregate.request_missing_chunks(&mut peers, timed_out, &host());
        assert_eq!(peers[&slow].unanswered_requests, 1);
        assert_eq!(peers[&fresh].unanswered_requests, 0);
        // It is asked again, as no other peer has the chunk.
        assert_eq!(requested_chunks(&slow_receiver), vec![1]);

        // Both have the one chunk we lack of other aggregates. The peer that left no request
        // unanswered is asked every time, where a tie would be broken randomly.
        let all_but_one = (0..TOTAL_PROOF_CHUNKS)
            .filter(|index| *index != 5)
            .collect::<Vec<_>>();
        for seed in 1..=16 {
            let other = test_aggregate(8, &[0], seed);
            let mut aggregate = other.tracked(&all_but_one);
            announced(&mut aggregate, slow, &[5]);
            announced(&mut aggregate, fresh, &[5]);
            let now = after_request_delay(&aggregate);
            aggregate.request_missing_chunks(&mut peers, now, &host());
            assert_eq!(requested_chunks(&fresh_receiver), vec![5]);
            assert!(sent(&slow_receiver).is_empty());
        }
    }

    /// A request that timed out counts against its peer once, however many times its chunk is
    /// found waiting to be requested again, and nothing is due for it: only a retry of a request
    /// that could not be queued, and once no peer can be asked, nothing at all.
    #[test]
    fn a_timed_out_request_counts_against_its_peer_once() {
        let test = test_aggregate(7, &[0], 0);
        let mut aggregate = test.tracked(&[0]);
        let mut peers = TopicPeers::new();
        // A peer whose send queue holds one message, which is never taken off.
        let (sender, receiver) = async_channel::bounded(1);
        let slow = PeerId::random();
        let peer = Peer {
            sender: Some(sender),
            subscribed: true,
            ..Peer::new(connection(0))
        };
        peers.insert(slow, peer);
        announced(&mut aggregate, slow, &[1]);
        let requested_from = |aggregate: &Aggregate| match aggregate.chunks[1] {
            Chunk::Unknown { requested } => requested,
            Chunk::Valid { .. } => panic!("the chunk is missing"),
        };

        let now = after_request_delay(&aggregate);
        aggregate.request_missing_chunks(&mut peers, now, &host());
        assert_eq!(receiver.len(), 1);
        let timed_out = aggregate.next_request_at().expect("a pending request");
        assert_eq!(
            requested_from(&aggregate),
            ChunkRequest::Pending {
                peer_id: slow,
                deadline: timed_out
            }
        );

        // The request times out, and the peer's queue is still full: the chunk can't be
        // requested again, however often that is tried.
        for later in [timed_out, timed_out + REQUEST_RETRY_DELAY] {
            aggregate.request_missing_chunks(&mut peers, later, &host());
            assert_eq!(peers[&slow].unanswered_requests, 1);
            assert_eq!(
                requested_from(&aggregate),
                ChunkRequest::TimedOut { peer_id: slow }
            );
            assert_eq!(
                aggregate.next_request_at(),
                Some(later + REQUEST_RETRY_DELAY)
            );
        }

        // With no peer left to ask, nothing is due.
        peers.remove(&slow);
        let later = timed_out + 2 * REQUEST_RETRY_DELAY;
        aggregate.request_missing_chunks(&mut peers, later, &host());
        assert_eq!(aggregate.next_request_at(), None);
        assert_eq!(receiver.len(), 1, "nothing more was queued");
    }

    /// The slot duration and clock disparity of the rigs' clocks.
    const SLOT_DURATION: Duration = Duration::from_secs(12);
    const DISPARITY: Duration = Duration::from_millis(500);
    /// The fork digest of the rigs' topic, and of every slot.
    const FORK_DIGEST: ForkDigest = [1, 2, 3, 4];

    /// What the service did through its host, and the clock it reads.
    #[derive(Default)]
    struct MockState {
        /// The time since genesis.
        now: Duration,
        /// The checks the service asked for, as `"header"` or `"aggregate"`.
        work: Vec<&'static str>,
        /// The peers the service reported, with the reasons.
        reports: Vec<(PeerId, &'static str)>,
        /// What telemetry observed of the aggregates handed over for their check.
        deliveries: Vec<telemetry::Delivery>,
        /// The aggregates the node would ignore once complete, see
        /// `Host::is_aggregate_covered`.
        covered: Vec<AggregateId>,
        /// How many times the service asked whether an aggregate is covered.
        coverage_asks: usize,
        /// How long the host takes to answer whether an aggregate is covered.
        coverage_delay: Duration,
        /// What the host answers about every aggregator, rather than by its list of them.
        eligibility: Option<Eligibility>,
        /// Whether the host can't read who aggregates: it answers `Pending` to a message that
        /// just arrived, and `Unknown` to a replayed one.
        unreadable: bool,
    }

    /// A [`Host`] whose clock the test sets and that only records what the
    /// service asks of it.
    #[derive(Clone)]
    struct MockHost {
        state: Arc<Mutex<MockState>>,
        aggregators: Vec<ValidatorIndex>,
        aggregators_read: Arc<Notify>,
    }

    impl Host for MockHost {
        fn fork_digest_at(&self, _slot: Slot) -> ForkDigest {
            FORK_DIGEST
        }

        fn is_eligible_aggregator(
            &self,
            _slot: Slot,
            aggregator_index: ValidatorIndex,
            replayed: bool,
        ) -> Eligibility {
            let state = self.state.lock().unwrap();
            if state.unreadable {
                return if replayed {
                    Eligibility::Unknown
                } else {
                    Eligibility::Pending
                };
            }
            let listed = if self.aggregators.contains(&aggregator_index) {
                Eligibility::Eligible
            } else {
                Eligibility::Ineligible
            };
            state.eligibility.unwrap_or(listed)
        }

        fn aggregators_read(&self) -> Arc<Notify> {
            self.aggregators_read.clone()
        }

        fn tracked_slots(&self) -> Option<RangeInclusive<Slot>> {
            let now = self.state.lock().unwrap().now;
            tracked_slots(now, SLOT_DURATION, DISPARITY)
        }

        fn time_to_next_tracking_window(&self) -> Duration {
            let now = self.state.lock().unwrap().now;
            time_to_next_tracking_window(now, SLOT_DURATION, DISPARITY)
        }

        fn check_header(
            &self,
            _id: AggregateId,
            _peer_id: PeerId,
            _signed_header: Arc<SignedAggregateHeader>,
        ) -> Result<(), HostError> {
            self.state.lock().unwrap().work.push("header");
            Ok(())
        }

        fn check_aggregate(
            &self,
            _header: Arc<CheckedHeader>,
            _chunks: Vec<Arc<ProofChunk>>,
            _peer_id: PeerId,
            delivery: Option<telemetry::Delivery>,
        ) -> Result<(), HostError> {
            let mut state = self.state.lock().unwrap();
            state.work.push("aggregate");
            state.deliveries.extend(delivery);
            Ok(())
        }

        fn is_aggregate_covered(&self, header: &CheckedHeader) -> bool {
            let mut state = self.state.lock().unwrap();
            state.coverage_asks += 1;
            std::thread::sleep(state.coverage_delay);
            state.covered.contains(&id_of(header))
        }

        fn report_peer(&self, peer_id: PeerId, _penalty: Penalty, reason: &'static str) {
            self.state.lock().unwrap().reports.push((peer_id, reason));
        }
    }

    /// A host that covers no aggregate, for the tests of an `Aggregate` on its own.
    fn host() -> MockHost {
        MockHost {
            state: Arc::default(),
            aggregators: Vec::new(),
            aggregators_read: Arc::default(),
        }
    }

    /// A dissemination service to pass the messages of peers to. It is not
    /// run, so nothing arrives on its channels.
    struct Rig {
        service: AggregateDisseminationService<MockHost>,
        state: Arc<Mutex<MockState>>,
        /// A validator that is an aggregator at `SLOT`, and one that is not.
        aggregator: u64,
        no_aggregator: u64,
    }

    /// Returns a new service, at the start of `SLOT`, that tracks no
    /// aggregate.
    fn rig() -> Rig {
        let state = Arc::new(Mutex::new(MockState {
            now: SLOT_DURATION * SLOT as u32,
            ..Default::default()
        }));
        let (aggregator, no_aggregator) = (5, 6);
        let host = MockHost {
            state: state.clone(),
            aggregators: vec![aggregator, 7, 8],
            aggregators_read: Arc::default(),
        };
        let service = AggregateDisseminationService::new(
            FORK_DIGEST,
            mpsc::channel(1).1,
            async_channel::unbounded().1,
            oneshot::channel().1,
            host,
        );
        Rig {
            service,
            state,
            aggregator,
            no_aggregator,
        }
    }

    impl Rig {
        /// Makes the service track `test`, as it does from the first message about it, without
        /// a header.
        fn track(&mut self, test: &TestAggregate) {
            self.service
                .aggregates
                .insert(test.id, Aggregate::new(test.id));
        }

        /// Makes the service track `test` and hold its header, and the chunks at `valid`.
        fn hold(&mut self, test: &TestAggregate, valid: &[usize]) {
            self.service.aggregates.insert(test.id, test.tracked(valid));
            self.service.on_header_held(test.id);
        }

        fn aggregate(&mut self, test: &TestAggregate) -> &mut Aggregate {
            self.service.aggregates.get_mut(&test.id).unwrap()
        }

        fn tracks(&self, test: &TestAggregate) -> bool {
            self.service.aggregates.contains_key(&test.id)
        }

        /// Whether we hold the chunk at `index` of `test`.
        fn holds_chunk(&mut self, test: &TestAggregate, index: usize) -> bool {
            matches!(self.aggregate(test).chunks[index], Chunk::Valid { .. })
        }

        fn add_peer(&mut self) -> (PeerId, async_channel::Receiver<ObjectPieces>) {
            add_peer(&mut self.service.peers)
        }

        /// Passes a message of `peer_id` about `test` to the service.
        fn receive(
            &mut self,
            test: &TestAggregate,
            peer_id: PeerId,
            metadata: Option<Metadata>,
            piece: Option<AggregatePiece>,
        ) {
            let message = Message {
                id: test.id,
                metadata,
                piece,
            };
            self.service
                .handle_message(peer_id, connection(0), message)
                .unwrap();
        }

        /// Sets what the host answers about every aggregator, or that it answers by its list.
        fn set_eligibility(&mut self, eligibility: Option<Eligibility>) {
            self.state.lock().unwrap().eligibility = eligibility;
        }

        /// Returns the peers the service reported since the last call, with the reasons.
        fn reports(&mut self) -> Vec<(PeerId, &'static str)> {
            std::mem::take(&mut self.state.lock().unwrap().reports)
        }

        /// Returns the checks the service asked for since the last call.
        fn work(&mut self) -> Vec<&'static str> {
            std::mem::take(&mut self.state.lock().unwrap().work)
        }

        /// Sets the time since genesis.
        fn set_now(&mut self, now: Duration) {
            self.state.lock().unwrap().now = now;
        }

        /// Tells the service that the header of `test` that `peer_id` sent passed the checks.
        fn header_passes(&mut self, test: &TestAggregate, peer_id: PeerId) {
            self.service
                .on_header_verified(test.id, peer_id, Ok(test.verified.clone()));
        }
    }

    /// A peer that sends messages faster than the service handles them does not keep it from
    /// requesting chunks: what the service leaves until there is nothing to handle is done as
    /// well once it handled `MAX_HANDLED_IN_A_ROW` messages in a row.
    #[tokio::test]
    async fn chunks_are_requested_while_peers_keep_the_service_busy() {
        let mut rig = rig();
        let lacking = test_aggregate(7, &[0], 0);
        let held = test_aggregate(8, &[0], 1);
        rig.hold(&held, &[0]);
        let (peer_id, receiver) = rig.add_peer();
        // A peer announced a chunk of an aggregate we hold nothing of, long enough ago for it
        // to be requested.
        rig.receive(&lacking, peer_id, Some(metadata(&[1], &[])), None);
        let aggregate = rig.aggregate(&lacking);
        aggregate.tracked_since = aggregate.tracked_since.checked_sub(REQUEST_DELAY).unwrap();
        rig.service.requests_pending = true;
        let _ = sent(&receiver);

        // The service runs, with more messages waiting than it handles in a row. They are
        // about an aggregate of a slot that is not tracked, so they are ignored without a
        // penalty. With the last one, the peer requests a chunk we hold.
        let (topic_events_send, topic_events) = async_channel::unbounded();
        rig.service.topic_events = topic_events;
        let (_message_send, message_recv) = mpsc::channel(1);
        rig.service.message_recv = message_recv;
        let (unsubscribe_send, unsubscribe) = oneshot::channel();
        rig.service.unsubscribe = unsubscribe;
        let message = |id: &AggregateId, metadata: Metadata| TopicEvent::Pieces {
            peer_id,
            connection_id: connection(0),
            pieces: ObjectPieces {
                object_id: Bytes::from(id.to_ssz()),
                metadata: Some(Bytes::from(wire_metadata(&metadata).to_ssz())),
                pieces: None,
            },
        };
        let ignored_id = AggregateId {
            slot: SLOT + 10,
            ..lacking.id
        };
        for _ in 0..10 * MAX_HANDLED_IN_A_ROW {
            let ignored = message(&ignored_id, metadata(&[1], &[]));
            topic_events_send.try_send(ignored).unwrap();
        }
        let request = message(&held.id, metadata(&[], &[0]));
        topic_events_send.try_send(request).unwrap();

        let Rig { service, state, .. } = rig;
        let service = tokio::spawn(service.start());
        let handled = tokio::time::timeout(Duration::from_secs(30), async {
            while !(topic_events_send.is_empty() && receiver.len() >= 2) {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(handled.is_ok(), "the service handled every message");

        // The chunk was requested while messages were still waiting: before the last of them,
        // the request the service then served, was handled.
        let messages = sent(&receiver);
        let requested = messages.iter().position(|message| {
            let request = message.metadata.as_ref().map(|metadata| metadata.request);
            message.id == lacking.id && request.is_some_and(|request| indices(&request) == [1])
        });
        let served = messages.iter().position(|message| {
            let piece = message.piece.as_ref();
            message.id == held.id && piece.is_some_and(|piece| piece.chunk.index == 0)
        });
        assert!(
            requested.is_some(),
            "the chunk a peer announced is requested"
        );
        assert!(served.is_some(), "the request of the peer is served");
        assert!(requested < served, "requested before the last message");
        assert!(state.lock().unwrap().reports.is_empty());

        drop(unsubscribe_send);
        service.await.unwrap();
    }

    /// Our request of a chunk is settled by the chunk, once. The peer asked answering a moment
    /// before the request times out makes up for a request it left unanswered. An answer at the
    /// timeout or after, which no wake-up found timed out yet, makes up for nothing: it is one
    /// the peer left unanswered, and counts against it as the timeout would have. So does the
    /// chunk arriving from another peer past the timeout of the one asked. Neither is counted
    /// again later.
    #[tokio::test(start_paused = true)]
    async fn a_request_answered_late_counts_against_its_peer_once() {
        let millisecond = Duration::from_millis(1);
        for (arrival, from_the_peer_asked, expected) in [
            (Arrival::Before(millisecond), true, 0),
            (Arrival::After(Duration::ZERO), true, 2),
            (Arrival::After(millisecond), true, 2),
            (Arrival::Before(millisecond), false, 1),
            (Arrival::After(Duration::ZERO), false, 2),
        ] {
            let mut rig = rig();
            let test = test_aggregate(7, &[0], 0);
            rig.hold(&test, &[0]);
            let (asked, asked_receiver) = rig.add_peer();
            // A request the peer left unanswered before, which an answer in time makes up for.
            rig.service
                .peers
                .get_mut(&asked)
                .unwrap()
                .unanswered_requests = 1;
            rig.receive(&test, asked, Some(metadata(&[1], &[])), None);
            let _ = sent(&asked_receiver);
            request_after_the_delay(&mut rig, &test);
            assert_eq!(requested_chunks(&asked_receiver), vec![1]);
            let (other, _other_receiver) = rig.add_peer();

            let timeout = rig.aggregate(&test).request_timeout();
            let elapsed = match arrival {
                Arrival::Before(early) => timeout - early,
                Arrival::After(late) => timeout + late,
            };
            tokio::time::advance(elapsed).await;
            let sender = if from_the_peer_asked { asked } else { other };
            rig.receive(&test, sender, None, Some(test.piece(1, false)));
            assert!(rig.holds_chunk(&test, 1));
            let unanswered = |rig: &Rig| rig.service.peers[&asked].unanswered_requests;
            assert_eq!(
                unanswered(&rig),
                expected,
                "{arrival:?}, from the peer asked: {from_the_peer_asked}"
            );
            rig.service.request_missing_chunks();
            assert_eq!(unanswered(&rig), expected, "counted once");
            assert_eq!(rig.service.peers[&other].unanswered_requests, 0);
            assert!(rig.reports().is_empty());
        }
    }

    /// When a chunk arrives, relative to the timeout of our request of it.
    #[derive(Debug, Clone, Copy)]
    enum Arrival {
        Before(Duration),
        After(Duration),
    }

    /// A chunk that waited for the header it came with to be checked answers our request as of
    /// when it arrived, however long the check took: in time, or late if it was late already.
    #[tokio::test(start_paused = true)]
    async fn a_chunk_that_waited_for_its_header_answers_as_of_its_arrival() {
        let millisecond = Duration::from_millis(1);
        for (early, expected) in [(millisecond, 0), (Duration::ZERO, 2)] {
            let mut rig = rig();
            let test = test_aggregate(7, &[0], 0);
            rig.track(&test);
            let (asked, receiver) = rig.add_peer();
            // A request the peer left unanswered before, which an answer in time makes up for.
            rig.service
                .peers
                .get_mut(&asked)
                .unwrap()
                .unanswered_requests = 1;
            rig.receive(&test, asked, Some(metadata(&[1], &[])), None);
            let _ = sent(&receiver);
            request_after_the_delay(&mut rig, &test);
            assert_eq!(requested_chunks(&receiver), vec![1]);

            let timeout = rig.aggregate(&test).request_timeout();
            tokio::time::advance(timeout - early).await;
            rig.receive(&test, asked, None, Some(test.piece(1, true)));
            tokio::time::advance(timeout).await;
            rig.header_passes(&test, asked);
            assert!(rig.holds_chunk(&test, 1));
            assert_eq!(
                rig.service.peers[&asked].unanswered_requests, expected,
                "{early:?} before the timeout"
            );
        }
    }

    /// A request times out when it was to as it was sent. The first chunk we hold tells how long
    /// the chunks are, which gives the requests made from then on longer, but not the ones
    /// pending already: one whose answer arrives in between is late, and is made again when it
    /// was due to be.
    #[tokio::test(start_paused = true)]
    async fn an_accepted_chunk_does_not_extend_the_deadline_of_another_request() {
        let mut rig = rig();
        let test = test_aggregate(7, &[0], 0);
        rig.track(&test);
        // Each peer has a chunk of its own, which it is asked for.
        let (prompt, prompt_receiver) = rig.add_peer();
        let (slow, slow_receiver) = rig.add_peer();
        rig.receive(&test, prompt, Some(metadata(&[1], &[])), None);
        rig.receive(&test, slow, Some(metadata(&[2], &[])), None);
        let timeout = rig.aggregate(&test).request_timeout();
        request_after_the_delay(&mut rig, &test);
        let deadline = Instant::now() + timeout;
        assert_eq!(requested_chunks(&prompt_receiver), vec![1]);
        assert_eq!(requested_chunks(&slow_receiver), vec![2]);

        // The first answer brings the header, which passes its check just before the other
        // request times out.
        rig.receive(&test, prompt, None, Some(test.piece(1, true)));
        tokio::time::advance(timeout - Duration::from_millis(1)).await;
        rig.header_passes(&test, prompt);
        assert!(rig.holds_chunk(&test, 1));
        assert!(rig.aggregate(&test).request_timeout() > timeout);
        assert_eq!(rig.aggregate(&test).next_request_at(), Some(deadline));
        rig.service.request_missing_chunks();
        assert_eq!(rig.service.peers[&slow].unanswered_requests, 0);

        // At its deadline, it is late.
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(Instant::now() < deadline + (rig.aggregate(&test).request_timeout() - timeout));
        rig.receive(&test, slow, None, Some(test.piece(2, false)));
        assert!(rig.holds_chunk(&test, 2));
        assert_eq!(rig.service.peers[&slow].unanswered_requests, 1);
    }

    /// Each request has its whole timeout from when it was queued, however long the sweep over
    /// the aggregates before it took.
    #[tokio::test]
    async fn a_request_times_out_as_of_when_it_was_queued() {
        const SWEEP_DELAY: Duration = Duration::from_millis(20);

        let mut rig = rig();
        let (peer_id, _receiver) = rig.add_peer();
        let tests = [7, 8].map(|aggregator| test_aggregate(aggregator, &[0], 0));
        for test in &tests {
            rig.hold(test, &[0]);
            announced(rig.aggregate(test), peer_id, &[1]);
            let aggregate = rig.aggregate(test);
            aggregate.tracked_since = aggregate.tracked_since.checked_sub(REQUEST_DELAY).unwrap();
        }
        rig.state.lock().unwrap().coverage_delay = SWEEP_DELAY;

        let started = Instant::now();
        rig.service.request_missing_chunks();
        let ended = Instant::now();
        let timeout = rig.aggregate(&tests[0]).request_timeout();
        let mut queued = tests
            .iter()
            .map(|test| rig.aggregate(test).next_request_at().expect("requested") - timeout)
            .collect::<Vec<_>>();
        queued.sort();
        // The host is asked about each before its request is made.
        assert!(queued[0] >= started + SWEEP_DELAY);
        assert!(queued[1] >= queued[0] + SWEEP_DELAY);
        assert!(queued[1] <= ended);
    }

    /// A chunk requested from a peer again, after the request before it timed out, may arrive as
    /// the late answer to that one. So it makes up for nothing, however soon it arrives, also if
    /// another peer was asked in between. The peer's answer to the first request of another chunk
    /// does.
    #[tokio::test(start_paused = true)]
    async fn an_answer_that_may_be_to_an_earlier_request_makes_up_for_nothing() {
        for another_asked_between in [false, true] {
            let mut rig = rig();
            let test = test_aggregate(7, &[0], 0);
            rig.hold(&test, &[0]);
            let (peer_id, receiver) = rig.add_peer();
            rig.receive(&test, peer_id, Some(metadata(&[1], &[])), None);
            let _ = sent(&receiver);
            request_after_the_delay(&mut rig, &test);
            assert_eq!(requested_chunks(&receiver), vec![1]);
            let timeout = rig.aggregate(&test).request_timeout();

            if another_asked_between {
                // It is asked as the first request times out, does not answer, and leaves.
                let (other, other_receiver) = rig.add_peer();
                rig.receive(&test, other, Some(metadata(&[1], &[])), None);
                let _ = sent(&other_receiver);
                tokio::time::advance(timeout).await;
                rig.service.request_missing_chunks();
                assert_eq!(requested_chunks(&other_receiver), vec![1]);
                assert!(requested_chunks(&receiver).is_empty());
                rig.service.peers.remove(&other);
            }
            tokio::time::advance(timeout).await;
            rig.service.request_missing_chunks();
            assert_eq!(requested_chunks(&receiver), vec![1], "requested again");
            let unanswered = |rig: &Rig| rig.service.peers[&peer_id].unanswered_requests;
            assert_eq!(unanswered(&rig), 1);

            tokio::time::advance(Duration::from_millis(1)).await;
            rig.receive(&test, peer_id, None, Some(test.piece(1, false)));
            assert!(rig.holds_chunk(&test, 1));
            assert_eq!(unanswered(&rig), 1, "it may answer the first request");

            rig.receive(&test, peer_id, Some(metadata(&[1, 2], &[])), None);
            rig.service.request_missing_chunks();
            assert_eq!(requested_chunks(&receiver), vec![2]);
            rig.receive(&test, peer_id, None, Some(test.piece(2, false)));
            assert_eq!(unanswered(&rig), 0, "it answers the only request");
            assert!(rig.reports().is_empty());
        }
    }

    /// Nothing is requested while a header is being checked. Once it failed, and no other header
    /// is there to check, the chunks other peers announced before are requested from them: they
    /// told us already, and nothing else makes us ask.
    #[tokio::test(start_paused = true)]
    async fn a_failed_header_has_the_announced_chunks_requested_from_the_other_peers() {
        for rejection in [HeaderRejection::Invalid, HeaderRejection::Ignored] {
            let mut rig = rig();
            let test = test_aggregate(7, &[0], 0);
            rig.track(&test);
            let (sender, _sender_receiver) = rig.add_peer();
            let (other, other_receiver) = rig.add_peer();
            rig.receive(&test, sender, None, Some(test.piece(3, true)));
            rig.receive(&test, other, Some(metadata(&[7], &[])), None);
            tokio::time::advance(REQUEST_DELAY).await;
            // As the service does once there is nothing else to do.
            rig.service.request_and_announce();
            assert!(requested_chunks(&other_receiver).is_empty());
            assert!(!rig.service.requests_pending);

            rig.service
                .on_header_verified(test.id, sender, Err(rejection));
            assert!(rig.service.requests_pending, "{rejection:?}");
            rig.service.request_and_announce();
            assert_eq!(requested_chunks(&other_receiver), vec![7], "{rejection:?}");
        }
    }

    /// The first message about an aggregate is kept while the host reads who aggregates at its
    /// slot, as right after the head moved, rather than dropped: a peer announces what it has
    /// once. It is handled once the host knows, whatever it carries.
    #[tokio::test]
    async fn the_first_message_about_an_aggregate_waits_for_its_aggregators() {
        let mut rig = rig();
        let (announcer, announcer_receiver) = rig.add_peer();
        let (pusher, _pusher_receiver) = rig.add_peer();
        let announced = test_aggregate(7, &[0], 0);
        let pushed = test_aggregate(8, &[0], 1);
        rig.set_eligibility(Some(Eligibility::Pending));
        rig.receive(&announced, announcer, Some(metadata(&[1, 2], &[])), None);
        rig.receive(&pushed, pusher, None, Some(pushed.piece(3, true)));
        assert!(!rig.tracks(&announced) && !rig.tracks(&pushed));

        // Still being read, as when the head moved again: they go on waiting.
        rig.service.replay_deferred();
        assert!(!rig.tracks(&announced) && !rig.tracks(&pushed));
        assert!(rig.work().is_empty());

        rig.set_eligibility(None);
        rig.service.replay_deferred();
        assert!(rig.service.deferred.is_empty());
        assert!(rig.tracks(&announced) && rig.tracks(&pushed));
        assert_eq!(rig.work(), vec!["header"], "the pushed chunk's");
        request_after_the_delay(&mut rig, &announced);
        assert_eq!(requested_chunks(&announcer_receiver).len(), 1);
        assert!(rig.reports().is_empty());

        // What turns out not to be trackable is dropped then, and not kept any longer.
        for (index, eligibility) in [Eligibility::Ineligible, Eligibility::Unknown]
            .into_iter()
            .enumerate()
        {
            let test = test_aggregate(5, &[0], 10 + index as u8);
            rig.set_eligibility(Some(Eligibility::Pending));
            rig.receive(&test, announcer, Some(metadata(&[1], &[])), None);
            assert_eq!(rig.service.deferred.len(), 1);
            rig.set_eligibility(Some(eligibility));
            rig.service.replay_deferred();
            assert!(rig.service.deferred.is_empty() && !rig.tracks(&test));
        }
        assert!(rig.reports().is_empty());
    }

    /// A message that arrives after the host failed to read who aggregates waits as well, and is
    /// handled if the host can tell by the time the retry ended. If that failed too, it is
    /// dropped rather than deferred over and over.
    #[tokio::test]
    async fn a_message_waits_for_one_read_that_may_fail() {
        let mut rig = rig();
        let (announcer, _receiver) = rig.add_peer();
        let dropped = test_aggregate(7, &[0], 0);
        rig.state.lock().unwrap().unreadable = true;
        rig.receive(&dropped, announcer, Some(metadata(&[1], &[])), None);
        assert_eq!(rig.service.deferred.len(), 1);
        rig.service.replay_deferred();
        assert!(rig.service.deferred.is_empty() && !rig.tracks(&dropped));

        // The failed read is not held against what arrives afterwards.
        let fresh = test_aggregate(8, &[0], 1);
        rig.receive(&fresh, announcer, Some(metadata(&[1], &[])), None);
        assert_eq!(rig.service.deferred.len(), 1);
        rig.state.lock().unwrap().unreadable = false;
        rig.service.replay_deferred();
        assert!(rig.service.deferred.is_empty() && rig.tracks(&fresh));
        assert!(rig.reports().is_empty());
    }

    /// What a peer says about an aggregate is handled in the order it said it, also when the host
    /// knows the aggregators by its later messages: an older `have` handled after a newer one
    /// would look like chunks the peer lost, and a second aggregate of the slot and aggregator
    /// like its first.
    #[tokio::test]
    async fn a_message_waits_behind_a_deferred_one_of_its_peer() {
        let mut rig = rig();
        let (peer_id, _receiver) = rig.add_peer();
        let (other, _other_receiver) = rig.add_peer();
        let test = test_aggregate(7, &[0], 0);
        let second = test_aggregate(7, &[0], 1);
        rig.set_eligibility(Some(Eligibility::Pending));
        rig.receive(&test, peer_id, Some(metadata(&[1], &[])), None);

        // Known by now, though the deferred message was not handled yet.
        rig.set_eligibility(None);
        rig.receive(&test, other, Some(metadata(&[4], &[])), None);
        assert!(rig.tracks(&test), "another peer's message does not wait");
        rig.receive(&test, peer_id, Some(metadata(&[1, 2], &[])), None);
        rig.receive(&second, peer_id, Some(metadata(&[3], &[])), None);
        assert_eq!(rig.service.deferred.len(), 3);
        assert!(!rig.aggregate(&test).peers.contains_key(&peer_id));

        rig.service.replay_deferred();
        assert_eq!(
            rig.aggregate(&test).peers[&peer_id].has,
            Some(bitmap(&[1, 2]))
        );
        assert!(!rig.tracks(&second));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_second_aggregate_id")]);
    }

    /// How many messages wait is bounded, in all and for each peer, so that one peer can't keep
    /// the others' from being kept. They are dropped with their slot.
    #[tokio::test]
    async fn the_messages_that_wait_for_aggregators_are_bounded() {
        let mut rig = rig();
        rig.set_eligibility(Some(Eligibility::Pending));
        let test = test_aggregate(7, &[0], 0);
        let kept_of = |rig: &Rig, peer_id| {
            rig.service
                .deferred
                .iter()
                .filter(|deferred| deferred.peer_id == peer_id)
                .count()
        };
        let flooder = PeerId::random();
        for _ in 0..2 * MAX_DEFERRED_PER_PEER {
            rig.receive(&test, flooder, Some(metadata(&[1], &[])), None);
        }
        assert_eq!(kept_of(&rig, flooder), MAX_DEFERRED_PER_PEER);
        let honest = PeerId::random();
        rig.receive(&test, honest, Some(metadata(&[1], &[])), None);
        assert_eq!(kept_of(&rig, honest), 1);

        for _ in 0..2 * MAX_DEFERRED_MESSAGES {
            rig.receive(&test, PeerId::random(), Some(metadata(&[1], &[])), None);
        }
        assert_eq!(rig.service.deferred.len(), MAX_DEFERRED_MESSAGES);

        // A message about a slot that is not tracked is not kept in the first place.
        rig.service.deferred.clear();
        let mut untracked = test.clone();
        untracked.id.slot = SLOT + 10;
        rig.receive(&untracked, honest, Some(metadata(&[1], &[])), None);
        assert!(rig.service.deferred.is_empty());

        rig.receive(&test, honest, Some(metadata(&[1], &[])), None);
        rig.set_now(SLOT_DURATION * (SLOT + TRACKED_SLOTS_AFTER_OWN + 1) as u32 + DISPARITY);
        rig.service.clean_up();
        assert!(rig.service.deferred.is_empty());
    }

    /// A peer that connected again while its message waited starts over on its new connection: the
    /// message only holds it to the aggregate it names.
    #[tokio::test]
    async fn a_deferred_message_of_a_previous_connection_only_holds_its_sender() {
        let mut rig = rig();
        let (peer_id, _receiver) = rig.add_peer();
        let test = test_aggregate(7, &[0], 0);
        let second = test_aggregate(7, &[0], 1);
        rig.set_eligibility(Some(Eligibility::Pending));
        rig.receive(&test, peer_id, Some(metadata(&[1], &[])), None);
        rig.service
            .handle_waggle_event(TopicEvent::Opened {
                peer_id,
                connection_id: connection(1),
            })
            .unwrap();

        rig.set_eligibility(None);
        rig.service.replay_deferred();
        assert!(!rig.tracks(&test));
        assert!(rig.reports().is_empty());
        let message = Message {
            id: second.id,
            metadata: Some(metadata(&[1], &[])),
            piece: None,
        };
        rig.service
            .handle_message(peer_id, connection(1), message)
            .unwrap();
        assert!(!rig.tracks(&second));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_second_aggregate_id")]);
    }

    /// The running service handles what waited as soon as the host says that the read ended,
    /// without any further message: the announced chunk is requested.
    #[tokio::test]
    async fn the_service_handles_what_waited_once_the_aggregators_are_read() {
        let mut rig = rig();
        let (peer_id, receiver) = rig.add_peer();
        let test = test_aggregate(7, &[0], 0);
        rig.set_eligibility(Some(Eligibility::Pending));
        let (topic_events_send, topic_events) = async_channel::unbounded();
        rig.service.topic_events = topic_events;
        let (_message_send, message_recv) = mpsc::channel(1);
        rig.service.message_recv = message_recv;
        let (unsubscribe_send, unsubscribe) = oneshot::channel();
        rig.service.unsubscribe = unsubscribe;
        let announcement = TopicEvent::Pieces {
            peer_id,
            connection_id: connection(0),
            pieces: ObjectPieces {
                object_id: Bytes::from(test.id.to_ssz()),
                metadata: Some(Bytes::from(wire_metadata(&metadata(&[1], &[])).to_ssz())),
                pieces: None,
            },
        };
        topic_events_send.try_send(announcement).unwrap();

        let Rig { service, state, .. } = rig;
        let aggregators_read = service.host.aggregators_read();
        let service = tokio::spawn(service.start());
        let handled = async {
            while !topic_events_send.is_empty() {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), handled)
            .await
            .expect("the announcement is taken");
        // Handled, and no request is due for it.
        tokio::time::sleep(2 * REQUEST_DELAY + Duration::from_millis(20)).await;
        assert!(receiver.is_empty(), "nothing is known of its aggregator");

        state.lock().unwrap().eligibility = None;
        aggregators_read.notify_one();
        let request = tokio::time::timeout(Duration::from_secs(30), receiver.recv())
            .await
            .expect("the chunk is requested")
            .unwrap();
        let request = Message::try_from(request).unwrap();
        assert_eq!(request.id, test.id);
        assert_eq!(request.metadata, Some(metadata(&[], &[1])));
        assert!(state.lock().unwrap().reports.is_empty());

        drop(unsubscribe_send);
        service.await.unwrap();
    }

    /// The first requests, due `REQUEST_DELAY` after we start to track an aggregate, stay due
    /// until they are made: the service does not miss them for having handled an event as the
    /// delay ran out. Once they are made, they are not due again.
    #[tokio::test(start_paused = true)]
    async fn the_first_requests_stay_due_until_they_are_made() {
        let mut rig = rig();
        let test = test_aggregate(7, &[0], 0);
        rig.track(&test);
        let (peer_id, receiver) = rig.add_peer();
        rig.receive(&test, peer_id, Some(metadata(&[1], &[])), None);
        // What the peer told us was done with before the delay passed. Nothing else is due
        // until long after.
        rig.service.requests_pending = false;
        rig.service.next_clean_up = Instant::now() + 100 * REQUEST_TIMEOUT;
        let _ = sent(&receiver);

        tokio::time::advance(REQUEST_DELAY + Duration::from_millis(50)).await;
        let now = Instant::now();
        assert!(
            rig.service.next_wake(now) <= now,
            "the first requests are due"
        );
        rig.service.on_wake();
        assert_eq!(requested_chunks(&receiver), vec![1]);
        let now = Instant::now();
        assert!(
            rig.service.next_wake(now) > now,
            "nothing is due once they are made"
        );
    }

    /// A request timer that ran out while the service did not wake, as when it was busy, is due
    /// at once: the service wakes for it, and is done with it then. A request that timed out is
    /// made of another peer, and one that could not be queued is tried again; after either,
    /// nothing is due until a timer runs out again, so the service does not wake over and over.
    #[tokio::test(start_paused = true)]
    async fn a_request_timer_that_ran_out_is_due_once() {
        // A request that timed out.
        let mut rig = rig();
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[0]);
        let (asked, asked_receiver) = rig.add_peer();
        rig.receive(&test, asked, Some(metadata(&[1], &[])), None);
        let _ = sent(&asked_receiver);
        request_after_the_delay(&mut rig, &test);
        assert_eq!(requested_chunks(&asked_receiver), vec![1]);
        let (other, other_receiver) = rig.add_peer();
        rig.receive(&test, other, Some(metadata(&[1], &[])), None);
        let _ = sent(&other_receiver);
        let timeout = rig.aggregate(&test).request_timeout();
        // Nothing else is due until long after.
        rig.service.next_clean_up = Instant::now() + 100 * timeout;
        rig.aggregate(&test).announcement_pending = false;

        tokio::time::advance(timeout + Duration::from_millis(50)).await;
        let now = Instant::now();
        assert!(
            rig.service.next_wake(now) <= now,
            "the timed-out request is due"
        );
        rig.service.on_wake();
        assert_eq!(requested_chunks(&other_receiver), vec![1]);
        assert_eq!(rig.service.peers[&asked].unanswered_requests, 1);
        let now = Instant::now();
        assert!(
            rig.service.next_wake(now) > now,
            "nothing is due once it is done"
        );

        // A request that could not be queued: the peer's send queue is full.
        let (mut rig, _full_queue) = rig_with_full_queue_peer();
        let now = Instant::now();
        let retry_at = rig.service.next_wake(now);
        assert!(retry_at > now);
        tokio::time::advance(REQUEST_RETRY_DELAY + Duration::from_millis(50)).await;
        let now = Instant::now();
        assert!(rig.service.next_wake(now) <= now, "the retry is due");
        rig.service.on_wake();
        let now = Instant::now();
        assert!(
            rig.service.next_wake(now) > now,
            "nothing is due once it is tried"
        );
    }

    /// A service holding an aggregate whose one missing chunk a peer with a full send queue
    /// announced, which therefore could not be requested: it is tried again after
    /// `REQUEST_RETRY_DELAY`. Nothing else is due for long. Returned with the receiving end of
    /// the peer's queue, which keeps the queue full rather than closed while held.
    fn rig_with_full_queue_peer() -> (Rig, async_channel::Receiver<ObjectPieces>) {
        let mut rig = rig();
        let test = test_aggregate(7, &[0], 0);
        let all_but_one = (0..TOTAL_PROOF_CHUNKS)
            .filter(|index| *index != 1)
            .collect::<Vec<_>>();
        rig.hold(&test, &all_but_one);
        let (sender, receiver) = async_channel::bounded(1);
        sender
            .try_send(ObjectPieces {
                object_id: Bytes::new(),
                metadata: None,
                pieces: None,
            })
            .unwrap();
        let full = PeerId::random();
        rig.service.peers.insert(
            full,
            Peer {
                sender: Some(sender),
                subscribed: true,
                ..Peer::new(connection(0))
            },
        );
        announced(rig.aggregate(&test), full, &[1]);
        let timeout = rig.aggregate(&test).request_timeout();
        rig.service.next_clean_up = Instant::now() + 100 * timeout;
        rig.aggregate(&test).announcement_pending = false;
        request_after_the_delay(&mut rig, &test);
        assert!(rig.aggregate(&test).request_at.is_some());
        (rig, receiver)
    }

    /// A request timer that ran out while peers keep the service busy is done once the service
    /// handled `MAX_HANDLED_IN_A_ROW` messages in a row, not only once there is nothing left
    /// to handle: the chunk is requested of another peer while messages still wait.
    #[tokio::test]
    async fn a_timed_out_request_is_made_again_while_peers_keep_the_service_busy() {
        let mut rig = rig();
        let lacking = test_aggregate(7, &[0], 0);
        let held = test_aggregate(8, &[0], 1);
        rig.hold(&lacking, &[0]);
        rig.hold(&held, &[0]);
        let (asked, asked_receiver) = rig.add_peer();
        let (peer_id, receiver) = rig.add_peer();
        // The peer asked for chunk 1 of `lacking` did not answer in time; another peer has it.
        announced(rig.aggregate(&lacking), asked, &[1]);
        announced(rig.aggregate(&lacking), peer_id, &[1]);
        let timeout = rig.aggregate(&lacking).request_timeout();
        rig.aggregate(&lacking).tracked_since = Instant::now()
            .checked_sub(REQUEST_DELAY + 2 * timeout)
            .unwrap();
        rig.aggregate(&lacking).chunks[1] = Chunk::Unknown {
            requested: ChunkRequest::Pending {
                peer_id: asked,
                deadline: Instant::now().checked_sub(timeout).unwrap(),
            },
        };
        rig.service.next_clean_up = Instant::now() + 100 * timeout;
        rig.service.requests_pending = false;
        let _ = sent(&asked_receiver);
        let _ = sent(&receiver);

        // More messages than the service handles in a row, about an aggregate of a slot that is
        // not tracked. With the last one, the peer requests a chunk we hold.
        let (topic_events_send, topic_events) = async_channel::unbounded();
        rig.service.topic_events = topic_events;
        let (_message_send, message_recv) = mpsc::channel(1);
        rig.service.message_recv = message_recv;
        let (unsubscribe_send, unsubscribe) = oneshot::channel();
        rig.service.unsubscribe = unsubscribe;
        let message = |id: &AggregateId, metadata: Metadata| TopicEvent::Pieces {
            peer_id,
            connection_id: connection(0),
            pieces: ObjectPieces {
                object_id: Bytes::from(id.to_ssz()),
                metadata: Some(Bytes::from(wire_metadata(&metadata).to_ssz())),
                pieces: None,
            },
        };
        let ignored_id = AggregateId {
            slot: SLOT + 10,
            ..lacking.id
        };
        for _ in 0..10 * MAX_HANDLED_IN_A_ROW {
            let ignored = message(&ignored_id, metadata(&[1], &[]));
            topic_events_send.try_send(ignored).unwrap();
        }
        let request = message(&held.id, metadata(&[], &[0]));
        topic_events_send.try_send(request).unwrap();

        let Rig { service, state, .. } = rig;
        let service = tokio::spawn(service.start());
        let mut handled = false;
        for _ in 0..1_000_000 {
            if topic_events_send.is_empty() && receiver.len() >= 2 {
                handled = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(handled, "the service handled every message");

        let messages = sent(&receiver);
        let requested = messages.iter().position(|message| {
            let request = message.metadata.as_ref().map(|metadata| metadata.request);
            message.id == lacking.id && request.is_some_and(|request| indices(&request) == [1])
        });
        let served = messages.iter().position(|message| {
            let piece = message.piece.as_ref();
            message.id == held.id && piece.is_some_and(|piece| piece.chunk.index == 0)
        });
        assert!(requested.is_some(), "the chunk is requested again");
        assert!(served.is_some(), "the request of the peer is served");
        assert!(
            requested < served,
            "requested again before the last message"
        );
        assert!(state.lock().unwrap().reports.is_empty());

        drop(unsubscribe_send);
        service.await.unwrap();
    }

    /// An aggregate crosses a node that did not make it. The aggregator's node pushes every
    /// chunk to its one peer, the node in the middle, which gets them to a third: by pushing
    /// them on during the push phase, and by announcing them and serving the requests they
    /// draw after it, which is all there is on a build with a `PUSH_PHASE` of zero.
    #[tokio::test]
    async fn an_aggregate_crosses_a_node_that_did_not_make_it() {
        let test = test_aggregate(7, &[0], 0);
        let (mut origin, mut middle, mut far) = (rig(), rig(), rig());
        let (middle_at_origin, to_middle_from_origin) = origin.add_peer();
        let (origin_at_middle, to_origin) = middle.add_peer();
        let (far_at_middle, to_far) = middle.add_peer();
        let (middle_at_far, to_middle_from_far) = far.add_peer();

        origin
            .service
            .publish(NewAggregate {
                header: test.verified.clone(),
                chunks: test.chunks.clone(),
                publication: None,
            })
            .unwrap();

        // Hands `rig` what `from` sent it, and lets the header it asks to have checked pass.
        // Returns how many chunks `from` requested.
        fn deliver(
            rig: &mut Rig,
            test: &TestAggregate,
            from: PeerId,
            receiver: &async_channel::Receiver<ObjectPieces>,
        ) -> usize {
            let mut requested = 0;
            for message in sent(receiver) {
                if let Some(metadata) = &message.metadata {
                    requested += indices(&metadata.request).len();
                }
                rig.service
                    .handle_message(from, connection(0), message)
                    .unwrap();
                if rig.work().contains(&"header") {
                    rig.header_passes(test, from);
                }
            }
            requested
        }

        let mut requested = 0;
        for _ in 0..4 * TOTAL_PROOF_CHUNKS {
            deliver(&mut middle, &test, origin_at_middle, &to_middle_from_origin);
            deliver(&mut origin, &test, middle_at_origin, &to_origin);
            deliver(&mut far, &test, middle_at_far, &to_far);
            requested += deliver(&mut middle, &test, far_at_middle, &to_middle_from_far);
            if far.tracks(&test) && far.aggregate(&test).complete {
                break;
            }
            // As once the announcement interval and the request delay have passed.
            let now = Instant::now() + REQUEST_DELAY;
            for rig in [&mut origin, &mut middle, &mut far] {
                let service = &mut rig.service;
                for aggregate in service.aggregates.values_mut() {
                    aggregate.last_announced = None;
                }
                service.flush_announcements();
                for aggregate in service.aggregates.values_mut() {
                    aggregate.request_missing_chunks(&mut service.peers, now, &service.host);
                }
            }
        }

        assert!(
            far.aggregate(&test).complete,
            "every chunk reached the far node"
        );
        for rig in [&mut origin, &mut middle, &mut far] {
            assert!(rig.reports().is_empty());
        }
        if PUSH_PHASE.is_zero() {
            // Only the aggregator's node pushes: the far node asked for every chunk.
            assert_eq!(requested, TOTAL_PROOF_CHUNKS);
        } else {
            // The chunks arrived within the push phase, and were pushed on unasked.
            assert_eq!(requested, 0);
        }
    }

    /// Telemetry's records of an aggregate's way through the service: the tracker a peer's first
    /// message opens, which ends in the application's receipt or without one, and a publication,
    /// which closes on the service's answer and what is known of its first dispatch.
    ///
    /// The recorder is one per process, and with it on every other test here would record too.
    /// So the test runs itself alone in a child process, and only that one starts the recorder.
    #[tokio::test]
    async fn telemetry_follows_aggregates_through_the_service() {
        use ethlambda_telemetry::pq_events::{self, gossip};

        const CHILD: &str = "ETHLAMBDA_WAGGLE_TELEMETRY_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let name = "beacon::waggle_aggregates::tests::\
                        telemetry_follows_aggregates_through_the_service";
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success(), "the test failed in its own process");
            return;
        }

        let (push_phase_ms, request_delay_ms) = dissemination_policy_ms();
        let description = dissemination_policy();
        let context = pq_events::context_data(
            &pq_events::StartParams {
                role: "bn",
                families: pq_events::Families {
                    pq: true,
                    cl: false,
                },
                execution_engine: false,
                network: "test",
                genesis_root: format!("0x{}", "11".repeat(32)),
                genesis_time: 1_799_988_000,
                slot_duration: SLOT_DURATION,
                client_commit: "deadbeef",
                prover_revision: None,
                prover_backend: None,
                log_inverse_rate: None,
                effective_prover_threads: None,
                waggle: Some(pq_events::WagglePolicy {
                    push_phase_ms,
                    request_delay_ms,
                    description: &description,
                }),
            },
            "test-node",
        );
        // Nothing listens there: the records are counted as they are generated.
        let config = pq_events::Config::new_for_test(
            "http://127.0.0.1:9/v1/logs",
            pq_events::Protocol::HttpProtobuf,
            "test-node",
            "test-context",
            context,
        )
        .unwrap();
        let recorder = pq_events::Recorder::start(config).unwrap();
        assert!(pq_events::install_global(recorder).is_ok());

        // How many records of `event` were generated so far.
        fn generated(event: &str) -> u64 {
            ethlambda_metrics::gather()
                .iter()
                .filter(|family| family.name() == "pq_measurement_generated_total")
                .flat_map(|family| family.get_metric())
                .filter(|metric| {
                    metric
                        .get_label()
                        .iter()
                        .any(|label| label.name() == "event" && label.value() == event)
                })
                .map(|metric| metric.get_counter().value() as u64)
                .sum()
        }
        let (received, incomplete, published) = (
            "pq.aggregate_received",
            "pq.aggregate_receive_incomplete",
            "pq.aggregate_publication",
        );
        let topic = super::super::topics::topic_name(
            FORK_DIGEST,
            super::super::topics::BEACON_AGGREGATE_AND_PROOF,
        );
        let publication = |test: &TestAggregate| {
            let message = telemetry::message(
                &topic,
                test.id.slot,
                test.id.aggregator_index,
                &test.id.header_root.0,
            );
            let metadata = gossip::AggregateMetadata::decoded(
                test.id.slot,
                Some(0),
                format!("0x{}", "22".repeat(32)),
                1,
                1,
                None,
                0,
                None,
                1024,
            )
            .without_gossipsub_sizes();
            telemetry::Publication::open(
                message,
                pq_events::point().unwrap(),
                metadata,
                serde_json::json!({}),
                test.id.slot,
                test.id.aggregator_index,
                None,
            )
        };
        let clean_up_after_the_window = |rig: &mut Rig| {
            rig.set_now(SLOT_DURATION * (SLOT + TRACKED_SLOTS_AFTER_OWN + 1) as u32 + DISPARITY);
            rig.service.clean_up();
        };

        // A peer's aggregate: tracked from its first message, and handed to the application
        // with what its tracker observed once the last chunk is in. The receipt is the
        // application's to record, under the name the aggregate's processing goes by.
        let test = test_aggregate(7, &[0], 0);
        let mut rig = rig();
        let (peer_id, _receiver) = rig.add_peer();
        rig.receive(&test, peer_id, None, Some(test.piece(0, true)));
        assert!(rig.aggregate(&test).tracker.is_some());
        assert_eq!(rig.work(), vec!["header"]);
        rig.header_passes(&test, peer_id);
        for index in 1..TOTAL_PROOF_CHUNKS {
            rig.receive(&test, peer_id, None, Some(test.piece(index, false)));
        }
        assert_eq!(rig.work(), vec!["aggregate"]);
        assert_eq!(generated(received), 0);
        let delivery = rig.state.lock().unwrap().deliveries.pop().unwrap();
        let key = delivery.received();
        assert_eq!(key, telemetry_key(&test.id));
        assert_eq!(generated(received), 1);
        let message = gossip::message_of(&key).unwrap();
        assert_eq!(message["topic"], topic);
        assert_eq!(message["transport"], "waggle");
        assert_eq!(message["slot"], test.id.slot);
        assert_eq!(message["aggregator_index"], test.id.aggregator_index);
        assert_eq!(
            message["woof_header_root"],
            format!("0x{}", hex::encode(test.id.header_root.0))
        );
        // The window closing on an aggregate that was delivered ends nothing.
        clean_up_after_the_window(&mut rig);
        assert!(!rig.tracks(&test));
        assert_eq!(generated(incomplete), 0);

        // One the window closes on with a chunk missing ends without a receipt.
        let mut rig = self::rig();
        let (peer_id, _receiver) = rig.add_peer();
        rig.receive(&test, peer_id, None, Some(test.piece(0, true)));
        rig.header_passes(&test, peer_id);
        clean_up_after_the_window(&mut rig);
        assert_eq!(generated(incomplete), 1);
        assert_eq!(generated(received), 1);

        // One dropped for another aggregate of its slot and aggregator, whose header passed
        // first, ends too.
        let other = test_aggregate(7, &[0], 1);
        let mut rig = self::rig();
        let (peer_id, _receiver) = rig.add_peer();
        let (other_peer_id, _other_receiver) = rig.add_peer();
        rig.receive(&test, peer_id, None, Some(test.piece(0, true)));
        rig.receive(&other, other_peer_id, None, Some(other.piece(0, true)));
        rig.header_passes(&other, other_peer_id);
        assert!(!rig.tracks(&test));
        assert_eq!(generated(incomplete), 2);

        // An aggregate peers sent part of, which this node then publishes itself: its tracking
        // ends without a receipt, and its publication closes on the first chunk a peer's send
        // queue takes.
        let mut rig = self::rig();
        let (peer_id, _receiver) = rig.add_peer();
        rig.receive(&test, peer_id, None, Some(test.piece(0, true)));
        rig.header_passes(&test, peer_id);
        rig.work();
        let publish = |rig: &mut Rig, test: &TestAggregate| {
            rig.service
                .publish(NewAggregate {
                    header: test.verified.clone(),
                    chunks: test.chunks.clone(),
                    publication: publication(test),
                })
                .unwrap();
        };
        publish(&mut rig, &test);
        assert_eq!(generated(incomplete), 3);
        assert_eq!(generated(published), 1);
        assert!(rig.aggregate(&test).publication.is_none());
        assert!(
            rig.work().is_empty(),
            "nothing is handed back to the application"
        );
        // Published again, it is all held already: answered at once.
        publish(&mut rig, &test);
        assert_eq!(generated(published), 2);
        // Another aggregate of the aggregator is refused, at once too.
        publish(&mut rig, &other);
        assert_eq!(generated(published), 3);
        assert_eq!(generated(incomplete), 3);

        // With no peer to send to, an accepted publication stays open with its aggregate,
        // until the window closes.
        let mut rig = self::rig();
        publish(&mut rig, &test);
        assert_eq!(generated(published), 3);
        assert!(rig.aggregate(&test).publication.is_some());
        clean_up_after_the_window(&mut rig);
        assert_eq!(generated(published), 4);
        // And one for a slot outside the window is a no-op, which its record says.
        publish(&mut rig, &test);
        assert!(!rig.tracks(&test));
        assert_eq!(generated(published), 5);
        assert_eq!(generated(received), 1);
        assert_eq!(generated(incomplete), 3);
    }

    /// Runs the cases below, each on a service of its own. One test, as in
    /// Lighthouse, where a rig was slow to build.
    #[tokio::test]
    async fn handle_message() {
        a_header_is_checked_before_its_chunks_are_kept(rig());
        chunks_without_a_header_are_dropped_while_we_hold_none(rig());
        a_header_of_another_aggregate_is_rejected(rig());
        a_header_is_not_checked_if_its_chunk_is_invalid(rig());
        the_next_header_is_checked_if_one_is_invalid(rig());
        valid_chunks_are_kept_and_pushed_on(rig());
        invalid_chunks_are_rejected_and_their_sender_ignored(rig());
        a_chunk_sent_twice_is_penalized(rig());
        a_chunk_with_an_index_out_of_bounds_is_penalized(rig());
        the_aggregate_is_handed_over_once_every_chunk_is_valid(rig());
        a_peer_that_lost_a_chunk_is_penalized(rig());
        requested_chunks_are_served_once_with_the_header(rig());
        requests_for_held_chunks_are_penalized(rig());
        a_peer_that_announces_every_chunk_is_not_answered(rig());
        announcements_of_peers_are_answered_in_rounds(rig());
        an_invalid_aggregate_is_no_longer_disseminated(rig());
        covered_aggregates_are_no_longer_requested(rig());
        one_header_is_held_per_slot_and_aggregator(rig());
        a_peer_sends_one_aggregate_per_slot_and_aggregator(rig());
        a_peer_is_sent_one_aggregate_per_slot_and_aggregator(rig());
        a_published_aggregate_is_not_sent_to_a_peer_that_named_another(rig());
        a_held_aggregate_is_not_sent_to_a_peer_that_names_another_later(rig());
        a_message_of_a_previous_connection_holds_its_sender_to_its_aggregate(rig());
        untracked_aggregates_are_only_tracked_if_their_id_passes(rig());
        a_published_aggregate_is_pushed_and_announced(rig());
        a_peer_that_comes_back_is_not_sent_its_chunks_again(rig());
        aggregates_are_dropped_after_their_tracking_window(rig());
        an_answer_in_time_makes_up_for_an_unanswered_request(rig());
        unanswered_requests_are_forgiven_over_a_few_slots(rig());
        aggregates_the_node_would_ignore_are_not_requested(rig());
        an_aggregate_the_node_comes_to_cover_is_no_longer_requested(rig());
    }

    fn a_header_is_checked_before_its_chunks_are_kept(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.track(&test);
        let (sender, sender_receiver) = rig.add_peer();
        let (other, other_receiver) = rig.add_peer();

        // The first chunk brings the header, which the beacon processor checks.
        rig.receive(&test, sender, None, Some(test.piece(3, true)));
        assert_eq!(rig.work(), vec!["header"]);
        // Until it passes, the chunk is neither kept nor pushed on.
        assert!(!rig.holds_chunk(&test, 3));
        assert!(sent(&other_receiver).is_empty());
        // Chunks that arrive meanwhile wait, with or without a header, which is not checked
        // again.
        rig.receive(&test, other, None, Some(test.piece(4, true)));
        rig.receive(&test, sender, None, Some(test.piece(5, false)));
        assert!(rig.work().is_empty());
        assert!(!rig.holds_chunk(&test, 4));

        rig.header_passes(&test, sender);

        // The chunks are kept now, and pushed on: to each peer but the one that sent it.
        for index in [3, 4, 5] {
            assert!(rig.holds_chunk(&test, index));
        }
        assert_eq!(rig.service.held[&(SLOT, 7)], test.id.header_root);
        // Both peers sent us a valid chunk, so they hold the header, and get none.
        assert_eq!(
            sent_chunks(&other_receiver),
            pushed_on(vec![(3, false), (5, false)])
        );
        assert_eq!(sent_chunks(&sender_receiver), pushed_on(vec![(4, false)]));
        assert!(rig.reports().is_empty());

        // Further headers are ignored without being checked.
        rig.receive(&test, sender, None, Some(test.piece(6, true)));
        assert!(rig.work().is_empty());
        assert!(rig.holds_chunk(&test, 6));
    }

    fn chunks_without_a_header_are_dropped_while_we_hold_none(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.track(&test);
        let (sender, _sender_receiver) = rig.add_peer();

        // The whole message is dropped, and the peer is not penalized: it had reason to believe
        // that we hold the header.
        rig.receive(
            &test,
            sender,
            Some(metadata(&[3], &[])),
            Some(test.piece(3, false)),
        );
        assert!(rig.work().is_empty());
        assert!(rig.reports().is_empty());
        assert!(rig.aggregate(&test).peers[&sender].has.is_none());

        // It is not held against the peer if it sends the chunk with the header later.
        rig.receive(&test, sender, None, Some(test.piece(3, true)));
        assert_eq!(rig.work(), vec!["header"]);
        assert!(rig.reports().is_empty());
    }

    fn a_header_of_another_aggregate_is_rejected(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        let other = test_aggregate(7, &[0], 1);
        rig.track(&test);
        let (sender, _sender_receiver) = rig.add_peer();

        // The header of another aggregate of the aggregator, under the ID of this one.
        rig.receive(&test, sender, None, Some(other.piece(3, true)));
        assert!(rig.work().is_empty());
        assert_eq!(rig.reports(), vec![(sender, "waggle_header_mismatch")]);
        assert!(rig.aggregate(&test).peers[&sender].banned);
    }

    fn a_header_is_not_checked_if_its_chunk_is_invalid(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.track(&test);
        let (sender, _sender_receiver) = rig.add_peer();

        // A header is only kept if the chunk it arrived with is valid, which is cheap to check.
        rig.receive(&test, sender, None, Some(test.altered_piece(3, true)));
        assert!(rig.work().is_empty());
        assert_eq!(rig.reports(), vec![(sender, "waggle_invalid_chunk")]);
        assert!(matches!(rig.aggregate(&test).header, HeaderState::Unknown));
    }

    fn the_next_header_is_checked_if_one_is_invalid(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.track(&test);
        let (forger, _forger_receiver) = rig.add_peer();
        let (honest, _honest_receiver) = rig.add_peer();
        let (bystander, _bystander_receiver) = rig.add_peer();

        rig.receive(&test, forger, None, Some(test.piece(3, true)));
        rig.receive(&test, bystander, None, Some(test.piece(4, false)));
        rig.receive(&test, honest, None, Some(test.piece(5, true)));
        assert_eq!(rig.work(), vec!["header"]);

        // The header of the first peer is not validly signed. The peer is penalized, and its
        // chunk dropped. The header that came with the chunk of another peer is checked next.
        rig.service
            .on_header_verified(test.id, forger, Err(HeaderRejection::Invalid));
        assert_eq!(rig.reports(), vec![(forger, "waggle_invalid_header")]);
        assert_eq!(rig.work(), vec!["header"]);
        assert!(matches!(
            &rig.aggregate(&test).header,
            HeaderState::Verifying { from, pending, .. } if *from == honest && pending.len() == 2
        ));

        // A late result for the header we gave up on changes nothing.
        rig.header_passes(&test, forger);
        assert!(!rig.holds_chunk(&test, 5));

        rig.header_passes(&test, honest);
        assert!(!rig.holds_chunk(&test, 3));
        assert!(rig.holds_chunk(&test, 4));
        assert!(rig.holds_chunk(&test, 5));
        assert!(rig.reports().is_empty());

        // A header that could not be checked is dropped without penalizing its sender. With no
        // other header at hand, we are back to holding none.
        let test = test_aggregate(8, &[0], 0);
        rig.track(&test);
        rig.receive(&test, honest, None, Some(test.piece(3, true)));
        rig.receive(&test, bystander, None, Some(test.piece(4, false)));
        assert_eq!(rig.work(), vec!["header"]);
        rig.service
            .on_header_verified(test.id, honest, Err(HeaderRejection::Ignored));
        assert!(rig.reports().is_empty());
        assert!(rig.work().is_empty());
        assert!(matches!(rig.aggregate(&test).header, HeaderState::Unknown));
        // The peers whose chunks were dropped did not send us chunks we could use, so they may
        // send them again.
        rig.receive(&test, bystander, None, Some(test.piece(4, true)));
        assert!(rig.reports().is_empty());
        assert_eq!(rig.work(), vec!["header"]);

        // The beacon processor may drop the header without telling. We give up on it after a
        // while, without penalizing its sender, so that the aggregate is not stuck.
        let now = Instant::now();
        rig.service.give_up_on_unchecked_headers(now);
        assert!(matches!(
            rig.aggregate(&test).header,
            HeaderState::Verifying { .. }
        ));
        rig.service
            .give_up_on_unchecked_headers(now + HEADER_VERIFICATION_TIMEOUT);
        assert!(matches!(rig.aggregate(&test).header, HeaderState::Unknown));
        assert!(rig.reports().is_empty());
    }

    fn valid_chunks_are_kept_and_pushed_on(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[]);
        let (sender, sender_receiver) = rig.add_peer();
        let (_, other_receiver) = rig.add_peer();

        rig.receive(&test, sender, None, Some(test.piece(3, false)));

        // The chunk is kept, and pushed to the other peer, which is not known to hold the
        // header.
        assert!(rig.holds_chunk(&test, 3));
        assert_eq!(sent_chunks(&other_receiver), pushed_on(vec![(3, true)]));
        // Its sender is not told that we have it right away, but with the next announcements.
        assert!(sent(&sender_receiver).is_empty());
        assert!(rig.aggregate(&test).announcement_pending);
        assert!(rig.aggregate(&test).peers[&sender].knows_header);
        assert!(rig.reports().is_empty());

        // Another peer may send the chunk as well, which changes nothing.
        rig.receive(&test, PeerId::random(), None, Some(test.piece(3, false)));
        assert!(sent(&other_receiver).is_empty());
        assert!(rig.reports().is_empty());

        rig.service.flush_announcements();
        assert_eq!(
            sent(&sender_receiver)[0].metadata,
            Some(metadata(&[3], &[]))
        );
    }

    fn invalid_chunks_are_rejected_and_their_sender_ignored(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[]);
        let (_, other_receiver) = rig.add_peer();

        // The inclusion proof doesn't fit the chunk.
        let peer_id = PeerId::random();
        rig.receive(&test, peer_id, None, Some(test.altered_piece(3, false)));
        assert!(!rig.holds_chunk(&test, 3));
        assert!(sent(&other_receiver).is_empty());
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_invalid_chunk")]);

        // The peer is ignored for the rest of the aggregate, also if it sends a valid chunk.
        rig.receive(&test, peer_id, None, Some(test.piece(4, false)));
        assert!(!rig.holds_chunk(&test, 4));
        assert!(rig.reports().is_empty());

        // A chunk that differs from the one we hold is invalid as well.
        rig.hold(&test, &[5]);
        let peer_id = PeerId::random();
        rig.receive(&test, peer_id, None, Some(test.altered_piece(5, false)));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_invalid_chunk")]);
    }

    fn a_chunk_sent_twice_is_penalized(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[]);
        let peer_id = PeerId::random();

        rig.receive(&test, peer_id, None, Some(test.piece(3, false)));
        assert!(rig.reports().is_empty());
        rig.receive(&test, peer_id, None, Some(test.piece(3, false)));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_duplicate_chunk")]);
    }

    fn a_chunk_with_an_index_out_of_bounds_is_penalized(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[]);
        let peer_id = PeerId::random();

        // The inclusion proof only covers the low bits of the index, so this chunk would
        // verify as the one at index 3.
        let mut piece = test.piece(3, false);
        piece.chunk.index += TOTAL_PROOF_CHUNKS as u8;
        rig.receive(&test, peer_id, None, Some(piece));
        assert!(!rig.holds_chunk(&test, 3));
        assert_eq!(
            rig.reports(),
            vec![(peer_id, "waggle_chunk_index_out_of_bounds")]
        );
    }

    fn the_aggregate_is_handed_over_once_every_chunk_is_valid(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        let all_but_last = (0..TOTAL_PROOF_CHUNKS - 1).collect::<Vec<_>>();
        rig.hold(&test, &all_but_last);
        assert!(rig.work().is_empty());

        rig.receive(
            &test,
            PeerId::random(),
            None,
            Some(test.piece(TOTAL_PROOF_CHUNKS - 1, false)),
        );
        assert_eq!(rig.work(), vec!["aggregate"]);
        assert!(rig.aggregate(&test).complete);
        // What we have is announced right away, so that peers stop sending us chunks.
        assert!(rig.service.announcements_pending());
    }

    fn a_peer_that_lost_a_chunk_is_penalized(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[]);
        let peer_id = PeerId::random();

        rig.receive(&test, peer_id, Some(metadata(&[1, 2], &[])), None);
        rig.receive(&test, peer_id, Some(metadata(&[1, 2, 3], &[])), None);
        assert!(rig.reports().is_empty());
        rig.receive(&test, peer_id, Some(metadata(&[2, 3], &[])), None);
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_lost_chunk")]);
    }

    fn requested_chunks_are_served_once_with_the_header(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[1, 2]);
        let (peer_id, receiver) = rig.add_peer();

        // A peer that holds no chunk requests its first one with an empty `have`. It gets the
        // header along, and what we have.
        rig.receive(&test, peer_id, Some(metadata(&[], &[1])), None);
        let messages = sent(&receiver);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].metadata, Some(metadata(&[1, 2], &[])));
        let piece = messages[0].piece.as_ref().unwrap();
        assert_eq!(piece.chunk.index, 1);
        assert_eq!(piece.signed_header.len(), 1);

        // The next one comes without, and a chunk we lack is not served.
        rig.receive(&test, peer_id, Some(metadata(&[1], &[2, 3])), None);
        assert_eq!(sent_chunks(&receiver), vec![(2, false)]);

        // We never send a peer a chunk twice.
        let (pushed_to, pushed_to_receiver) = rig.add_peer();
        rig.aggregate(&test)
            .peers
            .entry(pushed_to)
            .or_default()
            .sent_to
            .set(1, true)
            .unwrap();
        rig.receive(&test, pushed_to, Some(metadata(&[], &[1])), None);
        assert!(sent_chunks(&pushed_to_receiver).is_empty());
        assert!(rig.reports().is_empty());
    }

    /// A peer that tells us what it holds is told what we hold in its turn in the rounds of
    /// announcements, not right away, unless it holds every chunk: then it is owed nothing, and
    /// told nothing, neither then nor when what we hold changes.
    fn a_peer_that_announces_every_chunk_is_not_answered(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[1, 2]);
        let every: Vec<usize> = (0..TOTAL_PROOF_CHUNKS).collect();

        let (complete, to_complete) = rig.add_peer();
        rig.receive(&test, complete, Some(metadata(&every, &[])), None);
        assert!(sent(&to_complete).is_empty());
        assert!(!rig.aggregate(&test).announcement_pending);

        let (partial, to_partial) = rig.add_peer();
        rig.receive(&test, partial, Some(metadata(&[3], &[])), None);
        assert!(sent(&to_partial).is_empty());
        assert!(rig.aggregate(&test).announcement_pending);
        rig.service.flush_announcements();
        let messages = sent(&to_partial);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].metadata, Some(metadata(&[1, 2], &[])));
        assert!(messages[0].piece.is_none());
        assert!(sent(&to_complete).is_empty());
        assert!(!rig.aggregate(&test).announcement_pending);

        // What we hold changes. The news goes to the one peer, and none is owed to the other.
        let aggregate = rig.aggregate(&test);
        aggregate.chunks[4] = Chunk::valid(test.chunks[4].clone());
        aggregate.announcement_pending = true;
        aggregate.last_announced = None;
        rig.service.flush_announcements();
        let messages = sent(&to_partial);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].metadata, Some(metadata(&[1, 2, 4], &[])));
        assert!(sent(&to_complete).is_empty());
        assert!(!rig.aggregate(&test).announcement_pending);

        // It has nothing left to request: a request of it is one for a chunk it holds.
        rig.receive(&test, complete, Some(metadata(&every, &[1])), None);
        assert_eq!(
            rig.reports(),
            vec![(complete, "waggle_request_for_held_chunk")]
        );
        assert!(sent(&to_complete).is_empty());
    }

    /// Peers that tell us what they hold are not answered right away, which would announce to
    /// every one of them at once, but in their turn, `ANNOUNCE_PEERS` a round. A peer that knows
    /// what we hold, or holds every chunk, is owed nothing, and starts no round.
    fn announcements_of_peers_are_answered_in_rounds(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[1, 2]);
        let have = bitmap(&[1, 2]);
        let count = ANNOUNCE_PEERS + 4;
        let ring = add_peers(&mut rig.service.peers, count);

        for (peer_id, receiver) in &ring {
            rig.receive(&test, *peer_id, Some(metadata(&[3], &[])), None);
            assert!(sent(receiver).is_empty(), "not answered right away");
        }
        assert!(rig.aggregate(&test).announcement_pending);

        rig.service.flush_announcements();
        let first = told(&ring, &have);
        assert_eq!(first.len(), ANNOUNCE_PEERS);
        // The others are owed what we hold, which the next round tells them, once the interval
        // has passed.
        let aggregate = rig.aggregate(&test);
        assert!(aggregate.announcement_pending);
        let last_round = aggregate.last_announced.unwrap();
        assert!(!aggregate.announcement_due(last_round));
        assert!(aggregate.announcement_due(last_round + ANNOUNCE_INTERVAL));
        aggregate.last_announced = None;
        rig.service.flush_announcements();
        let mut every = [first, told(&ring, &have)].concat();
        every.sort_unstable();
        assert_eq!(every, (0..count).collect::<Vec<_>>());
        assert!(!rig.aggregate(&test).announcement_pending);

        // A peer that tells us more, but knows what we hold, is owed nothing.
        let (peer_id, receiver) = &ring[0];
        rig.receive(&test, *peer_id, Some(metadata(&[3, 4], &[])), None);
        assert!(sent(receiver).is_empty());
        assert!(!rig.aggregate(&test).announcement_pending);
        // Nor is one that holds every chunk, though we never told it anything.
        let (complete, to_complete) = rig.add_peer();
        let every_chunk = (0..TOTAL_PROOF_CHUNKS).collect::<Vec<_>>();
        rig.receive(&test, complete, Some(metadata(&every_chunk, &[])), None);
        assert!(sent(&to_complete).is_empty());
        assert!(!rig.aggregate(&test).announcement_pending);
        assert!(rig.reports().is_empty());
    }

    fn requests_for_held_chunks_are_penalized(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[1]);

        // A chunk the peer announced.
        let (peer_id, receiver) = rig.add_peer();
        rig.receive(&test, peer_id, Some(metadata(&[1], &[1])), None);
        assert_eq!(
            rig.reports(),
            vec![(peer_id, "waggle_request_for_held_chunk")]
        );
        assert!(sent_chunks(&receiver).is_empty());

        // A chunk the peer sent us.
        let (peer_id, receiver) = rig.add_peer();
        rig.receive(&test, peer_id, None, Some(test.piece(1, false)));
        rig.receive(&test, peer_id, Some(metadata(&[], &[1])), None);
        assert_eq!(
            rig.reports(),
            vec![(peer_id, "waggle_request_for_held_chunk")]
        );
        assert!(sent_chunks(&receiver).is_empty());
    }

    fn an_invalid_aggregate_is_no_longer_disseminated(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        let all = (0..TOTAL_PROOF_CHUNKS).collect::<Vec<_>>();
        rig.hold(&test, &all);
        let (peer_id, receiver) = rig.add_peer();

        // The proof did not verify. No peer is penalized: every chunk was committed to by the
        // aggregator.
        rig.service
            .on_aggregate_verified(test.id, AggregateOutcome::Invalid);
        assert!(rig.reports().is_empty());

        // Its chunks are neither served, pushed nor announced anymore.
        rig.receive(&test, peer_id, Some(metadata(&[], &[1])), None);
        rig.service.try_inform_new_peer(peer_id);
        rig.service.flush_announcements();
        assert!(sent(&receiver).is_empty());
        // The header stays held: the aggregator signed no other one, unless it is faulty.
        assert_eq!(rig.service.held[&(SLOT, 7)], test.id.header_root);
    }

    fn covered_aggregates_are_no_longer_requested(mut rig: Rig) {
        // Two aggregates of the same committee by different aggregators, the attesters of one
        // among those of the other, and a third with another attester.
        let large = test_aggregate(7, &[0, 1], 0);
        let small = test_aggregate(8, &[0], 1);
        let other = test_aggregate(9, &[2], 2);
        rig.hold(&large, &[]);
        rig.hold(&small, &[1]);
        rig.hold(&other, &[]);
        let (peer_id, receiver) = rig.add_peer();

        // The large one passed every check. The small one would be ignored once complete.
        rig.service
            .on_aggregate_verified(large.id, AggregateOutcome::Valid);
        assert!(rig.aggregate(&small).covered);
        assert!(!rig.aggregate(&other).covered);
        assert!(!rig.aggregate(&large).covered);

        // We still serve the chunks of the small one that we hold.
        rig.receive(&small, peer_id, Some(metadata(&[], &[1])), None);
        assert_eq!(sent_chunks(&receiver), vec![(1, true)]);

        // An aggregate whose header we get later is covered as well.
        let late = test_aggregate(10, &[1], 3);
        rig.track(&late);
        rig.receive(&late, peer_id, None, Some(late.piece(3, true)));
        rig.header_passes(&late, peer_id);
        assert!(rig.aggregate(&late).covered);
    }

    fn one_header_is_held_per_slot_and_aggregator(mut rig: Rig) {
        // A faulty aggregator signed two headers for the slot.
        let first = test_aggregate(rig.aggregator, &[0], 0);
        let second = test_aggregate(rig.aggregator, &[0], 1);
        assert_ne!(first.id, second.id);
        rig.track(&first);
        rig.track(&second);
        let (peer_1, _receiver_1) = rig.add_peer();
        let (peer_2, _receiver_2) = rig.add_peer();

        rig.receive(&first, peer_1, None, Some(first.piece(3, true)));
        rig.receive(&second, peer_2, None, Some(second.piece(3, true)));
        assert_eq!(rig.work(), vec!["header", "header"]);

        // We keep the first valid header, and stop tracking the other aggregate.
        rig.header_passes(&first, peer_1);
        assert!(rig.tracks(&first));
        assert!(!rig.tracks(&second));
        rig.header_passes(&second, peer_2);
        assert!(!rig.tracks(&second));
        assert_eq!(
            rig.service.held[&(SLOT, rig.aggregator)],
            first.id.header_root
        );

        // Messages about the other one are ignored from now on, without penalty.
        assert_eq!(
            rig.service.check_aggregate_id(&second.id),
            IdCheck::OtherHeld
        );
        rig.receive(&second, peer_2, None, Some(second.piece(4, true)));
        assert!(!rig.tracks(&second));
        assert!(rig.work().is_empty());
        assert!(rig.reports().is_empty());

        // Also from a peer that sends its first message about the slot and aggregator. It is
        // held to that aggregate though the message is dropped.
        let (peer_3, _receiver_3) = rig.add_peer();
        rig.receive(&second, peer_3, Some(metadata(&[1], &[])), None);
        assert!(rig.reports().is_empty());
        rig.receive(&first, peer_3, Some(metadata(&[1], &[])), None);
        assert_eq!(rig.reports(), vec![(peer_3, "waggle_second_aggregate_id")]);
    }

    fn a_peer_sends_one_aggregate_per_slot_and_aggregator(mut rig: Rig) {
        // Aggregates of the same slot and aggregator, of which we hold no header: an honest
        // aggregator signed at most one, and we can't tell which.
        let made_up = (0..4)
            .map(|seed| test_aggregate(rig.aggregator, &[0], seed))
            .collect::<Vec<_>>();
        let (peer_id, _receiver) = rig.add_peer();
        let (other, _other_receiver) = rig.add_peer();

        // A peer is held to the first one it sends a message about. Messages about another are
        // dropped, so it can't make us remember more than one, and each is penalized.
        for test in &made_up {
            rig.receive(test, peer_id, Some(metadata(&[1], &[])), None);
        }
        assert_eq!(rig.service.aggregates.len(), 1);
        assert!(rig.tracks(&made_up[0]));
        assert_eq!(
            rig.reports(),
            vec![(peer_id, "waggle_second_aggregate_id"); 3]
        );

        // Nothing of a dropped message is used: neither its chunk, nor its header.
        rig.receive(&made_up[1], peer_id, None, Some(made_up[1].piece(3, true)));
        assert!(!rig.tracks(&made_up[1]));
        assert!(rig.work().is_empty());
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_second_aggregate_id")]);

        // Its messages about the first one are still handled.
        rig.receive(&made_up[0], peer_id, Some(metadata(&[1, 2], &[])), None);
        assert_eq!(
            rig.aggregate(&made_up[0]).peers[&peer_id].has,
            Some(bitmap(&[1, 2]))
        );

        // Another peer may send another one, also one we track already, and is held to it.
        rig.receive(&made_up[1], other, Some(metadata(&[1], &[])), None);
        assert!(rig.tracks(&made_up[1]));
        assert!(rig.reports().is_empty());
        rig.receive(&made_up[0], other, Some(metadata(&[1], &[])), None);
        assert!(!rig.aggregate(&made_up[0]).peers.contains_key(&other));
        assert_eq!(rig.reports(), vec![(other, "waggle_second_aggregate_id")]);

        // Connecting again does not let a peer name another one.
        rig.service.peers.remove(&peer_id);
        rig.receive(&made_up[2], peer_id, Some(metadata(&[1], &[])), None);
        assert!(!rig.tracks(&made_up[2]));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_second_aggregate_id")]);

        // Aggregates of other aggregators are not affected.
        let another = test_aggregate(7, &[0], 0);
        rig.receive(&another, peer_id, Some(metadata(&[1], &[])), None);
        assert!(rig.tracks(&another));
        assert!(rig.reports().is_empty());

        // What a peer sent is forgotten with the tracking window of the slot.
        let after_window = SLOT + TRACKED_SLOTS_AFTER_OWN + 1;
        rig.set_now(SLOT_DURATION * after_window as u32 + DISPARITY);
        rig.service.clean_up();
        assert!(rig.service.received_ids.is_empty());
    }

    fn a_peer_is_sent_one_aggregate_per_slot_and_aggregator(mut rig: Rig) {
        // A faulty aggregator signed two headers for the slot. One peer announces the first,
        // which we request from it, and another the second.
        let first = test_aggregate(rig.aggregator, &[0], 0);
        let second = test_aggregate(rig.aggregator, &[0], 1);
        let (peer_1, receiver_1) = rig.add_peer();
        let (peer_2, _receiver_2) = rig.add_peer();
        let (peer_3, receiver_3) = rig.add_peer();
        rig.receive(&first, peer_1, Some(metadata(&[3], &[])), None);
        rig.receive(&second, peer_2, Some(metadata(&[3], &[])), None);
        let now = after_request_delay(rig.aggregate(&first));
        let mut peers = std::mem::take(&mut rig.service.peers);
        let host = rig.service.host.clone();
        rig.aggregate(&first)
            .request_missing_chunks(&mut peers, now, &host);
        rig.service.peers = peers;
        assert_eq!(requested_chunks(&receiver_1), vec![3]);

        // The second one's header is the one we come to hold.
        rig.receive(&second, peer_2, None, Some(second.piece(3, true)));
        rig.header_passes(&second, peer_2);
        assert!(!rig.tracks(&first));
        rig.service.try_inform_new_peer(peer_1);
        // As once the announcement interval has passed.
        rig.aggregate(&second).last_announced = None;
        rig.aggregate(&second).announcement_pending = true;
        rig.service.flush_announcements();

        // The peer we sent a message about the first one gets nothing about the second, which
        // it would drop, and penalize us for. The other peers do.
        assert!(sent(&receiver_1).is_empty());
        assert!(!sent(&receiver_3).is_empty());
        assert!(rig.aggregate(&second).peers[&peer_1].banned);
        assert!(!rig.aggregate(&second).peers[&peer_3].banned);
        assert!(rig.reports().is_empty());
    }

    fn a_published_aggregate_is_not_sent_to_a_peer_that_named_another(mut rig: Rig) {
        // A peer named an aggregate of our aggregator before we publish its aggregate.
        let ours = test_aggregate(rig.aggregator, &[0], 0);
        let made_up = test_aggregate(rig.aggregator, &[0], 1);
        let (peer_id, receiver) = rig.add_peer();
        let (_, other_receiver) = rig.add_peer();
        rig.receive(&made_up, peer_id, Some(metadata(&[1], &[])), None);

        rig.service
            .publish(NewAggregate {
                header: ours.verified.clone(),
                chunks: ours.chunks.clone(),
                publication: None,
            })
            .unwrap();
        rig.service.flush_announcements();
        assert!(sent(&receiver).is_empty());
        assert!(!sent(&other_receiver).is_empty());
    }

    fn a_held_aggregate_is_not_sent_to_a_peer_that_names_another_later(mut rig: Rig) {
        // We hold the header of an aggregate. A peer then sends its first message of the slot
        // and aggregator, about another one.
        let held = test_aggregate(rig.aggregator, &[0], 0);
        let other = test_aggregate(rig.aggregator, &[0], 1);
        rig.hold(&held, &[3]);
        let (peer_id, receiver) = rig.add_peer();
        let (other_peer, other_receiver) = rig.add_peer();
        rig.receive(&other, peer_id, Some(metadata(&[1], &[])), None);
        assert!(!rig.tracks(&other));
        assert!(rig.reports().is_empty());

        // The peer is sent nothing about the one we hold from then on, as if it had named the
        // other one before we held this one.
        assert!(rig.aggregate(&held).peers[&peer_id].banned);
        rig.service.try_inform_new_peer(peer_id);
        rig.service.try_inform_new_peer(other_peer);
        // As once the announcement interval has passed.
        rig.aggregate(&held).last_announced = None;
        rig.aggregate(&held).announcement_pending = true;
        rig.service.flush_announcements();
        assert!(sent(&receiver).is_empty());
        assert!(!sent(&other_receiver).is_empty());

        // A peer that names the one we hold is not affected.
        rig.receive(&held, other_peer, Some(metadata(&[1], &[])), None);
        assert!(!rig.aggregate(&held).peers[&other_peer].banned);
    }

    fn a_message_of_a_previous_connection_holds_its_sender_to_its_aggregate(mut rig: Rig) {
        // A faulty aggregator signed two headers for the slot.
        let first = test_aggregate(rig.aggregator, &[0], 0);
        let second = test_aggregate(rig.aggregator, &[0], 1);
        let ineligible = test_aggregate(rig.no_aggregator, &[0], 0);
        let (peer_id, _receiver) = rig.add_peer();
        let announcement = |test: &TestAggregate, connection_id| TopicEvent::Pieces {
            peer_id,
            connection_id,
            pieces: ObjectPieces {
                object_id: Bytes::from(test.id.to_ssz()),
                metadata: Some(wire_metadata(&metadata(&[1], &[])).to_ssz().into()),
                pieces: None,
            },
        };

        // The peer connected again, and what it sent on its previous connection is delivered
        // after we heard of the new one. That is ignored, but for the aggregate it names.
        peer_on_connection(&mut rig.service.peers, peer_id, connection(1)).unwrap();
        for test in [&first, &ineligible] {
            let event = announcement(test, connection(0));
            rig.service.handle_waggle_event(event).unwrap();
        }
        assert!(rig.service.aggregates.is_empty());
        assert!(rig.reports().is_empty());
        assert_eq!(
            rig.service.received_ids[&(SLOT, rig.aggregator)][&peer_id],
            first.id.header_root
        );
        // One whose ID does not pass its checks is not received, as on the newest connection.
        let ineligible_key = (SLOT, rig.no_aggregator);
        assert!(!rig.service.received_ids.contains_key(&ineligible_key));

        // So the peer can't name another one of the slot and aggregator on its new connection.
        let event = announcement(&second, connection(1));
        rig.service.handle_waggle_event(event).unwrap();
        assert!(!rig.tracks(&second));
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_second_aggregate_id")]);
        let event = announcement(&first, connection(1));
        rig.service.handle_waggle_event(event).unwrap();
        assert!(rig.tracks(&first));
        assert!(rig.reports().is_empty());

        // Nor does a second one of its previous connection go unnoticed.
        let event = announcement(&second, connection(0));
        rig.service.handle_waggle_event(event).unwrap();
        assert_eq!(rig.reports(), vec![(peer_id, "waggle_second_aggregate_id")]);
    }

    fn untracked_aggregates_are_only_tracked_if_their_id_passes(mut rig: Rig) {
        let (peer_id, _receiver) = rig.add_peer();

        // An aggregate of an aggregator of its slot is tracked from the first message about it,
        // which may be an announcement or bring a chunk.
        let test = test_aggregate(rig.aggregator, &[0], 0);
        assert_eq!(rig.service.check_aggregate_id(&test.id), IdCheck::Track);
        rig.receive(&test, peer_id, Some(metadata(&[1], &[])), None);
        assert!(rig.tracks(&test));
        assert!(rig.reports().is_empty());

        // No eligible aggregator can have signed the header of this one, as far as we can
        // tell, so it is not tracked. Its sender is not penalized: on another fork, its
        // aggregator can be eligible.
        let ineligible = test_aggregate(rig.no_aggregator, &[0], 0);
        assert_eq!(
            rig.service.check_aggregate_id(&ineligible.id),
            IdCheck::Ignore
        );
        rig.receive(&ineligible, peer_id, None, Some(ineligible.piece(3, true)));
        assert!(!rig.tracks(&ineligible));
        assert!(rig.work().is_empty());
        assert!(rig.reports().is_empty());

        // Nor is one of a future slot tracked. It is dropped without penalty, whoever its
        // aggregator is.
        for aggregator_index in [rig.aggregator, rig.no_aggregator] {
            let id = AggregateId {
                slot: SLOT + 1,
                aggregator_index,
                ..test.id
            };
            assert_eq!(rig.service.check_aggregate_id(&id), IdCheck::Ignore);
        }

        // Nor one on the topic of another fork digest than the one at its slot.
        let fork_digest = rig.service.fork_digest;
        rig.service.fork_digest = [0xff; 4];
        assert_eq!(rig.service.check_aggregate_id(&test.id), IdCheck::Ignore);
        rig.service.fork_digest = fork_digest;
        assert_eq!(rig.service.check_aggregate_id(&test.id), IdCheck::Track);

        // Nor one whose tracking window has ended.
        let after_window = SLOT + TRACKED_SLOTS_AFTER_OWN + 1;
        rig.set_now(SLOT_DURATION * after_window as u32 + DISPARITY);
        assert_eq!(rig.service.check_aggregate_id(&test.id), IdCheck::Ignore);
    }

    fn a_published_aggregate_is_pushed_and_announced(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        let (_, receiver_1) = rig.add_peer();
        let (_, receiver_2) = rig.add_peer();

        rig.service
            .publish(NewAggregate {
                header: test.verified.clone(),
                chunks: test.chunks.clone(),
                publication: None,
            })
            .unwrap();

        // We have every chunk, so nothing is handed to the beacon processor.
        assert!(rig.work().is_empty());
        assert!(rig.aggregate(&test).complete);
        assert_eq!(rig.service.held[&(SLOT, 7)], test.id.header_root);
        // With two peers, every chunk is pushed to both. The first one each gets brings the
        // header, and what we have.
        for receiver in [&receiver_1, &receiver_2] {
            let messages = sent(receiver);
            assert_eq!(messages.len(), TOTAL_PROOF_CHUNKS);
            for (position, message) in messages.iter().enumerate() {
                let piece = message.piece.as_ref().unwrap();
                assert_eq!(piece.signed_header.is_empty(), position != 0);
                assert_eq!(message.metadata.is_some(), position == 0);
            }
        }

        // A peer that subscribes later is told what we have, with the next flush: its send
        // queue may not hold an announcement of every aggregate at once.
        let (late, late_receiver) = rig.add_peer();
        rig.service.try_inform_new_peer(late);
        assert!(sent(&late_receiver).is_empty());
        assert!(rig.aggregate(&test).announcement_pending);
        // As once the announcement interval has passed.
        rig.aggregate(&test).last_announced = None;
        rig.service.flush_announcements();
        assert!(!rig.aggregate(&test).announcement_pending);
        let messages = sent(&late_receiver);
        assert_eq!(messages.len(), 1);
        assert!(messages[0].metadata.as_ref().unwrap().request.is_zero());
        assert_eq!(
            indices(&messages[0].metadata.as_ref().unwrap().have).len(),
            TOTAL_PROOF_CHUNKS
        );

        // Another aggregate of the aggregator for the slot is not published.
        let equivocation = test_aggregate(7, &[0], 1);
        rig.service
            .publish(NewAggregate {
                header: equivocation.verified.clone(),
                chunks: equivocation.chunks.clone(),
                publication: None,
            })
            .unwrap();
        assert!(!rig.tracks(&equivocation));
    }

    /// A peer must not be sent a chunk twice, and it penalizes us if it is. So what it was sent
    /// is remembered while it is away, as long as the aggregate is tracked.
    fn a_peer_that_comes_back_is_not_sent_its_chunks_again(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        let (peer_id, receiver) = rig.add_peer();
        rig.service
            .publish(NewAggregate {
                header: test.verified.clone(),
                chunks: test.chunks.clone(),
                publication: None,
            })
            .unwrap();
        // The only peer is pushed every chunk.
        assert_eq!(sent_chunks(&receiver).len(), TOTAL_PROOF_CHUNKS);

        // It leaves, and a clean up passes.
        let peer = rig.service.peers.remove(&peer_id).unwrap();
        rig.service.clean_up();
        assert!(rig.aggregate(&test).peers.contains_key(&peer_id));

        // It comes back. No chunk was pushed to `PUSH_PEERS` peers yet, so all of them are
        // still to be pushed, but not to this peer.
        rig.service.peers.insert(peer_id, peer);
        rig.service.try_inform_new_peer(peer_id);
        assert!(sent_chunks(&receiver).is_empty());
    }

    fn aggregates_are_dropped_after_their_tracking_window(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[1]);
        let clean_up_at = |rig: &mut Rig, slot: Slot| {
            rig.set_now(SLOT_DURATION * slot as u32 + DISPARITY);
            rig.service.clean_up();
        };

        // Tracked through the slot of the first block that can include the aggregate.
        clean_up_at(&mut rig, SLOT + TRACKED_SLOTS_AFTER_OWN);
        assert!(rig.tracks(&test));
        assert!(rig.service.held.contains_key(&(SLOT, 7)));

        clean_up_at(&mut rig, SLOT + TRACKED_SLOTS_AFTER_OWN + 1);
        assert!(!rig.tracks(&test));
        assert!(rig.service.held.is_empty());
    }

    /// Lets every chunk of `test` that we lack be requested from now on, as once `REQUEST_DELAY`
    /// has passed, and requests them.
    fn request_after_the_delay(rig: &mut Rig, test: &TestAggregate) {
        let aggregate = rig.aggregate(test);
        if let Some(tracked_since) = aggregate.tracked_since.checked_sub(REQUEST_DELAY) {
            aggregate.tracked_since = tracked_since;
        }
        rig.service.request_missing_chunks();
    }

    /// A peer that answers a request in time makes up for one it left unanswered, down to none.
    /// A chunk that arrives after its request timed out, or that we did not ask the peer for,
    /// does not.
    fn an_answer_in_time_makes_up_for_an_unanswered_request(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[0]);
        let (peer_id, receiver) = rig.add_peer();
        rig.service
            .peers
            .get_mut(&peer_id)
            .unwrap()
            .unanswered_requests = 1;
        let unanswered = |rig: &Rig| rig.service.peers[&peer_id].unanswered_requests;

        // The peer is asked for each chunk it announces, and sends it in time.
        for (have, expected) in [(&[1][..], 0), (&[1, 2], 0)] {
            rig.receive(&test, peer_id, Some(metadata(have, &[])), None);
            let _ = sent(&receiver);
            request_after_the_delay(&mut rig, &test);
            let requested = requested_chunks(&receiver);
            assert_eq!(requested, have[have.len() - 1..]);
            rig.receive(&test, peer_id, None, Some(test.piece(requested[0], false)));
            assert_eq!(unanswered(&rig), expected);
        }

        // It is asked for the next one, which it does not send in time. Another peer has the
        // chunk too, and is asked instead.
        rig.receive(&test, peer_id, Some(metadata(&[1, 2, 3], &[])), None);
        let _ = sent(&receiver);
        request_after_the_delay(&mut rig, &test);
        assert_eq!(requested_chunks(&receiver), vec![3]);
        let (other, other_receiver) = rig.add_peer();
        rig.receive(&test, other, Some(metadata(&[3], &[])), None);
        let _ = sent(&other_receiver);
        let aggregate = rig.aggregate(&test);
        let timeout = aggregate.request_timeout();
        if let Chunk::Unknown {
            requested: ChunkRequest::Pending { deadline, .. },
        } = &mut aggregate.chunks[3]
        {
            *deadline = deadline.checked_sub(timeout).unwrap();
        }
        rig.service.request_missing_chunks();
        assert_eq!(unanswered(&rig), 1);
        assert_eq!(requested_chunks(&other_receiver), vec![3]);
        assert!(sent(&receiver).is_empty());

        // Its late answer makes up for nothing, nor does a chunk it was not asked for.
        rig.receive(&test, peer_id, None, Some(test.piece(3, false)));
        rig.receive(&test, peer_id, None, Some(test.piece(5, false)));
        assert!(rig.holds_chunk(&test, 3) && rig.holds_chunk(&test, 5));
        assert_eq!(unanswered(&rig), 1);
        // Nor does an answer to a request of it that timed out and was not made again.
        rig.aggregate(&test).chunks[6] = Chunk::Unknown {
            requested: ChunkRequest::TimedOut { peer_id },
        };
        rig.receive(&test, peer_id, None, Some(test.piece(6, false)));
        assert_eq!(unanswered(&rig), 1);
        assert_eq!(rig.service.peers[&other].unanswered_requests, 0);
        assert!(rig.reports().is_empty());
    }

    /// What a peer left unanswered is halved whenever the tracking window moves on.
    fn unanswered_requests_are_forgiven_over_a_few_slots(mut rig: Rig) {
        let (peer_id, _receiver) = rig.add_peer();
        rig.service
            .peers
            .get_mut(&peer_id)
            .unwrap()
            .unanswered_requests = 5;
        for expected in [2, 1, 0, 0] {
            rig.service.clean_up();
            assert_eq!(rig.service.peers[&peer_id].unanswered_requests, expected);
        }
    }

    /// An aggregate the node would ignore once complete, as one it saw or holds covers it, is
    /// not requested once its header is held. The chunks we hold of it are still served.
    fn aggregates_the_node_would_ignore_are_not_requested(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.state.lock().unwrap().covered.push(test.id);
        rig.track(&test);
        let (peer_id, receiver) = rig.add_peer();

        rig.receive(
            &test,
            peer_id,
            Some(metadata(&[3, 4, 5], &[])),
            Some(test.piece(3, true)),
        );
        rig.header_passes(&test, peer_id);
        assert!(rig.holds_chunk(&test, 3));
        assert!(rig.aggregate(&test).covered);
        let _ = sent(&receiver);
        request_after_the_delay(&mut rig, &test);
        assert!(requested_chunks(&receiver).is_empty());
        assert!(rig.aggregate(&test).next_request_at().is_none());

        let (requester, requester_receiver) = rig.add_peer();
        rig.receive(&test, requester, Some(metadata(&[], &[3])), None);
        assert_eq!(sent_chunks(&requester_receiver), vec![(3, true)]);
        assert!(rig.reports().is_empty());
    }

    /// Once the node comes to cover an aggregate whose chunks are being requested, as one of its
    /// aggregators proved one with all of its attesters, no further chunk is requested. The node
    /// is asked only when a request is about to be made.
    fn an_aggregate_the_node_comes_to_cover_is_no_longer_requested(mut rig: Rig) {
        let test = test_aggregate(7, &[0], 0);
        rig.hold(&test, &[0]);
        let (peer_id, receiver) = rig.add_peer();
        rig.receive(&test, peer_id, Some(metadata(&[1, 2], &[])), None);
        let _ = sent(&receiver);
        let asks = |rig: &Rig| rig.state.lock().unwrap().coverage_asks;

        request_after_the_delay(&mut rig, &test);
        let requested = requested_chunks(&receiver);
        assert_eq!(requested.len(), 1);
        assert_eq!(asks(&rig), 1);
        // The peer is busy with that request, so nothing is about to be requested.
        rig.service.request_missing_chunks();
        assert_eq!(asks(&rig), 1);

        rig.state.lock().unwrap().covered.push(test.id);
        rig.receive(&test, peer_id, None, Some(test.piece(requested[0], false)));
        rig.service.request_missing_chunks();
        assert!(requested_chunks(&receiver).is_empty());
        assert!(rig.aggregate(&test).covered);
        assert!(rig.aggregate(&test).next_request_at().is_none());
        assert_eq!(asks(&rig), 2);
    }
}
