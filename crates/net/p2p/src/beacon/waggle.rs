//! PQ aggregates over Waggle (EIP-8529, "WOOF: Fast leanVM Proof Broadcast"),
//! as the pq-devnet-2-waggle networks and Lighthouse's `pq-devnet-2-waggle`
//! branch broadcast them.
//!
//! Every held PQ fork digest gets a Waggle subscription to its
//! `beacon_aggregate_and_proof` topic, under the name gossipsub gives that
//! topic before PQ, and an [`AggregateDisseminationService`] that
//! disseminates the aggregates on it ([`sync`] keeps the two in step with the
//! digests the fork schedule holds). A PQ digest has no gossipsub aggregate
//! topic ([`super::topics::PQ_TOPIC_KINDS`]): Waggle is the only way a PQ
//! aggregate travels.
//!
//! [`NodeHost`] is how a service reaches the node. A header is checked on a
//! blocking thread straight off the [`Store`] (`aggregate_header_checks`),
//! drawing from the attestation permit pool, as soon as it arrives with a
//! chunk: its sender is penalized for an invalid one, and the chunks are
//! forwarded from then on. A complete aggregate goes to the P2P actor, which
//! writes the seen cache: it reassembles the proof, checks the vote and the
//! proof on a blocking thread (`aggregate_completion_checks`), records the
//! aggregate as seen and hands it on to the aggregate pool and the chain
//! actor. An invalid complete aggregate costs nobody a penalty, as the EIP
//! has it: every chunk of it was valid against its header. One whose vote
//! block is not imported yet is checked again a few times
//! ([`VOTE_BLOCK_RECHECK_DELAY`]), as a gossip vote is parked. Before a
//! service asks peers for an aggregate's chunks, the host reads the seen
//! cache and the aggregate pool for whether the actor would ignore it once
//! complete ([`covered_by_node`]), and the service stops fetching it if so.
//!
//! Telemetry (`pq.aggregate_*`) names a Waggle aggregate by its `AggregateID`
//! and takes its receipt where the aggregate is first whole, here.

use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant as StdInstant};

use ethlambda_network_api::AggregateArrival;
use ethlambda_state_transition::beacon::gossip::pq::{
    CheckedHeader, aggregate_completion_checks, aggregate_header_checks,
    aggregators_in_head_window, is_invalid_on_every_fork, is_pq_upgrade_finalized,
};
use ethlambda_state_transition::beacon::gossip::{IgnoreReason, Outcome, RejectReason};
use ethlambda_state_transition::beacon::helpers::pq::slot_aggregators;
use ethlambda_storage::{CacheKey, Store, pools::PooledPqAggregate};
use ethlambda_types::beacon::constants::MAXIMUM_GOSSIP_CLOCK_DISPARITY;
use ethlambda_types::beacon::containers::pq::{
    Attestation, AttestationProof, SignedAggregateHeader, SignedPqAggregate,
};
use ethlambda_types::beacon::containers::proof_chunks::{
    AggregateId, AggregatePiece, ProofChunk, build_proof_chunks, proof_from_chunks,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{
    CommitteeIndex, Epoch, ForkDigest, Root, Slot, ValidatorIndex,
};
use ethlambda_types::time::unix_now_ms;
use libp2p::PeerId;
use libp2p::swarm::ConnectionId;
use spawned_concurrency::message::Message;
use spawned_concurrency::tasks::{ActorRef, Context, Handler};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::fork_schedule::ForkSchedule;
use super::topics::{BEACON_AGGREGATE_AND_PROOF, topic_name};
use super::verdict::guarded;
use super::waggle_aggregates::{
    AggregateDisseminationMessage, AggregateDisseminationService, AggregateOutcome, Eligibility,
    HeaderRejection, Host, HostError, NewAggregate, PeerPenalties, Penalty,
    time_to_next_tracking_window, tracked_slots,
};
use crate::swarm_adapter::SwarmHandle;
use crate::waggle::{self as transport, PieceSender};
use crate::{P2PServer, SharedSeenAggregates, Wire};

/// How many messages a service's mailbox holds: peer subscriptions and check
/// results. A full mailbox drops the message, as Lighthouse's does.
const SERVICE_MAILBOX: usize = 1024;

/// How many messages the transport queues for one peer, and from one peer, on
/// a topic (Lighthouse's `WAGGLE_QUEUE_LEN`). A slot has up to 64 aggregates,
/// each tracked for three slots, and a peer that subscribes is told what this
/// node has of every one of them.
const QUEUE_LEN: NonZeroUsize = NonZeroUsize::new(1024).expect("1024 is non-zero");

/// The Waggle topic of `digest`'s aggregates: gossipsub's topic name.
pub(crate) fn topic_id(digest: ForkDigest) -> Vec<u8> {
    topic_name(digest, BEACON_AGGREGATE_AND_PROOF).into_bytes()
}

/// The transport's configuration on the beacon wire: messages as long as the
/// largest piece compresses to at worst, with room for the id and metadata,
/// and only the aggregate topics of `schedule`'s PQ digests accepted.
pub(crate) fn transport_config(schedule: Option<&ForkSchedule>) -> transport::Config {
    let max_piece = snap::raw::max_compress_len(AggregatePiece::max_ssz_len());
    let whitelist = schedule
        .map(|schedule| {
            schedule
                .entries()
                .iter()
                .filter(|entry| entry.fork == ForkName::Pq)
                .map(|entry| topic_id(entry.digest))
                .collect()
        })
        .unwrap_or_default();
    transport::Config::default()
        .set_max_send_queue_limit(QUEUE_LEN)
        .set_max_receive_queue_len(QUEUE_LEN)
        .set_max_protobuf_size(max_piece + 1024)
        .set_topic_whitelist(Some(whitelist))
}

/// The services of the held PQ digests, and the peers that subscribed to a
/// topic before its service started.
#[derive(Default)]
pub(crate) struct WaggleTopics {
    services: HashMap<ForkDigest, Service>,
    early: HashMap<Vec<u8>, HashMap<PeerId, (ConnectionId, PieceSender)>>,
    penalties: Arc<Mutex<PeerPenalties>>,
}

struct Service {
    messages: mpsc::Sender<AggregateDisseminationMessage>,
    /// Dropping it stops the service, which unsubscribes from the topic.
    _stop: oneshot::Sender<()>,
}

/// Start a service for every held PQ digest that has none, and stop the
/// services of the digests no longer held. Idempotent, so it runs after every
/// fork-schedule advance, the first of which is at startup.
pub(crate) fn sync(server: &mut P2PServer, ctx: &Context<P2PServer>) {
    let Wire::Beacon(wire) = &server.wire else {
        return;
    };
    let held: Vec<ForkDigest> = wire
        .held_topics()
        .filter(|topics| topics.pq)
        .map(|topics| topics.fork_digest)
        .collect();
    let schedule = wire.schedule.clone();
    let (slot_duration_ms, genesis_time) = (wire.config.slot_duration_ms, wire.genesis_time);

    server.waggle.services.retain(|digest, _| {
        let keep = held.contains(digest);
        if !keep {
            info!(fork_digest = %hex::encode(digest), "Stopped disseminating aggregates over Waggle");
        }
        keep
    });
    for digest in held {
        if server.waggle.services.contains_key(&digest) {
            continue;
        }
        let topic = topic_id(digest);
        let (messages, mailbox) = mpsc::channel(SERVICE_MAILBOX);
        let (stop, stopped) = oneshot::channel();
        let early = server.waggle.early.remove(&topic).unwrap_or_default();
        let host = NodeHost {
            store: server.store.clone(),
            schedule: schedule.clone(),
            slot_duration: Duration::from_millis(slot_duration_ms.max(1)),
            genesis_time,
            messages: messages.clone(),
            permits: server.attestation_validation_permits.clone(),
            actor: ctx.actor_ref(),
            swarm: server.swarm_handle.clone(),
            penalties: server.waggle.penalties.clone(),
            aggregators: HeadAggregators::new(server.store.clone()),
            seen_aggregates: server.seen_aggregates.clone(),
        };
        // Read before the first message about an aggregate needs it.
        host.read_aggregators();
        let (reply, subscription) = oneshot::channel();
        server.swarm_handle.waggle_subscribe(topic, reply);
        tokio::spawn(async move {
            match subscription.await {
                Ok(Some(events)) => AggregateDisseminationService::spawn(
                    digest, mailbox, events, stopped, early, host,
                ),
                _ => {
                    warn!(fork_digest = %hex::encode(digest), "Could not subscribe to the Waggle aggregate topic")
                }
            }
        });
        info!(fork_digest = %hex::encode(digest), "Disseminating aggregates over Waggle");
        server.waggle.services.insert(
            digest,
            Service {
                messages,
                _stop: stop,
            },
        );
    }
}

/// Hand a Waggle behaviour event to its topic's service: a peer that
/// subscribed to us is one the service can send to. A subscription that ended
/// needs no message, as the service sees its sender close.
pub(crate) fn on_event(server: &mut P2PServer, event: transport::Event) {
    match event {
        transport::Event::Subscribed {
            peer_id,
            connection_id,
            topic_id,
            sender,
        } => {
            let service = server
                .waggle
                .services
                .iter()
                .find(|(digest, _)| self::topic_id(**digest) == topic_id);
            match service {
                Some((_, service)) => {
                    let message = AggregateDisseminationMessage::PeerSubscribed {
                        peer_id,
                        connection_id,
                        sender,
                    };
                    let _ = service
                        .messages
                        .try_send(message)
                        .inspect_err(|err| debug!(%err, %peer_id, "Waggle service mailbox full"));
                }
                None => {
                    server
                        .waggle
                        .early
                        .entry(topic_id)
                        .or_default()
                        .insert(peer_id, (connection_id, sender));
                }
            }
        }
        transport::Event::Unsubscribed {
            peer_id,
            connection_id,
            topic_id,
        } => {
            if let Some(peers) = server.waggle.early.get_mut(&topic_id)
                && peers
                    .get(&peer_id)
                    .is_some_and(|(connection, _)| *connection == connection_id)
            {
                peers.remove(&peer_id);
            }
        }
    }
}

/// Disseminate a validator client's aggregate, whose header and proof the
/// Beacon API checked, on the Waggle topic of its slot's digest: its proof
/// split into chunks for that topic's service, which pushes them to peers and
/// sends the header along with the first. Once the service's mailbox took it,
/// the aggregate is recorded as seen and handed on as a peer's accepted one
/// is, since Waggle never brings a node its own aggregate back. One the seen
/// cache already covers is not published, as peers would ignore it
/// (Lighthouse's rule).
///
/// One the mailbox does not take, full or closed, was not broadcast, so it is
/// neither recorded as seen nor its attesters as broadcast: that would refuse
/// it when it is published again, and keep this node's other aggregators from
/// broadcasting theirs. It is still kept in the pool, for this node's blocks,
/// and its vote still goes to fork choice, for `voters`: it was checked as any
/// other, and may never be published again.
///
/// Telemetry's publication record opens here, at `handoff`, and travels with
/// the aggregate into the service's mailbox: the service gives it its result
/// and closes it, once a peer's send queue first takes something of the
/// aggregate. One refused here (the seen cache, the mailbox) closes here.
pub(crate) fn publish(
    server: &mut P2PServer,
    aggregate: SignedPqAggregate,
    committee_index: CommitteeIndex,
    signers: Vec<ValidatorIndex>,
    voters: Vec<ValidatorIndex>,
    handoff: Option<ethlambda_telemetry::pq_events::Point>,
) {
    use ethlambda_telemetry::pq_events::{self, duty, waggle as telemetry};

    let SignedPqAggregate {
        signed_aggregate_header,
        proof,
    } = aggregate;
    let header = CheckedHeader::proven(signed_aggregate_header, committee_index, signers);
    let (slot, aggregator_index) = (header.aggregate().data.slot, header.aggregator_index());
    // A publication that fails before the service is handed anything settles
    // this node's duty for the aggregate, as on gossipsub.
    let proof_key = duty::proof_key(&proof);
    let refused = |reason: &'static str| {
        if let Some(proof_key) = proof_key {
            duty::broadcast_refused(proof_key, aggregator_index, reason);
        }
    };
    let Some(digest) = server
        .wire
        .beacon()
        .and_then(|beacon| beacon.publish_digest(slot))
    else {
        warn!(
            slot,
            aggregator_index, "No held fork digest covers this aggregate's slot; not publishing"
        );
        refused("other");
        return;
    };
    let Some(service) = server.waggle.services.get(&digest) else {
        warn!(
            slot,
            aggregator_index,
            fork_digest = %hex::encode(digest),
            "No Waggle aggregate topic for this aggregate's digest; not publishing"
        );
        refused("other");
        return;
    };
    let chunks = match build_proof_chunks(&proof) {
        Ok((chunks, _)) => chunks.into_iter().map(Arc::new).collect(),
        Err(err) => {
            warn!(slot, aggregator_index, %err, "Could not split an aggregate's proof into chunks");
            refused("other");
            return;
        }
    };
    let (key, bits) = (header.seen_key(), header.aggregation_bits());
    let seen = server
        .seen_aggregates
        .read()
        .expect("seen aggregates lock poisoned")
        .is_covered_or_seen(&key, &bits);
    let header = Arc::new(header);
    let mut publication = handoff.or_else(pq_events::point).and_then(|handoff| {
        // Waggle names an aggregate by its `AggregateID`, where gossipsub
        // names a message by its ID.
        let id = AggregateId::of(&header.signed_header.message);
        let message = telemetry_message(digest, &id);
        let metadata = super::pq::aggregate_metadata(header.aggregate(), proof.len(), None, None);
        let extra = duty::publication_metadata(slot, Some(aggregator_index), &proof);
        telemetry::Publication::open(
            message,
            handoff,
            metadata,
            extra,
            slot,
            aggregator_index,
            proof_key,
        )
    });
    if seen {
        debug!(
            slot,
            aggregator_index, "Aggregate already seen; not publishing it over Waggle"
        );
        if let Some(publication) = publication {
            publication.refused("duplicate_suppressed", "duplicate", None);
        }
        return;
    }
    if let Some(publication) = &mut publication {
        publication.entering_mailbox();
    }
    let message = AggregateDisseminationMessage::NewAggregate(NewAggregate {
        header: header.clone(),
        chunks,
        publication,
    });
    match service.messages.try_send(message) {
        Ok(()) => {
            debug!(
                slot,
                aggregator_index, "Publishing an aggregate over Waggle"
            );
            // Nothing was recorded since it was read above: this actor is the
            // cache's only writer.
            server
                .seen_aggregates
                .write()
                .expect("seen aggregates lock poisoned")
                .record_parts(&key, &bits);
            hand_on(server, &header, voters, proof, StdInstant::now());
        }
        Err(err) => {
            warn!(slot, aggregator_index, %err, "Waggle service mailbox unavailable; aggregate not published");
            let (reason, message) = match err {
                mpsc::error::TrySendError::Full(message) => ("queue_full", message),
                mpsc::error::TrySendError::Closed(message) => ("shutdown", message),
            };
            // The mailbox hands the aggregate back, and its record with it.
            if let AggregateDisseminationMessage::NewAggregate(NewAggregate {
                publication: Some(publication),
                ..
            }) = message
            {
                publication.refused("failed", reason, Some(reason));
            }
            pool_aggregate(server, &header, proof);
            forward_vote(server, &header, voters, StdInstant::now());
        }
    }
}

/// Telemetry's typed reference of the aggregate `id` on the Waggle topic of
/// `digest`: what the topic's dissemination service names it by too.
fn telemetry_message(digest: ForkDigest, id: &AggregateId) -> serde_json::Value {
    let topic = topic_name(digest, BEACON_AGGREGATE_AND_PROOF);
    ethlambda_telemetry::pq_events::waggle::message(
        &topic,
        id.slot,
        id.aggregator_index,
        &id.header_root.0,
    )
}

/// The aggregators of every slot of the head state's window, which the
/// service checks the aggregator of each aggregate it hears of against.
///
/// Reading them takes the head state, which can be a rebuild from storage, so
/// they are read on a blocking task rather than the service's, once at the
/// start and again whenever the head moves, or a slot of an epoch past the
/// head's window is asked about, which takes the head state advanced to that
/// epoch. Until a read ends, the head state itself answers for the slot asked
/// about if it is cached, as that of a block just imported is. The window of
/// the head before never does: after a reorg, or an epoch on, its aggregators
/// are others. With neither at hand the answer is
/// [`Eligibility::Pending`], and the service keeps the message until the read
/// ended: a peer announces an aggregate to us only so often, so one turned
/// away may not be heard of again. A read that fails is tried again for the
/// next message that arrives, which waits for it as well, and not for those
/// that waited for the failed one, or they would keep reads of a state that
/// can't be read going for as long as their slots are tracked.
struct HeadAggregators {
    store: Store,
    window: Arc<RwLock<AggregatorWindow>>,
    /// Whether a blocking task is reading the window, so that one at most is.
    refreshing: Arc<AtomicBool>,
    /// Notified once a read ended, see [`Host::aggregators_read`].
    read_ended: Arc<Notify>,
}

/// The aggregators of a head's window, see [`aggregators_in_head_window`].
#[derive(Default)]
struct AggregatorWindow {
    /// The head they were read off, `None` until one was. Recorded for a head
    /// before PQ too, which has none, so that it is not read again.
    head_root: Option<Root>,
    /// Each slot's aggregators, sorted.
    by_slot: HashMap<Slot, Vec<ValidatorIndex>>,
    /// The epochs a read was for. A slot of one of them that is not in
    /// `by_slot` is out of the head's reach, and is not read for again.
    epochs: HashSet<Epoch>,
    /// The head whose state the last read could not read, until the next read
    /// starts.
    unreadable: Option<Root>,
}

impl HeadAggregators {
    fn new(store: Store) -> Self {
        Self {
            store,
            window: Arc::default(),
            refreshing: Arc::default(),
            read_ended: Arc::default(),
        }
    }

    /// Whether `aggregator_index` can aggregate at `slot`, by the head's
    /// state, see [`Host::is_eligible_aggregator`]: by its window, if that was
    /// read since the head moved. Else by the state, if it is cached, while
    /// the window is read again. [`Eligibility::Pending`] while neither is at
    /// hand, and [`Eligibility::Unknown`] once a read found that the head does
    /// not reach the slot.
    ///
    /// A `replayed` message, one that waited for a read, gets
    /// [`Eligibility::Unknown`] too if that read failed, and no other is started
    /// for it. One that just arrived starts the next read and waits for it.
    ///
    /// The head's root is a point read of one metadata row; the head's block
    /// isn't decoded, as `Store::beacon_head` would.
    fn eligibility(
        &self,
        slot: Slot,
        aggregator_index: ValidatorIndex,
        replayed: bool,
    ) -> Eligibility {
        let among = |aggregators: &[ValidatorIndex]| {
            // Sorted, in the window and as read off the state.
            if aggregators.binary_search(&aggregator_index).is_ok() {
                Eligibility::Eligible
            } else {
                Eligibility::Ineligible
            }
        };
        let Ok(head_root) = self.store.head() else {
            return Eligibility::Unknown;
        };
        let epoch = slot / preset::slots_per_epoch();
        let gave_up = {
            let window = self.window.read().expect("aggregator window poisoned");
            if window.head_root == Some(head_root) {
                if let Some(aggregators) = window.by_slot.get(&slot) {
                    return among(aggregators);
                }
                if window.epochs.contains(&epoch) {
                    return Eligibility::Unknown;
                }
            }
            replayed && window.unreadable == Some(head_root)
        };
        if !gave_up {
            self.refresh(head_root, epoch);
        }
        let advanced = CacheKey::CheckpointState {
            epoch,
            root: head_root,
        };
        let cached = [CacheKey::BlockState(head_root), advanced]
            .into_iter()
            .find_map(|key| slot_aggregators(&*self.store.cached_state(key)?, slot));
        match cached {
            Some(aggregators) => among(&aggregators),
            None if gave_up => Eligibility::Unknown,
            None => Eligibility::Pending,
        }
    }

    /// Reads the window of the head `head_root`, and the slots of `epoch` if
    /// that is past it, on a blocking task, unless one is already at a read. A
    /// head whose state can't be read leaves the window as it is, for the next
    /// check to read again.
    fn refresh(&self, head_root: Root, epoch: Epoch) {
        if self
            .refreshing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        // Moved into the task, so the read ends however the task does,
        // panicking or never run, and only after the window is written.
        let read = WindowRead {
            head_root,
            epoch,
            window: self.window.clone(),
            refreshing: self.refreshing.clone(),
            ended: self.read_ended.clone(),
        };
        // What failed before is being read again, so what waits from now on,
        // and what still waited for the failed read, waits for this one.
        self.window
            .write()
            .expect("aggregator window poisoned")
            .unreadable = None;
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            let found = aggregators_in_head_window(&store, read.head_root, read.epoch);
            if let Some(by_slot) = found {
                read.record(by_slot);
            }
        });
    }
}

/// A read of the window of the head `head_root` for `epoch`, which ends when
/// this is dropped.
struct WindowRead {
    head_root: Root,
    epoch: Epoch,
    window: Arc<RwLock<AggregatorWindow>>,
    refreshing: Arc<AtomicBool>,
    ended: Arc<Notify>,
}

impl WindowRead {
    /// Records what the read found: beside what was read off the same head for
    /// other epochs, in place of another head's window.
    fn record(&self, by_slot: HashMap<Slot, Vec<ValidatorIndex>>) {
        let mut window = self.window.write().expect("aggregator window poisoned");
        if window.head_root != Some(self.head_root) {
            *window = AggregatorWindow {
                head_root: Some(self.head_root),
                ..Default::default()
            };
        }
        for (slot, aggregators) in by_slot {
            window.by_slot.entry(slot).or_insert(aggregators);
        }
        window.epochs.insert(self.epoch);
        window.unreadable = None;
    }
}

impl Drop for WindowRead {
    /// Notes a head whose state could not be read, clears
    /// [`HeadAggregators::refreshing`] and then notifies: whoever was told to
    /// wait for this read asks again after it, and can have the next one
    /// started.
    fn drop(&mut self) {
        {
            let mut window = self.window.write().unwrap_or_else(PoisonError::into_inner);
            let recorded =
                window.head_root == Some(self.head_root) && window.epochs.contains(&self.epoch);
            if !recorded {
                window.unreadable = Some(self.head_root);
            }
        }
        self.refreshing.store(false, Ordering::Release);
        self.ended.notify_one();
    }
}

/// [`Host`] for a running node.
pub(crate) struct NodeHost {
    store: Store,
    schedule: ForkSchedule,
    slot_duration: Duration,
    genesis_time: u64,
    /// The service's own mailbox, for the results of the checks it asks for.
    messages: mpsc::Sender<AggregateDisseminationMessage>,
    /// The attestation pool's permits, which gossip aggregates draw from too.
    permits: Arc<Semaphore>,
    actor: ActorRef<P2PServer>,
    swarm: SwarmHandle,
    penalties: Arc<Mutex<PeerPenalties>>,
    aggregators: HeadAggregators,
    /// The P2P actor's seen cache, read to stop fetching an aggregate the
    /// actor would ignore once complete.
    seen_aggregates: SharedSeenAggregates,
}

impl NodeHost {
    /// The time since genesis, if the clock is past it.
    fn since_genesis(&self) -> Option<Duration> {
        let now = Duration::from_millis(unix_now_ms());
        now.checked_sub(Duration::from_secs(self.genesis_time))
    }

    fn disparity() -> Duration {
        Duration::from_millis(MAXIMUM_GOSSIP_CLOCK_DISPARITY)
    }

    /// Starts reading the aggregators of the head's window, for the clock's
    /// slot.
    fn read_aggregators(&self) {
        let slot = self.tracked_slots().map_or(0, |slots| *slots.end());
        if let Ok(head_root) = self.store.head() {
            self.aggregators
                .refresh(head_root, slot / preset::slots_per_epoch());
        }
    }
}

impl Host for NodeHost {
    fn fork_digest_at(&self, slot: Slot) -> ForkDigest {
        self.schedule.digest_at(slot / preset::slots_per_epoch())
    }

    fn is_eligible_aggregator(
        &self,
        slot: Slot,
        aggregator_index: ValidatorIndex,
        replayed: bool,
    ) -> Eligibility {
        self.aggregators
            .eligibility(slot, aggregator_index, replayed)
    }

    fn aggregators_read(&self) -> Arc<Notify> {
        self.aggregators.read_ended.clone()
    }

    fn tracked_slots(&self) -> Option<RangeInclusive<Slot>> {
        tracked_slots(self.since_genesis()?, self.slot_duration, Self::disparity())
    }

    fn time_to_next_tracking_window(&self) -> Duration {
        match self.since_genesis() {
            Some(now) => time_to_next_tracking_window(now, self.slot_duration, Self::disparity()),
            None => self.slot_duration,
        }
    }

    fn check_header(
        &self,
        id: AggregateId,
        peer_id: PeerId,
        signed_header: Arc<SignedAggregateHeader>,
    ) -> Result<(), HostError> {
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| HostError::Overloaded)?;
        let store = self.store.clone();
        let messages = self.messages.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut checked = None;
            let outcome =
                guarded(
                    || match aggregate_header_checks(&store, &signed_header, unix_now_ms()) {
                        Ok(header) => {
                            checked = Some(header);
                            Outcome::Accept
                        }
                        Err(outcome) => outcome,
                    },
                );
            let result = match (outcome, checked) {
                (Outcome::Accept, Some(header)) => Ok(Arc::new(header)),
                (Outcome::Reject(reason), _) => {
                    debug!(
                        slot = id.slot,
                        aggregator_index = id.aggregator_index,
                        ?reason,
                        "Invalid aggregate header"
                    );
                    let aggregate = &signed_header.message.aggregate;
                    Err(header_rejection(&store, reason, aggregate))
                }
                (outcome, _) => {
                    debug!(
                        slot = id.slot,
                        aggregator_index = id.aggregator_index,
                        ?outcome,
                        "Aggregate header not checked"
                    );
                    Err(HeaderRejection::Ignored)
                }
            };
            let message = AggregateDisseminationMessage::HeaderVerified {
                id,
                peer_id,
                result,
            };
            let _ = messages.blocking_send(message);
        });
        Ok(())
    }

    fn check_aggregate(
        &self,
        header: Arc<CheckedHeader>,
        chunks: Vec<Arc<ProofChunk>>,
        peer_id: PeerId,
        delivery: Option<ethlambda_telemetry::pq_events::waggle::Delivery>,
    ) -> Result<(), HostError> {
        let complete = WaggleAggregateComplete {
            header,
            chunks,
            peer_id,
            delivery,
            reply: self.messages.clone(),
            received_at: StdInstant::now(),
        };
        self.actor
            .send(complete)
            .map_err(|_| HostError::ShuttingDown)
    }

    fn is_aggregate_covered(&self, header: &CheckedHeader) -> bool {
        covered_by_node(&self.seen_aggregates, &self.store, header)
    }

    fn report_peer(&self, peer_id: PeerId, penalty: Penalty, reason: &'static str) {
        debug!(%peer_id, ?penalty, reason, "Penalizing a peer for its Waggle messages");
        let disconnect = self.penalties.lock().expect("penalties poisoned").add(
            peer_id,
            penalty,
            Instant::now(),
        );
        if disconnect {
            info!(%peer_id, reason, "Disconnecting a peer for misbehaving on Waggle");
            self.swarm.disconnect(peer_id);
        }
    }
}

/// What the header of `aggregate`, refused for `reason`, costs the peer that
/// sent it.
///
/// Nothing, unlike the EIP's _[REJECT]_, where another fork's head can have
/// the header valid: how many committees a slot has, how large one is and who
/// aggregates for it depend on the epochs before, as with an aggregator not
/// eligible by our head (`AggregateDisseminationService::check_aggregate_id`).
/// The key its signature is checked with can be another there too, until the PQ
/// upgrade is final. A header that is past a limit all forks share is invalid
/// for those rules too ([`is_invalid_on_every_fork`]).
fn header_rejection(
    store: &Store,
    reason: RejectReason,
    aggregate: &Attestation,
) -> HeaderRejection {
    if is_invalid_on_every_fork(reason, aggregate, is_pq_upgrade_finalized(store)) {
        HeaderRejection::Invalid
    } else {
        HeaderRejection::Ignored
    }
}

/// [`Host::is_aggregate_covered`] for a running node: the aggregate of
/// `header` would be ignored once complete, as the seen cache's two rules
/// ignore it (a seen aggregate covers its bits, or its aggregator's aggregate
/// for the epoch was seen), or the pool holds an aggregate of its vote and
/// committee whose attesters include all of its attesters, as one of this
/// node's aggregators proved before broadcasting it. The key and bits are
/// built before either lock is taken, and the two are never held together.
fn covered_by_node(
    seen_aggregates: &SharedSeenAggregates,
    store: &Store,
    header: &CheckedHeader,
) -> bool {
    let (key, bits) = (header.seen_key(), header.aggregation_bits());
    let seen = seen_aggregates
        .read()
        .expect("seen aggregates lock poisoned")
        .is_covered_or_seen(&key, &bits);
    if seen {
        return true;
    }
    let slot = header.aggregate().data.slot;
    store.pq_aggregate_pool().is_covered(
        slot,
        key.data_root,
        header.committee_index,
        &header.attesting_indices,
    )
}

/// An aggregate whose every chunk a service holds, for the P2P actor to check
/// against the seen cache and the proof, and hand on.
pub(crate) struct WaggleAggregateComplete {
    header: Arc<CheckedHeader>,
    chunks: Vec<Arc<ProofChunk>>,
    peer_id: PeerId,
    /// What telemetry observed of the service's tracking of the aggregate,
    /// when its `pq` family is on.
    delivery: Option<ethlambda_telemetry::pq_events::waggle::Delivery>,
    /// The service's mailbox, for the outcome.
    reply: mpsc::Sender<AggregateDisseminationMessage>,
    received_at: StdInstant,
}

impl Message for WaggleAggregateComplete {
    type Result = ();
}

/// A complete aggregate's proof, checked on a blocking thread.
pub(crate) struct WaggleAggregateChecked {
    header: Arc<CheckedHeader>,
    proof: AttestationProof,
    outcome: Outcome,
    /// The validators fork choice counts the vote for, of an accepted one.
    voters: Vec<ValidatorIndex>,
    reply: mpsc::Sender<AggregateDisseminationMessage>,
    received_at: StdInstant,
    /// How many times the aggregate was checked again for its vote block.
    rechecks: u32,
    /// The name telemetry tracks the aggregate under, when it does.
    telemetry_id: Option<String>,
}

/// How long a complete aggregate whose vote block is not imported yet waits
/// before it is checked again, and how many times: 2.5 s in all, what a
/// gossip vote is parked for at most ([`super::parked_votes`]). Its header was
/// checked off the head's state so that its chunks could be forwarded; the
/// vote itself can only be judged against its own block.
const VOTE_BLOCK_RECHECK_DELAY: Duration = Duration::from_millis(500);
const MAX_VOTE_BLOCK_RECHECKS: u32 = 5;

/// Run [`aggregate_completion_checks`] for a reassembled aggregate on a
/// blocking thread, after `delay`, and send the actor the outcome. With no
/// validation permit free the aggregate is not judged.
#[expect(clippy::too_many_arguments)]
fn spawn_completion_check(
    store: Store,
    permits: Arc<Semaphore>,
    actor: ActorRef<P2PServer>,
    header: Arc<CheckedHeader>,
    proof: AttestationProof,
    reply: mpsc::Sender<AggregateDisseminationMessage>,
    received_at: StdInstant,
    rechecks: u32,
    delay: Duration,
    telemetry_id: Option<String>,
) {
    use ethlambda_telemetry::pq_events::gossip;

    tokio::spawn(async move {
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let Ok(permit) = permits.try_acquire_owned() else {
            let id = AggregateId::of(&header.signed_header.message);
            if let Some(gid) = &telemetry_id {
                gossip::queue_dropped(gid);
            }
            send_outcome(&reply, id, AggregateOutcome::Ignored);
            return;
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            // The scope is what the proof's verification time is recorded in.
            let scope = telemetry_id.as_deref().and_then(gossip::started);
            let mut voters = Vec::new();
            let outcome = guarded(
                || match aggregate_completion_checks(&store, &header, &proof) {
                    Ok(found) => {
                        voters = found;
                        Outcome::Accept
                    }
                    Err(outcome) => outcome,
                },
            );
            if let Some(gid) = &telemetry_id {
                gossip::finished(gid);
            }
            drop(scope);
            let checked = WaggleAggregateChecked {
                header,
                proof,
                outcome,
                voters,
                reply,
                received_at,
                rechecks,
                telemetry_id,
            };
            let _ = actor
                .send(checked)
                .inspect_err(|_| warn!("P2P actor stopped before a Waggle aggregate was checked"));
        });
    });
}

impl Message for WaggleAggregateChecked {
    type Result = ();
}

impl Handler<WaggleAggregateComplete> for P2PServer {
    async fn handle(&mut self, msg: WaggleAggregateComplete, ctx: &Context<Self>) {
        let WaggleAggregateComplete {
            header,
            chunks,
            peer_id,
            delivery,
            reply,
            received_at,
        } = msg;
        let id = AggregateId::of(&header.signed_header.message);
        let proof = match proof_from_chunks(chunks.iter().map(|chunk| &chunk.chunk)) {
            Ok(proof) => proof,
            Err(err) => {
                debug!(%err, %peer_id, "A complete aggregate's chunks do not reassemble");
                // Its tracking ends without a receipt: there is no aggregate.
                if let Some(delivery) = delivery {
                    delivery.assembly_failed();
                }
                send_outcome(&reply, id, AggregateOutcome::Invalid);
                return;
            }
        };
        // Telemetry's receipt of a Waggle aggregate is here, where the node
        // first holds all of it, as a gossipsub message's is its delivery.
        let telemetry_id = delivery.map(|delivery| {
            let key = delivery.received();
            let metadata =
                super::pq::aggregate_metadata(header.aggregate(), proof.len(), None, None);
            ethlambda_telemetry::pq_events::gossip::annotate(&key, metadata);
            key
        });
        // The seen cache's two rules, before the proof is checked.
        let seen = header.seen_check(
            &self
                .seen_aggregates
                .read()
                .expect("seen aggregates lock poisoned"),
        );
        if let Err(outcome) = seen {
            debug!(
                ?outcome,
                slot = id.slot,
                aggregator_index = id.aggregator_index,
                "Complete aggregate already seen"
            );
            if let Some(gid) = &telemetry_id {
                let (validation_outcome, reason) = super::pq::map_pq_outcome(outcome);
                ethlambda_telemetry::pq_events::gossip::precheck_finished(
                    gid,
                    validation_outcome,
                    reason,
                );
            }
            send_outcome(&reply, id, AggregateOutcome::Ignored);
            return;
        }
        spawn_completion_check(
            self.store.clone(),
            self.attestation_validation_permits.clone(),
            ctx.actor_ref(),
            header,
            proof,
            reply,
            received_at,
            0,
            Duration::ZERO,
            telemetry_id,
        );
    }
}

impl Handler<WaggleAggregateChecked> for P2PServer {
    async fn handle(&mut self, msg: WaggleAggregateChecked, ctx: &Context<Self>) {
        let WaggleAggregateChecked {
            header,
            proof,
            outcome,
            voters,
            reply,
            received_at,
            rechecks,
            telemetry_id,
        } = msg;
        use ethlambda_telemetry::pq_events::gossip;
        let id = AggregateId::of(&header.signed_header.message);
        // The vote block may be a moment from imported: the last chunk can
        // arrive ahead of it. Checked again shortly, a few times, as a gossip
        // vote is parked.
        let awaits_block = matches!(
            outcome,
            Outcome::Ignore(IgnoreReason::UnknownBlock | IgnoreReason::StateUnavailable)
        );
        if awaits_block && rechecks < MAX_VOTE_BLOCK_RECHECKS {
            debug!(
                slot = id.slot,
                aggregator_index = id.aggregator_index,
                rechecks,
                "Complete aggregate votes for a block not imported yet; checking it again"
            );
            // This attempt ends deferred; the next check opens another.
            if let Some(gid) = &telemetry_id {
                gossip::validation_failed(gid, "deferred", "missing_state");
            }
            spawn_completion_check(
                self.store.clone(),
                self.attestation_validation_permits.clone(),
                ctx.actor_ref(),
                header,
                proof,
                reply,
                received_at,
                rechecks + 1,
                VOTE_BLOCK_RECHECK_DELAY,
                telemetry_id,
            );
            return;
        }
        // First valid one wins, as for gossip: another copy may have been
        // accepted while this one's proof was checked.
        let (key, bits) = (header.seen_key(), header.aggregation_bits());
        let outcome = if outcome == Outcome::Accept
            && !self
                .seen_aggregates
                .write()
                .expect("seen aggregates lock poisoned")
                .record_parts(&key, &bits)
        {
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        } else {
            outcome
        };
        let (label, reason) = outcome.labels();
        crate::metrics::observe_beacon_gossip_verdict(
            "waggle_aggregate",
            label,
            reason,
            received_at.elapsed(),
        );
        let result = match outcome {
            Outcome::Accept => {
                observe_arrival(&self.store, id.slot, received_at);
                // The proof's message, for the proposal that reuses it: named from the
                // aggregate itself, as its tracker named it, and not read back from the
                // receipt, which is kept in bounded state another aggregate can evict.
                if telemetry_id.is_some()
                    && let Some(wire) = self.wire.beacon()
                {
                    let digest = wire.digest_for_slot(id.slot);
                    let message = telemetry_message(digest, &id);
                    ethlambda_telemetry::pq_events::duty::remember_message(&proof, message);
                }
                let pooled = hand_on(self, &header, voters, proof, received_at);
                if let Some(gid) = &telemetry_id {
                    use ethlambda_storage::pools::PqPoolInsert;
                    let pooled = match pooled {
                        PqPoolInsert::Inserted => "inserted",
                        PqPoolInsert::Covered => "covered",
                        PqPoolInsert::BelowRetention => "expired",
                        PqPoolInsert::NotBetter => "not_better",
                    };
                    gossip::pool_result(gid, pooled);
                }
                AggregateOutcome::Valid
            }
            Outcome::Reject(_) => AggregateOutcome::Invalid,
            Outcome::Ignore(_) | Outcome::Queue(_) => AggregateOutcome::Ignored,
        };
        if outcome != Outcome::Accept
            && let Some(gid) = &telemetry_id
        {
            let (validation_outcome, reason) = super::pq::map_pq_outcome(outcome);
            gossip::validation_failed(gid, validation_outcome, reason);
        }
        send_outcome(&reply, id, result);
    }
}

fn send_outcome(
    reply: &mpsc::Sender<AggregateDisseminationMessage>,
    id: AggregateId,
    outcome: AggregateOutcome,
) {
    let message = AggregateDisseminationMessage::AggregateVerified { id, outcome };
    let _ = reply
        .try_send(message)
        .inspect_err(|err| debug!(%err, "Waggle service mailbox full"));
}

/// Keep a checked aggregate in the pool block production merges proofs from.
fn pool_aggregate(
    server: &P2PServer,
    header: &CheckedHeader,
    proof: AttestationProof,
) -> ethlambda_storage::pools::PqPoolInsert {
    let pooled = PooledPqAggregate {
        attestation: header.aggregate().clone(),
        committee_index: header.committee_index,
        attesting_indices: header.attesting_indices.clone(),
        signers: header.signers.clone(),
        proof,
    };
    // Only the `pq` telemetry family reads why an aggregate was not kept.
    let classify = ethlambda_telemetry::pq_events::is_enabled();
    server
        .store
        .pq_aggregate_pool()
        .insert_outcome(pooled, classify)
}

/// Hand an accepted aggregate on as an accepted gossip aggregate is: to the
/// pool block production merges proofs from, its attesters recorded as
/// broadcast (what this node's own aggregators compare theirs against before
/// broadcasting, `should_broadcast_aggregate`), and its vote to the chain
/// actor, for `voters`.
fn hand_on(
    server: &P2PServer,
    header: &CheckedHeader,
    voters: Vec<ValidatorIndex>,
    proof: AttestationProof,
    received_at: StdInstant,
) -> ethlambda_storage::pools::PqPoolInsert {
    let aggregate = header.aggregate();
    server.store.pq_signature_pool().note_broadcast(
        &aggregate.data,
        header.committee_index,
        &header.attesting_indices,
    );
    let pooled = pool_aggregate(server, header, proof);
    forward_vote(server, header, voters, received_at);
    pooled
}

/// Give the chain actor a checked aggregate's vote, which fork choice counts
/// for `voters`: the validators its bits name by the target checkpoint's
/// state, not the header's attesters, which they name by the head's. Nothing
/// when they name none there.
fn forward_vote(
    server: &P2PServer,
    header: &CheckedHeader,
    voters: Vec<ValidatorIndex>,
    received_at: StdInstant,
) {
    let Some(blockchain) = &server.blockchain else {
        return;
    };
    if voters.is_empty() {
        return;
    }
    let arrival = AggregateArrival {
        decode_start: received_at,
        handed_off: StdInstant::now(),
    };
    let _ = blockchain
        .new_pq_aggregate(header.aggregate().data, voters, arrival)
        .inspect_err(|err| warn!(%err, "Failed to forward a Waggle aggregate"));
}

/// Record how far into its slot a peer's aggregate was complete, among the
/// accepted votes' arrival offsets: the last chunk's arrival is the
/// aggregate's.
fn observe_arrival(store: &Store, slot: Slot, received_at: StdInstant) {
    let since_arrival_ms = received_at.elapsed().as_millis() as u64;
    let arrived_ms = unix_now_ms().saturating_sub(since_arrival_ms);
    let offset = super::pq::arrival_offset(&store.config().time_grid(), slot, arrived_ms);
    crate::metrics::observe_pq_gossip_arrival_offset(BEACON_AGGREGATE_AND_PROOF, offset);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lighthouse whitelists, and names, the topic exactly as gossipsub does.
    #[test]
    fn the_topic_is_gossipsubs_aggregate_topic() {
        let digest = [0xab, 0xcd, 0x01, 0x02];
        assert_eq!(
            topic_id(digest),
            b"/eth2/abcd0102/beacon_aggregate_and_proof/ssz_snappy".to_vec()
        );
    }

    /// A validator client's aggregate goes to its digest's service as all 64
    /// chunks of its proof, in order, under the header it was posted with, and
    /// into the aggregate pool; posted again, it is seen and not published.
    #[tokio::test]
    async fn a_published_aggregate_reaches_its_topics_service_once() {
        use ethlambda_types::beacon::config::Config;
        use ethlambda_types::beacon::containers::pq::{AggregateHeader, Attestation};
        use ethlambda_types::beacon::containers::proof_chunks::{
            TOTAL_PROOF_CHUNKS, compute_proof_chunks_root,
        };
        use libssz_types::ProgressiveBitlist;

        let config = Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_fork_epoch(ForkName::Heze, 0)
            .with_fork_epoch(ForkName::Pq, 0);
        let mut server = crate::test_support::unconnected_beacon_server(config, 0).await;
        let slot = 3;
        // The test server holds a placeholder digest; hold the slot's own.
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon server");
        };
        let digest = wire.digest_for_slot(slot);
        wire.fork_digest = digest;
        wire.topics.fork_digest = digest;
        let (messages, mut mailbox) = mpsc::channel(8);
        let (stop, _stopped) = oneshot::channel();
        server.waggle.services.insert(
            digest,
            Service {
                messages,
                _stop: stop,
            },
        );

        let proof = AttestationProof::try_from((0..5_000).map(|i| i as u8).collect::<Vec<_>>())
            .expect("fits");
        let mut aggregate = Attestation {
            aggregation_bits: ProgressiveBitlist::with_length(4).into(),
            data: Default::default(),
            committee_bits: Default::default(),
        };
        aggregate.data.slot = slot;
        let header = AggregateHeader {
            aggregator_index: 7,
            aggregate,
            proof_chunks_root: compute_proof_chunks_root(&proof).expect("splits"),
        };
        let posted = SignedPqAggregate {
            signed_aggregate_header: SignedAggregateHeader {
                message: header.clone(),
                signature: Default::default(),
            },
            proof,
        };

        publish(&mut server, posted.clone(), 0, vec![1, 2], vec![1, 2], None);
        let Ok(AggregateDisseminationMessage::NewAggregate(new)) = mailbox.try_recv() else {
            panic!("the service is handed the aggregate");
        };
        assert_eq!(new.header.signed_header.message, header);
        assert_eq!(new.header.attesting_indices, vec![1, 2]);
        assert_eq!(new.chunks.len(), TOTAL_PROOF_CHUNKS);
        for (index, chunk) in new.chunks.iter().enumerate() {
            assert_eq!(chunk.index as usize, index);
            assert!(chunk.verify_inclusion_proof(header.proof_chunks_root));
        }
        assert_eq!(server.store.pq_aggregate_pool().len(), 1);

        publish(&mut server, posted, 0, vec![1, 2], vec![1, 2], None);
        assert!(
            mailbox.try_recv().is_err(),
            "a seen aggregate is not published"
        );
    }

    /// A beacon server at PQ from genesis that holds `slot`'s digest, whose
    /// Waggle service for it has a mailbox of `capacity` messages.
    async fn server_with_mailbox(
        slot: Slot,
        capacity: usize,
    ) -> (P2PServer, mpsc::Receiver<AggregateDisseminationMessage>) {
        use ethlambda_types::beacon::config::Config;

        let config = Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_fork_epoch(ForkName::Heze, 0)
            .with_fork_epoch(ForkName::Pq, 0);
        let mut server = crate::test_support::unconnected_beacon_server(config, 0).await;
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon server");
        };
        let digest = wire.digest_for_slot(slot);
        wire.fork_digest = digest;
        wire.topics.fork_digest = digest;
        let (messages, mailbox) = mpsc::channel(capacity);
        let (stop, _stopped) = oneshot::channel();
        server.waggle.services.insert(
            digest,
            Service {
                messages,
                _stop: stop,
            },
        );
        (server, mailbox)
    }

    /// A validator client's aggregate at `slot` by `aggregator_index`, voting
    /// for `block`, with the bits at `positions` of a committee of four set.
    fn posted(
        slot: Slot,
        aggregator_index: ValidatorIndex,
        block: Root,
        positions: &[usize],
    ) -> SignedPqAggregate {
        use ethlambda_types::beacon::containers::pq::{AggregateHeader, Attestation};
        use ethlambda_types::beacon::containers::proof_chunks::compute_proof_chunks_root;
        use libssz_types::ProgressiveBitlist;

        let proof = AttestationProof::try_from((0..5_000).map(|i| i as u8).collect::<Vec<_>>())
            .expect("fits");
        let mut aggregation_bits = ProgressiveBitlist::with_length(4);
        for position in positions {
            aggregation_bits.set(*position, true).unwrap();
        }
        let mut aggregate = Attestation {
            aggregation_bits: aggregation_bits.into(),
            data: Default::default(),
            committee_bits: Default::default(),
        };
        aggregate.data.slot = slot;
        aggregate.data.beacon_block_root = block;
        SignedPqAggregate {
            signed_aggregate_header: SignedAggregateHeader {
                message: AggregateHeader {
                    aggregator_index,
                    aggregate,
                    proof_chunks_root: compute_proof_chunks_root(&proof).expect("splits"),
                },
                signature: Default::default(),
            },
            proof,
        }
    }

    /// Whether `aggregate`, of committee 0 with `attesters`, is recorded as
    /// published: seen, so a copy of it is ignored, and its attesters as
    /// broadcast, so this node's own aggregators do not broadcast them again.
    fn recorded_as_published(
        server: &P2PServer,
        aggregate: &SignedPqAggregate,
        attesters: &[ValidatorIndex],
    ) -> (bool, bool) {
        use ethlambda_types::primitives::HashTreeRoot as _;

        let header = CheckedHeader::proven(
            aggregate.signed_aggregate_header.clone(),
            0,
            attesters.to_vec(),
        );
        let (key, bits) = (header.seen_key(), header.aggregation_bits());
        let seen = server
            .seen_aggregates
            .read()
            .unwrap()
            .is_covered_or_seen(&key, &bits);
        let data = &header.aggregate().data;
        let broadcast = server.store.pq_signature_pool().is_covered(
            data.slot,
            data.hash_tree_root(),
            0,
            attesters,
        );
        (seen, broadcast)
    }

    /// An aggregate the service's mailbox does not take, full or closed, was
    /// not published. So it is not recorded as seen, nor its attesters as
    /// broadcast: published again, or arriving from a peer, it is not refused
    /// for it. It is still kept for this node's own blocks, and its vote is
    /// still given to fork choice, for the voters its target names.
    #[tokio::test]
    async fn an_aggregate_the_mailbox_refuses_is_not_recorded_as_published() {
        let slot = 3;
        let (mut server, mut mailbox) = server_with_mailbox(slot, 1).await;
        let chain = Arc::new(crate::test_support::RecordingChain::default());
        server.blockchain = Some(chain.clone());
        // The blocks voted for and the voters of what fork choice was given
        // since the last call.
        let votes = || {
            std::mem::take(&mut *chain.pq_votes.lock().unwrap())
                .into_iter()
                .map(|(data, voters)| (data.beacon_block_root, voters))
                .collect::<Vec<_>>()
        };
        // One of this node's validators aggregates for committee 0 at the
        // slot, so the attesters of what is published there are recorded.
        assert!(server.store.pq_signature_pool().subscribe(0, slot, 0, 7));

        // Another aggregate fills the mailbox.
        let filler = posted(slot, 8, Root::repeat_byte(1), &[3]);
        publish(&mut server, filler.clone(), 0, vec![4], vec![4], None);
        assert_eq!(recorded_as_published(&server, &filler, &[4]), (true, true));
        assert_eq!(votes(), vec![(Root::repeat_byte(1), vec![4])]);

        let refused = posted(slot, 7, Root::repeat_byte(2), &[0, 1]);
        let voters = vec![11, 12];
        publish(
            &mut server,
            refused.clone(),
            0,
            vec![1, 2],
            voters.clone(),
            None,
        );
        assert_eq!(
            recorded_as_published(&server, &refused, &[1, 2]),
            (false, false)
        );
        assert_eq!(
            server.store.pq_aggregate_pool().len(),
            2,
            "kept for this node's blocks"
        );
        assert_eq!(votes(), vec![(Root::repeat_byte(2), voters.clone())]);

        // Once the mailbox takes it, it is published, and recorded so.
        assert!(matches!(
            mailbox.try_recv(),
            Ok(AggregateDisseminationMessage::NewAggregate(_))
        ));
        publish(
            &mut server,
            refused.clone(),
            0,
            vec![1, 2],
            voters.clone(),
            None,
        );
        let Ok(AggregateDisseminationMessage::NewAggregate(new)) = mailbox.try_recv() else {
            panic!("the service is handed the aggregate");
        };
        assert_eq!(
            new.header.signed_header.message,
            refused.signed_aggregate_header.message
        );
        assert_eq!(votes(), vec![(Root::repeat_byte(2), voters)]);
        assert_eq!(
            recorded_as_published(&server, &refused, &[1, 2]),
            (true, true)
        );

        // A closed mailbox, as at shutdown, takes nothing either.
        drop(mailbox);
        let closed = posted(slot, 9, Root::repeat_byte(3), &[0, 2]);
        publish(&mut server, closed.clone(), 0, vec![1, 3], vec![1, 3], None);
        assert_eq!(
            recorded_as_published(&server, &closed, &[1, 3]),
            (false, false)
        );
        assert_eq!(server.store.pq_aggregate_pool().len(), 3);
        assert_eq!(votes(), vec![(Root::repeat_byte(3), vec![1, 3])]);
    }

    /// An accepted aggregate's vote reaches fork choice for the voters its
    /// target names, while the pool and the record of what was broadcast keep
    /// the attesters its header was checked and its proof verified with. One
    /// whose bits name nobody there gives fork choice nothing.
    #[tokio::test]
    async fn fork_choice_is_given_the_targets_voters_and_not_the_headers_attesters() {
        let slot = 3;
        let (mut server, _mailbox) = server_with_mailbox(slot, 1).await;
        let chain = Arc::new(crate::test_support::RecordingChain::default());
        server.blockchain = Some(chain.clone());
        assert!(server.store.pq_signature_pool().subscribe(0, slot, 0, 7));

        for (block, voters) in [(1, vec![21, 22]), (2, vec![])] {
            let aggregate = posted(slot, 7, Root::repeat_byte(block), &[0, 1]);
            let header =
                CheckedHeader::proven(aggregate.signed_aggregate_header.clone(), 0, vec![1, 2]);
            hand_on(
                &server,
                &header,
                voters.clone(),
                aggregate.proof.clone(),
                StdInstant::now(),
            );
            let votes = std::mem::take(&mut *chain.pq_votes.lock().unwrap());
            if voters.is_empty() {
                assert!(votes.is_empty());
            } else {
                assert_eq!(votes, vec![(header.aggregate().data, voters)]);
            }
            let (_, broadcast) = recorded_as_published(&server, &aggregate, &[1, 2]);
            assert!(broadcast, "the header's attesters are recorded");
            let pooled = server.store.pq_aggregate_pool().candidates(slot);
            assert!(
                pooled
                    .iter()
                    .all(|aggregate| aggregate.attesting_indices == vec![1, 2])
            );
        }
    }

    /// A header refused on rules its committee is read for, which the head's
    /// state answers (who aggregates, how many committees a slot has, how
    /// large one is), may be valid on another fork whose head differs: its
    /// sender is not penalized for it. One whose signature fails, or that
    /// names no single committee, is invalid on every fork, and so is one with
    /// more bits than any committee has.
    #[test]
    fn a_header_judged_by_the_heads_committees_does_not_cost_its_sender() {
        use ethlambda_state_transition::beacon::gossip::pq::max_aggregation_bits;
        use libssz_types::ProgressiveBitlist;

        let with_bits = |length| Attestation {
            aggregation_bits: ProgressiveBitlist::with_length(length).into(),
            data: Default::default(),
            committee_bits: Default::default(),
        };
        let aggregate = with_bits(4);
        let store = store_at_pq(0, 0);
        for reason in [
            RejectReason::NotAggregator,
            RejectReason::CommitteeIndex,
            RejectReason::BitsLength,
        ] {
            assert_eq!(
                header_rejection(&store, reason, &aggregate),
                HeaderRejection::Ignored,
                "{reason:?}"
            );
        }
        for reason in [
            RejectReason::AggregatorSignature,
            RejectReason::CommitteeBits,
            RejectReason::UnknownValidator,
        ] {
            assert_eq!(
                header_rejection(&store, reason, &aggregate),
                HeaderRejection::Invalid,
                "{reason:?}"
            );
        }
        assert_eq!(
            header_rejection(
                &store,
                RejectReason::BitsLength,
                &with_bits(max_aggregation_bits() + 1)
            ),
            HeaderRejection::Invalid
        );
    }

    /// A store whose schedule has PQ at `pq_fork_epoch` and whose finalized
    /// checkpoint is of `finalized_epoch`.
    fn store_at_pq(pq_fork_epoch: Epoch, finalized_epoch: Epoch) -> Store {
        use ethlambda_storage::{ForkCheckpoints, backend::InMemoryBackend};
        use ethlambda_types::beacon::config::Config;
        use ethlambda_types::checkpoint::Checkpoint;

        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            0,
            Config::mainnet().with_fork_epoch(ForkName::Pq, pq_fork_epoch),
            Root::ZERO,
            Checkpoint::default(),
            0,
        );
        let finalized = Checkpoint {
            root: Root::ZERO,
            slot: finalized_epoch * preset::slots_per_epoch(),
        };
        store
            .update_checkpoints(ForkCheckpoints::new(
                Root::ZERO,
                Some(finalized),
                Some(finalized),
            ))
            .expect("the checkpoints move");
        assert_eq!(store.beacon_finalized_checkpoint().epoch, finalized_epoch);
        store
    }

    /// Until the PQ upgrade is final, a peer on a branch that upgraded apart
    /// from ours can hold another key for the aggregator, so a signature that
    /// fails by ours does not cost it. Once it is, as from the start on a
    /// network that begins at PQ, every branch holds the same key, and the
    /// signature is forged.
    #[test]
    fn a_header_whose_signature_fails_costs_its_sender_once_the_upgrade_is_final() {
        let aggregate = Attestation {
            aggregation_bits: Default::default(),
            data: Default::default(),
            committee_bits: Default::default(),
        };
        for (pq_fork_epoch, finalized_epoch, expected) in [
            (4, 0, HeaderRejection::Ignored),
            (4, 3, HeaderRejection::Ignored),
            (4, 4, HeaderRejection::Invalid),
            (4, 5, HeaderRejection::Invalid),
            (0, 0, HeaderRejection::Invalid),
        ] {
            let store = store_at_pq(pq_fork_epoch, finalized_epoch);
            let case = format!("PQ at epoch {pq_fork_epoch}, {finalized_epoch} finalized");
            assert_eq!(
                header_rejection(&store, RejectReason::AggregatorSignature, &aggregate),
                expected,
                "{case}"
            );
            // Only the key is the branch's: no branch takes another message.
            assert_eq!(
                header_rejection(&store, RejectReason::CommitteeBits, &aggregate),
                HeaderRejection::Invalid,
                "{case}"
            );
        }
    }

    /// The node covers an aggregate it would ignore once complete: when the
    /// seen cache does, by its bits or by its aggregator's aggregate for the
    /// epoch, or the pool holds one of its vote and committee with all of its
    /// attesters. Otherwise its chunks are fetched.
    #[test]
    fn the_node_covers_what_it_saw_or_pooled() {
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_types::beacon::config::Config;
        use ethlambda_types::beacon::containers::pq::{AggregateHeader, Attestation};
        use ethlambda_types::beacon::primitives::Root;
        use ethlambda_types::checkpoint::Checkpoint;
        use libssz_types::ProgressiveBitlist;

        let store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            0,
            Config::mainnet(),
            Root::ZERO,
            Checkpoint::default(),
            0,
        );
        let seen = crate::shared_seen_aggregates();
        // The aggregate of `aggregator_index` whose attesters are the members
        // at `positions` of a committee of validators 10 to 13.
        let header = |aggregator_index, positions: &[usize]| {
            let mut aggregation_bits = ProgressiveBitlist::with_length(4);
            for position in positions {
                aggregation_bits.set(*position, true).unwrap();
            }
            let mut aggregate = Attestation {
                aggregation_bits: aggregation_bits.into(),
                data: Default::default(),
                committee_bits: Default::default(),
            };
            aggregate.data.slot = 3;
            let signed_header = SignedAggregateHeader {
                message: AggregateHeader {
                    aggregator_index,
                    aggregate,
                    proof_chunks_root: Default::default(),
                },
                signature: Default::default(),
            };
            let attesters = positions.iter().map(|position| 10 + *position as u64);
            CheckedHeader::proven(signed_header, 0, attesters.collect())
        };
        let covered = |header: &CheckedHeader| covered_by_node(&seen, &store, header);
        assert!(!covered(&header(7, &[0, 1])), "nothing seen or pooled");

        // Aggregator 8's aggregate was seen.
        let seen_header = header(8, &[0, 1, 2]);
        let (key, bits) = (seen_header.seen_key(), seen_header.aggregation_bits());
        assert!(seen.write().unwrap().record_parts(&key, &bits));
        assert!(covered(&header(7, &[0, 1])), "its bits are covered");
        assert!(covered(&header(8, &[3])), "its aggregator was seen");
        assert!(!covered(&header(7, &[2, 3])));

        // The pool holds one with validators 10, 12 and 13.
        let pooled = header(9, &[3, 0, 2]);
        let aggregate = PooledPqAggregate {
            attestation: pooled.aggregate().clone(),
            committee_index: 0,
            attesting_indices: pooled.attesting_indices.clone(),
            signers: pooled.signers.clone(),
            proof: AttestationProof::default(),
        };
        assert!(store.pq_aggregate_pool().insert(aggregate));
        assert!(covered(&header(7, &[2, 3])), "the pool holds its attesters");
        assert!(!covered(&header(7, &[1, 3])), "validator 11 is in neither");
    }

    /// The largest piece fits a message, as Lighthouse sizes it.
    #[test]
    fn a_message_holds_the_largest_piece() {
        let config = transport_config(None);
        assert!(config.max_protobuf_size() > AggregatePiece::max_ssz_len());
        assert_eq!(config.topic_whitelist().map(|w| w.len()), Some(0));
    }

    mod head_aggregators {
        use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
        use ethlambda_storage::{CacheKey, ForkCheckpoints, backend::InMemoryBackend};
        use ethlambda_types::beacon::config::Config;
        use ethlambda_types::beacon::containers::pq::{
            AggregationCommittee, AggregationCommittees, BeaconBlock, BeaconBlockBody,
            SignedBeaconBlock as SignedPqBlock,
        };
        use ethlambda_types::beacon::containers::{BeaconState, SignedBeaconBlock};
        use ethlambda_types::checkpoint::Checkpoint;

        use super::*;
        use crate::beacon::waggle_aggregates::Eligibility::{
            Eligible, Ineligible, Pending, Unknown,
        };

        /// The anchor block, the store's first head.
        const ANCHOR: Root = Root::ZERO;
        const HEAD_A: Root = Root::repeat_byte(0xa);
        const HEAD_B: Root = Root::repeat_byte(0xb);
        /// The epoch of the PQ states the heads mostly have.
        const EPOCH: u64 = 2;

        fn slots_per_epoch() -> Slot {
            preset::slots_per_epoch()
        }

        impl HeadAggregators {
            /// [`Self::eligibility`], for a message that just arrived.
            fn is_eligible(&self, slot: Slot, aggregator_index: ValidatorIndex) -> Eligibility {
                self.eligibility(slot, aggregator_index, false)
            }
        }

        /// A PQ state at `epoch` whose window names one aggregator a slot:
        /// [`aggregator`]`(first, epoch, slot)`.
        fn pq_state(epoch: u64, first: ValidatorIndex) -> BeaconState {
            let mut state = with_validators_at(ForkName::Pq, 8);
            *state.slot_mut() = epoch * slots_per_epoch();
            let window: Vec<AggregationCommittees> = (0
                ..preset::aggregation_committee_window_length())
                .map(|position| {
                    let aggregator = first + position as u64;
                    AggregationCommittees::from(vec![AggregationCommittee::from(vec![aggregator])])
                })
                .collect();
            let BeaconState::Pq(inner) = &mut state else {
                unreachable!("built as a PQ state")
            };
            inner.aggregation_committee_window = window.try_into().expect("the window's length");
            state.apply_pending_mutations();
            state
        }

        /// The one aggregator at `slot` of [`pq_state`]`(epoch, first)`, whose
        /// window starts at the epoch before `epoch`.
        fn aggregator(first: ValidatorIndex, epoch: u64, slot: Slot) -> ValidatorIndex {
            first + slot - (epoch - 1) * slots_per_epoch()
        }

        fn block(slot: Slot) -> SignedBeaconBlock {
            SignedBeaconBlock::Pq(Box::new(SignedPqBlock {
                message: BeaconBlock {
                    slot,
                    proposer_index: 0,
                    parent_root: ANCHOR,
                    state_root: Root::ZERO,
                    body: BeaconBlockBody::empty(),
                },
                signature: Default::default(),
            }))
        }

        fn store() -> Store {
            let mut store = Store::init_beacon(
                Arc::new(InMemoryBackend::new()),
                0,
                Config::mainnet(),
                ANCHOR,
                Checkpoint::default(),
                0,
            );
            store
                .insert_pending_block(ANCHOR, block(0))
                .expect("insert the anchor");
            store
        }

        /// Makes the block `root` at `slot`, a child of the anchor, the head,
        /// with `state` as its post-state if there is one.
        fn set_head(store: &mut Store, root: Root, slot: Slot, state: Option<BeaconState>) {
            store
                .insert_pending_block(root, block(slot))
                .expect("insert the block");
            if let Some(state) = state {
                store.cache_state(CacheKey::BlockState(root), Arc::new(state));
            }
            store
                .update_checkpoints(ForkCheckpoints::head_only(root))
                .expect("move the head");
        }

        /// Waits for the window being read, if one is, to be written.
        async fn settle(aggregators: &HeadAggregators) {
            let read = async {
                while aggregators.refreshing.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(10), read)
                .await
                .expect("the window is read");
        }

        /// Head A, with [`pq_state`]`(EPOCH, 1000)`, and its window read.
        async fn warm() -> (Store, HeadAggregators) {
            let mut store = store();
            set_head(&mut store, HEAD_A, 1, Some(pq_state(EPOCH, 1000)));
            let aggregators = HeadAggregators::new(store.clone());
            aggregators.refresh(HEAD_A, EPOCH);
            settle(&aggregators).await;
            (store, aggregators)
        }

        /// The window read off a head answers for its previous, current and
        /// lookahead epochs without being read again. A slot before it is read
        /// for once, and is then known to be out of reach.
        #[tokio::test]
        async fn a_warm_window_answers_without_reading_again() {
            let (store, aggregators) = warm().await;
            // What reading the window again would find instead.
            let replaced = Arc::new(pq_state(EPOCH, 2000));
            store.cache_state(CacheKey::BlockState(HEAD_A), replaced);

            let slots_per_epoch = slots_per_epoch();
            for slot in [
                (EPOCH - 1) * slots_per_epoch,
                EPOCH * slots_per_epoch + 1,
                (EPOCH + 2) * slots_per_epoch - 1,
            ] {
                let eligible = aggregator(1000, EPOCH, slot);
                assert_eq!(aggregators.is_eligible(slot, eligible), Eligible);
                // The next slot's.
                assert_eq!(aggregators.is_eligible(slot, eligible + 1), Ineligible);
            }
            assert!(!aggregators.refreshing.load(Ordering::Acquire));
            let before = (EPOCH - 1) * slots_per_epoch - 1;
            assert_eq!(aggregators.is_eligible(before, 1000), Pending);
            settle(&aggregators).await;
            assert_eq!(aggregators.is_eligible(before, 1000), Unknown);
            assert!(!aggregators.refreshing.load(Ordering::Acquire));

            let slot = EPOCH * slots_per_epoch;
            let eligible = aggregator(1000, EPOCH, slot);
            assert_eq!(aggregators.is_eligible(slot, eligible), Eligible);
        }

        /// Before the first read, which the first check starts, the head's
        /// own state answers, so the first aggregate heard of is judged.
        #[tokio::test]
        async fn a_cold_window_answers_off_the_heads_state() {
            let mut store = store();
            set_head(&mut store, HEAD_A, 1, Some(pq_state(EPOCH, 1000)));
            let aggregators = HeadAggregators::new(store);
            let slot = EPOCH * slots_per_epoch();
            let eligible = aggregator(1000, EPOCH, slot);
            assert_eq!(aggregators.is_eligible(slot, eligible), Eligible);
            assert_eq!(aggregators.is_eligible(slot, eligible + 1), Ineligible);

            settle(&aggregators).await;
            assert_eq!(aggregators.is_eligible(slot, eligible), Eligible);
            assert_eq!(aggregators.is_eligible(slot, eligible + 1), Ineligible);
        }

        /// A head that moves, here into the next epoch over a fork whose
        /// aggregators differ, has its window read again. Meanwhile the new
        /// head's own state answers, never the window read off the old one:
        /// an aggregator of the new head is not turned away while the window
        /// is read, nor one of the old head let through.
        #[tokio::test]
        async fn a_moved_head_is_read_again() {
            let (mut store, aggregators) = warm().await;
            set_head(&mut store, HEAD_B, 2, Some(pq_state(EPOCH + 1, 5000)));
            // The current epoch of head A, the previous of head B.
            let slot = EPOCH * slots_per_epoch() + 1;
            let of_a = aggregator(1000, EPOCH, slot);
            let of_b = aggregator(5000, EPOCH + 1, slot);
            assert_eq!(aggregators.is_eligible(slot, of_b), Eligible);
            assert_eq!(aggregators.is_eligible(slot, of_a), Ineligible);

            settle(&aggregators).await;
            assert_eq!(aggregators.is_eligible(slot, of_a), Ineligible);
            assert_eq!(aggregators.is_eligible(slot, of_b), Eligible);
            // The lookahead epoch of head B, past head A's window.
            let slot = (EPOCH + 2) * slots_per_epoch();
            let of_b = aggregator(5000, EPOCH + 1, slot);
            assert_eq!(aggregators.is_eligible(slot, of_b), Eligible);
        }

        /// A read of an older head's window that ends after the head moved
        /// does not answer for the new head.
        #[tokio::test]
        async fn a_window_read_off_an_older_head_does_not_answer() {
            let (mut store, aggregators) = warm().await;
            let read_off_a = {
                let window = aggregators.window.read().unwrap();
                (window.head_root, window.by_slot.clone())
            };
            set_head(&mut store, HEAD_B, 2, Some(pq_state(EPOCH, 5000)));
            // Head A's read lands now, late.
            *aggregators.window.write().unwrap() = AggregatorWindow {
                head_root: read_off_a.0,
                by_slot: read_off_a.1,
                epochs: HashSet::from([EPOCH]),
                unreadable: None,
            };
            let slot = EPOCH * slots_per_epoch();
            let of_a = aggregator(1000, EPOCH, slot);
            let of_b = aggregator(5000, EPOCH, slot);
            assert_eq!(aggregators.is_eligible(slot, of_b), Eligible);
            assert_eq!(aggregators.is_eligible(slot, of_a), Ineligible);
            settle(&aggregators).await;
            assert_eq!(aggregators.is_eligible(slot, of_b), Eligible);
            assert_eq!(aggregators.is_eligible(slot, of_a), Ineligible);
        }

        /// A head before PQ is read once: its having no aggregators does not
        /// make every check read it again.
        #[tokio::test]
        async fn a_head_before_pq_is_read_once() {
            let mut store = store();
            // At the epoch's start, so reading its window advances nothing.
            let mut head_state = with_validators_at(ForkName::Gloas, 8);
            *head_state.slot_mut() = EPOCH * slots_per_epoch();
            set_head(&mut store, HEAD_A, 1, Some(head_state));
            let aggregators = HeadAggregators::new(store.clone());
            aggregators.refresh(HEAD_A, EPOCH);
            settle(&aggregators).await;
            let slot = EPOCH * slots_per_epoch();
            let eligible = aggregator(1000, EPOCH, slot);
            assert_eq!(aggregators.is_eligible(slot, eligible), Unknown);

            // What reading the window again would find instead.
            let replaced = Arc::new(pq_state(EPOCH, 1000));
            store.cache_state(CacheKey::BlockState(HEAD_A), replaced);
            assert_eq!(aggregators.is_eligible(slot, eligible), Unknown);
            settle(&aggregators).await;
            assert_eq!(aggregators.is_eligible(slot, eligible), Unknown);
        }

        /// While the head's state can't be read, nothing is known: the
        /// window read off the head before does not answer for it. The answer
        /// is pending until the read of it ended, and no longer once that
        /// failed for what waited for it, so that nothing waits for a read that
        /// keeps failing. Once the state can be read, it answers.
        #[tokio::test]
        async fn a_head_without_a_state_is_not_answered_for_by_the_window_before() {
            let (mut store, aggregators) = warm().await;
            set_head(&mut store, HEAD_B, 2, None);
            let slot = EPOCH * slots_per_epoch();
            let of_a = aggregator(1000, EPOCH, slot);
            let of_b = aggregator(5000, EPOCH, slot);
            assert_eq!(aggregators.is_eligible(slot, of_a), Pending);
            settle(&aggregators).await;
            assert_eq!(aggregators.eligibility(slot, of_a, true), Unknown);
            assert!(!aggregators.refreshing.load(Ordering::Acquire));

            let state = Arc::new(pq_state(EPOCH, 5000));
            store.cache_state(CacheKey::BlockState(HEAD_B), state);
            assert_eq!(aggregators.is_eligible(slot, of_a), Ineligible);
            assert_eq!(aggregators.is_eligible(slot, of_b), Eligible);
            settle(&aggregators).await;
            assert_eq!(aggregators.is_eligible(slot, of_a), Ineligible);
            assert_eq!(aggregators.is_eligible(slot, of_b), Eligible);
        }

        /// A message that arrives after a read failed starts the next one and
        /// waits for it, rather than being turned away for the failed one: the
        /// retry may succeed. What waited for the failed read and is asked for
        /// again only once the retry is under way waits for that too.
        #[test]
        fn a_message_that_arrives_after_a_failed_read_waits_for_the_retry() {
            // One thread for the reads, so a read can be kept from starting.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads(1)
                .build()
                .expect("a runtime");
            runtime.block_on(async {
                let (mut store, aggregators) = warm().await;
                set_head(&mut store, HEAD_B, 2, None);
                let slot = EPOCH * slots_per_epoch();
                let of_b = aggregator(5000, EPOCH, slot);
                assert_eq!(aggregators.is_eligible(slot, of_b), Pending);
                settle(&aggregators).await;
                let unreadable = || aggregators.window.read().unwrap().unreadable;
                assert_eq!(unreadable(), Some(HEAD_B));

                let (release, held) = std::sync::mpsc::channel::<()>();
                tokio::task::spawn_blocking(move || held.recv());
                assert_eq!(aggregators.is_eligible(slot, of_b), Pending);
                assert_eq!(aggregators.eligibility(slot, of_b, true), Pending);

                let state = Arc::new(pq_state(EPOCH, 5000));
                store.cache_state(CacheKey::BlockState(HEAD_B), state);
                drop(release);
                settle(&aggregators).await;
                assert_eq!(unreadable(), None);
                let read_off = aggregators.window.read().unwrap().head_root;
                assert_eq!(read_off, Some(HEAD_B), "the retry read the window");
                assert_eq!(aggregators.eligibility(slot, of_b, true), Eligible);
            });
        }

        /// A new head whose state is not in the cache yet is answered for once
        /// the read that the first check starts ended: until then the answer
        /// is pending, and the end of the read is notified.
        #[tokio::test]
        async fn the_end_of_the_read_a_pending_answer_waits_for_is_notified() {
            let (mut store, aggregators) = warm().await;
            // The notification of the first read, which nothing waited for.
            aggregators.read_ended.notified().await;

            let state = pq_state(EPOCH, 5000);
            set_head(&mut store, HEAD_B, 2, None);
            let slot = EPOCH * slots_per_epoch();
            let of_b = aggregator(5000, EPOCH, slot);
            assert_eq!(aggregators.is_eligible(slot, of_b), Pending);
            store.cache_state(CacheKey::BlockState(HEAD_B), Arc::new(state));

            let ended = aggregators.read_ended.notified();
            tokio::time::timeout(Duration::from_secs(10), ended)
                .await
                .expect("the read's end is notified");
            assert!(!aggregators.refreshing.load(Ordering::Acquire));
            assert_eq!(aggregators.is_eligible(slot, of_b), Eligible);
        }

        /// A read that never gets to run, as when the runtime is going away,
        /// or that panics, ends all the same: the next check can start
        /// another, and what waited for it is told.
        #[tokio::test]
        async fn a_read_that_does_not_finish_still_ends() {
            let (store, aggregators) = warm().await;
            aggregators.read_ended.notified().await;
            aggregators.refreshing.store(true, Ordering::Release);
            drop(WindowRead {
                head_root: HEAD_B,
                epoch: EPOCH,
                window: aggregators.window.clone(),
                refreshing: aggregators.refreshing.clone(),
                ended: aggregators.read_ended.clone(),
            });
            assert!(!aggregators.refreshing.load(Ordering::Acquire));
            let ended = aggregators.read_ended.notified();
            tokio::time::timeout(Duration::from_secs(10), ended)
                .await
                .expect("the read's end is notified");
            let window = aggregators.window.read().unwrap();
            assert_eq!(window.head_root, Some(HEAD_A), "the window is kept");
            assert_eq!(window.unreadable, Some(HEAD_B));
            drop(store);
        }

        /// A slot past the head's lookahead is answered for by the head's
        /// state advanced to the start of the slot's epoch (EIP-8529), which
        /// the first check has read. One further ahead than a header would be
        /// judged for is not, and is not read for over and over.
        #[tokio::test]
        async fn a_slot_past_the_heads_lookahead_is_answered_by_the_advanced_head() {
            use ethlambda_state_transition::beacon::helpers::pq::initialize_aggregation_committee_window;
            use ethlambda_types::beacon::containers::shared::Checkpoint;

            let mut head_state = with_validators_at(ForkName::Pq, 64);
            let window = initialize_aggregation_committee_window(&head_state).unwrap();
            let BeaconState::Pq(inner) = &mut head_state else {
                unreachable!("built as a PQ state")
            };
            inner.aggregation_committee_window = window;
            head_state.apply_pending_mutations();
            let head_epoch = head_state.slot() / slots_per_epoch();

            let mut store = store();
            set_head(&mut store, HEAD_A, 1, Some(head_state));
            let aggregators = HeadAggregators::new(store.clone());
            aggregators.refresh(HEAD_A, head_epoch);
            settle(&aggregators).await;

            let epoch = head_epoch + preset::MIN_SEED_LOOKAHEAD + 1;
            let slot = epoch * slots_per_epoch() + 1;
            assert_eq!(aggregators.is_eligible(slot, 0), Pending);
            settle(&aggregators).await;
            let checkpoint = Checkpoint {
                epoch,
                root: HEAD_A,
            };
            let advanced = ethlambda_state_transition::beacon::fork_choice::checkpoint_state(
                &store,
                &checkpoint,
                &store.config(),
            )
            .expect("the head advances");
            assert_eq!(advanced.slot(), epoch * slots_per_epoch());
            let eligible = slot_aggregators(&advanced, slot).expect("it names the slot's");
            for index in 0..64 {
                let expected = if eligible.contains(&index) {
                    Eligible
                } else {
                    Ineligible
                };
                assert_eq!(aggregators.is_eligible(slot, index), expected, "{index}");
            }
            assert!(!aggregators.refreshing.load(Ordering::Acquire));

            let out_of_reach = slot + slots_per_epoch();
            assert_eq!(aggregators.is_eligible(out_of_reach, 0), Pending);
            settle(&aggregators).await;
            assert_eq!(aggregators.is_eligible(out_of_reach, 0), Unknown);
            assert!(!aggregators.refreshing.load(Ordering::Acquire));
        }

        /// A slot past the head's lookahead whose epoch the head's state
        /// can't be advanced to is not taken for one out of the head's reach:
        /// the read failed. What waited for it is answered for no longer, so
        /// a replay ends, and a message that arrives afterwards reads again.
        #[tokio::test]
        async fn a_head_that_cant_be_advanced_is_read_again() {
            use ethlambda_state_transition::beacon::helpers::pq::initialize_aggregation_committee_window;

            let mut head_state = with_validators_at(ForkName::Pq, 64);
            let window = initialize_aggregation_committee_window(&head_state).unwrap();
            let BeaconState::Pq(inner) = &mut head_state else {
                unreachable!("built as a PQ state")
            };
            inner.aggregation_committee_window = window;
            // Nobody can propose two epochs on, so the epoch processing on the
            // way there fails.
            for index in 0..64 {
                head_state.validator_mut(index).unwrap().slashed = true;
            }
            head_state.apply_pending_mutations();
            let head_epoch = head_state.slot() / slots_per_epoch();

            let mut store = store();
            set_head(&mut store, HEAD_A, 1, Some(head_state));
            let aggregators = HeadAggregators::new(store.clone());
            aggregators.refresh(HEAD_A, head_epoch);
            settle(&aggregators).await;

            let epoch = head_epoch + preset::MIN_SEED_LOOKAHEAD + 1;
            let slot = epoch * slots_per_epoch() + 1;
            assert_eq!(aggregators.is_eligible(slot, 0), Pending);
            settle(&aggregators).await;
            {
                let window = aggregators.window.read().unwrap();
                assert_eq!(window.head_root, Some(HEAD_A));
                assert!(!window.epochs.contains(&epoch), "not recorded as read");
                assert_eq!(window.unreadable, Some(HEAD_A));
            }
            assert_eq!(aggregators.eligibility(slot, 0, true), Unknown);
            assert!(!aggregators.refreshing.load(Ordering::Acquire));

            // Not turned away for the failed read: it starts the next one.
            assert_eq!(aggregators.is_eligible(slot, 0), Pending);
            settle(&aggregators).await;
            assert_eq!(aggregators.eligibility(slot, 0, true), Unknown);
        }
    }
}
