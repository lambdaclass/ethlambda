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

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};

use ethlambda_network_api::AggregateArrival;
use ethlambda_state_transition::beacon::gossip::pq::{
    CheckedHeader, aggregate_completion_checks, aggregate_header_checks, aggregators_at_slot,
};
use ethlambda_state_transition::beacon::gossip::{IgnoreReason, Outcome};
use ethlambda_storage::{Store, pools::PooledPqAggregate};
use ethlambda_types::beacon::constants::MAXIMUM_GOSSIP_CLOCK_DISPARITY;
use ethlambda_types::beacon::containers::pq::{
    AttestationProof, SignedAggregateHeader, SignedPqAggregate,
};
use ethlambda_types::beacon::containers::proof_chunks::{
    AggregateId, AggregatePiece, ProofChunk, build_proof_chunks, proof_from_chunks,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{CommitteeIndex, ForkDigest, Slot, ValidatorIndex};
use ethlambda_types::time::unix_now_ms;
use libp2p::PeerId;
use libp2p::swarm::ConnectionId;
use spawned_concurrency::message::Message;
use spawned_concurrency::tasks::{ActorRef, Context, Handler};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::fork_schedule::ForkSchedule;
use super::topics::{BEACON_AGGREGATE_AND_PROOF, topic_name};
use super::verdict::guarded;
use super::waggle_aggregates::{
    AggregateDisseminationMessage, AggregateDisseminationService, AggregateOutcome,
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

/// How many slots of aggregators [`NodeHost`] remembers.
const AGGREGATOR_CACHE_SLOTS: usize = 4;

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
            aggregators: Mutex::default(),
            seen_aggregates: server.seen_aggregates.clone(),
        };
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
/// sends the header along with the first. The aggregate is recorded as seen
/// and handed on as a peer's accepted one is, since Waggle never brings a
/// node its own aggregate back. One the seen cache already covers is not
/// published, as peers would ignore it (Lighthouse's rule).
///
/// Telemetry's publication record opens here, at `handoff`, and travels with
/// the aggregate into the service's mailbox: the service gives it its result
/// and closes it, once a peer's send queue first takes something of the
/// aggregate. One refused here (the seen cache, the mailbox) closes here.
pub(crate) fn publish(
    server: &mut P2PServer,
    aggregate: SignedPqAggregate,
    committee_index: CommitteeIndex,
    attesting_indices: Vec<ValidatorIndex>,
    handoff: Option<ethlambda_telemetry::pq_events::Point>,
) {
    use ethlambda_telemetry::pq_events::{self, duty, waggle as telemetry};

    let SignedPqAggregate {
        signed_aggregate_header,
        proof,
    } = aggregate;
    let header = CheckedHeader::proven(signed_aggregate_header, committee_index, attesting_indices);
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
    let seen = !server
        .seen_aggregates
        .write()
        .expect("seen aggregates lock poisoned")
        .record_parts(&key, &bits);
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
        Ok(()) => debug!(
            slot,
            aggregator_index, "Publishing an aggregate over Waggle"
        ),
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
        }
    }
    hand_on(server, &header, proof, StdInstant::now());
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
    /// The aggregators of the last few slots asked about, as reading them
    /// takes the head state.
    aggregators: Mutex<Vec<(Slot, Option<Vec<ValidatorIndex>>)>>,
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
}

impl Host for NodeHost {
    fn fork_digest_at(&self, slot: Slot) -> ForkDigest {
        self.schedule.digest_at(slot / preset::slots_per_epoch())
    }

    fn aggregators_at(&self, slot: Slot) -> Option<Vec<ValidatorIndex>> {
        let mut cache = self.aggregators.lock().expect("aggregator cache poisoned");
        if let Some((_, aggregators)) = cache.iter().find(|(cached, _)| *cached == slot) {
            return aggregators.clone();
        }
        let aggregators = aggregators_at_slot(&self.store, slot);
        // A miss is not cached: the head may reach the slot shortly.
        if aggregators.is_some() {
            if cache.len() >= AGGREGATOR_CACHE_SLOTS {
                cache.remove(0);
            }
            cache.push((slot, aggregators.clone()));
        }
        aggregators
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
                    Err(HeaderRejection::Invalid)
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
            let outcome = guarded(
                || match aggregate_completion_checks(&store, &header, &proof) {
                    Ok(()) => Outcome::Accept,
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
                let pooled = hand_on(self, &header, proof, received_at);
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

/// Hand an accepted aggregate on as an accepted gossip aggregate is: to the
/// pool block production merges proofs from, its attesters recorded as
/// broadcast (what this node's own aggregators compare theirs against before
/// broadcasting, `should_broadcast_aggregate`), and its vote to the chain
/// actor.
fn hand_on(
    server: &P2PServer,
    header: &CheckedHeader,
    proof: AttestationProof,
    received_at: StdInstant,
) -> ethlambda_storage::pools::PqPoolInsert {
    let aggregate = header.aggregate();
    server.store.pq_signature_pool().note_broadcast(
        &aggregate.data,
        header.committee_index,
        &header.attesting_indices,
    );
    let pooled = PooledPqAggregate {
        attestation: aggregate.clone(),
        committee_index: header.committee_index,
        attesting_indices: header.attesting_indices.clone(),
        proof,
    };
    // Only the `pq` telemetry family reads why an aggregate was not kept.
    let classify = ethlambda_telemetry::pq_events::is_enabled();
    let pooled = server
        .store
        .pq_aggregate_pool()
        .insert_outcome(pooled, classify);
    let Some(blockchain) = &server.blockchain else {
        return pooled;
    };
    let arrival = AggregateArrival {
        decode_start: received_at,
        handed_off: StdInstant::now(),
    };
    let _ = blockchain
        .new_pq_aggregate(aggregate.data, header.attesting_indices.clone(), arrival)
        .inspect_err(|err| warn!(%err, "Failed to forward a Waggle aggregate"));
    pooled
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
            .with_fork_epoch(ForkName::Eip8483, 0)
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
            aggregation_bits: ProgressiveBitlist::with_length(4),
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

        publish(&mut server, posted.clone(), 0, vec![1, 2], None);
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

        publish(&mut server, posted, 0, vec![1, 2], None);
        assert!(
            mailbox.try_recv().is_err(),
            "a seen aggregate is not published"
        );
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
                aggregation_bits,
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
}
