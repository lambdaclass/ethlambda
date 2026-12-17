use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use libp2p::{
    PeerId,
    futures::StreamExt,
    gossipsub::{
        FailedMessages, IdentTopic, MessageId, PublishError, SubscriptionError, TopicHash,
        TopicScoreParams,
    },
    request_response,
    swarm::{ConnectionId, SwarmEvent, dial_opts::DialOpts},
};
use tokio::{sync::mpsc, time::MissedTickBehavior};
use tracing::{debug, error, info, warn};

use crate::{
    Behaviour, BehaviourEvent, ReqRespProtocol, ReqRespRequestId, beacon::scoring, metrics,
    req_resp::Request, req_resp::Response,
};

/// Interval between gossipsub mesh peer metric refreshes, and between the
/// checks that disconnect peers scored below the graylist or persistently slow.
const MESH_METRIC_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// How many consecutive [`MESH_METRIC_REFRESH_INTERVAL`] checks a peer must
/// have failed gossipsub sends in before it is disconnected; see [`SlowPeers`].
const SLOW_PEER_CHECK_LIMIT: u32 = 6;

/// A `SlowPeer` report counts towards a peer's streak only when its priority
/// or its non-priority failures exceed this. Lighthouse uses the same cut
/// before it penalizes a slow peer. A few failures in one heartbeat are more
/// likely late forwards that expired in the queue than a dead stream.
const SLOW_PEER_REPORT_THRESHOLD: usize = 10;

/// The most peers one check disconnects for being slow; see
/// [`SlowPeers::check`]. Gossipsub reports a forward that waited too long in a
/// peer's queue the same way it reports a full queue, so a saturated uplink or
/// a stalled runtime on our side makes every peer look slow at once.
/// Disconnecting them all in one check would leave the node without peers.
///
/// The cap bounds the rate, not the total: an uplink that stays too slow for
/// gossip past the streak still drains peers, this many per check, while
/// discovery refills them. That case is deliberately left alone, since
/// bandwidth that slow is not something the node can solve from its side.
const MAX_SLOW_PEER_DISCONNECTS_PER_CHECK: usize = 10;

/// How long a peer's eviction for a graylisted score counts against the IP
/// it connected from; see [`IpBans`].
const IP_EVICTION_WINDOW: Duration = Duration::from_secs(10 * 60);

/// How many different peer ids evicted from one IP inside
/// [`IP_EVICTION_WINDOW`] ban the IP. One id is never enough: an honest node
/// keeps its id, so a node this one scored badly by mistake costs its IP
/// nothing, however often it reconnects.
const IP_BAN_EVICTED_PEERS: usize = 3;

/// How long a banned IP's connections are closed as they open.
const IP_BAN_DURATION: Duration = Duration::from_secs(10 * 60);

/// How long a peer id's connections are closed as they open once its
/// eviction was counted after it had left ([`after_reject`]). Gossipsub
/// keeps the score of a peer it graylisted and ignores what that peer sends
/// when it returns; of one that left before its Rejects it keeps nothing, so
/// the id would return with a clean score and, an id counting once against
/// an IP, at no further cost to its address.
const DEPARTED_EVICTION_BAN: Duration = Duration::from_secs(10 * 60);

/// How long a closed connection's IP stays tied to the peer that used it, so
/// that Rejects reported after the peer left still count against the
/// address ([`after_reject`]). A verdict follows its message by the time the
/// check takes plus the time it waited for a permit, which is longest exactly
/// when a peer is spending this node's proof verifications.
const DEPARTED_PEER_MEMORY: Duration = Duration::from_secs(2 * 60);

/// How many closed connections' IPs [`IpBans`] keeps for one peer, the oldest
/// dropped first. A peer may open and close connections from as many
/// addresses as it has.
const MAX_CLOSED_IPS_PER_PEER: usize = 4;

/// How many peers [`IpBans`] keeps addresses for. Past it, the peer without a
/// connection that left longest ago is forgotten: connected peers are bounded
/// by the connection limits, departed ones only by how fast peers come and
/// go.
const MAX_TRACKED_PEERS: usize = 4096;

pub(crate) enum PqPublishHook {
    Aggregate {
        slot: u64,
        aggregator_index: u64,
        metadata: ethlambda_telemetry::pq_events::gossip::AggregateMetadata,
        extra: serde_json::Value,
        /// Where the Beacon API gave the aggregate up for publication. Boxed
        /// to keep the two variants near one size.
        handoff: Option<Box<ethlambda_telemetry::pq_events::Point>>,
        /// The uncompressed payload the publish path already held, for the
        /// ID gossipsub gives the message: `publish` returns it only on
        /// success, and a duplicate or a failure still names it, computed
        /// from these bytes then and only then.
        uncompressed: Vec<u8>,
        /// The aggregate's proof, keyed for its committee duty.
        proof_key: Option<ethlambda_telemetry::pq_events::duty::ProofKey>,
    },
    Proposal {
        slot: u64,
    },
}

pub enum SwarmCommand {
    Publish {
        topic: libp2p::gossipsub::IdentTopic,
        data: Vec<u8>,
        pq_hook: Option<Box<PqPublishHook>>,
        /// The `cl` family's publication of a block or envelope, finished
        /// with the result of the `publish` call below.
        cl: Option<Box<ethlambda_telemetry::pq_events::cl::Publication>>,
        /// Where to report what gossipsub did with it, for a caller that logs
        /// or keeps state on the answer (see [`SwarmHandle::publish_reporting`]).
        /// `None` for a fire-and-forget publish, whose failure the adapter logs
        /// at debug itself.
        outcome_tx: Option<tokio::sync::oneshot::Sender<PublishOutcome>>,
    },
    SetTrafficCollector(std::sync::Arc<ethlambda_telemetry::pq_events::traffic::Collector>),
    /// Join a topic after startup: the aggregator subnets, which a validator
    /// client names slot by slot.
    Subscribe(libp2p::gossipsub::IdentTopic),
    Unsubscribe(libp2p::gossipsub::IdentTopic),
    Dial {
        /// Carries the full set of addresses worth trying for one dial attempt
        /// (a peer's QUIC and TCP ports both, say): libp2p races every address
        /// in a single `DialOpts` rather than treating each as a separate
        /// attempt, which is what lets a live TCP address rescue a dial whose
        /// advertised QUIC port does not answer.
        opts: DialOpts,
        /// Callback reporting what the swarm did with the dial. `None` when the
        /// caller does not need to know.
        outcome_tx: Option<tokio::sync::oneshot::Sender<DialOutcome>>,
    },
    SendRequest {
        peer: PeerId,
        request: Request,
        protocol: ReqRespProtocol,
        /// Callback to report the assigned [`ReqRespRequestId`].
        request_id_tx: Option<tokio::sync::oneshot::Sender<ReqRespRequestId>>,
    },
    SendResponse {
        channel: request_response::ResponseChannel<Response>,
        response: Response,
    },
    /// Replace these topics' score parameters (beacon only; see
    /// [`scoring::refresh`] and [`crate::beacon::transition::apply`], which
    /// sends them ahead of the topics it joins).
    SetTopicScoreParams(Vec<(IdentTopic, TopicScoreParams)>),
    /// Subscribe to a Waggle topic, answering with the receiver of its events,
    /// or `None` if it is subscribed already. Dropping the receiver
    /// unsubscribes.
    WaggleSubscribe {
        topic: Vec<u8>,
        reply: tokio::sync::oneshot::Sender<
            Option<async_channel::Receiver<crate::waggle::TopicEvent>>,
        >,
    },
    /// Close every connection to a peer that misbehaved outside gossipsub,
    /// which scores it no lower for it.
    Disconnect(PeerId),
    /// A verdict for a gossip message gossipsub is holding (beacon only).
    ReportValidation {
        message_id: libp2p::gossipsub::MessageId,
        propagation_source: PeerId,
        acceptance: libp2p::gossipsub::MessageAcceptance,
        /// The message's topic, which a Reject is scored by.
        topic: TopicHash,
        /// Topic kind, for the expired-verdict metric.
        kind: &'static str,
    },
}

/// What the swarm did with a dial, as far as a caller's bookkeeping cares.
///
/// The distinction matters because the two refusals want opposite handling. A
/// dial refused because one is already in flight has a terminal event coming
/// (`ConnectionEstablished` then eventually `ConnectionClosed`, or
/// `OutgoingConnectionError`), so per-peer bookkeeping recorded now is still
/// torn down later. A dial nothing will ever come of has no such event, so
/// recording anything would leak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialOutcome {
    /// The swarm took the dial. A terminal event will follow.
    Queued,
    /// Refused because this peer is already connected or already being dialed.
    /// That other attempt still produces a terminal event.
    AlreadyInProgress,
    /// Refused with nothing in flight and nothing to come: no address to dial, a
    /// behaviour denied it, the peer is us, or the adapter is gone.
    Unreachable,
}

impl From<&libp2p::swarm::DialError> for DialOutcome {
    /// Matched exhaustively on purpose. `DialError` is not `#[non_exhaustive]`
    /// in libp2p-swarm, so a variant added on a libp2p upgrade breaks the build
    /// here and forces a decision, rather than being absorbed by a wildcard as
    /// `Unreachable` — the classification that leaks bookkeeping if it is wrong.
    fn from(err: &libp2p::swarm::DialError) -> Self {
        use libp2p::swarm::DialError;
        match err {
            DialError::DialPeerConditionFalse(_) => Self::AlreadyInProgress,
            // The other three refusals `Swarm::dial` returns synchronously.
            DialError::LocalPeerId { .. } | DialError::NoAddresses | DialError::Denied { .. } => {
                Self::Unreachable
            }
            // Reached only through a terminal `OutgoingConnectionError`, never
            // from `Swarm::dial` itself, so no caller reads this answer; the
            // conservative one is still the right default.
            DialError::Aborted | DialError::WrongPeerId { .. } | DialError::Transport(_) => {
                Self::Unreachable
            }
        }
    }
}

/// What gossipsub did with a publish, for a caller that asked for it through
/// [`SwarmHandle::publish_reporting`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishOutcome {
    /// Handed to at least one peer.
    Published,
    /// Refused as a duplicate. A message's id is its topic and payload alone,
    /// and gossipsub keeps the id of every message it sent to a peer or
    /// received from one for its duplicate cache's lifetime (`seen_ttl`, two
    /// epochs on the beacon wire), refusing to publish it again until then. So
    /// this very message went out from this node earlier, or a peer sent it
    /// here: it cannot be sent again, and that is not this publish failing.
    /// (An earlier publish that found every peer's queue full left its id
    /// there too, so its retry also lands here although no peer got it.)
    Duplicate,
    /// Not handed to any peer, with the reason for the log: no peer is
    /// subscribed to the topic (`NoPeersSubscribedToTopic`, in which case
    /// gossipsub keeps no trace of the message and a later publish of it can
    /// still go out), every recipient's queue was full, the message is too
    /// large, or the adapter is gone.
    Failed(String),
}

impl From<Result<MessageId, PublishError>> for PublishOutcome {
    fn from(result: Result<MessageId, PublishError>) -> Self {
        match result {
            Ok(_) => Self::Published,
            Err(PublishError::Duplicate) => Self::Duplicate,
            Err(err) => Self::Failed(err.to_string()),
        }
    }
}

impl PublishOutcome {
    /// The answer when the adapter never ran the publish.
    fn adapter_closed() -> Self {
        Self::Failed("the swarm adapter is closed".to_string())
    }

    /// Whether no peer was handed the message, so it is still owed a publish.
    pub fn failed(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

/// A publish already queued with the adapter, whose [`PublishOutcome`] is read
/// with [`Self::outcome`]. The publish does not wait for the receipt to be
/// read, so a caller can hand off other work first.
#[must_use = "the receipt is how the publish's outcome is read"]
pub struct PublishReceipt(Option<tokio::sync::oneshot::Receiver<PublishOutcome>>);

impl PublishReceipt {
    /// What gossipsub did with the publish, once the adapter has run it.
    pub async fn outcome(self) -> PublishOutcome {
        let Some(outcome_rx) = self.0 else {
            return PublishOutcome::adapter_closed();
        };
        outcome_rx
            .await
            .unwrap_or_else(|_| PublishOutcome::adapter_closed())
    }
}

#[derive(Clone)]
pub struct SwarmHandle {
    cmd_tx: mpsc::UnboundedSender<SwarmCommand>,
}

impl SwarmHandle {
    pub fn publish(&self, topic: libp2p::gossipsub::IdentTopic, data: Vec<u8>) {
        self.publish_with_pq(topic, data, None);
    }

    pub(crate) fn publish_with_pq(
        &self,
        topic: libp2p::gossipsub::IdentTopic,
        data: Vec<u8>,
        pq_hook: Option<Box<PqPublishHook>>,
    ) {
        self.publish_with_hooks(topic, data, pq_hook, None);
    }

    /// Publish with the measurement hooks that observe the call: the `pq`
    /// family's and the `cl` family's publication of a block or envelope.
    pub(crate) fn publish_with_hooks(
        &self,
        topic: libp2p::gossipsub::IdentTopic,
        data: Vec<u8>,
        pq_hook: Option<Box<PqPublishHook>>,
        cl: Option<Box<ethlambda_telemetry::pq_events::cl::Publication>>,
    ) {
        self.send_publish(topic, data, pq_hook, cl, None);
    }

    /// [`Self::publish_with_hooks`], reporting what gossipsub did with it as
    /// [`Self::publish_reporting`] does.
    pub(crate) fn publish_reporting_with_hooks(
        &self,
        topic: libp2p::gossipsub::IdentTopic,
        data: Vec<u8>,
        pq_hook: Option<Box<PqPublishHook>>,
        cl: Option<Box<ethlambda_telemetry::pq_events::cl::Publication>>,
    ) -> PublishReceipt {
        let (outcome_tx, outcome_rx) = tokio::sync::oneshot::channel();
        let queued = self.send_publish(topic, data, pq_hook, cl, Some(outcome_tx));
        PublishReceipt(queued.then_some(outcome_rx))
    }

    /// Queue a publish with the adapter. Returns whether it was queued; when
    /// it was not, the measurement hooks are closed as a local failure here.
    fn send_publish(
        &self,
        topic: libp2p::gossipsub::IdentTopic,
        data: Vec<u8>,
        pq_hook: Option<Box<PqPublishHook>>,
        cl: Option<Box<ethlambda_telemetry::pq_events::cl::Publication>>,
        outcome_tx: Option<tokio::sync::oneshot::Sender<PublishOutcome>>,
    ) -> bool {
        let sent = self.cmd_tx.send(SwarmCommand::Publish {
            topic,
            data,
            pq_hook,
            cl,
            outcome_tx,
        });
        let Err(tokio::sync::mpsc::error::SendError(command)) = sent else {
            return true;
        };
        debug!("Swarm adapter closed, cannot publish");
        // A definitive local failure: `publish` is never invoked.
        if let SwarmCommand::Publish { pq_hook, cl, .. } = command {
            if let Some(cl) = cl {
                cl.finish(
                    None,
                    None,
                    ethlambda_telemetry::pq_events::cl::PublishResult::FailedLocally("shutdown"),
                    None,
                );
            }
            match pq_hook.map(|hook| *hook) {
                Some(PqPublishHook::Aggregate {
                    aggregator_index,
                    proof_key: Some(proof_key),
                    ..
                }) => ethlambda_telemetry::pq_events::duty::broadcast_refused(
                    proof_key,
                    aggregator_index,
                    "shutdown",
                ),
                Some(PqPublishHook::Proposal { slot }) => {
                    ethlambda_telemetry::pq_events::duty::proposal_failed_locally(slot, "shutdown")
                }
                _ => {}
            }
        }
        false
    }

    pub(crate) fn set_traffic_collector(
        &self,
        collector: std::sync::Arc<ethlambda_telemetry::pq_events::traffic::Collector>,
    ) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::SetTrafficCollector(collector))
            .inspect_err(|_| debug!("Swarm adapter closed, cannot install PQ traffic collector"));
    }

    /// [`Self::publish`], reporting what gossipsub did with it. The publish is
    /// queued at once, in order with every other command; the receipt only
    /// reads its answer.
    ///
    /// For a caller that logs the outcome itself, at the level its topic
    /// warrants, or remembers it: the adapter logs nothing for these.
    pub fn publish_reporting(
        &self,
        topic: libp2p::gossipsub::IdentTopic,
        data: Vec<u8>,
    ) -> PublishReceipt {
        self.publish_reporting_with_hooks(topic, data, None, None)
    }

    pub fn subscribe(&self, topic: libp2p::gossipsub::IdentTopic) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::Subscribe(topic))
            .inspect_err(|_| debug!("Swarm adapter closed, cannot subscribe"));
    }

    /// See [`SwarmCommand::WaggleSubscribe`].
    pub fn waggle_subscribe(
        &self,
        topic: Vec<u8>,
        reply: tokio::sync::oneshot::Sender<
            Option<async_channel::Receiver<crate::waggle::TopicEvent>>,
        >,
    ) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::WaggleSubscribe { topic, reply })
            .inspect_err(|_| debug!("Swarm adapter closed, cannot subscribe on Waggle"));
    }

    pub fn disconnect(&self, peer_id: PeerId) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::Disconnect(peer_id))
            .inspect_err(|_| debug!("Swarm adapter closed, cannot disconnect"));
    }

    pub fn unsubscribe(&self, topic: libp2p::gossipsub::IdentTopic) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::Unsubscribe(topic))
            .inspect_err(|_| debug!("Swarm adapter closed, cannot unsubscribe"));
    }

    pub fn dial(&self, opts: DialOpts) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::Dial {
                opts,
                outcome_tx: None,
            })
            .inspect_err(|_| debug!("Swarm adapter closed, cannot dial"));
    }

    /// Dial and report what the swarm did with it.
    ///
    /// `Swarm::dial` rejects some dials synchronously — `LocalPeerId`,
    /// `NoAddresses`, `Denied`, and `DialPeerConditionFalse` (already connected,
    /// or already dialing) — and those produce **no** `OutgoingConnectionError`
    /// event. A caller that keeps per-dial bookkeeping has to know, or nothing
    /// will ever tear that bookkeeping down, and it has to know *which* refusal
    /// it was: see [`DialOutcome`].
    ///
    /// [`DialOutcome::Queued`] only means the dial was taken: success or failure
    /// still arrives later as `ConnectionEstablished` or
    /// `OutgoingConnectionError`.
    pub async fn dial_outcome(&self, opts: DialOpts) -> DialOutcome {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self
            .cmd_tx
            .send(SwarmCommand::Dial {
                opts,
                outcome_tx: Some(tx),
            })
            .is_err()
        {
            debug!("Swarm adapter closed, cannot dial");
            return DialOutcome::Unreachable;
        }
        rx.await.unwrap_or(DialOutcome::Unreachable)
    }

    /// Send a request on `protocol`'s own field and return the assigned
    /// [`ReqRespRequestId`]. Must be called from an async context (actor
    /// handlers are async).
    pub async fn send_request(
        &self,
        peer: PeerId,
        request: Request,
        protocol: ReqRespProtocol,
    ) -> Option<ReqRespRequestId> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self
            .cmd_tx
            .send(SwarmCommand::SendRequest {
                peer,
                request,
                protocol,
                request_id_tx: Some(tx),
            })
            .is_err()
        {
            debug!("Swarm adapter closed, cannot send request");
            return None;
        }
        rx.await.ok()
    }

    pub fn send_response(
        &self,
        channel: request_response::ResponseChannel<Response>,
        response: Response,
    ) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::SendResponse { channel, response })
            .inspect_err(|_| debug!("Swarm adapter closed, cannot send response"));
    }

    pub fn set_topic_score_params(&self, topics: Vec<(IdentTopic, TopicScoreParams)>) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::SetTopicScoreParams(topics))
            .inspect_err(|_| debug!("Swarm adapter closed, cannot set topic score parameters"));
    }

    pub fn report_validation(
        &self,
        message_id: libp2p::gossipsub::MessageId,
        propagation_source: PeerId,
        acceptance: libp2p::gossipsub::MessageAcceptance,
        topic: TopicHash,
        kind: &'static str,
    ) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::ReportValidation {
                message_id,
                propagation_source,
                acceptance,
                topic,
                kind,
            })
            .inspect_err(|_| debug!("Swarm adapter closed, cannot report a gossip verdict"));
    }

    /// A handle whose commands land in the returned receiver instead of a
    /// swarm, so a test can read what was sent, and in what order.
    #[cfg(test)]
    pub(crate) fn capturing() -> (Self, mpsc::UnboundedReceiver<SwarmCommand>) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        (Self { cmd_tx }, cmd_rx)
    }
}

/// `score_decay_interval` is how often the swarm's gossipsub decays its
/// score counters, `None` when it runs unscored (lean).
pub fn start_swarm_adapter(
    swarm: libp2p::Swarm<Behaviour>,
    node_names: HashMap<PeerId, String>,
    score_decay_interval: Option<Duration>,
) -> (
    impl futures::Stream<Item = SwarmEvent<BehaviourEvent>>,
    SwarmHandle,
) {
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

    let ip_bans = IpBans::decaying_every(score_decay_interval);
    tokio::spawn(swarm_loop(swarm, event_tx, cmd_rx, node_names, ip_bans));

    let stream = tokio_stream::wrappers::UnboundedReceiverStream::new(event_rx);
    let handle = SwarmHandle { cmd_tx };
    (stream, handle)
}

async fn swarm_loop(
    mut swarm: libp2p::Swarm<Behaviour>,
    event_tx: mpsc::UnboundedSender<SwarmEvent<BehaviourEvent>>,
    mut cmd_rx: mpsc::UnboundedReceiver<SwarmCommand>,
    node_names: HashMap<PeerId, String>,
    mut ip_bans: IpBans,
) {
    let mut mesh_metric_tick = tokio::time::interval(MESH_METRIC_REFRESH_INTERVAL);
    mesh_metric_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut pq_traffic_tick = tokio::time::interval(std::time::Duration::from_secs(1));
    pq_traffic_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut pq_traffic: Option<std::sync::Arc<ethlambda_telemetry::pq_events::traffic::Collector>> =
        None;
    let mut slow_peers = SlowPeers::default();
    let exit = loop {
        tokio::select! {
            event = swarm.next() => {
                let Some(event) = event else { break LoopExit::SwarmEnded };
                match &event {
                    SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(
                        libp2p::gossipsub::Event::SlowPeer { peer_id, failed_messages },
                    )) => slow_peers.record(*peer_id, failed_messages),
                    SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
                        let ip = ip_of(endpoint.get_remote_address());
                        close_if_banned(&mut swarm, &mut ip_bans, *peer_id, *connection_id, ip);
                    }
                    SwarmEvent::ConnectionClosed { peer_id, connection_id, .. } => {
                        ip_bans.closed(peer_id, *connection_id, Instant::now());
                    }
                    _ => {}
                }
                if event_tx.send(event).is_err() { break LoopExit::ActorStopped }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break LoopExit::ActorStopped };
                if let SwarmCommand::SetTrafficCollector(collector) = cmd {
                    pq_traffic = Some(collector);
                } else {
                    // A Reject is what takes a peer below the graylist, so
                    // that is when to look: left to the periodic check, the
                    // peer keeps its connection for up to
                    // `MESH_METRIC_REFRESH_INTERVAL` more. It is also the
                    // only moment a peer that already left can be charged.
                    let rejected = match &cmd {
                        SwarmCommand::ReportValidation {
                            propagation_source,
                            acceptance: libp2p::gossipsub::MessageAcceptance::Reject,
                            topic,
                            ..
                        } => Some((*propagation_source, topic.clone())),
                        _ => None,
                    };
                    execute_command(&mut swarm, cmd);
                    if let Some((peer_id, topic)) = rejected {
                        after_reject(&mut swarm, &mut ip_bans, peer_id, &topic);
                    }
                }
            }
            _ = pq_traffic_tick.tick(), if pq_traffic.is_some() => {
                if let Some(collector) = &pq_traffic {
                    collector.tick();
                }
            }
            _ = mesh_metric_tick.tick() => {
                metrics::update_gossip_mesh_peers(
                    swarm.behaviour().gossipsub.all_mesh_peers(),
                    &node_names,
                );
                // Published from here because this task owns the swarm, and on
                // a timer rather than per connection event so the figure cannot
                // drift when an event is missed: these are the counters the
                // connection limits are actually enforced against, so they are
                // worth reading from the source on a schedule rather than
                // reconstructing. Compared against `lean_peers_by_direction`, a
                // persistent gap is a connection charged to the cap that no
                // live peer is using.
                let info = swarm.network_info();
                let counters = info.connection_counters();
                metrics::set_swarm_established_connections(
                    counters.num_established_incoming(),
                    counters.num_established_outgoing(),
                );
                disconnect_graylisted_peers(&mut swarm, &mut ip_bans);
                disconnect_slow_peers(&mut swarm, &mut slow_peers);
            }
        }
    };
    if let Some(collector) = &pq_traffic {
        collector.shutdown();
    }
    match exit {
        LoopExit::ActorStopped => info!("Swarm adapter loop stopped: the P2P actor shut down"),
        LoopExit::SwarmEnded => {
            error!(
                "Swarm adapter loop exited: the swarm stopped, so P2P networking is no longer functional"
            )
        }
    }
}

/// Why [`swarm_loop`] returned.
///
/// The P2P actor dropping its end of either channel is how a graceful
/// shutdown reaches this task, so that exit is routine. An actor that panicked
/// instead of stopping looks the same from here, but `spawned-concurrency`
/// already logs that panic as an error. The swarm's own event stream never
/// ends while the swarm lives, so its end is the one exit worth an error.
enum LoopExit {
    ActorStopped,
    SwarmEnded,
}

/// Peers gossipsub reported as failing to take messages, tracked across the
/// periodic checks so that only a persistent failure costs a peer its
/// connection.
///
/// The failure this exists for is a dead gossipsub stream. The connection
/// handler disables itself for good after a handful of substream
/// negotiations on one connection, successful ones included, and from then
/// on never takes another message off the peer's send queue. The behaviour is
/// not told: it keeps queueing for the peer up to the queue's capacity, and
/// queued messages are only dropped when the handler takes them off, so a
/// full queue of message copies stays in memory for as long as the connection
/// lives, which other protocols keep open. The one trace this leaves is
/// gossipsub's `SlowPeer` report, emitted every heartbeat for each peer whose
/// queue refused a message (or that let a message expire in it, which the
/// report does not tell apart). Disconnecting frees the queue; a peer that
/// reconnects gets a fresh handler.
///
/// Three rules keep a slow but working peer, or a slow node of our own, from
/// costing connections:
/// - A report counts only above [`SLOW_PEER_REPORT_THRESHOLD`] failures.
/// - A peer reported in fewer than [`SLOW_PEER_CHECK_LIMIT`] consecutive
///   checks keeps its connection, so a burst of expiries from a peer that
///   catches up is not enough.
/// - One check disconnects at most [`MAX_SLOW_PEER_DISCONNECTS_PER_CHECK`]
///   peers.
#[derive(Default)]
struct SlowPeers {
    /// Failed messages per peer, from the reports since the last check that
    /// passed [`SLOW_PEER_REPORT_THRESHOLD`].
    reported: HashMap<PeerId, usize>,
    /// Per peer, the consecutive checks it has been reported in and the
    /// failed messages across them.
    streaks: HashMap<PeerId, (u32, usize)>,
}

/// What one [`SlowPeers::check`] found.
#[derive(Debug, PartialEq)]
struct SlowPeerCheck {
    /// Peers to disconnect, the most failed messages first, each with its
    /// failed messages across the streak. At most
    /// [`MAX_SLOW_PEER_DISCONNECTS_PER_CHECK`] of them.
    disconnect: Vec<(PeerId, usize)>,
    /// How many more peers reached [`SLOW_PEER_CHECK_LIMIT`] but were left for
    /// a later check by the cap.
    deferred: usize,
}

impl SlowPeers {
    fn record(&mut self, peer_id: PeerId, failed_messages: &FailedMessages) {
        let FailedMessages {
            priority,
            non_priority,
        } = *failed_messages;
        if priority <= SLOW_PEER_REPORT_THRESHOLD && non_priority <= SLOW_PEER_REPORT_THRESHOLD {
            return;
        }
        let reported = self.reported.entry(peer_id).or_default();
        *reported = reported.saturating_add(priority.saturating_add(non_priority));
    }

    /// Closes one check: a peer reported since the last one extends its
    /// streak, every other peer loses it. Of the peers whose streak reached
    /// [`SLOW_PEER_CHECK_LIMIT`], returns the ones with the most failed
    /// messages, up to [`MAX_SLOW_PEER_DISCONNECTS_PER_CHECK`], and forgets
    /// them. The rest keep their streak, so a peer still reported at the next
    /// check is a candidate again then.
    fn check(&mut self) -> SlowPeerCheck {
        let reported = std::mem::take(&mut self.reported);
        self.streaks
            .retain(|peer_id, _| reported.contains_key(peer_id));
        let mut persistent = Vec::new();
        for (peer_id, failed) in reported {
            let (checks, total) = self.streaks.entry(peer_id).or_default();
            *checks += 1;
            *total = total.saturating_add(failed);
            if *checks >= SLOW_PEER_CHECK_LIMIT {
                persistent.push((peer_id, *total));
            }
        }
        persistent.sort_unstable_by(|(_, a), (_, b)| b.cmp(a));
        let deferred = persistent
            .len()
            .saturating_sub(MAX_SLOW_PEER_DISCONNECTS_PER_CHECK);
        persistent.truncate(MAX_SLOW_PEER_DISCONNECTS_PER_CHECK);
        for (peer_id, _) in &persistent {
            self.streaks.remove(peer_id);
        }
        SlowPeerCheck {
            disconnect: persistent,
            deferred,
        }
    }
}

/// Whether gossipsub peer scoring is on, which is what makes a node beacon
/// rather than lean: the gate both periodic disconnect passes share.
///
/// `peer_score` is `Some` for any peer id, this node's own included, exactly
/// when scoring is on, so asking about our own id answers without depending
/// on which peers are connected. `beacon::scoring`'s
/// `only_the_beacon_swarm_scores_peers` pins that answer for both chains.
fn scoring_enabled(swarm: &libp2p::Swarm<Behaviour>) -> bool {
    swarm
        .behaviour()
        .gossipsub
        .peer_score(swarm.local_peer_id())
        .is_some()
}

/// Disconnect the peers [`SlowPeers`] finds persistently failing to take
/// gossipsub messages, up to its per-check cap.
///
/// Beacon only, like [`disconnect_graylisted_peers`]: the check still runs on
/// lean, so the reports do not pile up, but nothing is disconnected.
fn disconnect_slow_peers(swarm: &mut libp2p::Swarm<Behaviour>, slow_peers: &mut SlowPeers) {
    let SlowPeerCheck {
        disconnect,
        deferred,
    } = slow_peers.check();
    if !scoring_enabled(swarm) {
        return;
    }
    if deferred > 0 {
        let disconnecting = disconnect.len();
        warn!(
            disconnecting,
            deferred,
            "More peers kept failing to take gossipsub messages than one check disconnects, \
             which points at our own uplink or runtime; the rest wait for a later check"
        );
    }
    for (peer_id, failed) in disconnect {
        // `Err` only means the peer had no connection left, so there is no
        // queue to free and nothing to retry; its streak is gone, which is
        // right for a peer that reconnects with a fresh handler.
        if swarm.disconnect_peer_id(peer_id).is_ok() {
            metrics::inc_gossipsub_slow_peer_disconnects();
            info!(
                %peer_id,
                failed,
                "Disconnecting peer that kept failing to take gossipsub messages"
            );
        }
    }
}

/// Disconnect every peer gossipsub scores below the graylist, and publish how
/// the rest are spread across the score bands.
///
/// Gossipsub on its own only ignores a graylisted peer's RPCs, so the peer
/// would keep a connection slot it is no use in. The peer may reconnect, but
/// its score is retained for `retain_score` after it leaves: it comes back
/// graylisted and is dropped again on the next pass. A score is kept by peer
/// id, though, and a new id costs nothing, so each eviction also counts
/// against every IP the peer is connected from ([`IpBans`]).
///
/// A peer a Reject takes below the graylist does not wait for this pass:
/// [`after_reject`] drops it as the verdict is reported. This
/// pass is for the scores that fall without one (a decayed mesh-delivery
/// count, an IP shared with too many peers).
///
/// Does nothing on lean, which runs without scoring.
fn disconnect_graylisted_peers(swarm: &mut libp2p::Swarm<Behaviour>, ip_bans: &mut IpBans) {
    if !scoring_enabled(swarm) {
        return;
    }
    ip_bans.expire(Instant::now());
    let gossipsub = &swarm.behaviour().gossipsub;
    let mut bands: HashMap<&'static str, i64> =
        scoring::SCORE_BANDS.iter().map(|&band| (band, 0)).collect();
    let mut graylisted = Vec::new();
    for (peer_id, _topics) in gossipsub.all_peers() {
        let Some(score) = gossipsub.peer_score(peer_id) else {
            continue;
        };
        *bands.entry(scoring::score_band(score)).or_default() += 1;
        if score < scoring::GRAYLIST_THRESHOLD {
            graylisted.push((*peer_id, score));
        }
    }
    metrics::set_gossipsub_peers_by_score(&bands);
    for (peer_id, score) in graylisted {
        evict_graylisted(swarm, ip_bans, peer_id, score);
    }
}

/// Act on a Reject just reported against `peer_id` for a message on `topic`,
/// which gossipsub counts at once: disconnect the peer if that took its score
/// below the graylist, or, when the peer left before its verdicts, count its
/// eviction against the IP it was connected from once its Rejects add up to
/// what evicts a peer that stays.
///
/// A peer that has left is past the graylist when its score says so, or when
/// the Rejects reported since it left would have taken a score of zero below
/// it. The second count is this node's own, for the peer gossipsub no longer
/// scores: it drops a departing peer's counters outright unless its score is
/// zero or less, and from then on reports a score of zero for it (a score is
/// `None` only on a swarm that runs unscored), which no Reject moves. Without
/// it, a peer that leaves ahead of its verdicts could have any number of
/// invalid messages checked and cost its IP nothing.
///
/// The count is kept the way gossipsub keeps its own
/// ([`scoring::invalid_messages_penalty`]): by topic, each topic's Rejects
/// squared and weighed by the parameters gossipsub holds for it now, and
/// decayed as gossipsub decays its count ([`IpBans::rejected_after_leaving`]).
/// A Reject on a topic that is not scored (a data column's, a previous
/// digest's) counts nothing, and Rejects spread over topics count less than
/// as many on one, so nothing is charged to a peer that left that would not
/// have graylisted it had it stayed. Fewer Rejects than that cost it nothing:
/// an honest peer can earn one (a slashing valid on its state and already
/// applied in this node's).
///
/// A Reject that counts nothing still finds a peer whose score is below the
/// graylist already: it left before the periodic check reached it, and no
/// other path counts a peer that is gone.
///
/// The peer id evicted this way is then refused for
/// [`DEPARTED_EVICTION_BAN`], which is this node's to do as well: gossipsub
/// holds nothing against it.
///
/// Does nothing on lean, which runs without scoring.
pub(crate) fn after_reject(
    swarm: &mut libp2p::Swarm<Behaviour>,
    ip_bans: &mut IpBans,
    peer_id: PeerId,
    topic: &TopicHash,
) {
    let gossipsub = &swarm.behaviour().gossipsub;
    let Some(score) = gossipsub.peer_score(&peer_id) else {
        return;
    };
    if swarm.is_connected(&peer_id) {
        if score < scoring::GRAYLIST_THRESHOLD {
            evict_graylisted(swarm, ip_bans, peer_id, score);
        }
        return;
    }
    let params_of =
        |topic: &TopicHash| gossipsub.get_topic_params(&IdentTopic::new(topic.as_str()));
    let penalty_of = |topic: &TopicHash, rejects: f64| {
        scoring::invalid_messages_penalty(params_of(topic), rejects)
    };
    let decayed = |topic: &TopicHash, rejects: f64, ticks: u64| {
        scoring::decayed_invalid_messages(params_of(topic), rejects, ticks)
    };
    let now = Instant::now();
    let penalty: f64 = if penalty_of(topic, 1.0) == 0.0 {
        // Not scored: nothing to count, and nothing the score could have
        // moved by. What it was already is still looked at below.
        if !ip_bans.left_uncounted(&peer_id, now) {
            return;
        }
        0.0
    } else {
        let Some(rejected) = ip_bans.rejected_after_leaving(&peer_id, topic, now, decayed) else {
            return;
        };
        rejected
            .iter()
            .map(|(topic, rejects)| penalty_of(topic, *rejects))
            .sum()
    };
    if score >= scoring::GRAYLIST_THRESHOLD && penalty >= scoring::GRAYLIST_THRESHOLD {
        return;
    }
    metrics::inc_gossipsub_departed_peer_evictions();
    info!(
        %peer_id,
        score,
        penalty,
        ban_secs = DEPARTED_EVICTION_BAN.as_secs(),
        "Counting the eviction of a peer that left before its Rejects against its IP, and refusing its id"
    );
    let bans = ip_bans.evicted_after_leaving(peer_id, now);
    apply_ip_bans(swarm, bans);
}

/// Disconnect a peer scored below the graylist, count the eviction against
/// every IP it is connected from, and, when that bans one, close every
/// connection from it.
fn evict_graylisted(
    swarm: &mut libp2p::Swarm<Behaviour>,
    ip_bans: &mut IpBans,
    peer_id: PeerId,
    score: f64,
) {
    if ip_bans.counted(&peer_id) || swarm.disconnect_peer_id(peer_id).is_err() {
        return;
    }
    metrics::inc_gossipsub_score_disconnects();
    info!(%peer_id, score, "Disconnecting peer scored below the gossipsub graylist");
    let bans = ip_bans.evicted(peer_id, Instant::now());
    apply_ip_bans(swarm, bans);
}

/// Close every connection from the IPs an eviction just banned.
fn apply_ip_bans(swarm: &mut libp2p::Swarm<Behaviour>, bans: Vec<NewIpBan>) {
    for ban in bans {
        metrics::inc_gossipsub_ip_bans();
        warn!(
            ip = %ban.ip,
            evicted_peers = IP_BAN_EVICTED_PEERS,
            ban_secs = IP_BAN_DURATION.as_secs(),
            "Banning an IP several peers were evicted from for their gossipsub scores"
        );
        for (_, connection_id) in ban.connections {
            swarm.close_connection(connection_id);
        }
    }
}

/// Record that `peer_id` opened `connection_id` from `ip`, or, when the IP is
/// banned or the peer id is refused, close that connection and record
/// nothing. With the IP banned, a peer's connections from other addresses
/// stay.
pub(crate) fn close_if_banned(
    swarm: &mut libp2p::Swarm<Behaviour>,
    ip_bans: &mut IpBans,
    peer_id: PeerId,
    connection_id: ConnectionId,
    ip: Option<IpAddr>,
) {
    let Some(refused) = ip_bans.connected(peer_id, connection_id, ip, Instant::now()) else {
        return;
    };
    if !swarm.close_connection(connection_id) {
        return;
    }
    match refused {
        Refused::Ip => {
            metrics::inc_gossipsub_banned_ip_disconnects();
            debug!(%peer_id, ?ip, "Closing a connection opened from a banned IP");
        }
        Refused::Peer => {
            metrics::inc_gossipsub_refused_peer_disconnects();
            debug!(%peer_id, ?ip, "Closing a connection opened by a peer id evicted after it left");
        }
    }
}

/// Why [`IpBans::connected`] says to close a connection as it opens.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Refused {
    /// It was opened from a banned IP.
    Ip,
    /// Its peer id was evicted after it left, inside
    /// [`DEPARTED_EVICTION_BAN`].
    Peer,
}

/// The IP a connection's remote address names, if it names one.
pub(crate) fn ip_of(address: &libp2p::Multiaddr) -> Option<IpAddr> {
    address.iter().find_map(|protocol| match protocol {
        libp2p::multiaddr::Protocol::Ip4(ip) => Some(IpAddr::V4(ip)),
        libp2p::multiaddr::Protocol::Ip6(ip) => Some(IpAddr::V6(ip)),
        _ => None,
    })
}

/// The IPs whose connections are closed as they open, and the evictions that
/// put them there.
///
/// Gossipsub keeps a score by peer id, and an id is free: a peer evicted for
/// its score reconnects under a new one and starts from zero. On the PQ fork
/// that budget is worth something, since each invalid `attester_slashing` it
/// buys makes this node verify a leanVM proof before the Reject is counted.
/// So an eviction for a graylisted score is also counted against the IP the
/// peer connected from, and [`IP_BAN_EVICTED_PEERS`] different peer ids
/// evicted from one IP inside [`IP_EVICTION_WINDOW`] ban it for
/// [`IP_BAN_DURATION`].
///
/// A peer may hold several connections, from different addresses, so the
/// addresses are kept per connection: an eviction counts against every IP
/// the peer has a connection from, and a ban closes the connections from
/// that IP and no others. A closed connection's IP stays tied to its peer
/// for [`DEPARTED_PEER_MEMORY`], which is what lets the Rejects reported
/// after the peer left still count ([`after_reject`]).
///
/// A peer id whose eviction was counted after it left is refused too, for
/// [`DEPARTED_EVICTION_BAN`]: one id counts once against an IP, so without
/// that it could return, send as much again and leave ahead of the verdicts,
/// for as long as it liked.
///
/// By address, not by prefix: an IPv6 host with a routed prefix has an
/// address per attempt, and is not held back by this.
#[derive(Default)]
pub(crate) struct IpBans {
    /// Every peer with a connection, or with one closed inside
    /// [`DEPARTED_PEER_MEMORY`].
    peers: HashMap<PeerId, PeerAddresses>,
    /// The peers evicted from each IP, and when, once per peer id.
    evictions: HashMap<IpAddr, HashMap<PeerId, Instant>>,
    /// When each banned IP's ban ends.
    banned_until: HashMap<IpAddr, Instant>,
    /// The peer ids evicted after they left, and when each stops being
    /// refused. At most [`MAX_TRACKED_PEERS`].
    refused_peers: HashMap<PeerId, Instant>,
    /// How often gossipsub decays its score counters, which is how often a
    /// departed peer's Rejects are decayed here. `None` decays nothing.
    score_decay_interval: Option<Duration>,
}

/// Where one peer is, and recently was, connected from.
#[derive(Default)]
struct PeerAddresses {
    /// Each open connection and the IP it came from, if its address names
    /// one.
    open: Vec<(ConnectionId, Option<IpAddr>)>,
    /// The IPs of closed connections and when the last one from each closed,
    /// oldest first, at most [`MAX_CLOSED_IPS_PER_PEER`].
    closed: Vec<(IpAddr, Instant)>,
    /// Whether an eviction was counted since the peer's last connection
    /// opened. Several verdicts can be reported against a peer between its
    /// eviction and its last connection closing, and after it left.
    counted: bool,
    /// The Rejects reported against the peer on each scored topic while it
    /// had no connection, since its last one opened. A peer is counted out
    /// long before it has one on every scored topic.
    rejected_since_left: HashMap<TopicHash, DecayedRejects>,
}

/// One topic's Rejects against a peer that left, decayed up to a tick.
#[derive(Clone, Copy, Default)]
struct DecayedRejects {
    /// What the Rejects came to at `tick`.
    count: f64,
    /// The decay tick `count` was last brought up to, counted from when the
    /// peer left.
    tick: u64,
}

impl PeerAddresses {
    /// When the peer's last connection closed, if it has none open.
    fn left_at(&self) -> Option<Instant> {
        match self.open.is_empty() {
            true => self.closed.last().map(|(_, at)| *at),
            false => None,
        }
    }
}

/// An IP [`IpBans::evicted`] just banned, and the connections open from it.
#[derive(Debug, PartialEq)]
struct NewIpBan {
    ip: IpAddr,
    connections: Vec<(PeerId, ConnectionId)>,
}

impl IpBans {
    /// Bans that decay a departed peer's Rejects every
    /// `score_decay_interval`, as gossipsub does its own counters; with
    /// `None` (a swarm that runs unscored) they do not decay.
    pub(crate) fn decaying_every(score_decay_interval: Option<Duration>) -> Self {
        Self {
            score_decay_interval,
            ..Self::default()
        }
    }

    /// Records that `peer_id` opened `connection_id` from `ip`. `Some` when
    /// the connection is to be closed, for its peer id or for its IP.
    ///
    /// A connection refused is closed as it opens, so the peer has not come
    /// back and nothing about it is recorded: what was counted against it
    /// stays counted, the Rejects reported since it left keep adding up from
    /// when it did, and the address it tried from is not one it answers for.
    /// Otherwise an attempt from a banned IP would let a peer already
    /// counted against that IP be counted again.
    fn connected(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        ip: Option<IpAddr>,
        now: Instant,
    ) -> Option<Refused> {
        if self.refuses(&peer_id, now) {
            return Some(Refused::Peer);
        }
        if ip.is_some_and(|ip| self.banned(ip, now)) {
            return Some(Refused::Ip);
        }
        let addresses = self.peers.entry(peer_id).or_default();
        addresses.open.push((connection_id, ip));
        addresses.counted = false;
        addresses.rejected_since_left.clear();
        None
    }

    /// Whether connections from `ip` are refused at `now`.
    fn banned(&self, ip: IpAddr, now: Instant) -> bool {
        self.banned_until.get(&ip).is_some_and(|until| now < *until)
    }

    /// Whether `peer_id` was evicted after it left, inside
    /// [`DEPARTED_EVICTION_BAN`].
    pub(crate) fn refuses(&self, peer_id: &PeerId, now: Instant) -> bool {
        self.refused_peers
            .get(peer_id)
            .is_some_and(|until| now < *until)
    }

    /// Records that `connection_id` closed. Its IP stays tied to `peer_id`
    /// for [`DEPARTED_PEER_MEMORY`].
    pub(crate) fn closed(&mut self, peer_id: &PeerId, connection_id: ConnectionId, now: Instant) {
        let Some(addresses) = self.peers.get_mut(peer_id) else {
            return;
        };
        let Some(position) = addresses
            .open
            .iter()
            .position(|(open, _)| *open == connection_id)
        else {
            return;
        };
        if let (_, Some(ip)) = addresses.open.swap_remove(position) {
            addresses.closed.retain(|(closed, at)| {
                *closed != ip && now.duration_since(*at) < DEPARTED_PEER_MEMORY
            });
            if addresses.closed.len() == MAX_CLOSED_IPS_PER_PEER {
                addresses.closed.remove(0);
            }
            addresses.closed.push((ip, now));
        }
        if !addresses.open.is_empty() {
            return;
        }
        if addresses.closed.is_empty() {
            self.peers.remove(peer_id);
        } else if self.peers.len() > MAX_TRACKED_PEERS {
            self.forget_longest_departed();
        }
    }

    /// Drops the peer without a connection that left longest ago.
    fn forget_longest_departed(&mut self) {
        let longest_departed = self
            .peers
            .iter()
            .filter_map(|(peer_id, addresses)| Some((addresses.left_at()?, *peer_id)))
            .min();
        if let Some((_, peer_id)) = longest_departed {
            self.peers.remove(&peer_id);
        }
    }

    /// Whether an eviction of `peer_id` was already counted since its last
    /// connection opened.
    fn counted(&self, peer_id: &PeerId) -> bool {
        self.peers
            .get(peer_id)
            .is_some_and(|addresses| addresses.counted)
    }

    /// Whether `peer_id` has no connection and closed its last one inside
    /// [`DEPARTED_PEER_MEMORY`].
    fn left_recently(&self, peer_id: &PeerId, now: Instant) -> bool {
        self.peers
            .get(peer_id)
            .and_then(PeerAddresses::left_at)
            .is_some_and(|at| now.duration_since(at) < DEPARTED_PEER_MEMORY)
    }

    /// Whether `peer_id` left inside [`DEPARTED_PEER_MEMORY`] and has had no
    /// eviction counted since: the peer [`after_reject`] may still count.
    fn left_uncounted(&self, peer_id: &PeerId, now: Instant) -> bool {
        !self.counted(peer_id) && self.left_recently(peer_id, now)
    }

    /// Counts a Reject reported against `peer_id`, for a message on `topic`,
    /// after it left, and says what the Rejects on each topic since it did
    /// come to now. `None`, counting nothing, when the peer has a connection,
    /// left longer ago than [`DEPARTED_PEER_MEMORY`], or already had its
    /// eviction counted.
    ///
    /// Gossipsub decays its count of a peer's invalid messages at every
    /// decay tick, so a whole count kept here would charge a peer that left
    /// for more than one that stayed. The counts are decayed the same way:
    /// `decayed` says what a count on a topic becomes over a number of ticks
    /// ([`scoring::decayed_invalid_messages`]), and a tick passes every
    /// `score_decay_interval` from when the peer left.
    ///
    /// Gossipsub's own ticks fall somewhere else in that interval, and at
    /// least an interval apart, so between any two moments it has decayed at
    /// most once more than the ticks counted here. The counts returned are
    /// decayed that once more: never above what gossipsub would hold, and
    /// below it by one tick's decay at most.
    fn rejected_after_leaving(
        &mut self,
        peer_id: &PeerId,
        topic: &TopicHash,
        now: Instant,
        decayed: impl Fn(&TopicHash, f64, u64) -> f64,
    ) -> Option<Vec<(TopicHash, f64)>> {
        if !self.left_uncounted(peer_id, now) {
            return None;
        }
        let interval = self.score_decay_interval;
        let addresses = self.peers.get_mut(peer_id)?;
        let since_left = now.saturating_duration_since(addresses.left_at()?);
        let tick = interval.map_or(0, |interval| {
            u64::try_from(since_left.as_nanos() / interval.as_nanos().max(1)).unwrap_or(u64::MAX)
        });
        let rejects = addresses
            .rejected_since_left
            .entry(topic.clone())
            .or_default();
        let elapsed = tick.saturating_sub(rejects.tick);
        rejects.count = decayed(topic, rejects.count, elapsed) + 1.0;
        rejects.tick = tick;
        let counts = addresses.rejected_since_left.iter();
        Some(
            counts
                .map(|(topic, rejects)| {
                    let ticks = tick.saturating_sub(rejects.tick).saturating_add(1);
                    (topic.clone(), decayed(topic, rejects.count, ticks))
                })
                .collect(),
        )
    }

    /// Counts the eviction of `peer_id`, which has left, as [`Self::evicted`]
    /// does, and refuses its id for [`DEPARTED_EVICTION_BAN`].
    fn evicted_after_leaving(&mut self, peer_id: PeerId, now: Instant) -> Vec<NewIpBan> {
        if self.refused_peers.len() >= MAX_TRACKED_PEERS
            && !self.refused_peers.contains_key(&peer_id)
        {
            let ends_first = self.refused_peers.iter().min_by_key(|(_, until)| **until);
            if let Some(ends_first) = ends_first.map(|(peer_id, _)| *peer_id) {
                self.refused_peers.remove(&ends_first);
            }
        }
        self.refused_peers
            .insert(peer_id, now + DEPARTED_EVICTION_BAN);
        self.evicted(peer_id, now)
    }

    /// How many peer ids evicted from `ip` currently count against it.
    #[cfg(test)]
    pub(crate) fn evicted_from(&self, ip: IpAddr) -> usize {
        self.evictions.get(&ip).map_or(0, HashMap::len)
    }

    /// Counts `peer_id`'s eviction against every IP it has a connection
    /// from, and every IP it closed one from inside
    /// [`DEPARTED_PEER_MEMORY`]. Each IP that reaches
    /// [`IP_BAN_EVICTED_PEERS`] peer ids inside the window is banned, and the
    /// answer names it and every connection open from it.
    fn evicted(&mut self, peer_id: PeerId, now: Instant) -> Vec<NewIpBan> {
        let Some(addresses) = self.peers.get_mut(&peer_id) else {
            return Vec::new();
        };
        addresses.counted = true;
        let open = addresses.open.iter().filter_map(|(_, ip)| *ip);
        let closed = addresses
            .closed
            .iter()
            .filter(|(_, at)| now.duration_since(*at) < DEPARTED_PEER_MEMORY)
            .map(|(ip, _)| *ip);
        let mut ips: Vec<IpAddr> = open.chain(closed).collect();
        ips.sort();
        ips.dedup();
        ips.into_iter()
            .filter_map(|ip| self.count_against(ip, peer_id, now))
            .collect()
    }

    /// Counts one eviction of `peer_id` against `ip`, and bans the IP when
    /// that makes [`IP_BAN_EVICTED_PEERS`] peer ids inside the window.
    ///
    /// Nothing is counted against an IP while it is banned. Nothing connects
    /// from it then, so an eviction that reaches it is of a connection from
    /// before the ban, which the ban already answers for; counted, it would
    /// outlast the ban and leave the IP fewer than
    /// [`IP_BAN_EVICTED_PEERS`] evictions from the next one.
    fn count_against(&mut self, ip: IpAddr, peer_id: PeerId, now: Instant) -> Option<NewIpBan> {
        if self.banned(ip, now) {
            return None;
        }
        let evicted = self.evictions.entry(ip).or_default();
        evicted.retain(|_, at| now.duration_since(*at) < IP_EVICTION_WINDOW);
        evicted.insert(peer_id, now);
        if evicted.len() < IP_BAN_EVICTED_PEERS {
            return None;
        }
        self.evictions.remove(&ip);
        self.banned_until.insert(ip, now + IP_BAN_DURATION);
        let mut connections: Vec<(PeerId, ConnectionId)> = self
            .peers
            .iter()
            .flat_map(|(peer_id, addresses)| {
                let from_ip = addresses.open.iter().filter(|(_, at)| *at == Some(ip));
                from_ip.map(|(connection_id, _)| (*peer_id, *connection_id))
            })
            .collect();
        connections.sort();
        Some(NewIpBan { ip, connections })
    }

    /// Drops the bans that have ended, the evictions too old to count, and
    /// the peers that left too long ago for a verdict to matter.
    fn expire(&mut self, now: Instant) {
        self.banned_until.retain(|_, until| now < *until);
        self.refused_peers.retain(|_, until| now < *until);
        self.evictions.retain(|_, evicted| {
            evicted.retain(|_, at| now.duration_since(*at) < IP_EVICTION_WINDOW);
            !evicted.is_empty()
        });
        self.peers.retain(|_, addresses| {
            addresses
                .closed
                .retain(|(_, at)| now.duration_since(*at) < DEPARTED_PEER_MEMORY);
            !addresses.open.is_empty() || !addresses.closed.is_empty()
        });
    }
}

pub(crate) fn execute_command(swarm: &mut libp2p::Swarm<Behaviour>, cmd: SwarmCommand) {
    match cmd {
        SwarmCommand::WaggleSubscribe { topic, reply } => {
            let events = swarm.behaviour_mut().waggle.subscribe(topic);
            let _ = reply.send(events);
        }
        SwarmCommand::Disconnect(peer_id) => {
            let _ = swarm.disconnect_peer_id(peer_id);
        }
        SwarmCommand::Publish {
            topic,
            data,
            pq_hook,
            cl,
            outcome_tx,
        } => {
            use ethlambda_telemetry::pq_events::cl::Publication;
            let topic_str = topic.hash().into_string();
            // Taking the command off the channel is an observation
            // opportunity: a publication past its horizon closes as expired.
            let cl = cl.and_then(Publication::at_opportunity);
            let observed = pq_hook.is_some() || cl.is_some();
            // Both families read the call's two boundaries from the same
            // points, taken before either builds a record.
            let requested = observed.then(Publication::invoking).flatten();
            let res = swarm.behaviour_mut().gossipsub.publish(topic, data);
            let returned = observed.then(Publication::invoking).flatten();
            if let Some(cl) = cl {
                let (result, id) = cl_publish_result(&res);
                cl.finish(requested.clone(), returned.clone(), result, id);
            }
            if let (Some(hook), Some(requested), Some(returned)) = (pq_hook, requested, returned) {
                match *hook {
                    PqPublishHook::Aggregate {
                        slot,
                        aggregator_index,
                        metadata,
                        extra,
                        handoff,
                        uncompressed,
                        proof_key,
                    } => {
                        let (accepted, outcome, reason, id_opt) =
                            pq_publish_telemetry_outcome(&res, || {
                                let topic = libp2p::gossipsub::TopicHash::from_raw(&topic_str);
                                let id = crate::published_message_id(&topic, &uncompressed);
                                format!("0x{}", hex::encode(&id.0))
                            });
                        if let Some(pub_ref) = ethlambda_telemetry::pq_events::gossip::published(
                            &topic_str,
                            id_opt.as_deref(),
                            handoff.as_deref(),
                            &requested,
                            &returned,
                            outcome,
                            reason,
                            metadata,
                            extra,
                        ) {
                            ethlambda_telemetry::pq_events::duty::published(
                                slot,
                                aggregator_index,
                                proof_key,
                                &pub_ref,
                                &requested,
                                &returned,
                                duty_publish_result(&res, accepted),
                            );
                        }
                    }
                    PqPublishHook::Proposal { slot } => {
                        ethlambda_telemetry::pq_events::duty::proposal_published(
                            slot,
                            &requested,
                            &returned,
                            duty_publish_result(&res, res.is_ok()),
                        );
                    }
                }
            }
            match outcome_tx {
                // The caller logs the outcome, at the level its topic warrants.
                Some(outcome_tx) => {
                    let _ = outcome_tx.send(PublishOutcome::from(res));
                }
                None => {
                    let _ = res.inspect_err(
                        |err| debug!(topic = %topic_str, %err, "Swarm adapter: publish failed"),
                    );
                }
            }
        }
        SwarmCommand::SetTrafficCollector(_) => {}
        SwarmCommand::Subscribe(topic) => {
            match swarm.behaviour_mut().gossipsub.subscribe(&topic) {
                Ok(_) => {}
                // The subscription filter gates this node's own joins too. A
                // topic it refuses is one the node goes without, and nothing
                // retries the join. The fork rollover lists a digest before
                // joining it, so this is a topic kind missing from
                // `beacon::topics::every_topic`.
                Err(SubscriptionError::NotAllowed) => error!(
                    %topic,
                    "Swarm adapter: subscribe refused, the topic is not on the subscription \
                     allowlist; this node hears nothing on it"
                ),
                Err(err) => warn!(%topic, %err, "Swarm adapter: subscribe failed"),
            }
        }
        SwarmCommand::Unsubscribe(topic) => {
            swarm.behaviour_mut().gossipsub.unsubscribe(&topic);
        }
        SwarmCommand::Dial { opts, outcome_tx } => {
            let outcome = match swarm.dial(opts) {
                Ok(()) => DialOutcome::Queued,
                Err(err) => {
                    debug!(%err, "Swarm adapter: dial failed");
                    DialOutcome::from(&err)
                }
            };
            if let Some(tx) = outcome_tx {
                let _ = tx.send(outcome);
            }
        }
        SwarmCommand::SendRequest {
            peer,
            request,
            protocol,
            request_id_tx,
        } => {
            // Plain `send_request`: each field already offers exactly the one
            // protocol `protocol` names, so there is nothing to pin per call.
            // Which field is exhaustive on purpose; see `ReqRespProtocol`'s
            // doc comment.
            let behaviour = &mut swarm.behaviour_mut().req_resp;
            let id = match protocol {
                ReqRespProtocol::LeanStatus => behaviour.lean_status.send_request(&peer, request),
                ReqRespProtocol::LeanBlocksByRoot => {
                    behaviour.lean_blocks_by_root.send_request(&peer, request)
                }
                ReqRespProtocol::LeanBlocksByRange => {
                    behaviour.lean_blocks_by_range.send_request(&peer, request)
                }
                ReqRespProtocol::BeaconStatusV1 => {
                    behaviour.beacon_status_v1.send_request(&peer, request)
                }
                ReqRespProtocol::BeaconStatusV2 => {
                    behaviour.beacon_status_v2.send_request(&peer, request)
                }
                ReqRespProtocol::BeaconPing => behaviour.beacon_ping.send_request(&peer, request),
                ReqRespProtocol::BeaconMetadataV1 => {
                    behaviour.beacon_metadata_v1.send_request(&peer, request)
                }
                ReqRespProtocol::BeaconMetadataV2 => {
                    behaviour.beacon_metadata_v2.send_request(&peer, request)
                }
                ReqRespProtocol::BeaconMetadataV3 => {
                    behaviour.beacon_metadata_v3.send_request(&peer, request)
                }
                ReqRespProtocol::BeaconMetadataV4 => {
                    behaviour.beacon_metadata_v4.send_request(&peer, request)
                }
                ReqRespProtocol::BeaconGoodbye => {
                    behaviour.beacon_goodbye.send_request(&peer, request)
                }
                ReqRespProtocol::BeaconBlocksByRange => behaviour
                    .beacon_blocks_by_range
                    .send_request(&peer, request),
                ReqRespProtocol::BeaconBlocksByRoot => {
                    behaviour.beacon_blocks_by_root.send_request(&peer, request)
                }
                ReqRespProtocol::DataColumnSidecarsByRange => behaviour
                    .data_column_sidecars_by_range
                    .send_request(&peer, request),
                ReqRespProtocol::DataColumnSidecarsByRoot => behaviour
                    .data_column_sidecars_by_root
                    .send_request(&peer, request),
                ReqRespProtocol::ExecutionPayloadEnvelopesByRange => behaviour
                    .execution_payload_envelopes_by_range
                    .send_request(&peer, request),
                ReqRespProtocol::ExecutionPayloadEnvelopesByRoot => behaviour
                    .execution_payload_envelopes_by_root
                    .send_request(&peer, request),
            };
            if let Some(tx) = request_id_tx {
                let _ = tx.send(ReqRespRequestId { protocol, id });
            }
        }
        SwarmCommand::SendResponse { channel, response } => {
            // `Behaviour::send_response` is a passthrough to the oneshot
            // sender the `ResponseChannel` already carries
            // (`ch.sender.send(rs)` in libp2p-request-response); it reads no
            // state of the `Behaviour` instance it is called on, so any field
            // answers identically. `lean_status` is picked as a stable,
            // arbitrary anchor rather than routing this by protocol too.
            let _ = swarm
                .behaviour_mut()
                .req_resp
                .lean_status
                .send_response(channel, response)
                .inspect_err(|response| debug!(%response, "Swarm adapter: send_response failed"));
        }
        SwarmCommand::SetTopicScoreParams(topics) => {
            let gossipsub = &mut swarm.behaviour_mut().gossipsub;
            for (topic, params) in topics {
                let _ = gossipsub
                    .set_topic_params(topic, params)
                    .inspect_err(|err| debug!(%err, "Swarm adapter: topic score update failed"));
            }
        }
        SwarmCommand::ReportValidation {
            message_id,
            propagation_source,
            acceptance,
            topic: _,
            kind,
        } => {
            // `false`: gossipsub no longer holds the message, because the
            // verdict came after its message-cache entry was evicted, so an
            // Accept propagates nothing.
            let held = swarm
                .behaviour_mut()
                .gossipsub
                .report_message_validation_result(&message_id, &propagation_source, acceptance);
            if !held {
                metrics::inc_beacon_gossip_verdict_expired(kind);
            }
        }
    }
}

/// A `publish` call's result as the `cl` family's publication result, and
/// the message ID it returned. Each error variant is gossipsub's own direct
/// evidence of its cause.
fn cl_publish_result(
    res: &Result<libp2p::gossipsub::MessageId, libp2p::gossipsub::PublishError>,
) -> (
    ethlambda_telemetry::pq_events::cl::PublishResult,
    Option<&[u8]>,
) {
    use ethlambda_telemetry::pq_events::cl::PublishResult;
    use libp2p::gossipsub::PublishError;
    match res {
        Ok(id) => (PublishResult::Accepted, Some(id.0.as_slice())),
        Err(PublishError::Duplicate) => (PublishResult::Duplicate, None),
        Err(PublishError::NoPeersSubscribedToTopic) => (PublishResult::Failed("no_peers"), None),
        Err(PublishError::AllQueuesFull(_)) => (PublishResult::Failed("queue_full"), None),
        Err(
            PublishError::MessageTooLarge
            | PublishError::SigningError(_)
            | PublishError::TransformFailed(_),
        ) => (PublishResult::Failed("encode_error"), None),
        #[allow(unreachable_patterns)]
        Err(_) => (PublishResult::Failed("other"), None),
    }
}

/// A `publish` result as the duty it closes reads it.
fn duty_publish_result(
    res: &Result<libp2p::gossipsub::MessageId, libp2p::gossipsub::PublishError>,
    accepted: bool,
) -> ethlambda_telemetry::pq_events::duty::Published {
    use ethlambda_telemetry::pq_events::duty::Published;
    match res {
        _ if accepted => Published::Accepted,
        Err(libp2p::gossipsub::PublishError::Duplicate) => Published::Duplicate,
        _ => Published::Failed,
    }
}

fn pq_publish_telemetry_outcome(
    res: &Result<libp2p::gossipsub::MessageId, libp2p::gossipsub::PublishError>,
    computed_id: impl FnOnce() -> String,
) -> (bool, &'static str, &'static str, Option<String>) {
    use libp2p::gossipsub::PublishError;
    match res {
        Ok(id) => (
            true,
            "accepted",
            "none",
            Some(format!("0x{}", hex::encode(&id.0))),
        ),
        Err(PublishError::Duplicate) => (
            false,
            "duplicate_suppressed",
            "duplicate",
            Some(computed_id()),
        ),
        Err(PublishError::NoPeersSubscribedToTopic) => {
            (false, "failed", "no_peers", Some(computed_id()))
        }
        Err(PublishError::AllQueuesFull(_)) => (false, "failed", "queue_full", Some(computed_id())),
        Err(
            PublishError::MessageTooLarge
            | PublishError::SigningError(_)
            | PublishError::TransformFailed(_),
        ) => (false, "failed", "encode_error", None),
        #[allow(unreachable_patterns)]
        Err(_) => (false, "failed", "other", None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, last])
    }

    /// A connection id no other call returned.
    fn connection() -> ConnectionId {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        ConnectionId::new_unchecked(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    }

    /// `count` peers, each with one connection opened from `ip` at `now`.
    fn peers_from(
        bans: &mut IpBans,
        ip: IpAddr,
        count: usize,
        now: Instant,
    ) -> Vec<(PeerId, ConnectionId)> {
        let peers: Vec<_> = (0..count)
            .map(|_| (PeerId::random(), connection()))
            .collect();
        for (peer, connection) in &peers {
            assert_eq!(bans.connected(*peer, *connection, Some(ip), now), None);
        }
        peers
    }

    /// Peer ids evicted in turn from one IP ban it at the limit, with every
    /// connection still open from it named for closing; connections from it
    /// are then refused until the ban ends, and other IPs never are.
    #[test]
    fn an_ip_is_banned_once_enough_peer_ids_were_evicted_from_it() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let attackers = peers_from(&mut bans, ip(1), IP_BAN_EVICTED_PEERS, start);
        let bystander = peers_from(&mut bans, ip(1), 1, start)[0];
        let elsewhere = peers_from(&mut bans, ip(2), 1, start)[0];

        let (last, earlier) = attackers.split_last().unwrap();
        for (peer, connection) in earlier {
            assert_eq!(bans.evicted(*peer, start), Vec::new());
            bans.closed(peer, *connection, start);
        }
        let banned = bans.evicted(last.0, start);
        let mut still_open = vec![*last, bystander];
        still_open.sort();
        let expected = NewIpBan {
            ip: ip(1),
            connections: still_open,
        };
        assert_eq!(banned, vec![expected]);

        let newcomer = PeerId::random();
        let during = start + IP_BAN_DURATION - Duration::from_secs(1);
        assert_eq!(
            bans.connected(newcomer, connection(), Some(ip(1)), during),
            Some(Refused::Ip)
        );
        assert_eq!(
            bans.connected(elsewhere.0, connection(), Some(ip(2)), during),
            None
        );
        let after = start + IP_BAN_DURATION;
        assert_eq!(
            bans.connected(newcomer, connection(), Some(ip(1)), after),
            None
        );
    }

    /// One peer id evicted again and again counts once: an honest node keeps
    /// its id, so a node scored badly by mistake never costs its IP a ban.
    #[test]
    fn one_peer_id_evicted_repeatedly_does_not_ban_its_ip() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let peer = PeerId::random();
        for pass in 0..10 * IP_BAN_EVICTED_PEERS as u32 {
            let now = start + Duration::from_secs(10) * pass;
            let connection = connection();
            assert_eq!(bans.connected(peer, connection, Some(ip(1)), now), None);
            assert_eq!(bans.evicted(peer, now), Vec::new());
            bans.closed(&peer, connection, now);
        }
        assert_eq!(bans.evicted_from(ip(1)), 1);
    }

    /// Evictions further apart than the window do not add up, and an
    /// eviction of a peer whose IP is not known counts against nothing.
    #[test]
    fn evictions_outside_the_window_do_not_count() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let peers = peers_from(&mut bans, ip(1), IP_BAN_EVICTED_PEERS, start);
        for (index, (peer, _)) in peers.iter().enumerate() {
            let now = start + IP_EVICTION_WINDOW * index as u32;
            assert_eq!(bans.evicted(*peer, now), Vec::new());
        }
        assert_eq!(bans.evicted(PeerId::random(), start), Vec::new());
        let unnamed = PeerId::random();
        assert_eq!(bans.connected(unnamed, connection(), None, start), None);
        assert_eq!(bans.evicted(unnamed, start), Vec::new());
        assert!(bans.counted(&unnamed));

        // What is left after the window is nothing to keep.
        bans.expire(start + IP_EVICTION_WINDOW * (IP_BAN_EVICTED_PEERS as u32 + 1));
        assert!(bans.evictions.is_empty());
    }

    /// An expired ban is dropped, and the IP starts from nothing.
    #[test]
    fn a_ban_ends() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let peers = peers_from(&mut bans, ip(1), IP_BAN_EVICTED_PEERS, start);
        let banned = peers
            .iter()
            .flat_map(|(peer, _)| bans.evicted(*peer, start));
        assert_eq!(banned.count(), 1);

        bans.expire(start + IP_BAN_DURATION - Duration::from_secs(1));
        assert_eq!(bans.banned_until.len(), 1);
        let after = start + IP_BAN_DURATION;
        bans.expire(after);
        assert!(bans.banned_until.is_empty());
        let again = peers_from(&mut bans, ip(1), 1, after)[0];
        assert_eq!(bans.evicted(again.0, after), Vec::new());
    }

    /// A peer with connections from two addresses is evicted from both, and
    /// a ban of one closes its connection from that one, whichever it opened
    /// last.
    #[test]
    fn a_peers_addresses_are_kept_per_connection() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let dual = PeerId::random();
        let (from_first, from_second) = (connection(), connection());
        assert_eq!(bans.connected(dual, from_first, Some(ip(1)), start), None);
        assert_eq!(bans.connected(dual, from_second, Some(ip(2)), start), None);

        // The first address is banned by other peers' evictions: the dual
        // peer's connection from it is named, its other one is not.
        let attackers = peers_from(&mut bans, ip(1), IP_BAN_EVICTED_PEERS, start);
        let banned: Vec<NewIpBan> = attackers
            .iter()
            .flat_map(|(peer, _)| bans.evicted(*peer, start))
            .collect();
        let mut from_banned = attackers.clone();
        from_banned.push((dual, from_first));
        from_banned.sort();
        let expected = NewIpBan {
            ip: ip(1),
            connections: from_banned,
        };
        assert_eq!(banned, vec![expected]);

        // Its own eviction counts against the address that is not banned:
        // the other is already answering for what came from it.
        assert_eq!(bans.evicted(dual, start), Vec::new());
        assert_eq!(bans.evicted_from(ip(1)), 0);
        assert_eq!(bans.evicted_from(ip(2)), 1);
    }

    /// A peer with connections from two addresses, neither banned, is
    /// evicted from both.
    #[test]
    fn an_eviction_counts_against_every_address_of_the_peer() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let dual = PeerId::random();
        for from in [ip(1), ip(2)] {
            assert_eq!(bans.connected(dual, connection(), Some(from), start), None);
        }
        assert_eq!(bans.evicted(dual, start), Vec::new());
        assert_eq!(bans.evicted_from(ip(1)), 1);
        assert_eq!(bans.evicted_from(ip(2)), 1);
    }

    /// A connection refused for its IP is closed as it opens, and is not a
    /// return: a peer already counted against the IP stays counted, a peer
    /// that left keeps the Rejects counted since, and nothing is counted
    /// against the IP while its ban runs, so three new peer ids are what
    /// bans it again.
    #[test]
    fn a_connection_refused_for_its_ip_is_not_a_return() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let slashings = TopicHash::from_raw("slashings");
        let rejects = |bans: &mut IpBans, peer: &PeerId, now: Instant| {
            let counts = bans.rejected_after_leaving(peer, &slashings, now, |_, count, _| count)?;
            Some(counts.iter().map(|(_, count)| *count as u32).sum::<u32>())
        };

        // A peer leaves the address ahead of a verdict, and a peer with a
        // second address stays, before others' evictions ban it.
        let (leaver, left) = peers_from(&mut bans, ip(1), 1, start)[0];
        bans.closed(&leaver, left, start);
        assert_eq!(rejects(&mut bans, &leaver, start), Some(1));
        let dual = PeerId::random();
        let elsewhere = connection();
        assert_eq!(bans.connected(dual, elsewhere, Some(ip(2)), start), None);
        let attackers = peers_from(&mut bans, ip(1), IP_BAN_EVICTED_PEERS, start);
        for (peer, connection) in &attackers {
            let _ = bans.evicted(*peer, start);
            bans.closed(peer, *connection, start);
        }
        assert!(bans.banned(ip(1), start));
        assert_eq!(bans.evicted_from(ip(1)), 0);

        // Each tries the banned address, and nothing kept about it changes.
        let during = start + Duration::from_secs(1);
        let (evictee, _) = attackers[0];
        for peer in [evictee, leaver, dual] {
            let attempt = connection();
            let refused = bans.connected(peer, attempt, Some(ip(1)), during);
            assert_eq!(refused, Some(Refused::Ip));
            bans.closed(&peer, attempt, during);
        }
        assert!(bans.counted(&evictee), "a refused attempt is not a return");
        assert!(!bans.left_uncounted(&evictee, during));
        assert_eq!(bans.peers[&dual].open, vec![(elsewhere, Some(ip(2)))]);
        assert_eq!(bans.peers[&dual].closed, Vec::new());
        assert_eq!(bans.peers[&leaver].left_at(), Some(start));
        assert_eq!(rejects(&mut bans, &leaver, during), Some(2));

        // The peer that left is evicted during the ban: its id is refused,
        // and the banned address is counted nothing.
        assert_eq!(bans.evicted_after_leaving(leaver, during), Vec::new());
        assert!(bans.refuses(&leaver, during));
        assert_eq!(bans.evicted_from(ip(1)), 0);

        // So the ban ends with the address owing nothing.
        let after = start + IP_BAN_DURATION;
        bans.expire(after);
        let again = peers_from(&mut bans, ip(1), IP_BAN_EVICTED_PEERS, after);
        let (last, earlier) = again.split_last().unwrap();
        for (peer, _) in earlier {
            assert_eq!(bans.evicted(*peer, after), Vec::new());
        }
        assert_eq!(bans.evicted(last.0, after).len(), 1);
    }

    /// A closed connection's address stops counting once it is no longer
    /// recent, while the peer's open connection still does.
    #[test]
    fn a_long_closed_connections_address_is_not_charged() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let peer = PeerId::random();
        let (kept, dropped) = (connection(), connection());
        assert_eq!(bans.connected(peer, kept, Some(ip(1)), start), None);
        assert_eq!(bans.connected(peer, dropped, Some(ip(2)), start), None);
        bans.closed(&peer, dropped, start);
        assert!(!bans.left_recently(&peer, start));

        assert_eq!(bans.evicted(peer, start + DEPARTED_PEER_MEMORY), Vec::new());
        assert_eq!(bans.evicted_from(ip(1)), 1);
        assert_eq!(bans.evicted_from(ip(2)), 0);
    }

    /// A peer that closed its last connection stays tied to its address for
    /// `DEPARTED_PEER_MEMORY`: counted then, its eviction reaches the IP, and
    /// enough peers that left ban it with no connection open to close.
    #[test]
    fn a_peer_that_left_still_counts_against_its_address() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let peers = peers_from(&mut bans, ip(1), IP_BAN_EVICTED_PEERS, start);
        for (peer, connection) in &peers {
            assert!(!bans.left_recently(peer, start));
            bans.closed(peer, *connection, start);
        }
        let late = start + DEPARTED_PEER_MEMORY;
        let in_time = late - Duration::from_secs(1);
        let (last, earlier) = peers.split_last().unwrap();
        for (peer, _) in earlier {
            assert!(bans.left_recently(peer, in_time));
            assert!(!bans.counted(peer));
            assert_eq!(bans.evicted(*peer, in_time), Vec::new());
            assert!(bans.counted(peer));
        }
        assert_eq!(bans.evicted_from(ip(1)), IP_BAN_EVICTED_PEERS - 1);
        let expected = NewIpBan {
            ip: ip(1),
            connections: Vec::new(),
        };
        assert_eq!(bans.evicted(last.0, in_time), vec![expected]);

        // Too late, the address is no longer the peer's to answer for, and
        // nothing is kept about it.
        let forgotten = peers_from(&mut bans, ip(2), 1, start)[0];
        bans.closed(&forgotten.0, forgotten.1, start);
        assert!(!bans.left_recently(&forgotten.0, late));
        assert_eq!(bans.evicted(forgotten.0, late), Vec::new());
        assert_eq!(bans.evicted_from(ip(2)), 0);
        bans.expire(late);
        assert!(bans.peers.is_empty());
    }

    /// Rejects reported against a peer that left are counted by topic, for
    /// as long as its address is remembered and until its eviction is: not
    /// while it has a connection, and from nothing again once it comes back.
    #[test]
    fn rejects_after_a_peer_left_are_counted_by_topic() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let (slashings, exits) = (
            TopicHash::from_raw("slashings"),
            TopicHash::from_raw("exits"),
        );
        // The counts on the two topics after one more Reject on `topic`,
        // with nothing decayed.
        let rejected = |bans: &mut IpBans, peer: &PeerId, topic: &TopicHash, now: Instant| {
            let counts = bans.rejected_after_leaving(peer, topic, now, |_, count, _| count)?;
            let count = |topic: &TopicHash| {
                let on_topic = counts.iter().find(|(counted, _)| counted == topic);
                on_topic.map_or(0, |(_, count)| *count as u32)
            };
            Some((count(&slashings), count(&exits)))
        };
        let (peer, first) = peers_from(&mut bans, ip(1), 1, start)[0];
        assert_eq!(rejected(&mut bans, &peer, &slashings, start), None);
        assert_eq!(
            rejected(&mut bans, &PeerId::random(), &slashings, start),
            None
        );

        bans.closed(&peer, first, start);
        let in_time = start + DEPARTED_PEER_MEMORY - Duration::from_secs(1);
        assert_eq!(rejected(&mut bans, &peer, &slashings, start), Some((1, 0)));
        assert_eq!(rejected(&mut bans, &peer, &exits, start), Some((1, 1)));
        assert_eq!(
            rejected(&mut bans, &peer, &slashings, in_time),
            Some((2, 1))
        );
        let late = start + DEPARTED_PEER_MEMORY;
        assert_eq!(rejected(&mut bans, &peer, &slashings, late), None);
        assert_eq!(
            bans.evicted_from(ip(1)),
            0,
            "counting Rejects evicts nobody"
        );

        let second = connection();
        assert_eq!(bans.connected(peer, second, Some(ip(1)), start), None);
        bans.closed(&peer, second, start);
        assert_eq!(rejected(&mut bans, &peer, &exits, start), Some((0, 1)));
        assert_eq!(bans.evicted(peer, start), Vec::new());
        assert_eq!(rejected(&mut bans, &peer, &exits, start), None);
    }

    /// A departed peer's Rejects are decayed at every score decay tick from
    /// when it left, each topic by its own factor, and once more than the
    /// ticks that passed: gossipsub's own ticks may fall anywhere in the
    /// interval, and the count is never to be above the one it would hold.
    #[test]
    fn a_departed_peers_rejects_decay_with_the_score() {
        let start = Instant::now();
        let tick = Duration::from_secs(12);
        let (halved, kept) = (TopicHash::from_raw("halved"), TopicHash::from_raw("kept"));
        // A topic's count halves a tick; the other's does not decay.
        let decayed = |topic: &TopicHash, count: f64, ticks: u64| match *topic == halved {
            true => count * 0.5f64.powi(ticks as i32),
            false => count,
        };
        let counts = |bans: &mut IpBans, peer: &PeerId, topic: &TopicHash, now: Instant| {
            let counts = bans.rejected_after_leaving(peer, topic, now, decayed)?;
            let count = |topic: &TopicHash| {
                let on_topic = counts.iter().find(|(counted, _)| counted == topic);
                on_topic.map_or(0.0, |(_, count)| *count)
            };
            Some((count(&halved), count(&kept)))
        };

        let mut bans = IpBans::decaying_every(Some(tick));
        let (peer, connection) = peers_from(&mut bans, ip(1), 1, start)[0];
        bans.closed(&peer, connection, start);
        // Two at once: decayed the once more, and no further.
        assert_eq!(counts(&mut bans, &peer, &halved, start), Some((0.5, 0.0)));
        assert_eq!(counts(&mut bans, &peer, &halved, start), Some((1.0, 0.0)));
        // Short of a tick nothing more is taken.
        let within = start + tick - Duration::from_secs(1);
        assert_eq!(counts(&mut bans, &peer, &kept, within), Some((1.0, 1.0)));
        // A tick on: the two are one, and one more makes two, halved once
        // more as before.
        let next = start + tick;
        assert_eq!(counts(&mut bans, &peer, &halved, next), Some((1.0, 1.0)));
        // Two ticks after that the topic's count, untouched, has halved
        // twice more.
        let later = start + 3 * tick;
        assert_eq!(counts(&mut bans, &peer, &kept, later), Some((0.25, 2.0)));

        // With no interval (a swarm that runs unscored) no tick ever passes.
        let mut bans = IpBans::default();
        let (peer, connection) = peers_from(&mut bans, ip(2), 1, start)[0];
        bans.closed(&peer, connection, start);
        assert_eq!(counts(&mut bans, &peer, &halved, start), Some((0.5, 0.0)));
        assert_eq!(counts(&mut bans, &peer, &halved, later), Some((1.0, 0.0)));
    }

    /// A peer id evicted after it left is refused when it returns, from any
    /// address, until its ban ends, and what was counted against it stays
    /// counted meanwhile. Its one eviction bans no IP, so another peer from
    /// the same address is let in; a peer evicted while connected is not
    /// refused, since gossipsub still holds its score.
    #[test]
    fn a_peer_evicted_after_it_left_is_refused_when_it_returns() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let (peer, first) = peers_from(&mut bans, ip(1), 1, start)[0];
        bans.closed(&peer, first, start);
        assert!(!bans.refuses(&peer, start));
        assert_eq!(bans.evicted_after_leaving(peer, start), Vec::new());
        assert_eq!(bans.evicted_from(ip(1)), 1);

        let during = start + DEPARTED_EVICTION_BAN - Duration::from_secs(1);
        for from in [ip(1), ip(2)] {
            let attempt = connection();
            let refused = bans.connected(peer, attempt, Some(from), during);
            assert_eq!(refused, Some(Refused::Peer));
            assert!(bans.counted(&peer), "a refused attempt is not a return");
            bans.closed(&peer, attempt, during);
        }
        let slashings = TopicHash::from_raw("slashings");
        assert!(
            bans.rejected_after_leaving(&peer, &slashings, during, |_, count, _| count)
                .is_none()
        );
        let neighbour = PeerId::random();
        assert_eq!(
            bans.connected(neighbour, connection(), Some(ip(1)), during),
            None
        );

        let after = start + DEPARTED_EVICTION_BAN;
        bans.expire(after);
        assert!(bans.refused_peers.is_empty());
        assert_eq!(bans.connected(peer, connection(), Some(ip(1)), after), None);
        assert!(!bans.counted(&peer));

        // Evicted with a connection open: gossipsub's score answers for it.
        let (connected, _) = peers_from(&mut bans, ip(3), 1, start)[0];
        assert_eq!(bans.evicted(connected, start), Vec::new());
        assert!(!bans.refuses(&connected, start));
    }

    /// The peer ids refused are bounded: past the limit the ban ending first
    /// goes.
    #[test]
    fn the_peer_ids_refused_are_bounded() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let mut evicted = Vec::new();
        for index in 0..=MAX_TRACKED_PEERS as u32 {
            let now = start + Duration::from_millis(1) * index;
            let peer = PeerId::random();
            assert_eq!(bans.evicted_after_leaving(peer, now), Vec::new());
            evicted.push(peer);
        }
        assert_eq!(bans.refused_peers.len(), MAX_TRACKED_PEERS);
        let now = start + Duration::from_secs(10);
        assert!(!bans.refuses(&evicted[0], now));
        assert!(bans.refuses(&evicted[1], now));
        assert!(bans.refuses(evicted.last().unwrap(), now));
    }

    /// A peer that comes back is counted afresh: the eviction counted while
    /// it was away does not hide the next one.
    #[test]
    fn a_new_connection_clears_the_counted_eviction() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let (peer, first) = peers_from(&mut bans, ip(1), 1, start)[0];
        bans.closed(&peer, first, start);
        assert_eq!(bans.evicted(peer, start), Vec::new());
        assert!(bans.counted(&peer));

        assert_eq!(bans.connected(peer, connection(), Some(ip(1)), start), None);
        assert!(!bans.counted(&peer));
        assert!(!bans.left_recently(&peer, start));
    }

    /// What is kept about peers without a connection is bounded: past the
    /// limit the one that left longest ago goes, and one peer's closed
    /// connections keep only its latest addresses.
    #[test]
    fn the_addresses_kept_are_bounded() {
        let start = Instant::now();
        let mut bans = IpBans::default();
        let mut departed = Vec::new();
        for index in 0..=MAX_TRACKED_PEERS as u32 {
            let now = start + Duration::from_millis(1) * index;
            let (peer, connection) = peers_from(&mut bans, ip(1), 1, now)[0];
            bans.closed(&peer, connection, now);
            departed.push(peer);
        }
        assert_eq!(bans.peers.len(), MAX_TRACKED_PEERS);
        let now = start + Duration::from_secs(10);
        assert!(!bans.left_recently(&departed[0], now));
        assert!(bans.left_recently(&departed[1], now));
        assert!(bans.left_recently(departed.last().unwrap(), now));

        let mut bans = IpBans::default();
        let peer = PeerId::random();
        let anchor = connection();
        assert_eq!(bans.connected(peer, anchor, Some(ip(100)), start), None);
        for last in 0..=MAX_CLOSED_IPS_PER_PEER as u8 {
            let connection = connection();
            assert_eq!(
                bans.connected(peer, connection, Some(ip(last)), start),
                None
            );
            bans.closed(&peer, connection, start);
        }
        let closed: Vec<IpAddr> = bans.peers[&peer].closed.iter().map(|(ip, _)| *ip).collect();
        let latest: Vec<IpAddr> = (1..=MAX_CLOSED_IPS_PER_PEER as u8).map(ip).collect();
        assert_eq!(closed, latest);
    }

    #[test]
    fn a_remote_address_names_its_ip() {
        let quic: libp2p::Multiaddr = "/ip4/203.0.113.7/udp/9000/quic-v1".parse().unwrap();
        assert_eq!(ip_of(&quic), Some(ip(7)));
        let tcp6: libp2p::Multiaddr = "/ip6/2001:db8::1/tcp/9000".parse().unwrap();
        assert_eq!(ip_of(&tcp6), Some("2001:db8::1".parse().unwrap()));
        let dns: libp2p::Multiaddr = "/dns4/example.org/tcp/9000".parse().unwrap();
        assert_eq!(ip_of(&dns), None);
    }

    /// The fewest failures in one count that make a report count.
    const COUNTED: usize = SLOW_PEER_REPORT_THRESHOLD + 1;

    fn failed(non_priority: usize) -> FailedMessages {
        FailedMessages {
            priority: 0,
            non_priority,
        }
    }

    /// Runs the checks before the last one of a streak, each with `peers`
    /// reported once with their failed messages.
    fn checks_before_the_limit(slow_peers: &mut SlowPeers, peers: &[(PeerId, usize)]) {
        for _ in 1..SLOW_PEER_CHECK_LIMIT {
            for (peer, non_priority) in peers {
                slow_peers.record(*peer, &failed(*non_priority));
            }
            assert_eq!(slow_peers.check(), nothing());
        }
    }

    fn nothing() -> SlowPeerCheck {
        SlowPeerCheck {
            disconnect: Vec::new(),
            deferred: 0,
        }
    }

    fn checks_in_a_streak() -> usize {
        usize::try_from(SLOW_PEER_CHECK_LIMIT).unwrap()
    }

    #[test]
    fn a_peer_failing_in_every_check_is_returned_at_the_limit() {
        let peer = PeerId::random();
        let mut slow_peers = SlowPeers::default();
        checks_before_the_limit(&mut slow_peers, &[(peer, COUNTED)]);
        slow_peers.record(peer, &failed(COUNTED));
        let expected = SlowPeerCheck {
            disconnect: vec![(peer, COUNTED * checks_in_a_streak())],
            deferred: 0,
        };
        assert_eq!(slow_peers.check(), expected);
    }

    #[test]
    fn a_check_without_a_report_resets_the_streak() {
        let peer = PeerId::random();
        let mut slow_peers = SlowPeers::default();
        checks_before_the_limit(&mut slow_peers, &[(peer, COUNTED)]);
        assert_eq!(slow_peers.check(), nothing());
        slow_peers.record(peer, &failed(COUNTED));
        assert_eq!(slow_peers.check(), nothing());
    }

    #[test]
    fn several_reports_within_one_check_count_once_towards_the_streak() {
        let peer = PeerId::random();
        let mut slow_peers = SlowPeers::default();
        // A whole streak's worth of reports before a single check.
        for _ in 0..checks_in_a_streak() {
            slow_peers.record(peer, &failed(COUNTED));
        }
        assert_eq!(slow_peers.check(), nothing());

        // That check was the streak's first: the peer is returned exactly at
        // the limit counting it. Had it not counted, the last check below
        // would return nothing; had it counted more than once, one in the
        // loop would already have returned the peer.
        for _ in 2..SLOW_PEER_CHECK_LIMIT {
            slow_peers.record(peer, &failed(COUNTED));
            assert_eq!(slow_peers.check(), nothing());
        }
        slow_peers.record(peer, &failed(COUNTED));
        // Every report's failures are kept, the first check's included.
        let reports = checks_in_a_streak() + checks_in_a_streak() - 1;
        let expected = SlowPeerCheck {
            disconnect: vec![(peer, COUNTED * reports)],
            deferred: 0,
        };
        assert_eq!(slow_peers.check(), expected);
    }

    #[test]
    fn a_returned_peer_starts_a_new_streak() {
        let peer = PeerId::random();
        let mut slow_peers = SlowPeers::default();
        let returned = SlowPeerCheck {
            disconnect: vec![(peer, COUNTED * checks_in_a_streak())],
            deferred: 0,
        };
        checks_before_the_limit(&mut slow_peers, &[(peer, COUNTED)]);
        slow_peers.record(peer, &failed(COUNTED));
        assert_eq!(slow_peers.check(), returned);

        // Still failing afterwards, it needs a whole new streak to be returned
        // again, and only that streak's failures are counted.
        checks_before_the_limit(&mut slow_peers, &[(peer, COUNTED)]);
        slow_peers.record(peer, &failed(COUNTED));
        assert_eq!(slow_peers.check(), returned);
    }

    #[test]
    fn a_report_at_the_threshold_does_not_count_and_resets_the_streak() {
        let peer = PeerId::random();
        let mut slow_peers = SlowPeers::default();
        checks_before_the_limit(&mut slow_peers, &[(peer, COUNTED)]);
        slow_peers.record(peer, &failed(SLOW_PEER_REPORT_THRESHOLD));
        assert_eq!(slow_peers.check(), nothing());
        slow_peers.record(peer, &failed(COUNTED));
        assert_eq!(slow_peers.check(), nothing());
    }

    #[test]
    fn the_threshold_applies_to_each_count_on_its_own() {
        let peer = PeerId::random();
        let mut slow_peers = SlowPeers::default();
        // Over the threshold only when the two counts are added up.
        let split = FailedMessages {
            priority: SLOW_PEER_REPORT_THRESHOLD,
            non_priority: SLOW_PEER_REPORT_THRESHOLD,
        };
        for _ in 0..SLOW_PEER_CHECK_LIMIT {
            slow_peers.record(peer, &split);
            assert_eq!(slow_peers.check(), nothing());
        }
        // Priority failures alone are enough.
        let priority = FailedMessages {
            priority: COUNTED,
            non_priority: 0,
        };
        for _ in 1..SLOW_PEER_CHECK_LIMIT {
            slow_peers.record(peer, &priority);
            assert_eq!(slow_peers.check(), nothing());
        }
        slow_peers.record(peer, &priority);
        assert_eq!(slow_peers.check().disconnect.len(), 1);
    }

    #[test]
    fn one_check_returns_at_most_the_cap_most_failed_first() {
        let mut slow_peers = SlowPeers::default();
        let peers: Vec<(PeerId, usize)> = (0..=MAX_SLOW_PEER_DISCONNECTS_PER_CHECK)
            .map(|i| (PeerId::random(), COUNTED + i))
            .collect();
        checks_before_the_limit(&mut slow_peers, &peers);
        for (peer, non_priority) in &peers {
            slow_peers.record(*peer, &failed(*non_priority));
        }
        let check = slow_peers.check();

        let mut most_failed_first = peers.clone();
        most_failed_first.reverse();
        let expected: Vec<(PeerId, usize)> = most_failed_first
            .iter()
            .take(MAX_SLOW_PEER_DISCONNECTS_PER_CHECK)
            .map(|(peer, non_priority)| (*peer, non_priority * checks_in_a_streak()))
            .collect();
        assert_eq!(check.disconnect, expected);
        assert_eq!(check.deferred, 1);

        // The deferred peer kept its streak: still failing, it is returned at
        // the next check.
        let (deferred_peer, non_priority) = peers[0];
        slow_peers.record(deferred_peer, &failed(non_priority));
        let expected = SlowPeerCheck {
            disconnect: vec![(deferred_peer, non_priority * (checks_in_a_streak() + 1))],
            deferred: 0,
        };
        assert_eq!(slow_peers.check(), expected);
    }

    /// A duplicate is told apart from a failure: it means the message already
    /// left this node (or arrived from a peer), so nothing is owed, and its
    /// callers log it at debug rather than warn.
    #[test]
    fn a_publish_result_is_classified_by_whether_a_peer_got_it() {
        let published = PublishOutcome::from(Ok(MessageId::new(b"id")));
        assert_eq!(published, PublishOutcome::Published);
        assert!(!published.failed());

        let duplicate = PublishOutcome::from(Err(PublishError::Duplicate));
        assert_eq!(duplicate, PublishOutcome::Duplicate);
        assert!(!duplicate.failed());

        for err in [
            PublishError::NoPeersSubscribedToTopic,
            PublishError::AllQueuesFull(3),
            PublishError::MessageTooLarge,
        ] {
            assert!(PublishOutcome::from(Err(err)).failed());
        }
    }

    #[tokio::test]
    async fn a_reporting_publish_is_queued_at_once_and_answered_through_its_receipt() {
        let (handle, mut commands) = SwarmHandle::capturing();
        let topic = IdentTopic::new("topic");
        let receipt = handle.publish_reporting(topic.clone(), b"data".to_vec());

        let Ok(SwarmCommand::Publish {
            topic: queued,
            data,
            outcome_tx: Some(outcome_tx),
            ..
        }) = commands.try_recv()
        else {
            panic!("the publish is queued before its receipt is read");
        };
        assert_eq!(queued.hash(), topic.hash());
        assert_eq!(data, b"data");
        outcome_tx.send(PublishOutcome::Duplicate).unwrap();
        assert_eq!(receipt.outcome().await, PublishOutcome::Duplicate);
    }

    #[tokio::test]
    async fn a_publish_the_adapter_never_ran_failed() {
        let (handle, commands) = SwarmHandle::capturing();
        drop(commands);
        let receipt = handle.publish_reporting(IdentTopic::new("topic"), Vec::new());
        assert!(receipt.outcome().await.failed());

        // Queued, then dropped unanswered when the adapter stopped.
        let (handle, mut commands) = SwarmHandle::capturing();
        let receipt = handle.publish_reporting(IdentTopic::new("topic"), Vec::new());
        drop(commands.try_recv());
        assert!(receipt.outcome().await.failed());
    }

    #[test]
    fn a_deferred_peer_that_stops_failing_loses_its_streak() {
        let mut slow_peers = SlowPeers::default();
        let peers: Vec<(PeerId, usize)> = (0..=MAX_SLOW_PEER_DISCONNECTS_PER_CHECK)
            .map(|i| (PeerId::random(), COUNTED + i))
            .collect();
        checks_before_the_limit(&mut slow_peers, &peers);
        for (peer, non_priority) in &peers {
            slow_peers.record(*peer, &failed(*non_priority));
        }
        assert_eq!(slow_peers.check().deferred, 1);

        assert_eq!(slow_peers.check(), nothing());
        let (deferred_peer, non_priority) = peers[0];
        slow_peers.record(deferred_peer, &failed(non_priority));
        assert_eq!(slow_peers.check(), nothing());
    }

    /// The gossipsub mapping is kept for a PQ aggregate published on gossipsub,
    /// which this build does not do: the context declares the Waggle
    /// hand-over's outcomes (`beacon::waggle::publish`) and its settings.
    #[test]
    fn pq_publish_telemetry_maps_every_gossipsub_outcome_and_the_context_declares_waggles() {
        use libp2p::gossipsub::{MessageId, PublishError};

        let id = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let computed = || id.clone();
        let never = || -> String { panic!("the returned ID is used, nothing is hashed") };
        let computed_id = Some(id.clone());
        assert_eq!(
            pq_publish_telemetry_outcome(&Ok(MessageId(vec![0xbb; 20])), never),
            (
                true,
                "accepted",
                "none",
                Some("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
            )
        );
        assert_eq!(
            pq_publish_telemetry_outcome(&Err(PublishError::Duplicate), computed),
            (
                false,
                "duplicate_suppressed",
                "duplicate",
                computed_id.clone()
            )
        );
        assert_eq!(
            pq_publish_telemetry_outcome(&Err(PublishError::NoPeersSubscribedToTopic), computed),
            (false, "failed", "no_peers", computed_id.clone())
        );
        assert_eq!(
            pq_publish_telemetry_outcome(&Err(PublishError::AllQueuesFull(3)), computed),
            (false, "failed", "queue_full", computed_id.clone())
        );
        assert_eq!(
            pq_publish_telemetry_outcome(&Err(PublishError::MessageTooLarge), computed),
            (false, "failed", "encode_error", None)
        );
        assert_eq!(
            pq_publish_telemetry_outcome(
                &Err(PublishError::TransformFailed(std::io::Error::other(
                    "snappy"
                ))),
                computed,
            ),
            (false, "failed", "encode_error", None)
        );

        let ctx = ethlambda_telemetry::pq_events::context_data(
            &ethlambda_telemetry::pq_events::StartParams {
                role: "bn",
                families: ethlambda_telemetry::pq_events::Families {
                    pq: true,
                    cl: false,
                },
                execution_engine: false,
                network: "pq-devnet-2",
                genesis_root: format!("0x{}", "11".repeat(32)),
                genesis_time: 1_799_988_000,
                slot_duration: std::time::Duration::from_secs(12),
                client_commit: "deadbeef",
                prover_revision: Some("17cb5cc6"),
                prover_backend: Some("leanvm"),
                log_inverse_rate: Some(2),
                effective_prover_threads: Some(8),
                waggle: Some(ethlambda_telemetry::pq_events::WagglePolicy {
                    push_phase_ms: 250,
                    request_delay_ms: 100,
                    description: "push_phase_ms=250, request_delay_ms=100",
                }),
            },
            "ethlambda-0",
        );
        // A node whose aggregates travel over Waggle declares that transport
        // alone: the service taking an aggregate up as its origin is the
        // acceptance, ahead of any peer's send queue.
        assert!(ctx["aggregate_transports"].get("gossipsub").is_none());
        let publish = &ctx["aggregate_transports"]["waggle"]["publish"];
        assert_eq!(publish["acceptance"], "origin_admission");
        let publish_hook = publish["code_location"].as_str().unwrap();
        for expected in [
            "accepted/none",
            "duplicate_suppressed/duplicate",
            "suppressed/stale",
            "failed/other",
            "failed/invalid",
            "rejected/queue_full",
            "rejected/shutdown",
        ] {
            assert!(
                publish_hook.contains(expected),
                "pq.context publish hook missing {expected}: {publish_hook}"
            );
        }
        let revision = ctx["instrumentation_revision"].as_str().unwrap();
        assert!(
            revision.contains("push_phase_ms=250, request_delay_ms=100"),
            "the context states the dissemination settings: {revision}"
        );
    }
}
