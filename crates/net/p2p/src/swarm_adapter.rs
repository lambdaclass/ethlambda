use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Duration;

use ethlambda_telemetry::pq_events::{
    Stamp,
    attestation::{self, SnapshotCause},
    publication::{Publication, PublishResult},
};
use libp2p::{
    PeerId,
    futures::StreamExt,
    gossipsub::{
        FailedMessages, IdentTopic, MessageId, PublishError, SubscriptionError, TopicScoreParams,
    },
    request_response,
    swarm::{ConnectionId, SwarmEvent, dial_opts::DialOpts},
};
use tokio::{sync::mpsc, time::MissedTickBehavior};
use tracing::{debug, error, info, trace, warn};

use crate::{
    Behaviour, BehaviourEvent, ReqRespProtocol, ReqRespRequestId,
    admission_limits::{AdmissionDenied, DialClass},
    beacon::{scoring, topics},
    metrics,
    req_resp::Request,
    req_resp::Response,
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

pub enum SwarmCommand {
    Publish {
        topic: libp2p::gossipsub::IdentTopic,
        data: Vec<u8>,
        /// Where to report what gossipsub did with it, for a caller that logs
        /// or keeps state on the answer (see [`SwarmHandle::publish_reporting`]).
        /// `None` for a fire-and-forget publish, whose failure the adapter logs
        /// at debug itself.
        outcome_tx: Option<tokio::sync::oneshot::Sender<PublishOutcome>>,
    },
    /// [`Self::Publish`] for a publication the measurement events time: its
    /// invocation and result are read around the `publish` call itself.
    PublishMeasured {
        topic: libp2p::gossipsub::IdentTopic,
        data: Vec<u8>,
        outcome_tx: Option<tokio::sync::oneshot::Sender<PublishOutcome>>,
        publication: Box<Publication>,
    },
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
        /// Which share of the pending outbound budget it draws from.
        class: DialClass,
        /// Where to report what the swarm did with it. Always asked for: a
        /// dial refused on the spot is reported nowhere else.
        outcome_tx: tokio::sync::oneshot::Sender<DialOutcome>,
    },
    /// Close these connections of a peer: the ones it held when the close was
    /// asked for. A peer that has come back since holds others, which stay.
    Disconnect {
        peer: PeerId,
        connections: Vec<ConnectionId>,
    },
    SendRequest {
        peer: PeerId,
        request: Request,
        protocol: ReqRespProtocol,
        /// The connections of the stay the request is about, the ones the peer
        /// held when it was asked for. It goes out only while one of them is
        /// still open ([`LiveConnections::admits`]): libp2p sends a request to
        /// a peer and not over a connection, so one still queued when its peer
        /// leaves and comes back would otherwise reach the peer that came back.
        /// `None` for a request about data, which any connection may carry.
        only_over: Option<Vec<ConnectionId>>,
        /// Callback to report the assigned [`ReqRespRequestId`]. Dropped
        /// unanswered when the request is.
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
    /// A verdict for a gossip message gossipsub is holding (beacon only).
    ReportValidation {
        message_id: libp2p::gossipsub::MessageId,
        propagation_source: PeerId,
        acceptance: libp2p::gossipsub::MessageAcceptance,
        /// Topic kind, for the expired-verdict metric.
        kind: &'static str,
    },
}

/// What the swarm did with a dial, as far as a caller's bookkeeping cares.
///
/// The distinction matters because the refusals want opposite handling. A
/// dial refused because one is already in flight has a terminal event coming
/// (`ConnectionEstablished` then eventually `ConnectionClosed`, or
/// `OutgoingConnectionError`), so per-peer bookkeeping recorded now is still
/// torn down later. A dial nothing will ever come of has no such event, so
/// recording anything would leak. And a dial this node's own limits turned
/// down has none either, but says nothing about the peer: the caller is the
/// only one who knows it is still worth dialing, and has to keep it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialOutcome {
    /// The swarm took the dial. A terminal event will follow.
    Queued,
    /// Refused because this peer is already connected or already being dialed.
    /// That other attempt still produces a terminal event.
    AlreadyInProgress,
    /// Refused by this node's own limits, with nothing in flight and nothing
    /// to come. Room comes back as other connections end, so the same dial may
    /// be taken a moment later.
    Denied(DialDenial),
    /// Refused with nothing in flight and nothing to come: no address to dial,
    /// the peer is us, or the adapter is gone.
    Unreachable,
}

/// Which limit turned a dial down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialDenial {
    /// Every slot of the dial's [`DialClass`] is taken.
    ClassBudget,
    /// The peer's network prefix already holds its share.
    Prefix,
    /// One of the swarm's connection totals.
    Connections,
    /// A behaviour that names no limit.
    Other,
}

impl DialDenial {
    /// The `cause` label of the denied-dial metric.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ClassBudget => "class_budget",
            Self::Prefix => "prefix",
            Self::Connections => "connections",
            Self::Other => "other",
        }
    }
}

impl From<&libp2p::swarm::ConnectionDenied> for DialDenial {
    fn from(cause: &libp2p::swarm::ConnectionDenied) -> Self {
        match cause.downcast_ref::<AdmissionDenied>() {
            Some(AdmissionDenied::ClassBudget(_)) => Self::ClassBudget,
            Some(AdmissionDenied::Prefix(_)) => Self::Prefix,
            None if cause
                .downcast_ref::<libp2p::connection_limits::Exceeded>()
                .is_some() =>
            {
                Self::Connections
            }
            None => Self::Other,
        }
    }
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
            DialError::Denied { cause } => Self::Denied(DialDenial::from(cause)),
            // The other two refusals `Swarm::dial` returns synchronously.
            DialError::LocalPeerId { .. } | DialError::NoAddresses => Self::Unreachable,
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
        let _ = self
            .cmd_tx
            .send(SwarmCommand::Publish {
                topic,
                data,
                outcome_tx: None,
            })
            .inspect_err(|_| debug!("Swarm adapter closed, cannot publish"));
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
        let (outcome_tx, outcome_rx) = tokio::sync::oneshot::channel();
        let queued = self
            .cmd_tx
            .send(SwarmCommand::Publish {
                topic,
                data,
                outcome_tx: Some(outcome_tx),
            })
            .is_ok();
        PublishReceipt(queued.then_some(outcome_rx))
    }

    /// [`Self::publish_reporting`] (or [`Self::publish`] when `report` is
    /// false) carrying `publication`, the measured record of this publish,
    /// when there is one. A publish the closed adapter never runs closes it
    /// as a local failure.
    pub fn publish_measured(
        &self,
        topic: libp2p::gossipsub::IdentTopic,
        data: Vec<u8>,
        publication: Option<Box<Publication>>,
        report: bool,
    ) -> PublishReceipt {
        let Some(publication) = publication else {
            if report {
                return self.publish_reporting(topic, data);
            }
            self.publish(topic, data);
            return PublishReceipt(None);
        };
        let (outcome_tx, outcome_rx) = if report {
            let (tx, rx) = tokio::sync::oneshot::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let sent = self.cmd_tx.send(SwarmCommand::PublishMeasured {
            topic,
            data,
            outcome_tx,
            publication,
        });
        match sent {
            Ok(()) => PublishReceipt(outcome_rx),
            Err(mpsc::error::SendError(command)) => {
                debug!("Swarm adapter closed, cannot publish");
                if let SwarmCommand::PublishMeasured { publication, .. } = command {
                    publication.finish_locally("shutdown");
                }
                PublishReceipt(None)
            }
        }
    }

    pub fn subscribe(&self, topic: libp2p::gossipsub::IdentTopic) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::Subscribe(topic))
            .inspect_err(|_| debug!("Swarm adapter closed, cannot subscribe"));
    }

    pub fn unsubscribe(&self, topic: libp2p::gossipsub::IdentTopic) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::Unsubscribe(topic))
            .inspect_err(|_| debug!("Swarm adapter closed, cannot unsubscribe"));
    }

    /// Dial, out of `class`'s share of the pending budget, and report what the
    /// swarm did with it. The only way to dial: one whose answer nobody read
    /// would be lost whenever it was refused.
    ///
    /// `Swarm::dial` rejects some dials synchronously — `LocalPeerId`,
    /// `NoAddresses`, `Denied`, and `DialPeerConditionFalse` (already connected,
    /// or already dialing) — and those produce **no** `OutgoingConnectionError`
    /// event. The caller has to know, or the peer is never dialed again and
    /// nothing ever tears its bookkeeping down, and it has to know *which*
    /// refusal it was: see [`DialOutcome`].
    ///
    /// [`DialOutcome::Queued`] only means the dial was taken: success or failure
    /// still arrives later as `ConnectionEstablished` or
    /// `OutgoingConnectionError`.
    pub async fn dial_outcome(&self, opts: DialOpts, class: DialClass) -> DialOutcome {
        let (outcome_tx, rx) = tokio::sync::oneshot::channel();
        if self
            .cmd_tx
            .send(SwarmCommand::Dial {
                opts,
                class,
                outcome_tx,
            })
            .is_err()
        {
            debug!("Swarm adapter closed, cannot dial");
            return DialOutcome::Unreachable;
        }
        rx.await.unwrap_or(DialOutcome::Unreachable)
    }

    /// Close `connections`, the ones `peer` holds now. Reported like any other
    /// close, as a `ConnectionClosed` each. Named rather than every connection
    /// to the peer, so a close that reaches the swarm after the peer came back
    /// leaves its new connections alone.
    pub(crate) fn disconnect(&self, peer: PeerId, connections: Vec<ConnectionId>) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::Disconnect { peer, connections })
            .inspect_err(|_| debug!("Swarm adapter closed, cannot disconnect"));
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
        self.request(peer, None, request, protocol).await
    }

    /// [`Self::send_request`] for a request about the stay `connections` are
    /// the connections of, as a `Status` is: sent only while one of them is
    /// open, and `None` when it is not, the stay having ended.
    pub async fn send_request_over(
        &self,
        peer: PeerId,
        connections: Vec<ConnectionId>,
        request: Request,
        protocol: ReqRespProtocol,
    ) -> Option<ReqRespRequestId> {
        self.request(peer, Some(connections), request, protocol)
            .await
    }

    async fn request(
        &self,
        peer: PeerId,
        only_over: Option<Vec<ConnectionId>>,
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
                only_over,
                request_id_tx: Some(tx),
            })
            .is_err()
        {
            debug!("Swarm adapter closed, cannot send request");
            return None;
        }
        rx.await.ok()
    }

    /// [`Self::send_request_over`] for a request whose id nothing needs: one
    /// no answer is paired with, as a `Goodbye` or a probe. Both are about the
    /// stay `connections` belong to, and neither is for a later one.
    pub fn send_untracked(
        &self,
        peer: PeerId,
        connections: Vec<ConnectionId>,
        request: Request,
        protocol: ReqRespProtocol,
    ) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::SendRequest {
                peer,
                request,
                protocol,
                only_over: Some(connections),
                request_id_tx: None,
            })
            .inspect_err(|_| debug!("Swarm adapter closed, cannot send request"));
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
        kind: &'static str,
    ) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::ReportValidation {
                message_id,
                propagation_source,
                acceptance,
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

pub fn start_swarm_adapter(
    swarm: libp2p::Swarm<Behaviour>,
    node_names: HashMap<PeerId, String>,
) -> (
    impl futures::Stream<Item = SwarmEvent<BehaviourEvent>>,
    SwarmHandle,
) {
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

    tokio::spawn(swarm_loop(swarm, event_tx, cmd_rx, node_names));

    let stream = tokio_stream::wrappers::UnboundedReceiverStream::new(event_rx);
    let handle = SwarmHandle { cmd_tx };
    (stream, handle)
}

async fn swarm_loop(
    mut swarm: libp2p::Swarm<Behaviour>,
    event_tx: mpsc::UnboundedSender<SwarmEvent<BehaviourEvent>>,
    mut cmd_rx: mpsc::UnboundedReceiver<SwarmCommand>,
    node_names: HashMap<PeerId, String>,
) {
    let mut mesh_metric_tick = tokio::time::interval(MESH_METRIC_REFRESH_INTERVAL);
    mesh_metric_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut slow_peers = SlowPeers::default();
    let mut live = LiveConnections::default();
    // The attestation profile's subscription history starts from what the
    // swarm was built subscribed to.
    if attestation::is_enabled() {
        snapshot_attestation_subnets(&swarm, SnapshotCause::Start);
    }
    let exit = loop {
        // The first capture opportunity of each epoch snapshots the
        // subscription history again.
        if attestation::is_enabled() && attestation::snapshot_due(Stamp::now()) {
            snapshot_attestation_subnets(&swarm, SnapshotCause::Epoch);
        }
        tokio::select! {
            event = swarm.next() => {
                let Some(event) = event else { break LoopExit::SwarmEnded };
                live.observe(&event);
                if let SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(
                    libp2p::gossipsub::Event::SlowPeer { peer_id, failed_messages },
                )) = &event
                {
                    slow_peers.record(*peer_id, failed_messages);
                }
                if event_tx.send(event).is_err() { break LoopExit::ActorStopped }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break LoopExit::ActorStopped };
                if live.admits(&cmd) {
                    execute_command(&mut swarm, cmd);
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
                disconnect_graylisted_peers(&mut swarm);
                disconnect_slow_peers(&mut swarm, &mut slow_peers);
            }
        }
    };
    match exit {
        LoopExit::ActorStopped => info!("Swarm adapter loop stopped: the P2P actor shut down"),
        LoopExit::SwarmEnded => {
            error!(
                "Swarm adapter loop exited: the swarm stopped, so P2P networking is no longer functional"
            )
        }
    }
}

/// The connections open in the swarm now, by id, as its events report them.
///
/// The swarm answers whether a peer is connected, not whether one connection
/// is, and a peer that left and came back is connected again, over another.
/// Kept here, in the task that owns the swarm, so a command is judged against
/// the swarm as it is when the command reaches it, not as the actor saw it.
#[derive(Debug, Default)]
pub(crate) struct LiveConnections(HashSet<ConnectionId>);

impl LiveConnections {
    fn observe(&mut self, event: &SwarmEvent<BehaviourEvent>) {
        match event {
            SwarmEvent::ConnectionEstablished { connection_id, .. } => self.opened(*connection_id),
            SwarmEvent::ConnectionClosed { connection_id, .. } => self.closed(connection_id),
            _ => {}
        }
    }

    fn opened(&mut self, connection: ConnectionId) {
        self.0.insert(connection);
    }

    fn closed(&mut self, connection: &ConnectionId) {
        self.0.remove(connection);
    }

    /// Whether `cmd` may go to the swarm: anything but a request bound to a
    /// stay whose connections have all closed since it was asked for, which is
    /// dropped rather than sent to whatever stay of the peer is open now.
    pub(crate) fn admits(&self, cmd: &SwarmCommand) -> bool {
        let SwarmCommand::SendRequest {
            peer,
            protocol,
            only_over: Some(connections),
            ..
        } = cmd
        else {
            return true;
        };
        let open = connections
            .iter()
            .any(|connection| self.0.contains(connection));
        if !open {
            trace!(%peer, ?protocol, "Swarm adapter: dropping a request for a stay that has ended");
        }
        open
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
/// would keep a connection slot it is no use in. There is no ban list, so the
/// peer may reconnect, but its score is retained for `retain_score` after it
/// leaves: it comes back graylisted and is dropped again on the next pass.
///
/// Does nothing on lean, which runs without scoring.
fn disconnect_graylisted_peers(swarm: &mut libp2p::Swarm<Behaviour>) {
    if !scoring_enabled(swarm) {
        return;
    }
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
        if swarm.disconnect_peer_id(peer_id).is_ok() {
            metrics::inc_gossipsub_score_disconnects();
            info!(%peer_id, score, "Disconnecting peer scored below the gossipsub graylist");
        }
    }
}

/// A publish result in the publication record's vocabulary, with the message
/// ID gossipsub returned on success (it exposes none on an error).
fn measured_result(result: &Result<MessageId, PublishError>) -> (PublishResult, Option<&[u8]>) {
    match result {
        Ok(id) => (PublishResult::Accepted, Some(id.0.as_slice())),
        Err(PublishError::Duplicate) => (PublishResult::Duplicate, None),
        Err(PublishError::NoPeersSubscribedToTopic) => (PublishResult::Failed("no_peers"), None),
        Err(PublishError::AllQueuesFull(_)) => (PublishResult::Failed("queue_full"), None),
        Err(
            PublishError::MessageTooLarge
            | PublishError::SigningError(_)
            | PublishError::TransformFailed(_),
        ) => (PublishResult::Failed("encode_error"), None),
    }
}

/// Every fork digest the swarm holds a topic under, with the attestation
/// subnets it is subscribed to under it (possibly none).
fn attestation_subnets(swarm: &libp2p::Swarm<Behaviour>) -> BTreeMap<[u8; 4], BTreeSet<u64>> {
    let mut sets: BTreeMap<[u8; 4], BTreeSet<u64>> = BTreeMap::new();
    for hash in swarm.behaviour().gossipsub.topics() {
        let topic = hash.as_str();
        let Some(digest) = topics::topic_digest(topic) else {
            continue;
        };
        let subnets = sets.entry(digest).or_default();
        if let Some(subnet) = topics::topic_kind(topic).and_then(topics::attestation_subnet) {
            subnets.insert(subnet);
        }
    }
    sets
}

/// Snapshot the effective attestation subnet membership of every held fork
/// digest, read from the gossipsub behaviour this task owns.
fn snapshot_attestation_subnets(swarm: &libp2p::Swarm<Behaviour>, cause: SnapshotCause) {
    let at = Stamp::now();
    let sets = attestation_subnets(swarm);
    attestation::subscription_snapshot(&sets, at, cause);
}

/// Record an accepted subscribe (or unsubscribe) of `topic`, when it is an
/// attestation subnet topic and the attestation profile is on.
fn attestation_subnet_changed(
    swarm: &libp2p::Swarm<Behaviour>,
    topic: &libp2p::gossipsub::IdentTopic,
    subscribed: bool,
) {
    if !attestation::is_enabled() {
        return;
    }
    let at = Stamp::now();
    let name = topic.hash().into_string();
    let (Some(digest), Some(subnet)) = (
        topics::topic_digest(&name),
        topics::topic_kind(&name).and_then(topics::attestation_subnet),
    ) else {
        return;
    };
    let members = attestation_subnets(swarm)
        .remove(&digest)
        .unwrap_or_default();
    attestation::subscription_changed(digest, subnet, subscribed, &members, at);
}

pub(crate) fn execute_command(swarm: &mut libp2p::Swarm<Behaviour>, cmd: SwarmCommand) {
    match cmd {
        SwarmCommand::Publish {
            topic,
            data,
            outcome_tx,
        } => {
            let result = swarm.behaviour_mut().gossipsub.publish(topic.clone(), data);
            match outcome_tx {
                // The caller logs the outcome, at the level its topic warrants.
                Some(outcome_tx) => {
                    let _ = outcome_tx.send(PublishOutcome::from(result));
                }
                None => {
                    let _ = result
                        .inspect_err(|err| debug!(%topic, %err, "Swarm adapter: publish failed"));
                }
            }
        }
        SwarmCommand::PublishMeasured {
            topic,
            data,
            outcome_tx,
            publication,
        } => {
            // An opportunity to close a publication whose two-slot horizon
            // passed while it waited; the publish goes ahead either way.
            let publication = publication.at_opportunity();
            let invoked = Stamp::now();
            let result = swarm.behaviour_mut().gossipsub.publish(topic.clone(), data);
            let returned = Stamp::now();
            if let Some(publication) = publication {
                let (published, gossip_id) = measured_result(&result);
                publication.finish(invoked, returned, published, gossip_id);
            }
            match outcome_tx {
                Some(outcome_tx) => {
                    let _ = outcome_tx.send(PublishOutcome::from(result));
                }
                None => {
                    let _ = result
                        .inspect_err(|err| debug!(%topic, %err, "Swarm adapter: publish failed"));
                }
            }
        }
        SwarmCommand::Subscribe(topic) => {
            match swarm.behaviour_mut().gossipsub.subscribe(&topic) {
                // Only an accepted transition is a subscription change: a
                // topic already held is a no-op.
                Ok(true) => attestation_subnet_changed(swarm, &topic, true),
                Ok(false) => {}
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
            if swarm.behaviour_mut().gossipsub.unsubscribe(&topic) {
                attestation_subnet_changed(swarm, &topic, false);
            }
        }
        SwarmCommand::Dial {
            opts,
            class,
            outcome_tx,
        } => {
            swarm
                .behaviour_mut()
                .admission
                .classify(opts.connection_id(), class);
            let outcome = match swarm.dial(opts) {
                Ok(()) => DialOutcome::Queued,
                Err(err) => {
                    debug!(%err, "Swarm adapter: dial failed");
                    DialOutcome::from(&err)
                }
            };
            if let DialOutcome::Denied(cause) = outcome {
                metrics::inc_dials_denied(class.as_str(), cause.as_str());
            }
            let _ = outcome_tx.send(outcome);
        }
        SwarmCommand::Disconnect { peer, connections } => {
            for connection in connections {
                // `false` only means the connection is gone already.
                if !swarm.close_connection(connection) {
                    trace!(%peer, ?connection, "Swarm adapter: connection already closed");
                }
            }
        }
        SwarmCommand::SendRequest {
            peer,
            request,
            protocol,
            only_over: _,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn lean_swarm() -> libp2p::Swarm<Behaviour> {
        let built = crate::build_swarm(crate::SwarmConfig {
            node_key: vec![5u8; 32],
            bootnodes: Vec::new(),
            listening_socket: "127.0.0.1:0".parse().expect("valid socket"),
            target_peers: 200,
            agent_version: "ethlambda/test",
            wire: crate::WireConfig::Lean(crate::LeanWireConfig {
                validator_ids: Vec::new(),
                attestation_committee_count: 1,
                subscription_subnets: Default::default(),
                milliseconds_per_slot: 4_000,
            }),
        });
        built.expect("swarm builds").swarm
    }

    /// What the swarm did with a dial of `class` to a peer of its own at
    /// `address`. Nothing drives the swarm here, so a dial it takes stays in
    /// flight.
    async fn dial(
        swarm: &mut libp2p::Swarm<Behaviour>,
        class: DialClass,
        address: &str,
    ) -> DialOutcome {
        let (outcome_tx, outcome) = tokio::sync::oneshot::channel();
        let opts = DialOpts::peer_id(PeerId::random())
            .addresses(vec![address.parse().expect("a multiaddr")])
            .build();
        let command = SwarmCommand::Dial {
            opts,
            class,
            outcome_tx,
        };
        execute_command(swarm, command);
        outcome.await.expect("every dial is answered")
    }

    /// A dial reaches the swarm charged to its class, and one refused says so,
    /// and by which limit, rather than reading as a peer nobody can reach.
    #[tokio::test]
    async fn a_dial_is_charged_to_its_class_and_a_refusal_names_its_limit() {
        let mut swarm = lean_swarm();
        let local = "/ip4/127.0.0.1/tcp/1";
        for class in [DialClass::Bootnode, DialClass::Targeted] {
            for _ in 0..8 {
                assert_eq!(dial(&mut swarm, class, local).await, DialOutcome::Queued);
            }
            let refused = DialOutcome::Denied(DialDenial::ClassBudget);
            assert_eq!(dial(&mut swarm, class, local).await, refused);
        }
        // The crawl's slots are untouched, but this host has only two.
        let host = "/ip4/192.0.2.1/tcp/1";
        for _ in 0..2 {
            let outcome = dial(&mut swarm, DialClass::Ordinary, host).await;
            assert_eq!(outcome, DialOutcome::Queued);
        }
        let refused = DialOutcome::Denied(DialDenial::Prefix);
        let outcome = dial(&mut swarm, DialClass::Ordinary, host).await;
        assert_eq!(outcome, refused);
    }

    /// A request bound to a stay goes out while one of its connections is
    /// open, whichever, and not once they have all closed, though the peer has
    /// come back over another: what was queued for the stay that ended is not
    /// for the one that began. A request about data goes out regardless.
    #[test]
    fn a_request_for_a_stay_that_ended_does_not_reach_the_next() {
        let peer = PeerId::random();
        let [first, second, back] = [1, 2, 3].map(ConnectionId::new_unchecked);
        let goodbye = |only_over| SwarmCommand::SendRequest {
            peer,
            request: Request::Goodbye(crate::beacon::messages::Goodbye::IRRELEVANT_NETWORK),
            protocol: ReqRespProtocol::BeaconGoodbye,
            only_over,
            request_id_tx: None,
        };
        let stay = || Some(vec![first, second]);
        let mut live = LiveConnections::default();
        live.opened(first);
        live.opened(second);
        assert!(live.admits(&goodbye(stay())));
        live.closed(&first);
        assert!(
            live.admits(&goodbye(stay())),
            "one of its transports is left"
        );

        live.closed(&second);
        live.opened(back);
        assert!(!live.admits(&goodbye(stay())), "the peer came back since");
        assert!(live.admits(&goodbye(Some(vec![back]))));
        assert!(live.admits(&goodbye(None)));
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
}
