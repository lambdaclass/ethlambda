use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

/// What gossipsub did with a publish, for a caller that asked for it through
/// [`SwarmHandle::publish_reporting`].
pub use ethlambda_network_api::PublishOutcome;
use ethlambda_state_transition::beacon::sync_committee_pool::{SharedSyncCommitteePool, Submitted};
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
    request_response::{self, OutboundFailure, OutboundRequestId},
    swarm::{ConnectionId, SwarmEvent, dial_opts::DialOpts},
};
use tokio::{sync::mpsc, time::MissedTickBehavior};
use tracing::{debug, error, info, trace, warn};

use crate::{
    Behaviour, BehaviourEvent, ReqRespProtocol, ReqRespRequestId, RequestId,
    admission_limits::{AdmissionDenied, DialClass},
    beacon::{scoring, topics},
    metrics,
    req_resp::behaviour::request_timeout,
    req_resp::request_gate::{Admission, CappedProtocol, RequestGate, Waiting},
    req_resp::{ReqRespEvent, Request, Response},
};

/// Interval between gossipsub mesh peer metric refreshes, and between the
/// checks that disconnect peers scored below the graylist or persistently slow.
const MESH_METRIC_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// How often requests waiting for a place are checked against their
/// deadlines (see [`OutboundRequests::expire`]): how late, at most, one that
/// waited too long is failed back.
const QUEUE_EXPIRY_CHECK_INTERVAL: Duration = Duration::from_secs(1);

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
    /// Send a request, once a place is free under `MAX_CONCURRENT_REQUESTS`
    /// (see [`OutboundRequests`]).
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
        /// Callback to report the assigned [`ReqRespRequestId`], at once,
        /// whether the request goes out now or waits. Dropped unanswered when
        /// the request is.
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
    /// An accept for a peer's copy of a Beacon API submission, relayed in the
    /// place of that submission's own publish: a verdict like the one above,
    /// which settles the submission once gossipsub relayed the copy (beacon
    /// only).
    RelayCopy {
        message_id: libp2p::gossipsub::MessageId,
        propagation_source: PeerId,
        /// Topic kind, for the expired-verdict metric.
        kind: &'static str,
        owed_relay: OwedRelay,
    },
}

/// A sync committee submission a peer's copy is accepted for, in the place of
/// its own publish, and the pool that holds it as unbroadcast.
pub struct OwedRelay {
    pub(crate) pool: SharedSyncCommitteePool,
    pub(crate) submitted: Submitted,
}

impl OwedRelay {
    /// Settle the submission: gossipsub took the relay of its copy, which it
    /// knows as `message_id`. Run by whoever gets gossipsub's answer and before
    /// anything else is asked of it, so a publish refused as a duplicate of
    /// that copy finds it settled.
    pub(crate) fn confirm(self, message_id: &MessageId) {
        self.pool
            .lock()
            .expect("sync committee pool lock poisoned")
            .confirm_relay(&message_id.0, &self.submitted);
    }
}

/// What the swarm adapter reports to the P2P actor, in the order it happened.
///
/// Unboxed, like the swarm events this channel carried before it: boxing them
/// would allocate once per gossip message, and the other variant is the
/// smaller one, so this is no larger than they were.
#[allow(clippy::large_enum_variant)]
pub enum AdapterEvent {
    /// A swarm event, as the swarm reported it. Never the answer or failure
    /// of an outbound request: those come as [`Self::Outbound`].
    Swarm(SwarmEvent<BehaviourEvent>),
    /// How an outbound request ended.
    Outbound(OutboundEnd),
}

/// How an outbound request ended, under the id the adapter gave it when it
/// took the request.
#[derive(Debug)]
pub struct OutboundEnd {
    pub peer: PeerId,
    pub request_id: ReqRespRequestId,
    pub outcome: OutboundOutcome,
}

/// An outbound request's answer, or why there is none.
///
/// Unboxed like [`Response`] itself, which it carries straight on to the
/// actor.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum OutboundOutcome {
    /// Answered over `connection_id`, the connection it went out on.
    Answered {
        connection_id: ConnectionId,
        response: Response,
    },
    /// Ended without an answer. A request that waited for a place and never
    /// went out fails as one sent would: `ConnectionClosed` when its peer, or
    /// the stay it was about, left first, `Timeout` when it waited longer
    /// than its protocol's response timeout or found too many waiting already.
    Failed {
        /// The connection it went out on or whose close ended it; for another
        /// that never went out, one of the connections its stay names, an open
        /// one if any is. `None` for a request that never went out and was
        /// about no stay.
        connection_id: Option<ConnectionId>,
        error: OutboundFailure,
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

/// Opens the reason of a publish that found the queue of every peer full.
const QUEUES_FULL: &str = "every peer's queue was full";

/// The outcome gossipsub's own answer to a publish stands for.
pub(crate) fn publish_outcome(result: Result<MessageId, PublishError>) -> PublishOutcome {
    match result {
        Ok(_) => PublishOutcome::Published,
        Err(PublishError::Duplicate) => PublishOutcome::Duplicate,
        Err(PublishError::AllQueuesFull(peers)) => {
            PublishOutcome::Failed(format!("{QUEUES_FULL} ({peers} peers)"))
        }
        Err(err) => PublishOutcome::Failed(err.to_string()),
    }
}

/// Whether `outcome`, as [`publish_outcome`] makes it, is of a publish that
/// failed after gossipsub kept the message's id, so that a later publish of
/// the same bytes is refused as a duplicate although no peer got them. In
/// libp2p-gossipsub 0.50 that is the one that found every peer's queue full:
/// `publish` inserts the id into its duplicate cache before it tries the
/// queues, and every other failure, for want of a peer on the topic above all,
/// comes before that.
pub(crate) fn kept_though_unsent(outcome: &PublishOutcome) -> bool {
    matches!(outcome, PublishOutcome::Failed(reason) if reason.starts_with(QUEUES_FULL))
}

/// The outcome of a publish the adapter never ran.
fn adapter_closed() -> PublishOutcome {
    PublishOutcome::Failed("the swarm adapter is closed".to_string())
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
            return adapter_closed();
        };
        outcome_rx.await.unwrap_or_else(|_| adapter_closed())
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
    ///
    /// The id comes back at once, but the request may wait for a free place:
    /// a peer has at most `MAX_CONCURRENT_REQUESTS` open on one beacon
    /// protocol (see [`OutboundRequests`]). Its end is reported under this id
    /// either way, as an [`OutboundEnd`].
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

    /// Accept a peer's copy of a submission in that submission's place (see
    /// [`SwarmCommand::RelayCopy`]): `owed_relay` is settled only if gossipsub
    /// still held the copy, and so relayed it.
    pub fn relay_copy(
        &self,
        message_id: libp2p::gossipsub::MessageId,
        propagation_source: PeerId,
        kind: &'static str,
        owed_relay: OwedRelay,
    ) {
        let _ = self
            .cmd_tx
            .send(SwarmCommand::RelayCopy {
                message_id,
                propagation_source,
                kind,
                owed_relay,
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
) -> (impl futures::Stream<Item = AdapterEvent>, SwarmHandle) {
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

    tokio::spawn(swarm_loop(swarm, event_tx, cmd_rx, node_names));

    let stream = tokio_stream::wrappers::UnboundedReceiverStream::new(event_rx);
    let handle = SwarmHandle { cmd_tx };
    (stream, handle)
}

async fn swarm_loop(
    mut swarm: libp2p::Swarm<Behaviour>,
    event_tx: mpsc::UnboundedSender<AdapterEvent>,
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
    let mut outbound = OutboundRequests::default();
    let mut queue_expiry_tick = tokio::time::interval(QUEUE_EXPIRY_CHECK_INTERVAL);
    queue_expiry_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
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
                let (event, also) = outbound.route(&mut swarm, &live, event, Instant::now());
                let mut events = event.into_iter().chain(also);
                if events.any(|event| event_tx.send(event).is_err()) {
                    break LoopExit::ActorStopped;
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break LoopExit::ActorStopped };
                if live.admits(&cmd) {
                    // The caller has the request's id by now, so it can tell
                    // whose end this is.
                    let refused = execute(&mut swarm, &mut outbound, &live, cmd);
                    if refused.is_some_and(|event| event_tx.send(event).is_err()) {
                        break LoopExit::ActorStopped;
                    }
                }
            }
            _ = queue_expiry_tick.tick() => {
                let expired = outbound.expire(&live, Instant::now());
                if expired.into_iter().any(|event| event_tx.send(event).is_err()) {
                    break LoopExit::ActorStopped;
                }
            }
            _ = mesh_metric_tick.tick() => {
                metrics::update_gossip_mesh_peers(
                    swarm.behaviour().gossipsub.all_mesh_peers(),
                    &node_names,
                );
                let gossipsub = &swarm.behaviour().gossipsub;
                metrics::set_gossip_topic_mesh_peers(&smallest_meshes(
                    gossipsub
                        .topics()
                        .map(|topic| (topic.as_str(), gossipsub.mesh_peers(topic).count())),
                ));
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

    /// Whether a request bound to the stay `connections` belong to may still
    /// go out: one of them is open. `None`, a request about data, always may.
    fn stay_open(&self, connections: Option<&[ConnectionId]>) -> bool {
        connections.is_none_or(|connections| {
            connections
                .iter()
                .any(|connection| self.0.contains(connection))
        })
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
        let open = self.stay_open(Some(connections));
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

/// The smallest mesh among the subscribed topics of each kind, given every
/// topic with its mesh size. A numbered subnet counts under its family
/// (`data_column_sidecar_7` as `data_column_sidecar`), so 128 columns make one
/// entry. A topic held under two fork digests around an upgrade counts by the
/// larger of its meshes, one of the two being empty before or after it.
fn smallest_meshes<'a>(topics: impl Iterator<Item = (&'a str, usize)>) -> HashMap<&'a str, i64> {
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    for (topic, peers) in topics {
        if let Some(name) = crate::gossipsub::topic_kind(topic) {
            let largest = by_name.entry(name).or_default();
            *largest = peers.max(*largest);
        }
    }
    let mut by_kind = HashMap::new();
    for (name, peers) in by_name {
        let kind = match name.rsplit_once('_') {
            Some((family, id)) if id.parse::<u64>().is_ok() => family,
            _ => name,
        };
        let smallest = by_kind.entry(kind).or_insert(i64::MAX);
        *smallest = (peers as i64).min(*smallest);
    }
    by_kind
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

/// [`execute`] with a request gate of its own, for a test driving a bare
/// swarm: every request it sends finds every place free.
#[cfg(test)]
pub(crate) fn execute_command(swarm: &mut libp2p::Swarm<Behaviour>, cmd: SwarmCommand) {
    let mut outbound = OutboundRequests::default();
    let refused = execute(swarm, &mut outbound, &LiveConnections::default(), cmd);
    assert!(refused.is_none(), "every place was free");
}

/// Carry out one command on the swarm. A request goes through `outbound`,
/// which holds it back while its peer has `MAX_CONCURRENT_REQUESTS` open on
/// its protocol. Returns the end of a request `outbound` refused, which the
/// P2P actor is still to be told of; its id has been handed to its caller.
fn execute(
    swarm: &mut libp2p::Swarm<Behaviour>,
    outbound: &mut OutboundRequests,
    live: &LiveConnections,
    cmd: SwarmCommand,
) -> Option<AdapterEvent> {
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
                    let _ = outcome_tx.send(publish_outcome(result));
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
                    let _ = outcome_tx.send(publish_outcome(result));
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
            only_over,
            request_id_tx,
        } => {
            let held = HeldRequest::new(protocol, request, only_over, Instant::now());
            let (id, refused) = outbound.take(swarm, live, peer, held);
            if let Some(tx) = request_id_tx {
                let _ = tx.send(ReqRespRequestId { protocol, id });
            }
            return refused;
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
            report_validation(swarm, &message_id, &propagation_source, acceptance, kind);
        }
        SwarmCommand::RelayCopy {
            message_id,
            propagation_source,
            kind,
            owed_relay,
        } => {
            let accept = libp2p::gossipsub::MessageAcceptance::Accept;
            if report_validation(swarm, &message_id, &propagation_source, accept, kind) {
                owed_relay.confirm(&message_id);
            }
        }
    }
    None
}

/// Hand `request` to `protocol`'s own field, returning the id libp2p gave it.
///
/// Plain `send_request`: each field already offers exactly the one protocol
/// `protocol` names, so there is nothing to pin per call. Which field is
/// exhaustive on purpose; see `ReqRespProtocol`'s doc comment. Reached only
/// through [`OutboundRequests`], which is what keeps a peer at
/// `MAX_CONCURRENT_REQUESTS` open per protocol.
fn send_on_swarm(
    swarm: &mut libp2p::Swarm<Behaviour>,
    peer: PeerId,
    protocol: ReqRespProtocol,
    request: Request,
) -> OutboundRequestId {
    let behaviour = &mut swarm.behaviour_mut().req_resp;
    match protocol {
        ReqRespProtocol::LeanStatus => behaviour.lean_status.send_request(&peer, request),
        ReqRespProtocol::LeanBlocksByRoot => {
            behaviour.lean_blocks_by_root.send_request(&peer, request)
        }
        ReqRespProtocol::LeanBlocksByRange => {
            behaviour.lean_blocks_by_range.send_request(&peer, request)
        }
        ReqRespProtocol::BeaconStatusV1 => behaviour.beacon_status_v1.send_request(&peer, request),
        ReqRespProtocol::BeaconStatusV2 => behaviour.beacon_status_v2.send_request(&peer, request),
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
        ReqRespProtocol::BeaconGoodbye => behaviour.beacon_goodbye.send_request(&peer, request),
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
    }
}

/// A request waiting for a free place under `MAX_CONCURRENT_REQUESTS`.
#[derive(Debug)]
struct HeldRequest {
    protocol: ReqRespProtocol,
    request: Request,
    /// See [`SwarmCommand::SendRequest`]'s field of the same name: checked
    /// again when the request's turn comes.
    only_over: Option<Vec<ConnectionId>>,
    /// When it has waited as long as its protocol's response timeout, past
    /// which it is failed back rather than sent.
    expires_at: Instant,
}

impl HeldRequest {
    /// A request asked for at `now`. A deadline past what the clock can name
    /// is `now` itself: such a request is failed back rather than kept.
    fn new(
        protocol: ReqRespProtocol,
        request: Request,
        only_over: Option<Vec<ConnectionId>>,
        now: Instant,
    ) -> Self {
        Self {
            protocol,
            request,
            only_over,
            expires_at: now.checked_add(request_timeout(protocol)).unwrap_or(now),
        }
    }
}

/// The outbound requests the adapter has taken: the ones waiting for a place,
/// and the id libp2p gave each one it sent.
///
/// The one way a request reaches the swarm ([`send_on_swarm`]), so the cap
/// holds whatever asked: a peer has at most `MAX_CONCURRENT_REQUESTS` open on
/// one beacon protocol, and the rest wait, oldest first, until one of those
/// ends (see `req_resp::request_gate`). A waiting request has no stream yet,
/// so libp2p's response timeout starts only when it goes out.
///
/// The caller gets an id at once, minted here, since libp2p mints its own only
/// when the request is handed to it. Every end libp2p reports is turned back
/// into the minted id before the P2P actor sees it ([`Self::route`]).
///
/// A request does not wait longer than its protocol's response timeout
/// ([`request_timeout`]): past it, it is failed back as `Timeout`, the end it
/// would have had on the wire, when its turn comes or at the next
/// [`Self::expire`], whichever is first. That is what ends the queue to a peer
/// that answers pings, so is never disconnected, but lets one protocol's
/// streams time out: there the queue drains at two requests per timeout while
/// its producers may add more. A request that finds `MAX_WAITING_PER_LANE`
/// waiting ahead of it is failed back the same way, at once.
#[derive(Debug, Default)]
pub(crate) struct OutboundRequests {
    gate: RequestGate<HeldRequest>,
    /// The minted id of each request on the wire, by the field that sent it
    /// and the id libp2p gave it (every field counts its own ids from one).
    sent: HashMap<(ReqRespProtocol, OutboundRequestId), RequestId>,
    last_id: u64,
}

impl OutboundRequests {
    /// Take a request for `peer`: send it now, or hold it until a place
    /// frees. Returns the id its end will be reported under, and that end when
    /// it has come already: too many requests wait ahead of it, so it is
    /// neither sent nor held.
    fn take(
        &mut self,
        swarm: &mut libp2p::Swarm<Behaviour>,
        live: &LiveConnections,
        peer: PeerId,
        held: HeldRequest,
    ) -> (RequestId, Option<AdapterEvent>) {
        self.last_id = self.last_id.checked_add(1).unwrap_or(1);
        let id = RequestId(self.last_id);
        let protocol = held.protocol;
        let Some(capped) = CappedProtocol::of(protocol) else {
            self.send(swarm, peer, protocol, id, held.request);
            return (id, None);
        };
        match self.gate.admit(peer, capped, id, held) {
            Admission::Send(held) => {
                self.send(swarm, peer, protocol, id, held.request);
                (id, None)
            }
            Admission::Queued => {
                trace!(%peer, ?protocol, ?id, "Holding a request until one of the peer's open on its protocol ends");
                (id, None)
            }
            Admission::Full(held) => {
                debug!(%peer, ?protocol, ?id, "Swarm adapter: failing a request, too many wait for its peer on its protocol");
                let request_id = ReqRespRequestId { protocol, id };
                let end = waited_too_long(peer, request_id, held.only_over.as_deref(), live);
                (id, Some(AdapterEvent::Outbound(end)))
            }
        }
    }

    fn send(
        &mut self,
        swarm: &mut libp2p::Swarm<Behaviour>,
        peer: PeerId,
        protocol: ReqRespProtocol,
        id: RequestId,
        request: Request,
    ) {
        let wire_id = send_on_swarm(swarm, peer, protocol, request);
        self.sent.insert((protocol, wire_id), id);
    }

    /// Read `event` for what it says of outbound requests, returning what the
    /// P2P actor is told of it: the event itself, as an [`OutboundEnd`] when
    /// it ends a request, and the ends it brought about besides.
    ///
    /// A request's end frees its place, and the request waiting next goes out
    /// in it. A peer's last connection closing ends whatever it had waiting.
    fn route(
        &mut self,
        swarm: &mut libp2p::Swarm<Behaviour>,
        live: &LiveConnections,
        event: SwarmEvent<BehaviourEvent>,
        now: Instant,
    ) -> (Option<AdapterEvent>, Vec<AdapterEvent>) {
        let event = match event {
            SwarmEvent::Behaviour(BehaviourEvent::ReqResp(event)) => {
                let (protocol, event) = event.into_tagged();
                let (peer, wire_id, outcome) = match event {
                    request_response::Event::Message {
                        peer,
                        connection_id,
                        message:
                            request_response::Message::Response {
                                request_id,
                                response,
                            },
                    } => {
                        let answered = OutboundOutcome::Answered {
                            connection_id,
                            response,
                        };
                        (peer, request_id, answered)
                    }
                    request_response::Event::OutboundFailure {
                        peer,
                        connection_id,
                        request_id,
                        error,
                    } => {
                        let connection_id = Some(connection_id);
                        let failed = OutboundOutcome::Failed {
                            connection_id,
                            error,
                        };
                        (peer, request_id, failed)
                    }
                    event => {
                        let event = ReqRespEvent::tagged(protocol, event);
                        let event = SwarmEvent::Behaviour(BehaviourEvent::ReqResp(event));
                        return (Some(AdapterEvent::Swarm(event)), Vec::new());
                    }
                };
                let Some(id) = self.sent.remove(&(protocol, wire_id)) else {
                    // Unreachable: every request reaches the swarm through
                    // `send`, which records it.
                    debug!(%peer, ?protocol, %wire_id, "Swarm adapter: dropping the end of a request it did not send");
                    return (None, Vec::new());
                };
                let mut also = Vec::new();
                if let Some(capped) = CappedProtocol::of(protocol)
                    && let Some(next) = self.gate.finished(peer, capped, id)
                {
                    also = self.release(swarm, live, peer, capped, next, now);
                }
                let end = OutboundEnd {
                    peer,
                    request_id: ReqRespRequestId { protocol, id },
                    outcome,
                };
                return (Some(AdapterEvent::Outbound(end)), also);
            }
            event => event,
        };
        let also = match &event {
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                num_established: 0,
                ..
            } => self.peer_left(*peer_id, *connection_id),
            _ => Vec::new(),
        };
        (Some(AdapterEvent::Swarm(event)), also)
    }

    /// Send `next`, which has just been given a place of `peer`'s on
    /// `capped`. One bound to a stay that has ended since it was asked for, or
    /// that waited past its deadline, is not sent but ended, its place going
    /// to the one behind it. The stay is looked at first, so one that is over
    /// reads as the closed connection it is, however long the request waited.
    /// Returns the ends of the ones not sent.
    fn release(
        &mut self,
        swarm: &mut libp2p::Swarm<Behaviour>,
        live: &LiveConnections,
        peer: PeerId,
        capped: CappedProtocol,
        next: Waiting<HeldRequest>,
        now: Instant,
    ) -> Vec<AdapterEvent> {
        let mut ended = Vec::new();
        let mut next = Some(next);
        while let Some(Waiting { id, item }) = next.take() {
            let request_id = ReqRespRequestId {
                protocol: item.protocol,
                id,
            };
            let stay = item.only_over.as_deref();
            let end = if !live.stay_open(stay) {
                trace!(%peer, ?request_id, "Swarm adapter: a held request's stay ended before its turn");
                let first = stay.and_then(|connections| connections.first().copied());
                let error = OutboundFailure::ConnectionClosed;
                Some(not_sent(peer, first, request_id, error))
            } else if item.expires_at <= now {
                Some(waited_too_long(peer, request_id, stay, live))
            } else {
                None
            };
            match end {
                Some(end) => {
                    ended.push(AdapterEvent::Outbound(end));
                    next = self.gate.finished(peer, capped, id);
                }
                None => self.send(swarm, peer, item.protocol, id, item.request),
            }
        }
        ended
    }

    /// Fail back every request that has waited past its deadline, as of
    /// `now`. Run once every [`QUEUE_EXPIRY_CHECK_INTERVAL`]; a request whose
    /// turn comes first is failed then instead ([`Self::release`]).
    fn expire(&mut self, live: &LiveConnections, now: Instant) -> Vec<AdapterEvent> {
        let expired = self.gate.expire(|held| held.expires_at <= now);
        expired
            .into_iter()
            .map(|(peer, Waiting { id, item })| {
                let request_id = ReqRespRequestId {
                    protocol: item.protocol,
                    id,
                };
                let end = waited_too_long(peer, request_id, item.only_over.as_deref(), live);
                AdapterEvent::Outbound(end)
            })
            .collect()
    }

    /// End what `peer`, whose last connection (`closed`) has just closed, had
    /// waiting. Its open requests end with the connection, as libp2p reports.
    fn peer_left(&mut self, peer: PeerId, closed: ConnectionId) -> Vec<AdapterEvent> {
        self.gate
            .peer_left(&peer)
            .into_iter()
            .map(|Waiting { id, item }| {
                let request_id = ReqRespRequestId {
                    protocol: item.protocol,
                    id,
                };
                let error = OutboundFailure::ConnectionClosed;
                AdapterEvent::Outbound(not_sent(peer, Some(closed), request_id, error))
            })
            .collect()
    }
}

/// The end of a request that waited for a place and never went out, failed
/// with `error` as if it had: `ConnectionClosed` when it lost its peer, or
/// the stay it was about, before its turn, as libp2p ends the requests it had
/// sent over that connection.
fn not_sent(
    peer: PeerId,
    connection_id: Option<ConnectionId>,
    request_id: ReqRespRequestId,
    error: OutboundFailure,
) -> OutboundEnd {
    OutboundEnd {
        peer,
        request_id,
        outcome: OutboundOutcome::Failed {
            connection_id,
            error,
        },
    }
}

/// The end of a request that waited for a place longer than its protocol's
/// response timeout, or found too many waiting ahead of it: `Timeout`, as
/// libp2p ends one sent that long ago and still unanswered, so its caller
/// settles it the same way (another peer, the lookup's next try, the range
/// batch's failure). Named after a connection of its stay, `stay`, or none for
/// a request about data.
///
/// The connection named is one still open, when any is: the actor matches a
/// failure to the peer's present stay by it, and one closed since would have
/// the failure read as an earlier stay's and dropped.
pub(crate) fn waited_too_long(
    peer: PeerId,
    request_id: ReqRespRequestId,
    stay: Option<&[ConnectionId]>,
    live: &LiveConnections,
) -> OutboundEnd {
    let connection_id = stay.and_then(|connections| {
        let open = connections.iter().find(|c| live.0.contains(c));
        open.or_else(|| connections.first()).copied()
    });
    not_sent(peer, connection_id, request_id, OutboundFailure::Timeout)
}

/// Report a verdict to gossipsub, answering whether it still held the
/// message. `false`: the verdict came after the message's entry in the message
/// cache was evicted, so an Accept propagates nothing.
fn report_validation(
    swarm: &mut libp2p::Swarm<Behaviour>,
    message_id: &MessageId,
    propagation_source: &PeerId,
    acceptance: libp2p::gossipsub::MessageAcceptance,
    kind: &'static str,
) -> bool {
    let held = swarm
        .behaviour_mut()
        .gossipsub
        .report_message_validation_result(message_id, propagation_source, acceptance);
    if !held {
        metrics::inc_beacon_gossip_verdict_expired(kind);
    }
    held
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::req_resp::request_gate::{MAX_CONCURRENT_REQUESTS, MAX_WAITING_PER_LANE};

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

    #[test]
    fn a_topic_kind_counts_its_smallest_mesh() {
        let meshes = smallest_meshes(
            [
                // Held under two digests: the old fork's mesh is the live one.
                ("/eth2/aaaaaaaa/beacon_block/ssz_snappy", 8),
                ("/eth2/bbbbbbbb/beacon_block/ssz_snappy", 0),
                ("/eth2/aaaaaaaa/data_column_sidecar_1/ssz_snappy", 7),
                ("/eth2/aaaaaaaa/data_column_sidecar_12/ssz_snappy", 2),
            ]
            .into_iter(),
        );
        let expected = HashMap::from([("beacon_block", 8), ("data_column_sidecar", 2)]);
        assert_eq!(meshes, expected);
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
        let published = publish_outcome(Ok(MessageId::new(b"id")));
        assert_eq!(published, PublishOutcome::Published);
        assert!(!published.failed());

        let duplicate = publish_outcome(Err(PublishError::Duplicate));
        assert_eq!(duplicate, PublishOutcome::Duplicate);
        assert!(!duplicate.failed());

        for (err, kept) in [
            (PublishError::NoPeersSubscribedToTopic, false),
            (PublishError::AllQueuesFull(3), true),
            (PublishError::MessageTooLarge, false),
        ] {
            let outcome = publish_outcome(Err(err));
            assert!(outcome.failed());
            assert_eq!(kept_though_unsent(&outcome), kept, "{outcome:?}");
        }
        assert!(!kept_though_unsent(&published) && !kept_though_unsent(&duplicate));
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

    /// The pieces of the request gate tests: a beacon swarm nothing drives,
    /// so a request handed to it stays on its way, and a peer it never met.
    /// Its transports listen on tokio, so the tests run on a runtime.
    fn gated() -> (libp2p::Swarm<Behaviour>, OutboundRequests, PeerId) {
        let config = ethlambda_types::beacon::config::Config::mainnet();
        let built = crate::build_swarm(crate::test_support::beacon_test_swarm_config(&config));
        let swarm = built.expect("swarm builds").swarm;
        (swarm, OutboundRequests::default(), PeerId::random())
    }

    /// A `protocol` request asked for at `at`, about the stay `only_over` are
    /// the connections of, or about data.
    fn asked(
        protocol: ReqRespProtocol,
        only_over: Option<Vec<ConnectionId>>,
        at: Instant,
    ) -> HeldRequest {
        let ping = Request::Ping(crate::beacon::messages::Ping { seq_number: 0 });
        HeldRequest::new(protocol, ping, only_over, at)
    }

    /// Hand `outbound` a request it has room for, returning its id.
    fn take(
        swarm: &mut libp2p::Swarm<Behaviour>,
        outbound: &mut OutboundRequests,
        peer: PeerId,
        held: HeldRequest,
    ) -> RequestId {
        let (id, refused) = outbound.take(swarm, &LiveConnections::default(), peer, held);
        assert!(refused.is_none(), "the queue has room");
        id
    }

    /// The event libp2p reports when `peer`'s last connection, `closed`,
    /// closes.
    fn last_connection_closed(peer: PeerId, closed: ConnectionId) -> SwarmEvent<BehaviourEvent> {
        SwarmEvent::ConnectionClosed {
            peer_id: peer,
            connection_id: closed,
            endpoint: libp2p::core::ConnectedPoint::Dialer {
                address: "/ip4/192.0.2.1/udp/9000/quic-v1".parse().unwrap(),
                role_override: libp2p::core::Endpoint::Dialer,
                port_use: libp2p::core::transport::PortUse::Reuse,
            },
            num_established: 0,
            cause: None,
        }
    }

    /// The libp2p id `outbound` sent `id` under.
    fn wire_id(outbound: &OutboundRequests, id: RequestId) -> (ReqRespProtocol, OutboundRequestId) {
        let sent = outbound.sent.iter().find(|(_, minted)| **minted == id);
        *sent.expect("the request went out").0
    }

    /// The event libp2p reports when a request it sent times out.
    fn timed_out(
        peer: PeerId,
        (protocol, request_id): (ReqRespProtocol, OutboundRequestId),
    ) -> SwarmEvent<BehaviourEvent> {
        let failure = request_response::Event::OutboundFailure {
            peer,
            connection_id: ConnectionId::new_unchecked(1),
            request_id,
            error: OutboundFailure::Timeout,
        };
        SwarmEvent::Behaviour(BehaviourEvent::ReqResp(ReqRespEvent::tagged(
            protocol, failure,
        )))
    }

    /// The request `event` ends and how, as `OutboundFailure`'s variant name
    /// (it has no `PartialEq`).
    fn ended(event: &AdapterEvent) -> (RequestId, String) {
        let AdapterEvent::Outbound(end) = event else {
            panic!("not the end of a request");
        };
        let how = match &end.outcome {
            OutboundOutcome::Answered { .. } => "answered".to_string(),
            OutboundOutcome::Failed { error, .. } => format!("{error:?}"),
        };
        (end.request_id.id, how)
    }

    /// The connection `event`'s failure names.
    fn failed_over(event: &AdapterEvent) -> Option<ConnectionId> {
        match event {
            AdapterEvent::Outbound(OutboundEnd {
                outcome: OutboundOutcome::Failed { connection_id, .. },
                ..
            }) => *connection_id,
            _ => panic!("not a failure"),
        }
    }

    /// A peer has at most `MAX_CONCURRENT_REQUESTS` (2) open on one protocol:
    /// a third waits, with an id already, and goes out when one of the two
    /// ends, which is reported under the id its caller holds. Neither another
    /// protocol of that peer's nor the same protocol of another peer waits
    /// behind it, and lean's protocols are not capped at all.
    #[tokio::test]
    async fn a_third_request_waits_and_goes_out_when_one_of_the_two_ends() {
        let (mut swarm, mut outbound, peer) = gated();
        let live = LiveConnections::default();
        let columns = ReqRespProtocol::DataColumnSidecarsByRoot;
        let capped = CappedProtocol::DataColumnsByRoot;
        let now = Instant::now();
        let mut take = |outbound: &mut OutboundRequests, peer, protocol| {
            take(&mut swarm, outbound, peer, asked(protocol, None, now))
        };
        let [first, second, third] = [(); 3].map(|()| take(&mut outbound, peer, columns));
        assert_eq!(outbound.sent.len(), 2);
        assert_eq!(outbound.gate.waiting(&peer, capped), 1);

        let other_peer = PeerId::random();
        take(&mut outbound, other_peer, columns);
        take(&mut outbound, peer, ReqRespProtocol::BeaconBlocksByRoot);
        for _ in 0..3 {
            take(&mut outbound, peer, ReqRespProtocol::LeanBlocksByRoot);
        }
        assert_eq!(outbound.sent.len(), 2 + 2 + 3);
        assert_eq!(outbound.gate.waiting(&peer, capped), 1);

        let end = timed_out(peer, wire_id(&outbound, second));
        let (event, also) = outbound.route(&mut swarm, &live, end, now);
        let event = event.expect("its caller hears of it");
        assert_eq!(ended(&event), (second, "Timeout".to_string()));
        assert!(also.is_empty(), "the third goes out rather than ending");
        assert_eq!(outbound.gate.waiting(&peer, capped), 0);
        assert_eq!(outbound.gate.open(&peer, capped), 2);
        wire_id(&outbound, first);
        wire_id(&outbound, third);
    }

    /// A peer's last connection closing ends what it had waiting, as
    /// `ConnectionClosed` reported after the close itself, so the actor
    /// learns of the close before it asks someone else.
    #[tokio::test]
    async fn a_peer_that_left_ends_what_it_had_waiting() {
        let (mut swarm, mut outbound, peer) = gated();
        let blocks = ReqRespProtocol::BeaconBlocksByRoot;
        let now = Instant::now();
        let ids = [(); 4].map(|()| take(&mut swarm, &mut outbound, peer, asked(blocks, None, now)));
        let closed = ConnectionId::new_unchecked(7);
        let close = last_connection_closed(peer, closed);
        let live = LiveConnections::default();
        let (event, also) = outbound.route(&mut swarm, &live, close, now);
        assert!(matches!(
            event,
            Some(AdapterEvent::Swarm(SwarmEvent::ConnectionClosed { .. }))
        ));
        let failed = || "ConnectionClosed".to_string();
        let ended: Vec<_> = also.iter().map(ended).collect();
        assert_eq!(ended, [(ids[2], failed()), (ids[3], failed())]);
        assert_eq!(failed_over(&also[0]), Some(closed));
        assert_eq!(
            outbound.gate.waiting(&peer, CappedProtocol::BlocksByRoot),
            0
        );
        assert_eq!(outbound.gate.open(&peer, CappedProtocol::BlocksByRoot), 0);
    }

    /// A request about a stay (a probe, `Status`, `Goodbye`) whose stay ended
    /// while it waited is not sent when its turn comes: it ends as
    /// `ConnectionClosed`, as it would have had it gone out, and its place
    /// goes to the one behind it.
    #[tokio::test]
    async fn a_held_request_whose_stay_ended_is_not_sent() {
        let (mut swarm, mut outbound, peer) = gated();
        let gone = ConnectionId::new_unchecked(3);
        let probe = ReqRespProtocol::BeaconPing;
        let now = Instant::now();
        let mut take = |outbound: &mut OutboundRequests, only_over| {
            take(&mut swarm, outbound, peer, asked(probe, only_over, now))
        };
        let [first, _] = [(); 2].map(|()| take(&mut outbound, Some(vec![gone])));
        let stale = take(&mut outbound, Some(vec![gone]));
        let data = take(&mut outbound, None);

        let live = LiveConnections::default();
        let end = timed_out(peer, wire_id(&outbound, first));
        let (_, also) = outbound.route(&mut swarm, &live, end, now);
        let ended: Vec<_> = also.iter().map(ended).collect();
        assert_eq!(ended, [(stale, "ConnectionClosed".to_string())]);
        assert_eq!(failed_over(&also[0]), Some(gone));
        wire_id(&outbound, data);
        assert_eq!(outbound.gate.open(&peer, CappedProtocol::Ping), 2);
    }

    /// A request that waits longer than its protocol's response timeout is
    /// failed back as `Timeout`, the end it would have had on the wire, at
    /// the next check: never sent, naming no connection when it was about
    /// data, its stay's when it was about a stay. One still within its timeout
    /// stays where it is.
    #[tokio::test]
    async fn a_request_waiting_past_its_timeout_is_failed_back() {
        let (mut swarm, mut outbound, peer) = gated();
        let columns = ReqRespProtocol::DataColumnSidecarsByRoot;
        let probe = ReqRespProtocol::BeaconPing;
        let stay = ConnectionId::new_unchecked(4);
        let mut live = LiveConnections::default();
        live.opened(stay);
        let start = Instant::now();
        let timeout = request_timeout(columns);
        let mut take = |outbound: &mut OutboundRequests, protocol, only_over, at| {
            take(&mut swarm, outbound, peer, asked(protocol, only_over, at))
        };
        for _ in 0..2 {
            take(&mut outbound, columns, None, start);
            take(&mut outbound, probe, Some(vec![stay]), start);
        }
        let data = take(&mut outbound, columns, None, start);
        let handshake = take(&mut outbound, probe, Some(vec![stay]), start);
        let later = start + Duration::from_secs(1);
        let fresh = take(&mut outbound, columns, None, later);

        let just_before = start + timeout - Duration::from_millis(1);
        assert!(outbound.expire(&live, just_before).is_empty());

        let mut expired = outbound.expire(&live, start + timeout);
        expired.sort_by_key(|event| ended(event).0);
        let how: Vec<_> = expired.iter().map(ended).collect();
        let timed_out = || "Timeout".to_string();
        assert_eq!(how, [(data, timed_out()), (handshake, timed_out())]);
        let over: Vec<_> = expired.iter().map(failed_over).collect();
        assert_eq!(over, [None, Some(stay)]);
        assert!(
            outbound
                .sent
                .values()
                .all(|id| ![data, handshake].contains(id))
        );
        let waiting = |protocol| outbound.gate.waiting(&peer, protocol);
        assert_eq!(waiting(CappedProtocol::DataColumnsByRoot), 1);
        assert_eq!(waiting(CappedProtocol::Ping), 0);
        assert_eq!(
            outbound.gate.open(&peer, CappedProtocol::DataColumnsByRoot),
            2
        );

        assert!(
            outbound
                .expire(&live, later + timeout - Duration::from_millis(1))
                .is_empty()
        );
        let expired = outbound.expire(&live, later + timeout);
        assert_eq!(
            expired.iter().map(ended).collect::<Vec<_>>(),
            [(fresh, timed_out())]
        );
    }

    /// A request whose turn comes after its deadline is not sent but failed
    /// back as `Timeout`, and the place goes to the next one that is still
    /// within its own; one whose turn comes in time goes out.
    #[tokio::test]
    async fn a_request_whose_turn_comes_too_late_is_failed_back_not_sent() {
        let (mut swarm, mut outbound, peer) = gated();
        let blocks = ReqRespProtocol::BeaconBlocksByRoot;
        let live = LiveConnections::default();
        let start = Instant::now();
        let timeout = request_timeout(blocks);
        let mut take = |outbound: &mut OutboundRequests, at| {
            take(&mut swarm, outbound, peer, asked(blocks, None, at))
        };
        let [first, second] = [(); 2].map(|()| take(&mut outbound, start));
        let stale = take(&mut outbound, start);
        let in_time = take(&mut outbound, start + Duration::from_secs(5));
        let last = take(&mut outbound, start + Duration::from_secs(5));

        let turn = start + timeout;
        let end = timed_out(peer, wire_id(&outbound, first));
        let (_, also) = outbound.route(&mut swarm, &live, end, turn);
        let how: Vec<_> = also.iter().map(ended).collect();
        assert_eq!(how, [(stale, "Timeout".to_string())]);
        wire_id(&outbound, in_time);
        assert_eq!(
            outbound.gate.waiting(&peer, CappedProtocol::BlocksByRoot),
            1
        );

        let end = timed_out(peer, wire_id(&outbound, second));
        let (_, also) = outbound.route(&mut swarm, &live, end, turn);
        assert!(also.is_empty(), "the last is still within its timeout");
        wire_id(&outbound, last);
    }

    /// A request about a stay that waited too long names a connection the stay
    /// still holds, not one of its that closed meanwhile: the actor takes a
    /// failure over a closed connection for one of an earlier stay. The same
    /// at the periodic check and when its turn comes too late.
    #[tokio::test]
    async fn a_request_that_waited_too_long_names_a_connection_still_open() {
        let [closed, open] = [1, 2].map(ConnectionId::new_unchecked);
        let mut live = LiveConnections::default();
        live.opened(closed);
        live.opened(open);
        live.closed(&closed);
        let probe = ReqRespProtocol::BeaconPing;
        let start = Instant::now();
        let late = start + request_timeout(probe);

        for by_its_turn in [false, true] {
            let (mut swarm, mut outbound, peer) = gated();
            let [first, _, waiting] = [(); 3].map(|()| {
                let held = asked(probe, Some(vec![closed, open]), start);
                take(&mut swarm, &mut outbound, peer, held)
            });
            let failed = if by_its_turn {
                let end = timed_out(peer, wire_id(&outbound, first));
                outbound.route(&mut swarm, &live, end, late).1
            } else {
                outbound.expire(&live, late)
            };
            let how: Vec<_> = failed.iter().map(ended).collect();
            assert_eq!(how, [(waiting, "Timeout".to_string())]);
            assert_eq!(failed_over(&failed[0]), Some(open));
        }
    }

    /// A held request whose stay ended reads as `ConnectionClosed` when its
    /// turn comes even if it had also waited past its deadline by then.
    #[tokio::test]
    async fn a_late_turn_on_an_ended_stay_reads_as_a_closed_connection() {
        let (mut swarm, mut outbound, peer) = gated();
        let gone = ConnectionId::new_unchecked(3);
        let probe = ReqRespProtocol::BeaconPing;
        let start = Instant::now();
        let [first, _, stale] = [(); 3].map(|()| {
            let held = asked(probe, Some(vec![gone]), start);
            take(&mut swarm, &mut outbound, peer, held)
        });

        let live = LiveConnections::default();
        let end = timed_out(peer, wire_id(&outbound, first));
        let late = start + request_timeout(probe);
        let (_, also) = outbound.route(&mut swarm, &live, end, late);
        let how: Vec<_> = also.iter().map(ended).collect();
        assert_eq!(how, [(stale, "ConnectionClosed".to_string())]);
        assert_eq!(failed_over(&also[0]), Some(gone));
    }

    /// A request that finds the queue full is failed back at once as
    /// `Timeout`, under the id its caller has by then, naming a connection
    /// still open. It is neither sent nor held, the requests ahead of it stay
    /// as they were, and there is room again once one of them goes out.
    #[tokio::test]
    async fn a_request_past_a_full_queue_is_failed_back_at_once() {
        let (mut swarm, mut outbound, peer) = gated();
        let probe = ReqRespProtocol::BeaconPing;
        let capped = CappedProtocol::Ping;
        let [closed, open] = [1, 2].map(ConnectionId::new_unchecked);
        let mut live = LiveConnections::default();
        live.opened(open);
        let now = Instant::now();
        let ids: Vec<_> = (0..MAX_CONCURRENT_REQUESTS + MAX_WAITING_PER_LANE)
            .map(|_| take(&mut swarm, &mut outbound, peer, asked(probe, None, now)))
            .collect();

        let mut overflow = |outbound: &mut OutboundRequests| {
            let (request_id_tx, mut request_id) = tokio::sync::oneshot::channel();
            let command = SwarmCommand::SendRequest {
                peer,
                request: asked(probe, None, now).request,
                protocol: probe,
                only_over: Some(vec![closed, open]),
                request_id_tx: Some(request_id_tx),
            };
            let refused = execute(&mut swarm, outbound, &live, command);
            let request_id = request_id.try_recv().expect("its caller has the id");
            (request_id.id, refused)
        };
        for _ in 0..2 {
            let (id, refused) = overflow(&mut outbound);
            let refused = refused.expect("the queue is full");
            assert_eq!(ended(&refused), (id, "Timeout".to_string()));
            assert_eq!(failed_over(&refused), Some(open));
            assert!(!ids.contains(&id));
            assert!(outbound.sent.values().all(|sent| *sent != id));
            assert_eq!(outbound.sent.len(), MAX_CONCURRENT_REQUESTS);
            assert_eq!(outbound.gate.open(&peer, capped), MAX_CONCURRENT_REQUESTS);
            assert_eq!(outbound.gate.waiting(&peer, capped), MAX_WAITING_PER_LANE);
        }

        let end = timed_out(peer, wire_id(&outbound, ids[0]));
        let (_, also) = outbound.route(&mut swarm, &live, end, now);
        assert!(also.is_empty(), "the oldest waiting goes out");
        wire_id(&outbound, ids[MAX_CONCURRENT_REQUESTS]);
        let held = asked(probe, None, now);
        take(&mut swarm, &mut outbound, peer, held);
        assert_eq!(outbound.gate.waiting(&peer, capped), MAX_WAITING_PER_LANE);
    }

    /// The failure of a request lost with an earlier stay, reported once the
    /// peer has come back, frees no place of the new stay's: it is told to its
    /// caller, and what waits goes on waiting.
    #[tokio::test]
    async fn a_failure_from_before_a_reconnect_frees_no_place() {
        let (mut swarm, mut outbound, peer) = gated();
        let blocks = ReqRespProtocol::BeaconBlocksByRoot;
        let capped = CappedProtocol::BlocksByRoot;
        let live = LiveConnections::default();
        let now = Instant::now();
        let before =
            [(); 2].map(|()| take(&mut swarm, &mut outbound, peer, asked(blocks, None, now)));
        let lost = before.map(|id| wire_id(&outbound, id));
        let close = last_connection_closed(peer, ConnectionId::new_unchecked(7));
        let (_, also) = outbound.route(&mut swarm, &live, close, now);
        assert!(also.is_empty(), "nothing waited");

        let [first, second, waiting] =
            [(); 3].map(|()| take(&mut swarm, &mut outbound, peer, asked(blocks, None, now)));
        for (id, lost) in before.into_iter().zip(lost) {
            let end = timed_out(peer, lost);
            let (event, also) = outbound.route(&mut swarm, &live, end, now);
            let event = event.expect("its caller hears of it");
            assert_eq!(ended(&event).0, id);
            assert!(also.is_empty());
            assert_eq!(outbound.gate.open(&peer, capped), 2);
            assert_eq!(outbound.gate.waiting(&peer, capped), 1);
        }
        let mut on_the_wire: Vec<_> = outbound.sent.values().copied().collect();
        on_the_wire.sort();
        assert_eq!(on_the_wire, [first, second]);

        let end = timed_out(peer, wire_id(&outbound, first));
        outbound.route(&mut swarm, &live, end, now);
        wire_id(&outbound, waiting);
    }
}
