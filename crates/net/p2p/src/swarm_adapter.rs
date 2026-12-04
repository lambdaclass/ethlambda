use std::collections::HashMap;
use std::time::Duration;

use libp2p::{
    PeerId,
    futures::StreamExt,
    gossipsub::{FailedMessages, IdentTopic, TopicScoreParams},
    request_response,
    swarm::{SwarmEvent, dial_opts::DialOpts},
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
    /// in the pinned fork, so a variant added on a fork upgrade breaks the build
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
        let sent = self.cmd_tx.send(SwarmCommand::Publish {
            topic,
            data,
            pq_hook,
            cl,
        });
        if let Err(tokio::sync::mpsc::error::SendError(command)) = sent {
            debug!("Swarm adapter closed, cannot publish");
            // A definitive local failure: `publish` is never invoked.
            if let SwarmCommand::Publish { pq_hook, cl, .. } = command {
                if let Some(cl) = cl {
                    cl.finish(
                        None,
                        None,
                        ethlambda_telemetry::pq_events::cl::PublishResult::FailedLocally(
                            "shutdown",
                        ),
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
                        ethlambda_telemetry::pq_events::duty::proposal_failed_locally(
                            slot, "shutdown",
                        )
                    }
                    _ => {}
                }
            }
        }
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
    let mut pq_traffic_tick = tokio::time::interval(std::time::Duration::from_secs(1));
    pq_traffic_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut pq_traffic: Option<std::sync::Arc<ethlambda_telemetry::pq_events::traffic::Collector>> =
        None;
    let mut slow_peers = SlowPeers::default();
    let exit = loop {
        tokio::select! {
            event = swarm.next() => {
                let Some(event) = event else { break LoopExit::SwarmEnded };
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
                if let SwarmCommand::SetTrafficCollector(collector) = cmd {
                    pq_traffic = Some(collector);
                } else {
                    execute_command(&mut swarm, cmd);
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
                disconnect_graylisted_peers(&mut swarm);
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
            let res = swarm
                .behaviour_mut()
                .gossipsub
                .publish(topic, data)
                .inspect_err(|err| debug!(%err, "Swarm adapter: publish failed"));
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
        }
        SwarmCommand::SetTrafficCollector(_) => {}
        SwarmCommand::Subscribe(topic) => {
            let _ = swarm
                .behaviour_mut()
                .gossipsub
                .subscribe(&topic)
                .inspect_err(|err| warn!(%topic, %err, "Swarm adapter: subscribe failed"));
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
            // Upstream `send_request`, never the fork's own
            // `send_request_with_protocol`: each field already offers exactly
            // the one protocol `protocol` names, so pinning to it per call is
            // no longer needed. Which field is exhaustive on purpose; see
            // `ReqRespProtocol`'s doc comment.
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
            // (`ch.sender.send(rs)` in the pinned fork, untouched from
            // upstream); it reads no state of the `Behaviour` instance it is
            // called on, so any field answers identically. `lean_status` is
            // picked as a stable, arbitrary anchor rather than routing this by
            // protocol too.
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
