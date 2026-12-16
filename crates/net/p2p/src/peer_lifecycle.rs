//! How long a connected peer may go without proving it is there and on this
//! chain.
//!
//! A connection costs the remote nothing to hold, and until it says something
//! useful it holds one of this node's connection slots for free. Two clocks
//! bound that, both on either chain and whichever side dialed:
//!
//! ```text
//!  connected        25 s                                     Status deadline
//!  ├────────────────┤ closed unless a Status of this chain's has arrived
//!
//!  last answer              45 s      60 s      75 s      90 s   liveness
//!  ├────────────────────────┼─────────┼─────────┼─────────┤
//!                           probe     probe     probe     closed
//! ```
//!
//! Only a `Status` stops the first clock, and only an answer to a request this
//! node sent restarts the second. A second transport, `identify`, gossip and
//! the peer's own requests do neither: each of them is something a peer that
//! will never serve this node can go on doing.
//!
//! A probe is asked for at each of those times whatever became of the one
//! before, one still out or lost with its transport included, so a peer is
//! closed for silence only after three rounds that brought no answer.
//!
//! [`PeerLifecycles`] is the bookkeeping alone. It reads no clock and sends
//! nothing: the P2P actor hands it the time every [`SWEEP_INTERVAL`] and acts
//! on what [`PeerLifecycles::sweep`] returns, so there is no per-peer timer
//! that could outlive the connection it was set for.
//!
//! Everything recorded belongs to one *generation*: the span from a peer's
//! first connection to its last one closing. One of two transports closing
//! changes nothing, and a peer that comes back starts a generation of its own.
//! A report from a connection of an earlier generation is told apart by its
//! [`ConnectionId`] and ignored, and a disconnect names the connections of the
//! generation it was asked for ([`PeerLifecycles::connections_of`]), so one
//! that reaches the swarm late closes nothing of a later one.
//!
//! A close is counted once, when it begins ([`PeerLifecycles::close_to_count`]),
//! however often its disconnect is repeated and whichever way it ends. Once
//! begun it stands: its disconnect goes to the swarm the moment it begins, so
//! nothing the peer says afterwards, an answer or a `Status`, keeps it.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use ethlambda_types::beacon::primitives::Epoch;
use libp2p::PeerId;
use libp2p::swarm::ConnectionId;

use crate::ConnectionDirection;

/// How long after its first connection a peer may go without a `Status` this
/// node accepts.
pub(crate) const STATUS_DEADLINE: Duration = Duration::from_secs(25);

/// How long after its last answer a peer is first probed.
pub(crate) const FIRST_PROBE_AFTER: Duration = Duration::from_secs(45);

/// The gap between a probe and the next, and between the last one and the
/// close. The request layer gives a request 10 s to have its stream agreed on
/// and 10 s more to be answered, so a probe the peer stalls can still be out
/// when the next is due. That one is sent all the same.
pub(crate) const PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// Probes a peer may leave unanswered before it is closed.
pub(crate) const MAX_UNANSWERED_PROBES: u8 = 3;

/// How long a connection with no stream open stays up.
///
/// The backstop under the probes, which keep every live peer's connection
/// busier than this.
pub(crate) const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(120);

// A connection may only be called idle after its peer has been asked.
const _: () = assert!(IDLE_CONNECTION_TIMEOUT.as_secs() > FIRST_PROBE_AFTER.as_secs());

/// How often the actor runs [`PeerLifecycles::sweep`].
pub(crate) const SWEEP_INTERVAL: Duration = Duration::from_millis(250);

/// How long a peer being sent away gets to read the `Goodbye` it was sent.
/// With one [`SWEEP_INTERVAL`] on top it is gone well within a second.
pub(crate) const GOODBYE_GRACE: Duration = Duration::from_millis(500);

const _: () = assert!(GOODBYE_GRACE.as_millis() + SWEEP_INTERVAL.as_millis() < 1_000);

/// How long a disconnect may go without its connections being reported closed
/// before it is asked for again.
const DISCONNECT_RETRY: Duration = Duration::from_secs(1);

/// How long after this node crosses a fork boundary it asks its peers where they
/// stand.
///
/// Every peer is switching at that same moment, each on its own timer. Asked
/// right then, one that runs a second late would answer with the digest just
/// left behind, and be sent away for it.
pub(crate) const FORK_SETTLE: Duration = Duration::from_secs(4);

/// How long a `Status` asked for after a boundary may take before it is asked
/// for again. Past the 10 s the request layer waits for an answer, and
/// short enough that [`STATUS_DEADLINE`] holds two.
const RECHECK_RETRY: Duration = Duration::from_secs(11);

const _: () = assert!(2 * RECHECK_RETRY.as_secs() < STATUS_DEADLINE.as_secs());

/// Why a peer is being disconnected, as the metric's `reason` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseReason {
    /// No acceptable `Status` within [`STATUS_DEADLINE`].
    NoStatus,
    /// [`MAX_UNANSWERED_PROBES`] went unanswered.
    Unresponsive,
    /// Its `Status` is another network's, or cannot be this chain's.
    OtherNetwork,
}

impl CloseReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::NoStatus => "no_status",
            Self::Unresponsive => "unresponsive",
            Self::OtherNetwork => "other_network",
        }
    }
}

/// Something [`PeerLifecycles::sweep`] found due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Due {
    /// Ask the peer something it has to answer.
    Probe(PeerId),
    /// What the peer last said about its fork may no longer hold: ask for its
    /// `Status`.
    Recheck(PeerId),
    /// Close every connection to the peer.
    Disconnect(PeerId, CloseReason),
}

/// When a peer has to be asked for its `Status` outside the ordinary refresh.
#[derive(Debug, Clone, Copy)]
enum Recheck {
    /// Once the chain enters this epoch.
    AtEpoch(Epoch),
    /// From this moment on.
    After(Instant),
}

/// A peer on its way out.
#[derive(Debug, Clone, Copy)]
struct Closing {
    /// When to disconnect it (again).
    at: Instant,
    reason: CloseReason,
    /// Whether the close has been counted yet.
    counted: bool,
}

impl Closing {
    fn new(at: Instant, reason: CloseReason) -> Self {
        Self {
            at,
            reason,
            counted: false,
        }
    }

    /// Whether the peer has been judged for good: it is on another network, or
    /// gave no `Status` in time. A close for silence stands as well, but can
    /// still become one for another network, when a late answer shows it.
    fn is_final(&self) -> bool {
        self.reason != CloseReason::Unresponsive
    }
}

/// One stay of a peer: the span from its first connection to its last one
/// closing. Something that has to outlive a transport, but not the stay it was
/// earned in, is kept with the stay it belongs to and compared with the peer's
/// own later ([`PeerLifecycles::is_in_stay`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stay(u64);

/// Every connection of a peer, and what it has proved over them.
#[derive(Debug)]
struct Lifecycle {
    stay: Stay,
    connections: HashMap<ConnectionId, ConnectionDirection>,
    /// Whether it has given a `Status` this node accepts, on the fork the chain
    /// is on.
    has_status: bool,
    /// When it is closed for want of one.
    status_due: Instant,
    /// When the next probe is due, or the close once every probe is spent.
    next_step: Instant,
    /// Probes sent since the last answer.
    unanswered: u8,
    /// Set once the peer is on its way out.
    closing: Option<Closing>,
    recheck: Option<Recheck>,
}

impl Lifecycle {
    fn new(stay: Stay, now: Instant) -> Self {
        Self {
            stay,
            connections: HashMap::new(),
            has_status: false,
            status_due: now + STATUS_DEADLINE,
            next_step: now + FIRST_PROBE_AFTER,
            unanswered: 0,
            closing: None,
            recheck: None,
        }
    }

    /// What is due at `now`, liveness first and at most one thing.
    fn step(&mut self, peer: PeerId, now: Instant) -> Option<Due> {
        if self.closing.is_none() {
            let reason = if !self.has_status && now >= self.status_due {
                Some(CloseReason::NoStatus)
            } else if now >= self.next_step && self.unanswered >= MAX_UNANSWERED_PROBES {
                Some(CloseReason::Unresponsive)
            } else {
                None
            };
            self.closing = reason.map(|reason| Closing::new(now, reason));
        }
        if let Some(closing) = &mut self.closing {
            if now < closing.at {
                return None;
            }
            closing.at = now + DISCONNECT_RETRY;
            return Some(Due::Disconnect(peer, closing.reason));
        }
        if now < self.next_step {
            return None;
        }
        // On the schedule rather than a gap from now, so sweeps running late
        // do not stretch it; but a process that was not running for a while
        // starts its gaps from now, or it would close every peer on resuming
        // without having asked one of them.
        let scheduled = self.next_step + PROBE_INTERVAL;
        self.next_step = if scheduled > now {
            scheduled
        } else {
            now + PROBE_INTERVAL
        };
        // Counted here because it always goes out, beside the one before if
        // that is still unsettled.
        self.unanswered += 1;
        Some(Due::Probe(peer))
    }

    /// Whether the peer has to be asked for its `Status` at `now`.
    ///
    /// The one it gave before a boundary does not count after it, so a peer
    /// that gave one owes another, within [`STATUS_DEADLINE`] like its first.
    /// Asked again until it arrives: the first moments of a fork are when a
    /// single request is likeliest to be lost. One still owing its first keeps
    /// the deadline it has.
    fn recheck_is_due(&mut self, now: Instant, epoch: Option<Epoch>) -> bool {
        let has_come = self.recheck.is_some_and(|recheck| match recheck {
            Recheck::AtEpoch(boundary) => epoch.is_some_and(|epoch| epoch >= boundary),
            Recheck::After(moment) => now >= moment,
        });
        if !has_come || self.closing.is_some() {
            return false;
        }
        self.recheck = Some(Recheck::After(now + RECHECK_RETRY));
        if std::mem::replace(&mut self.has_status, false) {
            self.status_due = now + STATUS_DEADLINE;
        }
        true
    }
}

/// How many connections are open, by the side that opened them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct OpenConnections {
    pub(crate) inbound: usize,
    pub(crate) outbound: usize,
}

impl OpenConnections {
    pub(crate) fn total(self) -> usize {
        self.inbound + self.outbound
    }
}

/// See the module docs.
#[derive(Debug, Default)]
pub(crate) struct PeerLifecycles {
    peers: HashMap<PeerId, Lifecycle>,
    /// The stays begun so far, which numbers the next one.
    stays: u64,
}

impl PeerLifecycles {
    /// Note a connection to `peer`. Its first one starts a generation, and
    /// with it both clocks; a further one changes neither.
    pub(crate) fn connected(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        direction: ConnectionDirection,
        now: Instant,
    ) {
        let stays = &mut self.stays;
        self.peers
            .entry(peer)
            .or_insert_with(|| {
                *stays += 1;
                Lifecycle::new(Stay(*stays), now)
            })
            .connections
            .insert(connection, direction);
    }

    /// Note that `connection` closed. The peer's last one takes everything
    /// recorded for it along.
    pub(crate) fn disconnected(&mut self, peer: &PeerId, connection: &ConnectionId) {
        let Some(lifecycle) = self.peers.get_mut(peer) else {
            return;
        };
        if lifecycle.connections.remove(connection).is_none() {
            return;
        }
        if lifecycle.connections.is_empty() {
            self.peers.remove(peer);
        }
    }

    /// The connections `peer` holds now, for a disconnect to close: those and
    /// no others, so a disconnect that reaches the swarm after the peer came
    /// back leaves the connections it came back over alone.
    pub(crate) fn connections_of(&self, peer: &PeerId) -> Vec<ConnectionId> {
        self.peers
            .get(peer)
            .map(|lifecycle| lifecycle.connections.keys().copied().collect())
            .unwrap_or_default()
    }

    /// The live state of `peer`, if `connection` is one of its own now.
    fn current(&mut self, peer: &PeerId, connection: &ConnectionId) -> Option<&mut Lifecycle> {
        self.peers
            .get_mut(peer)
            .filter(|lifecycle| lifecycle.connections.contains_key(connection))
    }

    /// Whether `connection` is one `peer` holds now, rather than one of a
    /// generation that has ended.
    pub(crate) fn is_current(&self, peer: &PeerId, connection: &ConnectionId) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|lifecycle| lifecycle.connections.contains_key(connection))
    }

    /// The stay `connection` belongs to, if it is one `peer` holds now.
    pub(crate) fn stay_of(&self, peer: &PeerId, connection: &ConnectionId) -> Option<Stay> {
        self.peers
            .get(peer)
            .filter(|lifecycle| lifecycle.connections.contains_key(connection))
            .map(|lifecycle| lifecycle.stay)
    }

    /// Whether `peer` is still in `stay`: one of its transports may have
    /// closed since, but not all of them.
    pub(crate) fn is_in_stay(&self, peer: &PeerId, stay: Stay) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|lifecycle| lifecycle.stay == stay)
    }

    /// Note a `Status` from `peer` at `now` that this node would accept, its
    /// request or its answer. Returns whether it counts: not over a connection
    /// of an earlier generation, not from a peer on its way out for any
    /// reason, and not one owed and arriving past its deadline, which the close
    /// it is owed by stands for however soon the sweep gets to it.
    pub(crate) fn status_accepted(
        &mut self,
        peer: &PeerId,
        connection: &ConnectionId,
        now: Instant,
    ) -> bool {
        let Some(lifecycle) = self.current(peer, connection) else {
            return false;
        };
        let late = !lifecycle.has_status && now > lifecycle.status_due;
        if late || lifecycle.closing.is_some() {
            return false;
        }
        lifecycle.has_status = true;
        // What was to be asked has been answered. A boundary still ahead is
        // another question.
        if matches!(lifecycle.recheck, Some(Recheck::After(_))) {
            lifecycle.recheck = None;
        }
        true
    }

    /// Note that `peer` answered a request of this node's. One on its way out
    /// stays on its way out, whatever it was closed for: the disconnect went
    /// to the swarm when the close began, and an answer cannot call it back.
    pub(crate) fn answered(&mut self, peer: &PeerId, connection: &ConnectionId, now: Instant) {
        if let Some(lifecycle) = self.current(peer, connection) {
            if lifecycle.closing.is_some() {
                return;
            }
            lifecycle.unanswered = 0;
            lifecycle.next_step = now + FIRST_PROBE_AFTER;
        }
    }

    /// Start sending `peer` away for good. Returns whether it is only now:
    /// what goes with it, the `Goodbye` above all, goes once per generation. A
    /// peer being closed for silence is sent away all the same, and told why;
    /// its close has been counted already, and is not counted again.
    pub(crate) fn begin_close(&mut self, peer: &PeerId, now: Instant) -> bool {
        let Some(lifecycle) = self.peers.get_mut(peer) else {
            return false;
        };
        match &mut lifecycle.closing {
            Some(closing) if closing.is_final() => false,
            Some(closing) => {
                closing.reason = CloseReason::OtherNetwork;
                true
            }
            None => {
                let closing = Closing::new(now + GOODBYE_GRACE, CloseReason::OtherNetwork);
                lifecycle.closing = Some(closing);
                true
            }
        }
    }

    /// Why `peer` is being closed, the first time this is asked for the close
    /// under way: a close is counted once, however often its disconnect is
    /// repeated and whichever way it ends. `None` for a peer not being closed,
    /// or one whose close was counted already.
    pub(crate) fn close_to_count(&mut self, peer: &PeerId) -> Option<CloseReason> {
        let closing = self.peers.get_mut(peer)?.closing.as_mut()?;
        (!std::mem::replace(&mut closing.counted, true)).then_some(closing.reason)
    }

    /// Whether `peer` is being sent away and `connection` is one of its own
    /// now, so that the end of a `Goodbye` on it ends the wait.
    pub(crate) fn is_closing_on(&mut self, peer: &PeerId, connection: &ConnectionId) -> bool {
        self.current(peer, connection)
            .is_some_and(|lifecycle| lifecycle.closing.is_some())
    }

    /// Whether `peer` is being sent away for good: anything it says from now
    /// on is beside the point.
    pub(crate) fn is_sent_away(&self, peer: &PeerId) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|lifecycle| lifecycle.closing.is_some_and(|closing| closing.is_final()))
    }

    /// Whether `peer` is on its way out, for whatever reason: nothing is to be
    /// asked of it, and nothing it holds is to be counted on.
    pub(crate) fn is_closing(&self, peer: &PeerId) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|lifecycle| lifecycle.closing.is_some())
    }

    /// Have `peer` asked for its `Status` once the chain enters `epoch`: its
    /// record disagreed with this node about the next fork, and that is the
    /// earlier of the two boundaries.
    pub(crate) fn recheck_at(&mut self, peer: &PeerId, epoch: Epoch) {
        if let Some(lifecycle) = self.peers.get_mut(peer) {
            lifecycle.recheck = Some(Recheck::AtEpoch(epoch));
        }
    }

    /// Have `peer` asked for its `Status` again at the first sweep after `now`:
    /// the one it gave settled nothing.
    pub(crate) fn recheck_soon(&mut self, peer: &PeerId, now: Instant) {
        if let Some(lifecycle) = self.peers.get_mut(peer) {
            lifecycle.recheck = Some(Recheck::After(now));
        }
    }

    /// Whether `peer` owes the `Status` that keeps it here and may still give
    /// it.
    pub(crate) fn owes_status(&self, peer: &PeerId) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|lifecycle| !lifecycle.has_status && lifecycle.closing.is_none())
    }

    /// Have every peer asked for its `Status` [`FORK_SETTLE`] after `now`, when
    /// this node crossed a fork boundary: what each last said was about the
    /// other side of it.
    ///
    /// Nothing noted by [`Self::recheck_at`] is lost by it. The boundary there
    /// is the earlier of two, one of them this node's next, so it has come.
    pub(crate) fn recheck_everyone(&mut self, now: Instant) {
        for lifecycle in self.peers.values_mut() {
            lifecycle.recheck = Some(Recheck::After(now + FORK_SETTLE));
        }
    }

    /// What is due at `now`, with the chain in `epoch` (`None` on lean).
    ///
    /// A disconnect is returned again every [`DISCONNECT_RETRY`] until the
    /// connections are reported closed, so one that did not take is repeated.
    pub(crate) fn sweep(&mut self, now: Instant, epoch: Option<Epoch>) -> Vec<Due> {
        let mut due = Vec::new();
        for (peer, lifecycle) in &mut self.peers {
            due.extend(lifecycle.step(*peer, now));
            if lifecycle.recheck_is_due(now, epoch) {
                due.push(Due::Recheck(*peer));
            }
        }
        due
    }

    /// Every connection open now, counted one by one: a peer reached over both
    /// transports holds two, and one that dialed this node and was dialed back
    /// holds one of each.
    pub(crate) fn open_connections(&self) -> OpenConnections {
        let mut open = OpenConnections::default();
        for direction in self
            .peers
            .values()
            .flat_map(|lifecycle| lifecycle.connections.values())
        {
            match direction {
                ConnectionDirection::Inbound => open.inbound += 1,
                ConnectionDirection::Outbound => open.outbound += 1,
            }
        }
        open
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ConnectionDirection::{Inbound, Outbound};

    fn connection(id: usize) -> ConnectionId {
        ConnectionId::new_unchecked(id)
    }

    /// A clock to read offsets from its start off.
    struct Clock(Instant);

    impl Clock {
        fn start() -> Self {
            Self(Instant::now())
        }

        fn at(&self, seconds: f64) -> Instant {
            self.0 + Duration::from_secs_f64(seconds)
        }
    }

    /// A peer on connection 1 whose `Status` has been accepted, connected at
    /// the clock's start.
    fn with_status(clock: &Clock) -> (PeerLifecycles, PeerId) {
        let peer = PeerId::random();
        let mut lifecycles = PeerLifecycles::default();
        lifecycles.connected(peer, connection(1), Inbound, clock.at(0.0));
        assert!(lifecycles.status_accepted(&peer, &connection(1), clock.at(0.0)));
        (lifecycles, peer)
    }

    /// Everything [`PeerLifecycles::sweep`] finds up to `until`, sweeping as
    /// often as the actor does, with when it found it. Nothing reports back on
    /// any probe.
    fn sweep_until(
        lifecycles: &mut PeerLifecycles,
        clock: &Clock,
        from: f64,
        until: f64,
    ) -> Vec<(f64, Due)> {
        let mut found = Vec::new();
        let mut now = from;
        while now <= until {
            for due in lifecycles.sweep(clock.at(now), None) {
                found.push((now, due));
                if let Due::Disconnect(peer, _) = due {
                    lifecycles.disconnected(&peer, &connection(1));
                }
            }
            now += SWEEP_INTERVAL.as_secs_f64();
        }
        found
    }

    /// Nothing but a `Status` moves the deadline: not the side that dialed, a
    /// second transport, nor an answer to something else.
    #[test]
    fn a_peer_with_no_status_is_closed_at_the_deadline_whatever_else_it_does() {
        let clock = Clock::start();
        for direction in [Inbound, Outbound] {
            let peer = PeerId::random();
            let mut lifecycles = PeerLifecycles::default();
            lifecycles.connected(peer, connection(1), direction, clock.at(0.0));
            lifecycles.connected(peer, connection(2), direction, clock.at(20.0));
            lifecycles.answered(&peer, &connection(2), clock.at(24.0));

            assert_eq!(lifecycles.sweep(clock.at(24.9), None), vec![]);
            assert_eq!(
                lifecycles.sweep(clock.at(25.0), None),
                vec![Due::Disconnect(peer, CloseReason::NoStatus)]
            );
        }
        let (mut lifecycles, _) = with_status(&clock);
        assert_eq!(lifecycles.sweep(clock.at(25.0), None), vec![]);
    }

    /// Three probes go out, one at each of 45, 60 and 75 s, whatever became of
    /// the one before, and the close comes at 90 s. Nothing has to report a
    /// probe failed for the next to go out.
    #[test]
    fn a_silent_peer_is_probed_three_times_and_closed_at_90_s() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = with_status(&clock);
        assert_eq!(
            sweep_until(&mut lifecycles, &clock, 0.0, 200.0),
            vec![
                (45.0, Due::Probe(peer)),
                (60.0, Due::Probe(peer)),
                (75.0, Due::Probe(peer)),
                (90.0, Due::Disconnect(peer, CloseReason::Unresponsive)),
            ]
        );
    }

    #[test]
    fn an_answer_just_before_the_close_starts_the_wait_over() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = with_status(&clock);
        let found = sweep_until(&mut lifecycles, &clock, 0.0, 89.25);
        assert_eq!(found.len(), 3);

        lifecycles.answered(&peer, &connection(1), clock.at(89.5));
        assert_eq!(
            sweep_until(&mut lifecycles, &clock, 89.5, 250.0),
            vec![
                (134.5, Due::Probe(peer)),
                (149.5, Due::Probe(peer)),
                (164.5, Due::Probe(peer)),
                (179.5, Due::Disconnect(peer, CloseReason::Unresponsive)),
            ]
        );
    }

    #[test]
    fn a_quiet_peer_that_answers_its_probes_stays() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = with_status(&clock);
        let mut now = 0.0;
        let mut probes = 0;
        while now <= 600.0 {
            for due in lifecycles.sweep(clock.at(now), None) {
                assert_eq!(due, Due::Probe(peer), "at {now} s");
                probes += 1;
                lifecycles.answered(&peer, &connection(1), clock.at(now + 0.1));
            }
            now += SWEEP_INTERVAL.as_secs_f64();
        }
        // One every 45 s or so, not three.
        assert_eq!(probes, 13);
    }

    /// A host suspended for an hour comes back to peers it has not asked
    /// anything for that long. None is closed for it: each gets every probe.
    #[test]
    fn time_the_process_was_not_running_closes_nobody_unasked() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = with_status(&clock);
        assert_eq!(
            sweep_until(&mut lifecycles, &clock, 3_600.0, 3_700.0),
            vec![
                (3_600.0, Due::Probe(peer)),
                (3_615.0, Due::Probe(peer)),
                (3_630.0, Due::Probe(peer)),
                (3_645.0, Due::Disconnect(peer, CloseReason::Unresponsive)),
            ]
        );
    }

    /// One transport closing keeps the generation and its clocks; the last one
    /// ends it, and nothing from before reaches the peer that comes back.
    #[test]
    fn a_reconnected_peer_starts_fresh_and_hears_nothing_from_before() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = with_status(&clock);
        lifecycles.connected(peer, connection(2), Outbound, clock.at(1.0));
        lifecycles.disconnected(&peer, &connection(1));
        assert_eq!(
            lifecycles.sweep(clock.at(46.0), None),
            vec![Due::Probe(peer)],
            "still the same generation: it has its Status, and its first probe is due"
        );

        assert!(lifecycles.begin_close(&peer, clock.at(47.0)));
        lifecycles.disconnected(&peer, &connection(2));
        lifecycles.connected(peer, connection(3), Inbound, clock.at(48.0));
        // Late reports over the closed connection.
        assert!(!lifecycles.status_accepted(&peer, &connection(2), clock.at(48.0)));
        lifecycles.answered(&peer, &connection(2), clock.at(48.0));
        assert_eq!(lifecycles.connections_of(&peer), [connection(3)]);
        assert!(!lifecycles.is_closing_on(&peer, &connection(2)));
        assert!(!lifecycles.is_closing_on(&peer, &connection(3)));

        assert_eq!(lifecycles.sweep(clock.at(72.9), None), vec![]);
        assert_eq!(
            lifecycles.sweep(clock.at(73.0), None),
            vec![Due::Disconnect(peer, CloseReason::NoStatus)],
            "its deadline runs from its own first connection"
        );
    }

    #[test]
    fn a_peer_is_sent_away_once_and_is_gone_within_a_second() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = with_status(&clock);
        assert!(lifecycles.begin_close(&peer, clock.at(5.0)));
        assert!(!lifecycles.begin_close(&peer, clock.at(5.2)));
        assert!(lifecycles.is_closing_on(&peer, &connection(1)));

        // Answering keeps nobody here that is on the way out, and neither does
        // a repeated request to leave push the end back.
        lifecycles.answered(&peer, &connection(1), clock.at(5.3));
        let found = sweep_until(&mut lifecycles, &clock, 5.0, 60.0);
        let [(at, due)] = found[..] else {
            panic!("one disconnect and nothing else: {found:?}");
        };
        assert_eq!(due, Due::Disconnect(peer, CloseReason::OtherNetwork));
        assert!(at <= 6.0, "closed at {at} s");
    }

    #[test]
    fn a_fork_recheck_waits_for_its_epoch_and_for_an_answer() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = with_status(&clock);
        let recheck = vec![Due::Recheck(peer)];
        lifecycles.recheck_at(&peer, 100);
        // An ordinary Status says nothing about a boundary still ahead.
        assert!(lifecycles.status_accepted(&peer, &connection(1), clock.at(0.5)));
        assert_eq!(lifecycles.sweep(clock.at(1.0), Some(99)), vec![]);
        assert_eq!(lifecycles.sweep(clock.at(2.0), Some(100)), recheck);
        assert_eq!(lifecycles.sweep(clock.at(2.25), Some(101)), vec![]);
        assert!(lifecycles.status_accepted(&peer, &connection(1), clock.at(2.5)));
        assert_eq!(lifecycles.sweep(clock.at(30.0), Some(101)), vec![]);

        // Crossing a boundary asks everyone, once they have had time to cross
        // it too. The Status from before it counts no more: asked again and
        // silent, the peer is closed though it was accepted once, and answers
        // its probes.
        lifecycles.recheck_everyone(clock.at(30.0));
        assert_eq!(lifecycles.sweep(clock.at(33.9), Some(101)), vec![]);
        assert_eq!(lifecycles.sweep(clock.at(34.0), Some(101)), recheck);
        assert_eq!(lifecycles.sweep(clock.at(44.9), Some(101)), vec![]);
        lifecycles.answered(&peer, &connection(1), clock.at(44.9));
        assert_eq!(lifecycles.sweep(clock.at(45.0), Some(101)), recheck);
        assert_eq!(lifecycles.sweep(clock.at(56.0), Some(101)), recheck);
        assert_eq!(
            lifecycles.sweep(clock.at(59.0), Some(101)),
            vec![Due::Disconnect(peer, CloseReason::NoStatus)]
        );
        // On its way out, it is asked nothing more.
        lifecycles.recheck_soon(&peer, clock.at(59.0));
        assert_eq!(lifecycles.sweep(clock.at(59.25), Some(101)), vec![]);
    }

    /// A peer still owing its first `Status` does not get a second deadline for
    /// it out of being asked again.
    #[test]
    fn being_asked_again_does_not_move_the_first_deadline() {
        let clock = Clock::start();
        let peer = PeerId::random();
        let mut lifecycles = PeerLifecycles::default();
        lifecycles.connected(peer, connection(1), Inbound, clock.at(0.0));
        lifecycles.recheck_soon(&peer, clock.at(20.0));
        assert_eq!(
            lifecycles.sweep(clock.at(20.0), None),
            vec![Due::Recheck(peer)]
        );
        assert_eq!(
            lifecycles.sweep(clock.at(25.0), None),
            vec![Due::Disconnect(peer, CloseReason::NoStatus)]
        );
    }

    /// A probe that went out over a transport that then closed is not waited
    /// for: the next one goes out over the transport left, and an answer to it
    /// keeps the peer.
    #[test]
    fn a_probe_lost_with_its_transport_is_sent_again_over_the_other() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = with_status(&clock);
        lifecycles.connected(peer, connection(2), Outbound, clock.at(1.0));
        assert_eq!(
            lifecycles.sweep(clock.at(45.0), None),
            vec![Due::Probe(peer)]
        );
        // The probe was out over connection 1, which closes; whatever is
        // reported of it comes over a connection the peer no longer holds.
        lifecycles.disconnected(&peer, &connection(1));
        assert_eq!(
            lifecycles.sweep(clock.at(60.0), None),
            vec![Due::Probe(peer)]
        );
        lifecycles.answered(&peer, &connection(2), clock.at(61.0));
        assert_eq!(lifecycles.sweep(clock.at(90.0), None), vec![]);
        assert_eq!(
            lifecycles.sweep(clock.at(106.0), None),
            vec![Due::Probe(peer)]
        );
    }

    /// A peer whose three probes went out unanswered, closed at 90 s.
    fn closed_for_silence(clock: &Clock) -> (PeerLifecycles, PeerId) {
        let (mut lifecycles, peer) = with_status(clock);
        for seconds in [45.0, 60.0, 75.0] {
            assert_eq!(
                lifecycles.sweep(clock.at(seconds), None),
                vec![Due::Probe(peer)]
            );
        }
        let unresponsive = Due::Disconnect(peer, CloseReason::Unresponsive);
        assert_eq!(lifecycles.sweep(clock.at(90.0), None), vec![unresponsive]);
        (lifecycles, peer)
    }

    /// A close stands once it has begun, whatever it is for: its disconnect
    /// went to the swarm with it, so an answer arriving before the connections
    /// are gone keeps nobody, and the disconnect is asked for again until they
    /// are.
    #[test]
    fn a_close_once_begun_is_not_taken_back() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = closed_for_silence(&clock);
        lifecycles.answered(&peer, &connection(1), clock.at(90.1));
        assert!(lifecycles.is_closing(&peer));
        assert_eq!(lifecycles.sweep(clock.at(90.5), None), vec![]);
        let unresponsive = Due::Disconnect(peer, CloseReason::Unresponsive);
        assert_eq!(lifecycles.sweep(clock.at(91.0), None), vec![unresponsive]);

        // Sent away for its network, it is not kept by answering.
        let (mut lifecycles, peer) = with_status(&clock);
        assert!(lifecycles.begin_close(&peer, clock.at(140.0)));
        lifecycles.answered(&peer, &connection(1), clock.at(140.1));
        assert!(lifecycles.is_closing(&peer));
        let other = Due::Disconnect(peer, CloseReason::OtherNetwork);
        assert_eq!(lifecycles.sweep(clock.at(140.5), None), vec![other]);

        // Nor is one whose Status came too late.
        let late = PeerId::random();
        let mut lifecycles = PeerLifecycles::default();
        lifecycles.connected(late, connection(7), Inbound, clock.at(0.0));
        let no_status = Due::Disconnect(late, CloseReason::NoStatus);
        assert_eq!(lifecycles.sweep(clock.at(25.0), None), vec![no_status]);
        lifecycles.answered(&late, &connection(7), clock.at(25.1));
        assert!(lifecycles.is_closing(&late));
    }

    /// No `Status`, request or answer, is taken from a peer closed for
    /// silence: it would bring back the head and the subnets its close is
    /// about to drop.
    #[test]
    fn no_status_is_taken_from_a_peer_closed_for_silence() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = closed_for_silence(&clock);
        assert!(!lifecycles.status_accepted(&peer, &connection(1), clock.at(90.1)));
        assert!(lifecycles.is_closing(&peer));
    }

    /// A peer closed for silence whose answer then shows it is on another
    /// network, as a `Status` answer can, is told why and sent away, and is
    /// still one close. The answer is noted first, as the handler notes every
    /// answer before reading what is in it.
    #[test]
    fn a_foreign_answer_to_a_peer_closed_for_silence_is_one_close() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = closed_for_silence(&clock);
        assert_eq!(
            lifecycles.close_to_count(&peer),
            Some(CloseReason::Unresponsive)
        );
        lifecycles.answered(&peer, &connection(1), clock.at(90.1));
        assert!(lifecycles.begin_close(&peer, clock.at(90.1)), "told why");
        assert_eq!(lifecycles.close_to_count(&peer), None, "counted already");
        assert!(lifecycles.is_sent_away(&peer));
        assert!(!lifecycles.begin_close(&peer, clock.at(90.2)), "told once");
    }

    /// A stay outlives one of its transports and ends with the last; a peer
    /// that comes back is in another.
    #[test]
    fn a_stay_outlives_one_transport_and_not_the_last() {
        let clock = Clock::start();
        let peer = PeerId::random();
        let mut lifecycles = PeerLifecycles::default();
        lifecycles.connected(peer, connection(1), Inbound, clock.at(0.0));
        lifecycles.connected(peer, connection(2), Outbound, clock.at(1.0));
        let stay = lifecycles.stay_of(&peer, &connection(1)).expect("held");
        assert_eq!(lifecycles.stay_of(&peer, &connection(2)), Some(stay));

        lifecycles.disconnected(&peer, &connection(1));
        assert_eq!(lifecycles.stay_of(&peer, &connection(1)), None);
        assert!(lifecycles.is_in_stay(&peer, stay));
        lifecycles.disconnected(&peer, &connection(2));
        assert!(!lifecycles.is_in_stay(&peer, stay));
        lifecycles.connected(peer, connection(3), Inbound, clock.at(2.0));
        assert!(!lifecycles.is_in_stay(&peer, stay));
        assert_ne!(lifecycles.stay_of(&peer, &connection(3)), Some(stay));
    }

    /// A `Status` owed and arriving past its deadline is turned away though the
    /// sweep has not closed the peer yet, and so is any from a peer being sent
    /// away for good.
    #[test]
    fn a_status_past_its_deadline_or_from_a_peer_sent_away_is_not_taken() {
        let clock = Clock::start();
        let peer = PeerId::random();
        let mut lifecycles = PeerLifecycles::default();
        lifecycles.connected(peer, connection(1), Inbound, clock.at(0.0));
        assert!(!lifecycles.status_accepted(&peer, &connection(1), clock.at(25.1)));
        assert_eq!(
            lifecycles.sweep(clock.at(25.25), None),
            vec![Due::Disconnect(peer, CloseReason::NoStatus)]
        );

        let (mut lifecycles, peer) = with_status(&clock);
        assert!(lifecycles.begin_close(&peer, clock.at(1.0)));
        assert!(!lifecycles.status_accepted(&peer, &connection(1), clock.at(1.1)));

        // On time, it counts, right up to the deadline.
        let peer = PeerId::random();
        let mut lifecycles = PeerLifecycles::default();
        lifecycles.connected(peer, connection(2), Inbound, clock.at(0.0));
        assert!(lifecycles.status_accepted(&peer, &connection(2), clock.at(25.0)));
        assert_eq!(lifecycles.sweep(clock.at(25.0), None), vec![]);
    }

    /// Each close is counted once, when it begins: not again for each
    /// disconnect repeated, nor for the end of its `Goodbye`, nor for a close
    /// for silence turning into a send-off. A peer that comes back and is
    /// closed again is a close of its own.
    #[test]
    fn a_close_is_counted_once_however_it_ends() {
        let clock = Clock::start();
        let (mut lifecycles, peer) = with_status(&clock);
        assert_eq!(lifecycles.close_to_count(&peer), None, "not closing");
        assert!(lifecycles.begin_close(&peer, clock.at(1.0)));
        assert_eq!(
            lifecycles.close_to_count(&peer),
            Some(CloseReason::OtherNetwork)
        );
        let other = Due::Disconnect(peer, CloseReason::OtherNetwork);
        assert_eq!(lifecycles.sweep(clock.at(1.5), None), vec![other]);
        assert_eq!(lifecycles.close_to_count(&peer), None);
        assert_eq!(lifecycles.sweep(clock.at(2.5), None), vec![other]);
        assert_eq!(lifecycles.close_to_count(&peer), None);

        let peer = PeerId::random();
        let mut lifecycles = PeerLifecycles::default();
        lifecycles.connected(peer, connection(2), Inbound, clock.at(0.0));
        let no_status = Due::Disconnect(peer, CloseReason::NoStatus);
        assert_eq!(lifecycles.sweep(clock.at(25.0), None), vec![no_status]);
        assert_eq!(
            lifecycles.close_to_count(&peer),
            Some(CloseReason::NoStatus)
        );
        assert_eq!(lifecycles.sweep(clock.at(26.0), None), vec![no_status]);
        assert_eq!(lifecycles.close_to_count(&peer), None);
        lifecycles.disconnected(&peer, &connection(2));
        lifecycles.connected(peer, connection(3), Inbound, clock.at(30.0));
        assert_eq!(lifecycles.close_to_count(&peer), None);
        assert_eq!(
            lifecycles.sweep(clock.at(55.0), None),
            vec![Due::Disconnect(peer, CloseReason::NoStatus)]
        );
        assert_eq!(
            lifecycles.close_to_count(&peer),
            Some(CloseReason::NoStatus)
        );

        // Silence first, then the reason it was silent: one close.
        let (mut lifecycles, peer) = closed_for_silence(&clock);
        assert_eq!(
            lifecycles.close_to_count(&peer),
            Some(CloseReason::Unresponsive)
        );
        assert!(lifecycles.begin_close(&peer, clock.at(90.1)));
        assert_eq!(lifecycles.close_to_count(&peer), None);
        lifecycles.answered(&peer, &connection(1), clock.at(90.2));
        assert!(
            lifecycles.is_closing(&peer),
            "sent away now, not just silent"
        );
    }

    /// Counted per connection as each opens and closes, not by the direction a
    /// peer first had.
    #[test]
    fn open_connections_follow_every_open_and_close() {
        let clock = Clock::start();
        let (both, out) = (PeerId::random(), PeerId::random());
        let mut lifecycles = PeerLifecycles::default();
        let open = |inbound, outbound| OpenConnections { inbound, outbound };
        lifecycles.connected(both, connection(1), Inbound, clock.at(0.0));
        lifecycles.connected(both, connection(2), Outbound, clock.at(0.0));
        lifecycles.connected(out, connection(3), Outbound, clock.at(0.0));
        assert_eq!(lifecycles.open_connections(), open(1, 2));

        lifecycles.disconnected(&both, &connection(2));
        assert_eq!(lifecycles.open_connections(), open(1, 1));
        lifecycles.disconnected(&both, &connection(1));
        lifecycles.disconnected(&out, &connection(3));
        assert_eq!(lifecycles.open_connections(), OpenConnections::default());
        assert!(lifecycles.peers.is_empty());
    }
}
