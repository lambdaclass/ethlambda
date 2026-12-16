//! Which connections the swarm admits beyond the plain counts: how the pending
//! outbound budget is split between the kinds of dial this node makes, and how
//! many connections one network prefix may hold.
//!
//! [`AdmissionLimits`] is a [`NetworkBehaviour`] like
//! `libp2p::connection_limits`, which sits in front of it and enforces the
//! totals. It sees every connection by [`ConnectionId`] from its first address
//! to its last event, which is what lets each one own exactly what it took:
//!
//! ```text
//!  pending inbound ──► established ──► closed
//!        │                  ▲             │
//!        └► ListenFailure   │             │   every arrow out of a state
//!  pending outbound ────────┘             │   gives back what that state held
//!        └► DialFailure                   ▼
//! ```
//!
//! A slot is taken when a state is entered and given back on the swarm event
//! that leaves it, never in between. A connection a later behaviour refuses
//! leaves through `ListenFailure` or `DialFailure` like any other failed one,
//! so it cannot leave a slot behind.

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::task::{Context, Poll, Waker};

use libp2p::core::transport::PortUse;
use libp2p::core::{ConnectedPoint, Endpoint};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::behaviour::{
    AddressChange, ConnectionClosed, ConnectionEstablished, DialFailure, ListenFailure,
};
use libp2p::swarm::{
    CloseConnection, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler,
    THandlerInEvent, THandlerOutEvent, ToSwarm, dummy,
};
use libp2p::{Multiaddr, PeerId};

use crate::ConnectionDirection;

/// Connections from one prefix still in their handshake, inbound.
pub(crate) const MAX_PENDING_INBOUND_PER_PREFIX: u32 = 4;
/// Dials to one prefix in flight.
pub(crate) const MAX_PENDING_OUTBOUND_PER_PREFIX: u32 = 2;
/// Distinct peers connected from one prefix.
pub(crate) const MAX_PEERS_PER_PREFIX: usize = 8;
/// Established inbound connections from one prefix.
pub(crate) const MAX_INBOUND_PER_PREFIX: u32 = 8;
/// Established outbound connections to one prefix.
pub(crate) const MAX_OUTBOUND_PER_PREFIX: u32 = 4;
/// Established connections of one prefix, both directions and both transports.
///
/// Under eight peers at two connections each: a prefix may fill its peers or
/// give some of them a second transport, not both.
pub(crate) const MAX_CONNECTIONS_PER_PREFIX: u32 = 12;

/// Lean connections still in their handshake, inbound.
const LEAN_MAX_PENDING_INBOUND: u32 = 32;
/// Lean connections established at once, whatever `--discovery.target-peers`
/// asks for.
const LEAN_MAX_CONNECTIONS: u32 = 512;
/// The share of lean's connections inbound demand may hold, as a percentage.
/// The rest stays reserved for the peers this node dials.
const LEAN_MAX_INBOUND_PERCENT: u32 = 90;
/// Lean connections one peer may hold: one over TCP, one over QUIC.
const LEAN_MAX_CONNECTIONS_PER_PEER: u32 = 2;

/// What a dial is for, which decides the share of the pending outbound budget
/// it draws from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DialClass {
    /// A peer the crawl happened to find.
    Ordinary,
    /// A peer on an attestation subnet or custodying a column this node is
    /// short of.
    Targeted,
    /// A configured bootnode.
    Bootnode,
}

impl DialClass {
    /// The `class` label of the denied-dial metric.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Targeted => "targeted",
            Self::Bootnode => "bootnode",
        }
    }
}

/// How the dials in flight are split between the classes.
///
/// A partition: no class can take another's slots. The crawl hands over far
/// more candidates than a node can dial, and almost all of them fail slowly, so
/// on one shared budget they would hold every slot and leave a bootnode redial,
/// or the one peer custodying a missing column, waiting behind them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DialBudget {
    pub(crate) ordinary: u32,
    pub(crate) targeted: u32,
    pub(crate) bootnode: u32,
}

impl DialBudget {
    pub(crate) const BEACON: Self = Self {
        ordinary: 160,
        targeted: 24,
        bootnode: 16,
    };
    pub(crate) const LEAN: Self = Self {
        ordinary: 48,
        targeted: 8,
        bootnode: 8,
    };

    /// Every dial the swarm may have in flight, which is the total
    /// `connection_limits` enforces.
    pub(crate) const fn total(self) -> u32 {
        self.ordinary + self.targeted + self.bootnode
    }

    fn share(self, class: DialClass) -> u32 {
        match class {
            DialClass::Ordinary => self.ordinary,
            DialClass::Targeted => self.targeted,
            DialClass::Bootnode => self.bootnode,
        }
    }
}

// The classes have to add up to the total the swarm enforces: less, and slots
// nobody can use; more, and one class can hold another's.
const _: () = assert!(
    DialBudget::BEACON.total() == crate::beacon::swarm::MAX_PENDING_OUTBOUND_CONNECTIONS,
    "the beacon dial classes partition the pending outbound limit"
);

/// Connections a lean node keeps established at once: `--discovery.target-peers`,
/// up to [`LEAN_MAX_CONNECTIONS`]. Zero holds none.
pub(crate) fn lean_max_connections(target_peers: usize) -> u32 {
    u32::try_from(target_peers)
        .unwrap_or(u32::MAX)
        .min(LEAN_MAX_CONNECTIONS)
}

/// How many of [`lean_max_connections`] inbound demand may hold: the share
/// rounded down, as beacon's is, so it is never more than that share. A node
/// allowed one connection keeps it for a peer it dials.
pub(crate) fn lean_max_inbound_connections(target_peers: usize) -> u32 {
    let ceiling = lean_max_connections(target_peers);
    ceiling * LEAN_MAX_INBOUND_PERCENT / 100
}

/// The lean swarm's connection totals.
///
/// Outbound connections have no limit of their own, only the total: what
/// inbound leaves free is a floor for them, not a ceiling. A lean network
/// peers from a static bootnode list that may name more nodes than the
/// reserve, and each of them has to be reachable.
pub(crate) fn lean_connection_limits(target_peers: usize) -> libp2p::connection_limits::Behaviour {
    let limits = libp2p::connection_limits::ConnectionLimits::default()
        .with_max_pending_incoming(Some(LEAN_MAX_PENDING_INBOUND))
        .with_max_pending_outgoing(Some(DialBudget::LEAN.total()))
        .with_max_established(Some(lean_max_connections(target_peers)))
        .with_max_established_incoming(Some(lean_max_inbound_connections(target_peers)))
        .with_max_established_per_peer(Some(LEAN_MAX_CONNECTIONS_PER_PEER));
    libp2p::connection_limits::Behaviour::new(limits)
}

/// The part of an address the per-prefix limits are counted on: what one
/// party is assumed to control whole.
///
/// An IPv4 host is one address. An IPv6 host is handed a /64 at least, so
/// counting its addresses one by one would let it stand for any number of
/// peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Prefix {
    V4(Ipv4Addr),
    /// The upper 64 bits.
    V6([u8; 8]),
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(ip) => write!(f, "{ip}/32"),
            Self::V6(upper) => {
                let mut octets = [0; 16];
                octets[..8].copy_from_slice(upper);
                write!(f, "{}/64", IpAddr::from(octets))
            }
        }
    }
}

/// The prefix `addr` counts against, or `None` for one that has no limit: a
/// loopback address, where every node of a local devnet lives, and an address
/// with no IP in it, which no transport this node listens on produces.
///
/// An IPv4-mapped IPv6 address is the IPv4 host it maps, so a peer reaching a
/// dual-stack listener is counted once whichever way its address is written.
pub(crate) fn limited_prefix(addr: &Multiaddr) -> Option<Prefix> {
    let ip = addr.iter().find_map(|part| match part {
        Protocol::Ip4(ip) => Some(IpAddr::V4(ip)),
        Protocol::Ip6(ip) => Some(IpAddr::V6(ip)),
        _ => None,
    })?;
    prefix_of(ip)
}

/// [`limited_prefix`] of an address already taken out of its multiaddr.
fn prefix_of(ip: IpAddr) -> Option<Prefix> {
    let ip = ip.to_canonical();
    if ip.is_loopback() {
        return None;
    }
    Some(match ip {
        IpAddr::V4(ip) => Prefix::V4(ip),
        IpAddr::V6(ip) => {
            let mut upper = [0; 8];
            upper.copy_from_slice(&ip.octets()[..8]);
            Prefix::V6(upper)
        }
    })
}

/// Why [`AdmissionLimits`] refused a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AdmissionDenied {
    #[error("every {} dial slot is in use", .0.as_str())]
    ClassBudget(DialClass),
    #[error("{0} already holds its share of connections")]
    Prefix(Prefix),
}

/// What one prefix holds. Dropped from the map once it holds nothing.
#[derive(Debug, Default, PartialEq, Eq)]
struct Occupancy {
    pending_inbound: u32,
    pending_outbound: u32,
    /// How many of `pending_outbound` are dials to a bootnode.
    pending_bootnode: u32,
    inbound: u32,
    outbound: u32,
    /// The connected peers, each with its connections from this prefix.
    peers: HashMap<PeerId, u32>,
}

impl Occupancy {
    fn connections(&self) -> u32 {
        self.inbound + self.outbound
    }

    /// Whether one more connection of `peer` in `direction` may be
    /// established.
    fn has_room_for(&self, peer: &PeerId, direction: ConnectionDirection) -> bool {
        let directional = match direction {
            ConnectionDirection::Inbound => self.inbound < MAX_INBOUND_PER_PREFIX,
            ConnectionDirection::Outbound => self.outbound < MAX_OUTBOUND_PER_PREFIX,
        };
        directional
            && self.connections() < MAX_CONNECTIONS_PER_PREFIX
            && (self.peers.contains_key(peer) || self.peers.len() < MAX_PEERS_PER_PREFIX)
    }

    /// Whether it holds more established connections than a prefix may, which
    /// only a connection that moved here can cause.
    fn is_over_its_share(&self) -> bool {
        self.inbound > MAX_INBOUND_PER_PREFIX
            || self.outbound > MAX_OUTBOUND_PER_PREFIX
            || self.connections() > MAX_CONNECTIONS_PER_PREFIX
            || self.peers.len() > MAX_PEERS_PER_PREFIX
    }

    fn add(&mut self, peer: PeerId, direction: ConnectionDirection) {
        match direction {
            ConnectionDirection::Inbound => self.inbound += 1,
            ConnectionDirection::Outbound => self.outbound += 1,
        }
        *self.peers.entry(peer).or_default() += 1;
    }

    fn remove(&mut self, peer: &PeerId, direction: ConnectionDirection) {
        match direction {
            ConnectionDirection::Inbound => self.inbound = self.inbound.saturating_sub(1),
            ConnectionDirection::Outbound => self.outbound = self.outbound.saturating_sub(1),
        }
        if let Some(connections) = self.peers.get_mut(peer) {
            *connections = connections.saturating_sub(1);
            if *connections == 0 {
                self.peers.remove(peer);
            }
        }
    }
}

/// A dial in flight and what it holds.
#[derive(Debug)]
struct PendingDial {
    class: DialClass,
    /// The distinct prefixes among its addresses. libp2p tries them one after
    /// another within the one dial, so the dial holds a slot on each from
    /// start to finish.
    prefixes: Vec<Prefix>,
}

/// An established connection on a limited prefix.
#[derive(Debug)]
struct Held {
    peer: PeerId,
    direction: ConnectionDirection,
    prefix: Prefix,
}

/// See the module docs.
pub(crate) struct AdmissionLimits {
    budget: DialBudget,
    /// Where the configured bootnodes are. One of each prefix's dial places is
    /// theirs alone: anyone can publish records naming a bootnode's address,
    /// and dials to those, which fail slowly and go nowhere, would otherwise
    /// hold both places and keep this node from the bootnode.
    bootnode_prefixes: HashSet<Prefix>,
    /// The class of a dial the swarm is about to be handed; see
    /// [`Self::classify`].
    announced: HashMap<ConnectionId, DialClass>,
    dials: HashMap<ConnectionId, PendingDial>,
    handshakes: HashMap<ConnectionId, Prefix>,
    established: HashMap<ConnectionId, Held>,
    prefixes: HashMap<Prefix, Occupancy>,
    /// Connections that moved onto a prefix with no room for them.
    to_close: VecDeque<(PeerId, ConnectionId)>,
    waker: Option<Waker>,
}

impl AdmissionLimits {
    /// The limits of a node whose configured bootnodes are at `bootnodes`.
    pub(crate) fn new(budget: DialBudget, bootnodes: impl IntoIterator<Item = IpAddr>) -> Self {
        Self {
            budget,
            bootnode_prefixes: bootnodes.into_iter().filter_map(prefix_of).collect(),
            announced: HashMap::new(),
            dials: HashMap::new(),
            handshakes: HashMap::new(),
            established: HashMap::new(),
            prefixes: HashMap::new(),
            to_close: VecDeque::new(),
            waker: None,
        }
    }

    /// Say what the dial `connection_id` is for, before handing it to the
    /// swarm. A dial nobody classified, which is one a behaviour opened by
    /// itself, is ordinary.
    pub(crate) fn classify(&mut self, connection_id: ConnectionId, class: DialClass) {
        self.announced.insert(connection_id, class);
    }

    fn dials_in(&self, class: DialClass) -> u32 {
        self.dials
            .values()
            .filter(|dial| dial.class == class)
            .count() as u32
    }

    /// Whether `held`, what `prefix` holds, leaves no dial in flight to one of
    /// `class`: the prefix's places are all taken, or, on a bootnode's prefix,
    /// every place but the one kept for the bootnode is taken by others.
    fn pending_full(&self, prefix: &Prefix, held: &Occupancy, class: DialClass) -> bool {
        if held.pending_outbound >= MAX_PENDING_OUTBOUND_PER_PREFIX {
            return true;
        }
        let others = held.pending_outbound - held.pending_bootnode;
        class != DialClass::Bootnode
            && self.bootnode_prefixes.contains(prefix)
            && others >= MAX_PENDING_OUTBOUND_PER_PREFIX - 1
    }

    /// Apply `change` to `prefix`'s occupancy, and forget the prefix if that
    /// leaves it holding nothing.
    fn update(&mut self, prefix: Prefix, change: impl FnOnce(&mut Occupancy)) {
        let occupancy = self.prefixes.entry(prefix).or_default();
        change(occupancy);
        if *occupancy == Occupancy::default() {
            self.prefixes.remove(&prefix);
        }
    }

    fn end_dial(&mut self, connection_id: &ConnectionId) {
        self.announced.remove(connection_id);
        let Some(dial) = self.dials.remove(connection_id) else {
            return;
        };
        let bootnode = u32::from(dial.class == DialClass::Bootnode);
        for prefix in dial.prefixes {
            self.update(prefix, |held| {
                held.pending_outbound = held.pending_outbound.saturating_sub(1);
                held.pending_bootnode = held.pending_bootnode.saturating_sub(bootnode);
            });
        }
    }

    fn end_handshake(&mut self, connection_id: &ConnectionId) {
        if let Some(prefix) = self.handshakes.remove(connection_id) {
            self.update(prefix, |held| {
                held.pending_inbound = held.pending_inbound.saturating_sub(1);
            });
        }
    }

    fn establish(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        direction: ConnectionDirection,
        remote: &Multiaddr,
    ) {
        let Some(prefix) = limited_prefix(remote) else {
            return;
        };
        self.update(prefix, |held| held.add(peer, direction));
        let held = Held {
            peer,
            direction,
            prefix,
        };
        self.established.insert(connection_id, held);
    }

    fn close(&mut self, connection_id: &ConnectionId) {
        if let Some(held) = self.established.remove(connection_id) {
            self.update(held.prefix, |occupancy| {
                occupancy.remove(&held.peer, held.direction);
            });
        }
    }

    /// Whether `peer` may establish one more connection at `remote`.
    fn admit(
        &self,
        peer: &PeerId,
        direction: ConnectionDirection,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        let Some(prefix) = limited_prefix(remote) else {
            return Ok(());
        };
        let has_room = self
            .prefixes
            .get(&prefix)
            .is_none_or(|held| held.has_room_for(peer, direction));
        if has_room {
            Ok(())
        } else {
            Err(ConnectionDenied::new(AdmissionDenied::Prefix(prefix)))
        }
    }
}

impl NetworkBehaviour for AdmissionLimits {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        _local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        let Some(prefix) = limited_prefix(remote) else {
            return Ok(());
        };
        // A prefix at its established share too: the handshake could only end
        // in a refusal, so it is not started.
        let is_full = self.prefixes.get(&prefix).is_some_and(|held| {
            held.pending_inbound >= MAX_PENDING_INBOUND_PER_PREFIX
                || held.inbound >= MAX_INBOUND_PER_PREFIX
                || held.connections() >= MAX_CONNECTIONS_PER_PREFIX
        });
        if is_full {
            return Err(ConnectionDenied::new(AdmissionDenied::Prefix(prefix)));
        }
        self.update(prefix, |held| held.pending_inbound += 1);
        self.handshakes.insert(connection_id, prefix);
        Ok(())
    }

    fn handle_established_inbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        peer: PeerId,
        _local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.admit(&peer, ConnectionDirection::Inbound, remote)?;
        Ok(dummy::ConnectionHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        _peer: Option<PeerId>,
        addresses: &[Multiaddr],
        _role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        let class = self
            .announced
            .remove(&connection_id)
            .unwrap_or(DialClass::Ordinary);
        if self.dials_in(class) >= self.budget.share(class) {
            return Err(ConnectionDenied::new(AdmissionDenied::ClassBudget(class)));
        }
        let mut prefixes: Vec<Prefix> = Vec::new();
        for prefix in addresses.iter().filter_map(limited_prefix) {
            if !prefixes.contains(&prefix) {
                prefixes.push(prefix);
            }
        }
        // Counting the dials already out: each may become a connection, and
        // one this node would then refuse is one not worth opening.
        let full = prefixes.iter().find(|prefix| {
            self.prefixes.get(prefix).is_some_and(|held| {
                self.pending_full(prefix, held, class)
                    || held.outbound + held.pending_outbound >= MAX_OUTBOUND_PER_PREFIX
                    || held.connections() + held.pending_outbound >= MAX_CONNECTIONS_PER_PREFIX
            })
        });
        if let Some(prefix) = full {
            return Err(ConnectionDenied::new(AdmissionDenied::Prefix(*prefix)));
        }
        let bootnode = u32::from(class == DialClass::Bootnode);
        for prefix in &prefixes {
            self.update(*prefix, |held| {
                held.pending_outbound += 1;
                held.pending_bootnode += bootnode;
            });
        }
        self.dials
            .insert(connection_id, PendingDial { class, prefixes });
        Ok(Vec::new())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        _role: Endpoint,
        _port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.admit(&peer, ConnectionDirection::Outbound, addr)?;
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            }) => {
                let remote = endpoint.get_remote_address();
                match endpoint {
                    ConnectedPoint::Listener { .. } => self.end_handshake(&connection_id),
                    ConnectedPoint::Dialer { .. } => self.end_dial(&connection_id),
                }
                let direction = ConnectionDirection::from(endpoint);
                self.establish(connection_id, peer_id, direction, remote);
            }
            FromSwarm::ConnectionClosed(ConnectionClosed { connection_id, .. }) => {
                self.close(&connection_id);
            }
            FromSwarm::DialFailure(DialFailure { connection_id, .. }) => {
                self.end_dial(&connection_id);
            }
            FromSwarm::ListenFailure(ListenFailure { connection_id, .. }) => {
                self.end_handshake(&connection_id);
            }
            // A connection that moved counts where it is now. Moving is the
            // remote's doing and nothing asked whether there was room, so one
            // that takes its new prefix over its share is closed.
            FromSwarm::AddressChange(AddressChange {
                peer_id,
                connection_id,
                new,
                ..
            }) => {
                self.close(&connection_id);
                let direction = ConnectionDirection::from(new);
                self.establish(connection_id, peer_id, direction, new.get_remote_address());
                let over = self
                    .established
                    .get(&connection_id)
                    .and_then(|held| self.prefixes.get(&held.prefix))
                    .is_some_and(Occupancy::is_over_its_share);
                if over {
                    self.to_close.push_back((peer_id, connection_id));
                    if let Some(waker) = self.waker.take() {
                        waker.wake();
                    }
                }
            }
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _peer: PeerId,
        _connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if let Some((peer_id, connection_id)) = self.to_close.pop_front() {
            return Poll::Ready(ToSwarm::CloseConnection {
                peer_id,
                connection: CloseConnection::One(connection_id),
            });
        }
        self.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[cfg(test)]
impl AdmissionLimits {
    /// Whether nothing is held: no dial, handshake, connection or prefix.
    fn is_empty(&self) -> bool {
        self.announced.is_empty()
            && self.dials.is_empty()
            && self.handshakes.is_empty()
            && self.established.is_empty()
            && self.prefixes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::swarm::{DialError, ListenError};

    /// An [`AdmissionLimits`] driven the way the swarm drives it: the hook
    /// first, then the event for how the connection went.
    struct Driver {
        limits: AdmissionLimits,
        next_id: usize,
    }

    fn addr(text: &str) -> Multiaddr {
        text.parse().expect("a multiaddr")
    }

    fn tcp(ip: &str) -> Multiaddr {
        addr(&format!("/ip4/{ip}/tcp/9000"))
    }

    fn quic6(ip: &str) -> Multiaddr {
        addr(&format!("/ip6/{ip}/udp/9000/quic-v1"))
    }

    impl Driver {
        fn new(budget: DialBudget) -> Self {
            Self {
                limits: AdmissionLimits::new(budget, []),
                next_id: 1,
            }
        }

        fn next_id(&mut self) -> ConnectionId {
            let id = ConnectionId::new_unchecked(self.next_id);
            self.next_id += 1;
            id
        }

        /// An inbound connection's first hook. A refusal comes with the
        /// `ListenFailure` the swarm reports for it.
        fn accept(&mut self, remote: &Multiaddr) -> Option<ConnectionId> {
            let id = self.next_id();
            let local = tcp("127.0.0.1");
            match self
                .limits
                .handle_pending_inbound_connection(id, &local, remote)
            {
                Ok(()) => Some(id),
                Err(cause) => {
                    self.listen_failure(id, remote, cause);
                    None
                }
            }
        }

        fn listen_failure(
            &mut self,
            id: ConnectionId,
            remote: &Multiaddr,
            cause: ConnectionDenied,
        ) {
            let local = tcp("127.0.0.1");
            let error = ListenError::Denied { cause };
            self.limits
                .on_swarm_event(FromSwarm::ListenFailure(ListenFailure {
                    local_addr: &local,
                    send_back_addr: remote,
                    error: &error,
                    connection_id: id,
                    peer_id: None,
                }));
        }

        fn established(&mut self, id: ConnectionId, peer: PeerId, endpoint: &ConnectedPoint) {
            self.limits
                .on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
                    peer_id: peer,
                    connection_id: id,
                    endpoint,
                    failed_addresses: &[],
                    other_established: 0,
                }));
        }

        /// An inbound connection from start to established, `None` if any step
        /// refuses it.
        fn connect_inbound(&mut self, peer: PeerId, remote: &Multiaddr) -> Option<ConnectionId> {
            let id = self.accept(remote)?;
            let local = tcp("127.0.0.1");
            match self
                .limits
                .handle_established_inbound_connection(id, peer, &local, remote)
            {
                Ok(_) => {
                    self.established(id, peer, &listener(remote));
                    Some(id)
                }
                Err(cause) => {
                    self.listen_failure(id, remote, cause);
                    None
                }
            }
        }

        fn dial_failure(&mut self, id: ConnectionId, peer: Option<PeerId>, error: DialError) {
            self.limits
                .on_swarm_event(FromSwarm::DialFailure(DialFailure {
                    peer_id: peer,
                    error: &error,
                    connection_id: id,
                }));
        }

        /// A dial as the adapter starts it: classified, then handed over.
        fn dial(
            &mut self,
            class: DialClass,
            addresses: &[Multiaddr],
        ) -> Result<ConnectionId, AdmissionDenied> {
            let id = self.next_id();
            self.limits.classify(id, class);
            let taken = self.limits.handle_pending_outbound_connection(
                id,
                None,
                addresses,
                Endpoint::Dialer,
            );
            match taken {
                Ok(_) => Ok(id),
                Err(cause) => {
                    let why = *cause
                        .downcast_ref::<AdmissionDenied>()
                        .expect("refused by these limits");
                    self.dial_failure(id, None, DialError::Denied { cause });
                    Err(why)
                }
            }
        }

        fn connect_outbound(&mut self, peer: PeerId, remote: &Multiaddr) -> Option<ConnectionId> {
            let id = self
                .dial(DialClass::Ordinary, std::slice::from_ref(remote))
                .ok()?;
            let admitted = self.limits.handle_established_outbound_connection(
                id,
                peer,
                remote,
                Endpoint::Dialer,
                PortUse::Reuse,
            );
            match admitted {
                Ok(_) => {
                    self.established(id, peer, &dialer(remote));
                    Some(id)
                }
                Err(cause) => {
                    self.dial_failure(id, Some(peer), DialError::Denied { cause });
                    None
                }
            }
        }

        fn closed(&mut self, id: ConnectionId, peer: PeerId, endpoint: &ConnectedPoint) {
            self.limits
                .on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
                    peer_id: peer,
                    connection_id: id,
                    endpoint,
                    cause: None,
                    remaining_established: 0,
                }));
        }

        fn held(&self, remote: &Multiaddr) -> &Occupancy {
            let prefix = limited_prefix(remote).expect("a limited address");
            &self.limits.prefixes[&prefix]
        }
    }

    fn listener(remote: &Multiaddr) -> ConnectedPoint {
        ConnectedPoint::Listener {
            local_addr: tcp("127.0.0.1"),
            send_back_addr: remote.clone(),
        }
    }

    fn dialer(remote: &Multiaddr) -> ConnectedPoint {
        ConnectedPoint::Dialer {
            address: remote.clone(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        }
    }

    /// Lean's totals at the default target, at none, at one, and past the
    /// ceiling. A zero target holds nothing, and any other leaves room for
    /// at least one peer to dial in.
    #[test]
    fn lean_connection_totals_follow_the_target_up_to_the_ceiling() {
        let totals = |target| {
            (
                lean_max_connections(target),
                lean_max_inbound_connections(target),
            )
        };
        assert_eq!(totals(200), (200, 180));
        assert_eq!(totals(0), (0, 0));
        assert_eq!(totals(1), (1, 0));
        assert_eq!(totals(2), (2, 1));
        assert_eq!(totals(7), (7, 6));
        assert_eq!(totals(512), (512, 460));
        assert_eq!(totals(10_000), (512, 460));
        // Inbound never holds more than its share, whatever the target.
        for target in 0..=600 {
            let (total, inbound) = totals(target);
            assert!(
                inbound * 100 <= total * LEAN_MAX_INBOUND_PERCENT,
                "target {target}"
            );
        }
        assert_eq!(DialBudget::LEAN.total(), 64);
    }

    #[test]
    fn an_address_counts_against_its_host_or_its_64() {
        let same_host = [
            addr("/ip4/203.0.113.7/tcp/9000"),
            addr("/ip4/203.0.113.7/udp/9001/quic-v1"),
            addr("/ip6/::ffff:203.0.113.7/tcp/9000"),
        ];
        for remote in &same_host {
            let expected = Prefix::V4(Ipv4Addr::new(203, 0, 113, 7));
            assert_eq!(limited_prefix(remote), Some(expected), "{remote}");
        }
        assert_ne!(
            limited_prefix(&tcp("203.0.113.7")),
            limited_prefix(&tcp("203.0.113.8"))
        );

        // One /64 whatever the host bits; the /64 beside it is another.
        let first = limited_prefix(&quic6("2001:db8:0:1::1"));
        assert_eq!(first, limited_prefix(&quic6("2001:db8:0:1:ffff::9")));
        assert_ne!(first, limited_prefix(&quic6("2001:db8:0:2::1")));

        // Private addresses are limited like public ones; loopback is not,
        // however it is written.
        assert!(limited_prefix(&tcp("10.0.0.5")).is_some());
        for local in [
            tcp("127.0.0.1"),
            quic6("::1"),
            addr("/ip6/::ffff:127.0.0.1/tcp/9000"),
        ] {
            assert_eq!(limited_prefix(&local), None, "{local}");
        }
    }

    #[test]
    fn a_prefix_holds_a_bounded_number_of_handshakes_and_gets_each_back() {
        let mut driver = Driver::new(DialBudget::BEACON);
        // One host over both transports, and one /64 from many addresses.
        let hosts = [
            (tcp("203.0.113.7"), addr("/ip4/203.0.113.7/udp/9/quic-v1")),
            (quic6("2001:db8::1"), quic6("2001:db8::2")),
        ];
        for (first, second) in &hosts {
            let pending: Vec<ConnectionId> = [first, second, first, second]
                .into_iter()
                .map(|remote| driver.accept(remote).expect("within the share"))
                .collect();
            assert_eq!(driver.accept(first), None);
            assert_eq!(driver.accept(second), None);

            // One fails, and its place is free for exactly one more.
            let refused = ConnectionDenied::new(AdmissionDenied::ClassBudget(DialClass::Ordinary));
            driver.listen_failure(pending[0], first, refused);
            let again = driver.accept(second).expect("a place came back");
            assert_eq!(driver.accept(first), None);

            for id in pending.into_iter().skip(1).chain([again]) {
                let cause =
                    ConnectionDenied::new(AdmissionDenied::ClassBudget(DialClass::Ordinary));
                driver.listen_failure(id, first, cause);
            }
        }
        assert!(driver.limits.is_empty());
    }

    #[test]
    fn a_prefix_holds_a_bounded_number_of_peers_and_connections() {
        let mut driver = Driver::new(DialBudget::BEACON);
        let host = tcp("203.0.113.7");
        let mut inbound = Vec::new();
        for _ in 0..MAX_PEERS_PER_PREFIX {
            let peer = PeerId::random();
            let id = driver
                .connect_inbound(peer, &host)
                .expect("within the share");
            inbound.push((id, peer));
        }
        assert_eq!(driver.connect_inbound(PeerId::random(), &host), None);
        // A ninth peer is refused outbound too, where the directional share
        // still has room.
        assert_eq!(driver.connect_outbound(PeerId::random(), &host), None);

        // Peers already here may add their other transport, up to the
        // outbound share, which is also where the total runs out.
        for (_, peer) in inbound.iter().take(4) {
            assert!(driver.connect_outbound(*peer, &host).is_some());
        }
        let (_, fifth) = inbound[4];
        assert_eq!(driver.connect_outbound(fifth, &host), None);
        assert_eq!(driver.held(&host).connections(), MAX_CONNECTIONS_PER_PREFIX);

        // The next host over is untouched.
        let neighbour = tcp("203.0.113.8");
        assert!(
            driver
                .connect_inbound(PeerId::random(), &neighbour)
                .is_some()
        );
    }

    /// The local devnet case: every node on one loopback address.
    #[test]
    fn loopback_peers_are_not_limited_by_prefix() {
        let mut driver = Driver::new(DialBudget::BEACON);
        for _ in 0..3 * MAX_PEERS_PER_PREFIX {
            let peer = PeerId::random();
            for local in [tcp("127.0.0.1"), quic6("::1")] {
                assert!(driver.connect_inbound(peer, &local).is_some());
                assert!(driver.connect_outbound(peer, &local).is_some());
            }
        }
        assert!(driver.limits.is_empty(), "nothing is tracked for loopback");
    }

    /// Every way a connection can end gives back exactly what it held, and a
    /// prefix holding nothing is forgotten.
    #[test]
    fn every_ending_gives_back_what_the_connection_held() {
        let mut driver = Driver::new(DialBudget::BEACON);
        let host = tcp("203.0.113.7");
        let peer = PeerId::random();

        // A dial that fails without naming its peer.
        let dial = driver
            .dial(DialClass::Ordinary, std::slice::from_ref(&host))
            .expect("within the share");
        driver.dial_failure(dial, None, DialError::Aborted);
        assert!(driver.limits.is_empty());

        // A dial, then a handshake, that a behaviour after this one refuses
        // once they are through here.
        let dial = driver
            .dial(DialClass::Bootnode, std::slice::from_ref(&host))
            .expect("within the share");
        driver
            .limits
            .handle_established_outbound_connection(
                dial,
                peer,
                &host,
                Endpoint::Dialer,
                PortUse::Reuse,
            )
            .expect("admitted here");
        let later = ConnectionDenied::new(std::io::Error::other("a later behaviour"));
        driver.dial_failure(dial, Some(peer), DialError::Denied { cause: later });
        let handshake = driver.accept(&host).expect("within the share");
        driver
            .limits
            .handle_established_inbound_connection(handshake, peer, &tcp("127.0.0.1"), &host)
            .expect("admitted here");
        let later = ConnectionDenied::new(std::io::Error::other("a later behaviour"));
        driver.listen_failure(handshake, &host, later);
        assert!(driver.limits.is_empty());

        // Two connections of one peer, one closing at a time.
        let inbound = driver.connect_inbound(peer, &host).expect("admitted");
        let outbound = driver.connect_outbound(peer, &host).expect("admitted");
        driver.closed(inbound, peer, &listener(&host));
        assert_eq!(driver.held(&host).peers[&peer], 1);
        assert_eq!(driver.held(&host).connections(), 1);
        driver.closed(outbound, peer, &dialer(&host));
        assert!(driver.limits.is_empty());
    }

    #[test]
    fn a_connection_that_moves_is_counted_where_it_is_now() {
        let mut driver = Driver::new(DialBudget::BEACON);
        let (home, away) = (tcp("203.0.113.7"), tcp("203.0.113.8"));
        let mover = PeerId::random();
        let id = driver.connect_inbound(mover, &home).expect("admitted");
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        let move_to = |driver: &mut Driver, old: &Multiaddr, new: &Multiaddr| {
            driver
                .limits
                .on_swarm_event(FromSwarm::AddressChange(AddressChange {
                    peer_id: mover,
                    connection_id: id,
                    old: &listener(old),
                    new: &listener(new),
                }));
        };
        move_to(&mut driver, &home, &away);
        assert_eq!(
            driver.limits.prefixes.len(),
            1,
            "the old prefix is forgotten"
        );
        assert_eq!(driver.held(&away).inbound, 1);
        assert!(driver.limits.poll(&mut cx).is_pending());

        // Moving onto a prefix with no room closes the connection that moved.
        for _ in 0..MAX_PEERS_PER_PREFIX {
            assert!(driver.connect_inbound(PeerId::random(), &home).is_some());
        }
        move_to(&mut driver, &away, &home);
        let Poll::Ready(ToSwarm::CloseConnection {
            peer_id,
            connection: CloseConnection::One(closed),
        }) = driver.limits.poll(&mut cx)
        else {
            panic!("the connection that moved is closed");
        };
        assert_eq!((peer_id, closed), (mover, id));
        driver.closed(id, mover, &listener(&home));
        assert_eq!(driver.held(&home).inbound, MAX_INBOUND_PER_PREFIX);
    }

    #[test]
    fn a_dial_class_cannot_take_another_classes_slots() {
        for budget in [DialBudget::BEACON, DialBudget::LEAN] {
            let mut driver = Driver::new(budget);
            let local = [tcp("127.0.0.1")];
            let classes = [
                (DialClass::Ordinary, budget.ordinary),
                (DialClass::Targeted, budget.targeted),
                (DialClass::Bootnode, budget.bootnode),
            ];
            let mut started = Vec::new();
            for (class, share) in classes {
                for _ in 0..share {
                    started.push(driver.dial(class, &local).expect("within the share"));
                }
                let denied = driver.dial(class, &local);
                assert_eq!(denied, Err(AdmissionDenied::ClassBudget(class)));
            }
            assert_eq!(started.len() as u32, budget.total());

            // A slot comes back on the dial's own end, for its own class: the
            // ordinary dial that ends frees nothing for a bootnode.
            driver.dial_failure(started[0], None, DialError::Aborted);
            assert!(driver.dial(DialClass::Bootnode, &local).is_err());
            let again = driver.dial(DialClass::Ordinary, &local).expect("freed");

            // So does one that connects.
            driver.established(again, PeerId::random(), &dialer(&local[0]));
            assert!(driver.dial(DialClass::Ordinary, &local).is_ok());
        }
    }

    /// Dials to records naming a bootnode's address cannot take the last place
    /// on it, and neither can anything else be dialed past two there. A
    /// bootnode dial in flight takes the place kept for it, not the other.
    #[test]
    fn a_bootnodes_prefix_keeps_a_place_for_the_bootnode() {
        let bootnode: IpAddr = "203.0.113.7".parse().expect("an address");
        let loopback: IpAddr = "127.0.0.1".parse().expect("an address");
        let host = [tcp("203.0.113.7")];
        let with_bootnodes = || {
            let mut driver = Driver::new(DialBudget::BEACON);
            driver.limits = AdmissionLimits::new(DialBudget::BEACON, [bootnode, loopback]);
            driver
        };

        // Others first: one place for them, one for the bootnode.
        let mut driver = with_bootnodes();
        assert!(driver.dial(DialClass::Ordinary, &host).is_ok());
        for class in [DialClass::Ordinary, DialClass::Targeted] {
            assert!(driver.dial(class, &host).is_err());
        }
        assert!(driver.dial(DialClass::Bootnode, &host).is_ok());
        assert!(driver.dial(DialClass::Bootnode, &host).is_err());

        // The bootnode first: the other place is still free for anyone.
        let mut driver = with_bootnodes();
        let first = driver.dial(DialClass::Bootnode, &host).expect("a place");
        assert!(driver.dial(DialClass::Targeted, &host).is_ok());
        for class in [DialClass::Ordinary, DialClass::Bootnode] {
            assert!(driver.dial(class, &host).is_err(), "{class:?}");
        }
        // The bootnode's dial ending frees its own place, and nothing more.
        driver.dial_failure(first, None, DialError::Aborted);
        assert!(driver.dial(DialClass::Ordinary, &host).is_err());
        assert!(driver.dial(DialClass::Bootnode, &host).is_ok());

        // Any other prefix has both for whoever comes.
        let elsewhere = [tcp("203.0.113.8")];
        assert!(driver.dial(DialClass::Ordinary, &elsewhere).is_ok());
        assert!(driver.dial(DialClass::Ordinary, &elsewhere).is_ok());
    }

    /// A dial holds one slot however many addresses it tries, and one on each
    /// prefix they name.
    #[test]
    fn a_dial_holds_one_slot_per_prefix_it_may_reach() {
        let mut driver = Driver::new(DialBudget::BEACON);
        let host = [tcp("203.0.113.7"), addr("/ip4/203.0.113.7/udp/9/quic-v1")];
        let first = driver.dial(DialClass::Ordinary, &host).expect("admitted");
        assert_eq!(driver.held(&host[0]).pending_outbound, 1);
        let second = driver.dial(DialClass::Targeted, &host).expect("admitted");

        // Full for every class, and for a dial that only might go there.
        let other = quic6("2001:db8::1");
        let full = Err(AdmissionDenied::Prefix(Prefix::V4(Ipv4Addr::new(
            203, 0, 113, 7,
        ))));
        assert_eq!(driver.dial(DialClass::Bootnode, &host), full);
        let either = [other.clone(), host[0].clone()];
        assert_eq!(driver.dial(DialClass::Ordinary, &either), full);
        let untouched = limited_prefix(&other).expect("limited");
        assert!(!driver.limits.prefixes.contains_key(&untouched));

        driver.dial_failure(first, None, DialError::Aborted);
        driver.dial_failure(second, None, DialError::Aborted);
        assert!(driver.limits.is_empty());
    }
}
