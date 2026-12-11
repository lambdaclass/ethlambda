//! The dial loop: turn what discv5 found into libp2p connections.
//!
//! Runs as a `P2PServer` tick paced by [`dial_interval`], asking discovery for
//! candidates, ranking them by subnet coverage, and dialing one per tick until
//! [`DiscoveryState::target_peers`] are connected.
//!
//! Also the other direction: [`report_peer_connected`],
//! [`report_connection_closed`] and [`report_peer_disconnected`] tell discovery
//! what the swarm did, which is the only way a libp2p connection becomes
//! visible to it.
//!
//! Every tick also tells the subnet hunt ([`SubnetHunt`]) which subscribed
//! attestation subnets are short of peers, and ranks what it found in with the
//! rest.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use ethrex_p2p::discovery::{
    DiscoveryHandle, DiscoveryServer, PeerEvent, lookup_interval_function,
};
use ethrex_p2p::types::Node;
use ethrex_rlp::encode::RLPEncode;
use libp2p::PeerId;
use libp2p::swarm::dial_opts::DialOpts;
use spawned_concurrency::tasks::ActorRef;
use tokio::sync::mpsc;
use tracing::{trace, warn};

use super::admission::{DiscoveredPeer, LeanFilter, rank_candidates};
use super::enr::{compressed_public_key, record_is_keyed_by};
use super::node_id::node_id_from_peer_id;
use super::subnets::{MAX_HUNT_RESULTS, SubnetHunt};
use super::{
    DIAL_INTERVAL_AT_TARGET, DIAL_INTERVAL_AT_ZERO_PEERS, DISCOVERY_CANDIDATE_BATCH,
    LocalEnrWriter, SpawnedDiscovery,
};
use crate::swarm_adapter::DialOutcome;
use crate::{ConnectionDirection, P2PServer, Wire, metrics};

/// Everything the dial loop needs from a running discovery server.
pub(crate) struct DiscoveryState {
    /// The running discovery server, kept for the connection reports; see
    /// [`report_peer_connected`].
    handle: DiscoveryHandle,
    /// The same server as an actor, kept to stop it; see [`Self::stop_server`].
    server: ActorRef<DiscoveryServer>,
    /// Nodes [`spawn_contact_poll`]'s task has drawn from discovery and found a
    /// dial target for, waiting to be ranked into `candidates`.
    ///
    /// A receiver rather than the handle itself, because drawing a node is an
    /// actor round trip and this side of it must never await one: the dial loop
    /// holds `&mut P2PServer` for the length of a tick.
    contacts: mpsc::Receiver<DiscoveredPeer>,
    /// Admitted candidates, best first, drained one per tick. Refilled from
    /// `contacts` when empty, and joined by the subnet hunt's finds whenever
    /// some arrive.
    candidates: VecDeque<DiscoveredPeer>,
    /// The search for peers on subscribed subnets this node is short of.
    hunt: SubnetHunt,
    /// The attestation subnets each peer says it is on: the `attnets` of its
    /// record for a peer dialed from discovery, replaced by its `MetaData`
    /// answer once that arrives ([`record_peer_attnets`]). The answer is also
    /// what gives an entry to a peer we never read a record for: one that
    /// dialed us, or one dialed from the static bootnode list.
    peer_attnets: HashMap<PeerId, Vec<u64>>,
    /// The ENR of each peer we dialed from discovery, until its connection
    /// ends or its dial fails. Read once, when the connection is established,
    /// for the Beacon API's peer list.
    peer_enrs: HashMap<PeerId, String>,
    /// The peers discovery has been told this node is connected to, each with
    /// how many of its open connections are of the kind discovery is told
    /// about ([`paces_lookups`]). A peer is reported when the first of those
    /// opens, whichever of its connections that is, and taken back when the
    /// last of them closes, though another connection may stay. See
    /// [`report_peer_connected`] and [`report_connection_closed`].
    reported: HashMap<PeerId, usize>,
    /// Our own peer ID, so the loop never dials itself.
    local_peer_id: PeerId,
    /// Connected-peer count above which the loop stops dialing.
    target_peers: usize,
    /// A handle on the admission policy discovery also runs, so a fork
    /// boundary can move both with one call. See [`LeanFilter::set_fork_id`].
    filter: LeanFilter,
    /// The write side of the ENR discovery serves, so a fork boundary can move
    /// its `eth2` entry along with the filter.
    local_enr_writer: LocalEnrWriter,
}

impl DiscoveryState {
    /// Starts the contact poll and subnet hunt tasks, so it must be called from
    /// inside a tokio runtime. Every call site builds a `P2PServer` from an
    /// async context.
    pub(crate) fn new(spawned: SpawnedDiscovery, local_peer_id: PeerId) -> Self {
        Self {
            contacts: spawn_contact_poll(spawned.handle.clone(), spawned.filter.clone()),
            hunt: SubnetHunt::spawn(
                spawned.handle.clone(),
                spawned.filter.clone(),
                spawned.subscription_subnets,
            ),
            handle: spawned.handle,
            server: spawned.server,
            candidates: VecDeque::new(),
            peer_attnets: HashMap::new(),
            peer_enrs: HashMap::new(),
            reported: HashMap::new(),
            local_peer_id,
            target_peers: spawned.target_peers,
            filter: spawned.filter,
            local_enr_writer: spawned.local_enr_writer,
        }
    }

    /// The admission policy shared with discovery.
    pub(crate) fn filter(&self) -> &LeanFilter {
        &self.filter
    }

    /// The write side of the ENR discovery serves.
    pub(crate) fn local_enr_writer(&self) -> &LocalEnrWriter {
        &self.local_enr_writer
    }

    /// Connected-peer count above which the loop stops dialing.
    pub(crate) fn target_peers(&self) -> usize {
        self.target_peers
    }

    /// Stop the discovery server and wait, at most [`DISCOVERY_STOP_TIMEOUT`],
    /// for it to finish.
    ///
    /// Once it has, discv5's IP voting can no longer re-sign the served record,
    /// so a [`save_served_enr`] after it saves the last record this run
    /// served. A server that has not finished by then is left to stop with the
    /// process, and the save goes ahead with the record as it stands.
    pub(crate) async fn stop_server(&self) {
        self.server.context().stop();
        if tokio::time::timeout(DISCOVERY_STOP_TIMEOUT, self.server.join())
            .await
            .is_err()
        {
            warn!(
                timeout = ?DISCOVERY_STOP_TIMEOUT,
                "Discovery did not stop in time; saving the served ENR as it stands"
            );
        }
    }

    /// The ENR discovery supplied for a peer we dialed, if any.
    pub(crate) fn enr_of(&self, peer_id: &PeerId) -> Option<String> {
        self.peer_enrs.get(peer_id).cloned()
    }

    /// The attestation subnets recorded for `peer_id`, if any.
    #[cfg(test)]
    pub(crate) fn attnets_of(&self, peer_id: &PeerId) -> Option<&[u64]> {
        self.peer_attnets.get(peer_id).map(Vec::as_slice)
    }

    /// Whether discovery has been told this node is connected to `peer_id`.
    #[cfg(test)]
    fn has_reported(&self, peer_id: &PeerId) -> bool {
        self.reported.contains_key(peer_id)
    }
}

/// Tell discovery we are connected to `peer_id`, when the connection just
/// opened in `direction` is one its lookups are paced on ([`paces_lookups`]).
///
/// Two things follow upstream for a peer reported here: it stops being offered
/// as a dial candidate, and it counts towards the completion figure that paces
/// discv5 lookups, which ease off the startup rate as the count approaches the
/// target discovery was started with ([`lookup_target`]). With nothing
/// reported, a libp2p node looks permanently peerless to discovery, which keeps
/// looking at the startup rate for the life of the process.
///
/// Called for every connection, not only a peer's first, and the peer is
/// reported once. A peer may hold two connections, and on beacon the one that
/// counts need not be the first: a peer that dialed us while our own dial to
/// it was in flight is connected inbound first and outbound a moment later,
/// and reporting only first connections would leave it out for as long as it
/// stays. Nor need it be the last: [`report_connection_closed`] takes the
/// report back when the connections it stands for are gone and another stays.
///
/// A no-op when discovery is off, or for a peer whose id carries no secp256k1
/// key to name it by; see [`node_id_from_peer_id`].
pub(crate) fn report_peer_connected(
    server: &mut P2PServer,
    peer_id: &PeerId,
    direction: ConnectionDirection,
) {
    let reserves_outbound = server.wire.beacon().is_some();
    let Some(discovery) = server.discovery.as_mut() else {
        return;
    };
    let Some(node_id) = node_id_from_peer_id(peer_id) else {
        return;
    };
    // Whichever side dialed: the hunt hands over no peer already connected,
    // and discovery cannot leave out the ones it is not told about.
    discovery.hunt.peer_connected(node_id);
    if !paces_lookups(direction, reserves_outbound) {
        return;
    }
    let open = discovery.reported.entry(*peer_id).or_default();
    *open += 1;
    if *open == 1 {
        discovery
            .handle
            .record_peer_event(node_id, PeerEvent::Connected);
    }
}

/// Tell discovery a connection to `peer_id` opened in `direction` has closed
/// while another to the same peer stays open.
///
/// The report [`report_peer_connected`] made stands for the connections
/// discovery is told about ([`paces_lookups`]), not for the peer: on beacon it
/// says an outbound slot is filled. So it is taken back when the last such
/// connection closes, whatever else the peer still holds. Left standing, a
/// peer that keeps its inbound connection and drops the outbound one goes on
/// counting towards the outbound reservation [`lookup_target`] paces lookups
/// against, and enough of them make the crawl ease off while the slots it
/// exists to fill are empty.
///
/// Discovery then offers the peer again, as it does any peer connected
/// inbound, and [`dial_tick`] does not dial a peer it is connected to. The
/// subnet hunt is not told: the peer is still connected.
///
/// The peer's last connection closing goes to [`report_peer_disconnected`]
/// instead, which takes back whatever is left.
pub(crate) fn report_connection_closed(
    server: &mut P2PServer,
    peer_id: &PeerId,
    direction: ConnectionDirection,
) {
    let reserves_outbound = server.wire.beacon().is_some();
    let Some(discovery) = server.discovery.as_mut() else {
        return;
    };
    if !paces_lookups(direction, reserves_outbound) {
        return;
    }
    let Some(open) = discovery.reported.get_mut(peer_id) else {
        return;
    };
    *open = open.saturating_sub(1);
    if *open > 0 {
        return;
    }
    discovery.reported.remove(peer_id);
    // A peer in `reported` has an id discovery can name: it was reported.
    if let Some(node_id) = node_id_from_peer_id(peer_id) {
        discovery
            .handle
            .record_peer_event(node_id, PeerEvent::Disconnected);
    }
}

/// Tell discovery our last connection to `peer_id` is gone, so it is dialable
/// again and no longer counted.
///
/// Sent for every peer, reported as connected or not. Discovery only drops the
/// id from a set, so naming one it never held changes nothing, and no report
/// can then be left standing by a direction read differently on the way out.
pub(crate) fn report_peer_disconnected(server: &mut P2PServer, peer_id: &PeerId) {
    let Some(discovery) = server.discovery.as_mut() else {
        return;
    };
    discovery.reported.remove(peer_id);
    let Some(node_id) = node_id_from_peer_id(peer_id) else {
        return;
    };
    discovery.hunt.peer_disconnected(&node_id);
    discovery
        .handle
        .record_peer_event(node_id, PeerEvent::Disconnected);
}

/// Whether a connection opened in `direction` is one discovery is told about.
///
/// Discovery has a single count to pace its lookups on, so which connections
/// reach it decides what it takes for "enough". The crawl exists to feed the
/// dial loop, and on beacon what the dial loop is short of is outbound slots,
/// which inbound peers do not fill. So only outbound connections are reported
/// there, against the outbound reservation ([`lookup_target`]). A peer counts
/// from its first outbound connection, which may be its second connection, so
/// discovery can count a peer the dial loop's own figure does not:
/// [`outbound_standing`] goes by the direction a peer's first connection had.
/// That errs towards a crawl that eases off a little early, by the few peers
/// that dialed us and that we reached as well.
///
/// Reporting every connection against `target_peers` instead reads a table of
/// 140 inbound peers and no outbound one as 70% complete, and discovery slows
/// to a lookup about every nine seconds while the dial loop, which
/// [`dial_progress`] paces on the smaller of the two ratios, still dials at
/// full rate with nothing new to dial. That is the state [`dial_progress`] and
/// [`dial_budget`] are written to stay out of.
///
/// The price is that discovery goes on offering a peer connected inbound. That
/// costs a draw: [`dial_tick`] never dials a peer it is connected to. The
/// subnet hunt, whose few results are worth more than a draw, is told of every
/// connection itself and leaves those peers out ([`SubnetHunt::peer_connected`]).
///
/// Lean reserves no outbound slots (`reserves_outbound` is false), so every
/// connection counts there, against `target_peers`.
fn paces_lookups(direction: ConnectionDirection, reserves_outbound: bool) -> bool {
    !reserves_outbound || direction == ConnectionDirection::Outbound
}

/// The connection count discovery paces its lookups against, given the count
/// the dial loop aims for: the outbound reservation where there is one, since
/// only outbound connections are reported then ([`paces_lookups`]), and
/// `target_peers` itself on lean.
pub(crate) fn lookup_target(wire: &Wire, target_peers: usize) -> usize {
    outbound_reservation(wire, target_peers).unwrap_or(target_peers)
}

/// The outbound connections the swarm keeps room for at `target_peers`, or
/// `None` on lean, which reserves nothing.
fn outbound_reservation(wire: &Wire, target_peers: usize) -> Option<usize> {
    // The share of the *target* the swarm reserves, not a fixed slot count:
    // `build_swarm` derived the limits libp2p enforces from the same number, so
    // a shortfall read here is one the swarm has somewhere to put. A flat
    // reservation is what made a target of 50 keep dialing to 60 outbound
    // peers, and a target of 0, meaning "do not dial", still have 60 to chase.
    wire.beacon()
        .map(|_| crate::beacon::swarm::max_outbound_connections(target_peers) as usize)
}

/// How long the poll task waits after discovery offers nothing.
///
/// Not an end: ethrex clears its tried set once a full scan finds nothing
/// eligible, and discv5 keeps crawling underneath, so contacts reappear on
/// their own. This is only the rate of asking whether they have.
///
/// Under ethrex's own lookup interval, which is bounded by
/// `INITIAL_LOOKUP_INTERVAL_MS` and `LOOKUP_INTERVAL_MS`, so the crawl stays
/// the thing that decides when a new peer is available and this poll is never
/// what delays one. It matters most on an empty table at startup, where the
/// dial loop previously re-asked on every 20ms tick and this task is the only
/// thing asking at all.
const CONTACT_POLL_IDLE: Duration = Duration::from_millis(250);

/// Record the attestation subnets `peer` says it is on, from its `MetaData`
/// answer.
///
/// Every beacon peer is asked for its `MetaData` right after the handshake,
/// whichever side dialed, so this is what lets a peer that dialed us count
/// towards a subnet: it never shows us an ENR, and neither does a peer dialed
/// from the static bootnode list. For a peer dialed from discovery it replaces
/// the `attnets` its record carried at dial time with the peer's own current
/// answer, as `metadata/3` does for custody.
///
/// Only for a connected peer, so an answer handled after its peer left cannot
/// leave an entry [`forget_discovered_peer`] has already run for. A no-op
/// without discovery, where nothing reads the map.
pub(crate) fn record_peer_attnets(server: &mut P2PServer, peer: PeerId, subnets: Vec<u64>) {
    if !server.connected_peers.contains_key(&peer) {
        return;
    }
    if let Some(discovery) = server.discovery.as_mut() {
        discovery.peer_attnets.insert(peer, subnets);
    }
}

/// How long [`DiscoveryState::stop_server`] waits for the discovery server to
/// finish. Its handlers are short, so this only bounds a wedged one, which
/// would otherwise hold up the P2P actor's stop and the node's shutdown.
const DISCOVERY_STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// How long dial ticks hold off saving the served ENR after a save failed.
///
/// A tick runs up to [`MAX_DIAL_RATE_PER_SECOND`](super::MAX_DIAL_RATE_PER_SECOND)
/// times a second, and a disk that refused one write usually refuses the next,
/// so retrying on every tick would log a warning at that rate for as long as
/// the disk stays full. The saves that happen once (at startup, at a fork
/// boundary, at shutdown) do not wait for it.
const FAILED_ENR_SAVE_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Save the record discovery serves to the data directory, if it is not the
/// one last saved, trying at once whatever an earlier save did.
///
/// Called once as the P2P actor starts, so the startup record is on disk
/// before the first tick; right after a fork boundary republishes `eth2`; and
/// once more when the actor stops, after [`DiscoveryState::stop_server`], so
/// an IP vote after the last tick is not lost to a graceful shutdown. Dial
/// ticks save through [`save_served_enr_on_tick`] instead. What is saved is
/// what the next start takes its address and its `seq` floor from
/// ([`enr::carried_over`](super::enr::carried_over)), so a restart does not
/// put a record at `0.0.0.0` in place of the one peers hold.
///
/// A failed write is logged and leaves the record unsaved, so a later save
/// writes it again (a dial tick only once [`FAILED_ENR_SAVE_RETRY_INTERVAL`]
/// has passed); it never takes the actor down.
pub(crate) fn save_served_enr(server: &P2PServer) {
    save_served_enr_at(server, Instant::now());
}

/// [`save_served_enr`] for a dial tick at `now`, which skips the save, logging
/// nothing, until [`FAILED_ENR_SAVE_RETRY_INTERVAL`] has passed since the last
/// one failed.
pub(crate) fn save_served_enr_on_tick(server: &P2PServer, now: Instant) {
    let held = server
        .discovery
        .as_ref()
        .is_some_and(|discovery| discovery.local_enr_writer().tick_saves_held_at(now));
    if !held {
        save_served_enr_at(server, now);
    }
}

/// The save behind [`save_served_enr`] and [`save_served_enr_on_tick`]. A
/// failure at `now` holds dial-tick saves back until
/// [`FAILED_ENR_SAVE_RETRY_INTERVAL`] later; a success ends any such hold.
fn save_served_enr_at(server: &P2PServer, now: Instant) {
    let Some(discovery) = server.discovery.as_ref() else {
        return;
    };
    let writer = discovery.local_enr_writer();
    let Some(record) = writer.unsaved_record() else {
        return;
    };
    let seq = record.seq;
    if let Err(err) = server.store.set_local_enr(&record.encode_to_vec()) {
        warn!(
            %err,
            seq,
            tick_retry_in = ?FAILED_ENR_SAVE_RETRY_INTERVAL,
            "Could not save the served ENR to the data directory; it stays unsaved until a later save"
        );
        writer.hold_tick_saves_until(now + FAILED_ENR_SAVE_RETRY_INTERVAL);
        return;
    }
    writer.mark_saved(seq);
}

/// Drop a peer's discovery bookkeeping.
///
/// Called from both teardown paths — a connection that closed and a dial that
/// never established — so the map cannot outlive the peers in it and
/// [`covered_subnets`] cannot credit a subnet to someone who left. Without
/// discovery there are no attnets to drop, but custody still goes.
pub(crate) fn forget_discovered_peer(server: &mut P2PServer, peer_id: &PeerId) {
    if let Some(discovery) = server.discovery.as_mut() {
        discovery.peer_attnets.remove(peer_id);
        discovery.peer_enrs.remove(peer_id);
    }
    // Custody is keyed by peer id and a peer id is a public key, so a returning
    // peer recomputes to the same set. Dropped anyway: the map is only ever
    // read for a connected peer, and keeping entries for departed ones would
    // grow it for the life of the process.
    server.peer_custody.remove(peer_id);
    server.peer_metadata.remove(peer_id);
}

/// Candidates the queue holds at once: a full draw from the contact poll and
/// four hunts' finds.
///
/// The contact poll cannot overfill the queue: its channel is bounded and it
/// is drained only into an empty queue. The subnet hunt has no such limit. Each
/// hunt adds up to [`MAX_HUNT_RESULTS`] whatever the queue already holds, and
/// offers a peer again once it has been left out for a while, with its earlier
/// copy possibly still waiting. While dialing keeps pace that never shows.
/// When it does not, a queue without a bound grows for as long as the hunts
/// run, every arrival ranks all of it again inside the P2P actor, and the
/// contact poll, which waits for an empty queue, is never read. See
/// [`keep_the_best`].
const MAX_QUEUED_CANDIDATES: usize = DISCOVERY_CANDIDATE_BATCH + 4 * MAX_HUNT_RESULTS;

/// Dials opened per tick.
///
/// One, because [`dial_interval`] is what sets the rate now. The loop used to
/// dial a whole batch per fixed 5s tick, which was a workaround for a tick too
/// slow to find a peer with room: 8 per 5s is 1.6 dials a second. Pacing the
/// tick instead reaches [`super::MAX_DIAL_RATE_PER_SECOND`] while short and
/// backs off smoothly as the table fills, which the batch could not do.
const DIALS_PER_TICK: usize = 1;

/// How full the peer table is, 0 when empty and 1 at target, as the pacing
/// curve reads it.
///
/// The *minimum* of two ratios, so the loop runs fast while either is short.
/// That mirrors [`dial_budget`] taking the maximum of the same two shortfalls,
/// and it is what keeps a table full of inbound peers from reading as "done":
/// at 140 inbound and no outbound the total ratio alone would say 0.7 and pace
/// the loop down to a crawl, which is the exact state that stalled the mainnet
/// follower for two days.
pub(crate) fn dial_progress(server: &P2PServer, target_peers: usize) -> f64 {
    let total = if target_peers == 0 {
        1.0
    } else {
        server.connected_peers.len() as f64 / target_peers as f64
    };

    // A ratio of 1 reads as "nothing to be short on here", which is the answer
    // in both of the cases that have no ratio to give: lean, which reserves no
    // outbound slots at all, and a zero reservation, which is a zero target and
    // so a node asking for no peers. Written out rather than left to the
    // division, which would hand back a NaN that only survives this because
    // `f64::min` happens to ignore one.
    let (outbound, reservation) = outbound_standing(server, target_peers);
    let outbound_ratio = match reservation {
        Some(0) | None => 1.0,
        Some(reserved) => outbound as f64 / reserved as f64,
    };

    total.min(outbound_ratio).clamp(0.0, 1.0)
}

/// Outbound peers held, and the reservation they count against (`None` on
/// lean, which reserves nothing).
///
/// One accessor because [`dial_progress`] and [`dial_budget`] have to read the
/// same two numbers to stay in step: the rate a tick is paced at and the budget
/// that tick spends are the same policy asked twice, and the pair drifting
/// apart is how the mainnet follower stalled in the first place.
fn outbound_standing(server: &P2PServer, target_peers: usize) -> (usize, Option<usize>) {
    let outbound = server
        .connected_peers
        .values()
        .filter(|direction| **direction == ConnectionDirection::Outbound)
        .count();
    (outbound, outbound_reservation(&server.wire, target_peers))
}

/// How long to wait before the next dial, given how full the peer table is.
///
/// ethrex's `lookup_interval_function`, the easeInOutCubic curve
/// (<https://easings.net/#easeInOutCubic>) it paces discv4 and discv5 lookups
/// with, applied to this node's dial loop so both layers ramp the same way. The
/// shape is what matters: it stays near the floor while the table is genuinely
/// short, then climbs steeply through the middle rather than trading rate away
/// linearly for every peer gained.
///
/// Called rather than transcribed, because "both layers ramp the same way" is
/// the whole reason for this curve and a copy stops being true the moment
/// ethrex retunes it. Upstream takes its bounds in milliseconds and does not
/// clamp, so both of those happen here.
///
/// [`DIAL_INTERVAL_AT_ZERO_PEERS`] at `progress` 0, which is
/// [`super::MAX_DIAL_RATE_PER_SECOND`], easing to [`DIAL_INTERVAL_AT_TARGET`]
/// at 1. The rate reaches literal zero rather than merely slowing, because
/// [`dial_budget`] returns 0 at target and this loop never dials at all.
pub(crate) fn dial_interval(progress: f64) -> Duration {
    lookup_interval_function(
        progress.clamp(0.0, 1.0),
        DIAL_INTERVAL_AT_ZERO_PEERS.as_micros() as f64 / 1_000.0,
        DIAL_INTERVAL_AT_TARGET.as_micros() as f64 / 1_000.0,
    )
}

/// How many peers this tick may dial, capped at [`DIALS_PER_TICK`].
///
/// Two shortfalls, whichever is larger. The first is the plain one: dial until
/// `target_peers` are connected. The second exists because the first is not
/// enough on a network that dials us harder than we dial it.
///
/// Counting only the total is what stalled the mainnet follower. Inbound demand
/// filled the table to its cap, the total shortfall went to zero, and the dial
/// loop went quiet with **zero** of its reserved outbound slots used, leaving
/// nothing that could reach a peer serving a column it needed. A reservation
/// the dial loop stops trying to fill reserves nothing, so the outbound
/// shortfall is asked separately and is not suppressed by inbound peers, which
/// are not substitutes for it.
///
/// Beacon only, because the reservation is: the lean swarm runs with
/// [`crate::unlimited_connections`], where a devnet's peer count is bounded by
/// the devnet and there is nothing to reserve against.
fn dial_budget(server: &P2PServer, target_peers: usize) -> usize {
    let (outbound, outbound_reservation) = outbound_standing(server, target_peers);
    dial_budget_from(
        target_peers,
        server.connected_peers.len(),
        outbound,
        outbound_reservation,
    )
}

/// The arithmetic behind [`dial_budget`], separated from the server it reads so
/// the rule can be stated on numbers alone.
fn dial_budget_from(
    target_peers: usize,
    connected: usize,
    outbound: usize,
    outbound_reservation: Option<usize>,
) -> usize {
    let total_shortfall = target_peers.saturating_sub(connected);
    let outbound_shortfall = outbound_reservation
        .map(|reserved| reserved.saturating_sub(outbound))
        .unwrap_or(0);

    total_shortfall.max(outbound_shortfall).min(DIALS_PER_TICK)
}

/// One tick of the dial loop. Returns whether it actually opened a dial, which
/// is what [`crate::P2PServer`] paces the next tick on.
///
/// A tick that dials nothing is not a tick that should come back in 20ms. The
/// budget alone cannot say so: it is a shortfall against `target_peers`, and a
/// network that has fewer peers than that to offer — every lean devnet, against
/// a default target of [`super::DEFAULT_DISCOVERY_TARGET_PEERS`] — leaves the
/// shortfall permanently open. Pacing on the shortfall alone would then hold
/// the loop at the floor forever, emptying the contact buffer tens of times a
/// second for peers it is already connected to and keeping
/// [`spawn_contact_poll`] drawing discovery's eligible set down to refill it.
///
/// `target_peers` is the running loop's own [`DiscoveryState::target_peers`],
/// read by the caller that already had to check discovery is on.
pub(crate) async fn dial_tick(server: &mut P2PServer, target_peers: usize) -> bool {
    // Read once, and spent below. Nothing in between can move it: the one
    // `.await` left in this tick is the dial itself, and the `&mut P2PServer`
    // borrow held across it keeps any swarm event from touching
    // `connected_peers` for the length of the tick.
    let budget = dial_budget(server, target_peers);
    // Before the early return, so a loop with no budget tells the hunt to
    // stand down rather than leaving it walking for peers nobody will dial.
    if let Some(discovery) = server.discovery.as_ref() {
        discovery
            .hunt
            .update(&discovery.peer_attnets, &server.connected_peers, budget > 0);
    }
    if budget == 0 {
        return false;
    }
    refill_candidates(server);
    let Some(discovery) = server.discovery.as_mut() else {
        return false;
    };

    // One dial per tick, paced by `dial_interval`. Finding a peer with room is
    // a numbers game — a well-connected beacon node completes the handshake and
    // answers `Goodbye(129)`, "too many peers", within the same millisecond —
    // and the rate is what wins it. That rate used to be smuggled into the
    // batch size because the tick itself was a flat 5s; it is in the tick now.
    let local_peer_id = discovery.local_peer_id;
    let mut dialed = false;

    let mut to_dial = Vec::with_capacity(budget);
    while to_dial.len() < budget {
        let Some(candidate) = discovery.candidates.pop_front() else {
            break;
        };
        if candidate.peer_id == local_peer_id
            || server.connected_peers.contains_key(&candidate.peer_id)
        {
            continue;
        }
        to_dial.push(candidate);
    }

    for candidate in to_dial {
        trace!(
            peer_id = %candidate.peer_id,
            subnets = ?candidate.subnets,
            "Dialing discovered peer"
        );
        // One `DialOpts` carrying every address, not one dial per address:
        // libp2p races them within the attempt, which is what lets a live TCP
        // address rescue a peer whose advertised QUIC port does not answer.
        let opts = DialOpts::peer_id(candidate.peer_id)
            .addresses(candidate.addrs)
            .build();
        // The candidate has already been popped, so this is the only chance to
        // record its subnets for this draw: whatever happens here, the dial
        // loop does not see it again unless it is offered anew. A contact-poll
        // draw was marked tried in ethrex's contact table on the way out, so
        // discovery holds it back until it has offered every other node in its
        // pool; a subnet-hunt find was not, and a later hunt may hand it over
        // again once `REOFFER_AFTER` has passed. Either way, the refusal the
        // swarm gives back is what decides whether recording them is right.
        match server.swarm_handle.dial_outcome(opts).await {
            // Nothing in flight and nothing coming, so `forget_discovered_peer`
            // would never run: recording the subnets here would leave
            // `covered_subnets` counting a peer we never reach.
            DialOutcome::Unreachable => continue,
            // A dial to this peer is already in flight, from an earlier tick or
            // from the static bootnode path in `build_swarm`. Recording is
            // still right: that attempt has a terminal event coming, which
            // tears the entry down. Skipping it is what would drift, and
            // permanently — the peer connects, covers subnets, and
            // `covered_subnets` never counts them, so the dial loop keeps
            // hunting for coverage it already has.
            DialOutcome::AlreadyInProgress => {}
            DialOutcome::Queued => {
                metrics::inc_discovered_peers_dialed();
                dialed = true;
            }
        }
        // Seed custody from the record while we have it. `metadata/3` overwrites
        // this with the peer's own current answer once it replies; until then a
        // stale hint still aims a request far better than a random peer does.
        if let Some(count) = candidate.custody_group_count {
            crate::req_resp::handlers::record_peer_custody(server, candidate.peer_id, count);
        }
        if let Some(discovery) = server.discovery.as_mut() {
            discovery
                .peer_attnets
                .insert(candidate.peer_id, candidate.subnets);
            // Encoded here, for a peer actually dialed, rather than at
            // admission for every candidate.
            if let Ok(enr) = candidate.record.enr_url() {
                discovery.peer_enrs.insert(candidate.peer_id, enr);
            }
        }
    }
    dialed
}

/// Rank whatever [`spawn_contact_poll`] has admitted since the last refill
/// into the candidate queue, once that queue has run out, and whatever the
/// subnet hunt found into it at once.
///
/// The poll's contacts are taken only when the queue is empty, which is what
/// leaves `spawn_contact_poll`'s bounded channel able to do its job: draining
/// on every tick would move contacts into this unbounded queue as fast as the
/// table could serve them, and the backpressure that stops it being drawn down
/// for nobody would be gone. The hunt's finds need no such wait, since a hunt
/// hands over a handful at most, and they are worth more than what is queued:
/// the queue is ranked again with them in it, so they go ahead of it.
fn refill_candidates(server: &mut P2PServer) {
    let Some(discovery) = server.discovery.as_mut() else {
        return;
    };
    let mut admitted = discovery.hunt.drain_found();
    if discovery.candidates.is_empty() {
        while let Ok(peer) = discovery.contacts.try_recv() {
            admitted.push(peer);
        }
    }
    if admitted.is_empty() {
        return;
    }
    admitted.extend(discovery.candidates.drain(..));
    let covered = covered_subnets(&discovery.peer_attnets, &server.connected_peers);
    let wanted_subnets = discovery.hunt.wanted();
    let wanted_columns = undersupplied_custody_columns(server);
    rank_candidates(&mut admitted, &covered, &wanted_columns, &wanted_subnets);
    keep_the_best(&mut admitted);
    if let Some(discovery) = server.discovery.as_mut() {
        discovery.candidates.extend(admitted);
    }
}

/// Cut a ranked queue down to one entry per peer and at most
/// [`MAX_QUEUED_CANDIDATES`] entries.
///
/// The queue is ranked best first, so the copy of a peer that stays is its
/// best placed one, and what is cut off the end is what would have been dialed
/// last. A contact cut here was marked tried by discovery when it was drawn and
/// comes round again with the next cycle; a hunt's find is offered again once
/// the hunt stops leaving it out.
fn keep_the_best(candidates: &mut Vec<DiscoveredPeer>) {
    let mut queued = HashSet::new();
    candidates.retain(|candidate| queued.insert(candidate.peer_id));
    candidates.truncate(MAX_QUEUED_CANDIDATES);
}

/// Draw dialable peers from discovery, off the p2p actor's thread.
///
/// `next_dial_candidate` is an actor round trip, and the dial loop used to
/// await up to [`DISCOVERY_CANDIDATE_BATCH`] of them inline, holding
/// `&mut P2PServer` across every one. That parked the entire actor — gossip
/// forwarding, req/resp, swarm events, every tick — behind discovery for the
/// length of a refill. The round trips happen in this task now, and what
/// reaches the loop is a channel of already-admitted [`DiscoveredPeer`]s it can
/// drain without awaiting anything.
///
/// ethrex serves one node per call, skipping anything it has written off, is
/// already connected to, or whose ENR our
/// [`LeanFilter`](super::admission::LeanFilter) turned down, and records each
/// as *tried* before returning it. So successive calls never repeat, and
/// everything that arrives here has already passed admission, though under
/// the policy in force when its record arrived.
///
/// What arrives is a `Node`, which knows an address and a key and nothing about
/// `quic`, `tcp` or `attnets`, so the dial target is looked back up under the
/// node's id in what the filter filed, and its record judged again under the
/// policy in force now ([`LeanFilter::dial_target_for`]): after a fork
/// boundary, discovery still offers the peers it admitted on the old digest. A
/// miss is ordinary: bootnodes are dialable to ethrex before they have
/// published an ENR, and one we never read a record for is one we cannot build
/// a libp2p multiaddr for.
///
/// That "marked tried on the way out" is why the channel is bounded and why the
/// task reserves its slot before asking. A contact drawn with nowhere to put it
/// is not offered a second time, so it would be lost rather than queued, and a
/// task free to run ahead of the dial loop would draw the table's eligible set
/// down for candidates nobody ever dialed. A full buffer stops it asking
/// instead.
///
/// The task ends when the receiver does, which is when the `P2PServer` holding
/// [`DiscoveryState`] is dropped.
fn spawn_contact_poll(
    handle: DiscoveryHandle,
    filter: LeanFilter,
) -> mpsc::Receiver<DiscoveredPeer> {
    let (contacts, receiver) = mpsc::channel(DISCOVERY_CANDIDATE_BATCH);
    tokio::spawn(async move {
        while let Ok(permit) = contacts.reserve().await {
            let Some(node) = handle.next_dial_candidate().await else {
                drop(permit);
                tokio::time::sleep(CONTACT_POLL_IDLE).await;
                continue;
            };
            // A node whose filed record the policy no longer admits is on a
            // digest this node has left. One with nothing filed is either a
            // node whose ENR we never read, so there is no address or peer id
            // to dial, or one whose target was evicted, which is filed again
            // from the record discovery holds. Skipping a node costs nothing:
            // it was marked tried on the way out either way. The permit is
            // released with it, so the slot goes to the next node rather than
            // to this one's absence.
            let node_id = node.node_id();
            let peer = if filter.is_filed(&node_id) {
                filter.dial_target_for(&node_id)
            } else {
                refile_from_discovery(&handle, &filter, &node).await
            };
            if let Some(peer) = peer {
                permit.send(peer);
            }
        }
    });
    receiver
}

/// The dial target for a node discovery offers and nothing is filed for, from
/// the record discovery itself holds for it.
///
/// A target goes missing when [`DialTargets`](super::admission::DialTargets)
/// evicts it to make room. Discovery does not file it again: it runs the
/// filter on a contact's record once, and again only at a higher `seq`. So
/// without this the node would be skipped at every draw until it republished,
/// and the targets evicted first are the oldest, which are discovery's
/// longest-lived contacts.
///
/// One scan of discovery's contacts comparing keys, for a draw that would
/// otherwise be thrown away. `None` for a node discovery holds no record for,
/// which is a bootnode it knows only as an endpoint, and for one whose record
/// admission turns down.
async fn refile_from_discovery(
    handle: &DiscoveryHandle,
    filter: &LeanFilter,
    node: &Node,
) -> Option<DiscoveredPeer> {
    let key = compressed_public_key(node)?;
    let held = handle
        .records_matching(move |record| record_is_keyed_by(record, &key))
        .await;
    // The newest, should discovery hold the node in more than one list.
    let record = held.into_iter().max_by_key(|record| record.seq)?;
    filter.file_again(&record)
}

/// How many distinct custodians a sampled column needs before dialing stops
/// treating it as a gap.
///
/// Tied to [`crate::MAX_FETCH_RETRIES`]: a by-root column lookup gets that many
/// attempts, `handle_column_fetch_failure` in `req_resp/handlers.rs` tracks
/// `failed_peers` so each retry asks a custodian it has not already asked, and
/// a column with fewer custodians than the ladder has rounds runs out of fresh
/// peers before it runs out of retries. Below this count, a lookup can still
/// exhaust its ladder on a handful of peers that are slow, unreachable, or
/// simply don't have the column cached, with no untried custodian left to
/// fall back to.
///
/// Presence — at least one custodian — used to be the bar, and it was too low
/// to catch this: a mainnet follower whose `lean_custody_column_peers` showed
/// only 5-8 custodians per sampled column (of 129 connected peers) still read
/// every one of those columns as "covered", so custody stopped contributing to
/// [`rank_candidates`] and dialing optimized purely for attestation-subnet
/// coverage. 78% of that node's by-root column requests went unanswered
/// (81,073 requests against 17,785 response chunks) while it was off the tip
/// and depended on by-root fetches alone.
const CUSTODY_REDUNDANCY_TARGET: usize = crate::MAX_FETCH_RETRIES as usize;

/// The columns this node samples whose connected-peer custodian count is below
/// [`CUSTODY_REDUNDANCY_TARGET`].
///
/// Empty on lean, which samples nothing, and empty on a beacon node whose
/// peers already supply every sampled column at the target, which is what
/// lets the ranking skip the per-candidate custody shuffle entirely in the
/// common case.
///
/// `peer_custody` holds a peer only once its `metadata/3` answer, or the `cgc`
/// its ENR carried at dial time, has been recorded, so a peer that has told us
/// neither contributes to any column's count. That makes the ranking more
/// eager than strictly necessary, never wrong: the cost of over-counting a gap
/// is one dial aimed at a peer that would have been worth dialing anyway.
fn undersupplied_custody_columns(server: &P2PServer) -> HashSet<u64> {
    let Some(wire) = server.wire.beacon() else {
        return HashSet::new();
    };
    let custodian_counts = connected_peers_per_id(&server.peer_custody, &server.connected_peers);
    wire.custody_columns
        .iter()
        .copied()
        .filter(|column| {
            custodian_counts.get(column).copied().unwrap_or(0) < CUSTODY_REDUNDANCY_TARGET
        })
        .collect()
}

/// How many connected peers list each id in `by_peer`.
///
/// The one counting rule behind both gaps the dial loop fills: custodians per
/// column ([`undersupplied_custody_columns`]) and peers per attestation subnet
/// (the subnet hunt's `short_subnets`). The counting counterpart of
/// [`covered_subnets`], and read the same way.
///
/// A peer's own list is deduplicated before it contributes, so an id listed
/// twice for the same peer (which should not happen, but both lists are
/// peer-supplied) still counts that peer once.
pub(crate) fn connected_peers_per_id(
    by_peer: &HashMap<PeerId, Vec<u64>>,
    connected_peers: &HashMap<PeerId, ConnectionDirection>,
) -> HashMap<u64, usize> {
    let mut counts = HashMap::new();
    for (_, ids) in by_peer
        .iter()
        .filter(|(peer, _)| connected_peers.contains_key(peer))
    {
        for id in ids.iter().copied().collect::<HashSet<_>>() {
            *counts.entry(id).or_insert(0) += 1;
        }
    }
    counts
}

/// Attestation subnets covered by peers we are currently connected to.
///
/// A peer contributes once its subnets are known: from its record when it was
/// dialed from discovery, from its `MetaData` answer otherwise
/// ([`record_peer_attnets`]). Lean has no `MetaData`, so there a peer that
/// dialed us, or that was dialed from the bootnode list, covers nothing.
/// Treating an unknown peer as covering nothing makes the ranking more eager,
/// never wrong.
fn covered_subnets(
    peer_attnets: &HashMap<PeerId, Vec<u64>>,
    connected_peers: &HashMap<PeerId, ConnectionDirection>,
) -> HashSet<u64> {
    peer_attnets
        .iter()
        .filter(|(peer, _)| connected_peers.contains_key(peer))
        .flat_map(|(_, subnets)| subnets.iter().copied())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_storage::{StorageBackend, StorageReadView, StorageWriteBatch};
    use libp2p::identity::Keypair;

    fn random_peer() -> PeerId {
        PeerId::from_public_key(&Keypair::generate_ed25519().public())
    }

    /// How complete discovery reads this node as, the way ethrex computes it:
    /// the connections reported to it over the target it was started with.
    fn lookup_completion(
        inbound: usize,
        outbound: usize,
        target_peers: usize,
        beacon: bool,
    ) -> f64 {
        use crate::beacon::swarm::max_outbound_connections;

        let reservation = beacon.then(|| max_outbound_connections(target_peers) as usize);
        let reported = [
            (ConnectionDirection::Inbound, inbound),
            (ConnectionDirection::Outbound, outbound),
        ]
        .into_iter()
        .filter(|(direction, _)| paces_lookups(*direction, reservation.is_some()))
        .map(|(_, count)| count)
        .sum::<usize>();
        let target = reservation.unwrap_or(target_peers);
        if target == 0 {
            return 1.0;
        }
        (reported as f64 / target as f64).min(1.0)
    }

    #[test]
    fn inbound_peers_do_not_slow_the_crawl_while_outbound_slots_are_empty() {
        // The state that stalled the mainnet follower: inbound demand fills its
        // share of the table and no outbound slot is used. The dial loop is at
        // full rate there, so discovery has to keep finding it peers to dial.
        assert_eq!(lookup_completion(140, 0, 200, true), 0.0);
        // Half the reservation is half way, whatever the inbound share holds.
        assert_eq!(lookup_completion(140, 30, 200, true), 0.5);
        assert_eq!(lookup_completion(0, 30, 200, true), 0.5);
        // A full reservation is as far as the crawl can help: the swarm turns
        // away any further outbound connection.
        assert_eq!(lookup_completion(0, 60, 200, true), 1.0);
    }

    #[test]
    fn lean_paces_the_crawl_on_every_connection() {
        // No reservation, so nothing sets an inbound peer apart.
        assert_eq!(lookup_completion(50, 50, 200, false), 0.5);
        assert_eq!(lookup_completion(200, 0, 200, false), 1.0);
    }

    #[test]
    fn a_target_of_zero_asks_discovery_for_nothing() {
        assert_eq!(lookup_completion(0, 0, 0, true), 1.0);
        assert_eq!(lookup_completion(0, 0, 0, false), 1.0);
    }

    /// A peer id discovery can name: one that carries a secp256k1 key.
    fn discoverable_peer() -> PeerId {
        PeerId::from_public_key(&Keypair::generate_secp256k1().public())
    }

    fn has_reported(server: &P2PServer, peer: &PeerId) -> bool {
        server
            .discovery
            .as_ref()
            .expect("the test server runs discovery")
            .has_reported(peer)
    }

    #[tokio::test]
    async fn a_peer_reached_outbound_after_it_dialed_us_is_reported_then() {
        // Our dial was in flight when the peer's own landed, so its first
        // connection is inbound and its second outbound. Reporting first
        // connections only would leave it out for as long as it stays.
        let config = ethlambda_types::beacon::config::Config::mainnet();
        let mut server = crate::test_support::unconnected_beacon_server(config, 0).await;
        let peer = discoverable_peer();

        report_peer_connected(&mut server, &peer, ConnectionDirection::Inbound);
        assert!(
            !has_reported(&server, &peer),
            "beacon paces its lookups on outbound connections alone"
        );

        report_peer_connected(&mut server, &peer, ConnectionDirection::Outbound);
        assert!(has_reported(&server, &peer));

        report_peer_disconnected(&mut server, &peer);
        assert!(!has_reported(&server, &peer));
    }

    #[tokio::test]
    async fn a_peer_that_keeps_only_its_inbound_connection_is_no_longer_reported() {
        // Reported for its outbound connection, a peer that closes that one
        // and keeps the inbound one fills no outbound slot. Left reported, it
        // would count towards the reservation lookups are paced against.
        let config = ethlambda_types::beacon::config::Config::mainnet();
        let mut server = crate::test_support::unconnected_beacon_server(config, 0).await;
        let peer = discoverable_peer();

        report_peer_connected(&mut server, &peer, ConnectionDirection::Outbound);
        report_peer_connected(&mut server, &peer, ConnectionDirection::Inbound);
        assert!(has_reported(&server, &peer));

        // The inbound one closing changes nothing: the outbound slot is held.
        report_connection_closed(&mut server, &peer, ConnectionDirection::Inbound);
        assert!(has_reported(&server, &peer));

        report_peer_connected(&mut server, &peer, ConnectionDirection::Inbound);
        report_connection_closed(&mut server, &peer, ConnectionDirection::Outbound);
        assert!(!has_reported(&server, &peer));

        // Reaching it outbound again reports it again.
        report_peer_connected(&mut server, &peer, ConnectionDirection::Outbound);
        assert!(has_reported(&server, &peer));
    }

    #[tokio::test]
    async fn a_peer_with_two_outbound_connections_stays_reported_until_both_close() {
        let config = ethlambda_types::beacon::config::Config::mainnet();
        let mut server = crate::test_support::unconnected_beacon_server(config, 0).await;
        let peer = discoverable_peer();

        report_peer_connected(&mut server, &peer, ConnectionDirection::Outbound);
        report_peer_connected(&mut server, &peer, ConnectionDirection::Outbound);
        report_connection_closed(&mut server, &peer, ConnectionDirection::Outbound);
        assert!(has_reported(&server, &peer));

        // The last connection goes through the peer's disconnection.
        report_peer_disconnected(&mut server, &peer);
        assert!(!has_reported(&server, &peer));
        // A close reported for a peer no longer held changes nothing.
        report_connection_closed(&mut server, &peer, ConnectionDirection::Outbound);
        assert!(!has_reported(&server, &peer));
    }

    /// A queued candidate for `peer_id`. The queue reads nothing else.
    fn candidate(peer_id: PeerId) -> DiscoveredPeer {
        DiscoveredPeer {
            node_id: ethrex_common::H256::zero(),
            peer_id,
            addrs: vec![libp2p::Multiaddr::empty()],
            subnets: vec![],
            custody_group_count: None,
            record: Default::default(),
        }
    }

    #[test]
    fn the_queue_holds_a_peer_once_and_no_more_than_its_bound() {
        // What a run of hunts leaves behind when dialing does not keep pace:
        // more finds than the queue should hold, one of them offered twice.
        let peers: Vec<PeerId> = (0..MAX_QUEUED_CANDIDATES + 5)
            .map(|_| random_peer())
            .collect();
        let mut queue: Vec<DiscoveredPeer> = peers.iter().copied().map(candidate).collect();
        queue.insert(3, candidate(peers[0]));

        keep_the_best(&mut queue);

        let kept: Vec<PeerId> = queue.iter().map(|candidate| candidate.peer_id).collect();
        assert_eq!(
            kept,
            peers[..MAX_QUEUED_CANDIDATES],
            "the best placed stay, in order, each once"
        );
    }

    #[tokio::test]
    async fn the_served_record_is_saved_once_and_again_when_it_moves() {
        use ethrex_p2p::types::NodeRecord;
        use ethrex_rlp::decode::RLPDecode;

        let config = ethlambda_types::beacon::config::Config::mainnet();
        let server = crate::test_support::unconnected_beacon_server(config, 0).await;
        let saved = |server: &P2PServer| {
            let bytes = server.store.local_enr().expect("the saved ENR reads")?;
            Some(NodeRecord::decode(&bytes).expect("what was saved decodes"))
        };
        let writer = |server: &P2PServer| {
            let discovery = server.discovery.as_ref().expect("discovery runs");
            discovery.local_enr_writer().served_record()
        };
        assert_eq!(saved(&server), None);

        save_served_enr(&server);
        let first = saved(&server).expect("the startup record is saved");
        assert_eq!(first, writer(&server));

        // A fork boundary re-signs the record at the next `seq`, as IP voting
        // does: the next tick saves that one over the first.
        let mut moved = ethlambda_types::enr::EnrForkId::local();
        moved.fork_digest = [0xde, 0xad, 0xbe, 0xef];
        let discovery = server.discovery.as_ref().expect("discovery runs");
        discovery.local_enr_writer().publish_fork_id(&moved, None);
        save_served_enr(&server);

        let second = saved(&server).expect("saved");
        assert_eq!(second, writer(&server));
        assert_eq!(second.seq, first.seq + 1);
    }

    /// The record discovery serves, encoded as it is saved.
    fn served_bytes(server: &P2PServer) -> Vec<u8> {
        let discovery = server.discovery.as_ref().expect("discovery runs");
        discovery.local_enr_writer().served_record().encode_to_vec()
    }

    /// Move the served record to the next `seq`, as a fork boundary does.
    fn move_the_record(server: &P2PServer, fork_digest: [u8; 4]) {
        let mut moved = ethlambda_types::enr::EnrForkId::local();
        moved.fork_digest = fork_digest;
        let discovery = server.discovery.as_ref().expect("discovery runs");
        discovery.local_enr_writer().publish_fork_id(&moved, None);
    }

    /// A backend whose writes can be made to fail, as a full disk would make
    /// RocksDB's. Reads always go through.
    struct FailingWrites {
        inner: ethlambda_storage::backend::InMemoryBackend,
        failing: std::sync::atomic::AtomicBool,
    }

    type BackendError = Box<dyn std::error::Error + Send + Sync>;

    impl StorageBackend for FailingWrites {
        fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
            self.inner.begin_read()
        }

        fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, BackendError> {
            if self.failing.load(std::sync::atomic::Ordering::Acquire) {
                return Err("the backend refuses writes".into());
            }
            self.inner.begin_write()
        }
    }

    /// A beacon test server whose store sits on a [`FailingWrites`] backend,
    /// and that backend, to make its writes fail.
    async fn server_with_failing_writes() -> (P2PServer, std::sync::Arc<FailingWrites>) {
        let config = ethlambda_types::beacon::config::Config::mainnet();
        let mut server = crate::test_support::unconnected_beacon_server(config.clone(), 0).await;
        let backend = std::sync::Arc::new(FailingWrites {
            inner: ethlambda_storage::backend::InMemoryBackend::new(),
            failing: std::sync::atomic::AtomicBool::new(false),
        });
        // Bootstrapping writes, so the backend fails only once it is done.
        server.store = ethlambda_storage::Store::init_beacon(
            backend.clone(),
            config.genesis_time,
            config,
            ethlambda_types::primitives::H256::ZERO,
            ethlambda_types::checkpoint::Checkpoint::default(),
            0,
        );
        (server, backend)
    }

    /// Whether the served record is not the one last saved.
    fn unsaved(server: &P2PServer) -> bool {
        let discovery = server.discovery.as_ref().expect("discovery runs");
        discovery.local_enr_writer().unsaved_record().is_some()
    }

    /// The bytes the data directory holds for the served ENR.
    fn saved_bytes(server: &P2PServer) -> Option<Vec<u8>> {
        server.store.local_enr().expect("the saved ENR reads")
    }

    /// A save that fails must neither take the P2P actor down nor count as
    /// done, and dial ticks, which run up to
    /// [`MAX_DIAL_RATE_PER_SECOND`](super::super::MAX_DIAL_RATE_PER_SECOND)
    /// times a second, must not retry it (and warn) at that rate: they skip
    /// it until [`FAILED_ENR_SAVE_RETRY_INTERVAL`] has passed.
    #[tokio::test]
    async fn dial_ticks_retry_a_failed_save_once_the_interval_has_passed() {
        use std::sync::atomic::Ordering;

        let (server, backend) = server_with_failing_writes().await;
        save_served_enr(&server);
        let first = served_bytes(&server);
        assert_eq!(saved_bytes(&server), Some(first.clone()));

        // The record moves while the disk refuses writes.
        move_the_record(&server, [0xde, 0xad, 0xbe, 0xef]);
        backend.failing.store(true, Ordering::Release);
        let failed_at = Instant::now();
        save_served_enr_on_tick(&server, failed_at);
        assert!(unsaved(&server), "a failed save leaves the record unsaved");
        assert_eq!(saved_bytes(&server), Some(first.clone()));

        // The disk takes writes again, but the ticks inside the interval do
        // not try: the record staying unsaved is what shows they skipped it.
        backend.failing.store(false, Ordering::Release);
        let just_before = failed_at + FAILED_ENR_SAVE_RETRY_INTERVAL - Duration::from_millis(1);
        for now in [failed_at, just_before] {
            save_served_enr_on_tick(&server, now);
            assert!(
                unsaved(&server),
                "a tick {:?} after the failure skips the save",
                now - failed_at
            );
        }
        assert_eq!(saved_bytes(&server), Some(first));

        // Once the interval has passed, the next tick saves the moved record.
        save_served_enr_on_tick(&server, failed_at + FAILED_ENR_SAVE_RETRY_INTERVAL);
        assert!(!unsaved(&server));
        assert_eq!(saved_bytes(&server), Some(served_bytes(&server)));
    }

    /// The saves that happen once (startup, a fork boundary, shutdown) try at
    /// once whatever failed before, and a failed one holds dial ticks back as
    /// a failed tick does. A save that goes through ends the hold.
    #[tokio::test]
    async fn a_forced_save_tries_at_once_and_its_success_ends_the_hold() {
        use std::sync::atomic::Ordering;

        let (server, backend) = server_with_failing_writes().await;
        save_served_enr(&server);

        move_the_record(&server, [0xde, 0xad, 0xbe, 0xef]);
        backend.failing.store(true, Ordering::Release);
        save_served_enr(&server);
        assert!(unsaved(&server), "a failed save leaves the record unsaved");

        // The disk takes writes again. A tick is still held back by the
        // failed save, but a fork boundary's or the shutdown's save is not.
        backend.failing.store(false, Ordering::Release);
        save_served_enr_on_tick(&server, Instant::now());
        assert!(
            unsaved(&server),
            "a failed forced save holds ticks back too"
        );
        save_served_enr(&server);
        assert!(!unsaved(&server));
        assert_eq!(saved_bytes(&server), Some(served_bytes(&server)));

        // The success ended the hold: a record that moves again is saved by
        // the very next tick, well inside the interval the failure set.
        move_the_record(&server, [0xca, 0xfe, 0xba, 0xbe]);
        save_served_enr_on_tick(&server, Instant::now());
        assert!(!unsaved(&server));
        assert_eq!(saved_bytes(&server), Some(served_bytes(&server)));
    }

    /// A record that moves between the last dial tick and a graceful shutdown
    /// is saved by the actor's stop hook, with no tick after it. Discovery
    /// stops well inside the time the hook waits for it here, so no later IP
    /// vote can move the record past the save.
    #[tokio::test]
    async fn a_graceful_shutdown_saves_a_record_that_moved_after_the_last_tick() {
        use super::super::enr::ETH2_ENR_KEY;
        use libssz::SszEncode;
        use spawned_concurrency::tasks::ActorStart as _;

        let config = ethlambda_types::beacon::config::Config::mainnet();
        let server = crate::test_support::unconnected_beacon_server(config, 0).await;
        // As `P2P::spawn` does before starting the actor.
        save_served_enr(&server);
        let first = served_bytes(&server);
        let store = server.store.clone();
        let discovery = server.discovery.as_ref().expect("discovery runs");
        let discovery_server = discovery.server.clone();
        // The slot discovery serves from and the key it is signed with, kept
        // to edit the record once the actor owns its writer, as discv5's IP
        // voting does.
        let writer = discovery.local_enr_writer();
        let (slot, signer) = (writer.local_node.clone(), writer.signer);

        // Started bare, nothing schedules a dial tick: only the stop hook can
        // save what follows.
        let actor = server.start();
        let mut moved = ethlambda_types::enr::EnrForkId::local();
        moved.fork_digest = [0xde, 0xad, 0xbe, 0xef];
        let edited = slot
            .edit_record(&signer, |entries| {
                assert!(entries.set_extra(ETH2_ENR_KEY, moved.to_ssz()));
            })
            .expect("the record edits");
        assert_eq!(store.local_enr().expect("reads"), Some(first));

        actor.context().stop();
        actor.join().await;
        assert_eq!(
            store.local_enr().expect("reads"),
            Some(edited.record.encode_to_vec())
        );
        tokio::time::timeout(Duration::from_millis(100), discovery_server.join())
            .await
            .expect("discovery stopped with the P2P actor");
    }

    #[test]
    fn covered_subnets_unions_only_connected_peers() {
        let connected = random_peer();
        let gone = random_peer();
        let peer_attnets = HashMap::from([(connected, vec![1u64, 2]), (gone, vec![7u64])]);

        let covered = covered_subnets(
            &peer_attnets,
            &HashMap::from([(connected, ConnectionDirection::Inbound)]),
        );

        assert_eq!(covered, HashSet::from([1, 2]));
    }

    #[test]
    fn a_departed_peers_columns_stop_counting_as_covered() {
        // The case that stops the chain: what a peer custodied is only
        // reachable while that peer is connected, so a lookup aimed at a
        // column only a departed peer held gets an empty answer from
        // everyone. Counting it as supplied would keep the dial loop from
        // looking for a replacement.
        let connected = random_peer();
        let gone = random_peer();
        let peer_custody = HashMap::from([(connected, vec![47u64, 63]), (gone, vec![97u64])]);

        let counts = connected_peers_per_id(
            &peer_custody,
            &HashMap::from([(connected, ConnectionDirection::Inbound)]),
        );

        assert_eq!(counts, HashMap::from([(47, 1), (63, 1)]));
    }

    #[test]
    fn two_peers_custodying_the_same_column_count_as_two() {
        let first = random_peer();
        let second = random_peer();
        let peer_custody = HashMap::from([(first, vec![47u64]), (second, vec![47u64])]);
        let connected = HashMap::from([
            (first, ConnectionDirection::Inbound),
            (second, ConnectionDirection::Outbound),
        ]);

        let counts = connected_peers_per_id(&peer_custody, &connected);

        assert_eq!(counts, HashMap::from([(47, 2)]));
    }

    #[test]
    fn the_same_peer_listed_twice_for_a_column_counts_once() {
        // `metadata/3` is peer-supplied, so a duplicate in its own answer must
        // not inflate that one peer into two custodians.
        let peer = random_peer();
        let peer_custody = HashMap::from([(peer, vec![47u64, 47u64])]);
        let connected = HashMap::from([(peer, ConnectionDirection::Inbound)]);

        let counts = connected_peers_per_id(&peer_custody, &connected);

        assert_eq!(counts, HashMap::from([(47, 1)]));
    }

    /// A column already at the redundancy target is not a gap: dialing should
    /// not keep chasing coverage it already has.
    #[test]
    fn a_column_at_the_target_is_not_undersupplied() {
        let peers: Vec<PeerId> = (0..CUSTODY_REDUNDANCY_TARGET)
            .map(|_| random_peer())
            .collect();
        let peer_custody = peers.iter().map(|peer| (*peer, vec![9u64])).collect();
        let connected = peers
            .iter()
            .map(|peer| (*peer, ConnectionDirection::Inbound))
            .collect();

        let counts = connected_peers_per_id(&peer_custody, &connected);

        assert_eq!(
            counts.get(&9).copied().unwrap_or(0),
            CUSTODY_REDUNDANCY_TARGET
        );
    }

    /// One custodian short of the target must still read as a gap, so dialing
    /// keeps looking for one more.
    #[test]
    fn a_column_below_the_target_is_undersupplied() {
        let peers: Vec<PeerId> = (0..CUSTODY_REDUNDANCY_TARGET - 1)
            .map(|_| random_peer())
            .collect();
        let peer_custody = peers.iter().map(|peer| (*peer, vec![9u64])).collect();
        let connected = peers
            .iter()
            .map(|peer| (*peer, ConnectionDirection::Inbound))
            .collect();

        let counts = connected_peers_per_id(&peer_custody, &connected);

        assert!(counts.get(&9).copied().unwrap_or(0) < CUSTODY_REDUNDANCY_TARGET);
    }

    /// The mainnet-follower regression this budget exists for: the peer table
    /// was full, every slot held by an inbound peer, and the dial loop went
    /// quiet with its whole outbound reservation unused. Nothing was then left
    /// that could reach a peer serving a column the node needed.
    #[test]
    fn a_full_inbound_table_does_not_stop_the_loop_from_filling_the_reservation() {
        let budget = dial_budget_from(200, 200, 0, Some(60));

        assert_eq!(
            budget, DIALS_PER_TICK,
            "an idle outbound reservation has to keep the loop dialing"
        );
    }

    /// The reservation scales with the target, so the loop never chases slots
    /// the swarm would refuse. A flat 60 is what made a target of 50 keep
    /// dialing past it, and a target of 0 dial at all.
    #[test]
    fn the_reservation_follows_the_target() {
        use crate::beacon::swarm::max_outbound_connections;

        // At target, on the reservation that target derives: nothing left.
        assert_eq!(
            dial_budget_from(50, 50, 15, Some(max_outbound_connections(50) as usize)),
            0
        );
        // A flat 60-slot reservation would still read 45 short here and keep
        // dialing to 60 outbound peers, well past the 50 asked for.
        assert_eq!(max_outbound_connections(50), 15);
    }

    /// `--discovery.target-peers 0` is an explicit "hold no peers", so neither
    /// shortfall may ask for a dial. The reservation used to be a flat 60 and
    /// this case dialed against the operator.
    #[test]
    fn a_zero_target_never_dials() {
        use crate::beacon::swarm::max_outbound_connections;

        let reservation = max_outbound_connections(0) as usize;
        assert_eq!(reservation, 0);
        assert_eq!(dial_budget_from(0, 0, 0, Some(reservation)), 0);
    }

    #[test]
    fn a_filled_reservation_on_a_full_table_stops_the_loop() {
        // Both shortfalls closed, so there is nothing left to dial for. This is
        // the case the outbound clause must not defeat: it widens *when* to
        // dial, it does not make the loop dial forever.
        assert_eq!(dial_budget_from(200, 200, 60, Some(60)), 0);
    }

    #[test]
    fn the_outbound_shortfall_is_measured_against_outbound_peers_alone() {
        // The table is *at* target, so the total shortfall is zero and only the
        // outbound one can still ask for a dial. 200 inbound peers are not a
        // substitute for the 5 missing outbound ones, so the loop keeps going.
        // How fast it goes is `dial_interval`'s job, not the budget's.
        assert_eq!(dial_budget_from(200, 200, 55, Some(60)), DIALS_PER_TICK);
        // Fill that last shortfall and it stops, which is what makes the line
        // above about outbound rather than about always returning one.
        assert_eq!(dial_budget_from(200, 200, 60, Some(60)), 0);
    }

    #[test]
    fn lean_reserves_nothing_and_paces_on_the_total_alone() {
        // The lean swarm runs unlimited, so there is no reservation to chase
        // and a table at target stops the loop exactly as it always did.
        assert_eq!(dial_budget_from(50, 50, 0, None), 0);
        assert_eq!(dial_budget_from(50, 47, 0, None), DIALS_PER_TICK);
    }

    /// The floor is the rate the loop is asked for when it has nothing.
    #[test]
    fn a_node_with_no_peers_dials_at_the_configured_rate() {
        let interval = dial_interval(0.0);

        assert_eq!(interval, DIAL_INTERVAL_AT_ZERO_PEERS);
        // One dial per tick, so the tick rate *is* the dial rate.
        let per_second = 1_000_000 / interval.as_micros();
        assert_eq!(per_second as u64, super::super::MAX_DIAL_RATE_PER_SECOND);
    }

    #[test]
    fn a_full_table_paces_at_the_slow_end() {
        assert_eq!(dial_interval(1.0), DIAL_INTERVAL_AT_TARGET);
    }

    /// easeInOutCubic is symmetric about its midpoint, which is the property
    /// that makes it hold near the floor while the table is genuinely short
    /// instead of trading rate away linearly for every peer gained.
    #[test]
    fn the_curve_is_ethrex_ease_in_out_cubic() {
        let lower = DIAL_INTERVAL_AT_ZERO_PEERS.as_micros() as f64;
        let upper = DIAL_INTERVAL_AT_TARGET.as_micros() as f64;

        // Halfway along, easeInOutCubic is exactly 0.5.
        let midpoint = dial_interval(0.5).as_micros() as f64;
        assert!((midpoint - (lower + upper) / 2.0).abs() < 1.0);

        // A quarter in, it has spent only 1/16 of the range: 4 * 0.25^3.
        let quarter = dial_interval(0.25).as_micros() as f64;
        let expected = 0.0625 * (upper - lower) + lower;
        assert!((quarter - expected).abs() < 1.0, "{quarter} vs {expected}");

        // Still under a tenth of the way to the slow end at a quarter full,
        // where a linear ramp would already be a quarter of the way there.
        assert!(quarter < lower + (upper - lower) / 10.0);
    }

    #[test]
    fn the_curve_never_goes_backwards_and_stays_inside_its_bounds() {
        let mut previous = dial_interval(0.0);
        for step in 0..=100 {
            let interval = dial_interval(step as f64 / 100.0);
            assert!(interval >= previous, "interval fell at {step}");
            assert!(interval >= DIAL_INTERVAL_AT_ZERO_PEERS);
            assert!(interval <= DIAL_INTERVAL_AT_TARGET);
            previous = interval;
        }
    }

    /// Out-of-range input is clamped rather than extrapolated: a peer count
    /// above target would otherwise run the cubic past 1 and produce an
    /// interval longer than the slow end.
    #[test]
    fn progress_outside_the_unit_range_is_clamped() {
        assert_eq!(dial_interval(-1.0), DIAL_INTERVAL_AT_ZERO_PEERS);
        assert_eq!(dial_interval(4.2), DIAL_INTERVAL_AT_TARGET);
    }

    #[test]
    fn the_budget_never_exceeds_one_tick() {
        // A node at zero peers is short its whole target, and still opens one
        // dial per tick: the rate it recovers at is set by `dial_interval`, so
        // a large shortfall must not turn into a burst here.
        assert_eq!(dial_budget_from(200, 0, 0, Some(60)), DIALS_PER_TICK);
    }
}
