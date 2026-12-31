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
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use ethlambda_types::time::unix_now_ms;
use ethrex_common::H256;
use ethrex_p2p::discovery::{
    DiscoveryHandle, DiscoveryServer, PeerEvent, lookup_interval_function,
};
use ethrex_p2p::types::Node;
use ethrex_rlp::encode::RLPEncode;
use libp2p::PeerId;
use libp2p::swarm::{ConnectionId, dial_opts::DialOpts};
use lru::LruCache;
use spawned_concurrency::tasks::ActorRef;
use tokio::sync::mpsc;
use tracing::{trace, warn};

use super::admission::{DiscoveredPeer, LeanFilter, rank_candidates};
use super::enr::{compressed_public_key, record_is_keyed_by};
use super::node_id::node_id_from_peer_id;
use super::subnets::{MAX_HUNT_RESULTS, SubnetHunt, peers_per_subnet};
use super::{
    DIAL_INTERVAL_AT_TARGET, DIAL_INTERVAL_AT_ZERO_PEERS, DISCOVERY_CANDIDATE_BATCH,
    LocalEnrWriter, SpawnedDiscovery,
};
use crate::admission_limits::{DialClass, lean_max_connections};
use crate::beacon::messages::Goodbye;
use crate::swarm_adapter::{DialDenial, DialOutcome};
use crate::{ConnectionDirection, P2PServer, Wire, metrics};
use ethlambda_types::beacon::primitives::Epoch;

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
    /// Candidates this node's own limits refused to dial, until each is due to
    /// be tried again. See [`DeniedCandidates`].
    denied: DeniedCandidates,
    /// Candidates the swarm took a dial for, with the share it drew on, until
    /// the dial ends. Its limits can still refuse one once its connection is
    /// up, and the candidate is then kept for another try like one refused at
    /// once ([`on_dial_denied`]). By the dial's own id: the end of an earlier
    /// dial to a peer can reach the actor after it has dialed that peer again.
    dialing: HashMap<ConnectionId, (DiscoveredPeer, DialClass)>,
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
    /// The epoch each peer being dialed has to be judged again at, for the
    /// ones whose record disagrees with this node about the next fork. Taken
    /// when the connection is established.
    peer_fork_rechecks: HashMap<PeerId, Epoch>,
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
            denied: DeniedCandidates::default(),
            dialing: HashMap::new(),
            peer_attnets: HashMap::new(),
            peer_enrs: HashMap::new(),
            peer_fork_rechecks: HashMap::new(),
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

    /// Keep when a peer being dialed has to be judged again.
    pub(crate) fn note_fork_recheck(&mut self, peer_id: PeerId, epoch: Epoch) {
        self.peer_fork_rechecks.insert(peer_id, epoch);
    }

    /// Take the epoch a peer just connected has to be judged again at, if its
    /// record gave a reason to.
    pub(crate) fn take_fork_recheck(&mut self, peer_id: &PeerId) -> Option<Epoch> {
        self.peer_fork_rechecks.remove(peer_id)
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
/// only outbound connections are reported then ([`paces_lookups`]), and the
/// peers there is room for on lean ([`reachable_target`]).
pub(crate) fn lookup_target(wire: &Wire, target_peers: usize) -> usize {
    outbound_reservation(wire, target_peers).unwrap_or_else(|| reachable_target(wire, target_peers))
}

/// `target_peers`, or as much of it as the swarm has room for: a lean swarm
/// holds [`lean_max_connections`] whatever was asked for. Measured against
/// more than that, a full table would read as short for good, and both the
/// crawl and the dial loop would keep their fastest pace for peers nothing
/// will admit.
fn reachable_target(wire: &Wire, target_peers: usize) -> usize {
    if wire.is_beacon() {
        target_peers
    } else {
        lean_max_connections(target_peers) as usize
    }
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

/// How long the poll task waits after discovery offers nothing, which ends a
/// pass over the nodes it knows.
///
/// Not an end: ethrex then clears its tried set, so the next draw starts over
/// with every node it is not connected to, and discv5 keeps crawling
/// underneath. Doubled, up to [`CONTACT_POLL_IDLE_MAX`], for each pass in a row
/// that had next to nobody to dial ([`ContactPasses::end_pass`]).
///
/// Short, because on an empty table at startup this task is the only thing
/// asking whether the crawl has found anyone.
const CONTACT_POLL_IDLE: Duration = Duration::from_millis(250);

/// The longest wait between two passes, and so the most the poll can delay a
/// peer the crawl has just found.
const CONTACT_POLL_IDLE_MAX: Duration = Duration::from_secs(2);

/// How long [`ContactPasses`] remembers what a node came to.
const CONTACT_MEMORY: Duration = Duration::from_secs(60);

/// Record the attestation subnets `peer` says it is on, from its `MetaData`
/// answer.
///
/// A claim, kept beside the one in the peer's record and replacing it: nothing
/// counts a beacon peer towards a subnet by either (see
/// [`peers_per_subnet`]).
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
/// boundary, when `syncnets` or `cgc` is republished, at shutdown) do not wait
/// for it.
const FAILED_ENR_SAVE_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Save the record discovery serves to the data directory, if it is not the
/// one last saved, trying at once whatever an earlier save did.
///
/// Called once as the P2P actor starts, so the startup record is on disk
/// before the first tick; right after an edit of this crate's own moves the
/// record, as a fork boundary's republished `eth2` does; and once more when
/// the actor stops, after [`DiscoveryState::stop_server`], so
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

/// Drop what is kept about a peer for as long as it is connected or being
/// dialed.
///
/// Called from both teardown paths — a connection that closed and a dial that
/// never established — so no map can outlive the peers in it and nothing can
/// credit a subnet or a column to someone who left. Without discovery there are
/// no attnets to drop, but custody and coverage still go.
pub(crate) fn forget_discovered_peer(server: &mut P2PServer, peer_id: &PeerId) {
    if let Some(discovery) = server.discovery.as_mut() {
        discovery.peer_attnets.remove(peer_id);
        discovery.peer_enrs.remove(peer_id);
        discovery.peer_fork_rechecks.remove(peer_id);
    }
    // Custody is keyed by peer id and a peer id is a public key, so a returning
    // peer recomputes to the same set. Dropped anyway: the map is only ever
    // read for a connected peer, and keeping entries for departed ones would
    // grow it for the life of the process.
    server.peer_custody.remove(peer_id);
    server.peer_metadata.remove(peer_id);
    server.coverage.forget(peer_id);
    server.custody_ledger.forget(peer_id);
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
/// One, because [`dial_interval`] is what sets the rate. A batch per tick would
/// start all of its dials at the same moment, whatever the rate.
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
    let reachable = reachable_target(&server.wire, target_peers);
    let total = if reachable == 0 {
        1.0
    } else {
        server.connected_peers.len() as f64 / reachable as f64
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

/// Outbound connections open now, and the reservation they count against
/// (`None` on lean, which reserves nothing).
///
/// Connections rather than peers, and read off the ones open now rather than
/// off how each peer first connected: that is what the swarm counts. A peer
/// that dialed this node and was dialed back holds an outbound slot however it
/// started, and one whose outbound connection closed holds none though it
/// stays connected.
///
/// One accessor because [`dial_progress`] and [`dial_budget`] have to read the
/// same two numbers to stay in step: the rate a tick is paced at and the budget
/// that tick spends are the same policy asked twice, and the pair drifting
/// apart is how the mainnet follower stalled in the first place.
fn outbound_standing(server: &P2PServer, target_peers: usize) -> (usize, Option<usize>) {
    let outbound = server.lifecycles.open_connections().outbound;
    (outbound, outbound_reservation(&server.wire, target_peers))
}

/// How many more outbound connections the swarm would let this node establish
/// now. A dial past it can only end in this node refusing the peer it called.
///
/// Beacon's outbound connections have a ceiling of their own. Lean's have only
/// the total, so whatever inbound holds comes off it.
fn outbound_capacity(server: &P2PServer, target_peers: usize) -> usize {
    let open = server.lifecycles.open_connections();
    match outbound_reservation(&server.wire, target_peers) {
        Some(reservation) => reservation.saturating_sub(open.outbound),
        None => (lean_max_connections(target_peers) as usize).saturating_sub(open.total()),
    }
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
/// Beacon only, because the reservation is: lean caps inbound connections and
/// leaves the rest of the total to whoever dials, with no figure of its own to
/// fill.
///
/// And never past what the swarm would admit ([`outbound_capacity`]): a table
/// short of its target by inbound peers alone is short of something no dial can
/// add.
fn dial_budget(server: &P2PServer, target_peers: usize) -> usize {
    let (outbound, outbound_reservation) = outbound_standing(server, target_peers);
    dial_budget_from(
        reachable_target(&server.wire, target_peers),
        server.connected_peers.len(),
        outbound,
        outbound_reservation,
    )
    .min(outbound_capacity(server, target_peers))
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

/// What one tick of the dial loop did, which [`next_dial_tick`] paces the next
/// one on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DialTick {
    /// Started a dial.
    Dialed,
    /// Tried one that was refused on the spot. The candidates behind it are
    /// still waiting for their turn.
    Refused,
    /// Too soon after the last dial: come back in this long.
    TooSoon(Duration),
    /// Had nobody to dial, or no room to.
    Idle,
}

/// One tick of the dial loop at `now`.
///
/// `target_peers` is the running loop's own [`DiscoveryState::target_peers`],
/// read by the caller that already had to check discovery is on.
pub(crate) async fn dial_tick(
    server: &mut P2PServer,
    target_peers: usize,
    now: Instant,
) -> DialTick {
    // Read once, and spent below. Nothing in between can move it: the one
    // `.await` left in this tick is the dial itself, and the `&mut P2PServer`
    // borrow held across it keeps any swarm event from touching
    // `connected_peers` for the length of the tick.
    let budget = dial_budget(server, target_peers);
    // Before the early return, so a loop with no budget tells the hunt to
    // stand down rather than leaving it walking for peers nobody will dial.
    if let Some(discovery) = server.discovery.as_ref() {
        let peers_on = peers_per_subnet(server, &discovery.peer_attnets);
        discovery.hunt.update(&peers_on, budget > 0);
    }
    if budget == 0 {
        return DialTick::Idle;
    }
    refill_candidates(server, now);
    let Some(discovery) = server.discovery.as_mut() else {
        return DialTick::Idle;
    };

    // One dial per tick, paced by `dial_interval`. Finding a peer with room is
    // a numbers game — a well-connected beacon node completes the handshake and
    // answers `Goodbye(129)`, "too many peers", within the same millisecond —
    // and the rate is what wins it. That rate used to be smuggled into the
    // batch size because the tick itself was a flat 5s; it is in the tick now.
    let alone = server.connected_peers.is_empty();
    while discovery.candidates.front().is_some_and(|candidate| {
        candidate.peer_id == discovery.local_peer_id
            || server.connected_peers.contains_key(&candidate.peer_id)
            || server.redial_holds.is_held(&candidate.peer_id, alone, now)
    }) {
        discovery.candidates.pop_front();
    }
    if discovery.candidates.is_empty() {
        return DialTick::Idle;
    }
    // After the queue, so a tick with nobody to dial takes no start from a
    // bootnode waiting for one.
    if let Err(wait) = server.dial_pacer.try_start(now) {
        return DialTick::TooSoon(wait);
    }
    let Some(candidate) = discovery.candidates.pop_front() else {
        return DialTick::Idle;
    };
    trace!(
        peer_id = %candidate.peer_id,
        subnets = ?candidate.subnets,
        "Dialing discovered peer"
    );
    // The candidate has already been popped, so this is the only chance to
    // record its subnets for this draw, and the refusal the swarm gives back is
    // what decides whether recording them is right.
    let (outcome, class, dial) = dial_candidate(server, &candidate).await;
    match outcome {
        // Nothing in flight and nothing coming, so `forget_discovered_peer`
        // would never run: recording the subnets here would leave the count of
        // what this node's peers advertise including one we never reach. Nor
        // would the same dial fare any better later.
        DialOutcome::Unreachable => DialTick::Refused,
        // Nothing in flight either, but the refusal was this node's own and
        // does not last. Discovery has marked the peer tried, so nobody else would
        // bring it back: a hunt leaves it out for minutes, and the crawl until
        // it has been through everyone.
        DialOutcome::Denied(_) => {
            if let Some(discovery) = server.discovery.as_mut() {
                discovery.denied.hold(candidate, now);
            }
            DialTick::Refused
        }
        // A dial to this peer is already in flight, from the bootnode path.
        // Recording is still right: that attempt has a terminal event coming,
        // which tears the entry down. Skipping it is what would drift, and
        // permanently — the peer connects, covers subnets, and nothing ever
        // counts them, so the dial loop keeps hunting for coverage it already
        // has.
        DialOutcome::AlreadyInProgress => {
            record_dialed(server, candidate);
            DialTick::Refused
        }
        DialOutcome::Queued => {
            metrics::inc_discovered_peers_dialed();
            if let Some(discovery) = server.discovery.as_mut()
                && discovery.dialing.len() < MAX_DIALS_REMEMBERED
            {
                discovery.dialing.insert(dial, (candidate.clone(), class));
            }
            record_dialed(server, candidate);
            DialTick::Dialed
        }
    }
}

/// Dials whose candidate is kept until they end, well over the most the dial
/// budget lets be in flight at once.
const MAX_DIALS_REMEMBERED: usize = 1_024;

/// Note that `dial` ended: it connected, or failed.
pub(crate) fn dial_ended(server: &mut P2PServer, dial: &ConnectionId) {
    if let Some(discovery) = server.discovery.as_mut() {
        discovery.dialing.remove(dial);
    }
}

/// `dial`, which the swarm took, refused by this node's own limits once its
/// connection was up, as `connection_limits` and [`AdmissionLimits`] can do
/// for an established connection. It is a refusal like one made before the
/// dial went out, and handled the same way: counted by class and limit, a
/// discovered candidate kept for its back-off, a bootnode dialed again after
/// its own.
///
/// The class is the one the dial was submitted under. The crawl dials a
/// bootnode it found like any other candidate, so being a bootnode says
/// nothing by itself: `dialing` holds what the crawl submitted, and a dial to
/// a bootnode it does not hold is the bootnode timer's. Told apart by the
/// dial's id and not by the peer, which the other of the two may have dialed
/// again before this refusal was handled.
///
/// [`AdmissionLimits`]: crate::admission_limits::AdmissionLimits
pub(crate) fn on_dial_denied(
    server: &mut P2PServer,
    peer_id: PeerId,
    dial: ConnectionId,
    denial: DialDenial,
    now: Instant,
) -> DeniedDial {
    let dialed = server
        .discovery
        .as_mut()
        .and_then(|discovery| discovery.dialing.remove(&dial));
    let connected = server.connected_peers.contains_key(&peer_id);
    if !connected {
        forget_discovered_peer(server, &peer_id);
    }
    let is_bootnode = server.bootnode_addrs.contains_key(&peer_id);
    let class = dialed
        .as_ref()
        .map(|(_, class)| *class)
        .or(is_bootnode.then_some(DialClass::Bootnode));
    if let Some(class) = class {
        metrics::inc_dials_denied(class.as_str(), denial.as_str());
    }
    let mut denied = DeniedDial {
        class,
        redial_in: None,
    };
    if connected {
        return denied;
    }
    if let Some((candidate, _)) = dialed
        && let Some(discovery) = server.discovery.as_mut()
    {
        discovery.denied.hold(candidate, now);
    }
    if is_bootnode {
        denied.redial_in = Some(server.bootnode_dials.note_denied(peer_id));
    }
    denied
}

/// What [`on_dial_denied`] made of a refused dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DeniedDial {
    /// The class it was submitted under, and counted as. `None` for a dial
    /// nothing here submitted.
    pub(crate) class: Option<DialClass>,
    /// How long until the bootnode, if the peer is one, is to be dialed again.
    pub(crate) redial_in: Option<Duration>,
}

/// Dial `candidate` out of the share of the budget its purpose gives it.
/// Returns what became of the dial, the share, and the id the swarm reports the
/// dial's end under.
///
/// One that fills a gap goes first to the slots kept for that, and falls back
/// to the crawl's when they are taken: on a node short of columns most
/// candidates fill one, and holding them all to the smaller share would slow
/// the very search that share protects. The fallback runs the one way only. The
/// crawl never reaches into the slots kept for gaps.
async fn dial_candidate(
    server: &P2PServer,
    candidate: &DiscoveredPeer,
) -> (DialOutcome, DialClass, ConnectionId) {
    // One `DialOpts` carrying every address, not one dial per address: libp2p
    // works through them within the attempt, which is what lets a live TCP
    // address rescue a peer whose advertised QUIC port does not answer.
    let opts = || {
        DialOpts::peer_id(candidate.peer_id)
            .addresses(candidate.addrs.clone())
            .build()
    };
    let swarm = &server.swarm_handle;
    if fills_a_gap(server, candidate) {
        let opts = opts();
        let dial = opts.connection_id();
        let outcome = swarm.dial_outcome(opts, DialClass::Targeted).await;
        if outcome != DialOutcome::Denied(DialDenial::ClassBudget) {
            return (outcome, DialClass::Targeted, dial);
        }
    }
    let opts = opts();
    let dial = opts.connection_id();
    let outcome = swarm.dial_outcome(opts, DialClass::Ordinary).await;
    (outcome, DialClass::Ordinary, dial)
}

/// Whether `candidate` claims a subnet the hunt is looking for or a column this
/// node is short of, going by its record.
fn fills_a_gap(server: &P2PServer, candidate: &DiscoveredPeer) -> bool {
    let wanted_subnets = server
        .discovery
        .as_ref()
        .map(|discovery| discovery.hunt.wanted())
        .unwrap_or_default();
    if candidate
        .subnets
        .iter()
        .any(|subnet| wanted_subnets.contains(subnet))
    {
        return true;
    }
    let wanted_columns = undersupplied_custody_columns(server);
    !wanted_columns.is_empty() && candidate.custody_coverage(&wanted_columns) > 0
}

/// Keep what `candidate`'s record said for as long as it is being dialed or
/// connected.
fn record_dialed(server: &mut P2PServer, candidate: DiscoveredPeer) {
    // Seed custody from the record while we have it. `metadata/3` overwrites
    // this with the peer's own current answer once it replies; until then a
    // stale hint still aims a request far better than a random peer does.
    if let Some(count) = candidate.custody_group_count {
        crate::req_resp::handlers::seed_peer_custody(server, candidate.peer_id, count);
    }
    if let Some(discovery) = server.discovery.as_mut() {
        discovery
            .peer_attnets
            .insert(candidate.peer_id, candidate.subnets);
        if let Some(epoch) = candidate.fork_recheck {
            discovery.note_fork_recheck(candidate.peer_id, epoch);
        }
        // Encoded here, for a peer actually dialed, rather than at
        // admission for every candidate.
        if let Ok(enr) = candidate.record.enr_url() {
            discovery.peer_enrs.insert(candidate.peer_id, enr);
        }
    }
}

/// How long to wait after a tick that went as `tick`.
///
/// On the pacing curve ([`dial_interval`]) while there are candidates to work
/// through: near [`MAX_DIAL_RATE_PER_SECOND`](super::MAX_DIAL_RATE_PER_SECOND)
/// while short of peers, easing off as they arrive.
///
/// A tick that found nobody is not one that should come back in 20 ms, and the
/// curve cannot say so: it reads a shortfall against `target_peers`, and a
/// network that has fewer peers than that to offer — every lean devnet, against
/// a default target of [`super::DEFAULT_DISCOVERY_TARGET_PEERS`] — leaves the
/// shortfall open forever. So it waits [`DIAL_INTERVAL_AT_TARGET`], or less
/// when a refused candidate is due sooner.
pub(crate) fn next_dial_tick(
    server: &P2PServer,
    target_peers: usize,
    tick: DialTick,
    now: Instant,
) -> Duration {
    match tick {
        DialTick::Dialed | DialTick::Refused => dial_interval(dial_progress(server, target_peers)),
        DialTick::TooSoon(wait) => wait,
        DialTick::Idle => server
            .discovery
            .as_ref()
            .and_then(|discovery| discovery.denied.next_due())
            .map_or(DIAL_INTERVAL_AT_TARGET, |due| {
                due.saturating_duration_since(now)
                    .clamp(DIAL_INTERVAL_AT_ZERO_PEERS, DIAL_INTERVAL_AT_TARGET)
            }),
    }
}

/// The first wait before a dial this node's own limits refused is tried again,
/// doubled for each refusal in a row.
const DENIED_RETRY: Duration = Duration::from_secs(1);

/// How many refusals in a row a discovered candidate is kept through, about a
/// minute of them. One whose whole prefix is taken stays refused for as long as
/// its neighbours stay connected, and there is no shortage of others.
const MAX_DENIALS: u32 = 6;

/// The wait after `denials` refusals in a row.
fn denied_backoff(denials: u32) -> Duration {
    DENIED_RETRY * 2u32.pow(denials.saturating_sub(1).min(MAX_DENIALS))
}

/// Discovered candidates whose dial this node's own limits refused, each
/// waiting out its back-off.
///
/// A candidate reaches the dial loop once: discovery marks it tried on the way
/// out, and the swarm reports a refused dial to nobody but its caller. Dropped
/// here it would be gone until the crawl offered it again, and while the budget
/// is full that is every candidate drawn.
#[derive(Debug, Default)]
struct DeniedCandidates(Vec<(Instant, DiscoveredPeer)>);

impl DeniedCandidates {
    /// Keep `candidate` until it is due again. It is dropped, and counted, once
    /// refused [`MAX_DENIALS`] times in a row, or when as many as the queue
    /// itself may hold are waiting already.
    fn hold(&mut self, mut candidate: DiscoveredPeer, now: Instant) {
        candidate.denials += 1;
        if candidate.denials > MAX_DENIALS || self.0.len() >= MAX_QUEUED_CANDIDATES {
            metrics::inc_denied_candidates_dropped();
            return;
        }
        let due = now + denied_backoff(candidate.denials);
        self.0.push((due, candidate));
    }

    /// Whether `peer` is waiting here, so that a second offer of it is not
    /// queued beside this one.
    fn is_held(&self, peer: &PeerId) -> bool {
        self.0
            .iter()
            .any(|(_, candidate)| candidate.peer_id == *peer)
    }

    fn take_due(&mut self, now: Instant) -> Vec<DiscoveredPeer> {
        let (due, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.0)
            .into_iter()
            .partition(|(at, _)| *at <= now);
        self.0 = waiting;
        due.into_iter().map(|(_, candidate)| candidate).collect()
    }

    fn next_due(&self) -> Option<Instant> {
        self.0.iter().map(|(due, _)| *due).min()
    }
}

/// How long a peer that said `goodbye` is not dialed, or `None` when its reason
/// does not hold it back. Prysm's waits (`backOffTime` in `rpc_goodbye.go`),
/// which has no code 252 and is followed here as if it were 251.
fn goodbye_backoff(goodbye: Goodbye) -> Option<Duration> {
    const MINUTE: Duration = Duration::from_secs(60);
    const HOUR: Duration = Duration::from_secs(60 * 60);
    match goodbye.reason_label() {
        "irrelevant_network" | "unable_to_verify_network" => Some(24 * HOUR),
        "bad_score" | "banned" | "banned_ip" => Some(2 * HOUR),
        "client_shutdown" => Some(HOUR),
        "too_many_peers" => Some(5 * MINUTE),
        "fault" => Some(2 * MINUTE),
        _ => None,
    }
}

/// How many peers' goodbyes are remembered, the latest ones.
const MAX_REDIAL_HOLDS: NonZeroUsize = NonZeroUsize::new(4096).expect("non-zero");

/// The peers that said `Goodbye`, each with when it may be dialed again
/// ([`goodbye_backoff`]). Holds back this node's own dials only: a peer that
/// dials in is as welcome as any other.
#[derive(Debug)]
pub(crate) struct RedialHolds(LruCache<PeerId, Instant>);

impl Default for RedialHolds {
    fn default() -> Self {
        Self(LruCache::new(MAX_REDIAL_HOLDS))
    }
}

impl RedialHolds {
    /// Note that `peer` said `goodbye` at `now`. It does not shorten a hold the
    /// peer is under already.
    pub(crate) fn note_goodbye(&mut self, peer: PeerId, goodbye: Goodbye, now: Instant) {
        let Some(backoff) = goodbye_backoff(goodbye) else {
            return;
        };
        let until = now + backoff;
        let until = self.0.get(&peer).map_or(until, |held| until.max(*held));
        self.0.put(peer, until);
    }

    /// Forget `peer`'s goodbye: it is back, and its `Status` was accepted. A
    /// bootnode that restarted would otherwise stay undialed for the rest of
    /// the hour the next time its connection drops.
    pub(crate) fn clear(&mut self, peer: &PeerId) {
        self.0.pop(peer);
    }

    /// Whether `peer` is not to be dialed yet at `now`, by a node that is
    /// `alone`, connected to nobody, or not. Alone, no hold counts: after a
    /// restart of the whole network every peer may be held for an hour, and
    /// nobody would dial.
    pub(crate) fn is_held(&self, peer: &PeerId, alone: bool, now: Instant) -> bool {
        !alone && self.0.peek(peer).is_some_and(|until| *until > now)
    }
}

/// Spaces the dials this node starts, the crawl's and the bootnodes' alike, at
/// least [`DIAL_INTERVAL_AT_ZERO_PEERS`] apart.
#[derive(Debug, Default)]
pub(crate) struct DialPacer {
    /// The first moment nobody has claimed.
    next_start: Option<Instant>,
    /// When the last dial did start.
    last_start: Option<Instant>,
}

impl DialPacer {
    /// Claim `now` for a dial, or say how long until a start is free.
    fn try_start(&mut self, now: Instant) -> Result<(), Duration> {
        if let Some(next) = self.next_start
            && next > now
        {
            return Err(next - now);
        }
        self.started(now);
        Ok(())
    }

    /// Claim the first free start, and say when it is.
    fn reserve(&mut self, now: Instant) -> Instant {
        let start = self.next_start.map_or(now, |next| next.max(now));
        self.next_start = Some(start + DIAL_INTERVAL_AT_ZERO_PEERS);
        start
    }

    /// Start a dial at `now`, the moment [`Self::reserve`] gave it having
    /// come, or say how long until it may. Timers fire late, two of them can
    /// fire one right after the other, and each would find its moment passed:
    /// the floor is kept between the dials themselves.
    fn start_reserved(&mut self, now: Instant) -> Result<(), Duration> {
        if let Some(last) = self.last_start {
            let free = last + DIAL_INTERVAL_AT_ZERO_PEERS;
            if free > now {
                return Err(free - now);
            }
        }
        self.started(now);
        Ok(())
    }

    fn started(&mut self, now: Instant) {
        self.last_start = Some(now);
        let floor = now + DIAL_INTERVAL_AT_ZERO_PEERS;
        self.next_start = Some(self.next_start.map_or(floor, |next| next.max(floor)));
    }
}

/// How long after a bootnode's connection closed, or its dial failed, it is
/// dialed again. Also the longest wait between refused attempts.
pub(crate) const PEER_REDIAL_INTERVAL: Duration = Duration::from_secs(12);

/// Where each bootnode waiting to be dialed stands.
#[derive(Debug, Default)]
pub(crate) struct BootnodeDials(HashMap<PeerId, BootnodeDial>);

#[derive(Debug, Default)]
struct BootnodeDial {
    /// A timer is set for it. Two events can each ask for a redial of the same
    /// bootnode, and one of them is enough.
    armed: bool,
    /// The start the pacer gave it.
    start: Option<Instant>,
    /// Refusals in a row.
    denials: u32,
}

impl BootnodeDials {
    /// Note that a timer is about to be set for `peer_id`. Returns whether to
    /// set it: `false` when one is set already.
    pub(crate) fn arm(&mut self, peer_id: PeerId) -> bool {
        let dial = self.0.entry(peer_id).or_default();
        !std::mem::replace(&mut dial.armed, true)
    }

    /// Note that a dial to `peer_id` the swarm took was refused by this node's
    /// own limits once its connection was up, and say how long until it is
    /// tried again: refusals in a row double the wait, whether they came
    /// before the dial went out or after.
    pub(crate) fn note_denied(&mut self, peer_id: PeerId) -> Duration {
        let dial = self.0.entry(peer_id).or_default();
        dial.denials = dial.denials.saturating_add(1);
        denied_backoff(dial.denials).min(PEER_REDIAL_INTERVAL)
    }

    /// The refusals in a row of `peer_id`'s dials.
    #[cfg(test)]
    pub(crate) fn denials(&self, peer_id: &PeerId) -> u32 {
        self.0.get(peer_id).map_or(0, |dial| dial.denials)
    }

    /// Note that a dial to `peer_id` connected, or failed for a reason of the
    /// peer's: refusals in a row have ended.
    pub(crate) fn settled(&mut self, peer_id: &PeerId) {
        if let Some(dial) = self.0.get_mut(peer_id) {
            dial.denials = 0;
        }
    }
}

/// Dial bootnode `peer_id` at `now`, its timer having fired. Returns how long
/// until it has to be tried again, or `None` when nothing more is owed: it is
/// connected, or a dial is in flight whose own end asks for the next one.
///
/// Needs no discovery: a node peering from its bootnode list alone has no other
/// way to a peer, so a refused bootnode dropped here would be gone for good.
/// Never given up on for the same reason, however often it is refused, though
/// one that said `Goodbye` waits out its hold ([`RedialHolds`]).
pub(crate) async fn dial_bootnode(
    server: &mut P2PServer,
    peer_id: PeerId,
    now: Instant,
) -> Option<Duration> {
    let addrs = server.bootnode_addrs.get(&peer_id)?.clone();
    let dial = server.bootnode_dials.0.entry(peer_id).or_default();
    dial.armed = false;
    if server.connected_peers.contains_key(&peer_id) {
        server.bootnode_dials.0.remove(&peer_id);
        return None;
    }
    // Asked again at the usual interval rather than once its hold is over, since
    // the hold stops counting when the last peer leaves.
    let alone = server.connected_peers.is_empty();
    if server.redial_holds.is_held(&peer_id, alone, now) {
        return Some(PEER_REDIAL_INTERVAL);
    }
    // Nor past what the swarm would admit: the bootnode would answer only for
    // this node to hang up on it.
    if outbound_capacity(server, server.target_peers) == 0 {
        return Some(PEER_REDIAL_INTERVAL);
    }
    let dial = server.bootnode_dials.0.entry(peer_id).or_default();
    // A start of its own, so a list dialed at once at startup goes out one by
    // one, and so the crawl, which asks for a start every few milliseconds,
    // cannot keep taking the one this is waiting for.
    let pacer = &mut server.dial_pacer;
    let start = *dial.start.get_or_insert_with(|| pacer.reserve(now));
    if start > now {
        return Some(start - now);
    }
    if let Err(wait) = pacer.start_reserved(now) {
        return Some(wait);
    }
    dial.start = None;
    trace!(%peer_id, "Dialing bootnode");
    let opts = DialOpts::peer_id(peer_id).addresses(addrs).build();
    let outcome = server
        .swarm_handle
        .dial_outcome(opts, DialClass::Bootnode)
        .await;
    let dial = server.bootnode_dials.0.entry(peer_id).or_default();
    match outcome {
        // Its refusals in a row are kept: the swarm's limits may still refuse
        // the dial once its connection is up ([`on_dial_denied`]).
        DialOutcome::Queued | DialOutcome::AlreadyInProgress => None,
        DialOutcome::Denied(_) => {
            dial.denials = dial.denials.saturating_add(1);
            Some(denied_backoff(dial.denials).min(PEER_REDIAL_INTERVAL))
        }
        DialOutcome::Unreachable => Some(PEER_REDIAL_INTERVAL),
    }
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
///
/// A candidate held after a refused dial comes back in once it is due, and is
/// ranked with the rest.
fn refill_candidates(server: &mut P2PServer, now: Instant) {
    let Some(discovery) = server.discovery.as_mut() else {
        return;
    };
    let mut admitted = discovery.hunt.drain_found();
    admitted.extend(discovery.denied.take_due(now));
    if discovery.candidates.is_empty() {
        while let Ok(peer) = discovery.contacts.try_recv() {
            admitted.push(peer);
        }
    }
    admitted.retain(|peer| !discovery.denied.is_held(&peer.peer_id));
    if admitted.is_empty() {
        return;
    }
    admitted.extend(discovery.candidates.drain(..));
    let wanted_subnets = discovery.hunt.wanted();
    let covered = server
        .discovery
        .as_ref()
        .map_or_else(HashSet::new, |discovery| {
            covered_subnets(server, &discovery.peer_attnets)
        });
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
/// Once a pass is over, the next one draws the same nodes again, so the task
/// waits longer between passes with next to nobody to dial, and does not look
/// again for the record of a node that had none ([`ContactPasses`]).
///
/// The task ends when the receiver does, which is when the `P2PServer` holding
/// [`DiscoveryState`] is dropped.
fn spawn_contact_poll(
    handle: DiscoveryHandle,
    filter: LeanFilter,
) -> mpsc::Receiver<DiscoveredPeer> {
    let (contacts, receiver) = mpsc::channel(DISCOVERY_CANDIDATE_BATCH);
    tokio::spawn(async move {
        let mut passes = ContactPasses::new(Instant::now());
        while let Ok(permit) = contacts.reserve().await {
            let Some(node) = handle.next_dial_candidate().await else {
                drop(permit);
                tokio::time::sleep(passes.end_pass(Instant::now())).await;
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
            } else if passes.missed.contains(&node_id) {
                None
            } else {
                let refiled = refile_from_discovery(&handle, &filter, &node).await;
                if refiled.is_none() {
                    passes.missed.insert(node_id);
                }
                refiled
            };
            if let Some(peer) = peer {
                passes.offer(node_id);
                permit.send(peer);
            }
        }
    });
    receiver
}

/// What [`spawn_contact_poll`]'s passes over discovery's nodes came to lately.
///
/// Both sets are emptied at the end of a pass, once every [`CONTACT_MEMORY`],
/// which is what bounds them: they hold no more nodes than discovery offers in
/// that time.
struct ContactPasses {
    /// Nodes with nothing filed and no record to file. Most of what discovery
    /// offers on a small network: its pool keeps every node it has heard of,
    /// those of other networks included, long after dropping their contacts.
    /// Forgetting one late costs nothing, since a record that arrives for it is
    /// filed by the filter, and a filed node is not looked up here.
    missed: HashSet<H256>,
    /// Nodes handed to the dial loop.
    offered: HashSet<H256>,
    forget_at: Instant,
    /// Whether this pass has offered a node that was not in `offered`.
    found_new: bool,
    /// How many nodes this pass has offered.
    offers: usize,
    idle: Duration,
}

impl ContactPasses {
    fn new(now: Instant) -> Self {
        Self {
            missed: HashSet::new(),
            offered: HashSet::new(),
            forget_at: now + CONTACT_MEMORY,
            found_new: false,
            offers: 0,
            idle: CONTACT_POLL_IDLE,
        }
    }

    fn offer(&mut self, node_id: H256) {
        self.found_new |= self.offered.insert(node_id);
        self.offers += 1;
    }

    /// Close a pass, and say how long to wait before the next.
    ///
    /// Longer each time, unless the pass offered somebody new, or enough peers
    /// to fill the channel. The dial loop's own rate paces a pass like that
    /// one, and dialing the same peers again soon is worth it: those that were
    /// full a moment ago may have room now. A handful of known peers is not
    /// worth drawing the whole pool again for.
    fn end_pass(&mut self, now: Instant) -> Duration {
        let filled = std::mem::take(&mut self.offers) >= DISCOVERY_CANDIDATE_BATCH;
        if std::mem::take(&mut self.found_new) || filled {
            self.idle = CONTACT_POLL_IDLE;
        }
        if now >= self.forget_at {
            self.missed.clear();
            self.offered.clear();
            self.forget_at = now + CONTACT_MEMORY;
        }
        let idle = self.idle;
        self.idle = (idle * 2).min(CONTACT_POLL_IDLE_MAX);
        idle
    }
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

/// The columns this node samples that fewer than
/// [`CUSTODY_REDUNDANCY_TARGET`] connected peers can be counted on for.
///
/// Empty on lean, which samples nothing, and empty on a beacon node whose
/// peers already supply every sampled column at the target, which is what
/// lets the ranking skip the per-candidate custody shuffle entirely in the
/// common case.
///
/// Custody alone does not count a peer. It is computed from a number the peer
/// wrote in its own record, and one that writes 128 is a custodian of every
/// column for free: ten of them would fill every target and end the search with
/// nobody to ask. So a custodian also has to have given a `Status` on this
/// fork, and to be seen doing its job: on the topic the column's sidecars are
/// published on, or having delivered the column before. And it stops counting
/// while the column is cooling down for it, which is when it has just shown it
/// does not have it. Nor does one on its way out count, or one whose `Status`
/// says its columns start past the slot after the current one: it has said it
/// serves none of the blocks to come, however far off the slot it names.
///
/// Every condition errs towards dialing: the cost of calling a supplied column
/// short is one dial aimed at a peer that would have been worth dialing anyway.
fn undersupplied_custody_columns(server: &P2PServer) -> HashSet<u64> {
    let Some(wire) = server.wire.beacon() else {
        return HashSet::new();
    };
    // The wall clock's digest, as for the subnets (see `peers_per_subnet`).
    let digest = crate::beacon::transition::wall_clock_digest(wire, unix_now_ms());
    let now = Instant::now();
    // A slot of room for a peer whose clock runs ahead of this node's.
    let next_slot = wire.wall_slot().saturating_add(1);
    let (coverage, ledger, lifecycles) =
        (&server.coverage, &server.custody_ledger, &server.lifecycles);
    let supplies = |peer: &PeerId, column: u64| {
        (coverage.is_on_column(peer, digest, column) || ledger.has_delivered(peer, column))
            && !ledger.is_cooling(peer, column, now)
    };
    // One pass over what each peer custodies, rather than one over the peers
    // for each column: a supernode samples all 128, and this runs every tick.
    let mut short: HashMap<u64, usize> = wire
        .custody_columns
        .iter()
        .map(|column| (*column, CUSTODY_REDUNDANCY_TARGET))
        .collect();
    for (peer, custody) in &server.peer_custody {
        if !server.connected_peers.contains_key(peer)
            || !coverage.has_status_on(peer, digest)
            || lifecycles.is_closing(peer)
            || !ledger.claims_to_serve(peer, next_slot)
        {
            continue;
        }
        for &column in custody {
            if let Some(missing) = short.get_mut(&column)
                && supplies(peer, column)
            {
                *missing = missing.saturating_sub(1);
            }
        }
    }
    short.retain(|_, missing| *missing > 0);
    short.into_keys().collect()
}

/// How many connected peers list each id in `by_peer`.
///
/// A peer's own list is deduplicated before it contributes, so an id listed
/// twice for the same peer (which should not happen, but the list is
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

/// Attestation subnets at least one connected peer is on, counted the way the
/// subnet hunt counts them ([`peers_per_subnet`]).
fn covered_subnets(server: &P2PServer, peer_attnets: &HashMap<PeerId, Vec<u64>>) -> HashSet<u64> {
    peers_per_subnet(server, peer_attnets).into_keys().collect()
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

    #[test]
    fn the_contact_poll_slows_down_only_while_there_is_next_to_nobody_to_dial() {
        let start = Instant::now();
        let mut passes = ContactPasses::new(start);
        let (known, newcomer) = (H256::repeat_byte(1), H256::repeat_byte(2));

        passes.offer(known);
        assert_eq!(passes.end_pass(start), CONTACT_POLL_IDLE);
        // The same peer again, or nobody at all, is no news.
        passes.offer(known);
        assert_eq!(passes.end_pass(start), CONTACT_POLL_IDLE * 2);
        assert_eq!(passes.end_pass(start), CONTACT_POLL_IDLE * 4);
        assert_eq!(passes.end_pass(start), CONTACT_POLL_IDLE_MAX);
        assert_eq!(passes.end_pass(start), CONTACT_POLL_IDLE_MAX);

        passes.offer(known);
        passes.offer(newcomer);
        assert_eq!(passes.end_pass(start), CONTACT_POLL_IDLE);

        // Known peers, but enough of them to keep the dial loop busy.
        for _ in 0..2 {
            for seed in 0..DISCOVERY_CANDIDATE_BATCH as u8 {
                passes.offer(H256::repeat_byte(seed));
            }
            assert_eq!(passes.end_pass(start), CONTACT_POLL_IDLE);
        }
    }

    #[test]
    fn the_contact_poll_forgets_what_nodes_came_to_after_a_while() {
        let start = Instant::now();
        let mut passes = ContactPasses::new(start);
        let (missed, offered) = (H256::repeat_byte(1), H256::repeat_byte(2));
        passes.missed.insert(missed);
        passes.offer(offered);

        passes.end_pass(start + CONTACT_MEMORY - Duration::from_millis(1));
        assert!(passes.missed.contains(&missed));

        passes.end_pass(start + CONTACT_MEMORY);
        assert!(passes.missed.is_empty());
        // Its record may be found by now, and a peer offered again after this
        // long is worth being quick about.
        passes.offer(offered);
        assert!(passes.found_new);
    }

    /// A queued candidate for `peer_id`. The queue reads nothing else.
    fn candidate(peer_id: PeerId) -> DiscoveredPeer {
        DiscoveredPeer {
            node_id: ethrex_common::H256::zero(),
            peer_id,
            addrs: vec![libp2p::Multiaddr::empty()],
            subnets: vec![],
            custody_group_count: None,
            fork_recheck: None,
            denials: 0,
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
    fn an_id_is_counted_once_for_each_connected_peer_that_lists_it() {
        let (first, second, gone) = (random_peer(), random_peer(), random_peer());
        // `first` lists 47 twice, which must not make it two peers.
        let by_peer = HashMap::from([
            (first, vec![47u64, 47, 63]),
            (second, vec![47]),
            (gone, vec![97]),
        ]);
        let connected = HashMap::from([
            (first, ConnectionDirection::Inbound),
            (second, ConnectionDirection::Outbound),
        ]);

        let counts = connected_peers_per_id(&by_peer, &connected);

        assert_eq!(counts, HashMap::from([(47, 2), (63, 1)]));
    }

    async fn beacon_server() -> P2PServer {
        crate::test_support::scheduled_beacon_server().await
    }

    fn connection(id: usize) -> libp2p::swarm::ConnectionId {
        libp2p::swarm::ConnectionId::new_unchecked(id)
    }

    /// What each dial handed to the swarm was for, in order.
    type Dials = std::sync::Arc<std::sync::Mutex<Vec<(PeerId, DialClass)>>>;

    /// The id of the last dial handed to the swarm.
    type LastDial = std::sync::Arc<std::sync::Mutex<Option<ConnectionId>>>;

    /// Put a swarm behind `server` that dials nobody: it records each dial and
    /// answers it with what `answer` makes of its class.
    fn record_dials(
        server: &mut P2PServer,
        answer: impl Fn(DialClass) -> DialOutcome + Send + 'static,
    ) -> Dials {
        record_dials_and_ids(server, answer).0
    }

    /// [`record_dials`], with the id of the last one beside them.
    fn record_dials_and_ids(
        server: &mut P2PServer,
        answer: impl Fn(DialClass) -> DialOutcome + Send + 'static,
    ) -> (Dials, LastDial) {
        let (handle, mut commands) = crate::swarm_adapter::SwarmHandle::capturing();
        server.swarm_handle = handle;
        let (dials, last) = (Dials::default(), LastDial::default());
        let (recorded, newest) = (dials.clone(), last.clone());
        tokio::spawn(async move {
            while let Some(command) = commands.recv().await {
                if let crate::swarm_adapter::SwarmCommand::Dial {
                    opts,
                    class,
                    outcome_tx,
                } = command
                {
                    let peer = opts.get_peer_id().expect("every dial names its peer");
                    recorded.lock().unwrap().push((peer, class));
                    *newest.lock().unwrap() = Some(opts.connection_id());
                    let _ = outcome_tx.send(answer(class));
                }
            }
        });
        (dials, last)
    }

    fn last_of(dial: &LastDial) -> ConnectionId {
        dial.lock().unwrap().expect("a dial went out")
    }

    fn queue(server: &mut P2PServer, peers: &[PeerId]) {
        let discovery = server.discovery.as_mut().expect("discovery runs");
        discovery
            .candidates
            .extend(peers.iter().copied().map(candidate));
    }

    #[test]
    fn a_goodbye_holds_back_the_next_dial_by_its_reason() {
        let start = Instant::now();
        let minutes = |m: u64| Duration::from_secs(m * 60);
        for (reason, held) in [
            (1, 60),
            (2, 24 * 60),
            (3, 2),
            (128, 24 * 60),
            (129, 5),
            (250, 2 * 60),
            (251, 2 * 60),
            (252, 2 * 60),
        ] {
            let (mut holds, peer) = (RedialHolds::default(), random_peer());
            holds.note_goodbye(peer, Goodbye { reason }, start);
            let over = start + minutes(held);
            assert!(holds.is_held(&peer, false, over - Duration::from_millis(1)));
            assert!(!holds.is_held(&peer, false, over), "reason {reason}");
            assert!(!holds.is_held(&random_peer(), false, start));
        }
        for reason in [0, 999] {
            let (mut holds, peer) = (RedialHolds::default(), random_peer());
            holds.note_goodbye(peer, Goodbye { reason }, start);
            assert!(!holds.is_held(&peer, false, start), "reason {reason}");
        }

        // A milder reason does not shorten a hold.
        let (mut holds, peer) = (RedialHolds::default(), random_peer());
        holds.note_goodbye(peer, Goodbye { reason: 251 }, start);
        holds.note_goodbye(peer, Goodbye { reason: 3 }, start);
        assert!(holds.is_held(&peer, false, start + minutes(119)));

        // Back, with a `Status` this node accepts: the goodbye is over.
        holds.clear(&peer);
        assert!(!holds.is_held(&peer, false, start));
    }

    /// Neither the crawl nor the bootnode timer dials a peer that banned this
    /// node until its hold is over, and the peers behind it are still dialed.
    #[tokio::test]
    async fn a_peer_that_banned_this_node_is_not_dialed_while_it_has_others() {
        let mut server = beacon_server().await;
        let [banned, other, bootnode, connected] = std::array::from_fn(|_| random_peer());
        let addr: libp2p::Multiaddr = "/ip4/203.0.113.1/tcp/9000".parse().unwrap();
        server.bootnode_addrs.insert(bootnode, vec![addr]);
        let inbound = ConnectionDirection::Inbound;
        server.connected_peers.insert(connected, inbound);
        let start = Instant::now();
        for peer in [banned, bootnode] {
            let goodbye = Goodbye { reason: 251 };
            server.redial_holds.note_goodbye(peer, goodbye, start);
        }
        let dials = record_dials(&mut server, |_| DialOutcome::Queued);

        queue(&mut server, &[banned, other]);
        assert_eq!(dial_tick(&mut server, 200, start).await, DialTick::Dialed);
        let wait = dial_bootnode(&mut server, bootnode, start).await;
        assert_eq!(wait, Some(PEER_REDIAL_INTERVAL));
        assert_eq!(*dials.lock().unwrap(), [(other, DialClass::Ordinary)]);

        // With nobody left, the hold no longer counts.
        server.connected_peers.clear();
        let alone = start + Duration::from_secs(12);
        assert_eq!(dial_bootnode(&mut server, bootnode, alone).await, None);
        queue(&mut server, &[banned]);
        let then = alone + Duration::from_secs(1);
        assert_eq!(dial_tick(&mut server, 200, then).await, DialTick::Dialed);
        assert_eq!(
            dials.lock().unwrap()[1..],
            [
                (bootnode, DialClass::Bootnode),
                (banned, DialClass::Ordinary)
            ]
        );
    }

    #[tokio::test]
    async fn dials_start_no_closer_together_than_the_floor() {
        let mut server = beacon_server().await;
        let peers = [random_peer(), random_peer()];
        queue(&mut server, &peers);
        let dials = record_dials(&mut server, |_| DialOutcome::Queued);

        let start = Instant::now();
        assert_eq!(dial_tick(&mut server, 200, start).await, DialTick::Dialed);
        // Asked again at once, with a candidate ready and room for it.
        let early = start + Duration::from_millis(5);
        let tick = dial_tick(&mut server, 200, early).await;
        assert_eq!(tick, DialTick::TooSoon(Duration::from_millis(15)));
        assert_eq!(dials.lock().unwrap().len(), 1);
        let wait = next_dial_tick(&server, 200, tick, early);
        assert_eq!(wait, Duration::from_millis(15));

        let then = start + Duration::from_millis(20);
        assert_eq!(dial_tick(&mut server, 200, then).await, DialTick::Dialed);
        let expected = peers.map(|peer| (peer, DialClass::Ordinary));
        assert_eq!(*dials.lock().unwrap(), expected);
    }

    /// Refused for want of room, a candidate waits a second, then two, and is
    /// dialed as soon as there is room: not lost, not queued twice, and with
    /// the ones behind it going ahead meanwhile.
    #[tokio::test]
    async fn a_denied_candidate_is_dialed_again_after_its_back_off() {
        let mut server = beacon_server().await;
        let (denied, next) = (random_peer(), random_peer());
        queue(&mut server, &[denied, next]);
        let full = |_| DialOutcome::Denied(DialDenial::Connections);
        let dials = record_dials(&mut server, full);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);

        let tick = dial_tick(&mut server, 200, at(0)).await;
        assert_eq!(tick, DialTick::Refused);
        assert!(
            next_dial_tick(&server, 200, tick, at(0)) < Duration::from_millis(100),
            "the candidate behind it does not wait"
        );
        assert_eq!(dial_tick(&mut server, 200, at(20)).await, DialTick::Refused);
        assert_eq!(dials.lock().unwrap().len(), 2);

        // Offered again by discovery meanwhile, it is still one candidate.
        let (offers, contacts) = mpsc::channel(1);
        offers.try_send(candidate(denied)).expect("room for one");
        let discovery = server.discovery.as_mut().expect("discovery runs");
        discovery.contacts = contacts;
        assert_eq!(dial_tick(&mut server, 200, at(999)).await, DialTick::Idle);
        let wait = next_dial_tick(&server, 200, DialTick::Idle, at(900));
        assert_eq!(wait, Duration::from_millis(100));

        // Due after a second, refused once more, and then due after two.
        assert_eq!(
            dial_tick(&mut server, 200, at(1_000)).await,
            DialTick::Refused
        );
        assert_eq!(
            dial_tick(&mut server, 200, at(1_020)).await,
            DialTick::Refused
        );
        assert_eq!(dial_tick(&mut server, 200, at(2_999)).await, DialTick::Idle);

        let dials = record_dials(&mut server, |_| DialOutcome::Queued);
        assert_eq!(
            dial_tick(&mut server, 200, at(3_000)).await,
            DialTick::Dialed
        );
        assert_eq!(*dials.lock().unwrap(), [(denied, DialClass::Ordinary)]);
        let discovery = server.discovery.as_ref().expect("discovery runs");
        assert!(!discovery.denied.is_held(&denied));
    }

    #[test]
    fn a_denied_candidate_is_kept_through_a_bounded_number_of_refusals() {
        let mut denied = DeniedCandidates::default();
        let peer = random_peer();
        let mut now = Instant::now();
        let mut held = candidate(peer);
        let mut waits = Vec::new();
        loop {
            denied.hold(held, now);
            let Some(due) = denied.next_due() else {
                break;
            };
            waits.push((due - now).as_secs());
            assert!(denied.take_due(due - Duration::from_millis(1)).is_empty());
            now = due;
            held = denied.take_due(now).pop().expect("due");
            assert_eq!(held.peer_id, peer);
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 32]);

        for _ in 0..2 * MAX_QUEUED_CANDIDATES {
            denied.hold(candidate(random_peer()), now);
        }
        assert_eq!(denied.0.len(), MAX_QUEUED_CANDIDATES);
    }

    /// Outbound slots are counted on the connections open now. Peers that
    /// first dialed this node and were dialed back fill them, and one whose
    /// outbound connection closes gives its slot back while it stays.
    #[tokio::test]
    async fn the_loop_dials_by_the_outbound_connections_open_now() {
        let mut server = beacon_server().await;
        let now = Instant::now();
        let peers: Vec<PeerId> = (0..60).map(|_| random_peer()).collect();
        for (index, peer) in peers.iter().enumerate() {
            let (inbound, outbound) = (connection(2 * index), connection(2 * index + 1));
            let first = ConnectionDirection::Inbound;
            server.connected_peers.insert(*peer, first);
            server.lifecycles.connected(*peer, inbound, first, now);
            let back = ConnectionDirection::Outbound;
            server.lifecycles.connected(*peer, outbound, back, now);
        }
        // 60 peers of 200, and every outbound slot of the 60 in use: the
        // shortfall is one no dial of this node's can fill.
        assert_eq!(dial_budget(&server, 200), 0);

        server.lifecycles.disconnected(&peers[0], &connection(1));
        assert_eq!(dial_budget(&server, 200), DIALS_PER_TICK);
        assert_eq!(outbound_capacity(&server, 200), 1);
        assert_eq!(outbound_standing(&server, 200), (59, Some(60)));
    }

    /// Lean has no outbound ceiling, so whatever is open comes off the total.
    #[tokio::test]
    async fn a_lean_node_dials_up_to_its_total() {
        let mut server = crate::req_resp::handlers::tests::unconnected_server().await;
        let peer = random_peer();
        for (id, direction) in [
            (1, ConnectionDirection::Inbound),
            (2, ConnectionDirection::Outbound),
        ] {
            let now = Instant::now();
            server
                .lifecycles
                .connected(peer, connection(id), direction, now);
        }
        assert_eq!(outbound_capacity(&server, 4), 2);
        assert_eq!(outbound_capacity(&server, 2), 0);
        assert_eq!(outbound_capacity(&server, 0), 0);
        assert_eq!(outbound_capacity(&server, 10_000), 510);
    }

    /// Asked for more peers than a lean swarm holds, a full one is full:
    /// discovery is told the number that can be reached, and the dial loop
    /// eases off at it rather than running at full pace for good.
    #[tokio::test]
    async fn a_lean_target_past_the_ceiling_is_measured_against_the_ceiling() {
        let mut server = crate::req_resp::handlers::tests::unconnected_server().await;
        assert_eq!(lookup_target(&server.wire, 10_000), 512);
        assert_eq!(lookup_target(&server.wire, 200), 200);
        for _ in 0..512 {
            let inbound = ConnectionDirection::Inbound;
            server.connected_peers.insert(random_peer(), inbound);
        }
        assert_eq!(dial_progress(&server, 10_000), 1.0);
        assert_eq!(dial_budget(&server, 10_000), 0);

        // Beacon holds as many as it is asked for.
        let server = beacon_server().await;
        let reserved = crate::beacon::swarm::max_outbound_connections(10_000) as usize;
        assert_eq!(lookup_target(&server.wire, 10_000), reserved);
        assert_eq!(reachable_target(&server.wire, 10_000), 10_000);
    }

    /// A peer custodying a column this node is short of goes to the slots kept
    /// for it, and to the crawl's when those are taken. An ordinary one never
    /// asks for the kept ones.
    #[tokio::test]
    async fn a_candidate_that_fills_a_gap_draws_on_the_targeted_share_first() {
        let mut server = beacon_server().await;
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        wire.custody_columns = vec![3];
        let (custodian, other) = (random_peer(), random_peer());
        let everything = DiscoveredPeer {
            custody_group_count: Some(128),
            ..candidate(custodian)
        };
        let dials = record_dials(&mut server, |class| match class {
            DialClass::Targeted => DialOutcome::Denied(DialDenial::ClassBudget),
            _ => DialOutcome::Queued,
        });

        let (outcome, class, _) = dial_candidate(&server, &everything).await;
        assert_eq!((outcome, class), (DialOutcome::Queued, DialClass::Ordinary));
        dial_candidate(&server, &candidate(other)).await;
        let expected = [
            (custodian, DialClass::Targeted),
            (custodian, DialClass::Ordinary),
            (other, DialClass::Ordinary),
        ];
        assert_eq!(*dials.lock().unwrap(), expected);

        // Refused for any other reason, trying again at once changes nothing.
        let full = |_| DialOutcome::Denied(DialDenial::Prefix);
        let dials = record_dials(&mut server, full);
        dial_candidate(&server, &everything).await;
        assert_eq!(*dials.lock().unwrap(), [(custodian, DialClass::Targeted)]);
    }

    /// More lean bootnodes than its budget has slots, all behind one address,
    /// with discovery off. Each is dialed in the end, one start apart, however
    /// many times it was refused, and each is waited for once.
    #[tokio::test]
    async fn every_bootnode_is_dialed_in_the_end_with_discovery_off() {
        let mut server = crate::req_resp::handlers::tests::unconnected_server().await;
        server.discovery = None;
        let bootnodes: Vec<PeerId> = (0..12).map(|_| random_peer()).collect();
        let addr: libp2p::Multiaddr = "/ip4/203.0.113.1/tcp/9000".parse().unwrap();
        for peer in &bootnodes {
            server.bootnode_addrs.insert(*peer, vec![addr.clone()]);
            assert!(server.bootnode_dials.arm(*peer));
            assert!(!server.bootnode_dials.arm(*peer), "one timer is enough");
        }

        // A clock and the timers the actor would set.
        let start = Instant::now();
        let mut timers: Vec<(Instant, PeerId)> =
            bootnodes.iter().map(|peer| (start, *peer)).collect();
        let full = |_| DialOutcome::Denied(DialDenial::Prefix);
        let refused = record_dials(&mut server, full);
        let mut last = start;
        while refused.lock().unwrap().len() < 3 * bootnodes.len() {
            timers.sort();
            let (now, peer) = timers.remove(0);
            let wait = dial_bootnode(&mut server, peer, now).await;
            timers.push((now + wait.expect("refused, so still owed"), peer));
            assert!(server.bootnode_dials.arm(peer));
            last = now;
        }
        assert_eq!(timers.len(), bootnodes.len());
        assert!(last >= start + DENIED_RETRY + 2 * DENIED_RETRY);

        // Room at last.
        let dialed = record_dials(&mut server, |_| DialOutcome::Queued);
        let mut starts = Vec::new();
        while !timers.is_empty() {
            timers.sort();
            let (now, peer) = timers.remove(0);
            let before = dialed.lock().unwrap().len();
            if let Some(wait) = dial_bootnode(&mut server, peer, now).await {
                timers.push((now + wait, peer));
            }
            if dialed.lock().unwrap().len() > before {
                starts.push(now);
            }
        }
        let dialed: HashSet<(PeerId, DialClass)> = dialed.lock().unwrap().iter().copied().collect();
        let expected: HashSet<(PeerId, DialClass)> = bootnodes
            .iter()
            .map(|peer| (*peer, DialClass::Bootnode))
            .collect();
        assert_eq!(dialed, expected);
        assert_eq!(starts.len(), bootnodes.len());
        for pair in starts.windows(2) {
            assert!(pair[1] - pair[0] >= DIAL_INTERVAL_AT_ZERO_PEERS);
        }
    }

    /// Bootnode timers that fire late, one right behind the other, still start
    /// their dials a floor apart: the moments they were given have passed, and
    /// the floor holds between the dials themselves.
    #[tokio::test]
    async fn late_bootnode_timers_still_dial_a_floor_apart() {
        let mut server = crate::req_resp::handlers::tests::unconnected_server().await;
        server.discovery = None;
        let (first, second) = (random_peer(), random_peer());
        let addr: libp2p::Multiaddr = "/ip4/203.0.113.1/tcp/9000".parse().unwrap();
        for peer in [first, second] {
            server.bootnode_addrs.insert(peer, vec![addr.clone()]);
        }
        let dialed = record_dials(&mut server, |_| DialOutcome::Queued);
        let start = Instant::now();
        let ms = Duration::from_millis;
        // The crawl took the first start, so each bootnode is given a later one.
        assert_eq!(server.dial_pacer.try_start(start), Ok(()));
        assert_eq!(dial_bootnode(&mut server, first, start).await, Some(ms(20)));
        assert_eq!(
            dial_bootnode(&mut server, second, start).await,
            Some(ms(40))
        );

        // Both timers fire a second late, a millisecond apart.
        let late = start + Duration::from_secs(1);
        assert_eq!(dial_bootnode(&mut server, first, late).await, None);
        let wait = dial_bootnode(&mut server, second, late + ms(1)).await;
        assert_eq!(wait, Some(ms(19)));
        assert_eq!(dialed.lock().unwrap().len(), 1);
        assert_eq!(
            dial_bootnode(&mut server, second, late + ms(20)).await,
            None
        );
        let expected = [(first, DialClass::Bootnode), (second, DialClass::Bootnode)];
        assert_eq!(*dialed.lock().unwrap(), expected);
        // Nor can the crawl start one inside the floor.
        let crawl = server.dial_pacer.try_start(late + ms(21));
        assert_eq!(crawl, Err(ms(19)));
    }

    /// A dial the swarm took and this node's own limits refused once its
    /// connection was up is a refusal like one made at once: the candidate is
    /// kept for its back-off rather than lost, and a bootnode is dialed again
    /// after a second, then two, rather than after the wait for an
    /// unreachable one.
    #[tokio::test]
    async fn a_dial_refused_once_its_connection_is_up_is_tried_again_after_its_back_off() {
        let mut server = beacon_server().await;
        let candidate_peer = random_peer();
        queue(&mut server, &[candidate_peer]);
        let (_, last) = record_dials_and_ids(&mut server, |_| DialOutcome::Queued);
        let start = Instant::now();
        assert_eq!(dial_tick(&mut server, 200, start).await, DialTick::Dialed);
        let (dial, prefix) = (last_of(&last), DialDenial::Prefix);
        let denied = on_dial_denied(&mut server, candidate_peer, dial, prefix, start);
        assert_eq!(denied.redial_in, None, "not a bootnode");
        let discovery = server.discovery.as_ref().expect("discovery runs");
        assert!(discovery.denied.is_held(&candidate_peer));
        assert_eq!(discovery.denied.next_due(), Some(start + DENIED_RETRY));

        let bootnode = random_peer();
        let addr: libp2p::Multiaddr = "/ip4/203.0.113.1/tcp/9000".parse().unwrap();
        server.bootnode_addrs.insert(bootnode, vec![addr]);
        let mut refused = |dial| {
            let (dial, full) = (connection(dial), DialDenial::Connections);
            on_dial_denied(&mut server, bootnode, dial, full, start).redial_in
        };
        let secs = |s| Some(Duration::from_secs(s));
        assert_eq!([1, 2, 3].map(&mut refused), [secs(1), secs(2), secs(4)]);
        // Connected after all, the refusals in a row are over.
        server.bootnode_dials.settled(&bootnode);
        let (dial, full) = (connection(4), DialDenial::Connections);
        let wait = on_dial_denied(&mut server, bootnode, dial, full, start);
        assert_eq!(wait.redial_in, secs(1));
    }

    /// A dial refused once its connection was up is counted in the class it
    /// was submitted under. The crawl dials a bootnode it found like any other
    /// candidate, so only the dial its own timer made is a bootnode's.
    #[tokio::test]
    async fn a_late_refusal_is_counted_in_the_class_it_was_submitted_under() {
        let mut server = beacon_server().await;
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        wire.custody_columns = vec![3];
        let bootnode = random_peer();
        let addr: libp2p::Multiaddr = "/ip4/203.0.113.1/tcp/9000".parse().unwrap();
        server.bootnode_addrs.insert(bootnode, vec![addr]);
        let (dials, last) = record_dials_and_ids(&mut server, |_| DialOutcome::Queued);
        let full = DialDenial::Prefix;
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let custodian = DiscoveredPeer {
            custody_group_count: Some(128),
            ..candidate(bootnode)
        };
        let crawled = [
            (0, candidate(bootnode), DialClass::Ordinary),
            (100, custodian, DialClass::Targeted),
        ];
        for (ms, offered, class) in crawled {
            let discovery = server.discovery.as_mut().expect("discovery runs");
            discovery.candidates.push_back(offered);
            assert_eq!(dial_tick(&mut server, 200, at(ms)).await, DialTick::Dialed);
            let denied = on_dial_denied(&mut server, bootnode, last_of(&last), full, at(ms));
            assert_eq!(denied.class, Some(class));
            assert!(denied.redial_in.is_some(), "a bootnode all the same");
        }
        assert_eq!(dial_bootnode(&mut server, bootnode, at(200)).await, None);
        let denied = on_dial_denied(&mut server, bootnode, last_of(&last), full, at(200));
        assert_eq!(denied.class, Some(DialClass::Bootnode));
        let submitted: Vec<DialClass> = dials
            .lock()
            .unwrap()
            .iter()
            .map(|(_, class)| *class)
            .collect();
        let expected = [
            DialClass::Ordinary,
            DialClass::Targeted,
            DialClass::Bootnode,
        ];
        assert_eq!(submitted, expected);
    }

    /// The swarm is done with a dial before this actor hears of it, so the
    /// crawl can have dialed a bootnode again by the time the refusal of its
    /// timer's dial is handled. Each dial is counted as what it was, and the
    /// end of the earlier one says nothing about the later.
    #[tokio::test]
    async fn an_earlier_dials_end_leaves_a_later_dial_its_class() {
        let mut server = beacon_server().await;
        let bootnode = random_peer();
        let addr: libp2p::Multiaddr = "/ip4/203.0.113.1/tcp/9000".parse().unwrap();
        server.bootnode_addrs.insert(bootnode, vec![addr]);
        let (_, last) = record_dials_and_ids(&mut server, |_| DialOutcome::Queued);
        let full = DialDenial::Prefix;
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);

        assert_eq!(dial_bootnode(&mut server, bootnode, at(0)).await, None);
        let earlier = last_of(&last);
        queue(&mut server, &[bootnode]);
        let tick = dial_tick(&mut server, 200, at(100)).await;
        assert_eq!(tick, DialTick::Dialed);
        let later = last_of(&last);
        assert_ne!(earlier, later);

        let denied = on_dial_denied(&mut server, bootnode, earlier, full, at(100));
        assert_eq!(denied.class, Some(DialClass::Bootnode));
        // Nor does an earlier one that failed, or connected, end it.
        dial_ended(&mut server, &earlier);
        let discovery = server.discovery.as_ref().expect("discovery runs");
        assert_eq!(discovery.dialing[&later].1, DialClass::Ordinary);
        assert!(!discovery.denied.is_held(&bootnode), "still being dialed");

        let denied = on_dial_denied(&mut server, bootnode, later, full, at(100));
        assert_eq!(denied.class, Some(DialClass::Ordinary));
        let discovery = server.discovery.as_ref().expect("discovery runs");
        assert!(discovery.dialing.is_empty());
        assert!(discovery.denied.is_held(&bootnode));
    }

    #[tokio::test]
    async fn a_connected_bootnode_or_a_full_table_is_not_dialed() {
        let mut server = crate::req_resp::handlers::tests::unconnected_server().await;
        let bootnode = random_peer();
        let addr: libp2p::Multiaddr = "/ip4/203.0.113.1/tcp/9000".parse().unwrap();
        server.bootnode_addrs.insert(bootnode, vec![addr]);
        let dials = record_dials(&mut server, |_| DialOutcome::Queued);
        let now = Instant::now();

        server.target_peers = 0;
        let wait = dial_bootnode(&mut server, bootnode, now).await;
        assert_eq!(wait, Some(PEER_REDIAL_INTERVAL));
        server.target_peers = 200;
        let inbound = ConnectionDirection::Inbound;
        server.connected_peers.insert(bootnode, inbound);
        assert_eq!(dial_bootnode(&mut server, bootnode, now).await, None);
        assert!(dials.lock().unwrap().is_empty());
    }

    /// A custodian whose `Status` says its columns start past the slot after
    /// the current one, as one does whose custody grew across a restart, or
    /// that names the last slot there is, serves none of the blocks to come:
    /// it fills nobody's target, however it covers the column.
    #[tokio::test]
    async fn a_custodian_that_starts_in_the_future_fills_no_target() {
        use crate::beacon::topics::data_column_topic_name;

        let mut server = beacon_server().await;
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        wire.custody_columns = vec![9];
        let (digest, schedule) = (wire.fork_digest, wire.schedule.clone());
        let wall_slot = wire.wall_slot();
        let on_9 = data_column_topic_name(digest, 9);
        let peers: Vec<PeerId> = (0..CUSTODY_REDUNDANCY_TARGET)
            .map(|_| random_peer())
            .collect();
        for peer in &peers {
            let inbound = ConnectionDirection::Inbound;
            server.connected_peers.insert(*peer, inbound);
            server.peer_custody.insert(*peer, vec![9]);
            server.coverage.subscribed(&schedule, *peer, &on_9);
            server.coverage.status_accepted(*peer, digest);
        }
        let is_short = |server: &P2PServer| undersupplied_custody_columns(server).contains(&9);
        assert!(!is_short(&server));
        // A slot further than any test runs, so the clock cannot reach it.
        let grown = wall_slot + 100;
        for (from, short) in [
            (wall_slot + 1, false),
            (grown, true),
            (u64::MAX, true),
            (0, false),
        ] {
            server.custody_ledger.note_available_from(peers[0], from);
            assert_eq!(is_short(&server), short, "columns from slot {from}");
        }
    }

    /// A custodian counts once it is seen to do its job, and what the ranking
    /// goes looking for is exactly what this count leaves short.
    #[tokio::test]
    async fn a_custodian_counts_only_once_it_is_seen_to_serve() {
        use crate::beacon::topics::data_column_topic_name;

        let mut server = beacon_server().await;
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        wire.custody_columns = vec![9];
        let (digest, schedule) = (wire.fork_digest, wire.schedule.clone());
        let on_9 = data_column_topic_name(digest, 9);
        let is_short = |server: &P2PServer| undersupplied_custody_columns(server).contains(&9);

        // As many claims as the target asks for, and nothing to show for them.
        let peers: Vec<PeerId> = (0..CUSTODY_REDUNDANCY_TARGET)
            .map(|_| random_peer())
            .collect();
        for peer in &peers {
            let inbound = ConnectionDirection::Inbound;
            server.connected_peers.insert(*peer, inbound);
            server.peer_custody.insert(*peer, (0..128).collect());
        }
        assert!(is_short(&server));
        for peer in &peers {
            server.coverage.subscribed(&schedule, *peer, &on_9);
        }
        assert!(is_short(&server), "none has given a Status yet");
        for peer in &peers {
            server.coverage.status_accepted(*peer, digest);
        }
        assert!(!is_short(&server));

        // Having delivered the column is as good as being on its topic.
        server.coverage.unsubscribed(&schedule, &peers[0], &on_9);
        assert!(is_short(&server));
        server.custody_ledger.note_delivery(peers[0], 9);
        assert!(!is_short(&server));

        // Cooling down for it is not serving it, and neither is being gone.
        for byte in 1..=3 {
            let root = ethlambda_types::primitives::H256::repeat_byte(byte);
            let now = Instant::now();
            server
                .custody_ledger
                .note_empty_answer(peers[1], 9, root, now);
        }
        assert!(is_short(&server));
        server.custody_ledger.note_delivery(peers[1], 9);
        assert!(!is_short(&server));
        // A timer late to move this node's own topics changes nothing: peers
        // are counted on the digest the chain is on.
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        wire.fork_digest = [0xde, 0xad, 0xbe, 0xef];
        assert!(!is_short(&server));
        // On its way out, a peer supplies nothing however it served before.
        let (over, now) = (connection(1), Instant::now());
        let inbound = ConnectionDirection::Inbound;
        server.lifecycles.connected(peers[3], over, inbound, now);
        assert!(!is_short(&server));
        assert!(server.lifecycles.begin_close(&peers[3], now));
        assert!(is_short(&server));
        server.lifecycles.disconnected(&peers[3], &over);
        assert!(!is_short(&server));
        server.connected_peers.remove(&peers[2]);
        forget_discovered_peer(&mut server, &peers[2]);
        assert!(is_short(&server));

        // The queue is ranked on the same gap: the custodian of everything is
        // last in and first out.
        let custodian = random_peer();
        queue(&mut server, &[random_peer(), random_peer()]);
        let discovery = server.discovery.as_mut().expect("discovery runs");
        let everything = DiscoveredPeer {
            custody_group_count: Some(128),
            ..candidate(custodian)
        };
        let now = Instant::now();
        discovery.denied.hold(everything, now);
        refill_candidates(&mut server, now + DENIED_RETRY);
        let discovery = server.discovery.as_ref().expect("discovery runs");
        assert_eq!(discovery.candidates.len(), 3);
        assert_eq!(discovery.candidates[0].peer_id, custodian);
    }

    /// What a peer was seen to do goes with its last connection.
    #[tokio::test]
    async fn a_departed_peer_leaves_no_coverage_or_custody_behind() {
        let mut server = beacon_server().await;
        let peer = random_peer();
        let wire = server.wire.beacon().expect("a beacon wire");
        let (digest, schedule) = (wire.fork_digest, wire.schedule.clone());
        let topic = crate::beacon::topics::attestation_topic_name(digest, 7);
        server.coverage.subscribed(&schedule, peer, &topic);
        server.coverage.status_accepted(peer, digest);
        server.custody_ledger.note_delivery(peer, 9);
        server.peer_custody.insert(peer, vec![9]);
        let claims = HashMap::new();
        assert_eq!(covered_subnets(&server, &claims), HashSet::from([7]));

        forget_discovered_peer(&mut server, &peer);
        assert!(covered_subnets(&server, &claims).is_empty());
        assert!(!server.coverage.has_status_on(&peer, digest));
        assert!(!server.custody_ledger.has_delivered(&peer, 9));
        assert!(server.peer_custody.is_empty());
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
