//! The subnet hunt: aim discv5 at the attestation subnets this node subscribes
//! to but has too few connected peers on.
//!
//! The dial loop draws whatever the crawl happened to find and ranks it, which
//! only reorders random draws. About one mainnet record in 32 advertises a given
//! subnet, so a subscribed subnet nobody connected covers can stay that way for
//! as long as the crawl takes to stumble on a peer for it. ethrex's predicate
//! queries let the search be aimed instead: discovery runs our test on every
//! record it sees and hands back the ones that pass.
//!
//! ```text
//!  dial tick ── wanted subnets ──► watch ──► hunt task (one hunt at a time)
//!      ▲                                       │ 1. records_matching: what discovery holds,
//!      │                                       │    for at most half the hunt
//!      │                                       │ 2. find_nodes: walk the DHT for the rest
//!      └──── admitted peers ◄──── mpsc ◄───────┘
//! ```
//!
//! The dial tick says what is short, the task does the asking, and the finds
//! come back as ordinary candidates: [`rank_candidates`] puts a peer on a
//! wanted subnet ahead of the crawl's random draws, and the dial loop dials it
//! under the same budget as anything else. The task owns every `.await`, since
//! the dial loop holds `&mut P2PServer` for its whole tick and must never wait
//! on discovery.
//!
//! Lighthouse does the same with sigp/discv5's `find_node_predicate`, whose
//! semantics ethrex's `find_nodes` copies: a match counts only once its node has
//! answered the query, so dead records stay out of the walk's answer. The cached
//! step, `records_matching`, makes no such check: it hands over records
//! discovery already holds without asking their nodes anything. The predicate
//! is Lighthouse's too: everything admission checks, plus at least one wanted
//! `attnets` bit.
//!
//! [`rank_candidates`]: super::admission::rank_candidates

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ethlambda_types::time::unix_now_ms;
use ethrex_common::H256;
use ethrex_p2p::discovery::DiscoveryHandle;
use ethrex_p2p::types::NodeRecord;
use libp2p::PeerId;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::debug;

use super::admission::{DiscoveredPeer, LeanFilter};
use super::dial::connected_peers_per_id;
use super::enr::{ATTNETS_ENR_KEY, attnets_has};
use crate::P2PServer;

/// Connected peers on a subscribed subnet, below which the hunt looks for more.
/// Lighthouse's `TARGET_SUBNET_PEERS`.
///
/// More than one because a subnet's only peer is one disconnect away from
/// leaving it uncovered, and the crawl is in no hurry to replace it.
pub(crate) const TARGET_SUBNET_PEERS: usize = 3;

/// Most peers one hunt hands the dial loop. Lighthouse asks the same number of
/// each grouped subnet query (`TARGET_PEERS_FOR_GROUPED_QUERY`).
///
/// Not the shortfall itself: a match needs only one wanted bit, so the peers a
/// hunt finds can all land on the same subnet. The next hunt recounts.
pub(super) const MAX_HUNT_RESULTS: usize = 6;

/// Most of a hunt's peers that may come from the records discovery already
/// holds; the network walk is asked for the rest.
///
/// A cached record costs no round trip, but nothing says its node is there:
/// `records_matching` asks no one, where a walk counts a match only once its
/// node has answered. Were the cache allowed to fill a hunt, it would also
/// decide whether the walk runs, and a cache of matches that cannot be
/// connected to (nodes gone, or at their inbound cap) is refilled by
/// [`REOFFER_AFTER`] faster than hunts drain it: six a hunt, a hunt every
/// [`HUNT_INTERVAL`], is 120 records before the first is offered again. With
/// that many unusable matches held the walk would never run, and the subnet
/// would stay short for as long as they were. So every hunt walks.
const MAX_CACHED_OFFERS: usize = MAX_HUNT_RESULTS / 2;

// The walk always has places left to fill.
const _: () = assert!(MAX_CACHED_OFFERS < MAX_HUNT_RESULTS);

/// How long one network walk may run before it answers with what it found.
///
/// Short against ethrex's own cap (`MAX_QUERY_TIMEOUT`, 60 s): a find is only
/// worth something once it is dialed, and the next hunt can always walk again.
const HUNT_QUERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Pause between the end of one hunt and the start of the next.
///
/// Long enough for the last hunt's dials to become connections, so the next
/// one counts them instead of hunting for peers already on their way; a dial
/// that times out takes ten seconds by itself. On a small network that has no
/// more peers on a subnet to give, this is also the rate a hunt whose walk saw
/// the network and matched nothing is repeated at. A hunt that never reached
/// the network waits [`HUNT_RETRY`] instead (see [`pause_after`]).
const HUNT_INTERVAL: Duration = Duration::from_secs(30);

/// Pause after a hunt that handed over nothing and never reached the network:
/// its walk could not run, or ran and saw no node at all.
///
/// That is a hunt run before the network has answered: the first one starts
/// while discovery knows its bootnodes only as bare endpoints, with no record
/// to match, and its walk sees nothing until one of them replies (or none
/// answers at all). Such a hunt leaves no dials in flight for
/// [`HUNT_INTERVAL`] to wait out, so waiting it would only leave the
/// subscribed subnets unhunted for longer.
const HUNT_RETRY: Duration = Duration::from_secs(5);

/// How long a peer the hunt handed over stays out of later hunts.
///
/// Discovery keeps offering a peer that turned us away: a mainnet node at its
/// inbound cap completes the handshake and then says goodbye, which reads as a
/// connection that closed, not one refused. Without this every hunt would
/// return the same few full nodes and the dial loop would spend its budget
/// on them every time.
const REOFFER_AFTER: Duration = Duration::from_secs(10 * 60);

/// The dial loop's end of the hunt.
pub(crate) struct SubnetHunt {
    /// Subnets this node subscribes to. Neither chain rotates them (see
    /// `beacon::subnets`), so they change only when a fork does, at PQ
    /// ([`Self::hunt_for`]).
    subscribed: HashSet<u64>,
    /// What is short right now, read by the hunt task. Empty means nothing to
    /// hunt for, which is also what is published while the dial loop has no
    /// budget to dial a find with.
    wanted: watch::Sender<BTreeSet<u64>>,
    /// Peers the hunt found, already through admission.
    found: mpsc::UnboundedReceiver<DiscoveredPeer>,
    /// The peers this node is connected to, which no hunt hands over.
    connected: ConnectedNodes,
    /// The hunt task, aborted when this value is dropped.
    task: JoinHandle<()>,
}

/// The discv5 node ids of the peers this node is connected to, whichever side
/// dialed: written by the dial loop on every connection and disconnection, and
/// copied by the hunt task at each step of a hunt.
///
/// Discovery leaves out of its answers the peers it was told about, but on
/// beacon that is the outbound ones only (`dial::paces_lookups`), and a peer
/// that dialed us can well be on a wanted subnet. Without this a hunt would
/// spend its handful of results on peers already connected, which the dial
/// loop then drops, and skip the network walk it took them for.
#[derive(Clone, Default)]
struct ConnectedNodes(Arc<Mutex<HashSet<H256>>>);

impl ConnectedNodes {
    /// Every critical section is one set call, so a poisoned lock holds a set
    /// that is still whole and is taken over, not propagated.
    fn lock(&self) -> MutexGuard<'_, HashSet<H256>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn snapshot(&self) -> HashSet<H256> {
        self.lock().clone()
    }
}

impl SubnetHunt {
    /// Start the hunt task, idle until [`Self::update`] publishes a subnet.
    /// Must be called from inside a tokio runtime.
    ///
    /// The task is aborted when this value is dropped, which is when the
    /// `P2PServer` holding it goes away, wherever the task is: idle, asleep
    /// between hunts, or in the middle of one.
    pub(crate) fn spawn(
        handle: DiscoveryHandle,
        filter: LeanFilter,
        subscribed: HashSet<u64>,
    ) -> Self {
        let (wanted, wanted_rx) = watch::channel(BTreeSet::new());
        let (found_tx, found) = mpsc::unbounded_channel();
        let connected = ConnectedNodes::default();
        let task = tokio::spawn(hunt(handle, filter, wanted_rx, found_tx, connected.clone()));
        Self {
            subscribed,
            wanted,
            found,
            connected,
            task,
        }
    }

    /// Hunt for peers on `subscribed` from the next update on: the subnets
    /// this node holds after a fork that changes them.
    pub(crate) fn hunt_for(&mut self, subscribed: HashSet<u64>) {
        self.subscribed = subscribed;
    }

    /// Note that this node is now connected to `node_id`, so hunts leave it
    /// out. For every peer, whichever side dialed.
    pub(crate) fn peer_connected(&self, node_id: H256) {
        self.connected.lock().insert(node_id);
    }

    /// Note that this node's last connection to `node_id` is gone.
    pub(crate) fn peer_disconnected(&self, node_id: &H256) {
        self.connected.lock().remove(node_id);
    }

    /// Recount and publish which subscribed subnets are short of
    /// [`TARGET_SUBNET_PEERS`], given how many peers are on each subnet
    /// ([`peers_per_subnet`]).
    ///
    /// `may_dial` is whether the dial loop has budget for a find this tick.
    /// Without it nothing is wanted, so the task does not walk the network for
    /// peers nobody would dial.
    pub(crate) fn update(&self, peers_on: &HashMap<u64, usize>, may_dial: bool) {
        let short = if may_dial {
            short_subnets(&self.subscribed, peers_on)
        } else {
            BTreeSet::new()
        };
        // Only a change wakes the task, and the dial tick runs up to fifty
        // times a second.
        self.wanted.send_if_modified(|wanted| {
            let changed = *wanted != short;
            *wanted = short;
            changed
        });
    }

    /// The subnets the hunt is looking for right now, for ranking.
    pub(crate) fn wanted(&self) -> HashSet<u64> {
        self.wanted.borrow().iter().copied().collect()
    }

    /// Whatever the hunt has found since the last call.
    pub(crate) fn drain_found(&mut self) -> Vec<DiscoveredPeer> {
        let mut found = Vec::new();
        while let Ok(peer) = self.found.try_recv() {
            found.push(peer);
        }
        found
    }
}

impl Drop for SubnetHunt {
    /// Stop the task rather than wait for it to notice that `wanted` closed.
    ///
    /// It would not notice in time: `watch::Receiver::wait_for` tests the
    /// current value before it reports the sender gone, so a task asleep
    /// between hunts would wake to whatever was last wanted and, if that was
    /// anything, run one more whole hunt for nobody, a network walk of up to
    /// [`HUNT_QUERY_TIMEOUT`] included. Aborting drops whatever the task is
    /// awaiting, and a dropped `find_nodes` future is how discovery is told to
    /// abandon its query, so a walk under way ends cleanly too.
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// How many connected peers are on each attestation subnet.
///
/// On beacon, by what they were seen to do: a peer counts once it has given a
/// `Status` on the fork digest the wall clock calls for, for each subnet topic
/// it has joined under that digest (see [`crate::beacon::coverage`]). The wall
/// clock's rather than the one this node's own topics are on, which a late
/// tick leaves on the digest the chain has left. `peer_attnets`, what
/// each one's record and `MetaData` claim, is not read. A peer may claim every
/// subnet and join none, and three like it would end the hunt with the subnet
/// silent. The claims only rank whom to dial.
///
/// On lean, by `peer_attnets`: the `attnets` of each peer dialed from
/// discovery. A peer that dialed this node, or came off the bootnode list,
/// covers nothing there. That undercounts, which makes the hunt more eager
/// than it has to be, never blind to a real gap.
pub(crate) fn peers_per_subnet(
    server: &P2PServer,
    peer_attnets: &HashMap<PeerId, Vec<u64>>,
) -> HashMap<u64, usize> {
    match server.wire.beacon() {
        Some(wire) => {
            let digest = crate::beacon::transition::wall_clock_digest(wire, unix_now_ms());
            server.coverage.peers_per_attestation_subnet(digest)
        }
        None => connected_peers_per_id(peer_attnets, &server.connected_peers),
    }
}

/// The subscribed subnets fewer than [`TARGET_SUBNET_PEERS`] peers are on.
fn short_subnets(subscribed: &HashSet<u64>, peers_on: &HashMap<u64, usize>) -> BTreeSet<u64> {
    subscribed
        .iter()
        .copied()
        .filter(|subnet| peers_on.get(subnet).copied().unwrap_or(0) < TARGET_SUBNET_PEERS)
        .collect()
}

/// The hunt task: one hunt per [`HUNT_INTERVAL`] while anything is wanted,
/// sooner while discovery has not reached the network yet ([`pause_after`]).
///
/// A hunt first offers matches discovery already holds, which cost no network
/// round trip, up to [`MAX_CACHED_OFFERS`], and then walks the network for the
/// rest, every time. Both answers go through the same predicate,
/// [`hunt_predicate`].
async fn hunt(
    handle: DiscoveryHandle,
    filter: LeanFilter,
    mut wanted: watch::Receiver<BTreeSet<u64>>,
    found: mpsc::UnboundedSender<DiscoveredPeer>,
    connected: ConnectedNodes,
) {
    let mut offered: HashMap<H256, Instant> = HashMap::new();
    loop {
        // An error is the dial loop's sender gone with nothing wanted. The
        // `SubnetHunt` that held it has aborted this task on its way out, and
        // the abort is what normally ends it; this only ends a poll already
        // under way when the abort landed.
        let Ok(subnets) = wanted
            .wait_for(|wanted| !wanted.is_empty())
            .await
            .map(|wanted| wanted.clone())
        else {
            return;
        };
        offered.retain(|_, at| at.elapsed() < REOFFER_AFTER);

        // The connected set is read again at every step: peers come and go
        // while a hunt waits on discovery, a walk for up to
        // `HUNT_QUERY_TIMEOUT`.
        let predicate = hunt_predicate(&filter, &subnets, &offered, &connected.snapshot());
        let cached = handle.records_matching(predicate).await;
        let mut handed = offer(
            &filter,
            cached,
            MAX_CACHED_OFFERS,
            &mut offered,
            &connected.snapshot(),
            &found,
        );

        // Rebuilt, so the walk does not count the peers just offered.
        let predicate = hunt_predicate(&filter, &subnets, &offered, &connected.snapshot());
        let walk = match handle
            .find_nodes(predicate, MAX_HUNT_RESULTS - handed, HUNT_QUERY_TIMEOUT)
            .await
        {
            Ok(result) => {
                let walked = offer(
                    &filter,
                    result.records,
                    MAX_HUNT_RESULTS - handed,
                    &mut offered,
                    &connected.snapshot(),
                    &found,
                );
                debug!(
                    ?subnets,
                    cached = handed,
                    walked,
                    outcome = ?result.outcome,
                    nodes_seen = result.nodes_seen,
                    findnodes_sent = result.findnodes_sent,
                    "Subnet hunt finished"
                );
                handed += walked;
                Walk::Ran {
                    nodes_seen: result.nodes_seen,
                }
            }
            // Not running is shutdown or a discovery that failed to start,
            // and a refusal is a full query slot: either way, the next hunt
            // asks again, and soon if this one handed nothing over.
            Err(err) => {
                debug!(?subnets, cached = handed, %err, "Subnet hunt could not walk");
                Walk::Failed
            }
        };
        if found.is_closed() {
            return;
        }
        crate::metrics::inc_subnet_hunt_peers(handed as u64);
        tokio::time::sleep(pause_after(handed, walk)).await;
    }
}

/// How a hunt's network walk went, for [`pause_after`].
#[derive(Debug, Clone, Copy)]
enum Walk {
    /// Ran to an answer, having seen this many distinct nodes' records.
    Ran { nodes_seen: usize },
    /// Could not run.
    Failed,
}

/// How long to wait after a hunt that handed `handed` peers over and whose
/// walk went as `walk`.
///
/// [`HUNT_INTERVAL`] whenever there is something to wait for: finds being
/// dialed, which the next hunt should count as connections, or a network that
/// answered and had nothing more to give. [`HUNT_RETRY`] when there is neither,
/// a hunt that handed nothing over and never reached the network, which is
/// what a hunt run before any node has answered discovery looks like.
fn pause_after(handed: usize, walk: Walk) -> Duration {
    match walk {
        _ if handed > 0 => HUNT_INTERVAL,
        Walk::Ran { nodes_seen } if nodes_seen > 0 => HUNT_INTERVAL,
        Walk::Ran { .. } | Walk::Failed => HUNT_RETRY,
    }
}

/// Which records a hunt for `subnets` wants: one advertising at least one of
/// them, that admission would dial, that the hunt has not offered within
/// [`REOFFER_AFTER`], and whose node is not among the `connected`.
///
/// Runs inside discovery's message loop on every record a walk sees, so the
/// one-bit test goes first and turns most records away before admission
/// decodes anything. The rest costs what [`PeerFilter`] does on every record
/// discovery takes in, which is the bound ethrex's documentation asks for.
///
/// [`PeerFilter`]: ethrex_p2p::peer_filter::PeerFilter
fn hunt_predicate(
    filter: &LeanFilter,
    subnets: &BTreeSet<u64>,
    offered: &HashMap<H256, Instant>,
    connected: &HashSet<H256>,
) -> impl Fn(&NodeRecord) -> bool + Send + 'static {
    let filter = filter.clone();
    let subnets = subnets.clone();
    let left_out: HashSet<H256> = offered.keys().chain(connected).copied().collect();
    move |record| {
        let advertises_one = record
            .pairs()
            .extra(ATTNETS_ENR_KEY)
            .is_some_and(|bits| subnets.iter().any(|subnet| attnets_has(&bits, *subnet)));
        advertises_one
            && filter
                .dial_target(record)
                .is_some_and(|peer| !left_out.contains(&peer.node_id))
    }
}

/// Send up to `limit` of `records` to the dial loop, noting each in `offered`.
/// Returns how many went.
///
/// Admission runs again here rather than trusting the predicate: a fork
/// boundary can move the policy between discovery matching a record and the
/// answer arriving, and a record it no longer admits has nothing to dial. So
/// does the `connected` test, on a set read after the answer: a peer that
/// connected while discovery was working is not a find, and must not take one
/// of the hunt's places.
fn offer(
    filter: &LeanFilter,
    records: Vec<NodeRecord>,
    limit: usize,
    offered: &mut HashMap<H256, Instant>,
    connected: &HashSet<H256>,
    found: &mpsc::UnboundedSender<DiscoveredPeer>,
) -> usize {
    let mut handed = 0;
    for peer in records
        .iter()
        .filter_map(|record| filter.dial_target(record))
    {
        if handed == limit {
            break;
        }
        if offered.contains_key(&peer.node_id) || connected.contains(&peer.node_id) {
            continue;
        }
        offered.insert(peer.node_id, Instant::now());
        if found.send(peer).is_err() {
            break;
        }
        handed += 1;
    }
    handed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::enr::{EnrForkId, LocalEnrParams, build_local_enr};
    use std::net::Ipv4Addr;

    /// The committee count every record and filter below is built with.
    const COMMITTEE_COUNT: u64 = 8;

    /// A peer's ENR as this node would publish it, on `fork_id`'s network and
    /// subscribed to `subnets`.
    fn peer_record(fork_id: EnrForkId, subnets: &[u64]) -> NodeRecord {
        build_local_enr(&LocalEnrParams {
            signer: secp256k1::SecretKey::new(&mut rand::rngs::OsRng),
            ip: Ipv4Addr::LOCALHOST.into(),
            discovery_port: 9000,
            p2p_port: 9001,
            subscription_subnets: subnets.iter().copied().collect(),
            attestation_committee_count: COMMITTEE_COUNT,
            fork_id,
            next_fork_digest: None,
            custody_group_count: None,
            syncnets: false,
        })
        .expect("a record builds")
    }

    fn filter() -> LeanFilter {
        LeanFilter::new(EnrForkId::local(), COMMITTEE_COUNT)
    }

    #[test]
    fn the_hunt_wants_an_admissible_peer_on_a_wanted_subnet() {
        let wanted = BTreeSet::from([2]);
        let predicate = hunt_predicate(&filter(), &wanted, &HashMap::new(), &HashSet::new());

        assert!(predicate(&peer_record(EnrForkId::local(), &[2, 5])));
        assert!(
            !predicate(&peer_record(EnrForkId::local(), &[5])),
            "a peer on none of the wanted subnets is not what the hunt is for"
        );
        let mut elsewhere = EnrForkId::local();
        elsewhere.fork_digest = [0xde, 0xad, 0xbe, 0xef];
        assert!(
            !predicate(&peer_record(elsewhere, &[2])),
            "the wanted bit does not get a peer on another network past admission"
        );
    }

    #[test]
    fn a_peer_already_offered_is_left_out_of_the_next_hunt() {
        let filter = filter();
        let record = peer_record(EnrForkId::local(), &[2]);
        let node_id = filter.dial_target(&record).expect("admitted").node_id;
        let offered = HashMap::from([(node_id, Instant::now())]);

        let predicate = hunt_predicate(&filter, &BTreeSet::from([2]), &offered, &HashSet::new());

        assert!(!predicate(&record));
    }

    #[test]
    fn a_connected_peer_is_no_find_and_takes_none_of_the_hunts_places() {
        // On beacon discovery is told about outbound connections only, so its
        // answers can hold a peer that dialed us. Handing it over would spend
        // one of the hunt's few results on a peer the dial loop drops.
        let filter = filter();
        let here = peer_record(EnrForkId::local(), &[2]);
        let elsewhere = peer_record(EnrForkId::local(), &[2]);
        let connected = HashSet::from([filter.dial_target(&here).expect("admitted").node_id]);

        let predicate = hunt_predicate(&filter, &BTreeSet::from([2]), &HashMap::new(), &connected);
        assert!(!predicate(&here));
        assert!(predicate(&elsewhere));

        // A peer that connected while discovery was answering is caught on the
        // way out, and the place it would have taken goes to the next record.
        let (found, mut received) = mpsc::unbounded_channel();
        let mut offered = HashMap::new();
        let records = vec![here, elsewhere.clone()];
        assert_eq!(
            offer(&filter, records, 1, &mut offered, &connected, &found),
            1
        );
        let handed = received.try_recv().expect("one peer handed over");
        assert_eq!(handed.record, elsewhere);
        assert!(received.try_recv().is_err());
    }

    #[tokio::test]
    async fn the_hunt_is_told_of_every_connection_and_disconnection() {
        let hunt = SubnetHunt::spawn(DiscoveryHandle::new(), filter(), HashSet::from([1]));
        let node_id = H256::repeat_byte(7);

        hunt.peer_connected(node_id);
        assert!(hunt.connected.snapshot().contains(&node_id));

        hunt.peer_disconnected(&node_id);
        assert!(hunt.connected.snapshot().is_empty());
    }

    #[test]
    fn offer_stops_at_its_limit_and_never_hands_over_a_peer_twice() {
        let filter = filter();
        let records: Vec<NodeRecord> = (0..3)
            .map(|_| peer_record(EnrForkId::local(), &[1]))
            .collect();
        let (found, mut received) = mpsc::unbounded_channel();
        let mut offered = HashMap::new();

        let nobody = HashSet::new();
        assert_eq!(
            offer(&filter, records.clone(), 2, &mut offered, &nobody, &found),
            2
        );
        // The same three again: two were handed over already, one is left.
        assert_eq!(offer(&filter, records, 2, &mut offered, &nobody, &found), 1);

        let mut handed = HashSet::new();
        while let Ok(peer) = received.try_recv() {
            assert!(handed.insert(peer.node_id), "handed over twice");
        }
        assert_eq!(handed.len(), 3);
    }

    #[test]
    fn a_hunt_that_never_reached_the_network_is_retried_soon() {
        // A hunt run before any bootnode has answered: nothing cached matched,
        // the walk saw no node, and nothing is being dialed that the full
        // interval would wait for.
        assert_eq!(pause_after(0, Walk::Ran { nodes_seen: 0 }), HUNT_RETRY);
        assert_eq!(pause_after(0, Walk::Failed), HUNT_RETRY);
    }

    #[test]
    fn a_hunt_with_dials_in_flight_or_a_network_that_answered_waits_the_interval() {
        assert_eq!(
            pause_after(0, Walk::Ran { nodes_seen: 40 }),
            HUNT_INTERVAL,
            "the network answered and had no match: asking again at once finds none either"
        );
        assert_eq!(
            pause_after(2, Walk::Failed),
            HUNT_INTERVAL,
            "cached finds are being dialed, and the next hunt should count them"
        );
        assert_eq!(pause_after(2, Walk::Ran { nodes_seen: 0 }), HUNT_INTERVAL);
    }

    #[tokio::test]
    async fn nothing_is_wanted_while_the_dial_loop_cannot_dial() {
        // An unset handle, which the spawned task never gets to use:
        // `#[tokio::test]` runs on a current-thread runtime and this test
        // never awaits, so the task is not polled once before the drop at the
        // end aborts it. That is all this test needs, since it reads only what
        // `update` publishes.
        let hunt = SubnetHunt::spawn(DiscoveryHandle::new(), filter(), HashSet::from([1, 4]));

        hunt.update(&HashMap::new(), true);
        assert_eq!(hunt.wanted(), HashSet::from([1, 4]));

        hunt.update(&HashMap::new(), false);
        assert!(hunt.wanted().is_empty());
    }

    /// Three peers each claiming every subnet and joining none: on beacon the
    /// subnet stays short, on lean, where a claim is all there is, it does not.
    #[tokio::test]
    async fn claimed_subnets_count_on_lean_and_not_on_beacon() {
        let peers: Vec<PeerId> = (0..TARGET_SUBNET_PEERS).map(|_| PeerId::random()).collect();
        let claims: HashMap<PeerId, Vec<u64>> = peers.iter().map(|peer| (*peer, vec![7])).collect();
        let subscribed = HashSet::from([7]);

        let mut beacon = crate::test_support::scheduled_beacon_server().await;
        let mut lean = crate::req_resp::handlers::tests::unconnected_server().await;
        for server in [&mut beacon, &mut lean] {
            for peer in &peers {
                let direction = crate::ConnectionDirection::Inbound;
                server.connected_peers.insert(*peer, direction);
            }
        }
        assert_eq!(peers_per_subnet(&beacon, &claims), HashMap::new());
        let on_lean = peers_per_subnet(&lean, &claims);
        assert!(short_subnets(&subscribed, &on_lean).is_empty());

        // Joining the topic is what counts.
        let wire = beacon.wire.beacon().expect("a beacon wire");
        let digest = wire.fork_digest;
        let topic = crate::beacon::topics::attestation_topic_name(digest, 7);
        for peer in &peers {
            beacon.coverage.subscribed(&wire.schedule, *peer, &topic);
            beacon.coverage.status_accepted(*peer, digest);
        }
        let on_beacon = peers_per_subnet(&beacon, &claims);
        assert!(short_subnets(&subscribed, &on_beacon).is_empty());
    }

    #[test]
    fn a_subscribed_subnet_below_target_is_short() {
        // Subnet 1 has a full complement, subnet 4 is one peer short of it,
        // and this node does not subscribe to subnet 9.
        let peers_on = HashMap::from([(1, TARGET_SUBNET_PEERS), (4, TARGET_SUBNET_PEERS - 1)]);
        let subscribed = HashSet::from([1, 4]);
        assert_eq!(short_subnets(&subscribed, &peers_on), BTreeSet::from([4]));

        let elsewhere = HashMap::from([(9, 1)]);
        assert_eq!(
            short_subnets(&subscribed, &elsewhere),
            BTreeSet::from([1, 4])
        );
        assert!(short_subnets(&HashSet::new(), &elsewhere).is_empty());
    }
}
