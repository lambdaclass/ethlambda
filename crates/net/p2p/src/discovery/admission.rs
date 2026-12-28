//! Whether a discovered peer may be dialed, and in what order.
//!
//! These are the beacon-chain phase0 p2p spec's discovery checks, mirroring
//! lighthouse's `eth2_fork_predicate`: the `fork_digest` must match, a
//! differing `next_fork_version`/`next_fork_epoch` is explicitly tolerated, and
//! the peer must advertise a port on a transport we actually speak.
//!
//! Lighthouse applies these inside the discovery query itself, via
//! `discv5.find_node_predicate`. ethlambda hands them to ethrex as a
//! [`LeanFilter`], which the discovery server consults the moment each ENR
//! arrives. A peer that does not belong is judged where the record lands, not at
//! dial time, and is not offered for dialing again until it publishes a
//! higher-`seq` record, which discovery runs through the filter afresh.
//!
//! So every node the dial loop draws has already passed. The loop does not
//! even read ENRs, because discovery hands out an [`ethrex_p2p::types::Node`],
//! which knows nothing of `quic` or `attnets`. Instead the filter files what it
//! admits in [`DialTargets`] as it judges it, and the dial loop looks the node
//! id back up there ([`LeanFilter::dial_target_for`]) and ranks what it got
//! ([`rank_candidates`]). The lookup judges the filed record once more: a
//! record passed under the policy of its arrival, and a fork boundary may have
//! moved that policy since.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, RwLock};

use ethrex_common::H256;
use ethrex_p2p::peer_filter::PeerFilter;
use ethrex_p2p::types::NodeRecord;
use libp2p::{Multiaddr, PeerId};
use libssz::SszDecode;
use tracing::{debug, trace};

use ethlambda_state_transition::beacon::das;
use ethlambda_types::beacon::constants;
use ethlambda_types::beacon::primitives::{Epoch, ForkDigest};
use ethlambda_types::ip::is_globally_routable;

use super::enr::{
    ATTNETS_ENR_KEY, CGC_ENR_KEY, ETH2_ENR_KEY, EnrEndpoint, EnrEndpoints, EnrForkId,
    FAR_FUTURE_EPOCH, NFD_ENR_KEY, read_public_key, subnets_from_attnets,
};
use super::node_id::node_id_from_public_key;
use crate::dial_addrs;

/// Dial targets held at once, past which the oldest is evicted to make room for
/// a new one.
///
/// Only records that pass admission land here, but on beacon mainnet that is
/// still on the order of ten thousand nodes, and node ids churn. A node that
/// leaves the network never publishes the higher-`seq` record that would
/// [`DialTargets::forget`] it, so departed nodes pile up for the life of the
/// process and the map reaches this cap; the subnet hunt gets it there sooner,
/// since every record a predicate query sees goes through the filter too. Once
/// full, refusing new entries would drop every later admission, and the dial
/// loop would silently skip each node discovery offers it afterwards. Evicting
/// first-in-first-out keeps the newest admissions instead, the same policy and
/// the same bound as ethrex's own connection pool, which feeds us.
///
/// Eviction would have a cost of its own: discovery re-runs the filter only on
/// a node it has no contact for or on a higher-`seq` record, so a live node
/// evicted here while discovery still holds its contact is never filed again
/// by discovery, and those are its longest-lived contacts, filed first. So the
/// dial loop files such a node again itself the next time discovery offers it,
/// from the record discovery holds ([`LeanFilter::file_again`]). The cap itself
/// is for a manufactured population: minting ENRs costs a signature, and an
/// unbounded map would grow with however many an adversary cares to gossip.
const MAX_DIAL_TARGETS: usize = 10_000;

/// A peer that passed admission and is ready to dial.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DiscoveredPeer {
    /// The discv5 node id, which is how ethrex names this same peer.
    pub(crate) node_id: H256,
    pub(crate) peer_id: PeerId,
    /// Every dial target for this peer, built from whichever of the two ports
    /// the record actually advertises. Never empty: [`admit`] rejects a record
    /// with neither.
    pub(crate) addrs: Vec<Multiaddr>,
    /// Attestation subnets the peer advertises in `attnets`.
    pub(crate) subnets: Vec<u64>,
    /// The `cgc` entry the peer advertises, if any and if in range.
    ///
    /// A discovery-time hint, not the authority: the record may predate the
    /// peer's current count, and a peer reached inbound never produces one at
    /// all. `metadata/3` is what settles it (see
    /// `P2PServer::record_peer_custody`), and this only fills the gap until
    /// that answer arrives. Lighthouse splits the two the same way.
    pub(crate) custody_group_count: Option<u64>,
    /// When the peer has to be judged again, if its record disagrees with this
    /// node about the next fork. See [`next_fork_recheck`].
    pub(crate) fork_recheck: Option<Epoch>,
    /// How many dials to it in a row this node's own limits have refused. Only
    /// the dial loop counts, starting from the zero it is admitted with.
    pub(crate) denials: u32,
    /// The record admission accepted, kept for the Beacon API's peer list.
    /// Encoded to its `enr:` text only when the dial loop dials this peer, not
    /// for every candidate admitted and then never dialed.
    pub(crate) record: NodeRecord,
}

/// What the filter admitted, keyed by the node id discovery will name it with.
///
/// Written inside the discovery actor as ENRs arrive, read by the dial loop in
/// the P2P actor, hence the lock. Every critical section is a few collection
/// calls on data already in hand, so nothing is held across an `.await` and the
/// discovery message loop is never parked on it.
///
/// This exists because the two halves know different things about the same peer.
/// Discovery decides *whether* to dial, from facts it tracks itself: whether the
/// peer knows us, whether we already tried it, whether we are connected. It
/// hands back a `Node`, which carries an address and a key and nothing else.
/// *How* to dial a lean peer lives in ENR entries discovery has no opinion
/// about, so we keep what we read out of the record the one time we saw it.
#[derive(Clone, Default)]
pub(crate) struct DialTargets(Arc<Mutex<Targets>>);

/// What [`DialTargets`] guards.
#[derive(Default)]
struct Targets {
    by_id: HashMap<H256, DiscoveredPeer>,
    /// `by_id`'s keys, each exactly once, oldest first: the order
    /// [`MAX_DIAL_TARGETS`] evicts in.
    order: VecDeque<H256>,
}

impl DialTargets {
    /// File a peer the filter just admitted, replacing what an earlier record
    /// said about it, and evict the oldest target if that takes the map past
    /// [`MAX_DIAL_TARGETS`].
    ///
    /// A newer record from a node already filed replaces the target but keeps
    /// its place in line, as ethrex's connection pool does: moving it to the
    /// back would mean finding it in `order` first, a linear scan on every
    /// republished record.
    ///
    /// An older record than the one filed changes nothing. Discovery runs the
    /// filter on every sighting of a node it holds no contact for, whatever
    /// the record's `seq`, and that is most of the nodes it knows: a lagging
    /// peer relaying a node's previous record would otherwise put the node's
    /// old address back over its current one.
    fn record(&self, peer: DiscoveredPeer) {
        let mut targets = self.lock();
        let node_id = peer.node_id;
        if let Some(filed) = targets.by_id.get_mut(&node_id) {
            if filed.record.seq <= peer.record.seq {
                *filed = peer;
            }
            return;
        }
        targets.by_id.insert(node_id, peer);
        targets.order.push_back(node_id);
        if targets.order.len() > MAX_DIAL_TARGETS
            && let Some(oldest) = targets.order.pop_front()
        {
            targets.by_id.remove(&oldest);
            trace!(
                node_id = %oldest,
                "Evicting the oldest dial target: holding MAX_DIAL_TARGETS"
            );
        }
    }

    /// Forget a peer whose latest record no longer passes admission. `seq` is
    /// the rejected record's.
    ///
    /// Discovery stops offering it either way, so this is about not keeping a
    /// stale multiaddr for a peer that moved off our network.
    ///
    /// A rejected record older than the one filed is not the node's latest, and
    /// says nothing about where the node is now, so the target stays: see
    /// [`Self::record`] for how such a record gets here.
    fn forget(&self, node_id: &H256, seq: u64) {
        let mut targets = self.lock();
        // Every rejected record lands here, but only one that used to pass is
        // filed, which is rare enough to afford the linear scan of `order`.
        // The id cannot stay there: `order` would then outnumber the map and
        // evict before it is full, and a node filed again later would hold two
        // places in line and be evicted at the older one.
        let superseded = targets
            .by_id
            .get(node_id)
            .is_some_and(|filed| filed.record.seq <= seq);
        if superseded {
            targets.by_id.remove(node_id);
            targets.order.retain(|id| id != node_id);
        }
    }

    /// How to dial `node_id`, or `None` for a node we never saw an admissible
    /// record for, or whose target was evicted since. That covers every
    /// bootnode discovery knows only as a bare endpoint, which is why it is an
    /// ordinary answer rather than a surprise.
    pub(crate) fn get(&self, node_id: &H256) -> Option<DiscoveredPeer> {
        self.lock().by_id.get(node_id).cloned()
    }

    /// The only way the map is reached, so the reason a poisoned lock is
    /// impossible is stated once: every critical section is a few `HashMap`
    /// and `VecDeque` calls with no user code inside them, so no panic can
    /// leave the two torn.
    fn lock(&self) -> std::sync::MutexGuard<'_, Targets> {
        self.0.lock().expect("dial targets lock is never poisoned")
    }
}

/// Why a discovered peer was turned away.
///
/// No reason is final: discovery re-runs the filter on every higher-`seq`
/// record, so a peer that adds a `quic` or `tcp` entry or gains an address
/// through discv5's IP voting is reconsidered without restarting the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RejectReason {
    /// No `eth2` entry, or one that does not decode. Cannot be our network.
    MissingForkId,
    /// On a different network.
    ForkDigestMismatch,
    /// Discoverable over discv5, but advertises no dialable transport: neither a
    /// libp2p QUIC port nor a libp2p TCP port at any address it names (see
    /// [`EnrEndpoints`] for which port entries count for which address; a `0`
    /// port is treated as absent either way).
    NoDialableTransport,
    /// No `secp256k1` entry, or one that is not a valid key.
    BadPublicKey,
    /// Neither `ip` nor `ip6`.
    MissingAddress,
    /// No address it names is one to dial: see [`is_dialable_address`].
    UndialableAddress,
}

/// The spec's admission checks, in the shape ethrex's discovery server wants
/// them.
///
/// Holds what [`admit`] needs to judge a record, so the dial loop no longer
/// carries the local fork id and committee count around. Judging and publishing
/// are the same act here: a record that passes is filed in [`DialTargets`] on
/// the way out, which is the only moment the ENR behind a peer is in hand.
///
/// [`Clone`] because discovery takes ownership of the filter it runs, and every
/// clone shares one [`Policy`] and one [`DialTargets`], so [`Self::set_fork_id`]
/// at a fork boundary changes what discovery's copy admits as well as the dial
/// loop's, and what discovery's copy files is what the dial loop reads.
#[derive(Clone)]
pub struct LeanFilter {
    policy: Arc<RwLock<Policy>>,
    attestation_committee_count: u64,
    /// Whether only peers on the public internet are admitted; see
    /// [`DiscoverySpawnConfig::public_addresses_only`](super::DiscoverySpawnConfig::public_addresses_only).
    public_addresses_only: bool,
    dial_targets: DialTargets,
}

/// The part of admission that moves at a fork boundary.
#[derive(Debug, Clone)]
struct Policy {
    /// This node's own `eth2` entry; its digest is always admitted.
    fork_id: EnrForkId,
    /// Further digests admitted alongside it: while a boundary's subscription
    /// window is open, peers are still legitimately on the other side of it.
    also_admitted: Vec<ForkDigest>,
    /// This node's own `nfd` entry, which a peer's is compared with.
    next_fork_digest: Option<ForkDigest>,
}

impl LeanFilter {
    pub(crate) fn new(
        fork_id: EnrForkId,
        attestation_committee_count: u64,
        public_addresses_only: bool,
    ) -> Self {
        Self {
            policy: Arc::new(RwLock::new(Policy {
                fork_id,
                also_admitted: Vec::new(),
                next_fork_digest: None,
            })),
            attestation_committee_count,
            public_addresses_only,
            dial_targets: DialTargets::default(),
        }
    }

    /// Replace the local `eth2` and `nfd` entries and the further digests
    /// admitted beside them.
    ///
    /// Discovery re-judges a record only when its `seq` rises, so a peer
    /// rejected under the old policy stays rejected until it republishes;
    /// peers cross a boundary by doing exactly that. A peer admitted under
    /// the old policy stays admitted in discovery's eyes just the same, which
    /// is why the dial loop judges what it draws again
    /// ([`Self::dial_target_for`]).
    pub(crate) fn set_fork_id(
        &self,
        fork_id: EnrForkId,
        also_admitted: Vec<ForkDigest>,
        next_fork_digest: Option<ForkDigest>,
    ) {
        *self.policy.write().expect("admission policy lock poisoned") = Policy {
            fork_id,
            also_admitted,
            next_fork_digest,
        };
    }

    /// What to dial for `node_id`, a node discovery offered for dialing: the
    /// target filed when its record was admitted, if the policy in force now
    /// still admits that record.
    ///
    /// Discovery judges a record once, when it arrives, and again only when a
    /// higher-`seq` one replaces it. A fork boundary therefore leaves every
    /// record admitted under the old digest marked as passing, and discovery
    /// goes on offering a peer that never moved off it. Judging the filed
    /// record again is what keeps such a peer from being dialed once the old
    /// digest has left the admitted set. It costs one [`admit`] per draw.
    ///
    /// `None` also for a node with nothing filed; see [`DialTargets::get`].
    pub(crate) fn dial_target_for(&self, node_id: &H256) -> Option<DiscoveredPeer> {
        let filed = self.dial_targets.get(node_id)?;
        self.dial_target(&filed.record)
    }

    /// Whether a dial target is filed for `node_id`, admitted by the policy in
    /// force now or not.
    pub(crate) fn is_filed(&self, node_id: &H256) -> bool {
        self.dial_targets.get(node_id).is_some()
    }

    /// Judge `record` and, if it is admitted, file it and say what to dial.
    ///
    /// For a node discovery offers and nothing is filed for, with `record` the
    /// one discovery holds for it: its target was evicted to make room
    /// ([`MAX_DIAL_TARGETS`]), and discovery will not run the filter on a
    /// record it has already judged.
    pub(crate) fn file_again(&self, record: &NodeRecord) -> Option<DiscoveredPeer> {
        let peer = self.judge(record).ok()?;
        self.dial_targets.record(peer.clone());
        Some(peer)
    }

    /// What to dial for `record`, or `None` if it would not be admitted.
    ///
    /// Judges without filing: the subnet hunt reads records out of
    /// discovery's answers, which hand back the record itself rather than a
    /// node id to look up in [`DialTargets`].
    pub(crate) fn dial_target(&self, record: &NodeRecord) -> Option<DiscoveredPeer> {
        self.judge(record).ok()
    }

    fn judge(&self, record: &NodeRecord) -> Result<DiscoveredPeer, RejectReason> {
        let policy = self.policy.read().expect("admission policy lock poisoned");
        let mut peer = admit(
            record,
            &policy.fork_id,
            &policy.also_admitted,
            self.attestation_committee_count,
            self.public_addresses_only,
        )?;
        peer.fork_recheck = fork_recheck_of(record, &policy);
        Ok(peer)
    }
}

impl PeerFilter for LeanFilter {
    fn accepts(&self, record: &NodeRecord) -> bool {
        match self.judge(record) {
            Ok(peer) => {
                self.dial_targets.record(peer);
                true
            }
            // The only place a rejection is visible: discovery records that the
            // record failed the filter but says nothing about why.
            Err(reason) => {
                debug!(
                    ip = ?record.pairs().ip,
                    udp_port = ?record.pairs().udp_port,
                    seq = record.seq,
                    ?reason,
                    "Rejecting discovered peer"
                );
                // A peer that used to pass and no longer does must not leave a
                // dialable address behind. A node announces that it moved by
                // publishing a record at a higher `seq`, and that record being
                // turned down is what this is for; an older one than the record
                // filed is left to say nothing ([`DialTargets::forget`]).
                // Nothing to remove for a peer that never passed.
                if let Some(key) = read_public_key(record.pairs()) {
                    let node_id = node_id_from_public_key(&key);
                    self.dial_targets.forget(&node_id, record.seq);
                }
                false
            }
        }
    }
}

/// When a peer on this node's own fork digest has to be judged again, given
/// what each side's record says comes next: at the earlier of the two
/// boundaries, or never when both agree.
///
/// A disagreement is no reason to turn the peer away now. Both are on the same
/// digest, so they speak the same protocol until one of them forks, and the
/// specification has a node keep such a peer until then. The earlier boundary
/// is where the two first can be on different digests, and from there on the
/// peer's `Status` says which it took.
///
/// `nfd` counts too: two blob-parameter forks at one epoch share their version
/// and differ in nothing but the digest.
fn next_fork_recheck(
    local: &EnrForkId,
    local_next_digest: Option<ForkDigest>,
    remote: &EnrForkId,
    remote_next_digest: Option<ForkDigest>,
) -> Option<Epoch> {
    let agree = local == remote && local_next_digest == remote_next_digest;
    let boundary = local.next_fork_epoch.min(remote.next_fork_epoch);
    (!agree && boundary != FAR_FUTURE_EPOCH).then_some(boundary)
}

/// [`next_fork_recheck`] off a record `policy` admitted. `None` for one on
/// another of the admitted digests, whose `Status` settles it at once.
fn fork_recheck_of(record: &NodeRecord, policy: &Policy) -> Option<Epoch> {
    let (remote, remote_next_digest) = record_fork(record)?;
    fork_recheck(
        &policy.fork_id,
        policy.next_fork_digest,
        &remote,
        remote_next_digest,
    )
}

/// The `eth2` and `nfd` entries of `record`, when it has an `eth2` entry that
/// decodes.
pub(crate) fn record_fork(record: &NodeRecord) -> Option<(EnrForkId, Option<ForkDigest>)> {
    let pairs = record.pairs();
    let fork_id = EnrForkId::from_ssz_bytes(&pairs.extra(ETH2_ENR_KEY)?).ok()?;
    let next_digest = pairs
        .extra(NFD_ENR_KEY)
        .and_then(|digest| ForkDigest::try_from(digest.as_ref()).ok());
    Some((fork_id, next_digest))
}

/// [`next_fork_recheck`] for a peer whose record says `remote`, on this node's
/// own digest. `None` for one on another digest, whose `Status` settles it at
/// once.
pub(crate) fn fork_recheck(
    local: &EnrForkId,
    local_next_digest: Option<ForkDigest>,
    remote: &EnrForkId,
    remote_next_digest: Option<ForkDigest>,
) -> Option<Epoch> {
    if remote.fork_digest != local.fork_digest {
        return None;
    }
    next_fork_recheck(local, local_next_digest, remote, remote_next_digest)
}

/// Whether an address a discovered record names is one to dial.
///
/// A record is its sender's word: anyone can sign one naming an address this
/// node can reach and they cannot, its own host's services or a cloud metadata
/// service among them, and have it open connections there. On a public network
/// (`public_only`) no honest peer is at such an address, so only those on the
/// public internet are dialed. A private one's peers live on loopback and
/// private addresses, so there only what names no single host is refused:
/// unspecified, multicast and broadcast addresses, IPv4 ones mapped into IPv6
/// included.
///
/// The unspecified address is not merely useless: Linux connects a dial of it
/// to the host itself.
fn is_dialable_address(ip: IpAddr, public_only: bool) -> bool {
    if public_only {
        return is_globally_routable(ip);
    }
    let ip = ip.to_canonical();
    !(ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST))
}

/// Apply the spec's admission checks to a discovered ENR.
///
/// `attestation_committee_count` bounds [`DiscoveredPeer::subnets`]; see
/// [`subnets_from_attnets`] for why a peer's self-reported bitfield cannot be
/// trusted past our own committee. An address [`is_dialable_address`] refuses,
/// under `public_addresses_only`, is left out of the dial, and a record with no
/// other is refused.
fn admit(
    record: &NodeRecord,
    local: &EnrForkId,
    also_admitted: &[ForkDigest],
    attestation_committee_count: u64,
    public_addresses_only: bool,
) -> Result<DiscoveredPeer, RejectReason> {
    let pairs = record.pairs();
    let raw = pairs
        .extra(ETH2_ENR_KEY)
        .ok_or(RejectReason::MissingForkId)?;
    let remote = EnrForkId::from_ssz_bytes(&raw).map_err(|_| RejectReason::MissingForkId)?;

    if remote.fork_digest != local.fork_digest && !also_admitted.contains(&remote.fork_digest) {
        return Err(RejectReason::ForkDigestMismatch);
    }
    if remote.next_fork_version != local.next_fork_version
        || remote.next_fork_epoch != local.next_fork_epoch
    {
        // Explicitly permitted: the spec's MAY covers peers that are not
        // compatible with an upcoming fork but are compatible right now.
        debug!(
            remote_next_fork_version = ?remote.next_fork_version,
            remote_next_fork_epoch = remote.next_fork_epoch,
            "Peer advertises a different upcoming fork; connecting anyway"
        );
    }

    // Mainnet peers widely advertise a `quic` entry that does not answer, so
    // accepting TCP as well is what keeps a dial from timing out with nowhere to
    // fall back to. A `0` port is absent for either transport: it RLP-decodes
    // the same way an absent entry does, and is undialable regardless. A record
    // that names no address at all is `MissingAddress`'s, whatever its ports.
    let endpoints: Vec<EnrEndpoint> = EnrEndpoints::of(record).iter().collect();
    if !endpoints.is_empty() && !endpoints.iter().any(EnrEndpoint::is_dialable) {
        return Err(RejectReason::NoDialableTransport);
    }

    let public_key = read_public_key(pairs).ok_or(RejectReason::BadPublicKey)?;
    let node_id = node_id_from_public_key(&public_key);
    let peer_id = PeerId::from_public_key(&libp2p::identity::PublicKey::from(public_key));

    if endpoints.is_empty() {
        return Err(RejectReason::MissingAddress);
    }
    // IPv4 first, and QUIC before TCP at each address: one dial takes them all
    // and tries them in this order.
    let addrs: Vec<Multiaddr> = endpoints
        .iter()
        .filter(|at| is_dialable_address(at.ip, public_addresses_only))
        .flat_map(|at| dial_addrs(at.ip, at.quic_port, at.tcp_port, peer_id))
        .collect();
    if addrs.is_empty() {
        return Err(RejectReason::UndialableAddress);
    }

    let subnets = pairs
        .extra(ATTNETS_ENR_KEY)
        .map(|bits| subnets_from_attnets(&bits, attestation_committee_count))
        .unwrap_or_default();

    // Out-of-range counts are discarded rather than clamped: a count outside
    // `CUSTODY_REQUIREMENT..=NUMBER_OF_CUSTODY_GROUPS` describes no custody
    // set the specification defines, and guessing one would send requests to a
    // peer that never agreed to hold those columns. Unknown is the honest
    // answer, and the caller already handles it. Same range check lighthouse's
    // `Enr::custody_group_count` applies.
    let custody_group_count = pairs.extra_int::<u64>(CGC_ENR_KEY).filter(|count| {
        (constants::CUSTODY_REQUIREMENT..=constants::NUMBER_OF_CUSTODY_GROUPS).contains(count)
    });

    Ok(DiscoveredPeer {
        node_id,
        peer_id,
        addrs,
        subnets,
        custody_group_count,
        fork_recheck: None,
        denials: 0,
        record: record.clone(),
    })
}

impl DiscoveredPeer {
    /// How many of `wanted` this record's advertised `custody_group_count`
    /// puts it in custody of.
    ///
    /// Zero for a record carrying no `cgc`: an unknown custody set covers
    /// nothing, which is the same way an unknown `attnets` is treated.
    pub(crate) fn custody_coverage(&self, wanted: &HashSet<u64>) -> usize {
        let Some(count) = self.custody_group_count else {
            return 0;
        };
        let Ok(columns) = das::custody_columns(self.node_id.0, count) else {
            return 0;
        };
        columns
            .iter()
            .filter(|column| wanted.contains(column))
            .count()
    }
}

/// Order candidates so the ones filling this node's gaps are dialed first:
/// custody columns it samples that are undersupplied (fewer connected
/// custodians than `dial::CUSTODY_REDUNDANCY_TARGET`), then the subscribed
/// attestation subnets the subnet hunt is looking for (`wanted_subnets`, see
/// [`super::subnets`]), then attestation subnets no connected peer covers.
///
/// A wanted subnet outranks any other uncovered one because this node needs
/// it: it subscribes to it, and publishes its own attestations there. The
/// subnet hunt's finds land in the same queue and rank here like any other
/// candidate, which is what puts them ahead of the crawl's random draws.
///
/// Custody outranks subnets because the two shortfalls do not cost the same.
/// At the extreme, a column no connected peer custodies cannot be fetched by
/// root at all, since every peer answers `DataColumnsByRoot` for a column it
/// does not hold with an empty list, and the availability gate then stops the
/// chain on the first block that needs it. But thin, nonzero supply is not
/// safe either: a by-root lookup retries against a custodian it has not
/// already asked, so a column with fewer custodians than the retry ladder has
/// rounds exhausts its ladder re-asking peers that already failed it, with no
/// fresh one left to try. That is the failure a mainnet follower actually hit
/// with 5-8 custodians per sampled column: 78% of its by-root requests went
/// unanswered even though every column had *some* custodian. An uncovered
/// attestation subnet only narrows what this node sees of the mesh, by
/// comparison. The ordering also puts a supernode, which custodies every
/// column, ahead of everything else while any column is undersupplied, which
/// is the fastest way out of that state.
///
/// A candidate advertising neither scores zero on both and sorts last, but is
/// never dropped: with few peers, any peer is better than none.
pub(crate) fn rank_candidates(
    candidates: &mut [DiscoveredPeer],
    covered_subnets: &HashSet<u64>,
    wanted_columns: &HashSet<u64>,
    wanted_subnets: &HashSet<u64>,
) {
    candidates.sort_by_key(|candidate| {
        // Skipped rather than computed and discarded when nothing is wanted,
        // which is every lean node and every beacon node whose peers already
        // supply every sampled column at the target: `custody_coverage` runs
        // the custody shuffle per candidate.
        let columns = if wanted_columns.is_empty() {
            0
        } else {
            candidate.custody_coverage(wanted_columns)
        };
        let wanted = candidate
            .subnets
            .iter()
            .filter(|subnet| wanted_subnets.contains(subnet))
            .count();
        let subnets = candidate
            .subnets
            .iter()
            .filter(|subnet| !covered_subnets.contains(subnet))
            .count();
        (
            std::cmp::Reverse(columns),
            std::cmp::Reverse(wanted),
            std::cmp::Reverse(subnets),
        )
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethrex_p2p::types::{Node, NodeRecordPairs};
    use ethrex_p2p::utils::public_key_from_signing_key;
    use libssz::SszEncode;
    use std::collections::HashSet;
    use std::net::Ipv6Addr;

    use super::super::enr::{
        LocalEnrParams, QUIC_ENR_KEY, QUIC6_ENR_KEY, TCP6_ENR_KEY, UDP6_ENR_KEY, build_local_enr,
        encode_attnets,
    };

    /// The committee count these tests admit against. `set_attnets` encodes to
    /// the same width, so the subnets below are all meant to be in range.
    const TEST_COMMITTEE_COUNT: u64 = 8;

    /// Build an ENR, applying `set_entries` to its extras so each test can omit
    /// or corrupt exactly one of them.
    ///
    /// Entries go through the same `set_extra*` accessors `build_local_enr` uses,
    /// rather than assigning `extra_fields` directly: a record these tests accept
    /// is then one built the way production builds it, encoding included.
    fn record_with(set_entries: impl FnOnce(&mut NodeRecordPairs)) -> NodeRecord {
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let public_key = public_key_from_signing_key(&signer);
        let node = Node::new(IpAddr::from(Ipv4Addr::LOCALHOST), 9010, 0, public_key);
        let mut record = NodeRecord::from_node(&node, 1, &signer).unwrap();
        // `from_node` writes `tcp: 0`; the real builder leaves it unset. Drop it
        // so these records match what `build_local_enr` publishes, and re-sign
        // once with the extras applied.
        record
            .edit(&signer, |pairs| {
                pairs.tcp_port = None;
                set_entries(pairs);
            })
            .unwrap();
        record
    }

    fn set_eth2(pairs: &mut NodeRecordPairs, fork_id: EnrForkId) {
        pairs.set_extra(ETH2_ENR_KEY, fork_id.to_ssz());
    }

    fn set_quic(pairs: &mut NodeRecordPairs, port: u16) {
        pairs.set_extra_int(QUIC_ENR_KEY, port.into());
    }

    fn set_attnets(pairs: &mut NodeRecordPairs, subnets: &[u64]) {
        let subnets = subnets.iter().copied().collect::<HashSet<_>>();
        set_attnets_bits(pairs, encode_attnets(&subnets, TEST_COMMITTEE_COUNT));
    }

    /// `attnets` from raw bytes, for the widths `encode_attnets` would not
    /// produce for us: a foreign committee count, or a hostile pad.
    fn set_attnets_bits(pairs: &mut NodeRecordPairs, bits: Vec<u8>) {
        pairs.set_extra(ATTNETS_ENR_KEY, bits);
    }

    /// The `eth2` and `quic` entries that get a record past every check except
    /// the one under test.
    fn set_admissible_entries(pairs: &mut NodeRecordPairs) {
        set_eth2(pairs, EnrForkId::local());
        set_quic(pairs, 9001);
    }

    fn admit_record(record: &NodeRecord) -> Result<DiscoveredPeer, RejectReason> {
        admit_record_on(record, false)
    }

    fn admit_record_on(
        record: &NodeRecord,
        public_addresses_only: bool,
    ) -> Result<DiscoveredPeer, RejectReason> {
        let local = EnrForkId::local();
        admit(
            record,
            &local,
            &[],
            TEST_COMMITTEE_COUNT,
            public_addresses_only,
        )
    }

    /// Build a record whose pairs are fully controlled, bypassing
    /// `from_pairs`'s automatic `secp256k1` population.
    /// `admit` never checks the signature, so an all-zero one is fine; this
    /// is the only way to reach a record with a missing/invalid public key or
    /// with neither `ip` nor `ip6`, both of which `record_with` always fills
    /// in from the `Node` it wraps.
    fn raw_record(mut pairs: NodeRecordPairs) -> NodeRecord {
        set_admissible_entries(&mut pairs);
        NodeRecord::new(ethrex_common::H512::zero(), 1, pairs)
    }

    impl DiscoveredPeer {
        /// A candidate carrying only what ranking looks at. Ranking never reads
        /// the identity, so both ids are placeholders.
        fn for_test(subnets: Vec<u64>) -> Self {
            Self {
                node_id: H256::zero(),
                peer_id: PeerId::random(),
                addrs: vec![Multiaddr::empty()],
                subnets,
                custody_group_count: None,
                fork_recheck: None,
                denials: 0,
                record: NodeRecord::default(),
            }
        }
    }

    #[test]
    fn accepts_a_well_formed_peer() {
        let record = record_with(|pairs| {
            set_attnets(pairs, &[2, 5]);
            set_admissible_entries(pairs);
        });
        let peer = admit_record(&record).expect("accepted");
        assert_eq!(peer.subnets, vec![2, 5]);
        assert_eq!(
            peer.addrs,
            vec![
                format!("/ip4/127.0.0.1/udp/9001/quic-v1/p2p/{}", peer.peer_id)
                    .parse()
                    .unwrap()
            ]
        );
    }

    /// On a public network a record is dialed only at public addresses, so one
    /// naming this host, its network or a metadata service is refused. A
    /// private network's peers live at those, so it admits them. An address
    /// that names no single host is refused on both.
    #[test]
    fn a_record_is_dialed_only_where_its_networks_peers_can_be() {
        let admitted = |ip: &str, public_only: bool| {
            let ip: IpAddr = ip.parse().expect("an address");
            let record = record_with(|pairs| {
                set_admissible_entries(pairs);
                pairs.set_extra_int(QUIC6_ENR_KEY, 9001);
                pairs.ip = None;
                pairs.ip6 = None;
                match ip {
                    IpAddr::V4(ip) => pairs.ip = Some(ip),
                    IpAddr::V6(ip) => pairs.ip6 = Some(ip),
                }
            });
            match admit_record_on(&record, public_only) {
                Ok(peer) => {
                    assert!(!peer.addrs.is_empty(), "{ip}");
                    true
                }
                Err(reason) => {
                    assert_eq!(reason, RejectReason::UndialableAddress, "{ip}");
                    false
                }
            }
        };
        for ip in ["8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"] {
            assert!(admitted(ip, true), "{ip} on a public network");
            assert!(admitted(ip, false), "{ip} on a private network");
        }
        for ip in [
            "127.0.0.1",
            "10.0.0.7",
            "172.16.0.10",
            "192.168.1.5",
            "100.64.0.1",
            "169.254.169.254",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fd12:3456:789a::1",
            "fe80::1",
        ] {
            assert!(!admitted(ip, true), "{ip} on a public network");
            assert!(admitted(ip, false), "{ip} on a private network");
        }
        for ip in [
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "239.255.255.250",
            "::",
            "ff02::1",
            "::ffff:0.0.0.0",
            "::ffff:224.0.0.1",
        ] {
            assert!(!admitted(ip, true), "{ip} on a public network");
            assert!(!admitted(ip, false), "{ip} on a private network");
        }
    }

    /// The filter discovery runs is told which kind of network it is on, and a
    /// record with one public address is dialed at that one alone.
    #[test]
    fn a_public_networks_filter_dials_only_the_public_address_of_a_record() {
        let record = record_with(|pairs| {
            set_admissible_entries(pairs);
            pairs.set_extra_int(QUIC6_ENR_KEY, 9001);
            pairs.ip = Some(Ipv4Addr::new(10, 0, 0, 7));
            pairs.ip6 = Some("2606:4700:4700::1111".parse().expect("an address"));
        });
        let filter = |public| LeanFilter::new(EnrForkId::local(), TEST_COMMITTEE_COUNT, public);
        let dialed = |public| {
            let peer = filter(public).dial_target(&record).expect("admitted");
            let addrs: Vec<String> = peer.addrs.iter().map(Multiaddr::to_string).collect();
            addrs
                .iter()
                .map(|addr| addr.split('/').nth(2).expect("an address").to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(dialed(true), ["2606:4700:4700::1111"]);
        assert_eq!(dialed(false), ["10.0.0.7", "2606:4700:4700::1111"]);
    }

    #[test]
    fn accepts_a_tcp_only_peer() {
        // Every published mainnet beacon-chain bootnode looks like this: `tcp`
        // and `udp`, no `quic`. Before TCP support this was `NoQuicPort`.
        let record = record_with(|pairs| {
            set_eth2(pairs, EnrForkId::local());
            pairs.tcp_port = Some(9001);
        });
        let peer = admit_record(&record).expect("accepted");
        assert_eq!(
            peer.addrs,
            vec![
                format!("/ip4/127.0.0.1/tcp/9001/p2p/{}", peer.peer_id)
                    .parse()
                    .unwrap()
            ]
        );
    }

    #[test]
    fn accepts_a_peer_with_both_transports_and_offers_both_addresses() {
        // Both addresses must reach the dial, and nothing here pins their
        // order: libp2p races them within one attempt and takes whichever
        // handshake finishes first, so position confers no preference (see
        // `dial_addrs`).
        let record = record_with(|pairs| {
            set_eth2(pairs, EnrForkId::local());
            set_quic(pairs, 9001);
            pairs.tcp_port = Some(9002);
        });
        let peer = admit_record(&record).expect("accepted");
        let expected: HashSet<Multiaddr> = HashSet::from([
            format!("/ip4/127.0.0.1/udp/9001/quic-v1/p2p/{}", peer.peer_id)
                .parse()
                .unwrap(),
            format!("/ip4/127.0.0.1/tcp/9002/p2p/{}", peer.peer_id)
                .parse()
                .unwrap(),
        ]);
        assert_eq!(peer.addrs.iter().cloned().collect::<HashSet<_>>(), expected);
    }

    #[test]
    fn rejects_a_peer_with_no_eth2_entry() {
        let record = record_with(|pairs| set_quic(pairs, 9001));
        assert_eq!(admit_record(&record), Err(RejectReason::MissingForkId));
    }

    #[test]
    fn rejects_a_peer_on_another_network() {
        let mut foreign = EnrForkId::local();
        foreign.fork_digest = [0xde, 0xad, 0xbe, 0xef];
        let record = record_with(|pairs| {
            set_eth2(pairs, foreign);
            set_quic(pairs, 9001);
        });
        assert_eq!(admit_record(&record), Err(RejectReason::ForkDigestMismatch));
    }

    #[test]
    fn accepts_a_peer_with_a_different_upcoming_fork() {
        // Per the spec's MAY, and lighthouse: "next_fork_epoch and
        // next_fork_version can be different so that we can connect to peers who
        // aren't compatible with an upcoming fork. fork_digest **must** be same."
        let mut upcoming = EnrForkId::local();
        upcoming.next_fork_version = [9, 9, 9, 9];
        upcoming.next_fork_epoch = FAR_FUTURE_EPOCH - 1;
        let record = record_with(|pairs| {
            set_eth2(pairs, upcoming);
            set_quic(pairs, 9001);
        });
        assert!(admit_record(&record).is_ok());
    }

    #[test]
    fn rejects_a_peer_with_no_quic_or_tcp_port() {
        // Reachable by discv5 but over neither transport we speak.
        let record = record_with(|pairs| set_eth2(pairs, EnrForkId::local()));
        assert_eq!(
            admit_record(&record),
            Err(RejectReason::NoDialableTransport)
        );
    }

    #[test]
    fn rejects_a_peer_with_a_quic_port_of_zero_and_no_tcp() {
        // A port of 0 is undialable, and this is also how an absent entry
        // decodes (left-padded to 0u16), so it must hit the same reason as
        // `rejects_a_peer_with_no_quic_or_tcp_port` rather than sail through as
        // "accepted" with an unusable `/udp/0/quic-v1` multiaddr.
        let record = record_with(|pairs| {
            set_eth2(pairs, EnrForkId::local());
            set_quic(pairs, 0);
        });
        assert_eq!(
            admit_record(&record),
            Err(RejectReason::NoDialableTransport)
        );
    }

    #[test]
    fn rejects_a_peer_with_a_tcp_port_of_zero_and_no_quic() {
        // `tcp: 0` decodes the same way an absent entry does, exactly as
        // `quic: 0` does, so it must reach the same rejection.
        let record = record_with(|pairs| {
            set_eth2(pairs, EnrForkId::local());
            pairs.tcp_port = Some(0);
        });
        assert_eq!(
            admit_record(&record),
            Err(RejectReason::NoDialableTransport)
        );
    }

    const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);

    /// Move a record [`record_with`] built to [`V6`] alone, with no port yet.
    fn set_ipv6_only(pairs: &mut NodeRecordPairs) {
        set_eth2(pairs, EnrForkId::local());
        pairs.ip = None;
        pairs.udp_port = None;
        pairs.ip6 = Some(V6);
    }

    /// `peer`'s dial addresses, without the peer id each of them ends in.
    fn dialed_at(peer: &DiscoveredPeer) -> Vec<String> {
        let suffix = format!("/p2p/{}", peer.peer_id);
        let stripped = peer.addrs.iter().map(|addr| {
            let addr = addr.to_string();
            let stripped = addr.strip_suffix(&suffix);
            stripped.expect("ends in the peer id").to_string()
        });
        stripped.collect()
    }

    #[test]
    fn accepts_an_ipv6_peer_at_its_quic6_and_tcp6_ports() {
        let record = record_with(|pairs| {
            set_ipv6_only(pairs);
            pairs.set_extra_int(UDP6_ENR_KEY, 9000);
            pairs.set_extra_int(TCP6_ENR_KEY, 9001);
            pairs.set_extra_int(QUIC6_ENR_KEY, 9002);
        });
        let peer = admit_record(&record).expect("accepted");
        assert_eq!(
            dialed_at(&peer),
            [
                "/ip6/2001:db8::7/udp/9002/quic-v1",
                "/ip6/2001:db8::7/tcp/9001",
            ]
        );
    }

    /// The record this node publishes at an IPv6 address is one it would dial.
    #[test]
    fn accepts_the_record_a_node_publishes_on_ipv6() {
        let record = build_local_enr(&LocalEnrParams {
            signer: secp256k1::SecretKey::new(&mut rand::rngs::OsRng),
            ip: V6.into(),
            discovery_port: 9000,
            p2p_port: 9001,
            subscription_subnets: HashSet::new(),
            attestation_committee_count: TEST_COMMITTEE_COUNT,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: None,
        })
        .expect("ENR builds");
        let peer = admit_record(&record).expect("accepted");
        assert_eq!(
            dialed_at(&peer),
            [
                "/ip6/2001:db8::7/udp/9001/quic-v1",
                "/ip6/2001:db8::7/tcp/9001",
            ]
        );
    }

    /// EIP-778 has `tcp` stand for both addresses when there is no `tcp6`.
    #[test]
    fn an_ipv6_peer_without_tcp6_is_dialed_at_its_tcp_port() {
        let record = record_with(|pairs| {
            set_ipv6_only(pairs);
            pairs.tcp_port = Some(9001);
        });
        let peer = admit_record(&record).expect("accepted");
        assert_eq!(dialed_at(&peer), ["/ip6/2001:db8::7/tcp/9001"]);
    }

    /// Only a missing `tcp6` falls back to `tcp`. One the record carries is its
    /// answer for IPv6 even when no port can be read from it (70000, a leading
    /// zero byte, a list), so a peer at an IPv6 address alone, whose only other
    /// port is that `tcp`, has nothing to dial.
    #[test]
    fn rejects_an_ipv6_peer_whose_only_tcp6_is_unreadable() {
        let unreadable: [&[u8]; 3] = [
            &[0x83, 0x01, 0x11, 0x70],
            &[0x82, 0x00, 0x05],
            &[0xc2, 0x01, 0x02],
        ];
        for raw in unreadable {
            let record = record_with(|pairs| {
                set_ipv6_only(pairs);
                pairs.tcp_port = Some(9001);
                let entry = (TCP6_ENR_KEY.to_vec().into(), raw.to_vec().into());
                pairs.extra_fields.push(entry);
            });
            assert_eq!(
                admit_record(&record),
                Err(RejectReason::NoDialableTransport),
                "tcp6 = {raw:02x?}"
            );
        }
    }

    /// `quic` is IPv4's port alone, so it makes nothing dialable at an IPv6
    /// address, and neither does a discv5 port.
    #[test]
    fn rejects_an_ipv6_peer_whose_only_libp2p_port_is_quic() {
        let record = record_with(|pairs| {
            set_ipv6_only(pairs);
            set_quic(pairs, 9001);
            pairs.set_extra_int(UDP6_ENR_KEY, 9000);
        });
        assert_eq!(
            admit_record(&record),
            Err(RejectReason::NoDialableTransport)
        );
    }

    #[test]
    fn a_dual_stack_peer_is_dialed_at_each_address_on_its_own_ports() {
        let record = record_with(|pairs| {
            set_eth2(pairs, EnrForkId::local());
            pairs.ip6 = Some(V6);
            pairs.tcp_port = Some(9001);
            set_quic(pairs, 9002);
            pairs.set_extra_int(TCP6_ENR_KEY, 9003);
            pairs.set_extra_int(QUIC6_ENR_KEY, 9004);
        });
        let peer = admit_record(&record).expect("accepted");
        assert_eq!(
            dialed_at(&peer),
            [
                "/ip4/127.0.0.1/udp/9002/quic-v1",
                "/ip4/127.0.0.1/tcp/9001",
                "/ip6/2001:db8::7/udp/9004/quic-v1",
                "/ip6/2001:db8::7/tcp/9003",
            ]
        );
    }

    /// One address with a port to dial is enough, whichever it is.
    #[test]
    fn a_dual_stack_peer_with_ports_at_one_address_is_dialed_there() {
        let v6_only = record_with(|pairs| {
            set_eth2(pairs, EnrForkId::local());
            pairs.ip6 = Some(V6);
            pairs.set_extra_int(TCP6_ENR_KEY, 9003);
        });
        let peer = admit_record(&v6_only).expect("accepted");
        assert_eq!(dialed_at(&peer), ["/ip6/2001:db8::7/tcp/9003"]);

        let v4_only = record_with(|pairs| {
            set_admissible_entries(pairs);
            pairs.ip6 = Some(V6);
        });
        let peer = admit_record(&v4_only).expect("accepted");
        assert_eq!(dialed_at(&peer), ["/ip4/127.0.0.1/udp/9001/quic-v1"]);

        let neither = record_with(|pairs| {
            set_eth2(pairs, EnrForkId::local());
            pairs.ip6 = Some(V6);
        });
        assert_eq!(
            admit_record(&neither),
            Err(RejectReason::NoDialableTransport)
        );
    }

    #[test]
    fn rejects_a_peer_with_an_invalid_public_key() {
        let pairs = NodeRecordPairs {
            // `0xff` is not a valid compressed secp256k1 point tag (`02`/`03`).
            secp256k1: Some(ethrex_common::H264([0xff; 33])),
            ip: Some(Ipv4Addr::LOCALHOST),
            udp_port: Some(9010),
            ..Default::default()
        };
        assert_eq!(
            admit_record(&raw_record(pairs)),
            Err(RejectReason::BadPublicKey)
        );
    }

    #[test]
    fn rejects_a_peer_with_neither_ip_nor_ip6() {
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let compressed = signer.public_key(secp256k1::SECP256K1).serialize();
        let pairs = NodeRecordPairs {
            secp256k1: Some(ethrex_common::H264(compressed)),
            udp_port: Some(9010),
            ..Default::default()
        };
        assert_eq!(
            admit_record(&raw_record(pairs)),
            Err(RejectReason::MissingAddress)
        );
    }

    #[test]
    fn accepts_a_peer_with_no_attnets() {
        // subnet_predicate treats a missing bitfield as covering no subnets, but
        // that never excludes a peer from general discovery.
        let record = record_with(set_admissible_entries);
        let peer = admit_record(&record).expect("accepted");
        assert!(peer.subnets.is_empty());
    }

    #[test]
    fn drops_subnets_at_or_beyond_the_local_committee_count() {
        // A peer (hostile or just differently configured) can advertise subnet
        // ids our own committee count has no room for; `admit` must not surface
        // them. `subnets_from_attnets` is what enforces that (and is tested
        // directly in `enr`); this checks `admit` actually routes through it.
        let record = record_with(|pairs| {
            set_attnets_bits(pairs, encode_attnets(&HashSet::from([2u64, 8, 40]), 64));
            set_admissible_entries(pairs);
        });
        let peer = admit_record(&record).expect("accepted");
        assert_eq!(peer.subnets, vec![2]);
    }

    // --- what discovery sees, and what the dial loop finds afterwards ---

    fn filter() -> LeanFilter {
        LeanFilter::new(EnrForkId::local(), TEST_COMMITTEE_COUNT, false)
    }

    /// What the dial loop would find for `record`, going the way it really
    /// goes: discovery hands it a node id, and the target must have been filed
    /// under that id when the filter judged the record.
    fn filed_target(policy: &LeanFilter, record: &NodeRecord) -> Option<DiscoveredPeer> {
        let key = read_public_key(record.pairs())?;
        policy.dial_target_for(&node_id_from_public_key(&key))
    }

    #[test]
    fn a_target_is_keyed_by_the_node_id_discovery_will_name_it_with() {
        // The dial loop looks a target up under the id carried by the `Node`
        // discovery hands back, so our derivation has to be ethrex's. Were it
        // not, every lookup would miss and nothing would surface it: the loop
        // would keep drawing candidates and dial none of them.
        let record = record_with(set_admissible_entries);

        let peer = admit_record(&record).expect("accepted");

        assert_eq!(
            peer.node_id,
            Node::from_enr(&record).expect("a node").node_id()
        );
    }

    #[test]
    fn a_well_formed_record_is_accepted_and_dialable() {
        let record = record_with(|pairs| {
            set_attnets(pairs, &[2, 5]);
            set_admissible_entries(pairs);
        });

        let policy = filter();
        assert!(policy.accepts(&record));
        let peer = filed_target(&policy, &record).expect("dialable");
        assert_eq!(peer.subnets, vec![2, 5]);
    }

    #[test]
    fn another_network_is_rejected() {
        let mut foreign = EnrForkId::local();
        foreign.fork_digest = [0xde, 0xad, 0xbe, 0xef];
        let record = record_with(|pairs| {
            set_eth2(pairs, foreign);
            set_quic(pairs, 9001);
        });

        let policy = filter();
        assert!(!policy.accepts(&record));
        assert!(filed_target(&policy, &record).is_none());
    }

    #[test]
    fn a_fork_boundary_moves_what_every_clone_admits() {
        // Discovery owns a clone of the filter, so a boundary has to reach
        // it through the shared policy rather than through the dial loop's copy.
        let table_copy = filter();
        let dial_copy = table_copy.clone();

        let mut next = EnrForkId::local();
        next.fork_digest = [0xde, 0xad, 0xbe, 0xef];
        let on_next = record_with(|pairs| {
            set_eth2(pairs, next);
            set_quic(pairs, 9001);
        });
        let on_local = record_with(|pairs| {
            set_eth2(pairs, EnrForkId::local());
            set_quic(pairs, 9001);
        });
        assert!(!table_copy.accepts(&on_next));

        // Window open: both sides of the boundary are admitted.
        dial_copy.set_fork_id(EnrForkId::local(), vec![next.fork_digest], None);
        assert!(table_copy.accepts(&on_next));
        assert!(table_copy.accepts(&on_local));

        // Switched and window closed: only the new digest.
        dial_copy.set_fork_id(next, Vec::new(), None);
        assert!(table_copy.accepts(&on_next));
        assert!(!table_copy.accepts(&on_local));
    }

    #[test]
    fn a_peer_left_on_a_past_digest_is_not_dialed_once_the_window_closes() {
        // Discovery judged this record when it arrived and re-judges it only
        // on a higher `seq`, which a peer that never upgrades does not
        // publish. So it keeps offering the peer after the boundary, and the
        // dial loop has to turn it away itself once the old digest is no
        // longer held.
        let policy = filter();
        let on_local = record_with(set_admissible_entries);
        assert!(policy.accepts(&on_local));
        let node_id = admit_record(&on_local).expect("admitted").node_id;

        let mut next = EnrForkId::local();
        next.fork_digest = [0xde, 0xad, 0xbe, 0xef];

        // Switched, window still open: the old digest is held, so dialable.
        policy.set_fork_id(next, vec![EnrForkId::local().fork_digest], None);
        assert!(policy.dial_target_for(&node_id).is_some());

        // Window closed: still filed, since nothing re-ran the filter, but no
        // longer dialed.
        policy.set_fork_id(next, Vec::new(), None);
        assert!(policy.dial_targets.get(&node_id).is_some());
        assert_eq!(policy.dial_target_for(&node_id), None);
    }

    /// Two nodes on one fork digest that disagree about the next fork keep each
    /// other until the first of the two boundaries, whichever entry the
    /// disagreement is in. Nodes that agree have nothing to settle.
    #[test]
    fn a_disagreement_about_the_next_fork_waits_for_the_earlier_boundary() {
        let local = EnrForkId {
            next_fork_version: [9, 0, 0, 1],
            next_fork_epoch: 500,
            ..EnrForkId::local()
        };
        let next_digest = Some([1, 2, 3, 4]);
        let recheck = |remote: EnrForkId, remote_next| {
            next_fork_recheck(&local, next_digest, &remote, remote_next)
        };
        assert_eq!(recheck(local, next_digest), None);

        let version = EnrForkId {
            next_fork_version: [9, 0, 0, 2],
            ..local
        };
        let earlier = EnrForkId {
            next_fork_epoch: 400,
            ..local
        };
        let later = EnrForkId {
            next_fork_epoch: FAR_FUTURE_EPOCH,
            ..local
        };
        assert_eq!(recheck(version, next_digest), Some(500));
        assert_eq!(recheck(earlier, next_digest), Some(400));
        assert_eq!(recheck(later, next_digest), Some(500));
        assert_eq!(recheck(local, Some([1, 2, 3, 5])), Some(500));
        assert_eq!(recheck(local, None), Some(500));
        // Neither side has a fork ahead: there is no boundary to wait for.
        let none_ahead = next_fork_recheck(&later, None, &later, next_digest);
        assert_eq!(none_ahead, None);

        // Admission lets every one of them through, with the epoch noted.
        let policy = filter();
        policy.set_fork_id(local, Vec::new(), next_digest);
        for remote in [version, earlier, later] {
            let record = record_with(|pairs| {
                set_eth2(pairs, remote);
                set_quic(pairs, 9001);
                pairs.set_extra(NFD_ENR_KEY, vec![1, 2, 3, 4]);
            });
            let peer = policy.dial_target(&record).expect("admitted");
            assert_eq!(peer.fork_recheck, recheck(remote, next_digest));
        }
    }

    /// The fork-entry vectors `soundness/ethlib_vectors.txt` pins with
    /// EthLib's `mayDisconnect`. Each vector's `ethlambda` is what this node's
    /// admission filter decides about the peer's record by the epoch: it
    /// refuses the record, or admits it with a fork recheck that is due by
    /// then. That is the filter's decision only; this test does not show a
    /// connected peer's transport being closed. `mayDisconnect` is a
    /// permission, which this node may decline (a vector naming a
    /// `refinement` the file defines, one that fits its inputs), but never
    /// one it may take where EthLib does not give it.
    #[test]
    fn fork_entries_match_the_pinned_ethlib_vectors() {
        use ethlambda_state_transition::beacon::ethlib_vectors::{hex_bytes, vectors};

        let fork_id = |text: &str, line| {
            let [digest, version, epoch] = text.split('/').collect::<Vec<_>>()[..] else {
                panic!("line {line}: `{text}` is not digest/version/epoch");
            };
            EnrForkId {
                fork_digest: hex_bytes(digest, line),
                next_fork_version: hex_bytes(version, line),
                next_fork_epoch: epoch.parse().expect("an epoch"),
            }
        };
        let digest = |text: &str, line| (text != "none").then(|| hex_bytes::<4>(text, line));
        for vector in vectors("may_disconnect") {
            let line = vector.line;
            let local = fork_id(vector.get("local"), line);
            let remote = fork_id(vector.get("remote"), line);
            let remote_next_digest = digest(vector.get("remote_nfd"), line);
            let also_admitted = digest(vector.get("also_admitted"), line);
            let policy = filter();
            policy.set_fork_id(
                local,
                also_admitted.into_iter().collect(),
                digest(vector.get("local_nfd"), line),
            );
            let record = record_with(|pairs| {
                set_eth2(pairs, remote);
                set_quic(pairs, 9001);
                if let Some(next_digest) = remote_next_digest {
                    pairs.set_extra(NFD_ENR_KEY, next_digest.to_vec());
                }
            });
            let epoch = vector.u64("epoch");
            let lets_go = policy
                .dial_target(&record)
                .is_none_or(|peer| peer.fork_recheck.is_some_and(|boundary| boundary <= epoch));
            let ethlib = vector.bool("ethlib");
            assert_eq!(lets_go, vector.bool("ethlambda"), "line {line}");
            assert!(
                !lets_go || ethlib,
                "line {line}: this node lets go of a peer EthLib says to keep"
            );
            assert_eq!(
                lets_go != ethlib,
                vector.optional("refinement").is_some(),
                "line {line}: a difference with EthLib, and only one, names its refinement"
            );
            // The reasons `ethlib_vectors.txt` defines, and the inputs each fits.
            if let Some(refinement) = vector.optional("refinement") {
                let fits = match refinement {
                    "also_admitted" => {
                        remote.fork_digest != local.fork_digest
                            && also_admitted == Some(remote.fork_digest)
                    }
                    // One digest, next entries that differ (all that
                    // makes mayDisconnect allow it), and no fork ahead.
                    "no_fork_ahead" => {
                        let local_next_digest = digest(vector.get("local_nfd"), line);
                        local.fork_digest == remote.fork_digest
                            && (local != remote || local_next_digest != remote_next_digest)
                            && local.next_fork_epoch == FAR_FUTURE_EPOCH
                            && remote.next_fork_epoch == FAR_FUTURE_EPOCH
                    }
                    other => panic!("line {line}: the file defines no `refinement={other}`"),
                };
                assert!(
                    fits,
                    "line {line}: `refinement={refinement}` does not fit the inputs"
                );
            }
        }
    }

    #[test]
    fn a_missing_quic_port_is_rejected() {
        // Discoverable, but not over the only transport we speak. The peer can
        // add a `quic` entry and republish: discovery runs the filter again on a
        // higher-`seq` record. This is what the dial-time `set_unwanted` this
        // replaced could not express, since ethrex never clears that flag.
        let record = record_with(|pairs| set_eth2(pairs, EnrForkId::local()));

        let policy = filter();
        assert!(!policy.accepts(&record));
        assert!(filed_target(&policy, &record).is_none());
    }

    #[test]
    fn a_peer_that_leaves_our_network_stops_being_dialable() {
        // The same node, republishing at a higher `seq` with a foreign fork
        // digest. Discovery re-judges it and stops offering it, but a target
        // left filed under its node id would still be dialed by the one draw
        // already in flight, and would sit there for the life of the process.
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let public_key = public_key_from_signing_key(&signer);
        let node = Node::new(IpAddr::from(Ipv4Addr::LOCALHOST), 9010, 0, public_key);
        let mut record = NodeRecord::from_node(&node, 1, &signer).unwrap();
        record.edit(&signer, set_admissible_entries).unwrap();

        let policy = filter();
        assert!(policy.accepts(&record));
        assert!(filed_target(&policy, &record).is_some());

        let mut foreign = EnrForkId::local();
        foreign.fork_digest = [0xde, 0xad, 0xbe, 0xef];
        record
            .edit(&signer, |pairs| set_eth2(pairs, foreign))
            .unwrap();

        assert!(!policy.accepts(&record));
        assert_eq!(filed_target(&policy, &record), None);
    }

    /// Two records of one node: an admissible one, and the one it republished
    /// after changing its QUIC port, at the next `seq`.
    fn a_record_and_its_successor() -> (NodeRecord, NodeRecord) {
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let public_key = public_key_from_signing_key(&signer);
        let node = Node::new(IpAddr::from(Ipv4Addr::LOCALHOST), 9010, 0, public_key);
        let mut record = NodeRecord::from_node(&node, 1, &signer).unwrap();
        record
            .edit(&signer, |pairs| {
                pairs.tcp_port = None;
                set_admissible_entries(pairs);
            })
            .unwrap();
        let older = record.clone();
        record.edit(&signer, |pairs| set_quic(pairs, 9777)).unwrap();
        assert!(record.seq > older.seq);
        (older, record)
    }

    #[test]
    fn an_older_record_does_not_replace_the_target_filed_from_a_newer_one() {
        // Discovery runs the filter on every sighting of a node it holds no
        // contact for, whatever the `seq`. A lagging peer relaying the node's
        // previous record must not put its old address back.
        let (older, newer) = a_record_and_its_successor();
        let policy = filter();

        assert!(policy.accepts(&newer));
        assert!(policy.accepts(&older), "admissible in itself");

        let filed = filed_target(&policy, &newer).expect("still filed");
        assert_eq!(filed.record.seq, newer.seq);
        assert_eq!(filed.addrs, admit_record(&newer).expect("accepted").addrs);
    }

    #[test]
    fn a_newer_record_replaces_the_target_filed_from_an_older_one() {
        let (older, newer) = a_record_and_its_successor();
        let policy = filter();

        assert!(policy.accepts(&older));
        assert!(policy.accepts(&newer));

        let filed = filed_target(&policy, &newer).expect("filed");
        assert_eq!(filed.record.seq, newer.seq);
    }

    #[test]
    fn an_older_record_that_is_turned_down_leaves_the_newer_target_filed() {
        // The node's previous record was on another network; its current one
        // is on ours. The old one arriving late is not the node leaving.
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let public_key = public_key_from_signing_key(&signer);
        let node = Node::new(IpAddr::from(Ipv4Addr::LOCALHOST), 9010, 0, public_key);
        let mut record = NodeRecord::from_node(&node, 1, &signer).unwrap();
        let mut foreign = EnrForkId::local();
        foreign.fork_digest = [0xde, 0xad, 0xbe, 0xef];
        record
            .edit(&signer, |pairs| {
                set_admissible_entries(pairs);
                set_eth2(pairs, foreign);
            })
            .unwrap();
        let older = record.clone();
        record.edit(&signer, set_admissible_entries).unwrap();

        let policy = filter();
        assert!(policy.accepts(&record));
        assert!(!policy.accepts(&older));

        assert!(filed_target(&policy, &record).is_some());
    }

    #[test]
    fn an_evicted_target_is_filed_again_from_the_record_discovery_holds() {
        // Enough admissions since to push the node's target out. Discovery
        // still holds the node and offers it, but will not run the filter on a
        // record it has judged, so the dial loop hands the record back itself.
        let record = record_with(set_admissible_entries);
        let policy = filter();
        assert!(policy.accepts(&record));
        for n in 1..=MAX_DIAL_TARGETS as u64 {
            policy.dial_targets.record(numbered_target(n));
        }
        let node_id = admit_record(&record).expect("accepted").node_id;
        assert!(!policy.is_filed(&node_id), "evicted");

        let peer = policy.file_again(&record).expect("still admitted");

        assert_eq!(peer.node_id, node_id);
        assert_eq!(filed_target(&policy, &record), Some(peer));
    }

    #[test]
    fn a_record_no_longer_admitted_is_not_filed_again() {
        let mut foreign = EnrForkId::local();
        foreign.fork_digest = [0xde, 0xad, 0xbe, 0xef];
        let record = record_with(|pairs| {
            set_admissible_entries(pairs);
            set_eth2(pairs, foreign);
        });
        let policy = filter();

        assert_eq!(policy.file_again(&record), None);
        assert!(filed_target(&policy, &record).is_none());
    }

    /// A target filed under the node id `n`. Nothing below reads anything else.
    fn numbered_target(n: u64) -> DiscoveredPeer {
        DiscoveredPeer {
            node_id: H256::from_low_u64_be(n),
            ..DiscoveredPeer::for_test(vec![])
        }
    }

    #[test]
    fn a_full_map_makes_room_for_a_new_target() {
        // On mainnet, nodes that left the network fill the map. Refusing what
        // arrives after that would leave the dial loop skipping every node
        // discovery offers it from then on.
        let targets = DialTargets::default();
        let max = MAX_DIAL_TARGETS as u64;
        for n in 0..max {
            targets.record(numbered_target(n));
        }
        // A newer record from a node already filed takes no second place.
        targets.record(numbered_target(1));
        assert_eq!(targets.lock().order.len(), MAX_DIAL_TARGETS);

        targets.record(numbered_target(max));

        assert!(targets.get(&H256::from_low_u64_be(max)).is_some());
        assert!(
            targets.get(&H256::from_low_u64_be(0)).is_none(),
            "the oldest target makes room"
        );
        assert!(
            targets.get(&H256::from_low_u64_be(1)).is_some(),
            "a re-recorded target keeps its first place in line, so only one goes"
        );
        let held = targets.lock();
        assert_eq!(held.by_id.len(), MAX_DIAL_TARGETS);
        assert_eq!(held.order.len(), MAX_DIAL_TARGETS);
    }

    #[test]
    fn a_forgotten_target_leaves_no_place_in_line_behind() {
        let targets = DialTargets::default();
        for n in 0..3 {
            targets.record(numbered_target(n));
        }

        targets.forget(&H256::from_low_u64_be(1), numbered_target(1).record.seq);
        targets.record(numbered_target(1));

        let order: Vec<H256> = targets.lock().order.iter().copied().collect();
        assert_eq!(
            order,
            [0, 2, 1].map(H256::from_low_u64_be),
            "filed again, it goes to the back once rather than holding its old place too"
        );
    }

    #[test]
    fn a_hostile_oversized_attnets_cannot_dominate_the_ranking() {
        // The honest peer claims one real subnet. The hostile peer claims none
        // of them but pads its `attnets` with 100 bytes of 0xFF, decoding to
        // 800 subnet ids no 8-subnet committee has. Unclamped, that raw count
        // would outrank every honest peer forever. The padding stays well under
        // EIP-778's 300-byte record limit, past which ethrex refuses to sign.
        let mut hostile_bits = vec![0u8; TEST_COMMITTEE_COUNT.div_ceil(8) as usize];
        hostile_bits.extend(vec![0xffu8; 100]);

        let honest = record_with(|pairs| {
            set_attnets(pairs, &[3]);
            set_admissible_entries(pairs);
        });
        let hostile = record_with(|pairs| {
            set_attnets_bits(pairs, hostile_bits);
            set_eth2(pairs, EnrForkId::local());
            set_quic(pairs, 9002);
        });

        let policy = filter();
        let mut admitted: Vec<_> = [honest, hostile]
            .iter()
            .map(|record| {
                assert!(policy.accepts(record));
                filed_target(&policy, record).expect("both are admitted")
            })
            .collect();
        assert!(
            admitted
                .iter()
                .all(|peer| peer.subnets.iter().all(|&s| s < TEST_COMMITTEE_COUNT)),
            "no admitted peer may advertise a subnet outside the local committee"
        );

        rank_candidates(
            &mut admitted,
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(
            admitted[0].subnets,
            vec![3],
            "the honest peer's real subnet must outrank the hostile peer's fabricated ones"
        );
    }

    #[test]
    fn ranks_candidates_by_uncovered_subnets() {
        // Subnet 0 is already covered, so `[0]` scores zero, `[2]` scores one
        // and `[2, 3]` scores two.
        let mut candidates = vec![
            DiscoveredPeer::for_test(vec![0]),
            DiscoveredPeer::for_test(vec![2]),
            DiscoveredPeer::for_test(vec![2, 3]),
        ];
        rank_candidates(
            &mut candidates,
            &HashSet::from([0u64, 1]),
            &HashSet::new(),
            &HashSet::new(),
        );
        let order: Vec<_> = candidates.iter().map(|c| c.subnets.clone()).collect();
        assert_eq!(order, vec![vec![2, 3], vec![2], vec![0]]);
    }

    #[test]
    fn a_wanted_subnet_outranks_more_uncovered_ones() {
        // Nothing is covered, so `[1, 2, 3]` fills three gaps and `[0]` one.
        // But subnet 0 is one this node subscribes to and is hunting peers
        // for, and the others are not, so the one peer on it goes first.
        let mut candidates = vec![
            DiscoveredPeer::for_test(vec![1, 2, 3]),
            DiscoveredPeer::for_test(vec![0]),
        ];
        rank_candidates(
            &mut candidates,
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::from([0u64]),
        );
        let order: Vec<_> = candidates.iter().map(|c| c.subnets.clone()).collect();
        assert_eq!(order, vec![vec![0], vec![1, 2, 3]]);

        // A column gap still comes first: the hunt sits below custody.
        let supernode = custodian(constants::NUMBER_OF_CUSTODY_GROUPS);
        let mut candidates = vec![DiscoveredPeer::for_test(vec![0]), supernode.clone()];
        rank_candidates(
            &mut candidates,
            &HashSet::new(),
            &HashSet::from([97u64]),
            &HashSet::from([0u64]),
        );
        assert_eq!(candidates[0].peer_id, supernode.peer_id);
    }

    /// A candidate with the node id its key derives, as admission files one,
    /// so the custody set computed for it is the one the peer itself keeps.
    fn custodian(custody_group_count: u64) -> DiscoveredPeer {
        let secret = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let keypair = libp2p::identity::secp256k1::SecretKey::try_from_bytes(
            &mut secret.secret_bytes().clone(),
        )
        .map(libp2p::identity::secp256k1::Keypair::from)
        .expect("a valid key");
        let node_id = node_id_from_public_key(keypair.public());
        DiscoveredPeer {
            peer_id: libp2p::identity::Keypair::from(keypair)
                .public()
                .to_peer_id(),
            node_id,
            addrs: vec![Multiaddr::empty()],
            subnets: vec![],
            custody_group_count: Some(custody_group_count),
            fork_recheck: None,
            denials: 0,
            record: NodeRecord::default(),
        }
    }

    #[test]
    fn a_peer_custodying_a_wanted_column_outranks_a_better_connected_one() {
        // A supernode custodies every column, so it covers whatever is wanted.
        let supernode = custodian(constants::NUMBER_OF_CUSTODY_GROUPS);
        let well_subnetted = DiscoveredPeer::for_test(vec![0, 1, 2, 3]);

        let mut candidates = vec![well_subnetted.clone(), supernode.clone()];
        rank_candidates(
            &mut candidates,
            &HashSet::new(),
            &HashSet::from([97u64]),
            &HashSet::new(),
        );
        assert_eq!(
            candidates[0].peer_id, supernode.peer_id,
            "a column no peer holds stops the chain; an uncovered subnet only narrows the view"
        );

        // With every column covered, subnet coverage decides again.
        let mut candidates = vec![supernode.clone(), well_subnetted.clone()];
        rank_candidates(
            &mut candidates,
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(candidates[0].peer_id, well_subnetted.peer_id);
    }

    #[test]
    fn a_peer_that_named_no_custody_count_is_never_credited_with_a_column() {
        // The ENR carried no `cgc`, so nothing is known about what this peer
        // keeps. Guessing would aim lookups at a peer that answers empty.
        let mut unknown = custodian(constants::NUMBER_OF_CUSTODY_GROUPS);
        unknown.custody_group_count = None;

        assert_eq!(unknown.custody_coverage(&HashSet::from([97u64])), 0);
    }

    #[test]
    fn ranking_keeps_subnet_less_candidates_last_but_present() {
        let mut candidates = vec![
            DiscoveredPeer::for_test(vec![]),
            DiscoveredPeer::for_test(vec![7]),
        ];
        rank_candidates(
            &mut candidates,
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        let order: Vec<_> = candidates.iter().map(|c| c.subnets.clone()).collect();
        assert_eq!(
            order,
            vec![vec![7], vec![]],
            "a subnet-less candidate sorts last but is never dropped"
        );
    }
}
