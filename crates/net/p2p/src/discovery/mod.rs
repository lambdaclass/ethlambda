//! discv5 peer discovery, built on ethrex's discovery stack.
//!
//! ethrex's `DiscoveryServer` runs discv5-only on its own UDP socket and keeps
//! what it finds to itself. ethlambda asks it for dial candidates, applies the
//! spec checks in [`admission`] as each ENR arrives, and dials the survivors
//! over libp2p. Both dial paths, discovered peers and static bootnodes alike, hand
//! the swarm every address a peer advertises (`quic` and `tcp`) in one attempt
//! and let libp2p race them.
//!
//! The traffic across that boundary runs one way, into discovery: a request for
//! the next candidate, a cast per connection opened or closed, and the
//! [`subnets`] hunt's predicate queries. The casts are what let discovery pace
//! its own lookups, since a libp2p connection is otherwise invisible to it.
//!
//! This node's ENR lives in one lock-free slot that discovery serves from.
//! discv5's IP voting re-signs it when the address moves, [`LocalEnrWriter`]
//! re-signs it when a fork boundary moves the `eth2` and `nfd` entries, the
//! joined sync committee subnets move `syncnets` or validator custody raises
//! `cgc`, and [`LocalEnr`] reads it for the Beacon API. The P2P actor saves it
//! to the data directory at startup, when one of those edits moves it and when
//! the actor stops
//! ([`dial::save_served_enr`]), and whenever a dial tick finds it moved
//! ([`dial::save_served_enr_on_tick`], which waits a while after a failed
//! save), so the next start's record follows it ([`spawn_discovery`]'s
//! `previous`).
//!
//! See `docs/discovery.md` for the operator-facing description.

pub mod admission;
pub(crate) mod dial;
pub mod enr;
pub(crate) mod node_id;
pub(crate) mod subnets;

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ethlambda_types::beacon::primitives::ForkDigest;
use ethrex_p2p::discovery::{DiscoveryConfig, DiscoveryHandle, DiscoveryServer};
use ethrex_p2p::types::{LocalNode, Node, NodeRecord, SharedLocalNode};
use libssz::SszEncode;
use secp256k1::SecretKey;
use spawned_concurrency::tasks::ActorRef;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::Bootnode;
use admission::LeanFilter;
use enr::{
    CGC_ENR_KEY, ETH2_ENR_KEY, EnrForkId, LocalEnrParams, NFD_ENR_KEY, SYNCNETS_ENR_KEY,
    build_local_enr_after,
};

/// Dials per second the loop opens when this node has no peers at all.
///
/// A node short of peers is not idling, it is failing. Mainnet beacon nodes sit
/// at their inbound cap and answer `Goodbye(129)`, "too many peers", within a
/// millisecond of the handshake, so landing one with room is a numbers game:
/// measured on the eth-4 follower, 96% of outbound dials never establish. The
/// rate is set high enough that the 4% still arrives quickly, and it is a
/// *starting* rate, not a standing one — see [`DIAL_INTERVAL_AT_TARGET`].
pub const MAX_DIAL_RATE_PER_SECOND: u64 = 50;

/// The gap between dials at [`MAX_DIAL_RATE_PER_SECOND`], which is the floor
/// the pacing curve starts from.
pub const DIAL_INTERVAL_AT_ZERO_PEERS: Duration =
    Duration::from_micros(1_000_000 / MAX_DIAL_RATE_PER_SECOND);

/// The gap between dials as the peer count reaches its target.
///
/// ethrex's `LOOKUP_INTERVAL_MS` itself, which it uses as the ceiling for both
/// discv5 lookups and RLPx dialing, so the two layers slow down together. Its
/// floor is 100ms against this node's 20ms, but the ceiling is worth matching
/// exactly: it is reached while the table is nearly full and peers still churn,
/// and a slower one there means replacing losses at the rate they happen
/// instead of ahead of it. Read from upstream rather than copied, so "exactly"
/// survives a retune there.
///
/// This is not where dialing stops. [`dial::dial_budget`] returns 0 at target
/// and the loop opens nothing at all, so a fast ceiling costs nothing once the
/// table is genuinely full.
pub const DIAL_INTERVAL_AT_TARGET: Duration =
    Duration::from_micros((ethrex_p2p::discovery::LOOKUP_INTERVAL_MS * 1_000.0) as u64);

/// Default connected-peer count above which the dial loop stops dialing.
/// Overridable per node via [`DiscoverySpawnConfig::target_peers`].
pub const DEFAULT_DISCOVERY_TARGET_PEERS: usize = 200;

/// Admitted contacts [`dial::spawn_contact_poll`] keeps buffered ahead of the
/// dial loop, and so the most one refill can draw.
///
/// A bound rather than a batch size, because discovery marks every node tried
/// on the way out: this is how far ahead of the dialing its eligible set may be
/// drawn down. See [`dial::spawn_contact_poll`].
pub const DISCOVERY_CANDIDATE_BATCH: usize = 8;

/// Why discovery could not be started. Every variant is fatal at startup.
#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("failed to bind discovery socket on {addr}: {source}")]
    BindSocket {
        addr: SocketAddr,
        source: std::io::Error,
    },
    #[error("failed to read discovery socket address: {0}")]
    SocketAddr(std::io::Error),
    #[error("failed to build local ENR: {0}")]
    BuildEnr(ethrex_p2p::types::NodeError),
    #[error("failed to encode local ENR: {0}")]
    EncodeEnr(ethrex_p2p::types::NodeError),
    #[error("failed to start discovery server: {0}")]
    Server(String),
    #[error("node key is not a valid secp256k1 secret key: {0}")]
    NodeKey(secp256k1::Error),
    /// The record this node last served, signed by its own key, is at a
    /// `seq` that leaves no room for the next one: see
    /// [`enr::MAX_STARTING_SEQ`]. Peers keep a record until one with a higher
    /// `seq` reaches them, so no record under this key can replace it, and
    /// only a new node key, whose records start from the clock again, gets
    /// the node a record peers will take.
    #[error(
        "the ENR this node last served is at seq {previous}, which leaves no room for a newer \
         record under the same node key; start the node with a new node key (--node-key, or \
         remove node.key from the data directory)"
    )]
    EnrSeqExhausted { previous: u64 },
}

pub struct DiscoverySpawnConfig {
    /// Raw 32-byte secp256k1 secret key, the same bytes `SwarmConfig::node_key`
    /// takes, so the binary never needs to name a crypto type.
    pub node_key: Vec<u8>,
    pub bind_ip: IpAddr,
    pub discovery_port: u16,
    /// Port the libp2p transports are bound to, advertised in the ENR as both
    /// `quic` (UDP) and `tcp`, `quic` becoming `quic6` at an IPv6 address. One
    /// number for both: see
    /// [`LocalEnrParams::p2p_port`](enr::LocalEnrParams::p2p_port).
    pub p2p_port: u16,
    pub subscription_subnets: HashSet<u64>,
    pub attestation_committee_count: u64,
    pub bootnodes: Vec<Bootnode>,
    /// IP address to advertise in the ENR. Unset or unspecified, the address
    /// of the last record this node served (`spawn_discovery`'s `previous`)
    /// when [`resumes_address`] takes it, else `bind_ip`, which is undialable
    /// if it is the wildcard `0.0.0.0`.
    pub advertise_ip: Option<IpAddr>,
    /// Connected-peer count above which the dial loop stops dialing. Defaults to
    /// [`DEFAULT_DISCOVERY_TARGET_PEERS`]; a target of 0 leaves the dial loop
    /// ticking without ever dialing.
    ///
    /// How hard discovery looks follows from the same number: it eases its
    /// lookups off the startup rate as the connections we report to it approach
    /// the count [`dial::lookup_target`] derives from this one.
    pub target_peers: usize,
    /// The `eth2` entry to publish and to compare discovered peers against.
    pub fork_id: EnrForkId,
    /// The `nfd` entry to publish, or `None` to omit it: on a beacon chain
    /// that schedules fulu, the next digest at the epoch `fork_id` is for.
    pub next_fork_digest: Option<ForkDigest>,
    /// The `cgc` entry to start with, or `None` to omit it.
    pub custody_group_count: Option<u64>,
    /// Whether this network's peers are all on the public internet, so that a
    /// record naming any other address (loopback, private, link-local, where
    /// cloud metadata services sit) is not dialed there. Off for a devnet,
    /// whose peers are at just those. Bootnodes are the operator's word and
    /// are dialed whatever this says.
    pub public_addresses_only: bool,
}

/// What the P2P actor needs from a running discovery server.
pub struct SpawnedDiscovery {
    /// The running server. Over it travel a request for the next dial
    /// candidate, a report for each connection opened and closed, and the
    /// subnet hunt's queries.
    pub handle: DiscoveryHandle,
    /// The same server as an actor, which `handle` does not expose: what the
    /// P2P actor stops it through as it stops itself
    /// ([`DiscoveryState::stop_server`](dial::DiscoveryState::stop_server)).
    pub(crate) server: ActorRef<DiscoveryServer>,
    /// A clone of the admission policy discovery runs. Clones share their
    /// policy and their [`DialTargets`](admission::DialTargets), so this is
    /// both how a fork boundary moves what discovery admits and how the dial
    /// loop reads what discovery filed.
    pub(crate) filter: LeanFilter,
    /// The ENR discovery serves, read live; see [`LocalEnr`].
    pub local_enr: LocalEnr,
    /// The same record's write side, which a fork boundary republishes `eth2`
    /// through; see [`LocalEnrWriter`].
    pub(crate) local_enr_writer: LocalEnrWriter,
    /// The attestation subnets this node subscribes to, which its ENR's
    /// `attnets` advertises. What the subnet hunt keeps supplied with peers.
    pub(crate) subscription_subnets: HashSet<u64>,
    /// The configured [`DiscoverySpawnConfig::target_peers`], carried through to
    /// the dial loop's cutoff. Discovery is handed the same number separately,
    /// for its lookup pacing.
    pub target_peers: usize,
}

/// Bind the discv5 socket, build the local ENR, and start ethrex's discovery
/// server with discv4 disabled.
///
/// The socket is bound before the ENR is built so that a `discovery_port: 0`
/// (ask the OS for a free port) still produces an ENR advertising the real
/// bound port rather than the literal 0, which would be undialable.
///
/// Only bootnodes whose ENR advertises a `udp` port, or a `udp6` one for an
/// IPv6 address, can seed discv5. That is a separate question from whether
/// `build_swarm` dials one statically, which turns on its `quic`/`tcp` entries:
/// a bootnode can do both, either, or neither.
///
/// `lookup_target` is the connection count discovery paces its lookups
/// against, [`dial::lookup_target`]'s answer for this node's wire. A separate
/// argument because the wire decides it, and the configuration does not say
/// which wire it is for.
///
/// `previous` is the record this node last served, kept in its data directory
/// (`Store::local_enr`), or `None` on a first start. A start that names no
/// address of its own takes that record's, and every start signs above its
/// `seq`: see [`resumes_address`] and [`enr::carried_over`]. A `previous` at a
/// `seq` with no room above it is [`DiscoveryError::EnrSeqExhausted`].
pub async fn spawn_discovery(
    config: DiscoverySpawnConfig,
    lookup_target: usize,
    previous: Option<NodeRecord>,
) -> Result<SpawnedDiscovery, DiscoveryError> {
    let signer = SecretKey::from_slice(&config.node_key).map_err(DiscoveryError::NodeKey)?;

    let bind_addr = SocketAddr::new(config.bind_ip, config.discovery_port);
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|source| DiscoveryError::BindSocket {
            addr: bind_addr,
            source,
        })?;
    let bound = socket.local_addr().map_err(DiscoveryError::SocketAddr)?;

    // An unspecified advertise IP names no address, so it counts as unset.
    // Kept as given, `::` on an IPv4 socket would be published in the wrong
    // family, and discv5's IP voting, which ignores a vote whose family
    // differs from the local address, could never replace it.
    let configured_ip = config
        .advertise_ip
        .filter(|ip| !unspecified_as_published(*ip))
        .unwrap_or(config.bind_ip);
    let carried = previous
        .as_ref()
        .map(|record| enr::carried_over(record, &signer))
        .unwrap_or_default();
    let resumed_ip = carried
        .ip
        .filter(|last| resumes_address(*last, configured_ip, config.bind_ip));
    let advertise_ip = resumed_ip.unwrap_or(configured_ip);
    let subscription_subnets = config.subscription_subnets.clone();
    let params = LocalEnrParams {
        signer,
        ip: advertise_ip,
        discovery_port: bound.port(),
        p2p_port: config.p2p_port,
        subscription_subnets: config.subscription_subnets,
        attestation_committee_count: config.attestation_committee_count,
        fork_id: config.fork_id,
        next_fork_digest: config.next_fork_digest,
        custody_group_count: config.custody_group_count,
    };
    let local_node = params.local_node();
    let local_record = build_local_enr_after(&params, carried.seq)?;
    // Encoded once up front so a record that cannot be is a startup error, not
    // an empty answer from the identity endpoint later. ethrex writes EIP-778's
    // unpadded base64, which lighthouse requires.
    let startup_enr = local_record.enr_url().map_err(DiscoveryError::EncodeEnr)?;

    // Our own filter rather than ethrex's `EthForkIdFilter`, which wants an
    // EIP-2124 `eth` entry compatible with an execution chain we do not judge
    // peers by, and rejects any record without one, so every lean contact would
    // be stamped rejected and never dialed. `AcceptAllFilter` would go the other
    // way and hand us every node on the DHT.
    //
    // Discovery takes the filter by value, so the dial loop keeps a clone: the
    // two share one policy and one map of filed dial targets.
    let filter = LeanFilter::new(
        config.fork_id,
        config.attestation_committee_count,
        config.public_addresses_only,
    );
    filter.set_fork_id(config.fork_id, Vec::new(), config.next_fork_digest);

    let seeds: Vec<Node> = config
        .bootnodes
        .iter()
        .filter_map(|bootnode| bootnode.as_discovery_node())
        .collect();
    info!(
        discovery_addr = %bound,
        seeds = seeds.len(),
        total_bootnodes = config.bootnodes.len(),
        "Starting discv5 discovery"
    );

    // The record we hand over is the same one `enr_url` above reported, so what
    // ethrex answers discv5 queries with carries the consensus entries (`eth2`,
    // `attnets`, `quic`) and the `tcp` port of the fallback transport, and a
    // lean peer applying our own admission rules to it admits us. ethrex
    // re-signs it under `params.signer` whenever IP voting bumps the sequence
    // number, keeping the extra entries.
    //
    // `local_node` is the only copy of that identity: discovery serves from it
    // and swaps every re-signed record into it. [`LocalEnr`] and
    // [`LocalEnrWriter`] keep clones, so the identity endpoint reports the
    // record discv5 actually serves and a fork boundary edits that same record.
    //
    // `fork_id` publishes an EIP-2124 fork id for discovery to stamp on the ENR
    // when the chain crosses a fork. Neither chain here keys its peers on an
    // `eth` entry (both carry their digest in `eth2`), so there is nothing to
    // publish: the sender is dropped straight away, which discovery reads as
    // "the publisher is gone" and stops checking.
    let (fork_id_tx, fork_id_rx) = watch::channel(None);
    drop(fork_id_tx);
    let local_node = SharedLocalNode::new(LocalNode {
        node: local_node,
        record: local_record,
    });
    let local_enr = LocalEnr(local_node.clone());
    let local_enr_writer = LocalEnrWriter {
        local_node: local_node.clone(),
        signer: params.signer,
        saved_seq: AtomicU64::new(0),
        tick_saves_not_before: Mutex::new(None),
    };

    let server = DiscoveryServer::spawn(
        local_node,
        params.signer,
        Arc::new(socket),
        Box::new(filter.clone()),
        seeds,
        DiscoveryConfig {
            discv4_enabled: false,
            discv5_enabled: true,
            // What discovery divides the connections we report by to decide how
            // hard to keep looking. Not always `config.target_peers`, since not
            // every connection is reported; see `dial::lookup_target`. A target
            // of 0 is answered as "complete" upstream, so it does not have to be
            // worked around here.
            target_peers: lookup_target,
            // `--discovery.advertise-ip` is this node's `--nat extip:`: an
            // operator naming the address peers should reach it on. Locking the
            // predictor keeps discv5's PONG voting from overwriting it, which is
            // the whole point of having said it. An unspecified one (`0.0.0.0`,
            // `::`, `::ffff:0.0.0.0`) names no address, so voting stays on to
            // find one, as it does with no advertise IP at all. Keyed on the
            // operator's flag, not on `advertise_ip`: an address resumed from
            // the last record is a starting point voting may still replace.
            nat_extip_set: config
                .advertise_ip
                .is_some_and(|ip| !unspecified_as_published(ip)),
        },
        fork_id_rx,
    )
    .await
    .map_err(|err| DiscoveryError::Server(err.to_string()))?;

    // The handle exists to be published once and cloned everywhere, which is how
    // ethrex's own consumer starts discovery after the context that reaches it.
    // We have the running server in hand, so the publish is unconditional and its
    // "already set" answer cannot be anything but true.
    let discovery = DiscoveryHandle::new();
    discovery.set(server.clone());

    info!(enr = %startup_enr, "Local ENR");
    if let Some(ip) = resumed_ip {
        info!(
            %ip,
            "Local ENR starts from the address this node's last record carried; \
             discv5 IP voting replaces it if it has changed"
        );
    } else if unspecified_as_published(advertise_ip) {
        warn!(
            "Local ENR advertises an unspecified IP; peers can still reach us once \
             discv5 IP voting resolves our external address, but this ENR is not \
             directly dialable as published. Set --discovery.advertise-ip to the \
             address peers should reach this node on"
        );
    }

    Ok(SpawnedDiscovery {
        handle: discovery,
        server,
        filter,
        local_enr,
        local_enr_writer,
        subscription_subnets,
        target_peers: config.target_peers,
    })
}

/// This node's ENR as discovery serves it right now.
///
/// discv5's IP voting re-signs the record at runtime with a new address and a
/// higher `seq`, and so does [`LocalEnrWriter`] at a fork boundary. Both swap
/// the result into the [`SharedLocalNode`] discovery serves from. Reading
/// through that, instead of keeping the string built at startup, is what keeps
/// the Beacon API's `/eth/v1/node/identity` reporting the record peers get over
/// discv5.
///
/// Read-only, and so safe to hand to the RPC server: editing takes the node
/// key, which only [`LocalEnrWriter`] holds.
#[derive(Clone)]
pub struct LocalEnr(SharedLocalNode);

impl LocalEnr {
    /// The served record as an `enr:` string, or `None` if it cannot be
    /// encoded.
    ///
    /// Encoding cannot fail for a record `spawn_discovery` already encoded,
    /// since the edits after it only replace entries it already carried.
    /// Takes no lock: [`SharedLocalNode::load`] is a snapshot.
    ///
    /// For tests: everything else reads the record through
    /// [`Self::advertised`], which gives the same string and the addresses
    /// that go with it from one read.
    #[cfg(test)]
    pub(crate) fn current(&self) -> Option<String> {
        self.0
            .load()
            .record
            .enr_url()
            .inspect_err(|err| warn!(%err, "Could not encode the local ENR"))
            .ok()
    }

    /// The served record and the addresses it advertises, from one snapshot
    /// of it (see [`enr::advertised_record`]).
    pub fn advertised(&self) -> ethlambda_network_api::AdvertisedRecord {
        enr::advertised_record(&self.0.load().record)
    }
}

/// The write side of [`LocalEnr`]: edits the record discovery serves.
///
/// Holds the node key every edit is re-signed with, which is why it is a
/// separate type that stays inside this crate rather than a method on
/// [`LocalEnr`] riding along into the RPC server.
pub(crate) struct LocalEnrWriter {
    local_node: SharedLocalNode,
    signer: SecretKey,
    /// The `seq` of the record last saved to the data directory, 0 before the
    /// first save. See [`Self::unsaved_record`].
    saved_seq: AtomicU64,
    /// The earliest a dial tick may try again after a save that failed, or
    /// `None` when the last save went through. See
    /// [`dial::save_served_enr_on_tick`].
    tick_saves_not_before: Mutex<Option<Instant>>,
}

impl LocalEnrWriter {
    /// Serve `fork_id` as this node's `eth2` entry and, when given,
    /// `next_fork_digest` as its `nfd` entry (fulu's `p2p-interface.md`,
    /// "Next fork digest"). `None` leaves `nfd` as it is, so a record that
    /// has none (lean's, or one on a chain that schedules no fulu) gets none.
    ///
    /// Does nothing when the served record already carries both. Every edit
    /// bumps `seq`, and a bumped `seq` sends each peer that next sees our PING
    /// or PONG back for the whole record, so a call that changes nothing must
    /// not edit.
    ///
    /// Otherwise the record is re-signed once with `seq` one higher, carrying
    /// both entries, and peers that discover this node after a fork boundary
    /// read the digest it is on now and the one it moves to next. Without this
    /// they would read the startup digest and reject the record, so a
    /// long-running node would grow harder to find with every boundary until
    /// it restarted.
    pub(crate) fn publish_fork_id(
        &self,
        fork_id: &EnrForkId,
        next_fork_digest: Option<ForkDigest>,
    ) {
        let eth2 = fork_id.to_ssz();
        let nfd = next_fork_digest.map(|digest| digest.to_vec());
        let served = self.local_node.load();
        let pairs = served.record.pairs();
        let serves = |key: &[u8], value: &[u8]| {
            pairs
                .extra(key)
                .is_some_and(|served| served.as_ref() == value)
        };
        let unchanged =
            serves(ETH2_ENR_KEY, &eth2) && nfd.as_ref().is_none_or(|nfd| serves(NFD_ENR_KEY, nfd));
        if unchanged {
            return;
        }

        // The edit runs again on a newer record whenever IP voting swaps one in
        // first, so it must come out the same every time: it only replaces
        // these entries, from bytes computed once above.
        let edited = self.local_node.edit_record(&self.signer, |entries| {
            let stored = entries.set_extra(ETH2_ENR_KEY, eth2.clone());
            debug_assert!(stored, "eth2 is outside the ENR dictionary");
            if let Some(nfd) = &nfd {
                let stored = entries.set_extra(NFD_ENR_KEY, nfd.clone());
                debug_assert!(stored, "nfd is outside the ENR dictionary");
            }
        });
        let fork_digest = hex::encode(fork_id.fork_digest);
        let next_fork_epoch = fork_id.next_fork_epoch;
        let next_fork_digest = next_fork_digest.map(hex::encode);
        let _ = edited
            .inspect(|local_node| {
                info!(
                    %fork_digest,
                    next_fork_epoch,
                    next_fork_digest = ?next_fork_digest,
                    enr_seq = local_node.record.seq,
                    "Serving a new eth2 entry in the local ENR"
                )
            })
            .inspect_err(|err| {
                warn!(
                    %err,
                    %fork_digest,
                    next_fork_epoch,
                    next_fork_digest = ?next_fork_digest,
                    "Could not republish the local ENR's eth2 entry; peers keep reading the old one"
                )
            });
    }

    /// Serve `syncnets`, the SSZ bitvector of the sync committee subnets this
    /// node is joined to, as its ENR's `syncnets` entry (altair's
    /// `p2p-interface.md`, "Sync committee bitfield"). The caller hands in
    /// the bits `MetaData.syncnets` carries, which that specification asks the
    /// ENR to mirror.
    ///
    /// Does nothing when the served record already carries them, for the
    /// reason [`Self::publish_fork_id`] gives. Otherwise the record is
    /// re-signed once with `seq` one higher, with that one entry replaced, or
    /// added to a record built without it.
    pub(crate) fn publish_syncnets(&self, syncnets: &[u8]) {
        let unchanged = self
            .local_node
            .load()
            .record
            .pairs()
            .extra(SYNCNETS_ENR_KEY)
            .is_some_and(|served| served.as_ref() == syncnets);
        if unchanged {
            return;
        }

        // Replays on a newer record the same way `publish_fork_id`'s edit does.
        let edited = self.local_node.edit_record(&self.signer, |entries| {
            let stored = entries.set_extra(SYNCNETS_ENR_KEY, syncnets.to_vec());
            debug_assert!(stored, "syncnets is outside the ENR dictionary");
        });
        let syncnets = hex::encode(syncnets);
        let _ = edited
            .inspect(|local_node| {
                debug!(
                    %syncnets,
                    enr_seq = local_node.record.seq,
                    "Serving a new syncnets entry in the local ENR"
                )
            })
            .inspect_err(|err| {
                warn!(
                    %err,
                    %syncnets,
                    "Could not republish the local ENR's syncnets entry; peers keep reading the old one"
                )
            });
    }

    /// Serve `count` as its ENR's `cgc` entry: the custody group count
    /// `MetaData` advertises, so a peer that only has the record reads the
    /// same custody set as one that asked this node.
    ///
    /// Does nothing when the served record already carries it, for the reason
    /// [`Self::publish_fork_id`] gives. Otherwise the record is re-signed once
    /// with `seq` one higher, with that one entry replaced. Returns whether it
    /// was, which is when there is a new record to save.
    pub(crate) fn publish_custody_group_count(&self, count: u64) -> bool {
        let served = self.local_node.load();
        if served.record.pairs().extra_int::<u64>(CGC_ENR_KEY) == Some(count) {
            return false;
        }

        // Replays on a newer record the same way `publish_fork_id`'s edit does.
        self.local_node
            .edit_record(&self.signer, |entries| {
                let stored = entries.set_extra_int(CGC_ENR_KEY, count);
                debug_assert!(stored, "cgc is outside the ENR dictionary");
            })
            .inspect(|local_node| {
                info!(
                    custody_group_count = count,
                    enr_seq = local_node.record.seq,
                    "Serving a new cgc entry in the local ENR"
                )
            })
            .inspect_err(|err| {
                warn!(
                    %err,
                    custody_group_count = count,
                    "Could not republish the local ENR's cgc entry; peers keep reading the old one"
                )
            })
            .is_ok()
    }

    /// The served record, if it is not the one last saved.
    ///
    /// The record moves without this crate's doing whenever discv5's IP voting
    /// re-signs it, so there is no event to save it on. Whoever saves it asks
    /// here, which costs one lock-free read, and writes only when the `seq`
    /// has moved: a handful of times in a process's life.
    pub(crate) fn unsaved_record(&self) -> Option<NodeRecord> {
        let served = self.local_node.load();
        let unsaved = served.record.seq != self.saved_seq.load(Ordering::Relaxed);
        unsaved.then(|| served.record.clone())
    }

    /// Note that the record at `seq` is the one now saved, which ends any
    /// hold an earlier failed save put on dial-tick saves.
    pub(crate) fn mark_saved(&self, seq: u64) {
        self.saved_seq.store(seq, Ordering::Relaxed);
        *self.lock_tick_saves_not_before() = None;
    }

    /// Hold dial-tick saves back until `not_before`, after a save that failed.
    pub(crate) fn hold_tick_saves_until(&self, not_before: Instant) {
        *self.lock_tick_saves_not_before() = Some(not_before);
    }

    /// Whether a failed save still holds back a dial tick at `now`.
    pub(crate) fn tick_saves_held_at(&self, now: Instant) -> bool {
        self.lock_tick_saves_not_before()
            .is_some_and(|not_before| now < not_before)
    }

    fn lock_tick_saves_not_before(&self) -> MutexGuard<'_, Option<Instant>> {
        // The guarded value is a plain `Option<Instant>`, which a panicking
        // holder cannot leave half-written.
        self.tick_saves_not_before
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The record discovery serves right now, for tests outside this module
    /// that hold a `DiscoveryState` rather than a [`LocalEnr`].
    #[cfg(test)]
    pub(crate) fn served_record(&self) -> ethrex_p2p::types::NodeRecord {
        self.local_node.load().record.clone()
    }
}

/// Whether a start takes `last`, the address its last record carried, as the
/// one to advertise.
///
/// Only when this start names none. `configured` is `--discovery.advertise-ip`
/// when it names an address, or else the bind address, and an address the
/// operator gave stands. Without one the record would start at `0.0.0.0`, and
/// since it is newer than the record peers hold from the previous run, they
/// would swap a record they can dial for one they cannot until IP voting had
/// settled again. Starting from the last address avoids that, and costs
/// nothing when the address has changed: voting is on in this case and
/// replaces it as it would at runtime.
///
/// And only within the family the discovery socket is bound on, since a
/// record advertising the other one names an address this node cannot answer
/// from.
fn resumes_address(last: IpAddr, configured: IpAddr, bind: IpAddr) -> bool {
    unspecified_as_published(configured)
        && last.to_canonical().is_ipv4() == bind.to_canonical().is_ipv4()
}

/// Whether `ip` is the unspecified address once read the way the ENR
/// publishes it, an IPv4-mapped IPv6 address as the IPv4 address it maps
/// (`LocalEnrParams::local_pairs`): `0.0.0.0`, `::` and `::ffff:0.0.0.0`
/// alike. `IpAddr::is_unspecified` alone answers no for the last, which the
/// record still publishes as `0.0.0.0`.
fn unspecified_as_published(ip: IpAddr) -> bool {
    ip.to_canonical().is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethrex_p2p::peer_filter::PeerFilter;
    use ethrex_p2p::types::NodeRecord;
    use ethrex_rlp::decode::RLPDecode;
    use ethrex_rlp::encode::RLPEncode;
    use libssz::SszDecode;
    use std::net::Ipv4Addr;

    fn config(discovery_port: u16, advertise_ip: Option<IpAddr>) -> DiscoverySpawnConfig {
        DiscoverySpawnConfig {
            node_key: secp256k1::SecretKey::new(&mut rand::rngs::OsRng)
                .secret_bytes()
                .to_vec(),
            bind_ip: IpAddr::from(Ipv4Addr::LOCALHOST),
            discovery_port,
            p2p_port: 9001,
            subscription_subnets: HashSet::from([0u64]),
            attestation_committee_count: 4,
            bootnodes: Vec::new(),
            advertise_ip,
            target_peers: DEFAULT_DISCOVERY_TARGET_PEERS,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: None,
            public_addresses_only: false,
        }
    }

    /// Spawn with the lookup target a lean wire would give `config`.
    async fn spawn(config: DiscoverySpawnConfig) -> Result<SpawnedDiscovery, DiscoveryError> {
        let lookup_target = config.target_peers;
        spawn_discovery(config, lookup_target, None).await
    }

    /// An `eth2` entry other than the one `config` starts on, as a fork
    /// boundary moves it to.
    fn new_fork_id() -> EnrForkId {
        EnrForkId {
            fork_digest: [0x8c, 0x9f, 0x62, 0xfe],
            next_fork_version: [0x06, 0x00, 0x00, 0x00],
            next_fork_epoch: enr::FAR_FUTURE_EPOCH,
        }
    }

    /// The `eth2` entry a record carries.
    fn eth2_of(record: &NodeRecord) -> EnrForkId {
        let raw = record.pairs().extra(ETH2_ENR_KEY).expect("eth2 entry");
        EnrForkId::from_ssz_bytes(&raw).expect("a valid ENRForkID")
    }

    fn decode_enr(local_enr: &str) -> NodeRecord {
        NodeRecord::decode(&ethrex_common::base64::decode(
            local_enr
                .strip_prefix("enr:")
                .expect("enr: prefix")
                .as_bytes(),
        ))
        .expect("local ENR decodes")
    }

    #[tokio::test]
    async fn spawn_binds_the_socket_and_returns_the_local_enr() {
        // Port 0 asks the OS for a free port, so the test cannot collide with a
        // running node or a sibling test.
        let handle = spawn(config(0, None)).await.expect("discovery spawns");

        let local_enr = handle.local_enr.current().expect("the served ENR encodes");
        assert!(local_enr.starts_with("enr:"));
        // EIP-778's text form carries no base64 padding, and lighthouse
        // refuses a record that does.
        assert!(!local_enr.contains('='), "{local_enr}");
        let record = decode_enr(&local_enr);

        // With discovery_port: 0 the OS picks the real port, and the published
        // ENR must advertise that one: were it built from the requested 0
        // instead of the bound port, the record would name an undialable node.
        let advertised_port = record.pairs().udp_port.expect("udp entry");
        assert_ne!(advertised_port, 0);

        // The policy handed to discovery must admit our own record. A peer
        // running this code applies exactly these rules to what we publish, so a
        // record we would reject ourselves is one nobody dials.
        assert!(handle.filter.accepts(&record));
    }

    #[tokio::test]
    async fn spawn_advertises_a_different_ip_than_it_binds() {
        // Bind the loopback address but advertise a distinct, non-dialable-from-
        // here address, mimicking an operator setting `--discovery.advertise-ip`
        // to their host's public IP while still binding the wildcard/loopback
        // locally. The ENR must reflect the advertised address, not the bind
        // address.
        let advertised = Ipv4Addr::new(203, 0, 113, 7);
        let handle = spawn(config(0, Some(IpAddr::from(advertised))))
            .await
            .expect("discovery spawns");

        let local_enr = handle.local_enr.current().expect("the served ENR encodes");
        assert_eq!(decode_enr(&local_enr).pairs().ip, Some(advertised));
    }

    #[tokio::test]
    async fn a_new_fork_id_is_what_discovery_serves_next() {
        let config = config(0, None);
        let committee_count = config.attestation_committee_count;
        let handle = spawn(config).await.expect("discovery spawns");
        let before = handle.local_enr_writer.served_record();
        let advertised_before = handle.local_enr.advertised();
        let next = new_fork_id();

        handle.local_enr_writer.publish_fork_id(&next, None);

        let after = handle.local_enr_writer.served_record();
        assert_eq!(eth2_of(&after), next);
        // One edit, one bump: peers learn of the edit from the higher `seq` in
        // our next PING or PONG.
        assert_eq!(after.seq, before.seq + 1);
        assert!(after.verify_signature(), "re-signed with the node key");
        // Nothing else a peer judges or dials us by moved.
        for key in [enr::ATTNETS_ENR_KEY, enr::QUIC_ENR_KEY] {
            assert_eq!(after.pairs().extra(key), before.pairs().extra(key));
        }
        assert_eq!(after.pairs().tcp_port, before.pairs().tcp_port);
        assert_eq!(after.pairs().ip, before.pairs().ip);
        assert_eq!(after.pairs().udp_port, before.pairs().udp_port);
        assert_eq!(after.pairs().secp256k1, before.pairs().secp256k1);
        // What the Beacon API reads is the edited record, in EIP-778's
        // unpadded text form, at the addresses it advertised before.
        let advertised = handle.local_enr.advertised();
        assert!(!advertised.enr.contains('='), "{}", advertised.enr);
        // Compared encoded: the wire form sorts the entries, while the edited
        // record keeps the one it replaced last, so the structs may differ in
        // order alone.
        assert_eq!(
            decode_enr(&advertised.enr).encode_to_vec(),
            after.encode_to_vec()
        );
        assert_ne!(advertised.enr, advertised_before.enr);
        assert_eq!(advertised.p2p_addresses, advertised_before.p2p_addresses);
        assert_eq!(
            advertised.discovery_addresses,
            advertised_before.discovery_addresses
        );
        // A peer already on the new digest admits the record, where it
        // rejected the startup one; a peer still on the old digest now rejects
        // it.
        let on_new = LeanFilter::new(next, committee_count, false);
        assert!(on_new.accepts(&after));
        assert!(!on_new.accepts(&before));
        assert!(!handle.filter.accepts(&after));
    }

    #[tokio::test]
    async fn republishing_the_served_fork_id_leaves_the_record_alone() {
        let handle = spawn(config(0, None)).await.expect("discovery spawns");
        let before = handle.local_enr_writer.served_record();

        // `config` publishes `EnrForkId::local()`, and `transition::apply`
        // offers the entry on every call, boundary or not.
        handle
            .local_enr_writer
            .publish_fork_id(&EnrForkId::local(), None);

        let after = handle.local_enr_writer.served_record();
        assert_eq!(
            after.seq, before.seq,
            "no edit, so no `seq` for peers to chase"
        );
        assert_eq!(
            after.encode_to_vec(),
            before.encode_to_vec(),
            "the record is byte for byte the one served before"
        );
    }

    /// The `nfd` entry a record carries, as its raw bytes.
    fn nfd_of(record: &NodeRecord) -> Option<Vec<u8>> {
        record.pairs().extra(NFD_ENR_KEY).map(|raw| raw.to_vec())
    }

    /// `nfd` goes out with `eth2`, the 4-byte digest as an ENR byte string,
    /// in one edit, and a call that does not name one leaves it alone.
    #[tokio::test]
    async fn a_next_fork_digest_is_served_with_the_fork_id_in_one_edit() {
        let handle = spawn(config(0, None)).await.expect("discovery spawns");
        let writer = &handle.local_enr_writer;
        let start = writer.served_record();
        assert_eq!(nfd_of(&start), None, "a start given none has none");
        let next = new_fork_id();

        writer.publish_fork_id(&next, Some([1, 2, 3, 4]));
        let both = writer.served_record();
        assert_eq!(eth2_of(&both), next);
        assert_eq!(nfd_of(&both), Some(vec![1, 2, 3, 4]));
        assert_eq!(both.seq, start.seq + 1);
        assert!(both.verify_signature(), "re-signed with the node key");

        // The same pair again, or the same `eth2` with no `nfd` named: no edit.
        writer.publish_fork_id(&next, Some([1, 2, 3, 4]));
        writer.publish_fork_id(&next, None);
        assert_eq!(writer.served_record().encode_to_vec(), both.encode_to_vec());

        // `nfd` moving alone is an edit too, and `eth2` stays as it was.
        writer.publish_fork_id(&next, Some([0; 4]));
        let moved = writer.served_record();
        assert_eq!(nfd_of(&moved), Some(vec![0; 4]));
        assert_eq!(eth2_of(&moved), next);
        assert_eq!(moved.seq, both.seq + 1);
    }

    /// Every entry of `record` but the one under `key`, as the wire carries
    /// them: sorted, so an edit that moved the one it replaced last compares
    /// equal.
    fn entries_but(record: &NodeRecord, key: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let entries = record.pairs().encode_pairs().into_iter();
        entries
            .map(|(entry, value)| (entry.to_vec(), value.to_vec()))
            .filter(|(entry, _)| entry != key)
            .collect()
    }

    /// `syncnets` is served as given, added to a record built without it, in
    /// one edit that leaves every other entry as it was, and a call that
    /// changes no bit edits nothing.
    #[tokio::test]
    async fn syncnets_are_served_as_given_and_nothing_else_moves() {
        let handle = spawn(config(0, None)).await.expect("discovery spawns");
        let writer = &handle.local_enr_writer;
        writer.publish_fork_id(&new_fork_id(), Some([1, 2, 3, 4]));
        let syncnets_of = |record: &NodeRecord| {
            record
                .pairs()
                .extra(SYNCNETS_ENR_KEY)
                .map(|raw| raw.to_vec())
        };
        let others = |record: &NodeRecord| entries_but(record, SYNCNETS_ENR_KEY);
        let before = writer.served_record();
        assert_eq!(syncnets_of(&before), None, "built lean-shaped, without it");

        writer.publish_syncnets(&[0b0000_0010]);
        let joined = writer.served_record();
        assert_eq!(syncnets_of(&joined), Some(vec![0b0000_0010]));
        assert_eq!(joined.seq, before.seq + 1);
        assert!(joined.verify_signature(), "re-signed with the node key");
        assert_eq!(others(&joined), others(&before));
        assert_eq!(nfd_of(&joined), Some(vec![1, 2, 3, 4]));

        writer.publish_syncnets(&[0b0000_0010]);
        assert_eq!(
            writer.served_record().encode_to_vec(),
            joined.encode_to_vec()
        );

        writer.publish_syncnets(&[0]);
        let cleared = writer.served_record();
        assert_eq!(syncnets_of(&cleared), Some(vec![0]));
        assert_eq!(cleared.seq, joined.seq + 1);
        assert_eq!(others(&cleared), others(&before));
    }

    /// `cgc` moves in one edit that leaves every other entry as it was, and the
    /// count already served edits nothing. Only the edit has a record to save.
    #[tokio::test]
    async fn a_custody_group_count_is_served_as_given_and_nothing_else_moves() {
        let handle = spawn(DiscoverySpawnConfig {
            custody_group_count: Some(4),
            next_fork_digest: Some([1, 2, 3, 4]),
            ..config(0, None)
        })
        .await
        .expect("discovery spawns");
        let writer = &handle.local_enr_writer;
        let cgc_of = |record: &NodeRecord| record.pairs().extra_int::<u64>(CGC_ENR_KEY);
        let start = writer.served_record();
        assert_eq!(cgc_of(&start), Some(4));

        assert!(!writer.publish_custody_group_count(4));
        assert_eq!(writer.served_record(), start);

        assert!(writer.publish_custody_group_count(8));
        let raised = writer.served_record();
        assert_eq!(cgc_of(&raised), Some(8));
        assert_eq!(raised.seq, start.seq + 1);
        assert!(raised.verify_signature(), "re-signed with the node key");
        assert_eq!(
            entries_but(&raised, CGC_ENR_KEY),
            entries_but(&start, CGC_ENR_KEY)
        );

        assert!(!writer.publish_custody_group_count(8));
        assert_eq!(writer.served_record(), raised);
    }

    /// A start given a next fork digest serves it from the record's first
    /// signature, as the 4-byte byte string an edit writes.
    #[tokio::test]
    async fn the_startup_record_carries_the_next_fork_digest_it_is_given() {
        let handle = spawn(DiscoverySpawnConfig {
            next_fork_digest: Some([1, 2, 3, 4]),
            ..config(0, None)
        })
        .await
        .expect("discovery spawns");

        let served = decode_enr(&handle.local_enr.current().expect("the served ENR encodes"));
        assert_eq!(nfd_of(&served), Some(vec![1, 2, 3, 4]));
    }

    /// A restart builds its record from what it is given, not from the last
    /// record's entries: a last record without `nfd`, or with a stale one,
    /// gives way to the given digest at once, above the last `seq`.
    #[tokio::test]
    async fn a_restart_serves_the_next_fork_digest_it_is_given() {
        for last_nfd in [None, Some([9; 4])] {
            let restart = DiscoverySpawnConfig {
                next_fork_digest: Some([1, 2, 3, 4]),
                ..config(0, None)
            };
            let signer = SecretKey::from_slice(&restart.node_key).expect("a valid key");
            let last = enr::build_local_enr(&LocalEnrParams {
                signer,
                ip: IpAddr::from(Ipv4Addr::LOCALHOST),
                discovery_port: 9000,
                p2p_port: restart.p2p_port,
                subscription_subnets: restart.subscription_subnets.clone(),
                attestation_committee_count: restart.attestation_committee_count,
                fork_id: restart.fork_id,
                next_fork_digest: last_nfd,
                custody_group_count: None,
            })
            .expect("the last record builds");

            let handle =
                spawn_discovery(restart, DEFAULT_DISCOVERY_TARGET_PEERS, Some(last.clone()))
                    .await
                    .expect("discovery spawns");

            let served = decode_enr(&handle.local_enr.current().expect("the served ENR encodes"));
            assert_eq!(nfd_of(&served), Some(vec![1, 2, 3, 4]), "{last_nfd:?}");
            assert!(served.seq > last.seq, "and peers take it over the last one");
        }
    }

    /// Over real discv5 on loopback: a node started on one digest that moves to
    /// another is found and admitted by a peer that only admits the new one.
    /// The peer is seeded with the node's address and key alone, no record, so
    /// the record it admits is the one discovery served it over UDP. Before the
    /// served record could be edited, discovery answered from a private copy
    /// of the startup record, which this peer rejects.
    #[tokio::test]
    async fn a_fork_id_update_is_served_to_new_discv5_peers() {
        let new = new_fork_id();
        // An advertised address of its own keeps IP voting off on both nodes,
        // so nothing but the edit below moves either record's `seq`.
        let loopback = Some(IpAddr::from(Ipv4Addr::LOCALHOST));

        let node = spawn(config(0, loopback))
            .await
            .expect("the node's discovery spawns");
        let startup = node.local_enr_writer.served_record();
        let startup_enr = startup.enr_url().expect("the startup ENR encodes");
        assert_eq!(eth2_of(&startup), EnrForkId::local());
        node.local_enr_writer.publish_fork_id(&new, None);
        let node_id = Node::from_enr(&startup).expect("a valid node").node_id();

        let mut peer_config = config(0, loopback);
        peer_config.fork_id = new;
        peer_config.bootnodes = crate::parse_enrs(vec![startup_enr]);
        assert_eq!(peer_config.bootnodes.len(), 1, "the node seeds the peer");
        let committee_count = peer_config.attestation_committee_count;
        let peer = spawn(peer_config)
            .await
            .expect("the peer's discovery spawns");
        // Judged by a filter of its own, so the peer's map of filed dial
        // targets only ever sees what discovery hands it.
        assert!(
            !LeanFilter::new(new, committee_count, false).accepts(&startup),
            "the peer must reject the startup record for this test to tell"
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let fetched = loop {
            // Only records discovery has not written off, which a record its
            // filter rejected would be.
            let held = peer
                .handle
                .records_matching(move |record| {
                    Node::from_enr(record).is_ok_and(|held| held.node_id() == node_id)
                })
                .await;
            if let Some(record) = held.into_iter().next()
                && peer.filter.is_filed(&node_id)
            {
                break record;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the peer never fetched and admitted the node's record over discv5"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };

        assert_eq!(fetched.seq, startup.seq + 1);
        assert_eq!(eth2_of(&fetched), new);
        assert_eq!(
            fetched.encode_to_vec(),
            node.local_enr_writer.served_record().encode_to_vec()
        );
        assert!(
            peer.filter.dial_target_for(&node_id).is_some(),
            "the peer admits it, and would dial it"
        );
    }

    #[tokio::test]
    async fn spawn_fails_loudly_on_a_busy_port() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let busy = socket.local_addr().unwrap().port();

        let result = spawn(config(busy, None)).await;

        assert!(result.is_err(), "a busy discovery port must not be silent");
    }

    #[tokio::test]
    async fn a_restart_serves_the_address_its_last_record_carried() {
        // No address of its own to advertise, as on a node started without
        // `--discovery.advertise-ip` and bound to the wildcard. The last run's
        // record had the address IP voting found.
        let voted = IpAddr::from(Ipv4Addr::new(203, 0, 113, 7));
        let restart = DiscoverySpawnConfig {
            bind_ip: IpAddr::from(Ipv4Addr::UNSPECIFIED),
            ..config(0, Some(IpAddr::from(Ipv4Addr::UNSPECIFIED)))
        };
        let signer = SecretKey::from_slice(&restart.node_key).expect("a valid key");
        let last = enr::build_local_enr(&LocalEnrParams {
            signer,
            ip: voted,
            discovery_port: 9000,
            p2p_port: restart.p2p_port,
            subscription_subnets: restart.subscription_subnets.clone(),
            attestation_committee_count: restart.attestation_committee_count,
            fork_id: restart.fork_id,
            next_fork_digest: None,
            custody_group_count: None,
        })
        .expect("the last record builds");

        let handle = spawn_discovery(restart, DEFAULT_DISCOVERY_TARGET_PEERS, Some(last.clone()))
            .await
            .expect("discovery spawns");

        let served = decode_enr(&handle.local_enr.current().expect("the served ENR encodes"));
        assert_eq!(enr::read_ip(served.pairs()), Some(voted));
        assert!(served.seq > last.seq, "and peers take it over the last one");
    }

    #[tokio::test]
    async fn an_address_the_operator_names_is_not_replaced_by_the_last_records() {
        let named = IpAddr::from(Ipv4Addr::new(198, 51, 100, 9));
        let restart = config(0, Some(named));
        let signer = SecretKey::from_slice(&restart.node_key).expect("a valid key");
        let last = enr::build_local_enr(&LocalEnrParams {
            signer,
            ip: IpAddr::from(Ipv4Addr::new(203, 0, 113, 7)),
            discovery_port: 9000,
            p2p_port: restart.p2p_port,
            subscription_subnets: restart.subscription_subnets.clone(),
            attestation_committee_count: restart.attestation_committee_count,
            fork_id: restart.fork_id,
            next_fork_digest: None,
            custody_group_count: None,
        })
        .expect("the last record builds");

        let handle = spawn_discovery(restart, DEFAULT_DISCOVERY_TARGET_PEERS, Some(last))
            .await
            .expect("discovery spawns");

        let served = decode_enr(&handle.local_enr.current().expect("the served ENR encodes"));
        assert_eq!(enr::read_ip(served.pairs()), Some(named));
    }

    #[tokio::test]
    async fn an_unspecified_advertise_ip_falls_back_to_the_bind_address() {
        // `--discovery.advertise-ip ::` on the IPv4 wildcard socket, with no
        // last record to start from. `::` names no address, so the record
        // starts at the bind address, in the socket's family, as with the flag
        // unset, rather than publishing `::` as an `ip6` entry that IP voting,
        // which ignores a vote of the other family, could never replace.
        let first_start = DiscoverySpawnConfig {
            bind_ip: IpAddr::from(Ipv4Addr::UNSPECIFIED),
            ..config(0, Some(IpAddr::from(std::net::Ipv6Addr::UNSPECIFIED)))
        };

        let handle = spawn(first_start).await.expect("discovery spawns");

        let served = decode_enr(&handle.local_enr.current().expect("the served ENR encodes"));
        assert_eq!(served.pairs().ip, Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(served.pairs().ip6, None);
    }

    #[test]
    fn the_last_address_is_taken_only_within_the_bound_family() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();

        assert!(resumes_address(
            ip("203.0.113.7"),
            ip("0.0.0.0"),
            ip("0.0.0.0")
        ));
        assert!(resumes_address(ip("2001:db8::7"), ip("::"), ip("::")));
        assert!(
            !resumes_address(ip("2001:db8::7"), ip("0.0.0.0"), ip("0.0.0.0")),
            "an IPv4 socket cannot answer at an IPv6 address"
        );
        assert!(
            !resumes_address(ip("203.0.113.7"), ip("198.51.100.9"), ip("0.0.0.0")),
            "an address the operator named stands"
        );
    }

    /// The IPv4-mapped form of `0.0.0.0` is published as `0.0.0.0`, so it must
    /// leave IP voting on like the other two spellings, where the raw
    /// `is_unspecified` would have locked it.
    #[test]
    fn every_spelling_of_the_unspecified_address_counts_as_unspecified() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();

        for unspecified in ["0.0.0.0", "::", "::ffff:0.0.0.0"] {
            assert!(unspecified_as_published(ip(unspecified)), "{unspecified}");
        }
        for specified in ["203.0.113.7", "::1", "::ffff:203.0.113.7"] {
            assert!(!unspecified_as_published(ip(specified)), "{specified}");
        }
    }
}
