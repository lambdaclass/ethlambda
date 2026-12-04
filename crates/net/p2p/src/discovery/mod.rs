//! discv5 peer discovery, built on ethrex's discovery stack.
//!
//! ethrex's `DiscoveryServer` runs discv5-only on its own UDP socket and writes
//! what it finds into an ethrex `PeerTable`. ethlambda's `P2PServer` polls that
//! table, applies the spec checks in [`admission`], and dials the survivors over
//! libp2p. Both dial paths, discovered peers and static bootnodes alike, hand
//! the swarm every address a peer advertises (`quic` and `tcp`) in one attempt
//! and let libp2p race them.
//!
//! This node's ENR lives in one lock-free slot ([`SharedLocalNode`]) that
//! discovery serves from. discv5's IP voting re-signs it when the address
//! moves, [`LocalEnrWriter`] re-signs it when a fork-digest boundary moves the
//! `eth2` entry, and [`ServedEnr`] reads it, for saving it and for the Beacon
//! API.
//!
//! See `docs/discovery.md` for the operator-facing description.

pub mod admission;
pub(crate) mod dial;
pub mod enr;

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ethlambda_network_api::LocalEnrReader;
use ethrex_p2p::discovery::{DiscoveryConfig, DiscoveryServer};
use ethrex_p2p::peer_table::{PeerTable, PeerTableServer};
use ethrex_p2p::types::{LocalNode, Node, NodeError, NodeRecord, SharedLocalNode};
use libssz::SszEncode;
use secp256k1::SecretKey;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::Bootnode;
use admission::LeanFilter;
use enr::{ETH2_ENR_KEY, EnrForkId, LocalEnrParams, build_local_enr_after};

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

/// The target we hand ethrex's peer table, which is not
/// [`DiscoverySpawnConfig::target_peers`] and deliberately so.
///
/// ethrex's table counts only peers registered through `NewConnectedPeer`, which
/// carries an RLPx `PeerConnection`. ethlambda connects over libp2p and never
/// registers anything, so `peers.len()` is permanently 0 and the table's target
/// cannot mean "how many peers we have". Its one live consumer here is the discv5
/// lookup pacing, which divides by it: passing 0 would yield `0/0 = NaN`, and
/// `NaN as u64` saturates to zero, turning the lookup timer into an unthrottled
/// re-fire loop. Any non-zero value gives the same pacing, so this is 1 with the
/// reason attached rather than a number pretending to be a peer budget.
const PEER_TABLE_TARGET_PEERS: usize = 1;

/// Admitted contacts [`dial::spawn_contact_poll`] keeps buffered ahead of the
/// dial loop, and so the most one refill can draw.
///
/// A bound rather than a batch size, because the peer table marks every contact
/// tried on the way out: this is how far ahead of the dialing the table may be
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
}

pub struct DiscoverySpawnConfig {
    /// Raw 32-byte secp256k1 secret key, the same bytes `SwarmConfig::node_key`
    /// takes, so the binary never needs to name a crypto type.
    pub node_key: Vec<u8>,
    pub bind_ip: IpAddr,
    pub discovery_port: u16,
    /// Port the libp2p transports are bound to, advertised in the ENR as both
    /// `quic` (UDP) and `tcp`. One number for both: see
    /// [`LocalEnrParams::p2p_port`](enr::LocalEnrParams::p2p_port).
    pub p2p_port: u16,
    pub subscription_subnets: HashSet<u64>,
    pub attestation_committee_count: u64,
    pub bootnodes: Vec<Bootnode>,
    /// IP address to advertise in the ENR. Defaults to `bind_ip` when unset,
    /// which is undialable if `bind_ip` is the wildcard `0.0.0.0`.
    pub advertise_ip: Option<IpAddr>,
    /// Connected-peer count above which the dial loop stops dialing. Defaults to
    /// [`DEFAULT_DISCOVERY_TARGET_PEERS`]; a target of 0 leaves the dial loop
    /// ticking without ever dialing.
    ///
    /// Governs the dial loop only. ethrex's peer table is handed a fixed value
    /// instead, because it counts only peers registered over RLPx and so can
    /// never see ours; see `PEER_TABLE_TARGET_PEERS`.
    pub target_peers: usize,
    /// The `eth2` entry to publish and to compare discovered peers against.
    pub fork_id: EnrForkId,
    /// The `cgc` entry to publish, or `None` to omit it.
    pub custody_group_count: Option<u64>,
}

/// What the P2P actor needs from a running discovery server.
pub struct DiscoveryHandle {
    pub peer_table: PeerTable,
    /// This node's ENR as an `enr:`-prefixed string, as it was signed at
    /// startup. `spawn_discovery` already logs it, and the tests assert the
    /// published record against it. The record served later moves on: discv5
    /// re-signs it when IP voting changes our external address, and
    /// [`LocalEnrWriter`] when a fork boundary changes its `eth2` entry.
    /// [`ServedEnr`] reads that one.
    pub local_enr: String,
    /// The admission policy the peer table judges records with, kept so the dial
    /// loop can apply the same rules when it turns a contact into a dial target.
    /// See [`LeanFilter`].
    pub filter: LeanFilter,
    /// The configured [`DiscoverySpawnConfig::target_peers`], carried through to
    /// the dial loop, which is the only thing it governs.
    pub target_peers: usize,
    /// The record discovery serves right now, for saving it and for the
    /// Beacon API; see [`ServedEnr`].
    pub(crate) served: ServedEnr,
    /// The write side of the same record, which a fork boundary republishes
    /// `eth2` through; see [`LocalEnrWriter`].
    pub(crate) enr_writer: LocalEnrWriter,
}

/// The record discovery serves right now.
///
/// The record lives in one [`SharedLocalNode`] slot, an `ArcSwap`, which is
/// the only copy of it: discovery reads it for every PING, PONG, NODES and
/// handshake it sends, and swaps a re-signed record in whenever discv5's IP
/// voting moves the address. [`LocalEnrWriter`] swaps one in when a fork
/// boundary moves the `eth2` entry. Reading through the slot is how the dial
/// loop notices the record has moved and saves it
/// ([`dial::save_served_enr`]), and how the Beacon API's
/// `/eth/v1/node/identity` reports the record peers get rather than the one
/// signed at startup.
///
/// Read-only, so safe to hand outside this crate through [`Self::reader`]:
/// editing takes the node key, which only [`LocalEnrWriter`] holds. Every read
/// is a lock-free snapshot ([`SharedLocalNode::load`]).
#[derive(Clone)]
pub(crate) struct ServedEnr(SharedLocalNode);

impl ServedEnr {
    /// The `seq` of the served record.
    pub(crate) fn seq(&self) -> u64 {
        self.0.load().record.seq
    }

    /// The served record itself.
    pub(crate) fn record(&self) -> NodeRecord {
        self.0.load().record.clone()
    }

    /// The served record as an `enr:` string, EIP-778's unpadded base64, or
    /// `None` if it cannot be encoded.
    ///
    /// Encoding cannot fail for a record `spawn_discovery` already encoded,
    /// since the edits after it only replace entries it already carried; this
    /// answers `None` rather than panic in whichever caller asked.
    pub fn enr_url(&self) -> Option<String> {
        enr_text(&self.0.load().record)
            .inspect_err(|err| warn!(%err, "Could not encode the served local ENR"))
            .ok()
    }

    /// A read-only handle on [`Self::enr_url`], for the Beacon API.
    pub(crate) fn reader(&self) -> LocalEnrReader {
        let served = self.clone();
        LocalEnrReader::new(move || served.enr_url())
    }
}

/// The write side of [`ServedEnr`]: edits the record discovery serves.
///
/// Holds the node key every edit is re-signed with, which is why it is a type
/// of its own that stays inside this crate rather than a method on
/// [`ServedEnr`], whose reader is handed to the RPC server.
pub(crate) struct LocalEnrWriter {
    slot: SharedLocalNode,
    signer: SecretKey,
}

impl LocalEnrWriter {
    /// Serve `fork_id` as this node's `eth2` entry. Returns whether the served
    /// record changed.
    ///
    /// Does nothing when the served record already carries it. Every edit bumps
    /// `seq`, and a bumped `seq` sends each peer that next sees our PING or PONG
    /// back for the whole record, so a call that changes nothing must not edit.
    ///
    /// Otherwise the record is re-signed once with `seq` one higher, and peers
    /// that discover this node after a fork boundary read the digest it is on
    /// now. Without this they would read the startup digest and reject the
    /// record, so a long-running node would grow harder to find with every
    /// boundary until it restarted.
    ///
    /// The edit goes through [`SharedLocalNode::edit_record`], which swaps the
    /// result in by compare-and-swap and re-applies the edit on top of a record
    /// IP voting swapped in first, so neither edit erases the other. An edit
    /// ethrex refuses (a record over EIP-778's 300 bytes, a `seq` at
    /// `u64::MAX`) leaves the served record as it was and is logged.
    pub(crate) fn publish_fork_id(&self, fork_id: &EnrForkId) -> bool {
        let expected = fork_id.to_ssz();
        let unchanged = self
            .slot
            .load()
            .record
            .pairs()
            .extra(ETH2_ENR_KEY)
            .is_some_and(|served| served.as_ref() == expected.as_slice());
        if unchanged {
            return false;
        }

        let fork_digest = hex::encode(fork_id.fork_digest);
        let next_fork_epoch = fork_id.next_fork_epoch;
        // The edit runs again on a newer record whenever IP voting swaps one in
        // first, so it must come out the same every time: it only replaces the
        // one entry, from bytes computed once above.
        self.slot
            .edit_record(&self.signer, |entries| {
                let stored = entries.set_extra(ETH2_ENR_KEY, expected.clone());
                debug_assert!(stored, "eth2 is outside the ENR dictionary");
            })
            .inspect(|updated| {
                info!(
                    %fork_digest,
                    next_fork_epoch,
                    seq = updated.record.seq,
                    "Republished local ENR with updated eth2 entry"
                )
            })
            .inspect_err(|err| {
                warn!(
                    %fork_digest,
                    next_fork_epoch,
                    %err,
                    "Could not republish the local ENR's eth2 entry; peers keep reading the old one"
                )
            })
            .is_ok()
    }
}

/// `record` as an `enr:` string, EIP-778's unpadded base64, which lighthouse
/// requires. The one place the text form is made, so the record logged at
/// startup and the one the Beacon API serves later read alike.
fn enr_text(record: &NodeRecord) -> Result<String, NodeError> {
    Ok(record.enr_url()?.trim_end_matches('=').to_string())
}

/// Bind the discv5 socket, build the local ENR, and start ethrex's discovery
/// server with discv4 disabled.
///
/// The socket is bound before the ENR is built so that a `discovery_port: 0`
/// (ask the OS for a free port) still produces an ENR advertising the real
/// bound port rather than the literal 0, which would be undialable.
///
/// Only bootnodes whose ENR advertises a `udp` port can seed discv5. That is a
/// separate question from whether `build_swarm` dials one statically, which
/// turns on its `quic`/`tcp` entries: a bootnode can do both, either, or
/// neither.
///
/// `previous` is the record this node last served, kept in its data directory
/// (`Store::local_enr`), or `None` on a first start. A start that names no
/// address of its own takes that record's, and every start signs above its
/// `seq`: see [`resumes_address`] and [`enr::carried_over`].
pub async fn spawn_discovery(
    config: DiscoverySpawnConfig,
    previous: Option<NodeRecord>,
) -> Result<DiscoveryHandle, DiscoveryError> {
    let signer =
        secp256k1::SecretKey::from_slice(&config.node_key).map_err(DiscoveryError::NodeKey)?;

    let bind_addr = SocketAddr::new(config.bind_ip, config.discovery_port);
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|source| DiscoveryError::BindSocket {
            addr: bind_addr,
            source,
        })?;
    let bound = socket.local_addr().map_err(DiscoveryError::SocketAddr)?;

    let configured_ip = config.advertise_ip.unwrap_or(config.bind_ip);
    let carried = previous
        .as_ref()
        .map(|record| enr::carried_over(record, &signer))
        .unwrap_or_default();
    let resumed_ip = carried
        .ip
        .filter(|last| resumes_address(*last, configured_ip, config.bind_ip));
    let advertise_ip = resumed_ip.unwrap_or(configured_ip);
    let params = LocalEnrParams {
        signer,
        ip: advertise_ip,
        discovery_port: bound.port(),
        p2p_port: config.p2p_port,
        subscription_subnets: config.subscription_subnets,
        attestation_committee_count: config.attestation_committee_count,
        fork_id: config.fork_id,
        custody_group_count: config.custody_group_count,
    };
    let local_node = params.local_node();
    let local_record = build_local_enr_after(&params, carried.seq)?;
    let local_enr = enr_text(&local_record).map_err(DiscoveryError::EncodeEnr)?;

    // `spawn` rather than `spawn_with_filter` would install ethrex's own filter,
    // which wants an EIP-2124 `eth` entry compatible with an execution chain lean
    // does not have and rejects any record without one, so every lean contact
    // would be stamped rejected and never dialed.
    //
    // The peer table owns the filter it runs, so the dial loop keeps a clone
    // rather than sharing one: the two carry the same fork id and committee
    // count, which is what makes their judgments agree.
    let filter = LeanFilter::new(config.fork_id, config.attestation_committee_count);
    let peer_table = PeerTableServer::spawn_with_filter(
        local_node.node_id(),
        PEER_TABLE_TARGET_PEERS,
        filter.clone(),
    );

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

    // The record we hand over is the same one `enr_text` above reported, so
    // what ethrex answers discv5 queries with carries the consensus entries
    // (`eth2`, `attnets`, `quic`) and the `tcp` port of the fallback transport,
    // and a lean peer applying our own admission rules to it admits us.
    //
    // `shared_local_node` is the only copy of that identity: discovery serves
    // from it, and re-signs it under `params.signer` whenever IP voting bumps
    // the sequence number, keeping the extra entries. `ServedEnr` and
    // `LocalEnrWriter` keep clones, so what is saved and what the identity
    // endpoint reports is the record discv5 actually serves, and a fork
    // boundary edits that same record. The fork id channel republishes an
    // execution chain's EIP-2124 `eth` entry, which a consensus record does not
    // carry: it starts at `None` and its sender is dropped at once, which
    // ethrex reads as "never changes".
    let shared_local_node = SharedLocalNode::new(LocalNode {
        node: local_node,
        record: local_record,
    });
    let served = ServedEnr(shared_local_node.clone());
    let enr_writer = LocalEnrWriter {
        slot: shared_local_node.clone(),
        signer: params.signer,
    };
    let (_, no_fork_id) = watch::channel(None);
    DiscoveryServer::spawn(
        shared_local_node.clone(),
        params.signer,
        Arc::new(socket),
        peer_table.clone(),
        seeds,
        DiscoveryConfig {
            discv4_enabled: false,
            discv5_enabled: true,
            // An operator-supplied advertise IP is the address peers should
            // reach us on, so IP voting must not replace it. An unspecified
            // one (`0.0.0.0`, `::`, `::ffff:0.0.0.0`) names no address, so
            // voting stays on to find one, as it does with no advertise IP at
            // all.
            nat_extip_set: config
                .advertise_ip
                .is_some_and(|ip| !unspecified_as_published(ip)),
        },
        no_fork_id,
    )
    .await
    .map_err(|err| DiscoveryError::Server(err.to_string()))?;

    info!(enr = %local_enr, "Local ENR");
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

    Ok(DiscoveryHandle {
        peer_table,
        local_enr,
        filter,
        target_peers: config.target_peers,
        served,
        enr_writer,
    })
}

/// Whether a start takes `last`, the address its last record carried, as the
/// one to advertise.
///
/// Only when this start names none. `configured` is `--discovery.advertise-ip`
/// or else the bind address, and an address the operator gave stands. Without
/// one the record would start at `0.0.0.0`, and since it is newer than the
/// record peers hold from the previous run, they would swap a record they can
/// dial for one they cannot until IP voting had settled again. Starting from
/// the last address avoids that, and costs nothing when the address has
/// changed: voting is on in this case and replaces it as it would at runtime.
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
            custody_group_count: None,
        }
    }

    /// A digest no test config starts on, with nothing scheduled after it.
    fn new_fork_id() -> EnrForkId {
        EnrForkId {
            fork_digest: [0x8c, 0x9f, 0x62, 0xfe],
            next_fork_version: [0x06, 0x00, 0x00, 0x00],
            next_fork_epoch: enr::FAR_FUTURE_EPOCH,
        }
    }

    /// The `eth2` entry a record carries.
    fn eth2_of(record: &NodeRecord) -> EnrForkId {
        use libssz::SszDecode;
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
        let handle = spawn_discovery(config(0, None), None)
            .await
            .expect("discovery spawns");

        assert!(handle.local_enr.starts_with("enr:"));
        // EIP-778's text form carries no base64 padding, and lighthouse
        // refuses a record that does.
        assert!(!handle.local_enr.contains('='), "{}", handle.local_enr);
        let record = decode_enr(&handle.local_enr);

        // With discovery_port: 0 the OS picks the real port, and the published
        // ENR must advertise that one: were it built from the requested 0
        // instead of the bound port, the record would name an undialable node.
        let advertised_port = record.pairs().udp_port.expect("udp entry");
        assert_ne!(advertised_port, 0);

        // The policy handed to the peer table must admit our own record. A peer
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
        let handle = spawn_discovery(config(0, Some(IpAddr::from(advertised))), None)
            .await
            .expect("discovery spawns");

        assert_eq!(decode_enr(&handle.local_enr).pairs().ip, Some(advertised));
    }

    #[tokio::test]
    async fn a_new_fork_id_is_what_discovery_serves_next() {
        let config = config(0, None);
        let committee_count = config.attestation_committee_count;
        let handle = spawn_discovery(config, None)
            .await
            .expect("discovery spawns");
        let before = handle.served.record();
        assert_eq!(handle.served.enr_url(), Some(handle.local_enr.clone()));
        let next = new_fork_id();

        assert!(handle.enr_writer.publish_fork_id(&next));

        let after = handle.served.record();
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
        // unpadded text form.
        let text = handle
            .served
            .reader()
            .current()
            .expect("the served ENR encodes");
        assert!(!text.contains('='), "{text}");
        // Compared encoded: the wire form sorts the entries, while the edited
        // record keeps the one it replaced last, so the structs differ in order
        // alone.
        assert_eq!(decode_enr(&text).encode_to_vec(), after.encode_to_vec());
        // A peer already on the new digest admits the record, where it
        // rejected the startup one; a peer still on the old digest now rejects
        // it.
        let on_new = LeanFilter::new(next, committee_count);
        assert!(on_new.accepts(&after));
        assert!(!on_new.accepts(&before));
        assert!(!handle.filter.accepts(&after));
    }

    #[tokio::test]
    async fn republishing_the_served_fork_id_leaves_the_record_alone() {
        let handle = spawn_discovery(config(0, None), None)
            .await
            .expect("discovery spawns");
        let before = handle.served.record();

        // `config` publishes `EnrForkId::local()`, and `transition::apply`
        // offers the entry on every call, boundary or not.
        assert!(!handle.enr_writer.publish_fork_id(&EnrForkId::local()));

        let after = handle.served.record();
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

    /// Over real discv5 on loopback: a node started on one digest that moves to
    /// another is found and admitted by a peer that only admits the new one.
    /// The peer is seeded with the node's address and key alone, no record, so
    /// the record it admits is the one discovery served it over UDP. Before the
    /// served record could be edited, discovery answered from a private copy
    /// of the startup record, which this peer rejects.
    #[tokio::test]
    async fn a_fork_id_update_is_served_to_new_discv5_peers() {
        use ethrex_p2p::peer_table::PeerTableServerProtocol as _;

        let new = new_fork_id();
        // An advertised address of its own keeps IP voting off on both nodes,
        // so nothing but the edit below moves either record's `seq`.
        let loopback = Some(IpAddr::from(Ipv4Addr::LOCALHOST));

        let node = spawn_discovery(config(0, loopback), None)
            .await
            .expect("the node's discovery spawns");
        let startup = node.served.record();
        assert_eq!(eth2_of(&startup), EnrForkId::local());
        assert!(node.enr_writer.publish_fork_id(&new));
        let node_id = Node::from_enr(&startup).expect("a valid node").node_id();

        let mut peer_config = config(0, loopback);
        peer_config.fork_id = new;
        peer_config.bootnodes = crate::parse_enrs(vec![node.local_enr.clone()]);
        assert_eq!(peer_config.bootnodes.len(), 1, "the node seeds the peer");
        let peer = spawn_discovery(peer_config, None)
            .await
            .expect("the peer's discovery spawns");
        assert!(
            !peer.filter.accepts(&startup),
            "the peer must reject the startup record for this test to tell"
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let contact = loop {
            let contact = peer
                .peer_table
                .get_contact(node_id)
                .await
                .expect("the peer table answers");
            match contact {
                Some(contact) if contact.record.is_some() => break contact,
                _ => {}
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the peer never fetched the node's record over discv5"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };

        let fetched = contact.record.expect("checked above");
        assert_eq!(fetched.seq, startup.seq + 1);
        assert_eq!(eth2_of(&fetched), new);
        assert_eq!(
            fetched.encode_to_vec(),
            node.served.record().encode_to_vec()
        );
        assert_eq!(contact.passes_filter, Some(true), "the peer admits it");
    }

    #[tokio::test]
    async fn spawn_fails_loudly_on_a_busy_port() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let busy = socket.local_addr().unwrap().port();

        let result = spawn_discovery(config(busy, None), None).await;

        assert!(result.is_err(), "a busy discovery port must not be silent");
    }

    #[tokio::test]
    async fn a_restart_serves_the_address_its_last_record_carried() {
        // No address of its own to advertise, as on a node started without
        // `--discovery.advertise-ip` and bound to the wildcard. The last run's
        // record had the address IP voting found.
        let voted = IpAddr::from(Ipv4Addr::new(203, 0, 113, 7));
        let restart = config(0, Some(IpAddr::from(Ipv4Addr::UNSPECIFIED)));
        let signer = secp256k1::SecretKey::from_slice(&restart.node_key).expect("a valid key");
        let last = enr::build_local_enr(&LocalEnrParams {
            signer,
            ip: voted,
            discovery_port: 9000,
            p2p_port: restart.p2p_port,
            subscription_subnets: restart.subscription_subnets.clone(),
            attestation_committee_count: restart.attestation_committee_count,
            fork_id: restart.fork_id,
            custody_group_count: None,
        })
        .expect("the last record builds");

        let handle = spawn_discovery(restart, Some(last.clone()))
            .await
            .expect("discovery spawns");

        let served = decode_enr(&handle.local_enr);
        assert_eq!(enr::read_ip(served.pairs()), Some(voted));
        assert!(served.seq > last.seq, "and peers take it over the last one");
        assert_eq!(handle.served.record(), served);
    }

    #[tokio::test]
    async fn an_address_the_operator_names_is_not_replaced_by_the_last_records() {
        let named = IpAddr::from(Ipv4Addr::new(198, 51, 100, 9));
        let restart = config(0, Some(named));
        let signer = secp256k1::SecretKey::from_slice(&restart.node_key).expect("a valid key");
        let last = enr::build_local_enr(&LocalEnrParams {
            signer,
            ip: IpAddr::from(Ipv4Addr::new(203, 0, 113, 7)),
            discovery_port: 9000,
            p2p_port: restart.p2p_port,
            subscription_subnets: restart.subscription_subnets.clone(),
            attestation_committee_count: restart.attestation_committee_count,
            fork_id: restart.fork_id,
            custody_group_count: None,
        })
        .expect("the last record builds");

        let handle = spawn_discovery(restart, Some(last))
            .await
            .expect("discovery spawns");

        let served = decode_enr(&handle.local_enr);
        assert_eq!(enr::read_ip(served.pairs()), Some(named));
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
