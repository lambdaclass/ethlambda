//! Construction and reading of the ENR ethlambda publishes over discv5.
//!
//! The entry set follows the beacon-chain phase0 p2p spec's discovery domain:
//!
//! ```text
//! id, ip, udp=<discovery port>, quic=<libp2p QUIC port>, tcp=<libp2p TCP port>,
//! secp256k1,
//! eth2    = SSZ(ENRForkID)
//! attnets = subscribed attestation subnet bitfield
//! ```
//!
//! `tcp` is the spec's own entry for the libp2p TCP listening port: ethlambda
//! binds one alongside QUIC (see `crates/net/p2p/src/lib.rs`'s `build_swarm`),
//! on the same port number, so advertising it is what lets a peer whose
//! advertised `quic` does not answer still reach us.
//!
//! That is the record of a node on IPv4. One on IPv6 carries `ip6` and
//! `quic6` in place of `ip` and `quic`, and the same `udp` and `tcp`: EIP-778
//! has those two stand for an IPv6 address when there is no `udp6` or `tcp6`,
//! while the phase0 spec gives `quic` to IPv4 alone. [`EnrEndpoints`] is how a
//! record is read back into addresses and ports.
//!
//! Lean defines no fork schedule and its fork digest is a compile-time constant
//! rather than a genesis-derived value, so every field of [`EnrForkId`] is
//! fixed. The `eth2` check therefore separates lean from non-lean, but not one
//! lean devnet from another.
//!
//! A beacon chain that schedules fulu also carries `nfd = SSZ(ForkDigest)`,
//! the next fork's digest (fulu's `p2p-interface.md`, "Next fork digest"). It
//! is not built in here: the beacon wire's fork schedule knows it, and writes
//! it with `eth2` through [`super::LocalEnrWriter::publish_fork_id`] at
//! startup and at every boundary.
//!
//! A beacon record also carries `syncnets`, the
//! `SSZ(Bitvector[SYNC_COMMITTEE_SUBNET_COUNT])` of the sync committee subnets
//! the node is joined to (altair's `p2p-interface.md`, "Sync committee
//! bitfield"): all zero when built, then kept equal to `MetaData.syncnets`
//! through [`super::LocalEnrWriter::publish_syncnets`]. And it carries `cgc`,
//! the custody group count (fulu's `p2p-interface.md`, "Custody group count"),
//! which follows `MetaData`'s through
//! [`super::LocalEnrWriter::publish_custody_group_count`].

use std::collections::HashSet;
use std::net::IpAddr;

use ethlambda_network_api::AdvertisedRecord;
use ethlambda_types::beacon::primitives::ForkDigest;
use ethlambda_types::time::unix_now_ms;
use ethrex_p2p::types::{INITIAL_ENR_SEQ, Node, NodeRecord, NodeRecordPairs};
use ethrex_p2p::utils::{node_id, public_key_from_signing_key};
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use libssz::SszEncode;
use secp256k1::SecretKey;
use tracing::warn;

use super::DiscoveryError;
use crate::beacon::messages::SyncnetsBits;
use crate::dial_addrs;

pub(crate) const QUIC_ENR_KEY: &[u8] = b"quic";
pub(crate) const QUIC6_ENR_KEY: &[u8] = b"quic6";
pub(crate) const TCP6_ENR_KEY: &[u8] = b"tcp6";
pub(crate) const UDP6_ENR_KEY: &[u8] = b"udp6";
pub(crate) const ETH2_ENR_KEY: &[u8] = b"eth2";
pub(crate) const ATTNETS_ENR_KEY: &[u8] = b"attnets";
pub(crate) const CGC_ENR_KEY: &[u8] = b"cgc";
pub(crate) const NFD_ENR_KEY: &[u8] = b"nfd";
pub(crate) const SYNCNETS_ENR_KEY: &[u8] = b"syncnets";

// The `eth2` entry's container, its two "no fork is planned" constants, and the
// lean fork digest. They live in `ethlambda-types` rather than here because the
// binary has to name the type to hand one in, and because the beacon wire
// computes its digest at startup from the fork schedule; re-exported at this
// module's old paths so every use site inside the crate is unchanged.
pub use ethlambda_types::enr::{EnrForkId, FAR_FUTURE_EPOCH, NEXT_FORK_VERSION, fork_digest};

/// Encode subscribed attestation subnets as the `attnets` bitfield: bit `i` set
/// means subnet `i` is subscribed.
///
/// Lighthouse uses a fixed-width SSZ `BitVector` because the beacon
/// `ATTESTATION_SUBNET_COUNT` is a spec constant. ethlambda's
/// `attestation_committee_count` is runtime configuration, so the length is
/// derived from it and readers must tolerate a length other than their own.
/// Subnet ids at or beyond `committee_count` are dropped.
pub(crate) fn encode_attnets(subnets: &HashSet<u64>, committee_count: u64) -> Vec<u8> {
    let mut bits = vec![0u8; committee_count.div_ceil(8) as usize];
    for &subnet in subnets {
        if subnet < committee_count {
            bits[(subnet / 8) as usize] |= 1 << (subnet % 8);
        }
    }
    bits
}

/// The subnets `bits` advertises, ascending, bounded by `committee_count`.
///
/// Iterating our own committee rather than the peer's bitfield does two jobs at
/// once. A bitfield shorter than ours is not an error: its missing subnets read
/// as unsubscribed. A longer one cannot be believed either, because `attnets` is
/// self-reported and unauthenticated, so a hostile ENR could otherwise pack an
/// oversized field that decodes to thousands of subnets and dominate
/// [`rank_candidates`](super::admission::rank_candidates)
/// forever. A subnet we have no committee for cannot be useful to us regardless.
pub(crate) fn subnets_from_attnets(bits: &[u8], committee_count: u64) -> Vec<u64> {
    (0..committee_count)
        .filter(|subnet| attnets_has(bits, *subnet))
        .collect()
}

/// Whether the `attnets` bitfield `bits` sets `subnet`'s bit. A bitfield too
/// short to reach it reads as unsubscribed, as in [`subnets_from_attnets`].
pub(crate) fn attnets_has(bits: &[u8], subnet: u64) -> bool {
    bits.get((subnet / 8) as usize)
        .is_some_and(|byte| byte & (1 << (subnet % 8)) != 0)
}

/// The discv5 node id `node_key` derives, independent of any address or port.
///
/// `keccak256` of the uncompressed public key: exactly what
/// `LocalEnrParams::local_node`'s `Node::node_id()` computes for the same
/// key, since a peer derives our id the same way off the `secp256k1` entry we
/// publish. Exposed standalone so startup can learn what this node's own id
/// selects (its column custody) before an ENR or a swarm exists; it must stay
/// exactly the discovery server's own computation; a divergence here would
/// leave this node custodying one set while every peer expects another.
pub fn node_id_from_secret_key(node_key: &[u8]) -> Result<[u8; 32], DiscoveryError> {
    let signer = SecretKey::from_slice(node_key).map_err(DiscoveryError::NodeKey)?;
    Ok(node_id(&public_key_from_signing_key(&signer)).0)
}

/// The discv5 node id behind a libp2p [`PeerId`], or `None` when it cannot be
/// recovered from the id alone.
///
/// A peer's custody set is a function of its node id and its advertised
/// custody group count, and both sides have to compute the same one. The node
/// id is available without asking anyone: libp2p stores a public key of 42
/// bytes or fewer directly in the `PeerId`'s multihash rather than hashing it,
/// and a secp256k1 key is well inside that, so the key can be read back out
/// and put through the same `keccak256(uncompressed)` that
/// [`node_id_from_secret_key`] applies to our own.
///
/// `None` covers the two cases where that does not hold: a `PeerId` carrying a
/// real (hashed) multihash rather than an identity one, and a peer whose key
/// is not secp256k1. Neither can appear on a mainnet beacon peer, whose
/// identity the ENR's `secp256k1` entry defines, so a `None` here is a peer
/// whose custody simply stays unknown rather than an error worth failing on.
pub(crate) fn node_id_from_peer_id(peer_id: &libp2p::PeerId) -> Option<[u8; 32]> {
    const IDENTITY_MULTIHASH_CODE: u64 = 0x00;

    let multihash = peer_id.as_ref();
    if multihash.code() != IDENTITY_MULTIHASH_CODE {
        return None;
    }
    let public_key = libp2p::identity::PublicKey::try_decode_protobuf(multihash.digest()).ok()?;
    let key = public_key.try_into_secp256k1().ok()?;
    Some(super::node_id::node_id_from_public_key(&key).0)
}

/// Everything needed to build this node's ENR.
pub(crate) struct LocalEnrParams {
    pub(crate) signer: SecretKey,
    /// Address to advertise. discv5's PONG-based IP voting may replace it
    /// later, unless the operator supplied it and it is not the unspecified
    /// address (see `spawn_discovery`).
    pub(crate) ip: IpAddr,
    /// UDP port the discv5 socket is bound to.
    pub(crate) discovery_port: u16,
    /// Port the libp2p transports are bound to, published as both the `quic`
    /// (UDP) and `tcp` entries, `quic` becoming `quic6` when `ip` is IPv6.
    ///
    /// One field rather than two because there is only ever one number: TCP and
    /// UDP are separate namespaces, so `build_swarm` binds both listeners from
    /// the single `--gossipsub-port`. Two fields could be handed differing
    /// values that no bind would ever produce.
    pub(crate) p2p_port: u16,
    pub(crate) subscription_subnets: HashSet<u64>,
    pub(crate) attestation_committee_count: u64,
    /// The `eth2` entry to publish.
    ///
    /// Lean's is a compile-time constant, but the beacon wire computes its
    /// digest from the fork schedule and the anchor's genesis validators root
    /// at startup, so this cannot be reached for internally.
    pub(crate) fork_id: EnrForkId,
    /// The `nfd` entry to publish (fulu's `p2p-interface.md`, "Next fork
    /// digest"), or `None` to omit it.
    ///
    /// On the beacon wire, once the chain schedules fulu, the schedule's next
    /// digest at the epoch `fork_id` is for, so the record carries it from its
    /// first signature. `None` on lean, and on a chain that schedules no fulu.
    pub(crate) next_fork_digest: Option<ForkDigest>,
    /// The `cgc` entry to publish, or `None` to omit it.
    ///
    /// On the beacon wire, the custody group count the node started with
    /// (`--custody-group-count`, or the recorded validator custody count when
    /// higher). This node's actual custody only ever meets or exceeds it
    /// (`sampling_size` never samples fewer groups than that), so advertising
    /// it never overstates what this node stores and serves. The startup value
    /// only: when validator custody raises the count `MetaData` advertises,
    /// `LocalEnrWriter::publish_custody_group_count` moves the served record's
    /// entry to it. `None` on lean, which has no data-availability domain.
    ///
    pub(crate) custody_group_count: Option<u64>,
    /// Whether to publish altair's `syncnets` entry, all zero at startup.
    ///
    /// On the beacon wire, whether the startup fork has sync committees:
    /// every fork from altair but PQ, whose record carries no `syncnets`
    /// (PQ's `p2p-interface.md`). `false` on lean.
    pub(crate) syncnets: bool,
}

impl LocalEnrParams {
    /// The `Node` ethrex's discovery server takes as its local identity.
    ///
    /// Its `tcp_port` is the real port the libp2p TCP transport is bound to, now
    /// that ethlambda has one.
    ///
    /// Its address is canonical, as `local_pairs` publishes it. IP voting
    /// ignores a winning address of the other family than this one, so an
    /// IPv4-mapped IPv6 address kept as given could never be replaced by the
    /// IPv4 address peers report.
    pub(crate) fn local_node(&self) -> Node {
        Node::new(
            self.ip.to_canonical(),
            self.discovery_port,
            self.p2p_port,
            public_key_from_signing_key(&self.signer),
        )
    }

    /// The full entry set this node advertises.
    ///
    /// The discv5 and TCP ports go under `udp` and `tcp` at either address.
    /// EIP-778 has those two stand for an `ip6` too when the record has no
    /// `udp6` or `tcp6`, so the record carries no `udp6` or `tcp6` repeating
    /// the same numbers. Keeping `udp` and `tcp` is also what keeps an IPv6
    /// record readable by ethrex's `Node::from_enr`, which reads those two
    /// alone and drops a record with neither from its discv5 table. The QUIC
    /// port is the exception: the phase0 spec has `quic` name IPv4's alone, so
    /// an IPv6 record carries it as `quic6`.
    ///
    /// The consensus entries go through `set_extra`/`set_extra_int`,
    /// which pick the RLP codec once. Encoding them by hand is the trap that
    /// helper exists for: a bare `Vec<u8>` hits the generic `Vec<T>` impl and
    /// encodes as a *list* of per-byte scalars rather than a byte string, which
    /// is well-formed but unreadable by every other client, and nothing local
    /// ever complains.
    fn local_pairs(&self) -> NodeRecordPairs {
        let p2p_port = dialable_port(self.p2p_port);
        let mut pairs = NodeRecordPairs {
            udp_port: Some(self.discovery_port),
            tcp_port: p2p_port,
            ..Default::default()
        };

        // Each setter answers whether the entry was stored, which is `false`
        // only for a key the record already has a typed field for. Every one
        // below is outside that dictionary, and the tests assert each one lands
        // in the built record, so the answers are not checked here.
        let quic_key = match self.ip.to_canonical() {
            IpAddr::V4(ip) => {
                pairs.ip = Some(ip);
                QUIC_ENR_KEY
            }
            IpAddr::V6(ip) => {
                pairs.ip6 = Some(ip);
                QUIC6_ENR_KEY
            }
        };
        let attnets = encode_attnets(&self.subscription_subnets, self.attestation_committee_count);
        pairs.set_extra(ATTNETS_ENR_KEY, attnets);
        pairs.set_extra(ETH2_ENR_KEY, self.fork_id.to_ssz());
        if let Some(digest) = self.next_fork_digest {
            pairs.set_extra(NFD_ENR_KEY, digest.to_vec());
        }
        if let Some(port) = p2p_port {
            pairs.set_extra_int(quic_key, port.into());
        }
        if let Some(count) = self.custody_group_count {
            pairs.set_extra_int(CGC_ENR_KEY, count);
        }
        if self.syncnets {
            // A beacon record of a fork with sync committees carries altair's
            // `syncnets`: all zero at startup, as `MetaData.syncnets` is,
            // since no validator client has asked this node to join a sync
            // committee subnet yet. `LocalEnrWriter::publish_syncnets` keeps
            // the two in step after.
            pairs.set_extra(SYNCNETS_ENR_KEY, SyncnetsBits::default().to_ssz());
        }
        pairs
    }
}

/// The `0` filter every port on a record goes through, on the way in and on the
/// way out.
///
/// A port of `0` is spelled by the entry's absence: `--gossipsub-port 0` asks
/// the OS to pick, so the number never describes a real listener, and a peer
/// reading a literal `0` finds nothing dialable. Both readings collapse into
/// `None` so a `0` cannot mean "absent" on one side of the wire and "port zero"
/// on the other.
///
/// Deliberately the only place that rule is spelled: the ENR writer
/// ([`LocalEnrParams::local_pairs`]) and every port reader here go through it.
pub(crate) fn dialable_port(port: u16) -> Option<u16> {
    Some(port).filter(|port| *port != 0)
}

/// Build and sign this node's ENR with no earlier record of its own to
/// follow, as on a first start. For tests, which build peers' records this
/// way; discovery itself goes through [`build_local_enr_after`].
#[cfg(test)]
pub(crate) fn build_local_enr(params: &LocalEnrParams) -> Result<NodeRecord, DiscoveryError> {
    build_local_enr_after(params, None)
}

/// Build and sign this node's ENR, at [`starting_seq`]. `previous_seq` is the
/// `seq` of the record this node last served, when it kept one.
pub(crate) fn build_local_enr_after(
    params: &LocalEnrParams,
    previous_seq: Option<u64>,
) -> Result<NodeRecord, DiscoveryError> {
    let seq = starting_seq(previous_seq)?;
    NodeRecord::from_pairs(seq, &params.signer, params.local_pairs())
        .map_err(DiscoveryError::BuildEnr)
}

/// The highest `seq` a record may start at.
///
/// Every edit to the served record re-signs it at `seq + 1`: discv5's IP
/// voting, and a fork boundary's `eth2` republish. ethrex refuses an edit that
/// would take `seq` past `u64::MAX` (`NodeRecord::edit`), so a record at the
/// top could never be edited again: IP voting would keep failing, and peers
/// would keep reading the old address and, after the next boundary, the old
/// fork digest. Starting a million below the top means the record would have to
/// be edited a million times within a single process to get there.
pub(crate) const MAX_STARTING_SEQ: u64 = u64::MAX - 1_000_000;

/// The `seq` this node's record starts at: the current time in milliseconds,
/// or one past `previous_seq`, the `seq` of the record it last served, where
/// the clock has not got that far.
///
/// A peer fetches a record again only once its `seq` grows, and a running node
/// bumps it (IP voting, and each fork-digest boundary moving `eth2`). Starting
/// every boot from [`INITIAL_ENR_SEQ`] would serve a record behind the copy
/// peers cached from the previous run, and they would keep that one, stale
/// `eth2` and address included.
///
/// The clock alone clears the previous run in every ordinary case: that run
/// would have had to edit its record more than once per millisecond of uptime
/// to pass it. `previous_seq` is for the other case, a clock that reads earlier
/// than it did while the previous run was serving. It is known when the node
/// kept its last record ([`carried_over`]); a first start, or one under a new
/// key, has the clock alone. geth does the same with the counter it stores,
/// falling back to the clock for a node it has none for.
///
/// Never above [`MAX_STARTING_SEQ`]. A `previous_seq` at or past it is
/// [`DiscoveryError::EnrSeqExhausted`], a startup error: the record peers
/// hold is already there, and no record under this key can start above it
/// and still be edited. Only a record this node signed can put it there
/// ([`carried_over`] takes none it did not), so this is a node whose own
/// records reached the top, through a clock read far in the future, not
/// something a peer can cause. The clock itself is held to the bound rather
/// than refused: a reading that far ahead is no record peers hold.
fn starting_seq(previous_seq: Option<u64>) -> Result<u64, DiscoveryError> {
    let above_previous = match previous_seq {
        None => INITIAL_ENR_SEQ,
        Some(previous) if previous < MAX_STARTING_SEQ => previous + 1,
        Some(previous) => return Err(DiscoveryError::EnrSeqExhausted { previous }),
    };
    Ok(unix_now_ms().min(MAX_STARTING_SEQ).max(above_previous))
}

/// What a start takes over from the record this node last served.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CarriedOver {
    /// The address that record advertised, if it names a host.
    pub(crate) ip: Option<IpAddr>,
    /// That record's `seq`, which the new record starts above.
    pub(crate) seq: Option<u64>,
}

/// What this start may take over from `previous`, the record the last run
/// served: nothing, unless the record is this node's own, signed by the key
/// `signer` holds.
///
/// The record comes out of the node's own data directory, but a directory can
/// be given another node key, and the record in it then describes another
/// identity: its address is not this node's to advertise, and its `seq` counts
/// another node's records.
pub(crate) fn carried_over(previous: &NodeRecord, signer: &SecretKey) -> CarriedOver {
    let key = signer.public_key(secp256k1::SECP256K1).serialize();
    if !record_is_keyed_by(previous, &key) || !previous.verify_signature() {
        return CarriedOver::default();
    }
    CarriedOver {
        ip: read_ip(previous.pairs()).filter(|ip| !ip.to_canonical().is_unspecified()),
        seq: Some(previous.seq),
    }
}

/// The address a record advertises, preferring IPv4 when it carries both.
///
/// `None` for a record with neither `ip` nor `ip6`, which names no host to
/// reach. [`EnrEndpoints`] keeps the two apart, for a reader that can use both.
pub(crate) fn read_ip(pairs: &NodeRecordPairs) -> Option<IpAddr> {
    pairs
        .ip
        .map(IpAddr::from)
        .or_else(|| pairs.ip6.map(IpAddr::from))
}

/// The `secp256k1` entry as a libp2p key, or `None` when absent or not a valid
/// compressed point.
///
/// libp2p derives the peer id from this key, so the bootnode parser and the
/// admission filter must decode it the same way or they would disagree about who
/// a record belongs to.
pub(crate) fn read_public_key(
    pairs: &NodeRecordPairs,
) -> Option<libp2p::identity::secp256k1::PublicKey> {
    let bytes = pairs.secp256k1?;
    libp2p::identity::secp256k1::PublicKey::try_from_bytes(bytes.as_bytes()).ok()
}

/// `node`'s public key in the compressed form a record's `secp256k1` entry
/// carries, or `None` if the key is not a point on the curve.
///
/// What [`record_is_keyed_by`] compares against: discovery names a node by a
/// `Node`, whose key is the uncompressed pair of coordinates.
pub(crate) fn compressed_public_key(node: &Node) -> Option<[u8; 33]> {
    let mut uncompressed = [0x04; 65];
    uncompressed[1..].copy_from_slice(node.public_key.as_bytes());
    secp256k1::PublicKey::from_slice(&uncompressed)
        .ok()
        .map(|key| key.serialize())
}

/// Whether `record` belongs to the node whose compressed public key is `key`.
///
/// A byte comparison and nothing else, so it can run over every record
/// discovery holds without deriving a node id from each.
pub(crate) fn record_is_keyed_by(record: &NodeRecord, key: &[u8; 33]) -> bool {
    record
        .pairs()
        .secp256k1
        .is_some_and(|entry| entry.as_bytes() == key)
}

/// The advertised libp2p QUIC port of the record's `ip`, if it is one we could
/// dial.
///
/// `None` covers an absent entry, an encoding `extra_int` cannot read (including
/// the non-minimal forms some clients emit), and a literal `0`. The first two
/// come straight from `extra_int`, which looks the key up before it decodes
/// anything and so reports a missing entry rather than a zero; the explicit `0`
/// is [`dialable_port`]'s business. None of the three names a port worth
/// dialing, which is why they collapse into one answer.
pub(crate) fn read_quic_port(record: &NodeRecord) -> Option<u16> {
    record
        .pairs()
        .extra_int::<u16>(QUIC_ENR_KEY)
        .and_then(dialable_port)
}

/// The advertised libp2p TCP port of the record's `ip`, if it is one we could
/// dial.
///
/// `tcp` is a first-class entry rather than an `extra`, so an absent one is
/// already `None`; [`dialable_port`] is what folds a literal `0` into the same
/// answer. Same answer as [`read_quic_port`] gives for `quic`.
pub(crate) fn read_tcp_port(pairs: &NodeRecordPairs) -> Option<u16> {
    pairs.tcp_port.and_then(dialable_port)
}

/// An address a record names and the ports its node listens on there. A port
/// is `None` when it is missing or `0` ([`dialable_port`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnrEndpoint {
    pub(crate) ip: IpAddr,
    pub(crate) tcp_port: Option<u16>,
    /// The discv5 port, as opposed to `quic_port`'s libp2p one.
    pub(crate) udp_port: Option<u16>,
    pub(crate) quic_port: Option<u16>,
}

impl EnrEndpoint {
    /// Whether a libp2p dial has a port to try here, over QUIC or TCP.
    pub(crate) fn is_dialable(&self) -> bool {
        self.quic_port.is_some() || self.tcp_port.is_some()
    }
}

/// The IPv4 and the IPv6 endpoint of a record, each absent when its address is.
///
/// `tcp` and `udp` are the ports of both addresses until `tcp6` or `udp6` says
/// otherwise for the IPv6 one (EIP-778). Nothing gives `quic` that rule: the
/// phase0 `p2p-interface.md` defines `quic` as the QUIC port of IPv4 and
/// `quic6` as that of IPv6, so an IPv6 address without `quic6` has no QUIC
/// port. Dialing it on `quic` would spend the dial's handshake timeout on a
/// port its node never named.
///
/// A `tcp6` or `udp6` the record carries is its answer for IPv6 whatever it
/// holds: a `0`, a number past a port's range or a value that is no integer
/// leaves the IPv6 address without that port rather than falling back to the
/// `tcp` or `udp` the record did not name for it. Only an absent entry falls
/// back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnrEndpoints {
    ipv4: Option<EnrEndpoint>,
    ipv6: Option<EnrEndpoint>,
}

impl EnrEndpoints {
    pub(crate) fn of(record: &NodeRecord) -> Self {
        let pairs = record.pairs();
        let ipv4 = pairs.ip.map(|ip| EnrEndpoint {
            ip: ip.into(),
            tcp_port: read_tcp_port(pairs),
            udp_port: pairs.udp_port.and_then(dialable_port),
            quic_port: read_quic_port(record),
        });
        let ipv6 = pairs.ip6.map(|ip| {
            // Whether the record has an entry under `key`, read by the key
            // alone: `extra` takes a value that is not a byte string for an
            // absent one.
            let has_entry = |key: &[u8]| {
                let mut keys = pairs.extra_fields.iter().map(|(entry, _)| entry);
                keys.any(|entry| entry.as_ref() == key)
            };
            let own_or_shared = |key: &[u8], shared: Option<u16>| match has_entry(key) {
                true => pairs.extra_int::<u16>(key),
                false => shared,
            };
            EnrEndpoint {
                ip: ip.into(),
                tcp_port: own_or_shared(TCP6_ENR_KEY, pairs.tcp_port).and_then(dialable_port),
                udp_port: own_or_shared(UDP6_ENR_KEY, pairs.udp_port).and_then(dialable_port),
                quic_port: pairs
                    .extra_int::<u16>(QUIC6_ENR_KEY)
                    .and_then(dialable_port),
            }
        });
        Self { ipv4, ipv6 }
    }

    /// The endpoints the record names, IPv4 first.
    pub(crate) fn iter(self) -> impl Iterator<Item = EnrEndpoint> {
        self.ipv4.into_iter().chain(self.ipv6)
    }
}

/// `record` as the Beacon API's `/eth/v1/node/identity` reports it: the
/// record, and the addresses a peer reading it would reach this node on.
///
/// The libp2p addresses are the ones a peer's dial would try, read the way
/// [`admission`](super::admission) reads a peer's record, so the endpoint
/// lists exactly what our ENR offers. An unspecified IP, the `0.0.0.0` or `::`
/// a record carries until `--discovery.advertise-ip` or IP voting supplies
/// one, names no host to reach, so it adds to neither list.
pub(crate) fn advertised_record(record: &NodeRecord) -> AdvertisedRecord {
    let enr = record
        .enr_url()
        .inspect_err(|err| warn!(%err, "Could not encode the local ENR"))
        .unwrap_or_default();
    let mut advertised = AdvertisedRecord {
        enr,
        ..Default::default()
    };
    let Some(public_key) = read_public_key(record.pairs()) else {
        return advertised;
    };
    let peer_id = PeerId::from_public_key(&libp2p::identity::PublicKey::from(public_key));

    let endpoints = EnrEndpoints::of(record);
    for endpoint in endpoints.iter().filter(|e| !e.ip.is_unspecified()) {
        let p2p = dial_addrs(endpoint.ip, endpoint.quic_port, endpoint.tcp_port, peer_id);
        let p2p = p2p.iter().map(ToString::to_string);
        advertised.p2p_addresses.extend(p2p);
        let discovery = endpoint.udp_port.map(|port| {
            Multiaddr::empty()
                .with(endpoint.ip.into())
                .with(Protocol::Udp(port))
                .with(Protocol::P2p(peer_id))
                .to_string()
        });
        advertised.discovery_addresses.extend(discovery);
    }
    advertised
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethrex_rlp::decode::RLPDecode as _;
    use ethrex_rlp::encode::RLPEncode as _;
    use libssz::SszDecode;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn build() -> NodeRecord {
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        build_local_enr(&params_of(signer, Ipv4Addr::LOCALHOST)).expect("ENR builds")
    }

    /// What `signer`'s node publishes when it advertises `ip`.
    fn params_of(signer: SecretKey, ip: Ipv4Addr) -> LocalEnrParams {
        LocalEnrParams {
            signer,
            ip: IpAddr::from(ip),
            discovery_port: 9010,
            p2p_port: 9001,
            subscription_subnets: HashSet::from([1u64, 4]),
            attestation_committee_count: 8,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: None,
            syncnets: false,
        }
    }

    /// An address discv5's IP voting could have settled on.
    const VOTED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

    #[test]
    fn a_start_takes_over_the_address_and_seq_of_this_nodes_last_record() {
        // The record the last run was serving when it stopped, after IP voting
        // had found the address. A start that began again at `0.0.0.0` would,
        // being newer, take that address away from every peer that held it.
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let last = build_local_enr(&params_of(signer, VOTED)).expect("ENR builds");

        let carried = carried_over(&last, &signer);

        assert_eq!(carried.ip, Some(IpAddr::from(VOTED)));
        assert_eq!(carried.seq, Some(last.seq));
    }

    #[test]
    fn a_last_record_that_never_found_its_address_carries_only_its_seq() {
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let last = build_local_enr(&params_of(signer, Ipv4Addr::UNSPECIFIED)).expect("builds");

        let carried = carried_over(&last, &signer);

        assert_eq!(carried.ip, None);
        assert_eq!(carried.seq, Some(last.seq));
    }

    #[test]
    fn a_record_under_another_key_carries_nothing_over() {
        // A data directory given a new node key still holds the old
        // identity's record. Its address and its `seq` are not this node's.
        let previous_key = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let last = build_local_enr(&params_of(previous_key, VOTED)).expect("ENR builds");
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);

        assert_eq!(carried_over(&last, &signer), CarriedOver::default());
    }

    #[test]
    fn a_record_under_this_key_with_a_bad_signature_carries_nothing_over() {
        // This node's own key, but a `seq` its signature does not cover, as a
        // row corrupted or edited at rest would read. Neither its address nor
        // its `seq` is something this node signed.
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let mut last = build_local_enr(&params_of(signer, VOTED)).expect("ENR builds");
        last.seq += 1;

        let key = signer.public_key(secp256k1::SECP256K1).serialize();
        assert!(record_is_keyed_by(&last, &key), "the key check passes");
        assert!(!last.verify_signature(), "the signature check does not");
        assert_eq!(carried_over(&last, &signer), CarriedOver::default());
    }

    #[test]
    fn a_last_record_at_the_top_of_the_seq_range_is_refused() {
        // Every edit re-signs at `seq + 1`, and ethrex refuses one past
        // `u64::MAX`, so a record at the top could never be edited again. The
        // highest start is a million below that, which only a record one below
        // it leaves room for.
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let params = params_of(signer, VOTED);

        let record =
            build_local_enr_after(&params, Some(MAX_STARTING_SEQ - 1)).expect("room for one");
        assert_eq!(record.seq, MAX_STARTING_SEQ);
        assert_eq!(MAX_STARTING_SEQ, u64::MAX - 1_000_000);

        for previous in [MAX_STARTING_SEQ, MAX_STARTING_SEQ + 1, u64::MAX] {
            let refused = build_local_enr_after(&params, Some(previous));
            assert!(
                matches!(
                    refused,
                    Err(DiscoveryError::EnrSeqExhausted { previous: reported })
                        if reported == previous
                ),
                "a last record at seq {previous} must be refused, got {refused:?}"
            );
        }
    }

    #[test]
    fn a_record_starts_above_the_last_one_whatever_the_clock_says() {
        // The last run served under a clock a day ahead of this one. The
        // clock alone would put the new record behind it, and peers would keep
        // the old one.
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let ahead_of_the_clock = unix_now_ms() + 24 * 60 * 60 * 1_000;

        let record =
            build_local_enr_after(&params_of(signer, VOTED), Some(ahead_of_the_clock)).unwrap();

        assert_eq!(record.seq, ahead_of_the_clock + 1);
        assert!(record.verify_signature());
    }

    /// A restart must not serve a `seq` below what the previous run reached:
    /// peers would keep their cached copy, stale `eth2` included. A record
    /// that started at a fixed `seq` went back there on every boot.
    #[test]
    fn the_record_starts_at_the_clock_not_at_a_fixed_seq() {
        let before = unix_now_ms();
        let first = build();
        let second = build();

        // At least the clock when it was built, which a run's edits, one `seq`
        // each, do not reach: that is what puts the next start's record ahead.
        assert!(
            first.seq >= before,
            "seq {} is behind the clock, {before}",
            first.seq
        );
        // And a later start is not behind an earlier one.
        assert!(second.seq >= first.seq);
        assert!(first.verify_signature());
    }

    #[test]
    fn node_id_from_secret_key_matches_the_discovery_servers_own_computation() {
        // If this function ever computed a different id than `local_node`'s
        // `Node::node_id()`, a node would custody one set of columns while
        // every peer, reading the ENR `local_node` feeds the discovery
        // server, computed a different set for it. Nothing else would catch
        // that: the columns would simply go unserved.
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let params = LocalEnrParams {
            signer,
            ip: IpAddr::from(Ipv4Addr::LOCALHOST),
            discovery_port: 9010,
            p2p_port: 9001,
            subscription_subnets: HashSet::new(),
            attestation_committee_count: 64,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: None,
            syncnets: false,
        };
        let expected = params.local_node().node_id().0;
        assert_eq!(
            node_id_from_secret_key(&signer.secret_bytes()).expect("a valid key"),
            expected
        );
    }

    #[test]
    fn a_record_is_matched_to_its_node_by_key_alone() {
        // How the dial loop finds the record of a node discovery offers it: by
        // the key in the `Node` discovery hands back, compared as bytes.
        let record = build();
        let node = Node::from_enr(&record).expect("a node");
        let key = compressed_public_key(&node).expect("a valid key");

        assert!(record_is_keyed_by(&record, &key));
        assert!(!record_is_keyed_by(&build(), &key), "another node's record");
    }

    #[test]
    fn node_id_from_peer_id_agrees_with_the_key_it_was_built_from() {
        // The two derivations have to land on the same id: this node computes
        // its own custody from the secret key, and computes a *peer's* from
        // the PeerId that key produces. A divergence would mean asking peers
        // for the columns they are not the ones custodying, silently, with
        // every request simply coming back empty.
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let keypair = libp2p::identity::secp256k1::SecretKey::try_from_bytes(
            &mut signer.secret_bytes().clone(),
        )
        .map(libp2p::identity::secp256k1::Keypair::from)
        .expect("a valid key");
        let peer_id = libp2p::identity::Keypair::from(keypair)
            .public()
            .to_peer_id();

        assert_eq!(
            node_id_from_peer_id(&peer_id),
            Some(node_id_from_secret_key(&signer.secret_bytes()).expect("a valid key"))
        );
    }

    #[test]
    fn node_id_from_peer_id_declines_a_key_it_cannot_read() {
        // An ed25519 identity is not a secp256k1 one, so no node id can be
        // computed for it. This must stay a `None` rather than a wrong answer:
        // the caller treats unknown custody as "ask someone else", which is
        // safe, where a fabricated id would send requests nobody can answer.
        let peer_id = libp2p::identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id();

        assert_eq!(node_id_from_peer_id(&peer_id), None);
    }

    #[test]
    fn the_published_fork_id_is_the_one_supplied() {
        // Lean's is a compile-time constant, but the beacon wire computes its
        // digest from the fork schedule at startup, so the ENR builder must not
        // reach for EnrForkId::local() behind the caller's back.
        let supplied = EnrForkId {
            fork_digest: [0x8c, 0x9f, 0x62, 0xfe],
            next_fork_version: [0x06, 0x00, 0x00, 0x00],
            next_fork_epoch: FAR_FUTURE_EPOCH,
        };
        let record = build_local_enr(&LocalEnrParams {
            signer: secp256k1::SecretKey::new(&mut rand::rngs::OsRng),
            ip: IpAddr::from(Ipv4Addr::LOCALHOST),
            discovery_port: 9010,
            p2p_port: 9001,
            subscription_subnets: HashSet::new(),
            attestation_committee_count: 64,
            fork_id: supplied,
            next_fork_digest: None,
            custody_group_count: None,
            syncnets: false,
        })
        .expect("ENR builds");

        let raw = record
            .pairs()
            .extra(ETH2_ENR_KEY)
            .expect("eth2 entry present");
        assert_eq!(EnrForkId::from_ssz_bytes(&raw).unwrap(), supplied);
    }

    #[test]
    fn the_custody_group_count_is_published_only_when_asked_for() {
        // Lean has no data-availability domain, so publishing a cgc there would
        // advertise a claim with no meaning behind it.
        let record = build();
        assert_eq!(record.pairs().extra(CGC_ENR_KEY), None);

        let with_cgc = build_local_enr(&LocalEnrParams {
            signer: secp256k1::SecretKey::new(&mut rand::rngs::OsRng),
            ip: IpAddr::from(Ipv4Addr::LOCALHOST),
            discovery_port: 9010,
            p2p_port: 9001,
            subscription_subnets: HashSet::new(),
            attestation_committee_count: 64,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: Some(4),
            syncnets: true,
        })
        .expect("ENR builds");
        assert_eq!(with_cgc.pairs().extra_int::<u64>(CGC_ENR_KEY), Some(4));
    }

    #[test]
    fn a_beacon_record_starts_with_an_all_zero_syncnets_and_a_lean_one_has_none() {
        // Sync committees are altair's; lean has none to advertise.
        assert_eq!(build().pairs().extra(SYNCNETS_ENR_KEY), None);

        let beacon = build_local_enr(&LocalEnrParams {
            signer: secp256k1::SecretKey::new(&mut rand::rngs::OsRng),
            ip: IpAddr::from(Ipv4Addr::LOCALHOST),
            discovery_port: 9010,
            p2p_port: 9001,
            subscription_subnets: HashSet::new(),
            attestation_committee_count: 64,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: Some(4),
            syncnets: true,
        })
        .expect("ENR builds");
        // SYNC_COMMITTEE_SUBNET_COUNT is 4: one byte, no bit set, the bytes
        // MetaData's empty `syncnets` encodes to.
        let syncnets = beacon.pairs().extra(SYNCNETS_ENR_KEY).expect("syncnets");
        assert_eq!(syncnets.as_ref(), [0u8]);
        assert_eq!(syncnets.as_ref(), SyncnetsBits::default().to_ssz());
    }

    #[test]
    fn a_sixty_four_wide_attnets_is_eight_bytes_of_zeroes() {
        // What a node subscribing to no attestation subnet actually serves.
        // Publishing a shorter bitfield would be a different claim: readers
        // treat bits past the end as unset, but the beacon spec's attnets is a
        // fixed-width Bitvector and a short one is malformed to a strict reader.
        let record = build_local_enr(&LocalEnrParams {
            signer: secp256k1::SecretKey::new(&mut rand::rngs::OsRng),
            ip: IpAddr::from(Ipv4Addr::LOCALHOST),
            discovery_port: 9010,
            p2p_port: 9001,
            subscription_subnets: HashSet::new(),
            attestation_committee_count: 64,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: Some(4),
            syncnets: true,
        })
        .expect("ENR builds");
        assert_eq!(
            record.pairs().extra(ATTNETS_ENR_KEY).as_deref(),
            Some(&[0u8; 8][..])
        );
    }

    /// A PQ node's record (`p2p-interface.md`, PQ): `attnets` keeps its
    /// `ATTESTATION_SUBNET_COUNT` bits with bit 0 alone set, the one subnet
    /// PQ has, and there is no `syncnets` entry, since PQ has no sync
    /// committees.
    #[test]
    fn a_pq_record_sets_attnets_bit_zero_and_carries_no_syncnets() {
        let config = ethlambda_types::beacon::config::Config::mainnet();
        let subnets = crate::beacon::topics::attestation_subnets_at(
            ethlambda_types::beacon::fork::ForkName::Pq,
            &[5, 41],
            &config,
        );
        let record = build_local_enr(&LocalEnrParams {
            signer: secp256k1::SecretKey::new(&mut rand::rngs::OsRng),
            ip: IpAddr::from(Ipv4Addr::LOCALHOST),
            discovery_port: 9010,
            p2p_port: 9001,
            subscription_subnets: subnets.into_iter().collect(),
            attestation_committee_count: crate::beacon::constants::ATTESTATION_SUBNET_COUNT,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: Some(4),
            syncnets: false,
        })
        .expect("ENR builds");
        let mut expected = [0u8; 8];
        expected[0] = 1;
        assert_eq!(
            record.pairs().extra(ATTNETS_ENR_KEY).as_deref(),
            Some(&expected[..])
        );
        assert_eq!(record.pairs().extra(b"syncnets"), None);
    }

    #[test]
    fn attnets_sets_exactly_the_subscribed_bits() {
        let subnets = HashSet::from([0u64, 3, 9]);
        let bits = encode_attnets(&subnets, 16);

        assert_eq!(bits.len(), 2, "16 subnets need ceil(16/8) = 2 bytes");
        assert_eq!(subnets_from_attnets(&bits, 16), vec![0, 3, 9]);
    }

    #[test]
    fn attnets_rounds_the_byte_length_up() {
        let bits = encode_attnets(&HashSet::from([0u64]), 1);
        assert_eq!(bits.len(), 1);
        assert_eq!(subnets_from_attnets(&bits, 1), vec![0]);
    }

    #[test]
    fn attnets_ignores_out_of_range_subnets() {
        // A misconfigured subnet id must not panic or corrupt neighbouring bits.
        let bits = encode_attnets(&HashSet::from([0u64, 99]), 8);
        assert_eq!(bits, vec![0b0000_0001]);
    }

    #[test]
    fn attnets_reads_past_the_end_as_unset() {
        // A peer advertising a shorter bitfield than our committee count is not
        // an error; the missing subnets simply read as unsubscribed.
        let bits = encode_attnets(&HashSet::from([0u64]), 8);
        assert_eq!(subnets_from_attnets(&bits, 64), vec![0]);
    }

    #[test]
    fn attnets_ignores_bits_beyond_our_committee() {
        // The hostile case: a peer padding its bitfield cannot manufacture
        // subnets we have no committee for.
        let bits = encode_attnets(&HashSet::from([2u64, 8, 40]), 64);
        assert_eq!(subnets_from_attnets(&bits, 8), vec![2]);
    }

    #[test]
    fn local_enr_advertises_udp_quic_and_tcp() {
        // Inverts what this test used to pin: ethlambda now binds a TCP
        // transport alongside QUIC (see `build_swarm`), so the ENR must
        // advertise all three ports rather than omitting `tcp`.
        let record = build();
        let pairs = record.pairs();
        assert_eq!(pairs.udp_port, Some(9010));
        assert_eq!(
            pairs.tcp_port,
            Some(9001),
            "ethlambda now has a TCP listener and must advertise it"
        );
        assert_eq!(read_quic_port(&record), Some(9001));
    }

    /// The advertised ports come from configuration, not from the bound
    /// listeners, so a `--gossipsub-port 0` reaches the writer as a literal `0`
    /// that names neither of the two real OS-assigned ports. Every reader treats
    /// `0` as absent, so the writer must not emit it: the alternative is a
    /// record that satisfies lighthouse's `tcp4().is_some()` predicate while our
    /// own `admit` rejects it as `NoDialableTransport`.
    #[test]
    fn local_enr_omits_a_zero_quic_and_tcp_port() {
        let record = build_local_enr(&LocalEnrParams {
            signer: secp256k1::SecretKey::new(&mut rand::rngs::OsRng),
            ip: IpAddr::from(Ipv4Addr::LOCALHOST),
            discovery_port: 9010,
            p2p_port: 0,
            subscription_subnets: HashSet::from([1u64]),
            attestation_committee_count: 8,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: None,
            syncnets: false,
        })
        .expect("ENR builds");

        assert_eq!(
            record.pairs().tcp_port,
            None,
            "a tcp: 0 must not be emitted"
        );
        assert!(
            record.pairs().extra(QUIC_ENR_KEY).is_none(),
            "a quic: 0 must not be emitted"
        );
        // The discovery port is unaffected: `spawn_discovery` binds first and
        // passes the real bound port, so a 0 never reaches here.
        assert_eq!(record.pairs().udp_port, Some(9010));
    }

    #[test]
    fn read_tcp_port_treats_zero_as_absent() {
        // Same answer `read_quic_port` gives for `quic: 0`, so the two dial
        // paths and the ENR writer cannot disagree about what `0` means.
        let mut pairs = NodeRecordPairs::default();
        assert_eq!(read_tcp_port(&pairs), None, "absent");
        pairs.tcp_port = Some(0);
        assert_eq!(read_tcp_port(&pairs), None, "explicit zero");
        pairs.tcp_port = Some(9001);
        assert_eq!(read_tcp_port(&pairs), Some(9001));
    }

    /// The peer id the swarm runs under with `signer` as its node key, derived
    /// the way `build_swarm` derives it.
    fn swarm_peer_id(signer: &secp256k1::SecretKey) -> PeerId {
        let secret = libp2p::identity::secp256k1::SecretKey::try_from_bytes(signer.secret_bytes())
            .expect("a valid key");
        let keypair = libp2p::identity::secp256k1::Keypair::from(secret);
        libp2p::identity::Keypair::from(keypair)
            .public()
            .to_peer_id()
    }

    fn record_at(signer: secp256k1::SecretKey, ip: IpAddr) -> NodeRecord {
        build_local_enr(&LocalEnrParams {
            signer,
            ip,
            discovery_port: 9000,
            p2p_port: 9001,
            subscription_subnets: HashSet::new(),
            attestation_committee_count: 64,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: None,
            syncnets: false,
        })
        .expect("ENR builds")
    }

    #[test]
    fn the_advertised_addresses_are_the_ones_a_peer_dials() {
        // The strings `/eth/v1/node/identity` reported when it built them from
        // `--discovery.advertise-ip`, QUIC first as this node dials.
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let peer_id = swarm_peer_id(&signer);
        let record = record_at(signer, "203.0.113.7".parse().unwrap());

        let advertised = advertised_record(&record);

        assert_eq!(advertised.enr, record.enr_url().unwrap());
        assert_eq!(
            advertised.p2p_addresses,
            vec![
                format!("/ip4/203.0.113.7/udp/9001/quic-v1/p2p/{peer_id}"),
                format!("/ip4/203.0.113.7/tcp/9001/p2p/{peer_id}"),
            ]
        );
        assert_eq!(
            advertised.discovery_addresses,
            vec![format!("/ip4/203.0.113.7/udp/9000/p2p/{peer_id}")]
        );
    }

    #[test]
    fn an_ipv6_record_advertises_ipv6_addresses() {
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let peer_id = swarm_peer_id(&signer);
        let record = record_at(signer, "2001:db8::7".parse().unwrap());

        let advertised = advertised_record(&record);

        assert_eq!(
            advertised.p2p_addresses,
            vec![
                format!("/ip6/2001:db8::7/udp/9001/quic-v1/p2p/{peer_id}"),
                format!("/ip6/2001:db8::7/tcp/9001/p2p/{peer_id}"),
            ]
        );
        assert_eq!(
            advertised.discovery_addresses,
            vec![format!("/ip6/2001:db8::7/udp/9000/p2p/{peer_id}")]
        );
    }

    /// An IPv6 record names its address under `ip6`, its discv5 and TCP ports
    /// under the shared `udp` and `tcp`, and its QUIC port under `quic6`, on
    /// the wire as in memory. It carries none of `ip`, `quic`, `udp6` or
    /// `tcp6`.
    #[test]
    fn an_ipv6_record_shares_udp_and_tcp_and_names_quic6() {
        let ip: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let mut params = params_of(signer, Ipv4Addr::LOCALHOST);
        params.ip = ip.into();

        let built = build_local_enr(&params).expect("ENR builds");
        let record = NodeRecord::decode(&built.encode_to_vec()).expect("decodes");
        assert!(record.verify_signature());
        let pairs = record.pairs();
        assert_eq!((pairs.ip, pairs.ip6), (None, Some(ip)));
        assert_eq!((pairs.udp_port, pairs.tcp_port), (Some(9010), Some(9001)));
        assert_eq!(pairs.extra_int::<u16>(QUIC6_ENR_KEY), Some(9001));
        for key in [QUIC_ENR_KEY, UDP6_ENR_KEY, TCP6_ENR_KEY] {
            assert_eq!(pairs.extra(key), None);
        }

        // As on IPv4, a port that names no listener is left out.
        params.p2p_port = 0;
        let portless = build_local_enr(&params).expect("ENR builds");
        let pairs = portless.pairs();
        assert_eq!((pairs.udp_port, pairs.tcp_port), (Some(9010), None));
        for key in [QUIC_ENR_KEY, QUIC6_ENR_KEY, UDP6_ENR_KEY, TCP6_ENR_KEY] {
            assert_eq!(pairs.extra(key), None);
        }
    }

    /// The discovery server's contact table holds a record only as the `Node`
    /// `Node::from_enr` makes of it, so an IPv6 record has to give one at its
    /// own address and ports, or no node on this stack would ever learn of it
    /// over discv5.
    #[test]
    fn an_ipv6_record_reads_back_as_a_discovery_node() {
        let ip: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let mut params = params_of(signer, Ipv4Addr::LOCALHOST);
        params.ip = ip.into();

        let built = build_local_enr(&params).expect("ENR builds");
        let record = NodeRecord::decode(&built.encode_to_vec()).expect("decodes");
        assert!(record.verify_signature());
        let node = Node::from_enr(&record).expect("a node");
        assert_eq!(node.ip, IpAddr::from(ip));
        assert_eq!((node.udp_port, node.tcp_port), (9010, 9001));
        assert_eq!(node.public_key, params.local_node().public_key);
    }

    /// An IPv4 record names nothing for an IPv6 address.
    #[test]
    fn an_ipv4_record_has_no_ipv6_port_keys() {
        let record = build();
        assert_eq!(record.pairs().ip6, None);
        for key in [UDP6_ENR_KEY, TCP6_ENR_KEY, QUIC6_ENR_KEY] {
            assert_eq!(record.pairs().extra(key), None);
        }
    }

    /// A signed record with the address and port entries given: `tcp`, `udp`
    /// and `quic`, then their IPv6 counterparts, each left out when `None`.
    fn record_naming(
        ip: Option<Ipv4Addr>,
        ip6: Option<Ipv6Addr>,
        [tcp, udp, quic]: [Option<u16>; 3],
        [tcp6, udp6, quic6]: [Option<u16>; 3],
    ) -> NodeRecord {
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let mut pairs = NodeRecordPairs {
            ip,
            ip6,
            tcp_port: tcp,
            udp_port: udp,
            ..Default::default()
        };
        let extras = [
            (QUIC_ENR_KEY, quic),
            (TCP6_ENR_KEY, tcp6),
            (UDP6_ENR_KEY, udp6),
            (QUIC6_ENR_KEY, quic6),
        ];
        for (key, port) in extras {
            if let Some(port) = port {
                assert!(pairs.set_extra_int(key, port.into()));
            }
        }
        NodeRecord::from_pairs(1, &signer, pairs).expect("signs")
    }

    const V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);

    /// What [`EnrEndpoints`] reads: each address with its `tcp`, `udp` and
    /// `quic` ports.
    fn endpoints_of(record: &NodeRecord) -> Vec<(IpAddr, [Option<u16>; 3])> {
        EnrEndpoints::of(record)
            .iter()
            .map(|at| (at.ip, [at.tcp_port, at.udp_port, at.quic_port]))
            .collect()
    }

    #[test]
    fn each_address_is_read_with_its_own_ports() {
        let v4_ports = [Some(1), Some(2), Some(3)];
        let v6_ports = [Some(4), Some(5), Some(6)];
        let record = record_naming(Some(V4), Some(V6), v4_ports, v6_ports);
        assert_eq!(
            endpoints_of(&record),
            vec![(V4.into(), v4_ports), (V6.into(), v6_ports)]
        );

        // An address the record lacks has no endpoint, whatever its ports.
        let v4_only = record_naming(Some(V4), None, v4_ports, v6_ports);
        assert_eq!(endpoints_of(&v4_only), vec![(V4.into(), v4_ports)]);
        let v6_only = record_naming(None, Some(V6), v4_ports, v6_ports);
        assert_eq!(endpoints_of(&v6_only), vec![(V6.into(), v6_ports)]);
        assert!(endpoints_of(&record_naming(None, None, v4_ports, v6_ports)).is_empty());
    }

    #[test]
    fn an_ipv6_address_shares_tcp_and_udp_with_ipv4_but_never_quic() {
        let ports = [Some(1), Some(2), Some(3)];
        let shared = (V6.into(), [Some(1), Some(2), None]);

        let dual = record_naming(Some(V4), Some(V6), ports, [None; 3]);
        assert_eq!(endpoints_of(&dual), vec![(V4.into(), ports), shared]);
        let v6_only = record_naming(None, Some(V6), ports, [None; 3]);
        assert_eq!(endpoints_of(&v6_only), vec![shared]);

        // And the IPv4 address takes nothing from the IPv6 entries.
        let v6_ports = record_naming(Some(V4), Some(V6), [None; 3], ports);
        assert_eq!(
            endpoints_of(&v6_ports),
            vec![(V4.into(), [None; 3]), (V6.into(), ports)]
        );
    }

    /// A `0` names no listener in any of the six entries, and one in `tcp6` or
    /// `udp6` is what the record says of IPv6, not a missing entry that `tcp`
    /// or `udp` fills in.
    #[test]
    fn a_zero_port_is_absent_at_either_address() {
        let record = record_naming(
            Some(V4),
            Some(V6),
            [Some(0), Some(0), Some(0)],
            [Some(0), Some(0), Some(0)],
        );
        assert_eq!(
            endpoints_of(&record),
            vec![(V4.into(), [None; 3]), (V6.into(), [None; 3])]
        );

        let closed_on_v6 = record_naming(
            Some(V4),
            Some(V6),
            [Some(1), Some(2), None],
            [Some(0), Some(0), None],
        );
        assert_eq!(
            endpoints_of(&closed_on_v6),
            vec![
                (V4.into(), [Some(1), Some(2), None]),
                (V6.into(), [None; 3])
            ]
        );
    }

    /// What no reader takes for a port: 70000, past a port's range; 5 with a
    /// leading zero byte, which an RLP integer may not have; and a list.
    const UNREADABLE_PORTS: [&[u8]; 3] = [
        &[0x83, 0x01, 0x11, 0x70],
        &[0x82, 0x00, 0x05],
        &[0xc2, 0x01, 0x02],
    ];

    /// A `tcp6` or `udp6` the record carries is its answer for IPv6 even when
    /// no port can be read from it: the address is left without that port, and
    /// the `tcp` or `udp` beside it is not taken in its place.
    #[test]
    fn an_unreadable_ipv6_port_entry_is_not_filled_in_from_the_shared_one() {
        for raw in UNREADABLE_PORTS {
            for (key, position) in [(TCP6_ENR_KEY, 0), (UDP6_ENR_KEY, 1)] {
                let mut pairs = NodeRecordPairs {
                    ip6: Some(V6),
                    tcp_port: Some(1),
                    udp_port: Some(2),
                    ..Default::default()
                };
                pairs
                    .extra_fields
                    .push((key.to_vec().into(), raw.to_vec().into()));
                let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
                let record = NodeRecord::from_pairs(1, &signer, pairs).expect("signs");
                assert_eq!(record.pairs().extra_int::<u16>(key), None, "unreadable");

                let mut ports = [Some(1), Some(2), None];
                ports[position] = None;
                let what = format!("{} = {raw:02x?}", String::from_utf8_lossy(key));
                assert_eq!(endpoints_of(&record), vec![(V6.into(), ports)], "{what}");
            }
        }
    }

    #[test]
    fn a_record_with_two_addresses_advertises_both() {
        let v4_ports = [Some(1), Some(2), Some(3)];
        let v6_ports = [Some(4), Some(5), Some(6)];
        let record = record_naming(Some(V4), Some(V6), v4_ports, v6_ports);
        let key = read_public_key(record.pairs()).expect("signed with a key");
        let peer_id = PeerId::from_public_key(&key.into());

        let advertised = advertised_record(&record);
        assert_eq!(
            advertised.p2p_addresses,
            vec![
                format!("/ip4/{V4}/udp/3/quic-v1/p2p/{peer_id}"),
                format!("/ip4/{V4}/tcp/1/p2p/{peer_id}"),
                format!("/ip6/{V6}/udp/6/quic-v1/p2p/{peer_id}"),
                format!("/ip6/{V6}/tcp/4/p2p/{peer_id}"),
            ]
        );
        assert_eq!(
            advertised.discovery_addresses,
            vec![
                format!("/ip4/{V4}/udp/2/p2p/{peer_id}"),
                format!("/ip6/{V6}/udp/5/p2p/{peer_id}"),
            ]
        );

        // An unspecified address names no host, and does not hide the other.
        let unresolved = Some(Ipv4Addr::UNSPECIFIED);
        let v6_resolved = record_naming(unresolved, Some(V6), v4_ports, v6_ports);
        let advertised = advertised_record(&v6_resolved);
        assert_eq!(advertised.p2p_addresses.len(), 2);
        assert_eq!(advertised.discovery_addresses.len(), 1);
        assert!(advertised.p2p_addresses[0].starts_with("/ip6/"));
    }

    #[test]
    fn the_advertised_addresses_follow_the_records_ip() {
        // Without `--discovery.advertise-ip` the record starts at `0.0.0.0`,
        // which names no host: no address, though the record itself is still
        // reported. IP voting then re-signs it with the external address, and
        // the addresses, built from the record on each read, carry that one.
        let signer = secp256k1::SecretKey::new(&mut rand::rngs::OsRng);
        let peer_id = swarm_peer_id(&signer);
        let mut record = record_at(signer, IpAddr::from(Ipv4Addr::UNSPECIFIED));

        let unresolved = advertised_record(&record);
        assert!(unresolved.enr.starts_with("enr:"));
        assert!(unresolved.p2p_addresses.is_empty());
        assert!(unresolved.discovery_addresses.is_empty());

        record
            .edit(&signer, |pairs| {
                pairs.ip = Some(Ipv4Addr::new(198, 51, 100, 4))
            })
            .unwrap();
        let resolved = advertised_record(&record);
        assert_eq!(
            resolved.discovery_addresses,
            vec![format!("/ip4/198.51.100.4/udp/9000/p2p/{peer_id}")]
        );
        assert_eq!(resolved.p2p_addresses.len(), 2);
    }

    #[test]
    fn local_enr_carries_the_fork_id() {
        let record = build();
        let raw = record.pairs().extra(ETH2_ENR_KEY).expect("eth2 entry");
        assert_eq!(EnrForkId::from_ssz_bytes(&raw).unwrap(), EnrForkId::local());
    }

    #[test]
    fn local_enr_carries_the_subscribed_subnets() {
        let record = build();
        let raw = record
            .pairs()
            .extra(ATTNETS_ENR_KEY)
            .expect("attnets entry");
        assert_eq!(subnets_from_attnets(&raw, 8), vec![1, 4]);
    }

    #[test]
    fn local_enr_is_signed_and_survives_a_round_trip() {
        let record = build();
        assert!(record.verify_signature());

        let url = record.enr_url().unwrap();
        assert!(url.starts_with("enr:"));

        let decoded = NodeRecord::decode(&ethrex_common::base64::decode(
            url.strip_prefix("enr:").unwrap().as_bytes(),
        ))
        .unwrap();
        assert_eq!(decoded, record);
        assert_eq!(read_quic_port(&decoded), Some(9001));
    }

    #[test]
    fn local_enr_is_a_valid_discv5_node() {
        // ethrex's discovery stack turns records into Nodes; if that fails the
        // record can never be seeded or gossiped.
        let record = build();
        let node = Node::from_enr(&record).expect("Node::from_enr accepts our ENR");
        assert_eq!(node.udp_port, 9010);
    }

    /// The discovery server's local node and the record must agree on the
    /// address family: IP voting skips a winner of the other family, so a
    /// mapped address left as IPv6 in the node could never be replaced.
    #[test]
    fn a_mapped_ipv4_address_is_the_ipv4_one_in_the_node_and_the_record() {
        let params = LocalEnrParams {
            signer: secp256k1::SecretKey::new(&mut rand::rngs::OsRng),
            ip: "::ffff:0.0.0.0".parse().unwrap(),
            discovery_port: 9010,
            p2p_port: 9001,
            subscription_subnets: HashSet::new(),
            attestation_committee_count: 64,
            fork_id: EnrForkId::local(),
            next_fork_digest: None,
            custody_group_count: None,
            syncnets: false,
        };

        assert_eq!(params.local_node().ip, IpAddr::from(Ipv4Addr::UNSPECIFIED));
        let record = build_local_enr(&params).expect("ENR builds");
        assert_eq!(record.pairs().ip, Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(record.pairs().ip6, None);
    }
}
