//! The beacon-specific halves of what `P2PServer` does.
//!
//! One thing now: it builds this node's own `Status` and `MetaData` bodies and
//! opens the handshake with them. Neither answering a request nor decoding
//! gossip is here; those are `crate::req_resp::handlers` and
//! `crate::gossipsub::handler`, one dispatch each for both chains, which call
//! [`build_status`] and [`build_metadata`] for the bodies they cannot construct
//! themselves.

use std::time::{Duration, Instant};

use ethlambda_network_api::AdvertisedMetaData;
use ethlambda_storage::Store;
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::primitives::Root;
use libp2p::PeerId;
use libssz::SszEncode;
use tracing::debug;

use super::messages::{
    AttnetsBits, BeaconMetaData, BeaconStatus, MetaDataV1, MetaDataV2, MetaDataV3, MetaDataV4,
    StatusV1, StatusV2, SyncnetsBits,
};
use super::{BeaconWire, protocols};
use crate::P2PServer;
use crate::ReqRespProtocol;
use crate::req_resp::Request;

/// The `Status` this node advertises, in the version the stream asked for.
///
/// Derived from `store`: `head_root`/`head_slot` come from
/// [`Store::beacon_head`], `finalized_root`/`finalized_epoch` from
/// [`Store::beacon_finalized_checkpoint`], and (on v2) `earliest_available_slot`
/// from [`Store::latest_finalized`]'s own slot rather than
/// `finalized_epoch * SLOTS_PER_EPOCH`: this node anchors at a checkpoint and
/// keeps only the unfinalized window above it, so the epoch's first slot is
/// not necessarily a slot it holds, while the anchor checkpoint written by
/// [`Store::init_beacon`] and only ever advanced forward by finality is
/// exactly the oldest block this directory can still produce. Naming that
/// slot is what tells a peer not to ask this node for anything older; naming
/// zero would claim genesis is in reach.
///
/// [`Store::beacon_head`] answers `None` in one window: between
/// [`Store::init_beacon`] seeding `KEY_HEAD` with the anchor root and the
/// beacon fork choice's own `get_forkchoice_store` inserting the block that
/// root names. There is no chain to derive anything from yet in that window,
/// so every field but the fork digest falls back to zero, which stays honest
/// for it: lighthouse's relevance check explicitly exempts a zero
/// `finalized_root` from its finalized-root comparison, reading it as "this
/// peer is syncing" rather than as a conflicting chain, so a zero Status keeps
/// the connection instead of earning an `IrrelevantPeer` disconnect.
///
/// `version` is the stream's, not ours to choose: a v1 body written on a v2
/// stream is eight bytes short and the codec refuses it, which killed the
/// connection outright. Answering a request means answering in its own version.
pub fn build_status(store: &Store, wire: &BeaconWire, version: StatusVersion) -> BeaconStatus {
    status_in_version(&build_status_v2(store, wire), version)
}

/// [`build_status`] in v2, the version that carries every field, for a caller
/// that sends one `Status` in several versions (the periodic refresh) and so
/// should read the head, a whole-block decode, once.
pub fn build_status_v2(store: &Store, wire: &BeaconWire) -> StatusV2 {
    status_at_head(store, wire, store.beacon_head())
}

/// The first slot from which this node holds every column it custodies: the
/// later of where its chain begins and where its custody set became complete
/// (see [`BeaconWire::custody_since_slot`]). What `Status` v2 advertises, and
/// the floor `DataColumnSidecarsByRange` refuses below, so the two agree.
pub fn earliest_available_slot(store: &Store, wire: &BeaconWire) -> u64 {
    store.anchor_slot().max(wire.custody_since_slot)
}

/// [`build_status_v2`] off a head already read through
/// [`Store::beacon_head`]: `None` gives the all-zero `Status` of a store with
/// no head block yet.
pub fn status_at_head(store: &Store, wire: &BeaconWire, head: Option<(u64, Root)>) -> StatusV2 {
    let (finalized_root, finalized_epoch, head_root, head_slot, earliest_available_slot) =
        match head {
            Some((head_slot, head_root)) => {
                let finalized = store.beacon_finalized_checkpoint();
                // Where this directory's chain begins, not where it has
                // finalized to: the two coincide only until the first
                // finalization, after which the finalized slot climbs away
                // from the anchor and would understate, by a growing margin,
                // the range this node can still serve.
                //
                // And no earlier than its custody set is complete: a node
                // started with more custody groups than its directory held
                // has the new groups' columns only from then on, and nothing
                // backfills the older ones.
                let earliest_available_slot = earliest_available_slot(store, wire);
                (
                    finalized.root,
                    finalized.epoch,
                    head_root,
                    head_slot,
                    earliest_available_slot,
                )
            }
            None => (Root::ZERO, 0, Root::ZERO, 0, 0),
        };

    StatusV2 {
        fork_digest: wire.fork_digest,
        finalized_root,
        finalized_epoch,
        head_root,
        head_slot,
        earliest_available_slot,
    }
}

/// `status` in `version`: v1 is v2 without `earliest_available_slot`.
pub fn status_in_version(status: &StatusV2, version: StatusVersion) -> BeaconStatus {
    match version {
        StatusVersion::V1 => BeaconStatus::V1(StatusV1 {
            fork_digest: status.fork_digest,
            finalized_root: status.finalized_root,
            finalized_epoch: status.finalized_epoch,
            head_root: status.head_root,
            head_slot: status.head_slot,
        }),
        StatusVersion::V2 => BeaconStatus::V2(status.clone()),
    }
}

/// Which `Status` version a stream negotiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusVersion {
    V1,
    V2,
}

impl StatusVersion {
    /// The version to answer a request in: the one it arrived in.
    pub fn of(status: &BeaconStatus) -> Self {
        match status {
            BeaconStatus::V1(_) => Self::V1,
            BeaconStatus::V2(_) => Self::V2,
        }
    }
}

/// The `MetaData` this node advertises, in the version the protocol asked for.
///
/// `attnets` names the backbone subnets this node actually subscribed to (see
/// [`BeaconWire::attestation_subnets`]), so what it claims to serve and what it
/// listens on are one set. It used to be all-zero, which was honest while this
/// node held no subscription; claiming subnets it does not serve would earn
/// peer-score penalties for silence on them, and claiming none while serving
/// two loses the peers looking for exactly that.
///
/// `syncnets` names the sync committee subnets joined on a validator client's
/// request (see [`BeaconWire::sync_committee_subnets`]), so it is all-zero
/// until one asks.
///
/// `custody_group_count` is [`BeaconWire::custody_group_count`]: the count the
/// ENR's `cgc` carries, unless validator custody has raised it since startup.
/// It used to be `CUSTODY_REQUIREMENT` whatever `--custody-group-count` said,
/// so a node started with a higher count told peers two different numbers.
/// It never overstates what the node holds: `sampling_size` makes what it
/// stores and serves (`BeaconWire::custody_columns`) cover at least the
/// advertised count, and at least `SAMPLES_PER_SLOT` groups.
pub fn build_metadata(wire: &BeaconWire, protocol: &str) -> Option<BeaconMetaData> {
    let seq_number = wire.metadata_seq_number;
    let attnets = attnets(wire);
    let syncnets = syncnets(wire);
    match protocol {
        protocols::METADATA_V1 => Some(BeaconMetaData::V1(MetaDataV1 {
            seq_number,
            attnets,
        })),
        protocols::METADATA_V2 => Some(BeaconMetaData::V2(MetaDataV2 {
            seq_number,
            attnets,
            syncnets,
        })),
        protocols::METADATA_V3 => Some(BeaconMetaData::V3(MetaDataV3 {
            seq_number,
            attnets,
            syncnets,
            custody_group_count: wire.custody_group_count,
        })),
        protocols::METADATA_V4 => Some(BeaconMetaData::V4(MetaDataV4 {
            seq_number,
            attnets,
            custody_group_count: wire.custody_group_count,
        })),
        _ => None,
    }
}

/// The fields of [`build_metadata`]'s answer that the Beacon API's
/// `/eth/v1/node/identity` reports, computed the same way so the two agree.
pub(crate) fn advertised_metadata(wire: &BeaconWire) -> AdvertisedMetaData {
    AdvertisedMetaData {
        seq_number: wire.metadata_seq_number,
        attnets: attnets(wire).to_ssz(),
        syncnets: syncnets(wire).to_ssz(),
        custody_group_count: wire.custody_group_count,
    }
}

/// The `attnets` bitfield for this node's backbone subscription.
///
/// A subnet id past the bitfield's width is dropped rather than wrapped: the
/// width is `ATTESTATION_SUBNET_COUNT`, a compile-time constant because
/// `AttnetsBits` is an SSZ bitvector, while the subnet ids come from
/// `Config::attestation_subnet_count`. A configuration that widened the count
/// past the compiled width would otherwise set the wrong bit, which is a worse
/// answer than setting none.
fn attnets(wire: &BeaconWire) -> AttnetsBits {
    let mut attnets = AttnetsBits::default();
    // Under a PQ digest, its own backbone: only those bits may be set
    // (`pq/p2p-interface.md`).
    let backbone = super::topics::backbone_subnets(
        wire.fork,
        &wire.attestation_subnets,
        &wire.attestation_subnets_pq,
    );
    for &subnet_id in backbone {
        let _ = attnets.set(subnet_id as usize, true);
    }
    attnets
}

/// The `syncnets` bitfield for the sync committee subnets currently joined.
/// An id past the bitfield's width is dropped, as in [`attnets`].
///
/// Under a PQ digest it is all zeros: PQ removes sync committees, so the node
/// serves no sync committee subnet (`pq/p2p-interface.md`).
fn syncnets(wire: &BeaconWire) -> SyncnetsBits {
    let mut syncnets = SyncnetsBits::default();
    if wire.fork == ForkName::Pq {
        return syncnets;
    }
    for &subnet_id in wire.sync_committee_subnets.keys() {
        let _ = syncnets.set(subnet_id as usize, true);
    }
    syncnets
}

/// Open the handshake on a newly established connection.
///
/// `status/1` rather than `status/2`: every mainnet client still answers v1,
/// and the throwaway probe that proved this path completed its handshake on v1.
/// A peer that has dropped v1 refuses the stream with "the remote supports none
/// of the requested protocols", which is what [`retry_status_on_other_version`]
/// answers.
pub async fn send_status(server: &P2PServer, peer_id: PeerId, wire_status: BeaconStatus) {
    let protocol = match StatusVersion::of(&wire_status) {
        StatusVersion::V1 => ReqRespProtocol::BeaconStatusV1,
        StatusVersion::V2 => ReqRespProtocol::BeaconStatusV2,
    };
    server
        .swarm_handle
        .send_request(peer_id, Request::Status(wire_status), protocol)
        .await;
}

/// How long after this node last asked a peer for its `MetaData` a ping from
/// that peer may make it ask again.
///
/// The peer chooses the sequence number its pings carry, so without a floor
/// one that raises it on every ping would have this node open a `MetaData`
/// request for each. A peer that really changed its subnets is asked at its
/// first ping after the interval, and beacon clients ping on a timer.
pub(crate) const METADATA_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// How current this node's copy of a peer's `MetaData` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MetaDataAge {
    /// The `seq_number` of the peer's last answer, `None` until it gives one.
    pub(crate) seq_number: Option<u64>,
    /// When this node last asked.
    pub(crate) asked_at: Instant,
}

impl MetaDataAge {
    /// Whether a ping or pong naming `announced` as the peer's sequence
    /// number is a reason to ask for its `MetaData` again at `now`.
    ///
    /// For a peer that has answered, when it names a later `MetaData` than
    /// that answer: "the client MUST increment the `seq_number` whenever its
    /// metadata changes" is what makes the number worth reading.
    ///
    /// For a peer that has not answered, whatever the number: its one request
    /// at connection may have timed out or been refused under load, and until
    /// it answers the peer covers no subnet and its custody is unknown, for as
    /// long as it stays. A peer that does not speak `metadata/3` at all is
    /// asked again too, a refused stream every
    /// [`METADATA_REFRESH_INTERVAL`] at most.
    pub(crate) fn refresh_due(&self, announced: u64, now: Instant) -> bool {
        self.seq_number.is_none_or(|known| announced > known)
            && now.saturating_duration_since(self.asked_at) >= METADATA_REFRESH_INTERVAL
    }
}

/// Ask `peer_id` for its `MetaData`, to learn the subnets it is on and the
/// columns it custodies.
///
/// Version 3 specifically, because `custody_group_count` is a field this is
/// for and only v3 carries it, and version 4 under a PQ digest, which drops
/// `syncnets` (`pq/p2p-interface.md`). A peer that does not speak the version
/// asked for refuses the stream, which costs one failed request and leaves
/// its custody unknown — handled, and strictly better than the alternative of
/// never asking.
///
/// Sent right behind `Status` when a peer connects, and again when one of its
/// pings names a later `MetaData` than it last gave, or finds it has given
/// none ([`refresh_metadata_if_newer`]). The time is noted in
/// `P2PServer::peer_metadata` so the second cannot be made to follow the
/// first at whatever rate the peer likes.
pub async fn request_metadata(server: &mut P2PServer, peer_id: PeerId) {
    let asked_at = Instant::now();
    server
        .peer_metadata
        .entry(peer_id)
        .and_modify(|age| age.asked_at = asked_at)
        .or_insert(MetaDataAge {
            seq_number: None,
            asked_at,
        });
    let pq = server
        .wire
        .beacon()
        .is_some_and(|wire| wire.fork == ForkName::Pq);
    let (protocol, behaviour) = if pq {
        (protocols::METADATA_V4, ReqRespProtocol::BeaconMetadataV4)
    } else {
        (protocols::METADATA_V3, ReqRespProtocol::BeaconMetadataV3)
    };
    server
        .swarm_handle
        .send_request(peer_id, Request::MetaData(protocol), behaviour)
        .await;
}

/// Ask `peer` for its `MetaData` again when its ping or pong names a later
/// one than it last gave, or when it has given none yet, no sooner than
/// [`METADATA_REFRESH_INTERVAL`] after the last time it was asked. Returns
/// whether it was asked.
///
/// What a connected peer's answer said is what counts it towards a subnet's
/// coverage and names the columns it custodies, for as long as it stays. A
/// peer that leaves a subnet says so by raising its sequence number, which
/// reaches this node in its next ping. Read and ignored, three peers that
/// were on a subscribed subnet when they connected would go on covering it
/// after all three had left, and the subnet hunt would not look for others.
///
/// A peer that changes its subnets without raising the number is not caught
/// by this, or by anything else here.
pub(crate) async fn refresh_metadata_if_newer(
    server: &mut P2PServer,
    peer: PeerId,
    announced: u64,
) -> bool {
    // A ping can be handled after its peer's last connection closed, and the
    // entry the request would leave is only dropped when a peer goes.
    if !server.connected_peers.contains_key(&peer) {
        return false;
    }
    let due = server
        .peer_metadata
        .get(&peer)
        .is_some_and(|age| age.refresh_due(announced, Instant::now()));
    if due {
        debug!(%peer, announced, "Peer names a later MetaData; asking for it again");
        request_metadata(server, peer).await;
    }
    due
}

/// Note the `seq_number` of a `MetaData` answer from `peer`, which later
/// pings are read against. Only for a connected peer, as with what the answer
/// carries.
pub(crate) fn record_metadata_seq(server: &mut P2PServer, peer: PeerId, seq_number: u64) {
    if !server.connected_peers.contains_key(&peer) {
        return;
    }
    server
        .peer_metadata
        .entry(peer)
        .and_modify(|age| age.seq_number = Some(seq_number))
        .or_insert(MetaDataAge {
            seq_number: Some(seq_number),
            asked_at: Instant::now(),
        });
}

/// Re-open a refused `status/1` request on `status/2`.
///
/// A peer that supports neither version was never going to talk to us, and one
/// retry cannot loop: the caller retries only a refused `status/1`, and this
/// sends `status/2`. A refresh asks in the version the peer last answered in,
/// so a peer that has dropped v1 is asked in v2 from then on rather than
/// refused and retried every time.
///
/// Sends the cached `Status` (see `P2PServer::beacon_status_v2`).
pub async fn retry_status_on_other_version(server: &mut P2PServer, peer_id: PeerId) {
    let Some(status) = server.beacon_status_v2() else {
        return;
    };
    let status = status_in_version(&status, StatusVersion::V2);
    debug!(%peer_id, "Retrying the beacon handshake on status/2");
    send_status(server, peer_id, status).await;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::beacon::{constants, topics};
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::{SignedBeaconBlock, phase0};
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::preset::slots_per_epoch;
    use ethlambda_types::checkpoint::Checkpoint;

    fn wire() -> BeaconWire {
        BeaconWire {
            fork_digest: [0x8c, 0x9f, 0x62, 0xfe],
            fork: ForkName::Fulu,
            schedule: crate::beacon::fork_schedule::ForkSchedule::new(
                &Config::mainnet(),
                Root::ZERO,
            ),
            topics: topics::BeaconTopics::new([0x8c, 0x9f, 0x62, 0xfe], &[], &[]),
            window_topics: Vec::new(),
            config: Config::mainnet(),
            genesis_time: 1_606_824_023,
            genesis_validators_root: Root::ZERO,
            metadata_seq_number: 0,
            metadata: Default::default(),
            custody_columns: Vec::new(),
            custody_group_count: constants::CUSTODY_REQUIREMENT,
            custody_since_slot: 0,
            validator_custody: crate::beacon::validator_custody::ValidatorCustody::new(
                Default::default(),
                ethlambda_state_transition::beacon::das::sampling_size(
                    constants::CUSTODY_REQUIREMENT,
                ),
            ),
            attestation_subnets: Vec::new(),
            attestation_subnets_pq: Vec::new(),
            sync_committee_subnets: Default::default(),
        }
    }

    /// A beacon store past `Store::init_beacon` but before the beacon fork
    /// choice's `get_forkchoice_store` has inserted the anchor block: `KEY_HEAD`
    /// names a root no block row exists for, so `Store::beacon_head` answers
    /// `None`.
    fn store_with_no_head() -> Store {
        Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            1_606_824_023,
            Config::mainnet(),
            Root::ZERO,
            Checkpoint::default(),
            0,
        )
    }

    /// A beacon store anchored at a real, inserted block, so both
    /// `Store::beacon_head` and `Store::beacon_finalized_checkpoint` answer
    /// from it. Returns the store alongside the anchor's slot and root, which
    /// `init_beacon` also seeds as the finalized (and justified) checkpoint.
    fn anchored_store() -> (Store, u64, Root) {
        let anchor_slot = 2 * slots_per_epoch();
        let block = SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot: anchor_slot,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: phase0::BeaconBlockBody {
                    randao_reveal: Default::default(),
                    eth1_data: Default::default(),
                    graffiti: Root::ZERO,
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                },
            },
            signature: Default::default(),
        });
        let anchor_root = block.message_hash_tree_root();

        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            1_606_824_023,
            Config::mainnet(),
            anchor_root,
            Checkpoint {
                root: anchor_root,
                slot: anchor_slot,
            },
            anchor_slot,
        );
        store
            .insert_signed_block(anchor_root, block)
            .expect("insert anchor block");

        (store, anchor_slot, anchor_root)
    }

    #[test]
    fn a_store_with_no_head_advertises_the_digest_and_nothing_else() {
        // Zero roots are the honest answer for the window before this store has
        // a head row to read, and lighthouse exempts a zero finalized_root from
        // its relevance check, so this keeps the connection rather than earning
        // a disconnect.
        let store = store_with_no_head();
        let BeaconStatus::V1(status) = build_status(&store, &wire(), StatusVersion::V1) else {
            panic!("v1 was asked for");
        };
        assert_eq!(status.fork_digest, [0x8c, 0x9f, 0x62, 0xfe]);
        assert_eq!(status.finalized_root, Root::ZERO);
        assert_eq!(status.head_root, Root::ZERO);
        assert_eq!(status.finalized_epoch, 0);
        assert_eq!(status.head_slot, 0);
    }

    #[test]
    fn an_anchored_store_advertises_its_own_head_and_finalized_checkpoint() {
        let (store, anchor_slot, anchor_root) = anchored_store();

        let BeaconStatus::V2(status) = build_status(&store, &wire(), StatusVersion::V2) else {
            panic!("v2 was asked for");
        };
        assert_eq!(status.head_root, anchor_root);
        assert_eq!(status.head_slot, anchor_slot);
        // `init_beacon` seeds the finalized checkpoint with the anchor itself,
        // and nothing in this test advances finality past it.
        assert_eq!(status.finalized_root, anchor_root);
        assert_eq!(status.finalized_epoch, anchor_slot / slots_per_epoch());
        // The anchor's own slot: the oldest block this directory can serve,
        // not genesis.
        assert_eq!(status.earliest_available_slot, anchor_slot);
    }

    /// A v1 body on a v2 stream is eight bytes short, and the codec refuses to
    /// write it: answering every `Status` in v1 dropped the connection of every
    /// peer that opened the handshake on `status/2`.
    #[test]
    fn the_status_version_answered_is_the_one_that_was_asked_for() {
        let wire = wire();
        let store = store_with_no_head();

        assert!(matches!(
            build_status(&store, &wire, StatusVersion::V1),
            BeaconStatus::V1(_)
        ));
        assert!(matches!(
            build_status(&store, &wire, StatusVersion::V2),
            BeaconStatus::V2(_)
        ));

        let peer_asked_in = BeaconStatus::V2(StatusV2 {
            fork_digest: wire.fork_digest,
            finalized_root: Default::default(),
            finalized_epoch: 0,
            head_root: Default::default(),
            head_slot: 0,
            earliest_available_slot: 0,
        });
        assert_eq!(StatusVersion::of(&peer_asked_in), StatusVersion::V2);
    }

    #[test]
    fn metadata_matches_the_protocol_version_asked_for() {
        let wire = wire();
        assert!(matches!(
            build_metadata(&wire, protocols::METADATA_V1),
            Some(BeaconMetaData::V1(_))
        ));
        assert!(matches!(
            build_metadata(&wire, protocols::METADATA_V2),
            Some(BeaconMetaData::V2(_))
        ));
        let Some(BeaconMetaData::V3(v3)) = build_metadata(&wire, protocols::METADATA_V3) else {
            panic!("v3 requested");
        };
        assert_eq!(v3.custody_group_count, constants::CUSTODY_REQUIREMENT);
        assert!(build_metadata(&wire, protocols::PING_V1).is_none());
    }

    /// `MetaData` v3 carries the node's own count, the one its ENR's `cgc`
    /// carries, not `CUSTODY_REQUIREMENT` whatever the node runs with. The
    /// Beacon API's copy reports the same count.
    #[test]
    fn metadata_reports_the_custody_group_count_the_node_runs_with() {
        let mut wire = wire();
        wire.custody_group_count = 32;
        let Some(BeaconMetaData::V3(v3)) = build_metadata(&wire, protocols::METADATA_V3) else {
            panic!("v3 requested");
        };
        assert_eq!(v3.custody_group_count, 32);

        wire.publish_metadata();
        assert_eq!(wire.metadata.get().custody_group_count, 32);
    }

    /// The `seq_number` every way it is served: `MetaData`, a `Ping`'s answer
    /// and the Beacon API's copy.
    fn served_seq_numbers(wire: &BeaconWire) -> [u64; 3] {
        let Some(BeaconMetaData::V3(v3)) = build_metadata(wire, protocols::METADATA_V3) else {
            panic!("v3 requested");
        };
        [
            v3.seq_number,
            wire.metadata_seq_number,
            wire.metadata.get().seq_number,
        ]
    }

    /// A directory that recorded nothing (a first start, or the first after
    /// an upgrade from a build that recorded nothing) starts at 0, as the
    /// specification does, and records that before serving it.
    #[test]
    fn the_metadata_seq_number_starts_at_zero_with_nothing_recorded() {
        let store = store_with_no_head();
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), None);
        let mut wire = wire();

        wire.resume_metadata_seq_number(&store);

        assert_eq!(served_seq_numbers(&wire), [0; 3]);
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), Some(0));
    }

    /// A recorded number starts the node one past it, and that start is
    /// recorded in turn, so each restart serves a number above every one a
    /// peer may hold.
    #[test]
    fn the_metadata_seq_number_starts_above_the_recorded_one() {
        let store = store_with_no_head();
        store.set_p2p_metadata_seq_number(5).expect("writes");
        let mut first = wire();

        first.resume_metadata_seq_number(&store);

        assert_eq!(served_seq_numbers(&first), [6; 3]);
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), Some(6));

        let mut restarted = wire();
        restarted.resume_metadata_seq_number(&store);
        assert_eq!(served_seq_numbers(&restarted), [7; 3]);
    }

    /// Every bump is recorded as it is served, so a restart starts above the
    /// last one.
    #[test]
    fn a_bump_is_recorded_and_a_restart_starts_above_it() {
        let store = store_with_no_head();
        let mut first = wire();
        first.resume_metadata_seq_number(&store);

        first.bump_metadata_seq_number(&store);
        assert_eq!(served_seq_numbers(&first), [1; 3]);
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), Some(1));
        first.bump_metadata_seq_number(&store);
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), Some(2));

        let mut restarted = wire();
        restarted.resume_metadata_seq_number(&store);
        assert_eq!(served_seq_numbers(&restarted), [3; 3]);
    }

    /// The start is 0 with nothing recorded and one past the recorded number
    /// otherwise, and a recorded number at the top stays there rather than
    /// wrapping to zero.
    #[test]
    fn the_starting_metadata_seq_number_is_zero_or_above_the_record() {
        use crate::beacon::starting_metadata_seq_number;

        assert_eq!(starting_metadata_seq_number(None), 0);
        assert_eq!(starting_metadata_seq_number(Some(0)), 1);
        assert_eq!(starting_metadata_seq_number(Some(5_000)), 5_001);
        assert_eq!(starting_metadata_seq_number(Some(u64::MAX)), u64::MAX);
    }

    /// A custody set raised past what the directory held is complete only
    /// from the slot it took effect at, so `Status` names that slot rather
    /// than the anchor's; one that has been complete since before the anchor
    /// leaves the anchor's.
    #[test]
    fn earliest_available_slot_waits_for_the_custody_set() {
        let (store, anchor_slot, _) = anchored_store();
        let mut wire = wire();

        wire.custody_since_slot = anchor_slot + 100;
        let status = build_status_v2(&store, &wire);
        assert_eq!(status.earliest_available_slot, anchor_slot + 100);

        wire.custody_since_slot = anchor_slot.saturating_sub(1);
        let status = build_status_v2(&store, &wire);
        assert_eq!(status.earliest_available_slot, anchor_slot);
    }

    #[test]
    fn a_node_with_no_backbone_advertises_no_subnet() {
        // What a node subscribing to no subnet actually serves. Claiming
        // otherwise would earn peer-score penalties for silence on subnets we
        // advertised.
        let Some(BeaconMetaData::V3(v3)) = build_metadata(&wire(), protocols::METADATA_V3) else {
            panic!("v3 requested");
        };
        assert_eq!(v3.attnets, AttnetsBits::default());
        assert_eq!(v3.syncnets, SyncnetsBits::default());
    }

    /// The other half of the same rule: a node that does hold a backbone
    /// subscription has to say so, or the peers looking for that subnet never
    /// find it.
    #[test]
    fn the_advertised_subnets_are_the_subscribed_ones() {
        let mut wire = wire();
        wire.attestation_subnets = vec![12, 40];
        let Some(BeaconMetaData::V3(v3)) = build_metadata(&wire, protocols::METADATA_V3) else {
            panic!("v3 requested");
        };
        for subnet in 0..64usize {
            let expected = subnet == 12 || subnet == 40;
            assert_eq!(
                v3.attnets.get(subnet).unwrap_or(false),
                expected,
                "subnet {subnet} advertised wrongly"
            );
        }
        // Nothing claimed on the sync-committee side until a subnet is joined.
        assert_eq!(v3.syncnets, SyncnetsBits::default());
    }

    /// `syncnets` names exactly the joined sync committee subnets, in every
    /// version that carries the field.
    #[test]
    fn syncnets_advertises_the_joined_sync_committee_subnets() {
        let mut wire = wire();
        wire.sync_committee_subnets.insert(1, 10);
        wire.sync_committee_subnets.insert(3, 10);
        let Some(BeaconMetaData::V2(v2)) = build_metadata(&wire, protocols::METADATA_V2) else {
            panic!("v2 requested");
        };
        let Some(BeaconMetaData::V3(v3)) = build_metadata(&wire, protocols::METADATA_V3) else {
            panic!("v3 requested");
        };
        for syncnets in [&v2.syncnets, &v3.syncnets] {
            for subnet in 0..4usize {
                assert_eq!(
                    syncnets.get(subnet).unwrap_or(false),
                    subnet == 1 || subnet == 3,
                    "sync subnet {subnet} advertised wrongly"
                );
            }
        }
        // attnets is untouched.
        assert_eq!(v3.attnets, AttnetsBits::default());
    }

    /// Under a PQ digest `syncnets` stays all zeros, even after a validator
    /// client asked to join sync committee subnets.
    #[test]
    fn syncnets_is_zero_under_pq() {
        let mut wire = wire();
        wire.fork = ForkName::Pq;
        wire.sync_committee_subnets.insert(1, 10);
        let Some(BeaconMetaData::V2(v2)) = build_metadata(&wire, protocols::METADATA_V2) else {
            panic!("v2 requested");
        };
        let Some(BeaconMetaData::V3(v3)) = build_metadata(&wire, protocols::METADATA_V3) else {
            panic!("v3 requested");
        };
        assert_eq!(v2.syncnets, SyncnetsBits::default());
        assert_eq!(v3.syncnets, SyncnetsBits::default());
        assert_eq!(
            advertised_metadata(&wire).syncnets,
            SyncnetsBits::default().to_ssz()
        );
    }

    /// `metadata/4` is v3 without `syncnets`: the same sequence number,
    /// subnets and custody count, in 8 + 8 + 8 bytes.
    #[test]
    fn metadata_v4_is_v3_without_syncnets() {
        let mut wire = wire();
        wire.fork = ForkName::Pq;
        let Some(BeaconMetaData::V3(v3)) = build_metadata(&wire, protocols::METADATA_V3) else {
            panic!("v3 requested");
        };
        let Some(BeaconMetaData::V4(v4)) = build_metadata(&wire, protocols::METADATA_V4) else {
            panic!("v4 requested");
        };
        assert_eq!(v4.seq_number, v3.seq_number);
        assert_eq!(v4.attnets, v3.attnets);
        assert_eq!(v4.custody_group_count, v3.custody_group_count);
        assert_eq!(v4.to_ssz().len(), 24);
    }

    /// A subnet id the compiled bitfield has no room for is dropped rather than
    /// wrapped onto some other subnet's bit, which would advertise a subnet
    /// this node never subscribed to.
    #[test]
    fn a_subnet_past_the_bitfield_width_sets_no_bit() {
        let mut wire = wire();
        wire.attestation_subnets = vec![64, 999];
        let Some(BeaconMetaData::V3(v3)) = build_metadata(&wire, protocols::METADATA_V3) else {
            panic!("v3 requested");
        };
        assert_eq!(v3.attnets, AttnetsBits::default());
    }
}
