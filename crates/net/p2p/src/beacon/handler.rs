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
use ethlambda_storage::{Error as StorageError, Store};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::Root;
use ethlambda_types::time::unix_now_ms;
use libp2p::PeerId;
use libssz::SszEncode;
use tracing::{debug, warn};

use super::messages::{
    AttnetsBits, BeaconMetaData, BeaconStatus, MetaDataV1, MetaDataV2, MetaDataV3, StatusV1,
    StatusV2, SyncnetsBits,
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
/// from [`earliest_available_slot`]: the oldest block this directory can
/// still serve, its anchor block, rather than genesis or the finalized
/// epoch's first slot, or a later slot while its columns do not yet reach
/// back across the retention window. Naming that slot is what tells a peer
/// not to ask this node for anything older; naming zero would claim genesis
/// is in reach.
///
/// [`Store::beacon_head`] answers `None` for a store whose head names no
/// stored block, as [`Store::init_beacon`] alone leaves one (a node's anchor
/// block is written in the batch that seeds `KEY_HEAD`). There is no chain to
/// derive anything from then, so every field but the fork digest falls back
/// to zero, which stays honest: lighthouse's relevance check exempts a zero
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

/// Where the columns this node custodies would start without a backfill: the
/// later of where its chain begins and where its custody set became complete
/// (see [`BeaconWire::custody_since_slot`]).
pub(super) fn column_floor_without_backfill(store: &Store, wire: &BeaconWire) -> u64 {
    store.anchor_slot().max(wire.custody_since_slot)
}

/// The first slot from which this node holds every column it custodies: how
/// far down the backfill has come ([`super::column_backfill`]), or
/// [`column_floor_without_backfill`] before it has, and no lower than where
/// retention pruning left off ([`Store::data_columns_pruned_below`]).
///
/// What `Status` v2 goes by ([`earliest_available_slot`]).
/// `DataColumnSidecarsByRange` answers below it with what is held, down to
/// [`column_serving_floor`].
///
/// An error when the retention prune's floor cannot be read: no floor below
/// it is a safe stand-in, since it would claim columns already pruned.
pub fn column_availability_floor(store: &Store, wire: &BeaconWire) -> Result<u64, StorageError> {
    let pruned_below = store.data_columns_pruned_below()?;
    // A by-range column answer is planned off the canonical index, which goes
    // with the blocks. Blocks are kept at least as long as columns, so this
    // decides nothing unless a column prune failed.
    let blocks_pruned_below = store.block_history_pruned_below()?;
    let joined_at = column_floor_without_backfill(store, wire);
    let backfilled = store
        .columns_backfilled()?
        .and_then(|row| row.reaches(wire.custody_columns.len() as u64, joined_at));
    Ok(backfilled
        .unwrap_or(joined_at)
        .max(pruned_below)
        .max(blocks_pruned_below))
}

/// The slot `DataColumnSidecarsByRange` refuses below: nothing older can be
/// held, the chain here not reaching it or retention having pruned it.
///
/// Above it some custodied columns may still be missing, of the slots before
/// the custody set grew or that the backfill has not reached
/// ([`column_availability_floor`]). Those are left out of the answer rather
/// than the request refused, so a peer gets the columns this node does hold.
pub fn column_serving_floor(store: &Store) -> Result<u64, StorageError> {
    Ok(store
        .earliest_servable_block_slot()?
        .max(store.data_columns_pruned_below()?))
}

/// The first slot of the data column retention window at `current_slot`:
/// `max(current_epoch - MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS,
/// FULU_FORK_EPOCH)`'s first slot, the range peers must be able to serve
/// columns on (fulu `p2p-interface.md`, `DataColumnSidecarsByRange`). The
/// window is the network's config value, the one the chain actor prunes by.
pub(super) fn column_retention_start(config: &Config, current_slot: u64) -> u64 {
    let current_epoch = current_slot / preset::slots_per_epoch();
    current_epoch
        .saturating_sub(config.min_epochs_for_data_column_sidecars_requests)
        .max(config.fulu_fork_epoch)
        .saturating_mul(preset::slots_per_epoch())
}

/// `Status` v2's `earliest_available_slot`, at the wall clock's slot: see
/// [`earliest_available_slot_at`].
pub fn earliest_available_slot(store: &Store, wire: &BeaconWire) -> u64 {
    earliest_available_slot_at(store, wire, wire.wall_slot())
}

/// `Status` v2's `earliest_available_slot` at `current_slot`.
///
/// Fulu `p2p-interface.md`, "Status v2": the field is the slot of the
/// earliest available block, except that a node able to serve every block
/// but not every sidecar of the retention window advertises the earliest
/// slot it can serve every sidecar from. So:
///
/// - Every custodied column held across the whole column retention window
///   ([`column_availability_floor`] at or before the window's first slot):
///   the earliest block this directory holds, the slot `BeaconBlocksByRange`
///   serves from ([`Store::earliest_servable_block_slot`]): its anchor block,
///   until block history is pruned past it.
///   That is below the anchor state's slot when the checkpoint's own slot was
///   empty. Pruning columns that have left the window, which moves the column
///   floor, does not move this.
/// - Otherwise (a node anchored inside the window, or whose custody set grew
///   inside it, until the backfill has filled it): the column floor, which
///   starts at the anchor state's slot whatever block sits below it, and comes
///   down with the backfill.
///
/// The sidecar half of the rule also names the blob retention window. This
/// node serves no blob sidecars, so only the column window is weighed.
///
/// When the retention prune's floor cannot be read, the answer is worked
/// out without it, and is the same: the chain actor's prune cutoff never
/// passes the retention window's first slot, so that floor never decides
/// between the two cases above. When the earliest block cannot be read, the
/// finalized epoch's first slot is named: no block from it on is ever pruned.
pub fn earliest_available_slot_at(store: &Store, wire: &BeaconWire, current_slot: u64) -> u64 {
    let columns_from = column_availability_floor(store, wire).unwrap_or_else(|err| {
        warn!(%err, "Failed to read the data column prune floor; leaving it out of Status");
        column_floor_without_backfill(store, wire)
    });
    if columns_from <= column_retention_start(&wire.config, current_slot) {
        store.earliest_servable_block_slot().unwrap_or_else(|err| {
            warn!(%err, "Failed to read the earliest servable block slot; naming the finalized one");
            let finalized_epoch = store.beacon_finalized_checkpoint().epoch;
            finalized_epoch.saturating_mul(preset::slots_per_epoch())
        })
    } else {
        columns_from
    }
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
                // And no earlier than its custody set is complete while that
                // falls inside the column retention window: a node started
                // with more custody groups than its directory held has the
                // new groups' columns only from then on, until the backfill
                // has fetched the older ones.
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
        // The wall clock's, not the topics': a tick that runs late must not
        // have this node announce the digest the chain has just left, and be
        // sent away for it.
        fork_digest: super::transition::wall_clock_digest(wire, unix_now_ms()),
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

/// The protocol a `Status` in `version` is sent on.
pub(crate) fn status_protocol(version: StatusVersion) -> ReqRespProtocol {
    match version {
        StatusVersion::V1 => ReqRespProtocol::BeaconStatusV1,
        StatusVersion::V2 => ReqRespProtocol::BeaconStatusV2,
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
/// ENR's `cgc` carries too. When validator custody raises it at runtime,
/// `validator_custody::publish_enr_custody` republishes the record with it.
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
    for &subnet_id in &wire.attestation_subnets {
        let _ = attnets.set(subnet_id as usize, true);
    }
    attnets
}

/// The `syncnets` bitfield for the sync committee subnets currently joined.
/// An id past the bitfield's width is dropped, as in [`attnets`].
fn syncnets(wire: &BeaconWire) -> SyncnetsBits {
    let mut syncnets = SyncnetsBits::default();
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
///
/// Sent over the connections the peer holds now and no others, so one still
/// queued when the peer leaves and comes back is dropped rather than asked of
/// the peer that came back, whose own handshake asks for itself.
pub async fn send_status(server: &P2PServer, peer_id: PeerId, wire_status: BeaconStatus) {
    let protocol = status_protocol(StatusVersion::of(&wire_status));
    let connections = server.lifecycles.connections_of(&peer_id);
    server
        .swarm_handle
        .send_request_over(peer_id, connections, Request::Status(wire_status), protocol)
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
    /// it answers the peer's custody is unknown, for as long as it stays. A peer that does not speak `metadata/3` at all is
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
/// for and only v3 carries it. A peer that does not speak v3 refuses the
/// stream, which costs one failed request and leaves its custody unknown —
/// handled, and strictly better than the alternative of never asking.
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
    server
        .swarm_handle
        .send_request(
            peer_id,
            Request::MetaData(protocols::METADATA_V3),
            ReqRespProtocol::BeaconMetadataV3,
        )
        .await;
}

/// Ask `peer` for its `MetaData` again when its ping or pong names a later
/// one than it last gave, or when it has given none yet, no sooner than
/// [`METADATA_REFRESH_INTERVAL`] after the last time it was asked. Returns
/// whether it was asked.
///
/// What a connected peer's answer said names the columns it custodies, for as
/// long as it stays. A peer whose custody grows says so by raising its sequence
/// number, which reaches this node in its next ping. Read and ignored, it would
/// go on being asked for the columns it had when it connected and no others.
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
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::beacon::{constants, topics};
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_storage::{StorageBackend, StorageReadView, StorageWriteBatch, Table};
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
                None,
            ),
            attestation_subnets: Vec::new(),
            sync_committee_subnets: Default::default(),
        }
    }

    /// A beacon store `Store::init_beacon` built, with no anchor block
    /// inserted: `KEY_HEAD` names a root no block row exists for, so
    /// `Store::beacon_head` answers `None`.
    fn store_with_no_head() -> Store {
        store_with_no_head_on(Arc::new(InMemoryBackend::default()))
    }

    /// [`store_with_no_head`] on `backend`, for a test that writes rows the
    /// store would not.
    fn store_with_no_head_on(backend: Arc<dyn StorageBackend>) -> Store {
        Store::init_beacon(
            backend,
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
        anchored_store_on(Arc::new(InMemoryBackend::default()))
    }

    /// [`anchored_store`] on `backend`, for a test that writes rows the store
    /// would not.
    fn anchored_store_on(backend: Arc<dyn StorageBackend>) -> (Store, u64, Root) {
        let anchor_slot = 2 * slots_per_epoch();
        let block = phase0_block_at(anchor_slot);
        let anchor_root = block.message_hash_tree_root();

        let mut store = Store::init_beacon(
            backend,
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

    /// A store checkpoint-synced to a state whose own slot was empty: the
    /// anchor state is at slot 64 and its latest block, the anchor block, at
    /// slot 62, held and indexed there as `get_forkchoice_store` indexes it.
    /// Returns the store and the two slots, block first.
    fn anchored_below_its_state() -> (Store, u64, u64) {
        let anchor_slot = 2 * slots_per_epoch();
        let block_slot = anchor_slot - 2;
        let block = phase0_block_at(block_slot);
        let root = block.message_hash_tree_root();
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            1_606_824_023,
            Config::mainnet(),
            root,
            Checkpoint {
                root,
                slot: anchor_slot,
            },
            anchor_slot,
        );
        store
            .insert_signed_block(root, block)
            .expect("insert anchor block");
        store.index_beacon_anchor(root).expect("index anchor block");
        (store, block_slot, anchor_slot)
    }

    /// An empty phase0 block at `slot`.
    fn phase0_block_at(slot: u64) -> SignedBeaconBlock {
        SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot,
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
        })
    }

    #[test]
    fn a_store_with_no_head_advertises_the_digest_and_nothing_else() {
        // Zero roots are the honest answer for the window before this store has
        // a head row to read, and lighthouse exempts a zero finalized_root from
        // its relevance check, so this keeps the connection rather than earning
        // a disconnect.
        let store = store_with_no_head();
        let wire = wire();
        let BeaconStatus::V1(status) = build_status(&store, &wire, StatusVersion::V1) else {
            panic!("v1 was asked for");
        };
        // The digest the wall clock calls for, not the one the topics were
        // last moved to, which here is another.
        let expected = super::super::transition::wall_clock_digest(&wire, unix_now_ms());
        assert_ne!(expected, wire.fork_digest);
        assert_eq!(status.fork_digest, expected);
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

        wire.resume_metadata_seq_number(&store).expect("resumes");

        assert_eq!(served_seq_numbers(&wire), [0; 3]);
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), Some(0));
    }

    /// A recorded number starts the node one past it, and that start is
    /// recorded in turn, so each restart serves a number above every one a
    /// peer may hold.
    #[test]
    fn the_metadata_seq_number_starts_above_the_recorded_one() {
        let store = store_with_no_head();
        store.raise_p2p_metadata_seq_number(5).expect("writes");
        let mut first = wire();

        first.resume_metadata_seq_number(&store).expect("resumes");

        assert_eq!(served_seq_numbers(&first), [6; 3]);
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), Some(6));

        let mut restarted = wire();
        restarted
            .resume_metadata_seq_number(&store)
            .expect("resumes");
        assert_eq!(served_seq_numbers(&restarted), [7; 3]);
    }

    /// Every bump is recorded as it is served, so a restart starts above the
    /// last one.
    #[test]
    fn a_bump_is_recorded_and_a_restart_starts_above_it() {
        let store = store_with_no_head();
        let mut first = wire();
        first.resume_metadata_seq_number(&store).expect("resumes");

        first.bump_metadata_seq_number(&store);
        assert_eq!(served_seq_numbers(&first), [1; 3]);
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), Some(1));
        first.bump_metadata_seq_number(&store);
        assert_eq!(store.p2p_metadata_seq_number().expect("reads"), Some(2));

        let mut restarted = wire();
        restarted
            .resume_metadata_seq_number(&store)
            .expect("resumes");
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

    /// A recorded number at the top starts there, and a bump after it stays
    /// there too, rather than wrapping to 0 below every number peers hold.
    /// The record stays at the top.
    #[test]
    fn a_metadata_seq_number_at_the_top_stays_there() {
        let store = store_with_no_head();
        store
            .raise_p2p_metadata_seq_number(u64::MAX)
            .expect("writes");
        let mut wire = wire();

        wire.resume_metadata_seq_number(&store).expect("resumes");
        assert_eq!(served_seq_numbers(&wire), [u64::MAX; 3]);

        wire.bump_metadata_seq_number(&store);
        assert_eq!(served_seq_numbers(&wire), [u64::MAX; 3]);
        assert_eq!(
            store.p2p_metadata_seq_number().expect("reads"),
            Some(u64::MAX)
        );
    }

    /// The key the store records the `MetaData` sequence number under, for a
    /// test that writes the row as no `Store` method would.
    const METADATA_SEQ_NUMBER_KEY: &[u8] = b"p2p_metadata_seq_number";

    /// A recorded number that does not decode refuses the start, with the
    /// row kept byte for byte and the wire serving what it did before: taking
    /// the row for nothing recorded would serve 0, and recording that 0 would
    /// carry the loss into every later start.
    #[test]
    fn a_corrupt_metadata_seq_number_refuses_the_start_and_is_kept() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::default());
        let store = store_with_no_head_on(Arc::clone(&backend));
        let corrupt = vec![1, 2, 3];
        let mut batch = backend.begin_write().expect("write batch");
        let entries = vec![(METADATA_SEQ_NUMBER_KEY.to_vec(), corrupt.clone())];
        batch.put_batch(Table::Metadata, entries).expect("put");
        batch.commit().expect("commit");
        let mut wire = wire();
        wire.metadata_seq_number = 17;
        wire.publish_metadata();

        let resumed = wire.resume_metadata_seq_number(&store);

        assert!(
            matches!(
                resumed,
                Err(ethlambda_storage::Error::CorruptMetadata(
                    "p2p_metadata_seq_number"
                ))
            ),
            "{resumed:?}"
        );
        let view = backend.begin_read().expect("read view");
        let row = view
            .get(Table::Metadata, METADATA_SEQ_NUMBER_KEY)
            .expect("reads");
        assert_eq!(row, Some(corrupt));
        assert_eq!(served_seq_numbers(&wire), [17; 3]);
    }

    /// A backend whose writes can be made to fail, as a full disk would make
    /// RocksDB's. Reads always go through.
    struct FailingWrites {
        inner: InMemoryBackend,
        failing: AtomicBool,
    }

    type BackendError = Box<dyn std::error::Error + Send + Sync>;

    impl StorageBackend for FailingWrites {
        fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
            self.inner.begin_read()
        }

        fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, BackendError> {
            if self.failing.load(Ordering::Acquire) {
                return Err("the backend refuses writes".into());
            }
            self.inner.begin_write()
        }
    }

    /// A start whose own number cannot be recorded is refused, with nothing
    /// recorded before it or something, and leaves the record and the wire as
    /// they were: serving a number the record does not hold would let the
    /// next start serve it again, or one below it.
    #[test]
    fn a_metadata_seq_number_that_cannot_be_recorded_refuses_the_start() {
        for recorded in [None, Some(5)] {
            let backend = Arc::new(FailingWrites {
                inner: InMemoryBackend::default(),
                failing: AtomicBool::new(false),
            });
            // Bootstrapping writes, so the backend fails only once it is done.
            let store = store_with_no_head_on(backend.clone());
            if let Some(seq_number) = recorded {
                store
                    .raise_p2p_metadata_seq_number(seq_number)
                    .expect("writes");
            }
            backend.failing.store(true, Ordering::Release);
            let mut wire = wire();
            wire.metadata_seq_number = 17;
            wire.publish_metadata();

            let resumed = wire.resume_metadata_seq_number(&store);

            assert!(resumed.is_err(), "recorded {recorded:?}: {resumed:?}");
            assert_eq!(store.p2p_metadata_seq_number().expect("reads"), recorded);
            assert_eq!(wire.metadata_seq_number, 17, "recorded {recorded:?}");
            assert_eq!(wire.metadata.get().seq_number, 17, "recorded {recorded:?}");
        }
    }

    /// A custody set raised past what the directory held is complete only
    /// from the slot it took effect at, so `Status` names that slot rather
    /// than the anchor's; one that has been complete since before the anchor
    /// leaves the anchor's.
    #[test]
    fn earliest_available_slot_waits_for_the_custody_set() {
        let (store, anchor_slot, _) = anchored_store();
        let mut wire = wire();
        // Columns from genesis on, and a window reaching back past every
        // slot, so every column the chain has is one a peer may ask for.
        wire.config.fulu_fork_epoch = 0;
        wire.config.min_epochs_for_data_column_sidecars_requests = u64::MAX;

        wire.custody_since_slot = anchor_slot + 100;
        let status = build_status_v2(&store, &wire);
        assert_eq!(status.earliest_available_slot, anchor_slot + 100);

        wire.custody_since_slot = anchor_slot.saturating_sub(1);
        let status = build_status_v2(&store, &wire);
        assert_eq!(status.earliest_available_slot, anchor_slot);
    }

    /// The floor `Status` goes by is the latest of the anchor, the custody
    /// record and retention pruning. The one `DataColumnSidecarsByRange`
    /// refuses below leaves the custody record out: the columns held before
    /// the set grew are still served.
    #[test]
    fn the_column_floor_rises_with_the_custody_record_and_retention_pruning() {
        let (store, anchor_slot, _) = anchored_store();
        let mut wire = wire();
        wire.custody_since_slot = anchor_slot + 10;
        assert_eq!(
            column_availability_floor(&store, &wire).unwrap(),
            anchor_slot + 10
        );
        assert!(column_serving_floor(&store).unwrap() <= anchor_slot);

        // A prune that stops below what the custody record says does not
        // move the first, only the second.
        store
            .prune_data_columns_before(anchor_slot + 5)
            .expect("prune");
        assert_eq!(
            column_availability_floor(&store, &wire).unwrap(),
            anchor_slot + 10
        );
        assert_eq!(column_serving_floor(&store).unwrap(), anchor_slot + 5);

        store
            .prune_data_columns_before(anchor_slot + 1_000)
            .expect("prune");
        assert_eq!(column_serving_floor(&store).unwrap(), anchor_slot + 1_000);
        assert_eq!(
            column_availability_floor(&store, &wire).unwrap(),
            anchor_slot + 1_000
        );
    }

    /// Fulu's Status v2: while the columns this node custodies do not reach
    /// back across the whole retention window, it advertises the slot they
    /// start at; once they do, the earliest block it holds, which retention
    /// pruning of the columns that have left the window does not move.
    #[test]
    fn status_advertises_the_earliest_block_once_the_column_window_is_whole() {
        let (store, anchor_slot, _) = anchored_store();
        let spe = slots_per_epoch();
        let mut wire = wire();
        wire.config.fulu_fork_epoch = 0;
        wire.config.min_epochs_for_data_column_sidecars_requests = 4;
        wire.custody_since_slot = anchor_slot + 10;
        let at =
            |current_epoch: u64| earliest_available_slot_at(&store, &wire, current_epoch * spe);

        // Epoch 3: the window starts at the fork (slot 0), before the custody
        // set was complete, so the columns' floor is what a peer can get.
        assert_eq!(at(3), anchor_slot + 10);
        // Epoch 100: the window starts at epoch 96, long after the custody
        // set was complete, so every column of it is held: the earliest
        // block.
        assert_eq!(at(100), anchor_slot);

        // Pruning the columns that left the window raises the refusal floor,
        // but not what Status advertises.
        store.prune_data_columns_before(96 * spe).expect("prune");
        assert_eq!(column_availability_floor(&store, &wire).unwrap(), 96 * spe);
        assert_eq!(at(100), anchor_slot);
        // A floor past the window's start (columns dropped that a peer may
        // still ask for) is advertised as it is.
        store
            .prune_data_columns_before(96 * spe + 1)
            .expect("prune");
        assert_eq!(at(100), 96 * spe + 1);

        // Before any of it: a node anchored inside the window advertises its
        // anchor either way.
        let (fresh, fresh_anchor, _) = anchored_store();
        wire.custody_since_slot = 0;
        assert_eq!(
            earliest_available_slot_at(&fresh, &wire, 3 * spe),
            fresh_anchor
        );
        assert_eq!(
            earliest_available_slot_at(&fresh, &wire, 100 * spe),
            fresh_anchor
        );
    }

    /// Once block history has been pruned past the anchor, `Status` names the
    /// pruned floor, the slot the by-range answers start at, and a store that
    /// still holds the anchor goes on naming that.
    #[test]
    fn status_follows_the_block_history_floor_past_the_anchor() {
        let backend = Arc::new(InMemoryBackend::default());
        let (mut store, anchor_slot, _) = anchored_store_on(backend.clone());
        let spe = slots_per_epoch();
        let mut wire = wire();
        wire.config.fulu_fork_epoch = 0;
        wire.config.min_epochs_for_data_column_sidecars_requests = 4;
        let at = |store: &Store| earliest_available_slot_at(store, &wire, 100 * spe);
        store
            .index_beacon_anchor(store.head().expect("head"))
            .expect("index anchor");
        assert_eq!(at(&store), anchor_slot);

        store
            .backfill_beacon_api_index(usize::MAX)
            .expect("index complete");
        let mut batch = backend.begin_write().expect("batch");
        let states = vec![(
            b"states_pruned_below".to_vec(),
            (anchor_slot + 7).to_le_bytes().to_vec(),
        )];
        batch.put_batch(Table::Metadata, states).expect("put");
        batch.commit().expect("commit");
        let pruned = store.prune_block_history_before(anchor_slot + 5, 100);
        assert_eq!(pruned.expect("prune"), Some(anchor_slot..anchor_slot + 5));

        assert_eq!(at(&store), anchor_slot + 5);
        assert_eq!(
            store.earliest_servable_block_slot().expect("read"),
            anchor_slot + 5
        );
        // Columns cannot be served below it either.
        assert_eq!(
            column_availability_floor(&store, &wire).expect("read"),
            anchor_slot + 5
        );
    }

    /// A checkpoint whose own slot was empty puts the anchor block below the
    /// anchor state. Once the columns cover the retention window, `Status`
    /// advertises that block's slot, the one `BeaconBlocksByRange` serves
    /// from, not the state's: a peer would otherwise never ask for the blocks
    /// in between. While they do not, the column floor, which starts at the
    /// state's slot until a backfill has gone below the checkpoint.
    #[test]
    fn status_advertises_an_anchor_block_below_the_anchor_state() {
        let (store, block_slot, anchor_slot) = anchored_below_its_state();
        assert_eq!((block_slot, anchor_slot), (62, 64));
        assert_eq!(store.anchor_slot(), anchor_slot);
        assert_eq!(store.earliest_servable_block_slot().unwrap(), block_slot);
        let spe = slots_per_epoch();
        let mut wire = wire();
        wire.config.fulu_fork_epoch = 0;
        wire.config.min_epochs_for_data_column_sidecars_requests = 4;

        // Epoch 100: the window starts at epoch 96, long after the anchor, so
        // every column of it is held.
        assert_eq!(
            earliest_available_slot_at(&store, &wire, 100 * spe),
            block_slot
        );
        // The Status this node sends, at the wall clock's slot, far past it.
        assert_eq!(
            build_status_v2(&store, &wire).earliest_available_slot,
            block_slot
        );

        // Epoch 3: the window starts at the fork, slot 0, below the anchor.
        assert_eq!(
            column_availability_floor(&store, &wire).unwrap(),
            anchor_slot
        );
        assert_eq!(
            earliest_available_slot_at(&store, &wire, 3 * spe),
            anchor_slot
        );
        wire.custody_since_slot = anchor_slot + 10;
        assert_eq!(
            earliest_available_slot_at(&store, &wire, 3 * spe),
            anchor_slot + 10
        );
        // Grown long before the window, the custody set no longer decides.
        assert_eq!(
            earliest_available_slot_at(&store, &wire, 100 * spe),
            block_slot
        );
    }

    /// A prune floor that cannot be read is an error for the by-range
    /// handler (which answers `SERVER_ERROR`), and `Status` leaves it out,
    /// which changes nothing there: a prune never passes the window's start.
    /// Neither panics.
    #[test]
    fn an_unreadable_prune_floor_is_left_out_of_status() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::default());
        let (store, anchor_slot, _) = anchored_store_on(backend.clone());
        let mut wire = wire();
        wire.config.fulu_fork_epoch = 0;
        wire.config.min_epochs_for_data_column_sidecars_requests = 4;
        let current_slot = 100 * slots_per_epoch();
        // A custody set grown inside the window (epoch 96 on).
        let grown_at = 98 * slots_per_epoch();
        let status_at = |wire: &BeaconWire| earliest_available_slot_at(&store, wire, current_slot);
        assert_eq!(status_at(&wire), anchor_slot);
        wire.custody_since_slot = grown_at;
        assert_eq!(status_at(&wire), grown_at);

        // Not an SSZ `u64`.
        let row = vec![(b"data_columns_pruned_below".to_vec(), vec![1u8, 2, 3])];
        let mut batch = backend.begin_write().unwrap();
        batch.put_batch(Table::Metadata, row).unwrap();
        batch.commit().unwrap();

        assert!(column_availability_floor(&store, &wire).is_err());
        assert_eq!(status_at(&wire), grown_at);
        wire.custody_since_slot = 0;
        assert_eq!(status_at(&wire), anchor_slot);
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
