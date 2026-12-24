//! Sync committee subnets and publishing for the beacon wire.
//!
//! Sync subnets are joined on demand only, from a validator client's
//! `sync_committee_subscriptions` request, and advertised in MetaData's
//! `syncnets` and in the ENR's, which altair's `p2p-interface.md` asks
//! MetaData to mirror: one bitvector, written to both whenever a join or an
//! expiry changes it. Nothing here subscribes without a request: validating
//! every subnet permanently would cost every follower up to a committee's
//! worth of BLS verifications per slot.
//!
//! These are the entry points the `RpcToP2P` handlers call, plus the two the
//! 12 s sweep calls. A joined subnet is held in
//! [`BeaconWire::sync_committee_subnets`](super::BeaconWire) with the epoch it
//! is needed until (exclusive), and is subscribed under every digest the wire
//! holds, so a fork boundary's window is covered;
//! [`super::transition::apply`] carries the set across digests.

use ethlambda_state_transition::beacon::sync_committee_pool::{Handoff, RETAINED_SLOTS};
use ethlambda_types::beacon::constants::SYNC_COMMITTEE_SUBNET_COUNT;
use ethlambda_types::beacon::containers::altair::{
    SignedContributionAndProof, SyncCommitteeMessage,
};
use ethlambda_types::beacon::preset::slots_per_epoch;
use ethlambda_types::beacon::primitives::{Epoch, ForkDigest};
use libp2p::gossipsub::{IdentTopic, MessageId};
use libssz::SszEncode as _;
use tracing::{debug, error, info, warn};

use super::handler::advertised_metadata;
use super::topics;
use super::verdict::sync_pool;
use crate::discovery::dial::save_served_enr;
use crate::gossipsub::compress_message;
use crate::swarm_adapter::{PublishOutcome, PublishReceipt, kept_though_unsent};
use crate::{P2PServer, Wire, published_message_id};

/// Gossip `message` on `sync_committee_{id}` for each of `subnet_ids`, settle
/// each subnet in the pool by what gossipsub did with it, and answer with that.
///
/// Where the network has it, `(slot, validator, subnet)` is marked seen here
/// too, so a peer's echo is ignored. Where it does not, the pool lets it be
/// published again there, and nothing is marked: a duplicate counts among
/// those until a peer's copy is relayed for it. Settled here, where
/// gossipsub's answer arrives, and before this answers: the caller may have
/// stopped waiting by then. See `SyncCommitteePool::settle_message_publish`.
///
/// The caller has already checked the message and pooled it; gossip never
/// echoes a node's own messages back, so this only publishes.
pub(crate) async fn publish_sync_committee_message(
    server: &mut P2PServer,
    subnet_ids: Vec<u64>,
    message: SyncCommitteeMessage,
) -> Vec<(u64, PublishOutcome)> {
    let slot = message.slot;
    let validator = message.validator_index;
    let digest = match server.wire.beacon() {
        Some(beacon) => beacon.publish_digest(slot).ok_or_else(|| {
            warn!(
                slot,
                validator,
                "No held fork digest covers this sync committee message's slot; not publishing"
            );
            NO_HELD_DIGEST
        }),
        None => {
            error!(
                slot,
                validator, "A sync committee message reached a lean node; dropping it"
            );
            Err(LEAN_NODE)
        }
    };
    let ssz = message.to_ssz();
    let compressed = compress_message(&ssz);
    // Every publish is queued before any answer is waited for.
    let mut publishes = Vec::with_capacity(subnet_ids.len());
    for subnet_id in subnet_ids {
        let publish = match digest {
            Err(reason) => Err(reason),
            Ok(_) if subnet_id >= SYNC_COMMITTEE_SUBNET_COUNT as u64 => {
                error!(
                    slot,
                    validator, subnet_id, "Sync committee subnet out of range; dropping it"
                );
                Err(OUT_OF_RANGE)
            }
            Ok(digest) => {
                let (topic, message_id) = message_under(digest, subnet_id, &ssz);
                let receipt = server
                    .swarm_handle
                    .publish_reporting(topic, compressed.clone());
                Ok((message_id, receipt))
            }
        };
        publishes.push((subnet_id, publish));
    }
    let mut outcomes = Vec::with_capacity(publishes.len());
    for (subnet_id, publish) in publishes {
        let (outcome, message_id) = gossipsub_answer(publish).await;
        let broadcast = sync_pool(server).settle_message_publish(
            &message,
            subnet_id,
            handoff(&outcome, &message_id),
        );
        if broadcast {
            server.seen_sync_messages.record(slot, validator, subnet_id);
        }
        let outcome = told(outcome, broadcast);
        debug!(
            slot,
            validator,
            subnet_id,
            ?outcome,
            "Asked gossipsub to publish a sync committee message"
        );
        outcomes.push((subnet_id, outcome));
    }
    outcomes
}

/// Gossip `signed` on `sync_committee_contribution_and_proof`, settle it in
/// the pool and mark it seen where the network has it, and answer with what
/// gossipsub did, as [`publish_sync_committee_message`] does. This node is
/// subscribed to that topic, so it reaches the mesh.
pub(crate) async fn publish_sync_committee_contribution(
    server: &mut P2PServer,
    signed: SignedContributionAndProof,
) -> PublishOutcome {
    let contribution = &signed.message.contribution;
    let slot = contribution.slot;
    let subcommittee_index = contribution.subcommittee_index;
    let aggregator = signed.message.aggregator_index;
    let publish = match server.wire.beacon() {
        None => {
            error!(
                slot,
                "A sync committee contribution reached a lean node; dropping it"
            );
            Err(LEAN_NODE)
        }
        Some(beacon) => match beacon.publish_digest(slot) {
            None => {
                warn!(
                    slot,
                    aggregator,
                    "No held fork digest covers this contribution's slot; not publishing"
                );
                Err(NO_HELD_DIGEST)
            }
            Some(digest) => {
                let ssz = signed.to_ssz();
                let (topic, message_id) = contribution_under(digest, &ssz);
                let receipt = server
                    .swarm_handle
                    .publish_reporting(topic, compress_message(&ssz));
                Ok((message_id, receipt))
            }
        },
    };
    let (outcome, message_id) = gossipsub_answer(publish).await;
    let broadcast =
        sync_pool(server).settle_contribution_publish(&signed, handoff(&outcome, &message_id));
    if broadcast {
        server.seen_sync_contributions.record(&signed);
    }
    let outcome = told(outcome, broadcast);
    debug!(
        slot,
        subcommittee_index,
        aggregator,
        ?outcome,
        "Asked gossipsub to publish a sync committee contribution"
    );
    outcome
}

/// The topic a sync committee message goes out on to `subnet_id` under
/// `digest`, and the id gossipsub knows it by there, given its SSZ.
fn message_under(digest: ForkDigest, subnet_id: u64, ssz: &[u8]) -> (IdentTopic, MessageId) {
    let topic = IdentTopic::new(topics::sync_committee_topic_name(digest, subnet_id));
    let message_id = published_message_id(&topic.hash(), ssz);
    (topic, message_id)
}

/// [`message_under`] for a contribution.
fn contribution_under(digest: ForkDigest, ssz: &[u8]) -> (IdentTopic, MessageId) {
    let topic = IdentTopic::new(topics::topic_name(
        digest,
        topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF,
    ));
    let message_id = published_message_id(&topic.hash(), ssz);
    (topic, message_id)
}

/// The id gossipsub knows `message` by on the topic of `subnet_id` it belongs
/// to, and is published on: that of the digest its slot is scheduled for,
/// whichever digests this node holds. `None` on a lean node.
pub(super) fn scheduled_message_id(
    server: &P2PServer,
    message: &SyncCommitteeMessage,
    subnet_id: u64,
) -> Option<MessageId> {
    let digest = server.wire.beacon()?.digest_for_slot(message.slot);
    let (_, message_id) = message_under(digest, subnet_id, &message.to_ssz());
    Some(message_id)
}

/// [`scheduled_message_id`] for a contribution.
pub(super) fn scheduled_contribution_id(
    server: &P2PServer,
    signed: &SignedContributionAndProof,
) -> Option<MessageId> {
    let slot = signed.message.contribution.slot;
    let digest = server.wire.beacon()?.digest_for_slot(slot);
    let (_, message_id) = contribution_under(digest, &signed.to_ssz());
    Some(message_id)
}

/// Why a publish that never reached the swarm failed.
const LEAN_NODE: &str = "this node is not on the beacon wire";
const NO_HELD_DIGEST: &str = "no held fork digest covers the slot";
const OUT_OF_RANGE: &str = "the subnet is out of range";

/// Why a publish gossipsub refused as a duplicate failed, when nothing says the
/// message it knows went out.
const NOT_KNOWN_SENT: &str = "gossipsub refused it as a duplicate of a message it is not known \
                              to have sent or relayed to a peer";

/// A publish queued with the swarm, with the id gossipsub knows the message
/// by, or why it was not queued.
type Queued = Result<(MessageId, PublishReceipt), &'static str>;

/// What gossipsub did with `publish`, and the message's id where it reached
/// gossipsub.
async fn gossipsub_answer(publish: Queued) -> (PublishOutcome, Option<MessageId>) {
    match publish {
        Ok((message_id, receipt)) => (receipt.outcome().await, Some(message_id)),
        Err(reason) => (PublishOutcome::Failed(reason.to_string()), None),
    }
}

/// How the pool records `outcome`, for a message gossipsub knows as
/// `message_id`, or never saw.
fn handoff<'id>(outcome: &PublishOutcome, message_id: &'id Option<MessageId>) -> Handoff<'id> {
    let Some(MessageId(message_id)) = message_id else {
        return Handoff::Unsent;
    };
    match outcome {
        PublishOutcome::Published => Handoff::Sent { message_id },
        PublishOutcome::Duplicate => Handoff::Duplicate { message_id },
        PublishOutcome::Failed(_) if kept_though_unsent(outcome) => {
            Handoff::QueuesFull { message_id }
        }
        PublishOutcome::Failed(_) => Handoff::Unsent,
    }
}

/// `outcome` as the caller is told it, given whether the network has the
/// message now: a duplicate that says nothing of that is a failure. Gossipsub
/// may know the message from an earlier publish that found every peer's queue
/// full, or from a peer's copy that is not relayed yet and may never be.
fn told(outcome: PublishOutcome, broadcast: bool) -> PublishOutcome {
    if outcome == PublishOutcome::Duplicate && !broadcast {
        return PublishOutcome::Failed(NOT_KNOWN_SENT.to_string());
    }
    outcome
}

/// Join each `(subnet_id, until_epoch)` (exclusive), extending an existing
/// join. Ids past the subnet count are dropped.
pub(crate) fn join_sync_committee_subnets(server: &mut P2PServer, subnets: Vec<(u64, Epoch)>) {
    let subscribed = join(server, subnets);
    if !subscribed.is_empty() {
        info!(topics = subscribed.len(), "Joined sync committee subnets");
    }
}

/// [`join_sync_committee_subnets`], returning the topic names it subscribed.
fn join(server: &mut P2PServer, subnets: Vec<(u64, Epoch)>) -> Vec<String> {
    let Wire::Beacon(wire) = &mut server.wire else {
        return Vec::new();
    };
    let mut joined = Vec::new();
    for (subnet_id, until) in subnets {
        if subnet_id >= SYNC_COMMITTEE_SUBNET_COUNT as u64 {
            continue;
        }
        let held_until = wire
            .sync_committee_subnets
            .entry(subnet_id)
            .or_insert_with(|| {
                joined.push(subnet_id);
                until
            });
        *held_until = (*held_until).max(until);
    }
    // Under every digest the node holds, like the aggregator subnets: while a
    // boundary's window is open, messages are published on either side of it.
    let mut subscribed = Vec::new();
    for &subnet_id in &joined {
        for digest in wire.digests_with_on_demand_subnets() {
            let name = topics::sync_committee_topic_name(digest, subnet_id);
            server.swarm_handle.subscribe(IdentTopic::new(name.clone()));
            subscribed.push(name);
        }
    }
    if !joined.is_empty() {
        // The advertised `syncnets` changed.
        wire.bump_metadata_seq_number(&server.store);
        publish_enr_syncnets(server);
    }
    subscribed
}

/// Serve the `syncnets` MetaData now advertises as the ENR's `syncnets`
/// entry: the same bits ([`advertised_metadata`]), so the two never disagree.
/// The edited record is saved at once, as a fork boundary's is, so a node
/// stopped before the next dial tick still restarts above the record peers
/// hold. Nothing to do without discovery, and the writer skips bits the
/// record already carries.
fn publish_enr_syncnets(server: &P2PServer) {
    let (Some(wire), Some(discovery)) = (server.wire.beacon(), &server.discovery) else {
        return;
    };
    let syncnets = advertised_metadata(wire).syncnets;
    discovery.local_enr_writer().publish_syncnets(&syncnets);
    save_served_enr(server);
}

/// Leave every subnet whose `until_epoch` has been reached.
pub(crate) fn leave_expired_sync_committee_subnets(server: &mut P2PServer) {
    let Some(wire) = server.wire.beacon() else {
        return;
    };
    let epoch = wire.wall_slot() / slots_per_epoch();
    let unsubscribed = leave_expired(server, epoch);
    if !unsubscribed.is_empty() {
        debug!(
            topics = unsubscribed.len(),
            "Left sync committee subnets whose period of need has passed"
        );
    }
}

/// [`leave_expired_sync_committee_subnets`] at a given wall epoch, returning
/// the topic names it unsubscribed.
fn leave_expired(server: &mut P2PServer, epoch: Epoch) -> Vec<String> {
    let Wire::Beacon(wire) = &mut server.wire else {
        return Vec::new();
    };
    let expired: Vec<u64> = wire
        .sync_committee_subnets
        .iter()
        .filter(|&(_, &until)| epoch >= until)
        .map(|(&subnet_id, _)| subnet_id)
        .collect();
    let mut unsubscribed = Vec::new();
    for subnet_id in &expired {
        wire.sync_committee_subnets.remove(subnet_id);
        for held in wire.held_topics() {
            let name = topics::sync_committee_topic_name(held.fork_digest, *subnet_id);
            server
                .swarm_handle
                .unsubscribe(IdentTopic::new(name.clone()));
            unsubscribed.push(name);
        }
    }
    if !expired.is_empty() {
        wire.bump_metadata_seq_number(&server.store);
        publish_enr_syncnets(server);
    }
    unsubscribed
}

/// Drop pooled messages older than the retained window. Inserts prune as they
/// go; this also runs on the sweep, so a pool nothing is inserted into does not
/// keep stale entries.
pub(crate) fn prune_sync_committee_pool(server: &P2PServer) {
    let Some(wire) = server.wire.beacon() else {
        return;
    };
    let now = wire.wall_slot();
    server
        .sync_committee_pool
        .lock()
        .expect("sync committee pool lock poisoned")
        .prune_before(now.saturating_sub(RETAINED_SLOTS));
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use ethlambda_network_api::{RpcToP2PRef, ToRpcToP2PRef as _};
    use ethlambda_state_transition::beacon::bls::bls_aggregate_signatures;
    use ethlambda_state_transition::beacon::gossip::{IgnoreReason, Outcome};
    use ethlambda_state_transition::beacon::helpers::sync_committee::{
        contribution_and_proof_signing_root, is_sync_committee_aggregator, sync_committee_for_slot,
        sync_committee_message_signing_root, sync_committee_seats,
        sync_selection_proof_signing_root,
    };
    use ethlambda_state_transition::beacon::helpers::test_state::{
        sign_for, with_signing_validators_at,
    };
    use ethlambda_state_transition::beacon::sync_committee_pool::{
        SharedSyncCommitteePool, Submitted,
    };
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::BeaconState;
    use ethlambda_types::beacon::containers::altair::{
        ContributionAndProof, SyncCommittee, SyncCommitteeContribution, SyncSubcommitteeBits,
        sync_subcommittee_size,
    };
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::preset::sync_committee_size;
    use ethlambda_types::beacon::primitives::{Root, Slot};
    use ethlambda_types::time::unix_now_ms;
    use libp2p::futures::StreamExt as _;
    use libp2p::gossipsub::{self, MessageAcceptance, PublishError};
    use libp2p::multiaddr::Protocol;
    use libp2p::swarm::SwarmEvent;
    use libp2p::{PeerId, Swarm};
    use spawned_concurrency::tasks::{ActorRef, ActorStart as _};
    use tokio::sync::mpsc::UnboundedReceiver;
    use tokio::sync::{Semaphore, oneshot};

    use super::*;
    use crate::beacon::handler::build_metadata;
    use crate::beacon::messages::BeaconMetaData;
    use crate::beacon::protocols;
    use crate::beacon::swarm::BeaconWireConfig;
    use crate::beacon::transition::apply;
    use crate::gossipsub::decompress_message;
    use crate::swarm_adapter::{
        AdapterEvent, OwedRelay, SwarmCommand, SwarmHandle, execute_command, publish_outcome,
    };
    use crate::test_support::unconnected_beacon_server;
    use crate::{Behaviour, BehaviourEvent, WrappedSwarmEvent};

    /// A config whose gloas boundary is 10 epochs after fulu's, so a second
    /// digest can be held.
    fn config_with_boundary() -> (Config, u64) {
        let config = Config::mainnet();
        let gloas = config.fulu_fork_epoch + 10;
        (config.with_fork_epoch(ForkName::Gloas, gloas), gloas)
    }

    fn syncnets_of(server: &P2PServer) -> Vec<bool> {
        let wire = server.wire.beacon().expect("beacon wire");
        let Some(BeaconMetaData::V3(v3)) = build_metadata(wire, protocols::METADATA_V3) else {
            panic!("v3 requested");
        };
        (0..4)
            .map(|id| v3.syncnets.get(id).unwrap_or(false))
            .collect()
    }

    fn seq(server: &P2PServer) -> u64 {
        server
            .wire
            .beacon()
            .expect("beacon wire")
            .metadata_seq_number
    }

    fn one_bit() -> SyncSubcommitteeBits {
        let mut bits = SyncSubcommitteeBits::default();
        bits.set(0, true).expect("position 0 exists");
        bits
    }

    #[tokio::test]
    async fn joining_subscribes_once_per_held_digest_and_extends_until() {
        let (config, gloas) = config_with_boundary();
        let mut server = unconnected_beacon_server(config, 0).await;
        // Open the window so two digests are held.
        apply(&mut server, gloas - 1);
        let wire = server.wire.beacon().expect("beacon wire");
        let digests: Vec<_> = wire.held_topics().map(|held| held.fork_digest).collect();
        assert_eq!(digests.len(), 2);

        let mut got = join(&mut server, vec![(1, 100)]);
        let mut expected: Vec<String> = digests
            .iter()
            .map(|&digest| topics::sync_committee_topic_name(digest, 1))
            .collect();
        expected.sort();
        got.sort();
        assert_eq!(got, expected);

        // A second request for the same subnet subscribes nothing and keeps
        // the later `until`, whichever order they arrive in.
        assert!(join(&mut server, vec![(1, 150)]).is_empty());
        assert!(join(&mut server, vec![(1, 120)]).is_empty());
        let wire = server.wire.beacon().expect("beacon wire");
        assert_eq!(wire.sync_committee_subnets.get(&1), Some(&150));
    }

    #[tokio::test]
    async fn subnet_ids_past_the_count_are_dropped() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let seq_before = seq(&server);
        assert!(join(&mut server, vec![(4, 10), (99, 10)]).is_empty());
        let wire = server.wire.beacon().expect("beacon wire");
        assert!(wire.sync_committee_subnets.is_empty());
        assert_eq!(seq(&server), seq_before);
    }

    #[tokio::test]
    async fn a_subnet_is_left_at_its_until_epoch() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        join(&mut server, vec![(0, 50), (3, 60)]);

        assert!(leave_expired(&mut server, 49).is_empty());
        let left = leave_expired(&mut server, 50);
        assert_eq!(left.len(), 1);
        assert!(left[0].contains("/sync_committee_0/"));
        let wire = server.wire.beacon().expect("beacon wire");
        assert_eq!(
            wire.sync_committee_subnets
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![3]
        );

        let left = leave_expired(&mut server, 1_000);
        assert!(left[0].contains("/sync_committee_3/"));
        let wire = server.wire.beacon().expect("beacon wire");
        assert!(wire.sync_committee_subnets.is_empty());
    }

    #[tokio::test]
    async fn metadata_advertises_the_joined_subnets_and_the_sequence_moves_only_on_change() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let start = seq(&server);
        assert_eq!(syncnets_of(&server), [false; 4]);

        join(&mut server, vec![(1, 100), (2, 100)]);
        assert_eq!(syncnets_of(&server), [false, true, true, false]);
        assert_eq!(seq(&server), start + 1);

        // Neither a repeat nor an extension changes what is advertised.
        join(&mut server, vec![(1, 100)]);
        join(&mut server, vec![(2, 200)]);
        assert_eq!(seq(&server), start + 1);

        join(&mut server, vec![(3, 100)]);
        assert_eq!(seq(&server), start + 2);

        // Nothing expired: no change.
        leave_expired(&mut server, 99);
        assert_eq!(seq(&server), start + 2);
        leave_expired(&mut server, 100);
        assert_eq!(syncnets_of(&server), [false, false, true, false]);
        assert_eq!(seq(&server), start + 3);
    }

    /// The copy the Beacon API reports (`/eth/v1/node/identity`) is
    /// republished with every change, so it never lags what a peer's
    /// `MetaData` request is answered with.
    #[tokio::test]
    async fn the_beacon_api_copy_follows_every_change() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let in_step = |server: &P2PServer| {
            let wire = server.wire.beacon().expect("beacon wire");
            wire.metadata.get() == advertised_metadata(wire)
        };
        assert!(in_step(&server), "published at startup");

        join(&mut server, vec![(1, 100)]);
        assert!(in_step(&server));
        let published = server.wire.beacon().expect("beacon wire").metadata.get();
        assert_eq!(published.syncnets, vec![0b0000_0010]);
        assert_eq!(published.seq_number, seq(&server));

        leave_expired(&mut server, 100);
        assert!(in_step(&server));
    }

    /// Joining and leaving a subnet each bump the `MetaData` sequence number
    /// and record the new one in the data directory, so a restart starts
    /// above it; a request that changes no bit records nothing new.
    #[tokio::test]
    async fn a_syncnets_change_records_its_sequence_number() {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let recorded = |server: &P2PServer| {
            server
                .store
                .p2p_metadata_seq_number()
                .expect("the record reads")
        };
        let start = seq(&server);

        join(&mut server, vec![(1, 100)]);
        assert_eq!(seq(&server), start + 1);
        assert_eq!(recorded(&server), Some(start + 1));

        join(&mut server, vec![(1, 200)]);
        assert_eq!(recorded(&server), Some(start + 1), "no bit changed");

        leave_expired(&mut server, 200);
        assert_eq!(seq(&server), start + 2);
        assert_eq!(recorded(&server), Some(start + 2));
    }

    /// The record discovery serves.
    fn served_record(server: &P2PServer) -> ethrex_p2p::types::NodeRecord {
        server
            .discovery
            .as_ref()
            .expect("the test server runs discovery")
            .local_enr_writer()
            .served_record()
    }

    fn served_entry(server: &P2PServer, key: &[u8]) -> Option<Vec<u8>> {
        served_record(server)
            .pairs()
            .extra(key)
            .map(|raw| raw.to_vec())
    }

    /// The ENR's `syncnets` is MetaData's, bit for bit, through every join and
    /// expiry. It is re-signed once per change and saved at once, never for a
    /// request that changes no bit, and the entries a fork boundary wrote stay
    /// as they were.
    #[tokio::test]
    async fn the_enr_serves_the_syncnets_metadata_advertises() {
        use crate::discovery::enr::{ETH2_ENR_KEY, NFD_ENR_KEY, SYNCNETS_ENR_KEY};
        use ethrex_rlp::encode::RLPEncode;

        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        // `eth2` and `nfd` as the startup `apply` leaves them.
        apply(&mut server, 0);
        let fork_entries = |server: &P2PServer| {
            (
                served_entry(server, ETH2_ENR_KEY),
                served_entry(server, NFD_ENR_KEY),
            )
        };
        let forks = fork_entries(&server);
        assert!(forks.1.is_some(), "mainnet schedules fulu");
        let metadata = |server: &P2PServer| {
            advertised_metadata(server.wire.beacon().expect("beacon wire")).syncnets
        };
        let start = served_record(&server).seq;

        join(&mut server, vec![(1, 100), (2, 100)]);
        let served = served_entry(&server, SYNCNETS_ENR_KEY);
        assert_eq!(served, Some(vec![0b0000_0110]));
        assert_eq!(served, Some(metadata(&server)));
        let joined = served_record(&server);
        assert_eq!(joined.seq, start + 1, "one edit for the whole request");
        let saved = server.store.local_enr().expect("the saved ENR reads");
        assert_eq!(saved, Some(joined.encode_to_vec()), "saved at once");

        // A repeat or an extension sets no new bit.
        join(&mut server, vec![(1, 100)]);
        join(&mut server, vec![(2, 200)]);
        assert_eq!(served_record(&server).seq, joined.seq);

        // Subnet 1 expires; subnet 2 was extended.
        leave_expired(&mut server, 100);
        let served = served_entry(&server, SYNCNETS_ENR_KEY);
        assert_eq!(served, Some(vec![0b0000_0100]));
        assert_eq!(served, Some(metadata(&server)));
        assert_eq!(served_record(&server).seq, joined.seq + 1);

        leave_expired(&mut server, 200);
        assert_eq!(served_entry(&server, SYNCNETS_ENR_KEY), Some(vec![0]));
        assert_eq!(metadata(&server), vec![0]);
        assert_eq!(fork_entries(&server), forks);
    }

    /// Runs `publish` to its end, answering the publishes it hands the swarm
    /// with `answers` in turn, and returns their topics beside its result.
    async fn answering<T>(
        mut commands: UnboundedReceiver<SwarmCommand>,
        answers: Vec<PublishOutcome>,
        publish: impl Future<Output = T>,
    ) -> (T, Vec<String>) {
        let gossipsub = async {
            let mut topics = Vec::new();
            for answer in answers {
                let Some(SwarmCommand::Publish {
                    topic,
                    outcome_tx: Some(outcome_tx),
                    ..
                }) = commands.recv().await
                else {
                    panic!("a publish that asks for its outcome");
                };
                topics.push(topic.to_string());
                outcome_tx.send(answer).expect("the publish waits");
            }
            topics
        };
        let (result, topics) = tokio::join!(publish, gossipsub);
        assert!(commands.try_recv().is_err(), "a publish nobody answered");
        (result, topics)
    }

    /// A server holding the digest of the wall clock's slot, its swarm's
    /// commands captured, with that slot.
    async fn capturing_server() -> (P2PServer, UnboundedReceiver<SwarmCommand>, Slot) {
        let mut server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let slot = server.wire.beacon().expect("beacon wire").wall_slot();
        // The test server's wire carries a placeholder digest; settle on the
        // schedule's so the slot's digest is a held one.
        apply(&mut server, slot / slots_per_epoch());
        let (swarm_handle, commands) = SwarmHandle::capturing();
        server.swarm_handle = swarm_handle;
        (server, commands, slot)
    }

    fn no_peers() -> PublishOutcome {
        PublishOutcome::Failed("NoPeersSubscribedToTopic".to_string())
    }

    fn not_known_sent() -> PublishOutcome {
        PublishOutcome::Failed(NOT_KNOWN_SENT.to_string())
    }

    /// Each subnet is answered for apart, in the order asked: one gossipsub
    /// took is marked seen, and one it failed on or refused as a duplicate is
    /// not, nor is one out of range, which is never asked for. Only the
    /// duplicate's copy is awaited for relay, under the id gossipsub knows it
    /// by.
    #[tokio::test]
    async fn a_message_is_marked_seen_on_the_subnets_that_took_it() {
        let (mut server, commands, slot) = capturing_server().await;
        let message = SyncCommitteeMessage {
            slot,
            beacon_block_root: Root::repeat_byte(1),
            validator_index: 9,
            signature: Default::default(),
        };
        let answers = vec![
            PublishOutcome::Published,
            no_peers(),
            PublishOutcome::Duplicate,
        ];
        let publish =
            publish_sync_committee_message(&mut server, vec![1, 4, 0, 2], message.clone());
        let (outcomes, published) = answering(commands, answers, publish).await;

        assert_eq!(
            outcomes,
            [
                (1, PublishOutcome::Published),
                (
                    4,
                    PublishOutcome::Failed("the subnet is out of range".to_string())
                ),
                (0, no_peers()),
                (2, not_known_sent()),
            ]
        );
        let seen: Vec<bool> = (0..5)
            .map(|subnet| server.seen_sync_messages.contains(slot, 9, subnet))
            .collect();
        assert_eq!(seen, [false, true, false, false, false]);
        let mut pool = server.sync_committee_pool.lock().unwrap();
        for (topic, awaited) in published.into_iter().zip([false, false, true]) {
            let id = published_message_id(&IdentTopic::new(topic).hash(), &message.to_ssz());
            assert_eq!(pool.take_duplicate_relay(&id.0).is_some(), awaited);
        }
    }

    #[tokio::test]
    async fn a_message_for_a_slot_no_held_digest_covers_is_not_published() {
        let (config, gloas) = config_with_boundary();
        let mut server = unconnected_beacon_server(config, 0).await;
        apply(&mut server, gloas - 20);
        // A slot past the boundary names a digest nobody holds yet.
        let slot = (gloas + 5) * slots_per_epoch();
        let message = SyncCommitteeMessage {
            slot,
            beacon_block_root: Root::repeat_byte(1),
            validator_index: 9,
            signature: Default::default(),
        };
        let outcomes = publish_sync_committee_message(&mut server, vec![1], message).await;
        assert!(matches!(&outcomes[..], [(1, PublishOutcome::Failed(_))]));
        assert!(!server.seen_sync_messages.contains(slot, 9, 1));
    }

    #[tokio::test]
    async fn a_contribution_is_marked_seen_unless_its_publish_failed() {
        for (answer, told, seen) in [
            (no_peers(), no_peers(), false),
            (PublishOutcome::Published, PublishOutcome::Published, true),
            (PublishOutcome::Duplicate, not_known_sent(), false),
        ] {
            let (mut server, commands, slot) = capturing_server().await;
            let signed = SignedContributionAndProof {
                message: ContributionAndProof {
                    aggregator_index: 4,
                    contribution: SyncCommitteeContribution {
                        slot,
                        beacon_block_root: Root::repeat_byte(1),
                        subcommittee_index: 2,
                        aggregation_bits: one_bit(),
                        signature: Default::default(),
                    },
                    selection_proof: Default::default(),
                },
                signature: Default::default(),
            };
            let publish = publish_sync_committee_contribution(&mut server, signed.clone());
            let (outcome, published) = answering(commands, vec![answer.clone()], publish).await;
            assert_eq!(outcome, told);
            assert_eq!(
                server.seen_sync_contributions.verdict(&signed).is_err(),
                seen,
                "{answer:?}"
            );
            let topic = IdentTopic::new(published[0].clone());
            let id = published_message_id(&topic.hash(), &signed.to_ssz());
            let mut pool = server.sync_committee_pool.lock().unwrap();
            assert_eq!(
                pool.take_duplicate_relay(&id.0).is_some(),
                answer == PublishOutcome::Duplicate
            );
        }
    }

    #[tokio::test]
    async fn pruning_drops_slots_outside_the_retained_window() {
        let server = unconnected_beacon_server(Config::mainnet(), 0).await;
        let wall = server.wire.beacon().expect("beacon wire").wall_slot();
        let old = wall - RETAINED_SLOTS - 10;
        let root = Root::repeat_byte(1);
        let contribution = |slot| SyncCommitteeContribution {
            slot,
            beacon_block_root: root,
            subcommittee_index: 0,
            aggregation_bits: one_bit(),
            signature: Default::default(),
        };
        {
            let mut pool = server.sync_committee_pool.lock().unwrap();
            // Newest first: an insert prunes what trails its own slot.
            pool.insert_contribution(contribution(wall));
            pool.insert_contribution(contribution(old));
        }
        prune_sync_committee_pool(&server);
        let pool = server.sync_committee_pool.lock().unwrap();
        assert!(pool.contribution(old, root, 0).is_none());
        assert!(pool.contribution(wall, root, 0).is_some());
    }

    // -- A peer's copy racing the Beacon API's publish of the same object --

    /// What the Beacon API submits, on one topic.
    #[derive(Clone)]
    enum Submission {
        Message {
            message: SyncCommitteeMessage,
            subnet_id: u64,
            seats: Vec<(u64, usize)>,
        },
        Contribution(Box<SignedContributionAndProof>),
    }

    impl Submission {
        /// The gossip message a peer sends of it.
        fn gossip(&self, digest: ForkDigest) -> (MessageId, gossipsub::Message) {
            let (topic, ssz) = match self {
                Self::Message {
                    message, subnet_id, ..
                } => (
                    topics::sync_committee_topic_name(digest, *subnet_id),
                    message.to_ssz(),
                ),
                Self::Contribution(signed) => (
                    topics::topic_name(digest, topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF),
                    signed.to_ssz(),
                ),
            };
            let topic = IdentTopic::new(topic).hash();
            let message = gossipsub::Message {
                source: None,
                data: compress_message(&ssz),
                sequence_number: None,
                topic: topic.clone(),
            };
            (published_message_id(&topic, &ssz), message)
        }

        /// Admit it as the Beacon API's route does, every other check passed:
        /// whether it is to be published.
        fn admit(&self, pool: &SharedSyncCommitteePool) -> Result<(), Outcome> {
            let mut pool = pool.lock().unwrap();
            let admitted = match self {
                Self::Message {
                    message,
                    subnet_id,
                    seats,
                } => pool.admit_submitted_message(message, *subnet_id, seats, Ok(())),
                Self::Contribution(signed) => pool.admit_submitted_contribution(signed, Ok(())),
            };
            admitted.map(|_| ())
        }

        /// The verdict on it submitted again, once admitted and not to be
        /// published again.
        fn seen_again(&self) -> Result<(), Outcome> {
            Err(Outcome::Ignore(match self {
                Self::Message { .. } => IgnoreReason::AlreadySeen,
                Self::Contribution(_) => IgnoreReason::CoveredBits,
            }))
        }

        /// Whether the pool holds it as one no peer has yet.
        fn unbroadcast(&self, pool: &SharedSyncCommitteePool) -> bool {
            let pool = pool.lock().unwrap();
            match self {
                Self::Message {
                    message, subnet_id, ..
                } => pool.holds_unbroadcast_message(message, *subnet_id),
                Self::Contribution(signed) => pool.holds_unbroadcast_contribution(signed),
            }
        }

        /// Another object for its key: the same validator over another root,
        /// the same aggregator with one participant more.
        fn conflicting(&self) -> Self {
            let mut other = self.clone();
            match &mut other {
                Self::Message { message, .. } => {
                    message.beacon_block_root = Root::repeat_byte(0x42);
                }
                Self::Contribution(signed) => {
                    let bits = &mut signed.message.contribution.aggregation_bits;
                    bits.set(1, true).expect("position 1 exists");
                }
            }
            other
        }

        /// Publish it as the Beacon API's route does, off the test's task.
        fn publish(&self, p2p: &RpcToP2PRef) -> tokio::task::JoinHandle<PublishOutcome> {
            let (submission, p2p) = (self.clone(), p2p.clone());
            tokio::spawn(async move {
                match submission {
                    Self::Message {
                        message, subnet_id, ..
                    } => {
                        let asked = vec![subnet_id];
                        let outcomes = p2p
                            .publish_sync_committee_message_reporting(asked, message)
                            .await
                            .expect("the actor runs");
                        let [(answered, outcome)] = &outcomes[..] else {
                            panic!("one subnet asked for, one answered");
                        };
                        assert_eq!(*answered, subnet_id);
                        outcome.clone()
                    }
                    Self::Contribution(signed) => p2p
                        .publish_sync_committee_contribution_reporting(*signed)
                        .await
                        .expect("the actor runs"),
                }
            })
        }

        /// The positions pooled for its root and subcommittee.
        fn pooled(&self, pool: &SharedSyncCommitteePool) -> Vec<usize> {
            let (slot, root, subcommittee) = match self {
                Self::Message {
                    message, subnet_id, ..
                } => (message.slot, message.beacon_block_root, *subnet_id),
                Self::Contribution(signed) => {
                    let contribution = &signed.message.contribution;
                    (
                        contribution.slot,
                        contribution.beacon_block_root,
                        contribution.subcommittee_index,
                    )
                }
            };
            let held = pool.lock().unwrap().contribution(slot, root, subcommittee);
            held.map_or_else(Vec::new, |held| {
                (0..sync_subcommittee_size())
                    .filter(|&position| held.aggregation_bits.get(position).unwrap())
                    .collect()
            })
        }

        /// The positions it sets where it is pooled.
        fn positions(&self) -> Vec<usize> {
            match self {
                Self::Message {
                    subnet_id, seats, ..
                } => seats
                    .iter()
                    .filter(|(subnet, _)| subnet == subnet_id)
                    .map(|&(_, position)| position)
                    .collect(),
                Self::Contribution(signed) => (0..sync_subcommittee_size())
                    .filter(|&position| {
                        let bits = &signed.message.contribution.aggregation_bits;
                        bits.get(position).unwrap()
                    })
                    .collect(),
            }
        }
    }

    /// A started server a second into a slot whose sync committee its head
    /// state knows, with the test in gossipsub's place: what the actor asks of
    /// the swarm lands in `commands`, and [`Self::deliver`] is what a peer
    /// sends.
    struct Live {
        actor: ActorRef<P2PServer>,
        p2p: RpcToP2PRef,
        pool: SharedSyncCommitteePool,
        /// What the stateful checks of each of `submissions` draw from.
        permits: [Arc<Semaphore>; 2],
        commands: UnboundedReceiver<SwarmCommand>,
        /// The digest the slot is scheduled for.
        digest: ForkDigest,
        /// The next epoch's, which is held too when it is another one.
        next_digest: ForkDigest,
        /// A valid message and a valid contribution for the slot.
        submissions: [Submission; 2],
    }

    /// The registry of [`live`]'s head state: position `p` of the committee
    /// is validator `p % MEMBERS`, so each member holds several seats on every
    /// subnet.
    const MEMBERS: usize = 64;

    async fn live() -> Live {
        live_under(Config::mainnet()).await
    }

    /// [`live`] in the second fulu epoch of `config`.
    async fn live_under(mut config: Config) -> Live {
        let epoch = config.fulu_fork_epoch + 1;
        let slot = epoch * slots_per_epoch();
        let slot_secs = config.slot_duration_ms / 1_000;
        config.genesis_time = unix_now_ms() / 1_000 - slot * slot_secs - 1;

        let mut state = with_signing_validators_at(ForkName::Fulu, MEMBERS);
        let pubkeys: Vec<_> = (0..MEMBERS as u64)
            .map(|index| state.validator(index).expect("registered").pubkey)
            .collect();
        let committee = SyncCommittee {
            pubkeys: (0..sync_committee_size())
                .map(|position| pubkeys[position % MEMBERS])
                .collect::<Vec<_>>()
                .try_into()
                .expect("the committee's exact length"),
            aggregate_pubkey: Default::default(),
        };
        let (current, next) = state.sync_committees_mut().expect("fulu has committees");
        *current = committee.clone();
        *next = committee;
        state.apply_pending_mutations();
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.slot = slot;

        let mut server = unconnected_beacon_server(config.clone(), 0).await;
        apply(&mut server, epoch);
        let submissions = [
            a_message(&state, &config, slot),
            a_contribution(&state, &config, slot),
        ];
        let head = server.store.head().expect("head root");
        server
            .store
            .insert_state(head, state)
            .expect("insert head state");
        let (swarm_handle, commands) = SwarmHandle::capturing();
        server.swarm_handle = swarm_handle;
        let pool = server.sync_committee_pool.clone();
        let permits = [
            server.sync_message_validation_permits.clone(),
            server.sync_validation_permits.clone(),
        ];
        let wire = server.wire.beacon().expect("beacon wire");
        assert_eq!(wire.wall_slot(), slot);
        let digest = wire.publish_digest(slot).expect("held");
        let next_digest = wire.digest_for_slot(slot + slots_per_epoch());
        assert!(wire.holds_digest(next_digest));
        let actor = server.start();
        Live {
            p2p: actor.to_rpc_to_p2p_ref(),
            actor,
            pool,
            permits,
            commands,
            digest,
            next_digest,
            submissions,
        }
    }

    fn a_message(state: &BeaconState, config: &Config, slot: Slot) -> Submission {
        let validator_index = 3;
        let beacon_block_root = Root::repeat_byte(7);
        let signing_root = sync_committee_message_signing_root(
            config,
            state.genesis_validators_root(),
            slot,
            beacon_block_root,
        );
        let pubkey = state.validator(validator_index).expect("registered").pubkey;
        let committee = sync_committee_for_slot(state, slot).expect("in the head's period");
        Submission::Message {
            message: SyncCommitteeMessage {
                slot,
                beacon_block_root,
                validator_index,
                signature: sign_for(validator_index as usize, signing_root),
            },
            subnet_id: 1,
            seats: sync_committee_seats(committee, &pubkey),
        }
    }

    /// A contribution of two participants from a member its selection proof
    /// selects, on another root than [`a_message`]'s.
    fn a_contribution(state: &BeaconState, config: &Config, slot: Slot) -> Submission {
        let gvr = state.genesis_validators_root();
        let subcommittee_index = 2;
        let beacon_block_root = Root::repeat_byte(8);
        let selection_root =
            sync_selection_proof_signing_root(config, gvr, slot, subcommittee_index);
        let (aggregator, selection_proof) = (0..MEMBERS)
            .map(|validator| (validator, sign_for(validator, selection_root)))
            .find(|(_, proof)| is_sync_committee_aggregator(proof))
            .expect("one of 64 members is selected");
        let signing_root =
            sync_committee_message_signing_root(config, gvr, slot, beacon_block_root);
        let mut aggregation_bits = SyncSubcommitteeBits::default();
        let mut signatures = Vec::new();
        for position in [0, 5] {
            aggregation_bits.set(position, true).expect("in range");
            // The subcommittee's size is a multiple of `MEMBERS`, so a position
            // names the same member on every subnet.
            signatures.push(sign_for(position % MEMBERS, signing_root));
        }
        let message = ContributionAndProof {
            aggregator_index: aggregator as u64,
            contribution: SyncCommitteeContribution {
                slot,
                beacon_block_root,
                subcommittee_index,
                aggregation_bits,
                signature: bls_aggregate_signatures(&signatures)
                    .expect("valid signatures")
                    .expect("not the point at infinity"),
            },
            selection_proof,
        };
        let envelope_root = contribution_and_proof_signing_root(config, gvr, &message);
        Submission::Contribution(Box::new(SignedContributionAndProof {
            signature: sign_for(aggregator, envelope_root),
            message,
        }))
    }

    impl Live {
        /// A peer's copy of `submission` arrives, through the swarm event the
        /// actor takes in production.
        fn deliver(&self, submission: &Submission) -> MessageId {
            self.deliver_under(self.digest, submission)
        }

        /// [`Self::deliver`] on the topic of `digest`.
        fn deliver_under(&self, digest: ForkDigest, submission: &Submission) -> MessageId {
            let (message_id, message) = submission.gossip(digest);
            self.actor
                .send(WrappedSwarmEvent(AdapterEvent::Swarm(
                    SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                        propagation_source: PeerId::random(),
                        message_id: message_id.clone(),
                        message,
                    })),
                )))
                .expect("the actor runs");
            message_id
        }

        async fn next_command(&mut self) -> SwarmCommand {
            tokio::time::timeout(Duration::from_secs(10), self.commands.recv())
                .await
                .expect("the actor asks something of the swarm")
                .expect("the actor runs")
        }

        /// The next command, a publish: its message id and where to answer it.
        async fn next_publish(&mut self) -> (MessageId, oneshot::Sender<PublishOutcome>) {
            let SwarmCommand::Publish {
                topic,
                data,
                outcome_tx: Some(outcome_tx),
            } = self.next_command().await
            else {
                panic!("expected a publish that asks for its outcome");
            };
            let ssz = decompress_message(&data).expect("valid snappy");
            (published_message_id(&topic.hash(), &ssz), outcome_tx)
        }

        /// The next command, a verdict: for which message, and what. Gossipsub
        /// still holds the message, and so takes its relay when it is owed one.
        async fn next_verdict(&mut self) -> (MessageId, MessageAcceptance) {
            let (message_id, acceptance, owed_relay) = self.next_report().await;
            if let Some(owed_relay) = owed_relay {
                owed_relay.confirm(&message_id);
            }
            (message_id, acceptance)
        }

        /// The next command, a verdict, not answered: for which message, what,
        /// and the submission its relay is for.
        async fn next_report(&mut self) -> (MessageId, MessageAcceptance, Option<OwedRelay>) {
            match self.next_command().await {
                SwarmCommand::ReportValidation {
                    message_id,
                    acceptance,
                    ..
                } => (message_id, acceptance, None),
                SwarmCommand::RelayCopy {
                    message_id,
                    owed_relay,
                    ..
                } => (message_id, MessageAcceptance::Accept, Some(owed_relay)),
                _ => panic!("expected a verdict"),
            }
        }

        /// Submit `submission` as the Beacon API's route does, which publishes
        /// it, and have gossipsub answer that publish with `answer`. What the
        /// route is told.
        async fn submit(
            &mut self,
            submission: &Submission,
            answer: PublishOutcome,
        ) -> PublishOutcome {
            assert_eq!(submission.admit(&self.pool), Ok(()));
            let publish = submission.publish(&self.p2p);
            let (published, answer_tx) = self.next_publish().await;
            assert_eq!(published, submission.gossip(self.digest).0);
            answer_tx.send(answer).expect("waited for");
            publish.await.expect("answered")
        }
    }

    /// Occupies the runtime's one blocking thread until dropped, so no
    /// stateful check runs meanwhile.
    fn hold_stateful_checks() -> std::sync::mpsc::Sender<()> {
        let (release, held) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || held.recv());
        release
    }

    fn with_one_blocking_thread(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .expect("the runtime builds")
            .block_on(test);
    }

    /// A peer's copy is in validation when the Beacon API publishes the same
    /// object: gossipsub refuses the publish as a duplicate, which is told as a
    /// failure, and the copy's verdict, though its key is taken, relays it in
    /// that publish's place and settles it. One relay, and one insertion, by the
    /// submission, on both topics, whether the copy went past the seen rules
    /// before or after the submission took its key.
    #[test]
    fn a_copy_in_validation_when_its_object_is_published_is_relayed_once() {
        with_one_blocking_thread(async {
            for (index, first_the_copy) in [(0, false), (0, true), (1, false), (1, true)] {
                let mut live = live().await;
                let submission = live.submissions[index].clone();
                let checks = hold_stateful_checks();
                let copy = live.deliver(&submission);
                if first_the_copy {
                    // Its triage is done, and its checks wait for the thread.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let told = live.submit(&submission, PublishOutcome::Duplicate).await;
                assert_eq!(told, not_known_sent());
                assert!(submission.unbroadcast(&live.pool), "relayed by nobody yet");
                assert!(live.commands.try_recv().is_err(), "still in validation");

                drop(checks);
                let verdict = live.next_verdict().await;
                assert_eq!(verdict, (copy, MessageAcceptance::Accept));
                assert!(!submission.unbroadcast(&live.pool));
                assert_eq!(submission.pooled(&live.pool), submission.positions());
                assert_eq!(submission.admit(&live.pool), submission.seen_again());
                assert!(live.commands.try_recv().is_err(), "one verdict per copy");
            }
        });
    }

    /// The Beacon API admits an object while a peer's copy of it, which came
    /// before any key was taken, is in validation, and has not asked for its
    /// publish yet when the verdict comes. The verdict relays the copy for it,
    /// once, and pools nothing more; the publish that follows is a duplicate of
    /// that copy, which is told as such and not as a failure.
    #[test]
    fn a_copy_in_validation_when_its_object_is_admitted_is_relayed_once() {
        with_one_blocking_thread(async {
            let mut live = live().await;
            for submission in live.submissions.clone() {
                let checks = hold_stateful_checks();
                let copy = live.deliver(&submission);
                // Its triage is done, and its checks wait for the thread.
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert_eq!(submission.admit(&live.pool), Ok(()));
                assert!(submission.unbroadcast(&live.pool));

                drop(checks);
                let verdict = live.next_verdict().await;
                assert_eq!(verdict, (copy.clone(), MessageAcceptance::Accept));
                assert!(!submission.unbroadcast(&live.pool));
                assert_eq!(submission.pooled(&live.pool), submission.positions());

                let publish = submission.publish(&live.p2p);
                let (published, answer) = live.next_publish().await;
                assert_eq!(published, copy);
                answer.send(PublishOutcome::Duplicate).expect("waited for");
                assert_eq!(publish.await.expect("answered"), PublishOutcome::Duplicate);
                assert_eq!(submission.admit(&live.pool), submission.seen_again());
            }
            assert!(live.commands.try_recv().is_err(), "one verdict per copy");
        });
    }

    /// The copy is behind the publish in the actor's mailbox. Its key is taken,
    /// by the submission it copies, which is still owed its publish: so it goes
    /// on to its verdict, which relays it and pools nothing.
    #[test]
    fn a_copy_waiting_behind_its_publish_is_relayed_once() {
        with_one_blocking_thread(async {
            let mut live = live().await;
            for submission in live.submissions.clone() {
                assert_eq!(submission.admit(&live.pool), Ok(()));
                let publish = submission.publish(&live.p2p);
                let (published, answer) = live.next_publish().await;
                let copy = live.deliver(&submission);
                assert_eq!(published, copy);
                answer.send(PublishOutcome::Duplicate).expect("waited for");
                let verdict = live.next_verdict().await;
                assert_eq!(verdict, (copy, MessageAcceptance::Accept));
                assert_eq!(publish.await.expect("answered"), not_known_sent());
                assert!(!submission.unbroadcast(&live.pool));
                assert_eq!(submission.pooled(&live.pool), submission.positions());
            }
            assert!(live.commands.try_recv().is_err(), "one verdict per copy");
        });
    }

    /// A slot's messages arriving together, more of them than the pool they
    /// used to share had permits, with no thread free to check any: all wait,
    /// none is ignored, and each gets its own verdict once checked in a batch
    /// with forged ones.
    #[test]
    fn a_burst_of_messages_waits_and_each_gets_its_own_verdict() {
        with_one_blocking_thread(async {
            let mut live = live().await;
            let Submission::Message { message, seats, .. } = live.submissions[0].clone() else {
                unreachable!("the first is a message");
            };
            let signer = message.validator_index;
            let checks = hold_stateful_checks();
            let mut signed_by = HashMap::new();
            for validator_index in 0..MEMBERS as u64 {
                for subnet_id in 0..SYNC_COMMITTEE_SUBNET_COUNT as u64 {
                    // Only `signer`'s own carries a signature of its sender's.
                    let copy = live.deliver(&Submission::Message {
                        message: SyncCommitteeMessage {
                            validator_index,
                            ..message.clone()
                        },
                        subnet_id,
                        seats: seats.clone(),
                    });
                    signed_by.insert(copy, validator_index == signer);
                }
            }
            assert!(signed_by.len() > crate::SYNC_VALIDATION_PERMITS);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(live.commands.try_recv().is_err(), "nothing is judged yet");

            drop(checks);
            for _ in 0..signed_by.len() {
                let (copy, acceptance) = live.next_verdict().await;
                let expected = match signed_by.remove(&copy) {
                    Some(true) => MessageAcceptance::Accept,
                    Some(false) => MessageAcceptance::Reject,
                    None => panic!("a second verdict for one message"),
                };
                assert_eq!(acceptance, expected);
            }
            assert!(signed_by.is_empty());
        });
    }

    /// A peer's copy came while no validation permit was free, so it was
    /// ignored, and gossipsub dropped it and keeps its id. The same object
    /// submitted after that is refused as a duplicate on every publish, with no
    /// copy left to relay: each is told it failed, and the object stays pooled,
    /// once, and owed its publish.
    #[test]
    fn an_object_whose_copy_was_ignored_before_it_came_is_never_told_published() {
        with_one_blocking_thread(async {
            let mut live = live().await;
            for (submission, permits) in live.submissions.clone().iter().zip(live.permits.clone()) {
                let every_permit = permits.available_permits() as u32;
                let overload = permits.acquire_many_owned(every_permit);
                let overload = overload.await.expect("never closed");
                let copy = live.deliver(submission);
                let verdict = live.next_verdict().await;
                assert_eq!(verdict, (copy, MessageAcceptance::Ignore));
                drop(overload);

                for _ in 0..2 {
                    let told = live.submit(submission, PublishOutcome::Duplicate).await;
                    assert_eq!(told, not_known_sent());
                    assert!(submission.unbroadcast(&live.pool));
                }
                assert_eq!(submission.pooled(&live.pool), submission.positions());
            }
            assert!(live.commands.try_recv().is_err(), "nothing is relayed");
        });
    }

    /// A copy's verdict accepts it after gossipsub dropped it from its message
    /// cache, so it is relayed to nobody. The submission it copies stays owed
    /// its publish, whether that publish came before the verdict or comes after
    /// it, and is told it failed.
    #[test]
    fn a_copy_gossipsub_dropped_before_its_verdict_settles_nothing() {
        with_one_blocking_thread(async {
            for published_first in [true, false] {
                let mut live = live().await;
                for submission in live.submissions.clone() {
                    let checks = hold_stateful_checks();
                    let copy = live.deliver(&submission);
                    if published_first {
                        let told = live.submit(&submission, PublishOutcome::Duplicate).await;
                        assert_eq!(told, not_known_sent());
                    } else {
                        assert_eq!(submission.admit(&live.pool), Ok(()));
                    }
                    drop(checks);
                    let (relayed, acceptance, owed_relay) = live.next_report().await;
                    assert_eq!((relayed, acceptance), (copy, MessageAcceptance::Accept));
                    drop(owed_relay.expect("the submission's relay"));
                    assert!(submission.unbroadcast(&live.pool));

                    if !published_first {
                        let publish = submission.publish(&live.p2p);
                        let (_, answer) = live.next_publish().await;
                        answer.send(PublishOutcome::Duplicate).expect("waited for");
                        assert_eq!(publish.await.expect("answered"), not_known_sent());
                    }
                    let told = live.submit(&submission, PublishOutcome::Duplicate).await;
                    assert_eq!(told, not_known_sent());
                    assert!(submission.unbroadcast(&live.pool));
                    assert_eq!(submission.pooled(&live.pool), submission.positions());
                }
            }
        });
    }

    /// Ahead of a fork's boundary this node is on the topics of both digests.
    /// The same object on the next digest's topic is another gossip message: it
    /// is not relayed, and the object stays owed its publish on the digest its
    /// slot is scheduled for, where a copy settles it.
    #[test]
    fn a_copy_on_the_other_held_digest_leaves_the_publish_owed() {
        with_one_blocking_thread(async {
            let mut live = live_ahead_of_a_fork().await;
            for submission in live.submissions.clone() {
                assert_eq!(live.submit(&submission, no_peers()).await, no_peers());

                let other = live.deliver_under(live.next_digest, &submission);
                let (reported, acceptance, owed_relay) = live.next_report().await;
                assert_eq!(reported, other);
                assert_ne!(acceptance, MessageAcceptance::Accept);
                assert!(owed_relay.is_none());
                assert!(submission.unbroadcast(&live.pool));

                let copy = live.deliver(&submission);
                assert_ne!(copy, other);
                let verdict = live.next_verdict().await;
                assert_eq!(verdict, (copy, MessageAcceptance::Accept));
                assert!(!submission.unbroadcast(&live.pool));
                assert_eq!(submission.pooled(&live.pool), submission.positions());
                assert_eq!(submission.admit(&live.pool), submission.seen_again());
            }
        });
    }

    /// [`live`] in the last epoch before a fork, on the topics of both digests.
    async fn live_ahead_of_a_fork() -> Live {
        let config = Config::mainnet();
        let gloas = config.fulu_fork_epoch + 2;
        let live = live_under(config.with_fork_epoch(ForkName::Gloas, gloas)).await;
        assert_ne!(live.digest, live.next_digest);
        live
    }

    /// As above, with the copy on the next digest's topic there first, before
    /// the Beacon API submits the object. It is valid but for its topic, and
    /// takes no key: the submission after it is admitted, pooled, and published
    /// on the digest its slot is scheduled for.
    #[test]
    fn a_copy_on_the_other_held_digest_does_not_keep_its_object_from_being_submitted() {
        with_one_blocking_thread(async {
            let mut live = live_ahead_of_a_fork().await;
            for submission in live.submissions.clone() {
                let other = live.deliver_under(live.next_digest, &submission);
                let (reported, acceptance, owed_relay) = live.next_report().await;
                assert_eq!(reported, other);
                assert!(owed_relay.is_none());
                assert_ne!(acceptance, MessageAcceptance::Accept);
                assert!(submission.pooled(&live.pool).is_empty());

                let sent = PublishOutcome::Published;
                assert_eq!(live.submit(&submission, sent.clone()).await, sent);
                assert!(!submission.unbroadcast(&live.pool));
                assert_eq!(submission.pooled(&live.pool), submission.positions());
                assert_eq!(submission.admit(&live.pool), submission.seen_again());
            }
            assert!(live.commands.try_recv().is_err(), "one verdict per copy");
        });
    }

    /// What the tests above take gossipsub to do, asked of gossipsub itself: a
    /// peer sends this node three messages, and it knows each by its id from its
    /// arrival, so it refuses to publish any of them. It relays the one it still
    /// holds, which settles its submission. It has nothing left to relay of the
    /// one it was told to ignore before the submission came, nor of the one its
    /// message cache dropped waiting for a verdict, and an accept of either
    /// settles nothing.
    #[tokio::test]
    async fn gossipsub_refuses_a_publish_of_a_copy_it_will_never_relay() {
        let (mut peer, mut node) = (beacon_swarm(1), beacon_swarm(2));
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await
                && address.iter().any(|part| matches!(part, Protocol::Tcp(_)))
            {
                break address;
            }
        };
        peer.dial(address).expect("the dial is taken");

        let pool = SharedSyncCommitteePool::default();
        let [ignored, relayed, expired] = [1, 2, 3].map(one_participant);
        let id_of = |signed: &SignedContributionAndProof| {
            contribution_under(SWARM_DIGEST, &signed.to_ssz()).1
        };
        let kind = topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF;
        let ignore = |node: &mut Swarm<Behaviour>, signed, source| {
            let command = SwarmCommand::ReportValidation {
                message_id: id_of(signed),
                propagation_source: source,
                acceptance: MessageAcceptance::Ignore,
                kind,
            };
            execute_command(node, command);
        };
        let relay = |node: &mut Swarm<Behaviour>, signed: &SignedContributionAndProof, source| {
            let owed_relay = OwedRelay {
                pool: pool.clone(),
                submitted: Submitted::Contribution(Box::new(signed.clone())),
            };
            let command = SwarmCommand::RelayCopy {
                message_id: id_of(signed),
                propagation_source: source,
                kind,
                owed_relay,
            };
            execute_command(node, command);
        };
        // Submits it, has gossipsub refuse its publish, and accepts the peer's
        // copy: whether the publish is still owed.
        let owed_after_an_accept =
            |node: &mut Swarm<Behaviour>, signed: &SignedContributionAndProof, source| {
                let admitted = pool
                    .lock()
                    .unwrap()
                    .admit_submitted_contribution(signed, Ok(()));
                assert!(admitted.is_ok());
                let (outcome_tx, mut outcome_rx) = oneshot::channel();
                let command = SwarmCommand::Publish {
                    topic: contribution_under(SWARM_DIGEST, &[]).0,
                    data: compress_message(&signed.to_ssz()),
                    outcome_tx: Some(outcome_tx),
                };
                execute_command(node, command);
                let outcome = outcome_rx.try_recv().expect("answered at once");
                assert_eq!(outcome, PublishOutcome::Duplicate);
                relay(node, signed, source);
                pool.lock().unwrap().holds_unbroadcast_contribution(signed)
            };

        let mut unsent = vec![&ignored, &relayed, &expired];
        let mut sources = HashMap::new();
        let arrivals = async {
            while sources.len() < 3 {
                // Refused until the peers have told each other their topics.
                unsent.retain(|signed| {
                    let (topic, _) = contribution_under(SWARM_DIGEST, &[]);
                    let data = compress_message(&signed.to_ssz());
                    let gossipsub = &mut peer.behaviour_mut().gossipsub;
                    gossipsub.publish(topic, data).is_err()
                });
                let event = tokio::select! {
                    _ = peer.select_next_some() => continue,
                    () = tokio::time::sleep(Duration::from_millis(10)) => continue,
                    event = node.select_next_some() => event,
                };
                let SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                    propagation_source: source,
                    message_id,
                    ..
                })) = event
                else {
                    continue;
                };
                // Answered on arrival, so no heartbeat comes in between.
                if message_id == id_of(&ignored) {
                    ignore(&mut node, &ignored, source);
                } else if message_id == id_of(&relayed) {
                    assert!(!owed_after_an_accept(&mut node, &relayed, source));
                }
                sources.insert(message_id, source);
            }
        };
        tokio::time::timeout(Duration::from_secs(10), arrivals)
            .await
            .expect("the peer's messages arrive");

        let source = sources[&id_of(&ignored)];
        assert!(owed_after_an_accept(&mut node, &ignored, source));

        // Gossipsub resets its heartbeat without asking to be woken for the
        // next one, so a swarm with nothing else to do has to be polled for it,
        // as the adapter's own ticks poll the node's.
        for _ in 0..40 {
            let tick = tokio::time::sleep(HEARTBEAT);
            tokio::pin!(tick);
            loop {
                tokio::select! {
                    () = &mut tick => break,
                    _ = node.select_next_some() => {}
                    _ = peer.select_next_some() => {}
                }
            }
        }
        let source = sources[&id_of(&expired)];
        assert!(owed_after_an_accept(&mut node, &expired, source));
    }

    /// The heartbeat of [`beacon_swarm`]'s gossipsub, whose message cache drops
    /// a message six of them after its arrival.
    const HEARTBEAT: Duration = Duration::from_millis(50);

    const SWARM_DIGEST: ForkDigest = [0x8c, 0x9f, 0x62, 0xfe];

    /// A swarm as a beacon node runs it, under [`SWARM_DIGEST`], on localhost,
    /// with its gossipsub's heartbeat alone made shorter.
    fn beacon_swarm(node_key_byte: u8) -> Swarm<Behaviour> {
        let wire = crate::WireConfig::Beacon(Box::new(BeaconWireConfig {
            fork_digest: SWARM_DIGEST,
            fork: ForkName::Fulu,
            config: Config::mainnet(),
            genesis_time: 1_606_824_023,
            genesis_validators_root: Root::ZERO,
            custody_columns: Vec::new(),
            custody_group_count: ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT,
            custody_since_slot: 0,
            attached_validators: Default::default(),
            attestation_subnets: Vec::new(),
        }));
        let filter = crate::subscription_filter::Allowlist::for_wire(&wire);
        let built = crate::build_swarm(crate::SwarmConfig {
            node_key: vec![node_key_byte; 32],
            bootnodes: Vec::new(),
            listening_socket: "127.0.0.1:0".parse().expect("valid socket"),
            target_peers: crate::discovery::DEFAULT_DISCOVERY_TARGET_PEERS,
            agent_version: "ethlambda/test",
            wire,
        });
        let mut swarm = built.expect("the swarm builds").swarm;

        let seen_ttl = crate::beacon::swarm::seen_ttl(&Config::mainnet());
        let config = gossipsub::ConfigBuilder::from(crate::gossipsub_config(seen_ttl, true))
            .heartbeat_interval(HEARTBEAT)
            .heartbeat_initial_delay(Duration::ZERO)
            .build()
            .expect("valid config");
        let anonymous = gossipsub::MessageAuthenticity::Anonymous;
        let mut gossipsub =
            crate::Gossipsub::new_with_subscription_filter(anonymous, config, filter)
                .expect("valid config");
        let (topic, _) = contribution_under(SWARM_DIGEST, &[]);
        gossipsub.subscribe(&topic).expect("a topic of this node's");
        swarm.behaviour_mut().gossipsub = gossipsub;
        swarm
    }

    /// A contribution of `aggregator`'s over a root of its own, so that it
    /// covers no other's.
    fn one_participant(aggregator: u8) -> SignedContributionAndProof {
        SignedContributionAndProof {
            message: ContributionAndProof {
                aggregator_index: u64::from(aggregator),
                contribution: SyncCommitteeContribution {
                    slot: 1,
                    beacon_block_root: Root::repeat_byte(aggregator),
                    subcommittee_index: 2,
                    aggregation_bits: one_bit(),
                    signature: Default::default(),
                },
                selection_proof: Default::default(),
            },
            signature: Default::default(),
        }
    }

    /// The Beacon API admitted an object and the actor has not published it
    /// yet. A peer's object that conflicts with it is ignored and never
    /// pooled. A copy of it goes on past the seen rules although its key is
    /// taken, and is relayed in its place, not pooled again; the publish that
    /// follows is a duplicate of that copy.
    #[test]
    fn a_copy_ahead_of_its_publish_is_relayed_and_a_conflicting_object_is_not() {
        with_one_blocking_thread(async {
            let mut live = live().await;
            for submission in live.submissions.clone() {
                assert_eq!(submission.admit(&live.pool), Ok(()));
                let other = submission.conflicting();
                let conflicting = live.deliver(&other);
                let verdict = live.next_verdict().await;
                assert_eq!(verdict, (conflicting, MessageAcceptance::Ignore));
                assert!(submission.unbroadcast(&live.pool));

                let copy = live.deliver(&submission);
                let verdict = live.next_verdict().await;
                assert_eq!(verdict, (copy.clone(), MessageAcceptance::Accept));
                assert!(!submission.unbroadcast(&live.pool));

                let publish = submission.publish(&live.p2p);
                let (published, answer) = live.next_publish().await;
                assert_eq!(published, copy);
                answer.send(PublishOutcome::Duplicate).expect("waited for");
                assert_eq!(publish.await.expect("answered"), PublishOutcome::Duplicate);
                assert_eq!(submission.pooled(&live.pool), submission.positions());
                if let Submission::Message { .. } = other {
                    assert!(other.pooled(&live.pool).is_empty());
                }
                assert_eq!(submission.admit(&live.pool), submission.seen_again());
            }
            assert!(live.commands.try_recv().is_err(), "one verdict per copy");
        });
    }

    /// A publish no peer was there to take leaves the object in the pool, for
    /// this node's own blocks, and owed a publish: submitted again, it is
    /// published again and not pooled again. Once a peer has it, it is seen,
    /// and a peer's echo is ignored.
    #[test]
    fn an_object_no_peer_took_stays_pooled_and_is_published_again() {
        with_one_blocking_thread(async {
            let mut live = live().await;
            for submission in live.submissions.clone() {
                for (answered, unbroadcast) in
                    [(no_peers(), true), (PublishOutcome::Published, false)]
                {
                    assert_eq!(submission.admit(&live.pool), Ok(()), "{answered:?}");
                    assert_eq!(
                        submission.admit(&live.pool),
                        submission.seen_again(),
                        "held while it is being published"
                    );
                    let publish = submission.publish(&live.p2p);
                    let (_, answer) = live.next_publish().await;
                    answer.send(answered.clone()).expect("waited for");
                    assert_eq!(publish.await.expect("answered"), answered);
                    assert_eq!(submission.pooled(&live.pool), submission.positions());
                    assert_eq!(submission.unbroadcast(&live.pool), unbroadcast);
                }
                assert_eq!(submission.admit(&live.pool), submission.seen_again());
                let copy = live.deliver(&submission);
                let verdict = live.next_verdict().await;
                assert_eq!(verdict, (copy, MessageAcceptance::Ignore));
                assert_eq!(submission.pooled(&live.pool), submission.positions());
            }
        });
    }

    /// A publish no peer was there to take is owed one, and a peer's copy of
    /// the object is it: relayed, and not pooled again.
    #[test]
    fn a_copy_of_an_object_no_peer_took_is_relayed_in_its_place() {
        with_one_blocking_thread(async {
            let mut live = live().await;
            for submission in live.submissions.clone() {
                assert_eq!(submission.admit(&live.pool), Ok(()));
                let publish = submission.publish(&live.p2p);
                let (_, answer) = live.next_publish().await;
                answer.send(no_peers()).expect("waited for");
                assert_eq!(publish.await.expect("answered"), no_peers());

                let copy = live.deliver(&submission);
                let verdict = live.next_verdict().await;
                assert_eq!(verdict, (copy, MessageAcceptance::Accept));
                assert_eq!(submission.pooled(&live.pool), submission.positions());
                assert!(!submission.unbroadcast(&live.pool));
                assert_eq!(submission.admit(&live.pool), submission.seen_again());
            }
            assert!(live.commands.try_recv().is_err(), "one verdict per copy");
        });
    }

    /// Gossipsub keeps a message's id before it tries the peers' queues, so
    /// once they were all full it refuses every later publish of the same bytes
    /// as a duplicate, although no peer has them. The retry is then told it
    /// failed, like the first attempt, no copy is awaited to be relayed, and the
    /// object stays owed a publish.
    #[test]
    fn a_retry_gossipsub_refuses_after_full_queues_is_told_it_failed() {
        with_one_blocking_thread(async {
            let mut live = live().await;
            for submission in live.submissions.clone() {
                assert_eq!(submission.admit(&live.pool), Ok(()));
                let publish = submission.publish(&live.p2p);
                let (message_id, answer) = live.next_publish().await;
                let full = publish_outcome(Err(PublishError::AllQueuesFull(4)));
                answer.send(full.clone()).expect("waited for");
                assert_eq!(publish.await.expect("answered"), full);

                for _ in 0..2 {
                    assert_eq!(submission.admit(&live.pool), Ok(()), "still owed");
                    let publish = submission.publish(&live.p2p);
                    let (again, answer) = live.next_publish().await;
                    assert_eq!(again, message_id);
                    answer.send(PublishOutcome::Duplicate).expect("waited for");
                    let outcome = publish.await.expect("answered");
                    assert!(outcome.failed(), "{outcome:?}: no peer has it");
                    assert!(submission.unbroadcast(&live.pool));
                    let awaited = live
                        .pool
                        .lock()
                        .unwrap()
                        .take_duplicate_relay(&message_id.0);
                    assert_eq!(awaited, None, "no copy is awaited");
                }
                assert_eq!(submission.pooled(&live.pool), submission.positions());
            }
        });
    }

    /// The caller of a publish stops waiting for it, as the HTTP request does
    /// at its timeout, before the swarm answers. The actor settles it all the
    /// same when the answer comes, and until then nothing about the object
    /// changes: it stays pooled, and held off from a second publish.
    #[test]
    fn a_publish_answered_after_its_caller_left_is_settled_by_the_actor() {
        with_one_blocking_thread(async {
            for (answered, admitted_again) in
                [(PublishOutcome::Published, false), (no_peers(), true)]
            {
                let mut live = live().await;
                for submission in live.submissions.clone() {
                    assert_eq!(submission.admit(&live.pool), Ok(()));
                    let publish = submission.publish(&live.p2p);
                    let (_, answer) = live.next_publish().await;
                    publish.abort();
                    assert!(publish.await.is_err(), "its caller is gone");
                    assert_eq!(submission.admit(&live.pool), submission.seen_again());
                    assert_eq!(submission.pooled(&live.pool), submission.positions());

                    answer.send(answered.clone()).expect("the actor waits");
                    let expected = if admitted_again {
                        Ok(())
                    } else {
                        submission.seen_again()
                    };
                    let settled = async {
                        loop {
                            let unbroadcast = submission.unbroadcast(&live.pool);
                            let held = submission.admit(&live.pool);
                            if unbroadcast == admitted_again && held == expected {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    };
                    tokio::time::timeout(Duration::from_secs(10), settled)
                        .await
                        .expect("the actor settles it");
                    assert_eq!(submission.pooled(&live.pool), submission.positions());
                }
            }
        });
    }

    /// The pool's record is read first at triage, so a key it alone holds is
    /// ignored there and never judged by the rules after the seen ones: a
    /// message with a bad signature, and a contribution whose proof selects
    /// nobody, which those rules reject. No stateful check can run here.
    #[test]
    fn a_key_only_the_pool_holds_is_ignored_at_triage() {
        with_one_blocking_thread(async {
            let mut live = live().await;
            let [message, contribution] = live.submissions.clone();
            let Submission::Message {
                message: mut forged,
                subnet_id,
                seats,
            } = message
            else {
                unreachable!("the first is the message")
            };
            let Submission::Contribution(mut unselected) = contribution else {
                unreachable!("the second is the contribution")
            };
            forged.signature = Default::default();
            unselected.message.selection_proof = sign_for(0, Root::ZERO);
            assert!(!is_sync_committee_aggregator(
                &unselected.message.selection_proof
            ));
            let unselected = Submission::Contribution(unselected);

            // With nothing admitted, the rule after the seen ones rejects it.
            let copy = live.deliver(&unselected);
            let verdict = live.next_verdict().await;
            assert_eq!(verdict, (copy, MessageAcceptance::Reject));

            let _no_stateful_check = hold_stateful_checks();
            {
                let mut pool = live.pool.lock().unwrap();
                assert!(pool.claim_message(forged.slot, forged.validator_index, subnet_id));
                let Submission::Contribution(admitted) = &live.submissions[1] else {
                    unreachable!("the second is the contribution")
                };
                assert_eq!(pool.claim_contribution(admitted), Ok(()));
            }
            let forged = Submission::Message {
                message: forged,
                subnet_id,
                seats,
            };
            for submission in [forged, unselected] {
                let copy = live.deliver(&submission);
                let verdict = live.next_verdict().await;
                assert_eq!(verdict, (copy, MessageAcceptance::Ignore));
            }
        });
    }
}
