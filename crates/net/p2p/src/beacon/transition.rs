//! Crossing fork-digest boundaries on a running node.
//!
//! [`ForkSchedule`](super::fork_schedule::ForkSchedule) says which digests the
//! node should hold at an epoch; this applies that to the swarm, the wire state
//! and discovery, and works out when to look again. Every fork activation and
//! every blob-parameter-only fork is a boundary, since both move the digest.
//!
//! [`apply`] is idempotent: it computes the target state from the epoch alone
//! and changes only what differs, so the first call at startup (which joins the
//! rest of a window the node started inside) and a call at a live crossing are
//! one code path, and a timer that fires twice does nothing the second time.

use std::time::Duration;

use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::constants::MAXIMUM_GOSSIP_CLOCK_DISPARITY;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{Epoch, ForkDigest};
use ethlambda_types::time::unix_now_ms;
use libp2p::gossipsub::IdentTopic;
use tracing::{error, info, warn};

use super::BeaconWire;
use super::topics::{self, BeaconTopics};
use crate::discovery::dial::save_served_enr;
use crate::{P2PServer, Wire, metrics};

/// How far before a boundary a peer may already be on the next digest and still
/// count as current: clocks disagree by up to the gossip clock disparity.
const BOUNDARY_CLOCK_SKEW: Duration = Duration::from_millis(MAXIMUM_GOSSIP_CLOCK_DISPARITY);

/// The topics [`apply`] joined and left, which it has also handed to the swarm.
/// Returned so the aggregator-subnet handling is observable in tests without a
/// second swarm.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Changes {
    pub(crate) subscribed: Vec<String>,
    pub(crate) unsubscribed: Vec<String>,
}

/// What a peer's `Status` digest says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatusDigest {
    /// The digest the wall clock calls for, or the next one within
    /// [`BOUNDARY_CLOCK_SKEW`] of its boundary: a peer on this chain.
    Current,
    /// The digest a boundary less than [`BOUNDARY_CLOCK_SKEW`] ago retired. Its
    /// clock may be slightly behind, or its `Status` may have crossed the
    /// boundary on the wire, so it is neither believed nor sent away yet.
    JustRetired,
    /// Any other: a peer on another network, or one that did not upgrade.
    Foreign,
}

/// Judge the fork digest a `Status` carries at `now_ms`.
///
/// Against the wall clock and the schedule, and nothing else. The digest this
/// node publishes under moves when its timer runs, and its head may be epochs
/// behind; a peer is not to be judged by either.
pub(crate) fn judge_status_digest(
    wire: &BeaconWire,
    digest: ForkDigest,
    now_ms: u64,
) -> StatusDigest {
    if is_syncable_digest(wire, digest, now_ms) {
        return StatusDigest::Current;
    }
    let skew_ms = BOUNDARY_CLOCK_SKEW.as_millis() as u64;
    let epoch_before = epoch_at_ms(
        &wire.config,
        wire.genesis_time,
        now_ms.saturating_sub(skew_ms),
    );
    if digest == wire.schedule.digest_at(epoch_before) {
        StatusDigest::JustRetired
    } else {
        StatusDigest::Foreign
    }
}

/// The fork digest the wall clock calls for at `now_ms`.
///
/// What this node advertises in its own `Status` and counts its peers'
/// subscriptions under, whatever digest its own timer has reached: a tick that
/// runs late must not have it announce, or look for peers on, a digest the
/// chain has left.
pub(crate) fn wall_clock_digest(wire: &BeaconWire, now_ms: u64) -> ForkDigest {
    let epoch = epoch_at_ms(&wire.config, wire.genesis_time, now_ms);
    wire.schedule.digest_at(epoch)
}

/// Whether a peer whose `Status` carries `digest` is one to range-sync from.
///
/// Answering a `Status` at any held digest is courtesy; syncing is a choice.
/// After a boundary a peer still on the previous digest has not upgraded, so
/// its chain is not the one being followed. Only the current digest qualifies,
/// or the next one within [`BOUNDARY_CLOCK_SKEW`] of its boundary, for a peer
/// whose clock is slightly ahead of ours.
pub(crate) fn is_syncable_digest(wire: &BeaconWire, digest: ForkDigest, now_ms: u64) -> bool {
    let epoch = epoch_at_ms(&wire.config, wire.genesis_time, now_ms);
    if digest == wire.schedule.digest_at(epoch) {
        return true;
    }
    wire.schedule
        .next_boundary_after(epoch)
        .is_some_and(|next| {
            next.digest == digest
                && delay_until_epoch(
                    &wire.config,
                    wire.genesis_time,
                    next.activation_epoch,
                    now_ms,
                ) <= BOUNDARY_CLOCK_SKEW
        })
}

fn epoch_duration_ms(config: &Config) -> u64 {
    config
        .slot_duration_ms
        .max(1)
        .saturating_mul(preset::slots_per_epoch())
}

/// The epoch the wall clock reads at `now_ms`; epoch 0 before genesis.
pub(crate) fn epoch_at_ms(config: &Config, genesis_time: u64, now_ms: u64) -> Epoch {
    now_ms.saturating_sub(genesis_time.saturating_mul(1000)) / epoch_duration_ms(config)
}

/// How long from `now_ms` until `epoch` begins; zero if it already has.
pub(crate) fn delay_until_epoch(
    config: &Config,
    genesis_time: u64,
    epoch: Epoch,
    now_ms: u64,
) -> Duration {
    let start_ms = genesis_time
        .saturating_mul(1000)
        .saturating_add(epoch.saturating_mul(epoch_duration_ms(config)));
    Duration::from_millis(start_ms.saturating_sub(now_ms))
}

/// Apply the schedule at the current wall-clock epoch, and return how long to
/// wait before the next join, switch or leave. `None` on a lean node or once the
/// schedule has run out.
pub(crate) fn advance(server: &mut P2PServer) -> Option<Duration> {
    let wire = server.wire.beacon()?;
    let now_ms = unix_now_ms();
    let epoch = epoch_at_ms(&wire.config, wire.genesis_time, now_ms);
    let next = wire.schedule.next_change_after(epoch).map(|next| {
        // A timer that fires a hair early would read the same epoch and
        // reschedule itself with no delay, spinning until the boundary; one
        // millisecond floor keeps that to a handful of wakeups.
        delay_until_epoch(&wire.config, wire.genesis_time, next, now_ms)
            .max(Duration::from_millis(1))
    });
    apply(server, epoch);
    next
}

/// Move the node to the state the schedule prescribes at `epoch`.
///
/// 1. Hand the swarm the peer-scoring parameters of every digest the window
///    now covers, each by its role (beacon scoring only; see
///    [`super::scoring::PeerScoring::hold`]).
/// 2. Join the topics of every digest the window now covers, including the
///    aggregator-subnet topics already held for the current slot.
/// 3. Leave the topics of every digest the window no longer covers.
/// 4. If the current digest changed, switch what this node publishes and
///    advertises: digest, fork, metadata sequence number and metric.
/// 5. Point the admission filter at the `eth2` entry the schedule prescribes at
///    `epoch`, admitting every held digest, serve that entry in the ENR, and
///    save the record to the data directory if it is not the one last saved.
pub(crate) fn apply(server: &mut P2PServer, epoch: Epoch) -> Changes {
    let mut changes = Changes::default();
    let Wire::Beacon(wire) = &mut server.wire else {
        return changes;
    };
    let held = wire.schedule.held_at(epoch);
    let current = wire.schedule.current_at(epoch);
    // Checked before anything is joined, so a schedule bug cannot leave topics
    // subscribed but untracked. `held_at` always contains the current digest.
    if !held.iter().any(|entry| entry.digest == current.digest) {
        error!(
            epoch,
            "The fork schedule holds no topics for the current digest"
        );
        return changes;
    }
    let column_subnets = topics::column_subnets(&wire.custody_columns);

    // Before any join: gossipsub tracks a mesh peer on a topic only if the
    // topic had parameters when the peer was grafted, and joining grafts at
    // once.
    if let Some(scoring) = &mut server.peer_scoring {
        let digests = held
            .iter()
            .map(|entry| (entry.digest, entry.fork))
            .collect();
        scoring.hold(
            digests,
            current.digest,
            wire.wall_slot(),
            &server.swarm_handle,
        );
    }

    let mut existing = std::mem::take(&mut wire.window_topics);
    existing.push(wire.topics.clone());

    let mut kept: Vec<BeaconTopics> = Vec::with_capacity(held.len());
    for entry in &held {
        if let Some(index) = existing
            .iter()
            .position(|topics| topics.fork_digest == entry.digest)
        {
            kept.push(existing.swap_remove(index));
            continue;
        }
        // The subscription filter gates this node's own joins, and its list
        // is built at startup for a clock that only moves forward: a digest
        // the clock has stepped back to may not be on it. Joining it unlisted
        // would be refused by gossipsub while everything below records it as
        // held and leaves the digests the node was on, so it is listed first.
        let every_topic = topics::every_topic(entry.fork, entry.digest, &wire.config);
        let listed = server.subscription_allowlist.list(every_topic);
        if listed > 0 {
            warn!(
                fork_digest = %hex::encode(entry.digest),
                fork = entry.fork.as_str(),
                activation_epoch = entry.activation_epoch,
                epoch,
                listed,
                "Joining a fork digest that was not on the subscription allowlist: the clock \
                 has moved back to before the digests listed at startup. Listed it; peers' \
                 earlier subscriptions under it were dropped, so its meshes fill as peers \
                 connect or subscribe again"
            );
        }
        let joined = BeaconTopics::for_fork(
            entry.fork,
            entry.digest,
            &column_subnets,
            &wire.attestation_subnets_at(entry.fork),
        );
        for topic in &joined.topics {
            server.swarm_handle.subscribe(topic.clone());
            changes.subscribed.push(topic.to_string());
        }
        // PQ has no aggregators and no sync committees, so nobody asks for
        // their subnets under its digest.
        if topics::has_on_demand_subnets(entry.fork) {
            for &subnet_id in server.aggregator_subnets.keys() {
                let topic = attestation_topic(entry.digest, subnet_id);
                changes.subscribed.push(topic.to_string());
                server.swarm_handle.subscribe(topic);
            }
            for &subnet_id in wire.sync_committee_subnets.keys() {
                let topic = sync_committee_topic(entry.digest, subnet_id);
                changes.subscribed.push(topic.to_string());
                server.swarm_handle.subscribe(topic);
            }
        }
        info!(
            fork_digest = %hex::encode(entry.digest),
            fork = entry.fork.as_str(),
            activation_epoch = entry.activation_epoch,
            epoch,
            topics = joined.topics.len(),
            "Joined the topics of an upcoming or live fork digest"
        );
        kept.push(joined);
    }

    for left in existing {
        for topic in &left.topics {
            server.swarm_handle.unsubscribe(topic.clone());
            changes.unsubscribed.push(topic.to_string());
        }
        let left_fork = wire.schedule.fork_for_digest(left.fork_digest);
        if left_fork.is_none_or(topics::has_on_demand_subnets) {
            for &subnet_id in server.aggregator_subnets.keys() {
                let topic = attestation_topic(left.fork_digest, subnet_id);
                changes.unsubscribed.push(topic.to_string());
                server.swarm_handle.unsubscribe(topic);
            }
            for &subnet_id in wire.sync_committee_subnets.keys() {
                let topic = sync_committee_topic(left.fork_digest, subnet_id);
                changes.unsubscribed.push(topic.to_string());
                server.swarm_handle.unsubscribe(topic);
            }
        }
        info!(
            fork_digest = %hex::encode(left.fork_digest),
            epoch,
            "Left the topics of a past fork digest"
        );
    }

    let index = kept
        .iter()
        .position(|topics| topics.fork_digest == current.digest)
        .expect("`kept` holds one entry per held digest, checked above to include the current");
    wire.topics = kept.remove(index);
    wire.window_topics = kept;

    let switched = wire.fork_digest != current.digest;
    if switched {
        let previous = wire.fork_digest;
        wire.fork_digest = current.digest;
        wire.fork = current.fork;
        wire.bump_metadata_seq_number(&server.store);
        let digest_hex = hex::encode(current.digest);
        metrics::set_beacon_fork_digest(&digest_hex);
        info!(
            epoch,
            previous_digest = %hex::encode(previous),
            fork_digest = %digest_hex,
            fork = current.fork.as_str(),
            metadata_seq_number = wire.metadata_seq_number,
            "Crossed a fork digest boundary"
        );
    }

    let fork_id = wire.schedule.enr_fork_id(epoch);
    let next_fork_digest = wire.schedule.enr_next_fork_digest(epoch);
    let also_admitted: Vec<ForkDigest> = wire
        .window_topics
        .iter()
        .map(|topics| topics.fork_digest)
        .collect();
    // Without discovery there is no admission policy to update and no ENR to
    // serve. The ENR is offered the entries on every call, not only on a
    // switch: it skips what it already carries, so this costs nothing between
    // boundaries and keeps the served record on the schedule's answer. The
    // record built at startup already carries both for the startup epoch, so
    // the first call, made at once, edits nothing unless a boundary passed in
    // between.
    let subscribed = wire.attestation_subnets_at(wire.fork);
    if let Some(state) = &mut server.discovery {
        state
            .filter()
            .set_fork_id(fork_id, also_admitted, next_fork_digest);
        state
            .local_enr_writer()
            .publish_fork_id(&fork_id, next_fork_digest);
        if switched {
            // The subnets the hunt keeps supplied are the new fork's.
            state.hunt_for(subscribed.into_iter().collect());
        }
    }
    // At once rather than on the next dial tick, so a node stopped before
    // that tick still restarts above the record peers now hold. Writes only
    // when the record is not the one last saved: the edit above moved it, or
    // an earlier save failed, which this retries without waiting out the
    // dial tick's back-off.
    save_served_enr(server);
    changes
}

fn attestation_topic(digest: ForkDigest, subnet_id: u64) -> IdentTopic {
    IdentTopic::new(topics::attestation_topic_name(digest, subnet_id))
}

fn sync_committee_topic(digest: ForkDigest, subnet_id: u64) -> IdentTopic {
    IdentTopic::new(topics::sync_committee_topic_name(digest, subnet_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::fork_schedule::ForkSchedule;
    use crate::discovery::enr::{ETH2_ENR_KEY, EnrForkId, NFD_ENR_KEY};
    use crate::test_support::unconnected_beacon_server;
    use ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH;
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::primitives::Root;
    use libssz_types::SszList;
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};

    use ethlambda_types::beacon::config::BlobScheduleEntry;

    const FULU: Epoch = 1_000;
    const BPO: Epoch = 2_000;
    const GLOAS: Epoch = 5_000;

    /// A `Status` is judged by the wall clock across every kind of boundary,
    /// whatever digest this node's own timer has got to: here it never ran, as
    /// on a node whose actor is busy, and whose head is still in fulu.
    #[tokio::test]
    async fn a_status_digest_is_judged_by_the_wall_clock_alone() {
        let server = unconnected_beacon_server(config(), 0).await;
        let mut wire = match server.wire {
            Wire::Beacon(wire) => wire,
            Wire::Lean(_) => panic!("a beacon wire"),
        };
        wire.fork_digest = wire.schedule.digest_at(FULU);
        let at = |epoch: Epoch, offset_ms: i64| {
            let start = wire.genesis_time * 1000 + epoch * epoch_duration_ms(&wire.config);
            start.checked_add_signed(offset_ms).expect("after genesis")
        };
        // A blob-parameter fork, then a regular one.
        for boundary in [BPO, GLOAS] {
            let before = wire.schedule.digest_at(boundary - 1);
            let after = wire.schedule.digest_at(boundary);
            let judge =
                |digest, offset_ms| judge_status_digest(&wire, digest, at(boundary, offset_ms));
            assert_eq!(judge(before, -10_000), StatusDigest::Current);
            assert_eq!(judge(after, -10_000), StatusDigest::Foreign);
            // Within a clock's disagreement of the boundary, either side.
            assert_eq!(judge(after, -500), StatusDigest::Current);
            assert_eq!(judge(before, 499), StatusDigest::JustRetired);
            assert_eq!(judge(after, 0), StatusDigest::Current);
            // Past it, the peer did not upgrade, though this node still holds
            // the old digest's topics.
            assert_eq!(judge(before, 500), StatusDigest::Foreign);
            assert_eq!(judge([0xde, 0xad, 0xbe, 0xef], 0), StatusDigest::Foreign);
        }
    }

    /// Fulu, one BPO, then gloas, on a chain whose wire the test server builds
    /// with `Root::ZERO` as its genesis validators root.
    fn config() -> Config {
        let mut config = Config::mainnet()
            .with_fork_epoch(ForkName::Altair, 1)
            .with_fork_epoch(ForkName::Bellatrix, 2)
            .with_fork_epoch(ForkName::Capella, 3)
            .with_fork_epoch(ForkName::Deneb, 4)
            .with_fork_epoch(ForkName::Electra, 5)
            .with_fork_epoch(ForkName::Fulu, FULU)
            .with_fork_epoch(ForkName::Gloas, GLOAS);
        config.blob_schedule = SszList::try_from(vec![BlobScheduleEntry {
            epoch: BPO,
            max_blobs_per_block: 15,
        }])
        .expect("within capacity");
        config
    }

    fn digests(server: &P2PServer) -> (ForkDigest, Vec<ForkDigest>) {
        let wire = server.wire.beacon().expect("a beacon wire");
        (
            wire.fork_digest,
            wire.window_topics
                .iter()
                .map(|topics| topics.fork_digest)
                .collect(),
        )
    }

    #[test]
    fn the_epoch_is_read_off_the_slot_duration() {
        let config = Config::mainnet();
        let epoch_ms = config.slot_duration_ms * preset::slots_per_epoch();
        let genesis = 1_000;
        assert_eq!(epoch_at_ms(&config, genesis, 0), 0);
        assert_eq!(
            epoch_at_ms(&config, genesis, genesis * 1000 + epoch_ms - 1),
            0
        );
        assert_eq!(epoch_at_ms(&config, genesis, genesis * 1000 + epoch_ms), 1);
        assert_eq!(
            delay_until_epoch(&config, genesis, 3, genesis * 1000 + epoch_ms),
            Duration::from_millis(2 * epoch_ms)
        );
        assert_eq!(
            delay_until_epoch(&config, genesis, 1, genesis * 1000 + 2 * epoch_ms),
            Duration::ZERO
        );
    }

    /// A clock stepped back to before the digests listed at startup has the
    /// rollover join one the subscription filter does not list. It is listed
    /// first: gossipsub would refuse the joins otherwise, while the node
    /// recorded them as held and left the topics it was on.
    #[tokio::test]
    async fn a_digest_the_clock_steps_back_to_is_listed_before_it_is_joined() {
        use crate::subscription_filter::Allowlist;

        let config = config();
        let mut server = unconnected_beacon_server(config.clone(), 0).await;
        let schedule = server.wire.beacon().expect("beacon").schedule.clone();
        let gloas = schedule.current_at(GLOAS + 10);
        let bpo = schedule.current_at(BPO + 10);
        let subnets = config.attestation_subnet_count;
        // What a node started well into gloas lists, cut down to gloas's own
        // digest: the one before it is not what this test steps back to.
        server.subscription_allowlist =
            Allowlist::of(topics::every_topic(gloas.fork, gloas.digest, &config));
        apply(&mut server, GLOAS + 10);
        assert_eq!(digests(&server), (gloas.digest, vec![]));
        let block_under = |digest| topics::topic_name(digest, "beacon_block");
        assert!(
            !server
                .subscription_allowlist
                .contains(&block_under(bpo.digest))
        );

        // Back across two boundaries, to an epoch only the BPO digest holds.
        apply(&mut server, BPO + 10);
        assert_eq!(digests(&server), (bpo.digest, vec![]));
        let wire = server.wire.beacon().expect("beacon");
        assert!(!wire.topics.topics.is_empty());
        for topic in &wire.topics.topics {
            assert!(
                server
                    .subscription_allowlist
                    .contains(topic.hash().as_str()),
                "{topic} was joined unlisted"
            );
        }
        // The subnets joined on demand under that digest are listed with it.
        let last_attnet = topics::attestation_topic_name(bpo.digest, subnets - 1);
        assert!(server.subscription_allowlist.contains(&last_attnet));
        // Nothing is taken off the list: gloas's digest comes back.
        assert!(
            server
                .subscription_allowlist
                .contains(&block_under(gloas.digest))
        );
    }

    #[tokio::test]
    async fn a_live_crossing_joins_switches_and_leaves_in_order() {
        let config = config();
        let mut server = unconnected_beacon_server(config.clone(), 0).await;
        let schedule = server.wire.beacon().expect("beacon").schedule.clone();
        let bpo = schedule.digest_at(BPO);
        let before = schedule.digest_at(BPO - 1);

        // Before the window: only the current digest.
        apply(&mut server, BPO - 2);
        assert_eq!(digests(&server), (before, vec![]));
        let seq_before = server.wire.beacon().unwrap().metadata_seq_number;

        // B-1: the next digest is joined while the old one stays current.
        apply(&mut server, BPO - 1);
        assert_eq!(digests(&server), (before, vec![bpo]));
        assert_eq!(
            server.wire.beacon().unwrap().metadata_seq_number,
            seq_before
        );

        // B: the switch. Publishing and Status move, both digests stay held,
        // and the sequence number is bumped exactly once.
        apply(&mut server, BPO);
        assert_eq!(digests(&server), (bpo, vec![before]));
        let wire = server.wire.beacon().unwrap();
        assert_eq!(wire.metadata_seq_number, seq_before + 1);
        assert!(wire.holds_digest(before) && wire.holds_digest(bpo));

        // Applying again at the same epoch changes nothing.
        apply(&mut server, BPO);
        assert_eq!(digests(&server), (bpo, vec![before]));
        assert_eq!(
            server.wire.beacon().unwrap().metadata_seq_number,
            seq_before + 1
        );

        // B+2: the old topics are left.
        apply(&mut server, BPO + 2);
        assert_eq!(digests(&server), (bpo, vec![]));
        assert!(!server.wire.beacon().unwrap().holds_digest(before));
    }

    /// A digest switch records its new `MetaData` sequence number in the data
    /// directory, so a restart starts above it; joining the next digest ahead
    /// of its boundary moves neither the number nor the record.
    #[tokio::test]
    async fn a_digest_switch_records_its_sequence_number() {
        let mut server = unconnected_beacon_server(config(), 0).await;
        let seq = |server: &P2PServer| server.wire.beacon().unwrap().metadata_seq_number;
        let recorded = |server: &P2PServer| {
            server
                .store
                .p2p_metadata_seq_number()
                .expect("the record reads")
        };
        apply(&mut server, BPO - 2);
        let before = seq(&server);
        let recorded_before = recorded(&server);

        apply(&mut server, BPO - 1);
        assert_eq!(recorded(&server), recorded_before);

        apply(&mut server, BPO);
        assert_eq!(seq(&server), before + 1);
        assert_eq!(recorded(&server), Some(before + 1));
    }

    #[tokio::test]
    async fn the_gloas_crossing_switches_the_fork_the_node_publishes_in() {
        let config = config();
        let mut server = unconnected_beacon_server(config, 0).await;
        apply(&mut server, GLOAS - 1);
        assert_eq!(server.wire.beacon().unwrap().fork, ForkName::Fulu);
        apply(&mut server, GLOAS);
        assert_eq!(server.wire.beacon().unwrap().fork, ForkName::Gloas);
    }

    /// Crossing the PQ upgrade: PQ's topics are joined an epoch ahead and
    /// heze's left two after, each digest with its own set. Subnets joined on
    /// demand stay heze's: PQ has no aggregators and no sync committees. The
    /// switch is when `MetaData` starts naming the one PQ subnet and stops
    /// naming sync committee ones.
    #[tokio::test]
    async fn the_pq_crossing_moves_to_pqs_topic_set() {
        use crate::beacon::handler::build_metadata;
        use crate::beacon::messages::{BeaconMetaData, SyncnetsBits};
        use crate::beacon::protocols;

        const HEZE: Epoch = GLOAS + 100;
        const PQ: Epoch = HEZE + 100;
        let config = config()
            .with_fork_epoch(ForkName::Heze, HEZE)
            .with_fork_epoch(ForkName::Pq, PQ);
        let mut server = unconnected_beacon_server(config, 0).await;
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire")
        };
        wire.attestation_subnets = vec![12, 40];
        apply(&mut server, PQ - 2);
        server.aggregator_subnets.insert(7, u64::MAX);
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire")
        };
        wire.sync_committee_subnets.insert(2, Epoch::MAX);
        let schedule = wire.schedule.clone();
        let (heze, pq) = (schedule.digest_at(PQ - 1), schedule.digest_at(PQ));

        let joined = apply(&mut server, PQ - 1).subscribed;
        assert_eq!(digests(&server), (heze, vec![pq]));
        let mut expected: Vec<String> = topics::PQ_TOPIC_KINDS
            .iter()
            .map(|kind| topics::topic_name(pq, kind))
            .collect();
        expected.push(topics::attestation_topic_name(pq, 0));
        assert_eq!(joined, expected);
        let metadata = |server: &P2PServer, protocol| {
            build_metadata(server.wire.beacon().unwrap(), protocol).expect("a version")
        };
        let set_bits = |attnets: &crate::beacon::messages::AttnetsBits| -> Vec<usize> {
            (0..64)
                .filter(|&subnet| attnets.get(subnet).unwrap_or(false))
                .collect()
        };
        let BeaconMetaData::V3(v3) = metadata(&server, protocols::METADATA_V3) else {
            panic!("v3 requested")
        };
        assert_eq!(set_bits(&v3.attnets), [12, 40]);
        assert_ne!(v3.syncnets, SyncnetsBits::default());

        apply(&mut server, PQ);
        assert_eq!(digests(&server), (pq, vec![heze]));
        assert_eq!(server.wire.beacon().unwrap().fork, ForkName::Pq);
        let BeaconMetaData::V4(v4) = metadata(&server, protocols::METADATA_V4) else {
            panic!("v4 requested")
        };
        assert_eq!(set_bits(&v4.attnets), [0]);
        assert_eq!(v4.custody_group_count, v3.custody_group_count);
        assert_eq!(v4.seq_number, v3.seq_number + 1);
        // A peer still asking in v3 is told there is nothing to serve.
        let BeaconMetaData::V3(v3) = metadata(&server, protocols::METADATA_V3) else {
            panic!("v3 requested")
        };
        assert_eq!(set_bits(&v3.attnets), [0]);
        assert_eq!(v3.syncnets, SyncnetsBits::default());

        let left = apply(&mut server, PQ + 2).unsubscribed;
        assert_eq!(digests(&server), (pq, vec![]));
        for kind in [
            "beacon_aggregate_and_proof",
            "voluntary_exit",
            "bls_to_execution_change",
            "sync_committee_contribution_and_proof",
            "sync_committee_2",
            "beacon_attestation_7",
            "beacon_attestation_12",
            "beacon_attestation_40",
        ] {
            assert!(left.contains(&topics::topic_name(heze, kind)), "{kind}");
        }
        assert!(
            left.iter()
                .all(|topic| topics::topic_digest(topic) == Some(heze))
        );
    }

    /// The `eth2` entry discovery serves, the `seq` it is served under, and
    /// whether that record is the one saved to the data directory.
    fn served_eth2(server: &P2PServer) -> (EnrForkId, u64, bool) {
        use ethrex_rlp::encode::RLPEncode;
        use libssz::SszDecode;
        let record = server
            .discovery
            .as_ref()
            .expect("the test server runs discovery")
            .local_enr_writer()
            .served_record();
        let raw = record.pairs().extra(ETH2_ENR_KEY).expect("eth2 entry");
        let fork_id = EnrForkId::from_ssz_bytes(&raw).expect("a valid ENRForkID");
        let saved = server.store.local_enr().expect("the saved ENR reads");
        (fork_id, record.seq, saved == Some(record.encode_to_vec()))
    }

    #[tokio::test]
    async fn a_crossing_moves_the_served_eth2_entry_once() {
        let mut server = unconnected_beacon_server(config(), 0).await;
        let schedule = server.wire.beacon().expect("beacon").schedule.clone();

        apply(&mut server, BPO - 1);
        let (served, seq, saved) = served_eth2(&server);
        assert_eq!(served, schedule.enr_fork_id(BPO - 1));
        assert!(saved, "saved at once, not on the next dial tick");

        // Between boundaries the entry is already right, so the record is left
        // alone: a bumped `seq` would send peers back for an identical record.
        apply(&mut server, BPO - 1);
        assert_eq!(served_eth2(&server), (served, seq, true));

        // At the boundary peers discovering the node read the new digest, under
        // one new `seq`, and that record is the one saved.
        apply(&mut server, BPO);
        let (crossed, crossed_seq, crossed_saved) = served_eth2(&server);
        assert_eq!(crossed, schedule.enr_fork_id(BPO));
        assert_eq!(crossed.fork_digest, schedule.digest_at(BPO));
        assert_eq!(crossed_seq, seq + 1);
        assert!(crossed_saved, "the crossing's record is saved at once");
    }

    /// The `nfd` entry discovery serves, as its raw bytes.
    fn served_nfd(server: &P2PServer) -> Option<Vec<u8>> {
        server
            .discovery
            .as_ref()
            .expect("the test server runs discovery")
            .local_enr_writer()
            .served_record()
            .pairs()
            .extra(NFD_ENR_KEY)
            .map(|raw| raw.to_vec())
    }

    #[tokio::test]
    async fn the_served_nfd_moves_with_eth2_at_every_boundary() {
        let mut server = unconnected_beacon_server(config(), 0).await;
        let schedule = server.wire.beacon().expect("beacon").schedule.clone();

        // The test server's record is built without one, and the first call
        // adds it, before fulu too: the chain schedules fulu.
        apply(&mut server, FULU - 1);
        assert_eq!(served_nfd(&server), Some(schedule.digest_at(FULU).to_vec()));
        let (_, seq, _) = served_eth2(&server);
        apply(&mut server, FULU - 1);
        assert_eq!(served_eth2(&server).1, seq, "unchanged, so not re-signed");

        // At each boundary `eth2` and `nfd` move together, under one new
        // `seq`, and that record is saved at once.
        apply(&mut server, FULU);
        let (eth2, crossed_seq, saved) = served_eth2(&server);
        assert_eq!(eth2, schedule.enr_fork_id(FULU));
        assert_eq!(served_nfd(&server), Some(schedule.digest_at(BPO).to_vec()));
        assert_eq!(crossed_seq, seq + 1);
        assert!(saved);

        apply(&mut server, BPO);
        assert_eq!(
            served_nfd(&server),
            Some(schedule.digest_at(GLOAS).to_vec())
        );
        assert_eq!(served_eth2(&server).1, seq + 2);

        // Past the last scheduled fork, the zero digest.
        apply(&mut server, GLOAS);
        assert_eq!(served_nfd(&server), Some(vec![0u8; 4]));
        assert_eq!(served_eth2(&server).1, seq + 3);
    }

    /// The test server with its discovery started at `epoch` as `P2P::spawn`
    /// starts a beacon node's: the record built with the `eth2` and `nfd`
    /// entries the schedule names at that epoch, the pair `wire_params`
    /// derives, and no `apply` run on it yet.
    async fn server_started_at(config: Config, epoch: Epoch) -> P2PServer {
        let mut server = unconnected_beacon_server(config, 0).await;
        let schedule = &server.wire.beacon().expect("beacon").schedule;
        let fork_id = schedule.enr_fork_id(epoch);
        let next_fork_digest = schedule.enr_next_fork_digest(epoch);
        let discovery = crate::discovery::spawn_discovery(
            crate::discovery::DiscoverySpawnConfig {
                node_key: secp256k1::SecretKey::new(&mut rand::rngs::OsRng)
                    .secret_bytes()
                    .to_vec(),
                bind_ip: IpAddr::from(Ipv4Addr::LOCALHOST),
                discovery_port: 0,
                p2p_port: 0,
                subscription_subnets: HashSet::new(),
                attestation_committee_count: 1,
                bootnodes: Vec::new(),
                advertise_ip: None,
                target_peers: 0,
                fork_id,
                next_fork_digest,
                custody_group_count: None,
                syncnets: false,
            },
            0,
            None,
        )
        .await
        .expect("discovery spawns");
        server.discovery = Some(crate::discovery::dial::DiscoveryState::new(
            discovery,
            libp2p::PeerId::random(),
        ));
        server
    }

    /// The record a node starts with already serves `nfd`, before any
    /// `apply`, and the first `apply`, at the startup epoch, has nothing to
    /// edit: the record and its `seq` stay as they were.
    #[tokio::test]
    async fn the_startup_record_serves_nfd_before_the_first_apply() {
        let schedule = ForkSchedule::new(&config(), Root::ZERO);
        let record = |server: &P2PServer| {
            use ethrex_rlp::encode::RLPEncode;
            let discovery = server.discovery.as_ref().expect("discovery runs");
            discovery.local_enr_writer().served_record().encode_to_vec()
        };
        for (epoch, nfd) in [
            (FULU - 1, schedule.digest_at(FULU)),
            (BPO, schedule.digest_at(GLOAS)),
            (GLOAS, [0u8; 4]),
        ] {
            let mut server = server_started_at(config(), epoch).await;
            assert_eq!(served_nfd(&server), Some(nfd.to_vec()), "at {epoch}");
            let (eth2, seq, _) = served_eth2(&server);
            assert_eq!(eth2, schedule.enr_fork_id(epoch), "at {epoch}");
            let started = record(&server);

            apply(&mut server, epoch);
            assert_eq!(record(&server), started, "at {epoch}: not re-signed");
            assert_eq!(served_eth2(&server).1, seq, "at {epoch}");
        }
    }

    #[tokio::test]
    async fn a_chain_that_schedules_no_fulu_serves_no_nfd() {
        let mut config = config()
            .with_fork_epoch(ForkName::Fulu, FAR_FUTURE_EPOCH)
            .with_fork_epoch(ForkName::Gloas, FAR_FUTURE_EPOCH);
        config.blob_schedule = SszList::new();
        let mut server = unconnected_beacon_server(config, 0).await;
        let schedule = server.wire.beacon().expect("beacon").schedule.clone();

        apply(&mut server, 10);
        assert_eq!(served_eth2(&server).0, schedule.enr_fork_id(10));
        assert_eq!(served_nfd(&server), None);
    }

    #[tokio::test]
    async fn a_node_started_inside_the_window_joins_both_digests() {
        let config = config();
        let mut server = unconnected_beacon_server(config, 0).await;
        let schedule = server.wire.beacon().expect("beacon").schedule.clone();

        // The startup call, at B+1: the node was built on one digest and the
        // window says two.
        apply(&mut server, GLOAS + 1);
        let (current, window) = digests(&server);
        assert_eq!(current, schedule.digest_at(GLOAS));
        assert_eq!(window, vec![schedule.digest_at(GLOAS - 1)]);
    }

    /// While the rollover window holds a fulu and a gloas digest, only the
    /// gloas one carries the two topics gloas adds, whether the gloas digest
    /// is joined ahead of the fork or is current.
    #[tokio::test]
    async fn only_the_gloas_digest_holds_the_gloas_topics() {
        let has_gloas_kinds = |held: &BeaconTopics| {
            topics::GLOAS_TOPIC_KINDS.iter().all(|kind| {
                let name = topics::topic_name(held.fork_digest, kind);
                held.topics.iter().any(|topic| topic.to_string() == name)
            })
        };
        let has_no_gloas_kinds = |held: &BeaconTopics| {
            topics::GLOAS_TOPIC_KINDS.iter().all(|kind| {
                let name = topics::topic_name(held.fork_digest, kind);
                held.topics.iter().all(|topic| topic.to_string() != name)
            })
        };

        let mut server = unconnected_beacon_server(config(), 0).await;
        // Ahead of the fork: fulu is current, gloas is joined in the window.
        apply(&mut server, GLOAS - 1);
        let wire = server.wire.beacon().unwrap();
        assert!(has_no_gloas_kinds(&wire.topics));
        assert!(has_gloas_kinds(&wire.window_topics[0]));

        // After it: gloas is current, fulu is still held.
        apply(&mut server, GLOAS);
        let wire = server.wire.beacon().unwrap();
        assert!(has_gloas_kinds(&wire.topics));
        assert!(has_no_gloas_kinds(&wire.window_topics[0]));
    }

    #[tokio::test]
    async fn a_message_takes_its_fork_from_its_topic() {
        let config = config();
        let mut server = unconnected_beacon_server(config, 0).await;
        apply(&mut server, GLOAS);
        let wire = server.wire.beacon().unwrap();
        // Gloas is current, yet a message on the still-held fulu topic is fulu.
        let fulu = wire.schedule.digest_at(GLOAS - 1);
        let topic = topics::topic_name(fulu, topics::BEACON_BLOCK);
        let digest = topics::topic_digest(&topic).expect("a digest");
        assert_eq!(wire.schedule.fork_for_digest(digest), Some(ForkName::Fulu));
        assert_eq!(wire.fork, ForkName::Gloas);
    }

    fn epoch_start_ms(wire: &BeaconWire, epoch: Epoch) -> u64 {
        wire.genesis_time * 1000 + epoch * epoch_duration_ms(&wire.config)
    }

    #[tokio::test]
    async fn aggregator_subnets_follow_every_held_digest() {
        let mut server = unconnected_beacon_server(config(), 0).await;
        let schedule = server.wire.beacon().expect("beacon").schedule.clone();
        let fulu = schedule.digest_at(GLOAS - 2);
        let gloas = schedule.digest_at(GLOAS);
        server.aggregator_subnets.insert(9, u64::MAX);
        let name = |digest| topics::attestation_topic_name(digest, 9);

        // Settle on the pre-window digest first.
        apply(&mut server, GLOAS - 2);

        // Joining the next digest brings the aggregator subnet along.
        let joined = apply(&mut server, GLOAS - 1);
        assert!(joined.subscribed.contains(&name(gloas)));
        assert!(joined.unsubscribed.is_empty());

        // Leaving the old digest takes it away again.
        let left = apply(&mut server, GLOAS + 2);
        assert!(left.unsubscribed.contains(&name(fulu)));
        assert!(left.subscribed.is_empty());

        // Nothing to do the second time.
        assert_eq!(apply(&mut server, GLOAS + 2), Changes::default());
    }

    #[tokio::test]
    async fn sync_committee_subnets_follow_every_held_digest() {
        let mut server = unconnected_beacon_server(config(), 0).await;
        let schedule = server.wire.beacon().expect("beacon").schedule.clone();
        let fulu = schedule.digest_at(GLOAS - 2);
        let gloas = schedule.digest_at(GLOAS);
        let Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        wire.sync_committee_subnets.insert(2, u64::MAX);
        let name = |digest| topics::sync_committee_topic_name(digest, 2);

        // Settle on the pre-window digest first.
        apply(&mut server, GLOAS - 2);

        // Joining the next digest brings the sync subnet along.
        let joined = apply(&mut server, GLOAS - 1);
        assert!(joined.subscribed.contains(&name(gloas)));
        assert!(joined.unsubscribed.is_empty());

        // Leaving the old digest takes it away again.
        let left = apply(&mut server, GLOAS + 2);
        assert!(left.unsubscribed.contains(&name(fulu)));
        assert!(left.subscribed.is_empty());

        // Nothing to do the second time.
        assert_eq!(apply(&mut server, GLOAS + 2), Changes::default());
    }

    #[tokio::test]
    async fn publishing_follows_the_messages_own_slot() {
        let mut server = unconnected_beacon_server(config(), 0).await;
        apply(&mut server, GLOAS - 1);
        let wire = server.wire.beacon().unwrap();
        let first_gloas_slot = GLOAS * preset::slots_per_epoch();
        // Before the switch has run, a slot-B message still names the new digest.
        assert_eq!(wire.fork, ForkName::Fulu);
        assert_eq!(
            wire.digest_for_slot(first_gloas_slot),
            wire.schedule.digest_at(GLOAS)
        );
        assert_eq!(
            wire.digest_for_slot(first_gloas_slot - 1),
            wire.schedule.digest_at(GLOAS - 1)
        );
    }

    #[tokio::test]
    async fn a_digest_that_is_not_held_is_not_published_to() {
        let mut server = unconnected_beacon_server(config(), 0).await;
        apply(&mut server, GLOAS - 2);
        let wire = server.wire.beacon().unwrap();
        let slot_of = |epoch: Epoch| epoch * preset::slots_per_epoch();
        // The current digest, and the next one once its window has opened.
        assert!(wire.publish_digest(slot_of(GLOAS - 2)).is_some());
        assert!(wire.publish_digest(slot_of(GLOAS)).is_none());
        apply(&mut server, GLOAS - 1);
        let wire = server.wire.beacon().unwrap();
        assert!(wire.publish_digest(slot_of(GLOAS)).is_some());
        // A slot long past names a digest that is no longer held.
        assert!(wire.publish_digest(slot_of(FULU)).is_none());
    }

    #[tokio::test]
    async fn sync_starts_only_from_a_peer_on_a_current_digest() {
        let mut server = unconnected_beacon_server(config(), 0).await;
        apply(&mut server, GLOAS);
        let wire = server.wire.beacon().unwrap();
        let old = wire.schedule.digest_at(GLOAS - 1);
        let new = wire.schedule.digest_at(GLOAS);

        // After the boundary: the current digest, not the superseded one, even
        // though the latter is still held (and so still answered).
        let after = epoch_start_ms(wire, GLOAS + 1);
        assert!(wire.holds_digest(old));
        assert!(is_syncable_digest(wire, new, after));
        assert!(!is_syncable_digest(wire, old, after));

        // Just before it, within the skew: a peer whose clock is ahead is fine.
        let skew = BOUNDARY_CLOCK_SKEW.as_millis() as u64;
        let almost = epoch_start_ms(wire, GLOAS) - skew;
        assert!(is_syncable_digest(wire, old, almost));
        assert!(is_syncable_digest(wire, new, almost));

        // Earlier than the skew allows, the next digest is not yet current.
        let early = epoch_start_ms(wire, GLOAS) - skew - 1;
        assert!(!is_syncable_digest(wire, new, early));

        // A digest on no schedule never is.
        assert!(!is_syncable_digest(wire, [0xde, 0xad, 0xbe, 0xef], after));
    }
}
