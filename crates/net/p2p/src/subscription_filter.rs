//! Which gossipsub topics a peer may be recorded as subscribed to, and how
//! many.
//!
//! Gossipsub keeps every topic a peer subscribes to in that peer's topic set
//! until the peer disconnects, and a topic's hash is its name. With every
//! subscription accepted, one connected peer could grow this node's memory
//! without limit, by subscribing to ever more topics or to ones with
//! megabyte-long names. Two bounds close that:
//!
//! - **An allowlist** ([`Allowlist`]) of the topics this node could subscribe
//!   or publish to. A subscription to anything else is dropped before it is
//!   stored, which is what bounds a stored name's length. It covers the
//!   publish side because gossipsub picks fanout and flood-publish peers from
//!   the stored sets: without a subnet this node never joins on the list,
//!   publishing to it (a gloas column sidecar, an attestation a validator
//!   client submitted) would find no peer.
//! - **A count limit** around it (`MaxCountSubscriptionFilter`), on the
//!   topics one peer holds and on the entries one RPC carries.
//!
//! The same filter also gates this node's own `subscribe`, so a topic missing
//! from the allowlist is one this node cannot join: the list is built from
//! what the topic code itself produces, not written out beside it.
//!
//! A limit hit loses the whole RPC: gossipsub ignores every subscription in
//! it, and a peer's hello is never sent again, so that peer would be left out
//! of every mesh. The limits are therefore sized from the most an honest peer
//! can hold, with room to spare, never from what is typical.

use std::collections::HashSet;

use libp2p::gossipsub::{
    IdentTopic, MaxCountSubscriptionFilter, TopicHash, WhitelistSubscriptionFilter,
};

use crate::beacon::fork_schedule::{ForkSchedule, MAX_HELD_DIGESTS};
use crate::beacon::swarm::BeaconWireConfig;
use crate::beacon::topics;
use crate::gossipsub::{aggregation_topic, attestation_subnet_topic, block_topic};
use crate::{LeanWireConfig, WireConfig};

/// The subscription filter both wires run: the allowlist inside the count
/// limit.
pub(crate) type SubscriptionFilter = MaxCountSubscriptionFilter<WhitelistSubscriptionFilter>;

/// The fewest subscription entries one RPC is allowed, whatever the allowlist's
/// size.
///
/// 500 is the largest per-RPC cap the other clients enforce (Prysm's and
/// Teku's), so no peer that talks to all of them sends more in one RPC.
/// Never going below it means a hello they accept is one this node accepts.
/// Only a lean network, whose whole topic set is a handful, is small enough
/// for this floor to be the limit.
const MIN_SUBSCRIPTIONS_PER_REQUEST: usize = 500;

/// The topics a peer may be recorded as subscribed to.
pub(crate) struct Allowlist {
    topics: HashSet<TopicHash>,
    /// The most topics the list holds under any one fork digest: what a peer
    /// on every subnet subscribes to under that digest.
    topics_per_digest: usize,
}

impl Allowlist {
    pub(crate) fn for_wire(wire: &WireConfig) -> Self {
        match wire {
            WireConfig::Lean(lean) => Self::lean(lean),
            WireConfig::Beacon(beacon) => Self::beacon(beacon),
        }
    }

    /// Every topic under every digest the chain's schedule can produce, fork
    /// and blob-parameter boundaries alike.
    ///
    /// Built from the whole schedule, at startup, so the next digest's topics
    /// are already listed when peers start subscribing to them ahead of its
    /// boundary and the previous one's still are until they leave. A schedule
    /// change needs a restart anyway.
    ///
    /// The digest the node starts on is listed as well. It is one of the
    /// schedule's, so that adds nothing, except in a test that starts a swarm
    /// on a digest it made up.
    fn beacon(beacon: &BeaconWireConfig) -> Self {
        let schedule = ForkSchedule::new(&beacon.config, beacon.genesis_validators_root);
        let digests = schedule
            .entries()
            .iter()
            .map(|entry| (entry.fork, entry.digest))
            .chain([(beacon.fork, beacon.fork_digest)]);

        let mut allowlist = Self::empty();
        for (fork, digest) in digests {
            let under_digest =
                topics::every_topic(fork, digest, beacon.config.attestation_subnet_count);
            allowlist.add_digest(under_digest);
        }
        allowlist
    }

    /// The block and aggregation topics and every attestation subnet, under
    /// lean's one fork digest.
    ///
    /// A validator publishes on `validator_id % attestation_committee_count`,
    /// so the committee count bounds the subnets. The subnets this node was
    /// told to subscribe to are added on their own, since an operator may name
    /// an aggregation subnet past that count and the node must still be able
    /// to join it.
    fn lean(lean: &LeanWireConfig) -> Self {
        let subnets: HashSet<u64> = (0..lean.attestation_committee_count)
            .chain(lean.subscription_subnets.iter().copied())
            .collect();
        let under_digest = [block_topic(), aggregation_topic()]
            .into_iter()
            .chain(subnets.into_iter().map(attestation_subnet_topic));

        let mut allowlist = Self::empty();
        allowlist.add_digest(under_digest);
        allowlist
    }

    fn empty() -> Self {
        Self {
            topics: HashSet::new(),
            topics_per_digest: 0,
        }
    }

    fn add_digest(&mut self, under_digest: impl IntoIterator<Item = IdentTopic>) {
        let before = self.topics.len();
        self.topics
            .extend(under_digest.into_iter().map(|topic| topic.hash()));
        self.topics_per_digest = self.topics_per_digest.max(self.topics.len() - before);
    }

    #[cfg(test)]
    fn contains(&self, topic: &str) -> bool {
        self.topics.contains(&TopicHash::from_raw(topic))
    }

    /// The most listed topics one peer may hold: every topic of as many
    /// digests as can be held at once.
    ///
    /// A peer following the schedule holds at most [`MAX_HELD_DIGESTS`]
    /// digests' topics, and that many only on a network with a boundary at
    /// every epoch. Around an ordinary boundary it holds two, so a peer on
    /// every subnet uses half of this.
    fn max_subscribed_topics(&self) -> usize {
        self.topics_per_digest.saturating_mul(MAX_HELD_DIGESTS)
    }

    /// The most subscription entries one RPC may carry.
    ///
    /// Counted before the allowlist drops anything, so it has to cover a whole
    /// hello from another client, topics this node does not list included
    /// (light client updates, execution proofs, inclusion lists). Twice what a
    /// peer may hold leaves as much room for those again, and for a peer that
    /// leaves and joins topics in one RPC. The frame size already bounds what
    /// one RPC costs to parse; this only keeps the filter's own pass short.
    fn max_subscriptions_per_request(&self) -> usize {
        self.max_subscribed_topics()
            .saturating_mul(2)
            .max(MIN_SUBSCRIPTIONS_PER_REQUEST)
    }

    pub(crate) fn into_filter(self) -> SubscriptionFilter {
        MaxCountSubscriptionFilter {
            max_subscribed_topics: self.max_subscribed_topics(),
            max_subscriptions_per_request: self.max_subscriptions_per_request(),
            filter: WhitelistSubscriptionFilter(self.topics),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::constants::{
        CUSTODY_REQUIREMENT, DATA_COLUMN_SIDECAR_SUBNET_COUNT, SYNC_COMMITTEE_SUBNET_COUNT,
    };
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::primitives::{ForkDigest, Root};
    use libp2p::gossipsub::TopicSubscriptionFilter;

    use crate::beacon::topics::{
        GLOAS_TOPIC_KINDS, SUBSCRIBED_TOPIC_KINDS, attestation_topic_name, data_column_topic_name,
        sync_committee_topic_name, topic_name,
    };

    /// A schedule with gloas on it, which mainnet's does not have yet: every
    /// fork through gloas, and no blob schedule, so the only boundaries are
    /// the forks.
    fn scheduled_gloas() -> Config {
        let mut config = Config::mainnet()
            .with_fork_epoch(ForkName::Altair, 1)
            .with_fork_epoch(ForkName::Bellatrix, 2)
            .with_fork_epoch(ForkName::Capella, 3)
            .with_fork_epoch(ForkName::Deneb, 4)
            .with_fork_epoch(ForkName::Electra, 5)
            .with_fork_epoch(ForkName::Fulu, 1_000)
            .with_fork_epoch(ForkName::Gloas, 5_000);
        config.blob_schedule = libssz_types::SszList::new();
        config
    }

    fn beacon_wire(config: Config) -> BeaconWireConfig {
        let genesis_validators_root = Root::repeat_byte(7);
        let schedule = ForkSchedule::new(&config, genesis_validators_root);
        let current = schedule.current_at(0);
        BeaconWireConfig {
            fork_digest: current.digest,
            fork: current.fork,
            genesis_time: config.genesis_time,
            config,
            genesis_validators_root,
            custody_columns: Vec::new(),
            custody_group_count: CUSTODY_REQUIREMENT,
            custody_since_slot: 0,
            attached_validators: Default::default(),
            attestation_subnets: Vec::new(),
        }
    }

    fn lean_wire(attestation_committee_count: u64, subscription_subnets: &[u64]) -> LeanWireConfig {
        LeanWireConfig {
            validator_ids: Vec::new(),
            attestation_committee_count,
            subscription_subnets: subscription_subnets.iter().copied().collect(),
            milliseconds_per_slot: 4_000,
        }
    }

    fn digest_of(schedule: &ForkSchedule, fork: ForkName) -> ForkDigest {
        schedule
            .entries()
            .iter()
            .find(|entry| entry.fork == fork)
            .expect("the fork is scheduled")
            .digest
    }

    /// Every topic this node can subscribe or publish to, under every digest
    /// of the schedule: the global kinds and every subnet of the three
    /// families. Written out here rather than taken from `every_topic`, which
    /// is what the allowlist is built from.
    #[test]
    fn every_topic_of_every_scheduled_digest_is_listed() {
        let wire = beacon_wire(scheduled_gloas());
        let allowlist = Allowlist::beacon(&wire);
        let schedule = ForkSchedule::new(&wire.config, wire.genesis_validators_root);

        assert!(schedule.entries().len() > 2, "several digests are checked");
        for entry in schedule.entries() {
            let digest = entry.digest;
            for kind in SUBSCRIBED_TOPIC_KINDS {
                assert!(allowlist.contains(&topic_name(digest, kind)), "{kind}");
            }
            for subnet in 0..DATA_COLUMN_SIDECAR_SUBNET_COUNT {
                assert!(allowlist.contains(&data_column_topic_name(digest, subnet)));
            }
            for subnet in 0..wire.config.attestation_subnet_count {
                assert!(allowlist.contains(&attestation_topic_name(digest, subnet)));
            }
            for subnet in 0..SYNC_COMMITTEE_SUBNET_COUNT as u64 {
                assert!(allowlist.contains(&sync_committee_topic_name(digest, subnet)));
            }
        }
    }

    #[test]
    fn gloas_kinds_are_listed_under_a_gloas_digest_only() {
        let wire = beacon_wire(scheduled_gloas());
        let allowlist = Allowlist::beacon(&wire);
        let schedule = ForkSchedule::new(&wire.config, wire.genesis_validators_root);
        let gloas = digest_of(&schedule, ForkName::Gloas);
        let fulu = digest_of(&schedule, ForkName::Fulu);

        for kind in GLOAS_TOPIC_KINDS {
            assert!(allowlist.contains(&topic_name(gloas, kind)), "{kind}");
            assert!(!allowlist.contains(&topic_name(fulu, kind)), "{kind}");
        }
    }

    #[test]
    fn a_topic_this_node_has_no_use_for_is_not_listed() {
        let wire = beacon_wire(scheduled_gloas());
        let allowlist = Allowlist::beacon(&wire);
        let digest = wire.fork_digest;
        let attestation_subnets = wire.config.attestation_subnet_count;

        // A kind another client subscribes to and this node does not.
        assert!(!allowlist.contains(&topic_name(digest, "light_client_finality_update")));
        // The first subnet past each family.
        assert!(!allowlist.contains(&data_column_topic_name(
            digest,
            DATA_COLUMN_SIDECAR_SUBNET_COUNT
        )));
        assert!(!allowlist.contains(&attestation_topic_name(digest, attestation_subnets)));
        assert!(!allowlist.contains(&sync_committee_topic_name(
            digest,
            SYNC_COMMITTEE_SUBNET_COUNT as u64
        )));
        // A digest the schedule never produces.
        assert!(!allowlist.contains(&topic_name([0xde, 0xad, 0xbe, 0xef], "beacon_block")));
        // A listed name with something appended, and another encoding.
        let block = topic_name(digest, "beacon_block");
        assert!(allowlist.contains(&block));
        assert!(!allowlist.contains(&format!("{block}/")));
        assert!(!allowlist.contains(&block.replace("ssz_snappy", "ssz")));
    }

    /// The node subscribes through the same filter, so a start digest outside
    /// the schedule has to be listed or the swarm could not be built on it.
    #[test]
    fn the_digest_the_node_starts_on_is_listed() {
        let mut wire = beacon_wire(scheduled_gloas());
        wire.fork_digest = [0u8; 4];
        let allowlist = Allowlist::beacon(&wire);
        assert!(allowlist.contains(&topic_name([0u8; 4], "beacon_block")));
    }

    #[test]
    fn the_filter_gates_this_nodes_own_subscriptions_by_the_allowlist() {
        let wire = beacon_wire(scheduled_gloas());
        let digest = wire.fork_digest;
        let mut filter = Allowlist::beacon(&wire).into_filter();

        let listed = IdentTopic::new(topic_name(digest, "beacon_block")).hash();
        let unlisted = IdentTopic::new(topic_name(digest, "light_client_finality_update")).hash();
        assert!(filter.can_subscribe(&listed));
        assert!(!filter.can_subscribe(&unlisted));
    }

    /// The limits against the hello they must not refuse: a peer on every
    /// subnet of two digests, as every such peer is around a boundary, which
    /// also sends as many topics again that this node does not list.
    #[test]
    fn the_limits_leave_room_for_the_largest_honest_hello() {
        let wire = beacon_wire(scheduled_gloas());
        let allowlist = Allowlist::beacon(&wire);
        let schedule = ForkSchedule::new(&wire.config, wire.genesis_validators_root);
        let per_digest = topics::every_topic(
            ForkName::Gloas,
            digest_of(&schedule, ForkName::Gloas),
            wire.config.attestation_subnet_count,
        )
        .len();

        assert_eq!(allowlist.topics_per_digest, per_digest);
        let two_digests = 2 * per_digest;
        assert!(allowlist.max_subscribed_topics() >= 2 * two_digests);
        assert!(allowlist.max_subscriptions_per_request() >= 2 * two_digests);
        assert!(allowlist.max_subscriptions_per_request() >= MIN_SUBSCRIPTIONS_PER_REQUEST);
        // And the bound is a bound: well under what the whole schedule lists.
        assert!(allowlist.max_subscribed_topics() < allowlist.topics.len());
    }

    #[test]
    fn a_lean_node_lists_its_three_kinds_and_every_committee_subnet() {
        let allowlist = Allowlist::lean(&lean_wire(4, &[1]));

        assert!(allowlist.contains(block_topic().hash().as_str()));
        assert!(allowlist.contains(aggregation_topic().hash().as_str()));
        for subnet in 0..4 {
            assert!(allowlist.contains(attestation_subnet_topic(subnet).hash().as_str()));
        }
        assert!(!allowlist.contains(attestation_subnet_topic(4).hash().as_str()));
        assert!(!allowlist.contains("/leanconsensus/12345678/something_else/ssz_snappy"));
        assert_eq!(allowlist.topics.len(), 6);
    }

    /// An aggregation subnet named past the committee count is still one this
    /// node is asked to join, and its own `subscribe` goes through the filter.
    #[test]
    fn a_lean_subnet_the_node_was_told_to_join_is_listed() {
        let allowlist = Allowlist::lean(&lean_wire(2, &[9]));
        assert!(allowlist.contains(attestation_subnet_topic(9).hash().as_str()));
    }

    /// A lean network's topic set is far smaller than any hello cap another
    /// client enforces, so the floor is what limits one RPC there.
    #[test]
    fn a_lean_rpc_is_allowed_the_floor() {
        let allowlist = Allowlist::lean(&lean_wire(1, &[0]));
        assert_eq!(
            allowlist.max_subscriptions_per_request(),
            MIN_SUBSCRIPTIONS_PER_REQUEST
        );
    }
}
