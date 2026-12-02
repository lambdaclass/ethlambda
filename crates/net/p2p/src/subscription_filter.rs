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
//!   stored, which bounds both a stored name's length and how many names one
//!   peer can hold: at most the whole list. It covers the publish side because
//!   gossipsub picks fanout and flood-publish peers from the stored sets:
//!   without a subnet this node never joins on the list, publishing to it (a
//!   gloas column sidecar, an attestation a validator client submitted) would
//!   find no peer.
//! - **A count limit** around it (`MaxCountSubscriptionFilter`) on the
//!   entries one RPC carries, counted before the allowlist drops any, which
//!   keeps the filter's own pass over one RPC short.
//!
//! The same filter also gates this node's own `subscribe`, so a topic missing
//! from the allowlist is one this node cannot join: the list is built from
//! what the topic code itself produces, not written out beside it.
//!
//! A limit hit loses the whole RPC: gossipsub ignores every subscription in
//! it, and neither a peer's hello nor a join is ever sent again, so that peer
//! would be left out of those meshes for good. No limit is therefore sized
//! from how many digests a peer is expected to hold at once: that depends on
//! the peer's own join and leave timing, which other clients choose for
//! themselves, and gossipsub sees a join before the leave that follows it.

use std::collections::HashSet;

use ethlambda_types::state::VALIDATOR_REGISTRY_LIMIT;
use libp2p::gossipsub::{
    IdentTopic, MaxCountSubscriptionFilter, TopicHash, WhitelistSubscriptionFilter,
};

use crate::beacon::fork_schedule::ForkSchedule;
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
        let topics = schedule
            .entries()
            .iter()
            .map(|entry| (entry.fork, entry.digest))
            .chain([(beacon.fork, beacon.fork_digest)])
            .flat_map(|(fork, digest)| {
                topics::every_topic(fork, digest, beacon.config.attestation_subnet_count)
            });
        Self::of(topics)
    }

    /// The block and aggregation topics and every attestation subnet a
    /// validator can publish on, under lean's one fork digest.
    ///
    /// A validator publishes on `validator_id % attestation_committee_count`,
    /// and a validator id is below [`VALIDATOR_REGISTRY_LIMIT`], so the
    /// subnets anyone publishes on are below the smaller of the two. The
    /// committee count is operator input with no upper bound of its own; the
    /// registry limit keeps a huge one from costing a topic per committee at
    /// startup. The subnets this node was told to subscribe to are added on
    /// their own, since its own `subscribe` goes through the filter.
    fn lean(lean: &LeanWireConfig) -> Self {
        let published_on = lean
            .attestation_committee_count
            .min(VALIDATOR_REGISTRY_LIMIT as u64);
        let subnets: HashSet<u64> = (0..published_on)
            .chain(lean.subscription_subnets.iter().copied())
            .collect();
        let topics = [block_topic(), aggregation_topic()]
            .into_iter()
            .chain(subnets.into_iter().map(attestation_subnet_topic));
        Self::of(topics)
    }

    fn of(topics: impl IntoIterator<Item = IdentTopic>) -> Self {
        let topics = topics.into_iter().map(|topic| topic.hash()).collect();
        Self { topics }
    }

    #[cfg(test)]
    fn contains(&self, topic: &str) -> bool {
        self.topics.contains(&TopicHash::from_raw(topic))
    }

    /// The most listed topics one peer may hold: all of them.
    ///
    /// The allowlist already bounds what a peer holds, so this limit never
    /// refuses anything. Any lower one could refuse an honest peer: it holds
    /// as many digests' topics at once as its own client's join and leave
    /// rules say, and gossipsub counts a join to a new digest before the
    /// leaves from an old one that follow it in later RPCs. A refused join is
    /// never resent, so the peer would stay out of the new digest's meshes and
    /// fanout until it reconnected.
    ///
    /// On mainnet's schedule that is about ten digests' topics, a couple of
    /// thousand short names per peer.
    fn max_subscribed_topics(&self) -> usize {
        self.topics.len()
    }

    /// The most subscription entries one RPC may carry.
    ///
    /// Counted before the allowlist drops anything, so it has to cover a whole
    /// hello from another client, topics this node does not list included
    /// (light client updates, execution proofs, inclusion lists). Twice the
    /// whole allowlist leaves as much room for those again, and for a peer
    /// that leaves and joins topics in one RPC. The frame size already bounds
    /// what one RPC costs to parse; this only keeps the filter's own pass
    /// short.
    fn max_subscriptions_per_request(&self) -> usize {
        self.topics
            .len()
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

    /// No set of listed topics is over the per-peer limit, however many
    /// digests it spans, and an RPC may carry every listed topic with as many
    /// unlisted ones again.
    #[test]
    fn no_set_of_listed_topics_is_over_a_limit() {
        let wire = beacon_wire(scheduled_gloas());
        let allowlist = Allowlist::beacon(&wire);
        let listed = allowlist.topics.len();

        assert_eq!(allowlist.max_subscribed_topics(), listed);
        assert!(allowlist.max_subscriptions_per_request() >= 2 * listed);
        assert!(allowlist.max_subscriptions_per_request() >= MIN_SUBSCRIPTIONS_PER_REQUEST);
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

    /// The committee count has no upper bound of its own, but no validator id
    /// reaches the registry limit, so no subnet past it is published on and
    /// none is listed. A count of `u64::MAX` must not cost a topic per
    /// committee.
    #[test]
    fn a_lean_committee_count_past_the_registry_lists_only_subnets_published_on() {
        let allowlist = Allowlist::lean(&lean_wire(u64::MAX, &[]));
        let registry = VALIDATOR_REGISTRY_LIMIT as u64;

        assert_eq!(allowlist.topics.len(), 2 + VALIDATOR_REGISTRY_LIMIT);
        assert!(allowlist.contains(attestation_subnet_topic(registry - 1).hash().as_str()));
        assert!(!allowlist.contains(attestation_subnet_topic(registry).hash().as_str()));
    }

    /// A subnet this node was told to join is listed even past the registry
    /// limit, since its own `subscribe` goes through the filter.
    #[test]
    fn a_lean_subnet_the_node_was_told_to_join_past_the_registry_is_listed() {
        let past_registry = VALIDATOR_REGISTRY_LIMIT as u64 + 5;
        let allowlist = Allowlist::lean(&lean_wire(u64::MAX, &[past_registry]));
        assert!(allowlist.contains(attestation_subnet_topic(past_registry).hash().as_str()));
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
