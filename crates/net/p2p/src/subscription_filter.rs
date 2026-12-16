//! Which gossipsub topics a peer may be recorded as subscribed to.
//!
//! Gossipsub keeps every topic a peer subscribes to in that peer's topic set
//! until the peer disconnects, and a topic's hash is its name. With every
//! subscription accepted, one connected peer could grow this node's memory
//! without limit, by subscribing to ever more topics or to ones with
//! megabyte-long names. An allowlist ([`Allowlist`]) of the topics this node
//! could subscribe or publish to closes that. A subscription to anything else
//! is dropped before it is stored, which bounds both a stored name's length
//! and how many names one peer can hold: at most the whole list. It covers the
//! publish side because gossipsub picks fanout and flood-publish peers from
//! the stored sets: without a subnet this node never joins on the list,
//! publishing to it (a gloas column sidecar, an attestation a validator client
//! submitted) would find no peer.
//!
//! The same filter also gates this node's own `subscribe`, so a topic missing
//! from the allowlist is one this node cannot join: the list is built from
//! what the topic code itself produces, not written out beside it.
//!
//! There is no count limit beside it, per peer or per RPC, as gossipsub's
//! `MaxCountSubscriptionFilter` would add:
//!
//! - A per-peer limit could only refuse an honest peer. The allowlist already
//!   bounds what a peer holds, and how many digests' topics an honest peer
//!   holds at once depends on its own client's join and leave timing, with a
//!   join counted before the leaves that follow it in later RPCs. A refused
//!   join is never resent, so such a peer would stay out of that digest's
//!   meshes and fanout until it reconnected.
//! - A per-RPC limit bounds how long one RPC holds the swarm task, not the
//!   work a peer can cause, and costs a log flood. Before the allowlist sees
//!   an RPC's subscriptions, gossipsub copies every topic name in it into a
//!   map (the default `filter_incoming_subscriptions`), on the swarm task
//!   rather than the connection's. That is about 0.15 µs an entry: some
//!   0.2 s for an RPC filled to `max_control_message_size` (12 MB here) with
//!   a million short names, measured on a copy of that pass and not in a
//!   running node. A limit would refuse such an RPC after one length check.
//!   The same names split over RPCs under the limit cost the same in total,
//!   though, so what a peer can make the swarm task spend is bounded by the
//!   bytes it sends either way. And an RPC over the limit is refused with an
//!   error gossipsub logs at `ERROR`, with no score penalty and no
//!   disconnect, so any connected peer could write error lines at will. A
//!   filter of our own cannot turn that refusal into a silent one: the
//!   method it would override takes gossipsub's `Subscription`, which the
//!   crate does not export. What does shorten the stall is a lower
//!   `max_control_message_size`, which is sized in `gossipsub_config`.

use std::collections::HashSet;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};

use ethlambda_types::state::VALIDATOR_REGISTRY_LIMIT;
use libp2p::gossipsub::{IdentTopic, TopicHash, TopicSubscriptionFilter};
use tracing::warn;

use crate::beacon::fork_schedule::ForkSchedule;
use crate::beacon::swarm::BeaconWireConfig;
use crate::beacon::topics;
use crate::gossipsub::{aggregation_topic, attestation_subnet_topic, block_topic};
use crate::{LeanWireConfig, WireConfig};

/// The topics a peer may be recorded as subscribed to, and the subscription
/// filter both wires run.
///
/// A handle on one shared list: gossipsub owns a clone as its filter, and the
/// `P2PServer` keeps another, so the node can list a digest before it joins
/// one that is not listed ([`Self::list`]). The list is built for a clock that
/// only moves forward, and the same filter gates this node's own joins, so
/// without that a clock stepped back past the listed digests would have the
/// rollover join topics gossipsub refuses, while recording them as held and
/// leaving the ones it was on: a node that hears and publishes nothing until
/// it is restarted.
#[derive(Clone)]
pub(crate) struct Allowlist {
    topics: Arc<RwLock<HashSet<TopicHash>>>,
}

impl TopicSubscriptionFilter for Allowlist {
    fn can_subscribe(&mut self, topic_hash: &TopicHash) -> bool {
        self.read().contains(topic_hash)
    }
}

impl Allowlist {
    pub(crate) fn for_wire(wire: &WireConfig) -> Self {
        match wire {
            WireConfig::Lean(lean) => Self::lean(lean),
            WireConfig::Beacon(beacon) => Self::beacon(beacon),
        }
    }

    /// Every topic under each digest still held at the first epoch of the
    /// digest the node starts on, and under every later one in the chain's
    /// schedule, fork and blob-parameter boundaries alike.
    ///
    /// Those are every digest this node can hold for the rest of the process.
    /// It starts on `fork_digest`, the one current at the wall clock, so at an
    /// epoch at or past that digest's activation, and an earlier digest is
    /// held until `UNSUBSCRIBE_LAG_EPOCHS` after its successor activates. That
    /// is always the previous digest, and on a schedule with boundaries closer
    /// together than the lag (a devnet forking at consecutive epochs) older
    /// ones too. From there the schedule only moves forward, as long as the
    /// clock does. A clock that stepped back to before those digests has the
    /// rollover (`beacon::transition`) join one that is not listed, so it
    /// lists the digest first ([`Self::list`]); gossipsub would refuse the
    /// join otherwise. A digest the
    /// chain left before that is one this node never subscribes or publishes
    /// under, so a peer's subscriptions to it are of no use here and are
    /// dropped. The range is taken from the start digest's first epoch, not
    /// from the epoch the node starts at, which this function is not told: so
    /// the previous digest stays listed however long ago the chain left it. Built once, at startup, so the next digest's topics are already
    /// listed when peers start subscribing to them ahead of its boundary, and
    /// the earlier ones' still are until they leave. A schedule change needs
    /// a restart anyway.
    ///
    /// The start digest is listed by name as well. It is one of the
    /// schedule's, so that adds nothing, except in a test that starts a swarm
    /// on a digest it made up. Such a digest cannot be placed on the schedule,
    /// so every scheduled digest is listed then, with a warning: outside a
    /// test it means the digest and the schedule were derived from different
    /// configurations.
    fn beacon(beacon: &BeaconWireConfig) -> Self {
        let schedule = ForkSchedule::new(&beacon.config, beacon.genesis_validators_root);
        let entries = schedule.entries();
        let start = entries
            .iter()
            .find(|entry| entry.digest == beacon.fork_digest);
        if start.is_none() {
            warn!(
                fork_digest = %hex::encode(beacon.fork_digest),
                "The fork digest this node starts on is not on its fork schedule; \
                 keeping peers' subscriptions under every scheduled digest"
            );
        }
        let first_held = start
            .and_then(|start| schedule.held_at(start.activation_epoch).first().copied())
            .and_then(|first| entries.iter().position(|entry| *entry == first))
            .unwrap_or(0);
        // A PQ digest's attestation subnets are its own count's; listing the
        // larger of the two under every digest covers both.
        let attestation_subnet_count = beacon
            .config
            .attestation_subnet_count
            .max(beacon.config.attestation_subnet_count_pq);
        let topics = entries[first_held..]
            .iter()
            .map(|entry| (entry.fork, entry.digest))
            .chain([(beacon.fork, beacon.fork_digest)])
            .flat_map(|(fork, digest)| topics::every_topic(fork, digest, attestation_subnet_count));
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

    /// An allowlist of exactly `topics`.
    pub(crate) fn of(topics: impl IntoIterator<Item = IdentTopic>) -> Self {
        let topics = topics.into_iter().map(|topic| topic.hash()).collect();
        Self {
            topics: Arc::new(RwLock::new(topics)),
        }
    }

    /// Add `topics` to the list, for every handle on it. Returns how many
    /// were not listed already.
    ///
    /// For the topics this node is about to join, called before the join is
    /// sent to the swarm: the list is what bounds a peer's stored
    /// subscriptions, so it grows only by what the node itself holds, which
    /// the fork schedule bounds. A topic listed late starts with no peer
    /// recorded on it. Subscriptions peers sent while it was unlisted were
    /// dropped, and gossipsub sends a subscription once, so its mesh fills as
    /// peers connect or subscribe again.
    pub(crate) fn list(&self, topics: impl IntoIterator<Item = IdentTopic>) -> usize {
        let mut listed = self.topics.write().unwrap_or_else(PoisonError::into_inner);
        topics
            .into_iter()
            .filter(|topic| listed.insert(topic.hash()))
            .count()
    }

    /// Every critical section is one set call, so a poisoned lock holds a set
    /// that is still whole and is read, not propagated: the filter runs on
    /// the swarm task.
    fn read(&self) -> RwLockReadGuard<'_, HashSet<TopicHash>> {
        self.topics.read().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, topic: &str) -> bool {
        self.read().contains(&TopicHash::from_raw(topic))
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

    /// A wire started at `epoch`, on the digest current then.
    fn beacon_wire_at(config: Config, epoch: u64) -> BeaconWireConfig {
        let genesis_validators_root = Root::repeat_byte(7);
        let schedule = ForkSchedule::new(&config, genesis_validators_root);
        let current = schedule.current_at(epoch);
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
            attestation_subnets_pq: Vec::new(),
        }
    }

    /// A wire started at genesis, so on the first digest: every digest of the
    /// schedule is listed.
    fn beacon_wire(config: Config) -> BeaconWireConfig {
        beacon_wire_at(config, 0)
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

    /// Whatever epoch the node starts at, every digest it holds from then on
    /// is listed: its own `subscribe` goes through the filter, so a digest
    /// missing here is one it could not join. Checked over the dense start of
    /// the schedule, where boundaries one epoch apart keep two earlier digests
    /// held at once, and around the two sparse boundaries.
    #[test]
    fn every_digest_held_from_startup_on_is_listed() {
        let config = scheduled_gloas();
        let start_epochs = (0..12).chain(995..1_005).chain(4_995..5_005);
        for start in start_epochs {
            let wire = beacon_wire_at(config.clone(), start);
            let allowlist = Allowlist::beacon(&wire);
            let schedule = ForkSchedule::new(&wire.config, wire.genesis_validators_root);
            for epoch in (start..start + 12).chain([1_000, 1_003, 5_000, 5_003]) {
                let held = schedule.held_at(epoch.max(start));
                for entry in held {
                    let block = topic_name(entry.digest, "beacon_block");
                    let fork = entry.fork;
                    assert!(
                        allowlist.contains(&block),
                        "{fork:?} at {epoch}, from {start}"
                    );
                }
            }
        }
    }

    /// A node started after several boundaries lists no digest the chain left
    /// before it started: it never subscribes or publishes under those again.
    /// Started at electra's first epoch, with capella, deneb and electra one
    /// epoch apart, it still holds capella and deneb, and so lists them.
    #[test]
    fn a_digest_left_before_startup_is_not_listed() {
        let wire = beacon_wire_at(scheduled_gloas(), 5);
        let allowlist = Allowlist::beacon(&wire);
        let schedule = ForkSchedule::new(&wire.config, wire.genesis_validators_root);
        assert_eq!(wire.fork_digest, digest_of(&schedule, ForkName::Electra));

        let listed = [
            ForkName::Capella,
            ForkName::Deneb,
            ForkName::Electra,
            ForkName::Fulu,
            ForkName::Gloas,
        ];
        let left = [ForkName::Phase0, ForkName::Altair, ForkName::Bellatrix];
        for (forks, expected) in [(&listed[..], true), (&left[..], false)] {
            for &fork in forks {
                let block = topic_name(digest_of(&schedule, fork), "beacon_block");
                assert_eq!(allowlist.contains(&block), expected, "{fork:?}");
            }
        }

        // Past the sparse fulu boundary, only electra is still held of the
        // earlier digests.
        let wire = beacon_wire_at(scheduled_gloas(), 1_000);
        let allowlist = Allowlist::beacon(&wire);
        let electra = topic_name(digest_of(&schedule, ForkName::Electra), "beacon_block");
        let deneb = topic_name(digest_of(&schedule, ForkName::Deneb), "beacon_block");
        assert!(allowlist.contains(&electra));
        assert!(!allowlist.contains(&deneb));
    }

    /// Mainnet's own schedule ends in three digests under one fork: fulu's and
    /// its two blob-parameter ones. A node started today is on the last and
    /// lists it and the one before; fulu's own digest and electra's were left
    /// long before. Started on the first blob-parameter digest's second epoch,
    /// it lists fulu's own too, which is held until two epochs after that
    /// boundary. The epochs are mainnet's, written out here, and the
    /// expectations follow from them rather than from `held_at`.
    #[test]
    fn a_start_on_a_blob_parameter_digest_lists_it_and_the_one_before() {
        const ELECTRA: u64 = 364_032;
        const FULU: u64 = 411_392;
        const FIRST_BLOB_PARAMETERS: u64 = 412_672;
        const SECOND_BLOB_PARAMETERS: u64 = 419_072;

        let config = Config::mainnet();
        let schedule = ForkSchedule::new(&config, Root::repeat_byte(7));
        let digest_from = |epoch: u64| {
            let entry = schedule
                .entries()
                .iter()
                .find(|entry| entry.activation_epoch == epoch);
            entry.expect("mainnet has a boundary at this epoch").digest
        };
        let block = |epoch: u64| topic_name(digest_from(epoch), "beacon_block");
        let digests: HashSet<_> = [FULU, FIRST_BLOB_PARAMETERS, SECOND_BLOB_PARAMETERS]
            .map(digest_from)
            .into();
        assert_eq!(digests.len(), 3, "one fork, three digests");

        let wire = beacon_wire_at(config.clone(), SECOND_BLOB_PARAMETERS + 10_000);
        assert_eq!(wire.fork_digest, digest_from(SECOND_BLOB_PARAMETERS));
        assert_eq!(wire.fork, ForkName::Fulu);
        let allowlist = Allowlist::beacon(&wire);
        assert!(allowlist.contains(&block(SECOND_BLOB_PARAMETERS)));
        assert!(allowlist.contains(&block(FIRST_BLOB_PARAMETERS)));
        assert!(!allowlist.contains(&block(FULU)));
        assert!(!allowlist.contains(&block(ELECTRA)));

        let wire = beacon_wire_at(config, FIRST_BLOB_PARAMETERS + 1);
        assert_eq!(wire.fork_digest, digest_from(FIRST_BLOB_PARAMETERS));
        let allowlist = Allowlist::beacon(&wire);
        assert!(allowlist.contains(&block(SECOND_BLOB_PARAMETERS)));
        assert!(allowlist.contains(&block(FIRST_BLOB_PARAMETERS)));
        assert!(allowlist.contains(&block(FULU)));
        assert!(!allowlist.contains(&block(ELECTRA)));
    }

    #[test]
    fn the_filter_gates_this_nodes_own_subscriptions_by_the_allowlist() {
        let wire = beacon_wire(scheduled_gloas());
        let digest = wire.fork_digest;
        let mut filter = Allowlist::beacon(&wire);

        let listed = IdentTopic::new(topic_name(digest, "beacon_block")).hash();
        let unlisted = IdentTopic::new(topic_name(digest, "light_client_finality_update")).hash();
        assert!(filter.can_subscribe(&listed));
        assert!(!filter.can_subscribe(&unlisted));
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
        assert_eq!(allowlist.read().len(), 6);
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

        assert_eq!(allowlist.read().len(), 2 + VALIDATOR_REGISTRY_LIMIT);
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
    /// The list is shared with the filter gossipsub owns: a topic listed
    /// through one handle is one the behaviour holding another will join. A
    /// join of an unlisted topic is refused, which is what the fork rollover
    /// lists a digest to avoid.
    #[test]
    fn a_topic_listed_later_can_be_joined_by_the_behaviour_holding_the_filter() {
        use libp2p::gossipsub::{
            Behaviour, IdentityTransform, MessageAuthenticity, SubscriptionError,
        };

        let listed_at_start = IdentTopic::new("/eth2/aaaaaaaa/beacon_block/ssz_snappy");
        let listed_later = IdentTopic::new("/eth2/bbbbbbbb/beacon_block/ssz_snappy");
        let allowlist = Allowlist::of([listed_at_start.clone()]);
        let mut gossipsub: Behaviour<IdentityTransform, Allowlist> =
            Behaviour::new_with_subscription_filter(
                MessageAuthenticity::Anonymous,
                crate::gossipsub_config(std::time::Duration::from_secs(60), false),
                allowlist.clone(),
            )
            .expect("the node's own gossipsub configuration");

        assert!(matches!(gossipsub.subscribe(&listed_at_start), Ok(true)));
        assert!(matches!(
            gossipsub.subscribe(&listed_later),
            Err(SubscriptionError::NotAllowed)
        ));

        assert_eq!(allowlist.list([listed_later.clone()]), 1);
        assert!(matches!(gossipsub.subscribe(&listed_later), Ok(true)));
        // Listing what is listed already adds nothing.
        assert_eq!(allowlist.list([listed_later, listed_at_start]), 0);
    }
}
