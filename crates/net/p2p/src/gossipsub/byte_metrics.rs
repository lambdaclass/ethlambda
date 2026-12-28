//! Gossip traffic in bytes, by topic kind, from gossipsub's own counters.
//!
//! Only gossipsub sees duplicates and what it forwards, so only it can count
//! them. It counts into a `prometheus-client` registry, one series per topic,
//! which is one per subnet and fork digest. [`GossipBytes`] sums those by topic
//! kind into the registry `/metrics` serves.
//!
//! Its text is never served as it is: `prometheus-client` does not escape label
//! values, and a topic name is the sender's to write.

use ethlambda_metrics::{Collector, Desc, IntCounterVec, MetricFamily, Opts};
use libp2p::gossipsub::MetricsConfig;
use libp2p::metrics::Registry;
use prometheus_client::encoding::text::encode_registry;
use tracing::warn;

use super::messages::{
    AGGREGATION_TOPIC_KIND, ATTESTATION_SUBNET_TOPIC_PREFIX, BLOCK_TOPIC_KIND, topic_kind,
};
use crate::Gossipsub;
use crate::beacon::topics::metric_kind;

/// What other clients put before gossipsub's own metric names, and no `lean_`,
/// so that one query reads them all.
const PREFIX: &str = "gossipsub_";

/// The counters served: name and help text.
const COUNTERS: [(&str, &str); 3] = [
    (
        "gossipsub_topic_msg_sent_bytes_total",
        "Bytes of gossip messages sent, once per peer, by topic kind",
    ),
    (
        "gossipsub_topic_msg_recv_bytes_total",
        "Bytes of gossip messages received, first copies only, by topic kind",
    ),
    (
        "gossipsub_topic_msg_recv_bytes_unfiltered_total",
        "Bytes of gossip messages received, duplicates included, by topic kind",
    ),
];

pub(crate) struct GossipBytes {
    registry: Registry,
    descs: Vec<Desc>,
}

/// Turn on `gossipsub`'s counters. To be called before it joins any topic: it
/// counts only topics whose join it saw.
pub(crate) fn instrument(gossipsub: Gossipsub) -> (Gossipsub, GossipBytes) {
    let mut registry = Registry::default();
    let config = MetricsConfig {
        // Topics gossipsub counts over the life of the process. It forgets none,
        // so any limit is reached after enough fork digests, and every topic
        // joined from then on goes uncounted. No limit is needed: the only
        // topics left to count are the ones this node joins.
        max_topics: usize::MAX,
        // A topic this node never joined is one a peer named.
        max_never_subscribed_topics: 0,
        ..Default::default()
    };
    let gossipsub = gossipsub.with_metrics(&mut registry, config);
    let descs = counters()
        .iter()
        .flat_map(|counter| counter.desc().into_iter().cloned())
        .collect();
    (gossipsub, GossipBytes { registry, descs })
}

fn counters() -> [IntCounterVec; 3] {
    COUNTERS.map(|(name, help)| {
        IntCounterVec::new(Opts::new(name, help), &["topic"]).expect("valid metric")
    })
}

/// The label of `topic`: its kind, with every subnet of a family sharing one.
fn topic_label(topic: &str) -> Option<&'static str> {
    let kind = topic_kind(topic)?;
    metric_kind(kind).or_else(|| match kind {
        BLOCK_TOPIC_KIND => Some(BLOCK_TOPIC_KIND),
        AGGREGATION_TOPIC_KIND => Some(AGGREGATION_TOPIC_KIND),
        _ => kind
            .starts_with(ATTESTATION_SUBNET_TOPIC_PREFIX)
            .then_some(ATTESTATION_SUBNET_TOPIC_PREFIX),
    })
}

impl Collector for GossipBytes {
    fn desc(&self) -> Vec<&Desc> {
        self.descs.iter().collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        // Its text is the only way to read a `prometheus-client` registry.
        let mut text = String::new();
        if let Err(err) = encode_registry(&mut text, &self.registry) {
            warn!(%err, "Failed to read gossipsub's metrics");
        }
        let counters = counters();
        for line in text.lines() {
            let Some((name, series)) = line.split_once('{') else {
                continue;
            };
            let Some(index) = COUNTERS
                .iter()
                .position(|(ours, _)| ours.strip_prefix(PREFIX) == Some(name))
            else {
                continue;
            };
            // The one label value that is a path is the topic.
            let label = series
                .split('"')
                .find(|part| part.starts_with('/'))
                .and_then(topic_label);
            let bytes = series.rsplit(' ').next().and_then(|n| n.parse().ok());
            if let (Some(label), Some(bytes)) = (label, bytes) {
                counters[index].with_label_values(&[label]).inc_by(bytes);
            }
        }
        counters.iter().flat_map(Collector::collect).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use futures::StreamExt;
    use libp2p::gossipsub::{Event, IdentTopic, MessageAuthenticity};
    use libp2p::swarm::SwarmEvent;
    use libp2p::{Swarm, noise, tcp, yamux};

    use super::*;
    use crate::subscription_filter::Allowlist;

    fn node(topics: &[IdentTopic]) -> (Swarm<Gossipsub>, GossipBytes) {
        node_knowing(topics, topics)
    }

    /// A node that joins `topics` and hears of its peers' interest in `known`.
    fn node_knowing(
        known: &[IdentTopic],
        topics: &[IdentTopic],
    ) -> (Swarm<Gossipsub>, GossipBytes) {
        let gossipsub = Gossipsub::new_with_subscription_filter(
            MessageAuthenticity::Anonymous,
            crate::gossipsub_config(Duration::from_secs(60), false),
            Allowlist::of(known.iter().cloned()),
        )
        .unwrap();
        let (mut gossipsub, bytes) = instrument(gossipsub);
        for topic in topics {
            gossipsub.subscribe(topic).unwrap();
        }
        let swarm = libp2p::SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|_| gossipsub)
            .unwrap()
            .with_swarm_config(|config| {
                config.with_idle_connection_timeout(Duration::from_secs(60))
            })
            .build();
        (swarm, bytes)
    }

    fn totals(bytes: &GossipBytes, name: &str) -> HashMap<String, u64> {
        let families = bytes.collect();
        let family = families.iter().find(|family| family.name() == name);
        family
            .expect("every counter is collected")
            .get_metric()
            .iter()
            .map(|metric| {
                let label = metric.get_label()[0].value().to_owned();
                (label, metric.get_counter().value() as u64)
            })
            .collect()
    }

    const REPEATS: usize = 200;

    /// Connect the two and send one message on each of `topics`.
    async fn exchange(
        sender: &mut Swarm<Gossipsub>,
        receiver: &mut Swarm<Gossipsub>,
        topics: &[IdentTopic],
    ) {
        receiver
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let exchange = async {
            let mut unsent = topics.to_vec();
            let mut arrived = 0;
            while arrived < topics.len() {
                // Refused until the peers have told each other their topics.
                unsent.retain(|topic| {
                    // Its own bytes, so that neither passes for a copy.
                    let data = topic.hash().as_str().repeat(REPEATS);
                    sender.behaviour_mut().publish(topic.clone(), data).is_err()
                });
                tokio::select! {
                    _ = sender.select_next_some() => {}
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                    event = receiver.select_next_some() => match event {
                        SwarmEvent::NewListenAddr { address, .. } => sender.dial(address).unwrap(),
                        SwarmEvent::Behaviour(Event::Message { .. }) => arrived += 1,
                        _ => {}
                    },
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), exchange)
            .await
            .expect("every message arrives");
    }

    /// Two subnets add up under one label, on both ends of the connection, and
    /// to at least the payloads: gossipsub counts the topic name with each.
    #[tokio::test]
    async fn bytes_on_the_wire_are_summed_by_topic_kind() {
        let subnets = [1, 2].map(|subnet| {
            IdentTopic::new(format!(
                "/eth2/aaaaaaaa/beacon_attestation_{subnet}/ssz_snappy"
            ))
        });
        let (mut sender, sent) = node(&subnets);
        let (mut receiver, received) = node(&subnets);
        exchange(&mut sender, &mut receiver, &subnets).await;

        let sent = totals(&sent, "gossipsub_topic_msg_sent_bytes_total");
        let payload = |topic: &IdentTopic| topic.hash().as_str().len() * REPEATS;
        let payloads = subnets.iter().map(payload).sum::<usize>() as u64;
        assert!((payloads..payloads + 200).contains(&sent["beacon_attestation"]));
        assert_eq!(sent.len(), 1);
        assert_eq!(
            totals(&received, "gossipsub_topic_msg_recv_bytes_total"),
            sent
        );
        assert_eq!(
            totals(&received, "gossipsub_topic_msg_recv_bytes_unfiltered_total"),
            sent
        );
    }

    /// A topic outside the node's own subscriptions, as every topic a peer makes
    /// up is, gets no series, though its bytes went over the wire.
    #[tokio::test]
    async fn a_topic_this_node_never_joined_is_not_counted() {
        let topics = ["beacon_attestation_1", "data_column_sidecar_7"]
            .map(|kind| IdentTopic::new(format!("/eth2/aaaaaaaa/{kind}/ssz_snappy")));
        let (mut sender, sent) = node_knowing(&topics, &topics[..1]);
        let (mut receiver, received) = node(&topics);
        exchange(&mut sender, &mut receiver, &topics).await;

        let sent = totals(&sent, "gossipsub_topic_msg_sent_bytes_total");
        assert_eq!(sent.keys().collect::<Vec<_>>(), ["beacon_attestation"]);
        let received = totals(&received, "gossipsub_topic_msg_recv_bytes_total");
        assert_eq!(received.len(), 2);
    }

    #[test]
    fn a_topic_is_labelled_by_its_kind_on_either_wire() {
        for (topic, label) in [
            ("/eth2/aaaaaaaa/beacon_block/ssz_snappy", "beacon_block"),
            (
                "/eth2/aaaaaaaa/data_column_sidecar_7/ssz_snappy",
                "data_column_sidecar",
            ),
            ("/leanconsensus/0/attestation_3/ssz_snappy", "attestation"),
            ("/leanconsensus/0/aggregation/ssz_snappy", "aggregation"),
            ("/leanconsensus/0/block/ssz_snappy", "block"),
        ] {
            assert_eq!(topic_label(topic), Some(label));
        }
        assert_eq!(topic_label("/eth2/aaaaaaaa/nonsense/ssz_snappy"), None);
    }
}
