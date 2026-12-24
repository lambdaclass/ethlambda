//! Follows the ethlambda node: its event stream, `/metrics` and peer list.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow};
use eventsource_stream::Eventsource;
use futures_util::StreamExt;
use serde_json::{Value, json};

use crate::config::NodeConfig;
use crate::outage::Outage;
use crate::phases::PhaseTracker;
use crate::prom::{Relayed, Scrape, quantile, relayed};
use crate::state::{Hub, Meta};

/// Percentiles and gauges, which no chart draws within a slot.
const VIEW_INTERVAL: f64 = 2.0;
const PEERS_INTERVAL: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_secs(2);
/// Scrapes kept for percentiles: a minute's worth, one per [`VIEW_INTERVAL`].
const WINDOW: usize = 30;
const TOPICS: &str = "block_gossip,block,head,data_column_sidecar,chain_reorg";

/// What the browsers draw from: counts (`_n`), and seconds spent (`_s`).
const RELAYED: &[Relayed] = &[
    Relayed("lean_beacon_gossip_messages_total", &["topic"], "msgs"),
    // Gossipsub's own counts, which not every build exports.
    Relayed(
        "gossipsub_topic_msg_recv_bytes_unfiltered_total",
        &["topic"],
        "bytes_in",
    ),
    Relayed(
        "gossipsub_topic_msg_sent_bytes_total",
        &["topic"],
        "bytes_out",
    ),
    Relayed(
        "lean_beacon_gossip_validation_total",
        &["kind", "outcome", "reason"],
        "verdict",
    ),
    Relayed(
        "lean_beacon_validation_queue_seconds_sum",
        &["kind"],
        "wait_s",
    ),
    Relayed(
        "lean_beacon_validation_queue_seconds_count",
        &["kind"],
        "wait_n",
    ),
    Relayed("lean_beacon_validation_run_seconds_sum", &["kind"], "run_s"),
    Relayed(
        "lean_beacon_validation_run_seconds_count",
        &["kind"],
        "run_n",
    ),
    Relayed(
        "lean_beacon_aggregate_mailbox_wait_seconds_sum",
        &[],
        "agg_wait_s",
    ),
    Relayed(
        "lean_beacon_aggregate_mailbox_wait_seconds_count",
        &[],
        "agg_wait_n",
    ),
    Relayed("lean_beacon_aggregate_processing_seconds_sum", &[], "agg_s"),
    Relayed(
        "lean_beacon_aggregate_processing_seconds_count",
        &[],
        "agg_n",
    ),
    Relayed("lean_block_import_phase_seconds_sum", &["phase"], "phase_s"),
    Relayed(
        "lean_block_import_phase_seconds_count",
        &["phase"],
        "phase_n",
    ),
    Relayed("lean_engine_new_payload_seconds_sum", &[], "payload_s"),
    Relayed("lean_engine_new_payload_seconds_count", &[], "payload_n"),
    Relayed("lean_engine_get_blobs_duration_seconds_sum", &[], "blobs_s"),
    Relayed(
        "lean_engine_get_blobs_duration_seconds_count",
        &[],
        "blobs_n",
    ),
    Relayed(
        "lean_data_columns_from_execution_layer_total",
        &["result"],
        "el_cols",
    ),
    Relayed("lean_data_columns_stored_total", &[], "cols_n"),
    Relayed("lean_state_write_seconds_sum", &[], "write_s"),
    Relayed("lean_state_write_seconds_count", &[], "write_n"),
    Relayed("lean_beacon_head_compute_time_seconds_sum", &[], "head_s"),
    Relayed("lean_beacon_head_compute_time_seconds_count", &[], "head_n"),
    Relayed(
        "lean_beacon_fast_confirmation_time_seconds_sum",
        &[],
        "fcr_s",
    ),
    Relayed(
        "lean_beacon_fast_confirmation_time_seconds_count",
        &[],
        "fcr_n",
    ),
    Relayed("lean_state_write_queue_depth", &[], "write_queue"),
];

pub fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is past 1970")
        .as_secs_f64()
}

async fn get_json(client: &reqwest::Client, url: String) -> anyhow::Result<Value> {
    let response = client
        .get(&url)
        .timeout(Duration::from_secs(20))
        .send()
        .await?
        .error_for_status()?;
    response.json().await.with_context(|| url)
}

/// The Beacon API quotes its integers.
fn quoted(value: &Value) -> Option<u64> {
    value.as_str()?.parse().ok()
}

pub async fn fetch_meta(client: &reqwest::Client, node: &NodeConfig) -> anyhow::Result<Meta> {
    let genesis = get_json(client, format!("{}/eth/v1/beacon/genesis", node.api_url)).await?;
    let spec = get_json(client, format!("{}/eth/v1/config/spec", node.api_url)).await?;
    let spec = &spec["data"];
    let slot_seconds = quoted(&spec["SECONDS_PER_SLOT"]).context("spec has no SECONDS_PER_SLOT")?;
    let slot_ms = slot_seconds * 1000;
    let slots_per_epoch = quoted(&spec["SLOTS_PER_EPOCH"]).context("no SLOTS_PER_EPOCH")?;
    // A third and a quarter of the slot, for a node that does not name them.
    let due = |key: &str, default| quoted(&spec[key]).unwrap_or(default) * slot_ms / 10_000;
    Ok(Meta {
        node: node.name.clone(),
        network: spec["CONFIG_NAME"].as_str().unwrap_or("unknown").to_owned(),
        genesis_time: quoted(&genesis["data"]["genesis_time"]).context("no genesis_time")?,
        slot_ms,
        slots_per_epoch,
        attestation_due_ms: [
            due("ATTESTATION_DUE_BPS", 3333),
            due("ATTESTATION_DUE_BPS_GLOAS", 2500),
        ],
        // Unscheduled is `u64::MAX`, which no slot number reaches.
        gloas_slot: quoted(&spec["GLOAS_FORK_EPOCH"])
            .and_then(|epoch| epoch.checked_mul(slots_per_epoch)),
        compare: None,
    })
}

pub async fn follow_events(client: reqwest::Client, node: NodeConfig, meta: Meta, hub: Hub) {
    let mut outage = Outage::new("event stream");
    loop {
        hub.publish("connected", json!(false));
        let ended = stream_events(&client, &node, &meta, &hub, &mut outage).await;
        outage.failed(&ended.err().unwrap_or_else(|| anyhow!("closed by the node")));
        tokio::time::sleep(RETRY).await;
    }
}

async fn stream_events(
    client: &reqwest::Client,
    node: &NodeConfig,
    meta: &Meta,
    hub: &Hub,
    outage: &mut Outage,
) -> anyhow::Result<()> {
    let url = format!("{}/eth/v1/events?topics={TOPICS}", node.api_url);
    let response = client.get(url).send().await?.error_for_status()?;
    outage.worked();
    hub.publish("connected", json!(true));
    let mut events = response.bytes_stream().eventsource();
    while let Some(event) = events.next().await {
        let event = event?;
        let now = unix_now();
        if let Ok(data) = serde_json::from_str(&event.data) {
            apply_event(meta, hub, &event.event, &data, now);
        }
    }
    Ok(())
}

fn apply_event(meta: &Meta, hub: &Hub, topic: &str, data: &Value, now: f64) {
    let Some(slot) = quoted(&data["slot"]) else {
        return;
    };
    let root = match topic {
        "data_column_sidecar" => &data["block_root"],
        "chain_reorg" => &data["new_head_block"],
        _ => &data["block"],
    };
    let Some(root) = root.as_str() else { return };
    let start = meta.genesis_time as f64 + (slot * meta.slot_ms) as f64 / 1000.0;
    // To 0.1 ms: more digits are most of what a new browser downloads.
    let at = ((now - start) * 10_000.0).round() / 10.0;
    // Catch-up and backfill say nothing about how a slot went.
    if at > 2.0 * meta.slot_ms as f64 {
        return;
    }
    hub.update_slot(slot, root, |trace| match topic {
        "block_gossip" => trace.gossip = trace.gossip.or(Some(at)),
        "block" => trace.imported = trace.imported.or(Some(at)),
        "head" => trace.head = trace.head.or(Some(at)),
        "chain_reorg" => trace.reorg = true,
        "data_column_sidecar" => {
            if let Some(index) = quoted(&data["index"])
                && !trace.columns.iter().any(|(seen, _)| *seen == index)
            {
                trace.columns.push((index, at));
            }
        }
        _ => {}
    });
}

pub async fn poll_metrics(client: reqwest::Client, node: NodeConfig, hub: Hub) {
    let url = format!("{}/metrics", node.metrics_url);
    let mut outage = Outage::new("/metrics");
    let mut tracker = PhaseTracker::default();
    let mut window: VecDeque<(f64, Scrape)> = VecDeque::new();
    let mut viewed_at = 0.0;
    let mut ticks = tokio::time::interval(Duration::from_millis(node.metrics_interval_ms));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        let scrape = match scrape(&client, &url).await {
            Ok(scrape) => scrape,
            Err(err) => {
                if outage.failed(&err) {
                    hub.publish("metrics", json!(false));
                }
                continue;
            }
        };
        if outage.is_down() {
            hub.publish("metrics", json!(true));
        }
        outage.worked();
        let now = unix_now();
        if let Some(phases) = tracker.observe(&scrape) {
            hub.set_phases(phases);
        }
        hub.push_sample(now, relayed(&scrape, RELAYED));
        if now - viewed_at < VIEW_INTERVAL {
            continue;
        }
        viewed_at = now;
        let started = scrape.sum("lean_node_start_time_seconds");
        if window
            .back()
            .is_some_and(|(_, last)| last.sum("lean_node_start_time_seconds") != started)
        {
            // Counters start over with the process.
            window.clear();
        }
        if let Some((_, first)) = window.front() {
            hub.publish("node", node_view(first, &scrape));
        }
        if window.len() == WINDOW {
            window.pop_front();
        }
        window.push_back((now, scrape));
    }
}

async fn scrape(client: &reqwest::Client, url: &str) -> anyhow::Result<Scrape> {
    let response = client
        .get(url)
        .timeout(Duration::from_secs(5))
        .send()
        .await?
        .error_for_status()?;
    Ok(Scrape::parse(&response.text().await?))
}

/// What the browsers cannot work out from [`RELAYED`].
fn node_view(old: &Scrape, new: &Scrape) -> Value {
    const VALIDATION: &str = "lean_beacon_gossip_validation_seconds";

    let checks: HashMap<String, [Option<f64>; 2]> = new
        .by(&format!("{VALIDATION}_count"), "kind")
        .into_keys()
        .map(|kind| {
            let at = |q| quantile(old, new, VALIDATION, ("kind", &kind), q).map(|s| s * 1000.0);
            let percentiles = [at(0.5), at(0.99)];
            (kind, percentiles)
        })
        .collect();
    let gauge = |name: &str| new.sum(name);
    json!({
        "version": new.series("lean_node_info").first().and_then(|s| s.label("version")),
        "started": gauge("lean_node_start_time_seconds"),
        "status": new
            .series("lean_node_sync_status")
            .iter()
            .find(|s| s.value == 1.0)
            .and_then(|s| s.label("status")),
        "head": gauge("lean_head_slot"),
        "justified": gauge("lean_latest_justified_slot"),
        "finalized": gauge("lean_latest_finalized_slot"),
        "checks": checks,
        "peers": {
            "connected": gauge("lean_connected_peers"),
            "mesh": gauge("lean_gossip_mesh_peers"),
            "scores": new.by("lean_gossipsub_peers_by_score", "band"),
            "columns": new.by("lean_custody_column_peers", "column"),
            "goodbyes": new.by("lean_peer_goodbye_total", "reason"),
        },
    })
}

/// Peers without their addresses: the page may be public, and those belong to
/// other operators.
pub async fn poll_peers(client: reqwest::Client, node: NodeConfig, hub: Hub) {
    // Browsers get a random label: even part of a peer ID can be matched to an
    // address in the public DHT.
    let labels = RandomState::new();
    let mut outage = Outage::new("peer list");
    let mut first_seen: HashMap<String, f64> = HashMap::new();
    let mut baseline = true;
    let mut ticks = tokio::time::interval(PEERS_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        let url = format!("{}/eth/v1/node/peers?state=connected", node.api_url);
        let reply = match get_json(&client, url).await {
            Ok(reply) => reply,
            Err(err) => {
                outage.failed(&err);
                continue;
            }
        };
        outage.worked();
        let now = unix_now();
        let peers: Vec<Value> = reply["data"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|peer| {
                let id = peer["peer_id"].as_str()?;
                // How long peers found on the first poll were connected is
                // unknown, so they carry no time.
                let since =
                    *first_seen
                        .entry(id.to_owned())
                        .or_insert(if baseline { 0.0 } else { now });
                let address = peer["last_seen_p2p_address"].as_str().unwrap_or_default();
                Some(json!({
                    "label": format!("{:08x}", labels.hash_one(id) as u32),
                    "direction": peer["direction"],
                    "transport": if address.contains("/quic") { "quic" } else { "tcp" },
                    "ip": if address.starts_with("/ip6") { 6 } else { 4 },
                    "since": (since > 0.0).then_some(since),
                }))
            })
            .collect();
        let live: HashSet<&str> = reply["data"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p["peer_id"].as_str())
            .collect();
        first_seen.retain(|id, _| live.contains(id.as_str()));
        baseline = false;
        hub.publish("peers", json!(peers));
    }
}
