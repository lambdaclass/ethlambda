//! The Compare pane: two clients on matching hosts, measured by the same
//! exporters, read back from the Prometheus that scrapes both.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, bail};
use serde_json::{Value, json};

use crate::config::CompareConfig;
use crate::node::unix_now;
use crate::outage::Outage;
use crate::state::Hub;

const HISTORY_SECS: f64 = 6.0 * 3600.0;
/// Prometheus scrapes the observers this often, inside every 12 s slot.
const SLOT_STEP: u64 = 10;
const RESOURCE_STEP: u64 = 60;
const REFRESH: Duration = Duration::from_secs(12);
/// Resource series and averages move slowly: every fifth refresh.
const SLOW_EVERY: u32 = 5;

/// Recent slots sent again on each refresh, since a scrape can land late.
const RESENT_SLOTS: usize = 20;

/// One client's arrivals for a slot, in ms after it started.
type Arrivals = BTreeMap<u64, f64>;

struct Prometheus<'a> {
    client: &'a reqwest::Client,
    config: &'a CompareConfig,
}

impl Prometheus<'_> {
    async fn get(&self, path: &str, query: &[(&str, String)]) -> anyhow::Result<Vec<Value>> {
        let url = reqwest::Url::parse_with_params(
            &format!("{}/api/v1/{path}", self.config.prometheus_url),
            query,
        )?;
        let reply = self.client.get(url).timeout(Duration::from_secs(20));
        let mut reply: Value = reply.send().await?.json().await?;
        if reply["status"] != "success" {
            bail!("prometheus: {}", reply["error"]);
        }
        match reply["data"]["result"].take() {
            Value::Array(result) => Ok(result),
            _ => bail!("prometheus: no result"),
        }
    }

    /// `[client 0, client 1]` of a query returning one series per client.
    async fn range(
        &self,
        query: &str,
        from: f64,
        to: f64,
        step: u64,
    ) -> anyhow::Result<[Vec<(f64, f64)>; 2]> {
        let params = [
            ("query", query.to_owned()),
            ("start", from.to_string()),
            ("end", to.to_string()),
            ("step", step.to_string()),
        ];
        let result = self.get("query_range", &params).await?;
        Ok(self.per_client(&result, |series| {
            series["values"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(point)
                .collect()
        }))
    }

    async fn instant(&self, query: &str) -> anyhow::Result<[Option<f64>; 2]> {
        let result = self.get("query", &[("query", query.to_owned())]).await?;
        Ok(self.per_client(&result, |series| point(&series["value"]).map(|(_, v)| v)))
    }

    fn per_client<T: Default>(&self, result: &[Value], read: impl Fn(&Value) -> T) -> [T; 2] {
        self.config.clients.each_ref().map(|name| {
            result
                .iter()
                .find(|series| series["metric"]["client"] == name.as_str())
                .map(&read)
                .unwrap_or_default()
        })
    }
}

/// Prometheus writes a sample as `[time, "value"]`.
fn point(value: &Value) -> Option<(f64, f64)> {
    let number: f64 = value[1].as_str()?.parse().ok()?;
    // Four decimals suit cores and milliseconds alike.
    let number = (number * 1e4).round() / 1e4;
    number.is_finite().then_some((value[0].as_f64()?, number))
}

/// Joins an observer's "last slot" and "last arrival" gauges. Both come from
/// one scrape, so equal timestamps mean the arrival is that slot's.
fn arrivals(slots: &[(f64, f64)], last_ms: &[(f64, f64)]) -> Arrivals {
    let at: BTreeMap<u64, f64> = last_ms.iter().map(|(t, ms)| (*t as u64, *ms)).collect();
    slots
        .iter()
        .filter_map(|(t, slot)| Some((*slot as u64, *at.get(&(*t as u64))?)))
        .collect()
}

pub async fn run(client: reqwest::Client, config: CompareConfig, hub: Hub) {
    let prometheus = Prometheus {
        client: &client,
        config: &config,
    };
    // [block, head] arrivals of each client.
    let mut slots: [[Arrivals; 2]; 2] = Default::default();
    let mut from = unix_now() - HISTORY_SECS;
    let mut round = 0;
    let mut slots_outage = Outage::new("comparison: slot query");
    let mut resources_outage = Outage::new("comparison: resource query");
    loop {
        match refresh_slots(&prometheus, &mut slots, from).await {
            Ok(until) => {
                slots_outage.worked();
                // Overlap, so a scrape that was late to land is picked up.
                from = until - 120.0;
                publish_slots(&slots, &hub);
            }
            Err(err) => {
                slots_outage.failed(&err);
            }
        }
        if round % SLOW_EVERY == 0 {
            match resources(&prometheus).await {
                Ok(payload) => {
                    resources_outage.worked();
                    hub.publish("compare", payload);
                }
                Err(err) => {
                    resources_outage.failed(&err);
                }
            }
        }
        round += 1;
        tokio::time::sleep(REFRESH).await;
    }
}

async fn refresh_slots(
    prometheus: &Prometheus<'_>,
    slots: &mut [[Arrivals; 2]; 2],
    from: f64,
) -> anyhow::Result<f64> {
    let to = unix_now();
    for (kind, name) in ["block", "head"].into_iter().enumerate() {
        let slot_query = format!("cl_obs_{name}_slot");
        let last_query = format!("cl_obs_{name}_arrival_last_ms");
        let (slot, last) = tokio::try_join!(
            prometheus.range(&slot_query, from, to, SLOT_STEP),
            prometheus.range(&last_query, from, to, SLOT_STEP),
        )?;
        for side in 0..2 {
            slots[side][kind].extend(arrivals(&slot[side], &last[side]));
        }
    }
    let oldest = slots
        .iter()
        .flatten()
        .filter_map(|arrivals| arrivals.last_key_value())
        .map(|(slot, _)| slot.saturating_sub(HISTORY_SECS as u64 / 12))
        .max()
        .unwrap_or(0);
    for arrivals in slots.iter_mut().flatten() {
        *arrivals = arrivals.split_off(&oldest);
    }
    Ok(to)
}

fn publish_slots(slots: &[[Arrivals; 2]; 2], hub: &Hub) {
    let [[ours_block, ours_head], [theirs_block, theirs_head]] = slots;
    // Only slots measured on both sides, so neither is judged on blocks the
    // other's scrape missed.
    let pairs: Vec<Value> = ours_head
        .iter()
        .filter_map(|(slot, head)| {
            Some(json!([
                slot,
                ours_block.get(slot)?,
                head,
                theirs_block.get(slot)?,
                theirs_head.get(slot)?,
            ]))
        })
        .collect();
    hub.publish_tail("pairs", pairs, RESENT_SLOTS);

    // The observer sits on the node's host; the collector may not. The same
    // `block` event timed by both gives the delay to take off our own times.
    hub.set_delays(ours_block);
}

/// `(key, query)`; each query yields one series per client.
const FIGURES: [(&str, &str); 10] = [
    (
        "cpu",
        r#"sum by (client)(rate(namedprocess_namegroup_cpu_seconds_total{groupname="cl"}[1h]))"#,
    ),
    (
        "memory",
        r#"avg_over_time(namedprocess_namegroup_memory_bytes{groupname="cl",memtype="resident"}[1h])"#,
    ),
    (
        "threads",
        r#"namedprocess_namegroup_num_threads{groupname="cl"}"#,
    ),
    (
        "disk",
        r#"max by (client)(eth_disk_usage_bytes{directory="/var/lib/cl"})"#,
    ),
    (
        "peers",
        r#"sum by (client)(eth_con_peers{state="connected"})"#,
    ),
    (
        "started",
        r#"namedprocess_namegroup_oldest_start_time_seconds{groupname="cl"}"#,
    ),
    // Means, not percentiles: half the answers fall in the first bucket.
    ("api_head_header", API_HEAD_HEADER),
    ("api_syncing", API_SYNCING),
    ("api_finality", API_FINALITY),
    // The execution clients are the same build: this checks that the hosts
    // are as alike as the comparison assumes.
    (
        "el_payload",
        "sum by (client)(rate(newpayload_ingress_to_response_ms_sum[1h])) / sum by (client)(rate(newpayload_ingress_to_response_ms_count[1h]))",
    ),
];
const API_HEAD_HEADER: &str = r#"sum by (client)(rate(cl_obs_api_duration_ms_sum{endpoint="head_header"}[1h])) / sum by (client)(rate(cl_obs_api_duration_ms_count{endpoint="head_header"}[1h]))"#;
const API_SYNCING: &str = r#"sum by (client)(rate(cl_obs_api_duration_ms_sum{endpoint="syncing"}[1h])) / sum by (client)(rate(cl_obs_api_duration_ms_count{endpoint="syncing"}[1h]))"#;
const API_FINALITY: &str = r#"sum by (client)(rate(cl_obs_api_duration_ms_sum{endpoint="finality_checkpoints"}[1h])) / sum by (client)(rate(cl_obs_api_duration_ms_count{endpoint="finality_checkpoints"}[1h]))"#;

async fn resources(prometheus: &Prometheus<'_>) -> anyhow::Result<Value> {
    let to = unix_now();
    let from = to - HISTORY_SECS;
    let versions = [("query", "eth_con_node_version".to_owned())];
    let (cpu, memory, versions) = tokio::try_join!(
        prometheus.range(
            r#"sum by (client)(rate(namedprocess_namegroup_cpu_seconds_total{groupname="cl"}[5m]))"#,
            from,
            to,
            RESOURCE_STEP
        ),
        prometheus.range(
            r#"namedprocess_namegroup_memory_bytes{groupname="cl",memtype="resident"}"#,
            from,
            to,
            RESOURCE_STEP
        ),
        prometheus.get("query", &versions),
    )
    .context("resource series")?;
    let versions = prometheus.per_client(&versions, |series| {
        series["metric"]["version"].as_str().map(str::to_owned)
    });

    let mut figures = serde_json::Map::new();
    for (key, query) in FIGURES {
        figures.insert(key.to_owned(), json!(prometheus.instant(query).await?));
    }
    Ok(json!({
        "versions": versions,
        "cpu": cpu,
        "memory": memory,
        "figures": figures,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrivals_pair_by_scrape() {
        let slots = [(10.0, 7.0), (20.0, 7.0), (30.0, 8.0), (40.0, 9.0)];
        let last = [(10.0, 1500.0), (20.0, 1500.0), (30.0, 900.5)];
        let joined = arrivals(&slots, &last);
        // Slot 9 has no arrival from its own scrape, so it is left out.
        assert_eq!(joined, Arrivals::from([(7, 1500.0), (8, 900.5)]));
    }

    #[test]
    fn point_rejects_nan() {
        assert_eq!(point(&json!([5.0, "1.5"])), Some((5.0, 1.5)));
        assert_eq!(point(&json!([5.0, "NaN"])), None);
    }
}
