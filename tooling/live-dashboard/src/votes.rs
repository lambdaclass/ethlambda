//! Counts the attestations a client announces, per 100 ms, from its Beacon API
//! event stream: the one live source every client offers alike.

use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use eventsource_stream::Eventsource;
use futures_util::StreamExt;

use crate::node::unix_now;
use crate::outage::Outage;
use crate::state::Hub;

const BINS_PER_SEC: f64 = 10.0;
const RETRY: Duration = Duration::from_secs(2);
/// A synced node announces votes and a block every slot, so a feed silent for
/// longer has stalled, even if keep-alives still come.
const STALLED: Duration = Duration::from_secs(20);

/// `side`: 0 for the configured node, 1 for the client it is compared with.
pub async fn follow(client: reqwest::Client, api_url: String, side: usize, hub: Hub) {
    let url = format!("{api_url}/eth/v1/events?topics=single_attestation,block_gossip");
    let mut outage = Outage::new(
        [
            "attestation stream",
            "the other client's attestation stream",
        ][side],
    );
    loop {
        if let Err(err) = count(&client, &url, side, &hub, &mut outage).await {
            outage.failed(&err);
        }
        tokio::time::sleep(RETRY).await;
    }
}

async fn count(
    client: &reqwest::Client,
    url: &str,
    side: usize,
    hub: &Hub,
    outage: &mut Outage,
) -> anyhow::Result<()> {
    let response = client.get(url).send().await?.error_for_status()?;
    let mut events = response.bytes_stream().eventsource();
    let mut ticks = tokio::time::interval(Duration::from_secs_f64(1.0 / BINS_PER_SEC));
    let bin_now = || (unix_now() * BINS_PER_SEC) as u64;
    // Nothing is counted before the first event: a feed that opens and
    // delivers nothing must leave a gap, not a line of zeros.
    let first = tokio::time::timeout(STALLED, events.next()).await?;
    first.context("closed before its first event")??;
    outage.worked();
    let mut last_event = Instant::now();
    let mut open = Bin {
        at: bin_now(),
        count: 0,
    };
    loop {
        tokio::select! {
            event = events.next() => {
                let event = event.context("closed")?;
                last_event = Instant::now();
                let block = (event?.event == "block_gossip").then(unix_now);
                let closed = open.advance(bin_now());
                if block.is_none() {
                    open.count += 1;
                }
                if block.is_some() || !closed.is_empty() {
                    hub.push_votes(side, closed, block);
                }
            }
            _ = ticks.tick() => {
                if last_event.elapsed() > STALLED {
                    bail!("silent for over {STALLED:?}");
                }
                let closed = open.advance(bin_now());
                if !closed.is_empty() {
                    hub.push_votes(side, closed, None);
                }
            }
        }
    }
}

struct Bin {
    at: u64,
    count: u32,
}

impl Bin {
    /// Moves on to bin `now`, returning those it closed. Quiet ones count
    /// zero, which is not the same as no data.
    fn advance(&mut self, now: u64) -> Vec<(u64, u32)> {
        let closed = (self.at..now)
            .map(|at| (at, if at == self.at { self.count } else { 0 }))
            .collect();
        if now > self.at {
            *self = Self { at: now, count: 0 };
        }
        closed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_bins_count_zero() {
        let mut bin = Bin { at: 10, count: 4 };
        assert_eq!(bin.advance(10), []);
        assert_eq!(bin.advance(13), [(10, 4), (11, 0), (12, 0)]);
        assert_eq!((bin.at, bin.count), (13, 0));
    }
}
