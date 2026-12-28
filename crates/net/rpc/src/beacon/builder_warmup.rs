//! Opening the connections to a gloas proposal's builders before its slot.
//!
//! A bid request has half a second, and a cold one spends it on a DNS lookup,
//! a TCP and a TLS handshake: Lodestar measured 51% of cold bid requests
//! failing, against 6% with the connection opened about two seconds ahead.
//!
//! A validator client names the builders ahead of time in its builder
//! preferences (`builder_preferences`), each for one slot. [`WarmUps`] notes
//! those the builder accepted, and [`LEAD`] before the slot the task
//! [`spawn`]ed here sends each builder a `GET /eth/v1/builder/status` through
//! the client the bid request will use, which leaves its connection open. What
//! the builder answers does not matter, and a warm-up that fails costs nothing:
//! the bid request then connects on its own.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    builder::MAX_BUILDER_ENTRIES,
    config::Config,
    preset::{MIN_SEED_LOOKAHEAD, slots_per_epoch},
    primitives::Slot,
};
use futures_util::future::join_all;
use reqwest::Url;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::builder_client::unix_millis;
use super::builder_preferences::{Authority, builder_endpoint};
use super::gloas_builder::GloasBuilders;
use crate::metrics::observe_builder_request;

/// How long before the slot its builders are contacted: enough for a slow
/// handshake, short enough that no server has closed the idle connection by the
/// time the slot starts. At most half a slot.
const LEAD: Duration = Duration::from_secs(2);

/// How long one warm-up may take, the lookup included. Under [`LEAD`], so it is
/// over before the bid request.
const WARM_UP_TIMEOUT: Duration = Duration::from_millis(1500);

/// The most of a status answer that is read. A connection whose answer was not
/// read to its end is not reused.
const MAX_ANSWER_BYTES: usize = 8 * 1024;

/// The builders to contact ahead of each upcoming slot, one status URL per
/// builder. At most [`MAX_BUILDER_ENTRIES`] a slot, over the slots a proposer
/// can be known for.
#[derive(Clone, Default)]
pub(crate) struct WarmUps(Arc<Mutex<BTreeMap<Slot, HashMap<Authority, Url>>>>);

impl std::fmt::Debug for WarmUps {
    /// Leaves out the URLs, which may carry a credential in their path.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarmUps").finish_non_exhaustive()
    }
}

impl WarmUps {
    fn slots(&self) -> MutexGuard<'_, BTreeMap<Slot, HashMap<Authority, Url>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Contact the builder at `url` ahead of `slot`. Nothing is noted for a slot
    /// already started or past the proposer lookahead.
    pub(super) fn note(&self, url: &[u8], slot: Slot, current: Slot) {
        let last = current + (MIN_SEED_LOOKAHEAD + 1) * slots_per_epoch();
        if slot <= current || slot > last {
            return;
        }
        let Ok(target) = builder_endpoint(url, &["status"]) else {
            return;
        };
        let mut slots = self.slots();
        let builders = slots.entry(slot).or_default();
        if builders.len() < MAX_BUILDER_ENTRIES {
            builders.insert(target.authority, target.endpoint);
        }
    }

    /// The builders noted for `slot`, forgetting those of every slot up to it.
    pub(super) fn take(&self, slot: Slot) -> HashMap<Authority, Url> {
        let mut slots = self.slots();
        let later = slots.split_off(&(slot + 1));
        std::mem::replace(&mut *slots, later)
            .remove(&slot)
            .unwrap_or_default()
    }
}

/// The slot the clock is in, `0` before genesis.
pub(super) fn current_slot(config: &Config) -> Slot {
    (unix_millis() as u64).saturating_sub(config.genesis_time_ms()) / config.slot_duration_ms
}

/// Contact each slot's builders [`LEAD`] before it, until `shutdown`.
pub(crate) fn spawn(store: Store, builders: GloasBuilders, shutdown: CancellationToken) {
    tokio::spawn(async move {
        loop {
            let (slot, wait) = next_warm_up(&store.config(), unix_millis() as u64);
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(wait) => warm(&builders, slot).await,
            }
        }
    });
}

/// The next slot whose builders are due, and how long until then.
fn next_warm_up(config: &Config, now_ms: u64) -> (Slot, Duration) {
    let genesis = config.genesis_time_ms();
    let lead = (LEAD.as_millis() as u64).min(config.slot_duration_ms / 2);
    let slot = (now_ms + lead).saturating_sub(genesis) / config.slot_duration_ms + 1;
    let at = genesis + slot * config.slot_duration_ms - lead;
    (slot, Duration::from_millis(at.saturating_sub(now_ms)))
}

/// Open a connection to every builder noted for `slot`.
pub(super) async fn warm(builders: &GloasBuilders, slot: Slot) {
    let due = builders.warm_ups.take(slot);
    if due.is_empty() {
        return;
    }
    debug!(%slot, builders = due.len(), "Opening connections to the slot's builders");
    join_all(due.into_iter().map(|(authority, url)| async move {
        let started = Instant::now();
        let outcome = tokio::time::timeout(WARM_UP_TIMEOUT, connect(builders, &authority, url))
            .await
            .unwrap_or("timeout");
        observe_builder_request("warm_up", outcome, started.elapsed());
    }))
    .await;
}

/// The metric's outcome. Any answer is `ok`: the connection is what was wanted.
async fn connect(builders: &GloasBuilders, authority: &Authority, url: Url) -> &'static str {
    let Ok(client) = builders.clients.of(&builders.egress, authority).await else {
        return "not_sent";
    };
    let Ok(mut response) = client.get(url).send().await else {
        return "unreachable";
    };
    let mut read = 0;
    while let Ok(Some(chunk)) = response.chunk().await {
        read += chunk.len();
        if read > MAX_ANSWER_BYTES {
            break;
        }
    }
    "ok"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_builder_is_noted_once_for_a_slot_still_ahead() {
        let warm_ups = WarmUps::default();
        let url = b"https://b.example/relay";
        let last = 100 + (MIN_SEED_LOOKAHEAD + 1) * slots_per_epoch();
        for slot in [99, 100, 101, 102, 102, last, last + 1] {
            warm_ups.note(url, slot, 100);
        }
        warm_ups.note(b"https://b.example/other", 102, 100);
        warm_ups.note(b"https://user:secret@c.example", 102, 100);
        let slots: Vec<Slot> = warm_ups.slots().keys().copied().collect();
        assert_eq!(slots, [101, 102, last]);

        // Slot 101 is dropped along the way.
        assert_eq!(warm_ups.take(102).len(), 1);
        assert!(warm_ups.take(102).is_empty());
        assert_eq!(warm_ups.slots().len(), 1);
    }

    #[test]
    fn builders_are_due_two_seconds_before_their_slot() {
        let config = Config::mainnet();
        let genesis = config.genesis_time_ms();
        let due = |into_ms: u64| {
            let (slot, wait) = next_warm_up(&config, genesis + into_ms);
            (slot, wait.as_millis())
        };
        assert_eq!(due(0), (1, 10_000));
        assert_eq!(due(9_999), (1, 1));
        // The moment slot 1's are due, the next to wait for are slot 2's.
        assert_eq!(due(10_000), (2, 12_000));
        assert_eq!(due(12_000), (2, 10_000));
        // Before genesis, the first slot's.
        assert_eq!(next_warm_up(&config, genesis - 5_000).0, 1);
    }
}
