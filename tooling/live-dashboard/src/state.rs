//! What the collector knows, and the stream browsers follow.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::Serialize;
use tokio::sync::broadcast;

/// An hour of mainnet slots.
const SLOTS_CAP: usize = 300;
/// Counter history a new browser starts with: the gossip flow's minute.
const SAMPLES_SECS: f64 = 65.0;
/// Bins of 100 ms kept per client: a slot and some.
const VOTE_BINS: usize = 150;

#[derive(Debug, Clone, Serialize)]
pub struct CompareMeta {
    pub clients: [String; 2],
    pub setup: String,
    /// Whether Silver's telemetry feeds the Data flow pane.
    pub telemetry: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Meta {
    pub node: String,
    pub network: String,
    pub genesis_time: u64,
    pub slot_ms: u64,
    pub slots_per_epoch: u64,
    /// When attestations are due, milliseconds into the slot: before gloas,
    /// and from it.
    pub attestation_due_ms: [u64; 2],
    /// The first gloas slot, once scheduled.
    pub gloas_slot: Option<u64>,
    /// The clients the Compare pane sets side by side, when configured.
    pub compare: Option<CompareMeta>,
}

/// One block, as this node saw it. Times are milliseconds into its slot, on
/// the collector's clock.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Slot {
    pub slot: u64,
    pub root: String,
    /// Passed gossip validation.
    pub gossip: Option<f64>,
    /// `(index, stored at)` for each custody column.
    pub columns: Vec<(u64, f64)>,
    pub imported: Option<f64>,
    pub head: Option<f64>,
    pub reorg: bool,
    /// How late this slot's events reached the collector, once known. Every
    /// time above includes it.
    pub delay: Option<f64>,
    /// Milliseconds per import phase; empty until known.
    pub phases: BTreeMap<String, f64>,
}

/// Counters that changed since the sample before.
#[derive(Debug, Clone, Serialize)]
struct Sample {
    t: f64,
    v: BTreeMap<String, f64>,
}

/// Attestations one client announced, live.
#[derive(Debug, Clone, Default, Serialize)]
struct Votes {
    /// `(unix time in 100 ms, count)`, a bin per 100 ms even when empty.
    bins: VecDeque<(u64, u32)>,
    /// When it announced its latest block, unix seconds.
    block: Option<f64>,
}

#[derive(Default)]
struct Inner {
    meta: Meta,
    slots: VecDeque<Slot>,
    /// Counter values just before the first of `samples`.
    base: BTreeMap<String, f64>,
    samples: VecDeque<Sample>,
    /// Counter values now.
    counters: BTreeMap<String, f64>,
    votes: [Votes; 2],
    /// Latest value of every event that replaces the previous one.
    latest: BTreeMap<&'static str, serde_json::Value>,
}

#[derive(Debug, Clone)]
pub struct Update {
    pub event: &'static str,
    pub data: Arc<str>,
}

impl Update {
    fn new(event: &'static str, payload: &impl Serialize) -> Self {
        let data = serde_json::to_string(payload).expect("own types serialize");
        Self {
            event,
            data: data.into(),
        }
    }
}

#[derive(Clone)]
pub struct Hub {
    inner: Arc<Mutex<Inner>>,
    updates: broadcast::Sender<Update>,
}

impl Hub {
    pub fn new(meta: Meta) -> Self {
        let inner = Inner {
            meta,
            ..Inner::default()
        };
        Self {
            inner: Arc::new(Mutex::new(inner)),
            updates: broadcast::channel(256).0,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("no panic while holding the lock")
    }

    /// Sending fails only when no browser is connected.
    fn send(&self, update: Update) {
        let _ = self.updates.send(update);
    }

    /// Everything so far, and every update after it: both under one lock, so
    /// nothing falls between the two.
    pub fn subscribe(&self) -> (Update, broadcast::Receiver<Update>) {
        let inner = self.lock();
        let snapshot = serde_json::json!({
            "meta": inner.meta,
            "slots": inner.slots,
            "base": inner.base,
            "samples": inner.samples,
            "votes": inner.votes,
            "now": crate::node::unix_now(),
            "latest": inner.latest,
        });
        (Update::new("snapshot", &snapshot), self.updates.subscribe())
    }

    /// Edits the trace of `root`, opening it if this is its first event.
    pub fn update_slot(&self, slot: u64, root: &str, edit: impl FnOnce(&mut Slot)) {
        let mut inner = self.lock();
        let at = match inner.slots.iter().rposition(|s| s.root == root) {
            Some(at) => at,
            None => {
                if inner.slots.len() == SLOTS_CAP {
                    inner.slots.pop_front();
                }
                inner.slots.push_back(Slot {
                    slot,
                    root: root.to_owned(),
                    ..Slot::default()
                });
                inner.slots.len() - 1
            }
        };
        edit(&mut inner.slots[at]);
        self.send(Update::new("slot", &inner.slots[at]));
    }

    /// Attaches a breakdown to the newest imported block, if it has none.
    pub fn set_phases(&self, phases: BTreeMap<String, f64>) {
        let mut inner = self.lock();
        if let Some(slot) = inner.slots.iter_mut().rfind(|s| s.imported.is_some())
            && slot.phases.is_empty()
        {
            slot.phases = phases;
            self.send(Update::new("slot", slot));
        }
    }

    /// Records every counter at `t`, sending browsers only what changed.
    pub fn push_sample(&self, t: f64, counters: BTreeMap<String, f64>) {
        let mut inner = self.lock();
        if inner.counters.is_empty() {
            inner.base = counters.clone();
        }
        let v = counters
            .iter()
            .filter(|(key, value)| inner.counters.get(*key) != Some(value))
            .map(|(key, value)| (key.clone(), *value))
            .collect();
        inner.counters = counters;
        let sample = Sample { t, v };
        self.send(Update::new("sample", &sample));
        inner.samples.push_back(sample);
        while inner.samples[0].t < t - SAMPLES_SECS {
            let oldest = inner.samples.pop_front().expect("just indexed");
            inner.base.extend(oldest.v);
        }
    }

    /// Adds finished 100 ms bins of attestations to client `side`.
    pub fn push_votes(&self, side: usize, bins: Vec<(u64, u32)>, block: Option<f64>) {
        let mut inner = self.lock();
        let update = serde_json::json!({ "side": side, "bins": bins, "block": block });
        self.send(Update::new("votes", &update));
        let votes = &mut inner.votes[side];
        votes.block = block.or(votes.block);
        votes.bins.extend(bins);
        let excess = votes.bins.len().saturating_sub(VOTE_BINS);
        votes.bins.drain(..excess);
    }

    /// Replaces the latest value of `event`.
    pub fn publish(&self, event: &'static str, payload: serde_json::Value) {
        let mut inner = self.lock();
        self.send(Update::new(event, &payload));
        inner.latest.insert(event, payload);
    }

    /// Replaces the latest value of `event`, a list only ever extended at its
    /// end: connected browsers get just its last `tail` items.
    pub fn publish_tail(&self, event: &'static str, items: Vec<serde_json::Value>, tail: usize) {
        let mut inner = self.lock();
        self.send(Update::new(
            event,
            &&items[items.len().saturating_sub(tail)..],
        ));
        inner.latest.insert(event, items.into());
    }

    /// Works out each slot's `delay` from when the block import was announced
    /// on the node's own host, and the median of the latest, for slots whose
    /// host time is not in yet.
    pub fn set_delays(&self, on_host: &BTreeMap<u64, f64>) {
        let mut inner = self.lock();
        for slot in inner.slots.iter_mut().filter(|s| s.delay.is_none()) {
            if let (Some(heard), Some(announced)) = (slot.imported, on_host.get(&slot.slot)) {
                slot.delay = Some(heard - announced);
                self.send(Update::new("slot", slot));
            }
        }
        let mut delays: Vec<f64> = inner.slots.iter().rev().filter_map(|s| s.delay).collect();
        delays.truncate(15);
        delays.sort_by(f64::total_cmp);
        if let Some(median) = delays.get(delays.len() / 2) {
            let median = serde_json::json!(median);
            self.send(Update::new("delay", &median));
            inner.latest.insert("delay", median);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_carry_only_changes_and_age_into_the_base() {
        let hub = Hub::new(Meta::default());
        let counters = |a: f64| BTreeMap::from([("a".to_owned(), a), ("still".to_owned(), 7.0)]);
        hub.push_sample(0.0, counters(1.0));
        hub.push_sample(1.0, counters(2.0));
        hub.push_sample(1.0 + SAMPLES_SECS, counters(3.0));
        let inner = hub.lock();
        // The first sample aged out; the second is exactly at the limit.
        assert_eq!(inner.base, counters(1.0));
        assert_eq!(inner.samples.len(), 2);
        assert_eq!(inner.samples[1].v, BTreeMap::from([("a".to_owned(), 3.0)]));
    }

    #[test]
    fn delays_use_the_host_time_of_the_same_slot() {
        let hub = Hub::new(Meta::default());
        for (slot, root, heard) in [(1, "a", 1100.0), (2, "b", 2800.0), (3, "c", 900.0)] {
            hub.update_slot(slot, root, |s| s.imported = Some(heard));
        }
        hub.set_delays(&BTreeMap::from([(1, 1000.0), (2, 2000.0)]));
        let inner = hub.lock();
        let delays: Vec<_> = inner.slots.iter().map(|s| s.delay).collect();
        assert_eq!(delays, [Some(100.0), Some(800.0), None]);
        assert_eq!(inner.latest["delay"], 800.0);
    }
}
