//! Prometheus metrics for the storage layer.

use std::sync::LazyLock;

use ethlambda_metrics::*;

use crate::state_writer::CacheKey;

static LEAN_STATE_WRITE_QUEUE_DEPTH: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "lean_state_write_queue_depth",
        "States handed to the background writer but not yet committed"
    )
    .unwrap()
});

static LEAN_STATE_WRITE_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "lean_state_write_seconds",
        "Time the background writer spends encoding, diffing and committing one state",
        vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0]
    )
    .unwrap()
});

/// One state was handed to the writer. Call from `insert_state`, and pair
/// with [`dec_state_write_queue_depth`].
///
/// `inc`/`dec` rather than reading `PendingStates::len()` and `set`ting it:
/// the two sides of the handoff run on different threads, so a read-then-set
/// there races the other side's own read-then-set and can latch the gauge one
/// too high, silently, for as long as the node stays quiet afterward.
/// `IntGauge::inc`/`dec` are the atomic increment/decrement themselves, so
/// there is nothing between the read and the write for the other side to
/// land in.
pub(crate) fn inc_state_write_queue_depth() {
    LEAN_STATE_WRITE_QUEUE_DEPTH.inc();
}

/// One state left the writer's queue, its commit having returned. Call after
/// [`PendingStates::remove`](crate::state_writer::PendingStates::remove).
pub(crate) fn dec_state_write_queue_depth() {
    LEAN_STATE_WRITE_QUEUE_DEPTH.dec();
}

/// Time one state write; the guard records on drop.
pub(crate) fn time_state_write() -> TimingGuard {
    TimingGuard::new(&LEAN_STATE_WRITE_SECONDS)
}

static LEAN_STATE_CACHE_LOOKUPS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_state_cache_lookups_total",
        "State cache lookups, by the Store method that made them, the kind of state asked \
         for, and whether the cache held it",
        &["method", "kind", "result"]
    )
    .unwrap()
});

/// The `Store` method a state-cache lookup was made for.
///
/// A label rather than one series, because the callers' rates mean different
/// things: gossip validation calls `cached_state` once per attestation and
/// aggregate, far more often than a block is imported, so a single rate would
/// be dominated by it and hide the import path's misses.
#[derive(Debug, Clone, Copy)]
pub(crate) enum StateCacheMethod {
    /// `Store::get_state`, and the writer thread's own parent read, which
    /// shares its read path (`state_writer::read_state`). A miss falls back
    /// to the write buffer, then to storage.
    Get,
    /// `Store::has_state` and `Store::has_state_at`. An existence check, so it
    /// peeks rather than promoting the entry; a miss falls back to the write
    /// buffer, then to key-existence checks against storage.
    Has,
    /// `Store::cached_state`, the memoization lookup fork choice's
    /// `checkpoint_state` and gossip validation use. A miss is the caller's
    /// to handle; nothing here falls back to storage.
    Cached,
    /// `Store::get_state_without_caching`, the Beacon API's read of states
    /// it serves. Falls back like `get_state`, but a state it rebuilds is not
    /// put in the cache.
    GetWithoutCaching,
}

impl StateCacheMethod {
    fn label(self) -> &'static str {
        match self {
            Self::Get => "get_state",
            Self::Has => "has_state",
            Self::Cached => "cached_state",
            Self::GetWithoutCaching => "get_state_without_caching",
        }
    }
}

static LEAN_STATE_REBUILDS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_state_rebuilds_total",
        "Block states read back from storage after missing the cache and the write buffer, \
         by whether the read did the rebuild or waited on one already under way for that root",
        &["role"]
    )
    .unwrap()
});

/// How a `read_state` miss got its state from storage.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RebuildRole {
    /// Read and decoded the state itself.
    Led,
    /// Waited on a rebuild of the same root already under way and took the
    /// state it read.
    Joined,
}

impl RebuildRole {
    fn label(self) -> &'static str {
        match self {
            Self::Led => "led",
            Self::Joined => "joined",
        }
    }
}

/// Count one storage read of a block state, by `role`.
pub(crate) fn inc_state_rebuilds(role: RebuildRole) {
    LEAN_STATE_REBUILDS_TOTAL
        .with_label_values(&[role.label()])
        .inc();
}

/// Register the metrics that should be visible before their first
/// observation.
pub fn init() {
    // Both roles at zero, so `increase()` sees the first burst after a
    // restart: a burst of rebuilds is rare enough that it can be the only one
    // in the range a dashboard looks at.
    for role in [RebuildRole::Led, RebuildRole::Joined] {
        LEAN_STATE_REBUILDS_TOTAL.with_label_values(&[role.label()]);
    }
}

/// Count one state-cache lookup for `key`, made by `method`.
pub(crate) fn inc_state_cache_lookups(method: StateCacheMethod, key: &CacheKey, hit: bool) {
    let kind = match key {
        CacheKey::BlockState(_) => "block",
        CacheKey::CheckpointState { .. } => "checkpoint",
    };
    let result = if hit { "hit" } else { "miss" };
    LEAN_STATE_CACHE_LOOKUPS_TOTAL
        .with_label_values(&[method.label(), kind, result])
        .inc();
}

static LEAN_BEACON_PROTO_ARRAY_REBUILDS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_beacon_proto_array_rebuilds_total",
        "Full rebuilds of the cached beacon fork-choice weights, by what made the cache stale",
        &["reason"]
    )
    .unwrap()
});

static LEAN_BEACON_PROTO_ARRAY_REBUILD_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "lean_beacon_proto_array_rebuild_seconds",
        "Time to rebuild the cached beacon fork-choice weights from every latest message",
        vec![
            0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5
        ]
    )
    .unwrap()
});

/// Count one rebuild of the cached fork-choice weights, by `reason`.
pub(crate) fn inc_proto_array_rebuilds(reason: &str) {
    LEAN_BEACON_PROTO_ARRAY_REBUILDS_TOTAL
        .with_label_values(&[reason])
        .inc();
}

/// Time one rebuild of the cached fork-choice weights; the guard records on drop.
pub(crate) fn time_proto_array_rebuild() -> TimingGuard {
    TimingGuard::new(&LEAN_BEACON_PROTO_ARRAY_REBUILD_SECONDS)
}
