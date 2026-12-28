//! Metrics of the payload bodies asked for to rebuild stored envelopes. Every
//! other engine call is measured by its caller in `ethlambda-blockchain`; a
//! rebuild has callers in three crates.

use std::sync::LazyLock;

use ethlambda_metrics::{
    Histogram, IntCounterVec, TimingGuard, register_histogram, register_int_counter_vec,
};

static LEAN_ENVELOPE_REBUILDS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_envelope_rebuilds_total",
        "Execution payload envelopes rebuilt from the execution client's payload bodies, by outcome",
        &["purpose", "outcome"]
    )
    .unwrap()
});

static LEAN_ENVELOPE_REBUILD_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "lean_envelope_rebuild_seconds",
        "Time to fetch one batch of payload bodies and rebuild and check its envelopes",
        vec![
            0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0
        ]
    )
    .unwrap()
});

/// Times one batch, from the request to the last root check, whatever comes
/// of it.
pub(crate) fn time_rebuild() -> TimingGuard {
    TimingGuard::new(&LEAN_ENVELOPE_REBUILD_SECONDS)
}

pub(crate) fn add_rebuilds(purpose: &str, outcome: &str, count: usize) {
    LEAN_ENVELOPE_REBUILDS_TOTAL
        .with_label_values(&[purpose, outcome])
        .inc_by(count as u64);
}
