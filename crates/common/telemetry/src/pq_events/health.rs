//! Prometheus exporter-health counters (`EXPORTER_HEALTH.md`) and per-recorder
//! atomic snapshots for unit tests.

use std::sync::{
    LazyLock,
    atomic::{AtomicU64, Ordering},
};

use ethlambda_metrics::{
    IntCounter, IntCounterVec, register_int_counter, register_int_counter_vec,
};

use super::EVENT_NAMES;

/// Bounded drop reason vocabulary per `EXPORTER_HEALTH.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    QueueFull,
    RecordInvalid,
    RecordTooLarge,
    ExportRejected,
    ExportFailed,
    Shutdown,
    Other,
}

impl DropReason {
    pub const ALL: [Self; 7] = [
        Self::QueueFull,
        Self::RecordInvalid,
        Self::RecordTooLarge,
        Self::ExportRejected,
        Self::ExportFailed,
        Self::Shutdown,
        Self::Other,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::RecordInvalid => "record_invalid",
            Self::RecordTooLarge => "record_too_large",
            Self::ExportRejected => "export_rejected",
            Self::ExportFailed => "export_failed",
            Self::Shutdown => "shutdown",
            Self::Other => "other",
        }
    }
}

static GENERATED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "pq_measurement_generated_total",
        "Logical PQ records generated, excluding transport retries",
        &["event"]
    )
    .expect("pq_measurement_generated_total metric registration")
});

static DROPPED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "pq_measurement_dropped_total",
        "Logical PQ records terminally discarded locally or rejected by the collector",
        &["event", "reason"]
    )
    .expect("pq_measurement_dropped_total metric registration")
});

static UNCONFIRMED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "pq_measurement_export_unconfirmed_total",
        "PQ records acknowledged without rejection, with durable delivery unconfirmed",
        &["event"]
    )
    .expect("pq_measurement_export_unconfirmed_total metric registration")
});

static EVICTED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "pq_measurement_summary_evictions_total",
        "PQ measurement correlation/summary observations lost before record generation",
        &["event"]
    )
    .expect("pq_measurement_summary_evictions_total metric registration")
});

static EXPORT_ERRORS: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "pq_measurement_export_errors_total",
        "PQ export requests failing or exceeding their timeout"
    )
    .expect("pq_measurement_export_errors_total metric registration")
});

static EXPORT_REJECTED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "pq_measurement_export_rejected_total",
        "PQ record submissions rejected in valid OTLP partial-success responses",
        &["event"]
    )
    .expect("pq_measurement_export_rejected_total metric registration")
});

static EXPORT_WARNINGS: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "pq_measurement_export_warnings_total",
        "PQ export requests acknowledged with a warning and zero rejected records"
    )
    .expect("pq_measurement_export_warnings_total metric registration")
});

#[derive(Debug, Clone, Default)]
pub struct FamilyCounters {
    pub generated: u64,
    pub dropped: u64,
    pub export_unconfirmed: u64,
    pub summary_evictions: u64,
    pub export_rejected: u64,
}

#[derive(Debug, Clone)]
pub struct Counters {
    pub families: Vec<(&'static str, FamilyCounters)>,
    pub export_errors: u64,
    pub export_warnings: u64,
    pub queue_depth: usize,
}

#[derive(Debug, Default)]
pub(crate) struct FamilyAtomic {
    pub(crate) generated: AtomicU64,
    pub(crate) dropped: AtomicU64,
    pub(crate) unconfirmed: AtomicU64,
    pub(crate) evicted: AtomicU64,
    pub(crate) rejected: AtomicU64,
}

#[derive(Debug, Default)]
pub(crate) struct Health {
    pub(crate) families: [FamilyAtomic; EVENT_NAMES.len()],
    pub(crate) export_errors: AtomicU64,
    pub(crate) export_warnings: AtomicU64,
}

impl Health {
    /// Register and zero-initialize all supported counter series when event
    /// collection starts (`EXPORTER_HEALTH.md`): every `pq.*` and `eth.cl.*`
    /// event, whichever families are on (a fixed, documented superset).
    pub(crate) fn initialize_metrics() {
        for name in EVENT_NAMES {
            let _ = GENERATED.with_label_values(&[name]);
            for reason in DropReason::ALL {
                let _ = DROPPED.with_label_values(&[name, reason.as_str()]);
            }
            let _ = UNCONFIRMED.with_label_values(&[name]);
            let _ = EVICTED.with_label_values(&[name]);
            let _ = EXPORT_REJECTED.with_label_values(&[name]);
        }
        let _ = LazyLock::force(&EXPORT_ERRORS);
        let _ = LazyLock::force(&EXPORT_WARNINGS);
    }

    pub(crate) fn generated(&self, index: usize) {
        if let (Some(f), Some(&name)) = (self.families.get(index), EVENT_NAMES.get(index)) {
            f.generated.fetch_add(1, Ordering::Relaxed);
            GENERATED.with_label_values(&[name]).inc();
        }
    }

    pub(crate) fn dropped(&self, index: usize, reason: DropReason, count: u64) {
        if count == 0 {
            return;
        }
        if let (Some(f), Some(&name)) = (self.families.get(index), EVENT_NAMES.get(index)) {
            f.dropped.fetch_add(count, Ordering::Relaxed);
            DROPPED
                .with_label_values(&[name, reason.as_str()])
                .inc_by(count);
        }
    }

    pub(crate) fn unconfirmed(&self, index: usize, count: u64) {
        if count == 0 {
            return;
        }
        if let (Some(f), Some(&name)) = (self.families.get(index), EVENT_NAMES.get(index)) {
            f.unconfirmed.fetch_add(count, Ordering::Relaxed);
            UNCONFIRMED.with_label_values(&[name]).inc_by(count);
        }
    }

    pub(crate) fn evicted(&self, index: usize, count: u64) {
        if count == 0 {
            return;
        }
        if let (Some(f), Some(&name)) = (self.families.get(index), EVENT_NAMES.get(index)) {
            f.evicted.fetch_add(count, Ordering::Relaxed);
            EVICTED.with_label_values(&[name]).inc_by(count);
        }
    }

    pub(crate) fn export_error(&self) {
        self.export_errors.fetch_add(1, Ordering::Relaxed);
        EXPORT_ERRORS.inc();
    }

    pub(crate) fn export_rejected(&self, index: usize, count: u64) {
        if count == 0 {
            return;
        }
        if let (Some(f), Some(&name)) = (self.families.get(index), EVENT_NAMES.get(index)) {
            f.rejected.fetch_add(count, Ordering::Relaxed);
            EXPORT_REJECTED.with_label_values(&[name]).inc_by(count);
        }
    }

    pub(crate) fn export_warning(&self) {
        self.export_warnings.fetch_add(1, Ordering::Relaxed);
        EXPORT_WARNINGS.inc();
    }
}
