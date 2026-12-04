//! Prometheus exporter-health counters (`EXPORTER_HEALTH.md`) and per-recorder
//! atomic snapshots for unit tests.

use std::sync::{
    LazyLock,
    atomic::{AtomicU64, Ordering},
};

use ethlambda_metrics::{
    IntCounter, IntCounterVec, register_int_counter, register_int_counter_vec,
};

use super::{CL_CONTEXT_INDEX, EVENT_NAMES};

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

/// Why an observation was lost before any record could be built from it
/// (`spec/exporter-health.md`, "Loss before a record exists").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LossReason {
    /// The hook could not take the family's state without waiting.
    Contention,
    /// The bounded state was full.
    Capacity,
    /// The state the observation needed had already been retired.
    Expired,
    /// A first observation withheld after a tracking loss: a copy of an
    /// object that may already have been observed (`spec/cl.md`, "Report
    /// withheld coverage separately from tracking failure").
    Withheld,
    Other,
}

impl LossReason {
    pub const ALL: [Self; 5] = [
        Self::Contention,
        Self::Capacity,
        Self::Expired,
        Self::Withheld,
        Self::Other,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Contention => "contention",
            Self::Capacity => "capacity",
            Self::Expired => "expired",
            Self::Withheld => "withheld",
            Self::Other => "other",
        }
    }

    fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|reason| *reason == self)
            .expect("every reason is in ALL")
    }
}

/// The events whose observations can be lost before a record exists: the
/// `cl` family's, its context aside.
const LOSS_EVENTS: std::ops::Range<usize> = CL_CONTEXT_INDEX + 1..EVENT_NAMES.len();

static OBSERVATION_LOSSES: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "pq_measurement_observation_losses_total",
        "Observations lost before a record could be built (units: lost observations)",
        &["event", "reason"]
    )
    .expect("pq_measurement_observation_losses_total metric registration")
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

/// Every labelled child series, resolved once: an increment is then an atomic
/// add on a held counter, with no lookup or lock on the hook's path.
struct Children {
    generated: Vec<IntCounter>,
    dropped: Vec<Vec<IntCounter>>,
    unconfirmed: Vec<IntCounter>,
    evicted: Vec<IntCounter>,
    rejected: Vec<IntCounter>,
    /// Indexed by `index - LOSS_EVENTS.start`, then by [`LossReason`].
    losses: Vec<Vec<IntCounter>>,
}

static CHILDREN: LazyLock<Children> = LazyLock::new(|| Children {
    generated: EVENT_NAMES
        .iter()
        .map(|name| GENERATED.with_label_values(&[name]))
        .collect(),
    dropped: EVENT_NAMES
        .iter()
        .map(|name| {
            DropReason::ALL
                .iter()
                .map(|reason| DROPPED.with_label_values(&[name, reason.as_str()]))
                .collect()
        })
        .collect(),
    unconfirmed: EVENT_NAMES
        .iter()
        .map(|name| UNCONFIRMED.with_label_values(&[name]))
        .collect(),
    evicted: EVENT_NAMES
        .iter()
        .map(|name| EVICTED.with_label_values(&[name]))
        .collect(),
    rejected: EVENT_NAMES
        .iter()
        .map(|name| EXPORT_REJECTED.with_label_values(&[name]))
        .collect(),
    losses: EVENT_NAMES[LOSS_EVENTS]
        .iter()
        .map(|name| {
            LossReason::ALL
                .iter()
                .map(|reason| OBSERVATION_LOSSES.with_label_values(&[name, reason.as_str()]))
                .collect()
        })
        .collect(),
});

impl DropReason {
    fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|reason| *reason == self)
            .expect("every reason is in ALL")
    }
}

#[derive(Debug, Clone, Default)]
pub struct FamilyCounters {
    pub generated: u64,
    pub dropped: u64,
    pub export_unconfirmed: u64,
    pub summary_evictions: u64,
    pub export_rejected: u64,
    pub observation_losses: u64,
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
    pub(crate) losses: AtomicU64,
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
        let _ = LazyLock::force(&CHILDREN);
        let _ = LazyLock::force(&EXPORT_ERRORS);
        let _ = LazyLock::force(&EXPORT_WARNINGS);
    }

    pub(crate) fn generated(&self, index: usize) {
        if let (Some(f), Some(child)) = (self.families.get(index), CHILDREN.generated.get(index)) {
            f.generated.fetch_add(1, Ordering::Relaxed);
            child.inc();
        }
    }

    pub(crate) fn dropped(&self, index: usize, reason: DropReason, count: u64) {
        if count == 0 {
            return;
        }
        if let (Some(f), Some(children)) = (self.families.get(index), CHILDREN.dropped.get(index)) {
            f.dropped.fetch_add(count, Ordering::Relaxed);
            children[reason.index()].inc_by(count);
        }
    }

    pub(crate) fn unconfirmed(&self, index: usize, count: u64) {
        if count == 0 {
            return;
        }
        if let (Some(f), Some(child)) = (self.families.get(index), CHILDREN.unconfirmed.get(index))
        {
            f.unconfirmed.fetch_add(count, Ordering::Relaxed);
            child.inc_by(count);
        }
    }

    pub(crate) fn evicted(&self, index: usize, count: u64) {
        if count == 0 {
            return;
        }
        if let (Some(f), Some(child)) = (self.families.get(index), CHILDREN.evicted.get(index)) {
            f.evicted.fetch_add(count, Ordering::Relaxed);
            child.inc_by(count);
        }
    }

    pub(crate) fn observation_lost(&self, index: usize, reason: LossReason, count: u64) {
        if count == 0 || !LOSS_EVENTS.contains(&index) {
            return;
        }
        if let (Some(f), Some(children)) = (
            self.families.get(index),
            CHILDREN.losses.get(index - LOSS_EVENTS.start),
        ) {
            f.losses.fetch_add(count, Ordering::Relaxed);
            children[reason.index()].inc_by(count);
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
        if let (Some(f), Some(child)) = (self.families.get(index), CHILDREN.rejected.get(index)) {
            f.rejected.fetch_add(count, Ordering::Relaxed);
            child.inc_by(count);
        }
    }

    pub(crate) fn export_warning(&self) {
        self.export_warnings.fetch_add(1, Ordering::Relaxed);
        EXPORT_WARNINGS.inc();
    }
}
