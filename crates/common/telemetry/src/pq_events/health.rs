//! Prometheus exporter-health counters (`spec/exporter-health.md`) and
//! per-recorder atomic snapshots for tests.
//!
//! The metric names keep the recommended `pq_measurement_` namespace; their
//! `event` label is the full registered event name (`eth.cl.*`,
//! `eth.orbit.*`). Both `eth.cl.context` records (the `cl` and the
//! `cl-attestation` contexts) count under `eth.cl.context`.

use std::sync::{
    LazyLock,
    atomic::{AtomicU64, Ordering},
};

use ethlambda_metrics::{
    IntCounter, IntCounterVec, register_int_counter, register_int_counter_vec,
};

use super::Event;

/// Bounded drop reason vocabulary (`spec/exporter-health.md`).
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

    fn index(self) -> usize {
        self as usize
    }
}

/// Why an observation was lost before any record could be built from it
/// (`spec/exporter-health.md`, "Loss before a record exists").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LossReason {
    /// The hook could not take the profile's state without waiting.
    Contention,
    /// The bounded state was full.
    Capacity,
    /// The state the observation needed had already been retired.
    Expired,
    /// A first observation withheld after a tracking loss: a copy of an
    /// object that may already have been observed (`spec/cl.md`, "Report
    /// withheld coverage separately from tracking failure").
    Withheld,
    /// Shutdown discarded it.
    Shutdown,
    Other,
}

impl LossReason {
    pub const ALL: [Self; 6] = [
        Self::Contention,
        Self::Capacity,
        Self::Expired,
        Self::Withheld,
        Self::Shutdown,
        Self::Other,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Contention => "contention",
            Self::Capacity => "capacity",
            Self::Expired => "expired",
            Self::Withheld => "withheld",
            Self::Shutdown => "shutdown",
            Self::Other => "other",
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

static GENERATED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "pq_measurement_generated_total",
        "Logical measurement records generated, excluding transport retries",
        &["event"]
    )
    .expect("pq_measurement_generated_total metric registration")
});

static DROPPED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "pq_measurement_dropped_total",
        "Logical measurement records terminally discarded locally or rejected by the collector",
        &["event", "reason"]
    )
    .expect("pq_measurement_dropped_total metric registration")
});

static UNCONFIRMED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "pq_measurement_export_unconfirmed_total",
        "Measurement records acknowledged without rejection, with durable delivery unconfirmed",
        &["event"]
    )
    .expect("pq_measurement_export_unconfirmed_total metric registration")
});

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
        "Summary or correlation state entries evicted before record generation (units: entries)",
        &["event"]
    )
    .expect("pq_measurement_summary_evictions_total metric registration")
});

static EXPORT_ERRORS: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "pq_measurement_export_errors_total",
        "Failed measurement export calls, each call counted once at the request boundary"
    )
    .expect("pq_measurement_export_errors_total metric registration")
});

static EXPORT_REJECTED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "pq_measurement_export_rejected_total",
        "Measurement record submissions rejected in valid OTLP partial-success responses",
        &["event"]
    )
    .expect("pq_measurement_export_rejected_total metric registration")
});

static EXPORT_WARNINGS: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "pq_measurement_export_warnings_total",
        "Measurement export calls acknowledged with a warning and zero rejected records"
    )
    .expect("pq_measurement_export_warnings_total metric registration")
});

/// One observation of `event` a process was asked for and cannot make: no
/// recorder runs to count it.
pub(crate) fn count_unmeasured(event: Event) {
    if event.can_lose_observations() {
        CHILDREN.losses[event.index()][LossReason::Other.index()].inc();
    }
}

const EVENTS: usize = Event::ALL.len();

/// Every labelled child series, resolved once: an increment is then an atomic
/// add on a held counter, with no lookup or lock on the hook's path.
struct Children {
    generated: Vec<IntCounter>,
    dropped: Vec<Vec<IntCounter>>,
    unconfirmed: Vec<IntCounter>,
    evicted: Vec<IntCounter>,
    rejected: Vec<IntCounter>,
    /// Empty for an event whose observations cannot be lost.
    losses: Vec<Vec<IntCounter>>,
}

static CHILDREN: LazyLock<Children> = LazyLock::new(|| {
    let names = Event::ALL.map(Event::name);
    Children {
        generated: names
            .iter()
            .map(|name| GENERATED.with_label_values(&[name]))
            .collect(),
        dropped: names
            .iter()
            .map(|name| {
                DropReason::ALL
                    .iter()
                    .map(|reason| DROPPED.with_label_values(&[name, reason.as_str()]))
                    .collect()
            })
            .collect(),
        unconfirmed: names
            .iter()
            .map(|name| UNCONFIRMED.with_label_values(&[name]))
            .collect(),
        evicted: names
            .iter()
            .map(|name| EVICTED.with_label_values(&[name]))
            .collect(),
        rejected: names
            .iter()
            .map(|name| EXPORT_REJECTED.with_label_values(&[name]))
            .collect(),
        losses: Event::ALL
            .iter()
            .map(|event| {
                if !event.can_lose_observations() {
                    return Vec::new();
                }
                LossReason::ALL
                    .iter()
                    .map(|reason| {
                        OBSERVATION_LOSSES.with_label_values(&[event.name(), reason.as_str()])
                    })
                    .collect()
            })
            .collect(),
    }
});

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

impl Counters {
    /// One event's counters.
    pub fn event(&self, event: Event) -> &FamilyCounters {
        &self.families[event.index()].1
    }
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
    pub(crate) families: [FamilyAtomic; EVENTS],
    pub(crate) export_errors: AtomicU64,
    pub(crate) export_warnings: AtomicU64,
}

impl Health {
    /// Register and zero-initialize every supported counter series when
    /// event collection starts: all eleven events, whichever profiles are on
    /// (a fixed, documented superset), with every drop and loss reason.
    pub(crate) fn initialize_metrics() {
        let _ = LazyLock::force(&CHILDREN);
        let _ = LazyLock::force(&EXPORT_ERRORS);
        let _ = LazyLock::force(&EXPORT_WARNINGS);
    }

    pub(crate) fn generated(&self, event: Event) {
        let index = event.index();
        self.families[index]
            .generated
            .fetch_add(1, Ordering::Relaxed);
        CHILDREN.generated[index].inc();
    }

    pub(crate) fn dropped(&self, event: Event, reason: DropReason, count: u64) {
        if count == 0 {
            return;
        }
        let index = event.index();
        self.families[index]
            .dropped
            .fetch_add(count, Ordering::Relaxed);
        CHILDREN.dropped[index][reason.index()].inc_by(count);
    }

    pub(crate) fn unconfirmed(&self, event: Event, count: u64) {
        if count == 0 {
            return;
        }
        let index = event.index();
        self.families[index]
            .unconfirmed
            .fetch_add(count, Ordering::Relaxed);
        CHILDREN.unconfirmed[index].inc_by(count);
    }

    pub(crate) fn evicted(&self, event: Event, count: u64) {
        if count == 0 {
            return;
        }
        let index = event.index();
        self.families[index]
            .evicted
            .fetch_add(count, Ordering::Relaxed);
        CHILDREN.evicted[index].inc_by(count);
    }

    pub(crate) fn observation_lost(&self, event: Event, reason: LossReason, count: u64) {
        if count == 0 || !event.can_lose_observations() {
            return;
        }
        let index = event.index();
        self.families[index]
            .losses
            .fetch_add(count, Ordering::Relaxed);
        CHILDREN.losses[index][reason.index()].inc_by(count);
    }

    pub(crate) fn export_error(&self) {
        self.export_errors.fetch_add(1, Ordering::Relaxed);
        EXPORT_ERRORS.inc();
    }

    pub(crate) fn export_rejected(&self, event: Event, count: u64) {
        if count == 0 {
            return;
        }
        let index = event.index();
        self.families[index]
            .rejected
            .fetch_add(count, Ordering::Relaxed);
        CHILDREN.rejected[index].inc_by(count);
    }

    pub(crate) fn export_warning(&self) {
        self.export_warnings.fetch_add(1, Ordering::Relaxed);
        EXPORT_WARNINGS.inc();
    }

    pub(crate) fn snapshot(&self, queue_depth: usize) -> Counters {
        Counters {
            families: Event::ALL
                .iter()
                .zip(self.families.iter())
                .map(|(event, f)| {
                    (
                        event.name(),
                        FamilyCounters {
                            generated: f.generated.load(Ordering::Relaxed),
                            dropped: f.dropped.load(Ordering::Relaxed),
                            export_unconfirmed: f.unconfirmed.load(Ordering::Relaxed),
                            summary_evictions: f.evicted.load(Ordering::Relaxed),
                            export_rejected: f.rejected.load(Ordering::Relaxed),
                            observation_losses: f.losses.load(Ordering::Relaxed),
                        },
                    )
                })
                .collect(),
            export_errors: self.export_errors.load(Ordering::Relaxed),
            export_warnings: self.export_warnings.load(Ordering::Relaxed),
            queue_depth,
        }
    }
}
