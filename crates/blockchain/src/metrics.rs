//! Prometheus metrics for the blockchain module.

use std::time::Duration;

use ethlambda_metrics::*;
use ethlambda_types::chain_config::ChainConfig;

// --- Label sets ---

/// Section labels for attestation aggregate coverage gauges. Order matches
/// the names printed in slot/report logs.
///
/// Slot is the X-axis (time series), not a label dimension.
pub const ATTESTATION_AGGREGATE_COVERAGE_SECTIONS: &[&str] = &[
    "timely",
    "late",
    "block",
    "combined",
    "agg_start_new",
    "proposal_combined",
];

/// Validator-coverage delta directions between block payloads and
/// locally-aggregated pre-merge (`timely`) payloads.
pub const ATTESTATION_AGGREGATE_COVERAGE_DIFF_DIRECTIONS: &[&str] = &["block_only", "timely_only"];

/// Phase labels for `lean_block_proposal_attestation_build_phase_seconds`.
///
/// `select_payloads`: greedy per-`AttestationData` proof selection.
/// `compact`: recursive merge of proofs sharing the same `AttestationData`.
/// `stf_simulate`: the single candidate-block state transition that seals the
/// state root. Unlike leanSpec (which re-runs the STF inside a fixed-point
/// loop), ethlambda projects justification/finalization incrementally during
/// `select_payloads` and runs the STF exactly once, so its `stf_simulate`
/// timing is a single observation per build rather than one per loop round.
pub const BLOCK_PROPOSAL_ATTESTATION_BUILD_PHASES: &[&str] =
    &["select_payloads", "compact", "stf_simulate"];

/// Phases of sealing a built block (`block_builder::seal_block`), observed on
/// the same histogram: `sign_proposer` (XMSS signature over the block root),
/// `wrap_proposer` (singleton single-message aggregate over that signature),
/// `merge_type2` (merge of every single-message aggregate into the block's
/// multi-message aggregate).
/// Per-block section labels for `lean_block_import_phase_seconds`, in the
/// order a block crosses them. Every one of these is produced by
/// `import_timing::ImportTimings::rows`, which a test in that module asserts.
pub const BLOCK_IMPORT_PHASES: &[&str] = &[
    "decode",
    "queue",
    "defer",
    "admit",
    "guards",
    "preamble",
    "parent_wait",
    "cascade_wait",
    "da_check",
    "columns_wait",
    "cl",
    "el_wait",
    "verify_struct",
    "verify_crypto",
    "stf",
    "store",
    "writer_wait",
    "db_write",
    "fc_head",
    "block_atts",
];

/// The label for a whole completed import.
///
/// Written only when the block actually imported: a held block has no total,
/// because its import has not finished. That is what keeps a two-slot hold
/// out of the import-cost percentiles without an `outcome` label to filter on.
pub const BLOCK_IMPORT_TOTAL_PHASE: &str = "total";

/// Section labels charged once per arrival rather than once per block, on the
/// same histogram as [`BLOCK_IMPORT_PHASES`].
///
/// One metric rather than two: the query that matters is `rate(..._sum[5m])`,
/// seconds spent per second, which does not divide by an event count and so
/// does not care that these are counted per arrival. `arrival` is the whole
/// handler call, `cascade` the block drain inside it.
pub const BLOCK_ARRIVAL_PHASES: &[&str] = &["arrival", "cascade", "prune", "get_head", "fcu"];

pub const BLOCK_PROPOSAL_SEAL_PHASES: &[&str] = &["sign_proposer", "wrap_proposer", "merge_type2"];

/// Where a gossip message landed relative to the interval it was due in.
///
/// Kept private to the module: unlike [`SyncStatus`] (which the RPC layer
/// reads for `/lean/v0/node/syncing`), this label is only ever produced and
/// consumed inside the gossip arrival-timing helpers below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotPosition {
    /// Arrived before the interval began.
    Before,
    /// Arrived within the interval.
    Inside,
    /// Arrived after the interval ended.
    After,
}

impl SlotPosition {
    fn as_str(&self) -> &'static str {
        match self {
            SlotPosition::Before => "before",
            SlotPosition::Inside => "inside",
            SlotPosition::After => "after",
        }
    }

    /// Every position reachable from a signed delta.
    const ALL: &[&str] = &["before", "inside", "after"];

    /// Positions reachable when the anchor cannot follow the arrival, so the
    /// delta is never negative. Used by the aggregate counter, which must not
    /// export an unreachable `before` series.
    const NON_NEGATIVE: &[&str] = &["inside", "after"];
}

// --- Gauges ---

static LEAN_BEACON_EPOCH_PRECOMPUTE_RUNNING: std::sync::LazyLock<IntGauge> =
    std::sync::LazyLock::new(|| {
        register_int_gauge!(
            "lean_beacon_epoch_precompute_running",
            "1 while an epoch precompute worker is running its advance, 0 otherwise"
        )
        .unwrap()
    });

/// Marks an epoch precompute worker as running in
/// `lean_beacon_epoch_precompute_running` until dropped. A guard rather than a
/// set/unset pair so a panicking worker still clears the gauge. At most one
/// worker runs at a time (`epoch_precompute_in_flight`), so a plain 0/1 gauge
/// is exact.
pub struct EpochPrecomputeRunning;

impl EpochPrecomputeRunning {
    pub fn start() -> Self {
        LEAN_BEACON_EPOCH_PRECOMPUTE_RUNNING.set(1);
        Self
    }
}

impl Drop for EpochPrecomputeRunning {
    fn drop(&mut self) {
        LEAN_BEACON_EPOCH_PRECOMPUTE_RUNNING.set(0);
    }
}

static LEAN_HEAD_SLOT: std::sync::LazyLock<IntGauge> = std::sync::LazyLock::new(|| {
    register_int_gauge!("lean_head_slot", "Latest slot of the lean chain").unwrap()
});

static LEAN_LATEST_JUSTIFIED_SLOT: std::sync::LazyLock<IntGauge> = std::sync::LazyLock::new(|| {
    register_int_gauge!("lean_latest_justified_slot", "Latest justified slot").unwrap()
});

static LEAN_LATEST_FINALIZED_SLOT: std::sync::LazyLock<IntGauge> = std::sync::LazyLock::new(|| {
    register_int_gauge!("lean_latest_finalized_slot", "Latest finalized slot").unwrap()
});

static LEAN_CURRENT_SLOT: std::sync::LazyLock<IntGauge> = std::sync::LazyLock::new(|| {
    register_int_gauge!("lean_current_slot", "Current slot of the lean chain").unwrap()
});

static LEAN_VALIDATORS_COUNT: std::sync::LazyLock<IntGauge> = std::sync::LazyLock::new(|| {
    register_int_gauge!(
        "lean_validators_count",
        "Number of validators managed by a node"
    )
    .unwrap()
});

static LEAN_SAFE_TARGET_SLOT: std::sync::LazyLock<IntGauge> = std::sync::LazyLock::new(|| {
    register_int_gauge!("lean_safe_target_slot", "Safe target slot").unwrap()
});

static LEAN_NODE_INFO: std::sync::LazyLock<IntGaugeVec> = std::sync::LazyLock::new(|| {
    register_int_gauge_vec!(
        "lean_node_info",
        "Node information (always 1)",
        &["name", "version"]
    )
    .unwrap()
});

static LEAN_NODE_START_TIME_SECONDS: std::sync::LazyLock<IntGauge> =
    std::sync::LazyLock::new(|| {
        register_int_gauge!(
            "lean_node_start_time_seconds",
            "Timestamp when node started"
        )
        .unwrap()
    });

static LEAN_GOSSIP_SIGNATURES: std::sync::LazyLock<IntGauge> = std::sync::LazyLock::new(|| {
    register_int_gauge!(
        "lean_gossip_signatures",
        "Number of gossip signatures in fork-choice store"
    )
    .unwrap()
});

static LEAN_LATEST_NEW_AGGREGATED_PAYLOADS: std::sync::LazyLock<IntGauge> =
    std::sync::LazyLock::new(|| {
        register_int_gauge!(
            "lean_latest_new_aggregated_payloads",
            "Number of new aggregated payload items"
        )
        .unwrap()
    });

static LEAN_LATEST_KNOWN_AGGREGATED_PAYLOADS: std::sync::LazyLock<IntGauge> =
    std::sync::LazyLock::new(|| {
        register_int_gauge!(
            "lean_latest_known_aggregated_payloads",
            "Number of known aggregated payload items"
        )
        .unwrap()
    });

static LEAN_IS_AGGREGATOR: std::sync::LazyLock<IntGauge> = std::sync::LazyLock::new(|| {
    register_int_gauge!(
        "lean_is_aggregator",
        "Validator's is_aggregator status. True=1, False=0"
    )
    .unwrap()
});

static LEAN_ATTESTATION_COMMITTEE_COUNT: std::sync::LazyLock<IntGauge> =
    std::sync::LazyLock::new(|| {
        register_int_gauge!(
            "lean_attestation_committee_count",
            "Number of attestation committees (ATTESTATION_COMMITTEE_COUNT)"
        )
        .unwrap()
    });

static LEAN_TABLE_BYTES: std::sync::LazyLock<IntGaugeVec> = std::sync::LazyLock::new(|| {
    register_int_gauge_vec!(
        "lean_table_bytes",
        "Byte size of a storage table (key + value bytes)",
        &["table"]
    )
    .unwrap()
});

static LEAN_ATTESTATION_AGGREGATE_COVERAGE_VALIDATORS: std::sync::LazyLock<IntGaugeVec> =
    std::sync::LazyLock::new(|| {
        register_int_gauge_vec!(
            "lean_attestation_aggregate_coverage_validators",
            "Validator coverage in attestation aggregate reports, labeled by section and \
             subnet. subnet=combined is the section total; subnet=subnet_N is the count of \
             validators in subnet N that were seen. Updated each slot (slot is the X-axis).",
            &["section", "subnet"]
        )
        .unwrap()
    });

static LEAN_ATTESTATION_AGGREGATE_COVERAGE_SUBNETS: std::sync::LazyLock<IntGaugeVec> =
    std::sync::LazyLock::new(|| {
        register_int_gauge_vec!(
            "lean_attestation_aggregate_coverage_subnets",
            "Number of covered subnets in attestation aggregate reports, labeled by section. \
             Updated each slot (slot is the X-axis).",
            &["section"]
        )
        .unwrap()
    });

static LEAN_ATTESTATION_AGGREGATE_COVERAGE_DIFF_VALIDATORS: std::sync::LazyLock<IntGaugeVec> =
    std::sync::LazyLock::new(|| {
        register_int_gauge_vec!(
            "lean_attestation_aggregate_coverage_diff_validators",
            "Count of validators in the symmetric difference between block-included aggregates \
             and locally-aggregated pre-merge (timely) aggregates for the same slot. \
             direction=block_only: in block but not in local pool. direction=timely_only: in \
             local pool but not in block. Updated each slot (slot is the X-axis).",
            &["direction"]
        )
        .unwrap()
    });

// --- Counters ---

static LEAN_ATTESTATIONS_VALID_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_attestations_valid_total",
            "Total number of valid attestations"
        )
        .unwrap()
    });

static LEAN_ATTESTATIONS_INVALID_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_attestations_invalid_total",
            "Total number of invalid attestations"
        )
        .unwrap()
    });

static LEAN_FORK_CHOICE_REORGS_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_fork_choice_reorgs_total",
            "Count of fork choice reorganizations"
        )
        .unwrap()
    });

static LEAN_PQ_SIG_AGGREGATED_SIGNATURES_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_pq_sig_aggregated_signatures_total",
            "Total number of aggregated signatures"
        )
        .unwrap()
    });

static LEAN_PQ_SIG_ATTESTATIONS_IN_AGGREGATED_SIGNATURES_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_pq_sig_attestations_in_aggregated_signatures_total",
            "Total number of attestations included into aggregated signatures"
        )
        .unwrap()
    });

static LEAN_PQ_SIG_AGGREGATED_SIGNATURES_VALID_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_pq_sig_aggregated_signatures_valid_total",
            "Total number of valid aggregated signatures"
        )
        .unwrap()
    });

static LEAN_PQ_SIG_AGGREGATED_SIGNATURES_INVALID_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_pq_sig_aggregated_signatures_invalid_total",
            "Total number of invalid aggregated signatures"
        )
        .unwrap()
    });

static LEAN_PQ_SIG_ATTESTATION_SIGNATURES_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_pq_sig_attestation_signatures_total",
            "Total number of individual attestation signatures"
        )
        .unwrap()
    });

static LEAN_PQ_SIG_ATTESTATION_SIGNATURES_VALID_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_pq_sig_attestation_signatures_valid_total",
            "Total number of valid individual attestation signatures"
        )
        .unwrap()
    });

static LEAN_PQ_SIG_ATTESTATION_SIGNATURES_INVALID_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_pq_sig_attestation_signatures_invalid_total",
            "Total number of invalid individual attestation signatures"
        )
        .unwrap()
    });

static LEAN_AGGREGATION_EARLY_STARTS_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_aggregation_early_starts_total",
            "Aggregation sessions started before the interval-2 boundary"
        )
        .unwrap()
    });

static LEAN_AGGREGATION_SKIPPED_REDUNDANT_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_aggregation_skipped_redundant_total",
            "Candidates the redundancy-skipping check left to another duty subnet"
        )
        .unwrap()
    });

static LEAN_AGGREGATION_WINDOW_FALLBACK_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_aggregation_window_fallback_total",
            "Merges the subnet window would have dropped, recovered by retrying at the full committee set"
        )
        .unwrap()
    });

// --- Histograms ---

static LEAN_FORK_CHOICE_BLOCK_PROCESSING_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_fork_choice_block_processing_time_seconds",
            "Duration to process a block",
            vec![0.005, 0.01, 0.025, 0.05, 0.1, 1.0, 1.25, 1.5, 2.0, 4.0]
        )
        .unwrap()
    });

static LEAN_ATTESTATION_VALIDATION_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_attestation_validation_time_seconds",
            "Duration to validate an attestation",
            vec![0.005, 0.01, 0.025, 0.05, 0.1, 1.0]
        )
        .unwrap()
    });

/// Buckets run to a whole mainnet slot because that is the question this
/// answers: a head computation that costs seconds is one the chain actor
/// cannot afford between blocks, and it took a live node pinned at 100% CPU
/// with a frozen head to notice, because nothing measured it.
static LEAN_BEACON_HEAD_COMPUTE_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_beacon_head_compute_time_seconds",
            "Duration of one beacon fork-choice head computation",
            vec![
                0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 12.0
            ]
        )
        .unwrap()
    });

/// One `on_fast_confirmation` run of the beacon Fast Confirmation Rule: the
/// balance and score reads (from the fork choice's caches, a fold on an
/// epoch's first slot), the per-block safety checks and the variable
/// bookkeeping, excluding the head computation that precedes it.
///
/// Buckets reach a whole mainnet slot, since a run that costs seconds is one
/// the chain actor cannot afford at the start of a slot.
static LEAN_BEACON_FAST_CONFIRMATION_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_beacon_fast_confirmation_time_seconds",
            "Duration of one beacon Fast Confirmation Rule run",
            vec![
                0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 12.0
            ]
        )
        .unwrap()
    });

static LEAN_PQ_SIG_ATTESTATION_SIGNING_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_pq_sig_attestation_signing_time_seconds",
            "Time taken to sign an attestation",
            vec![0.005, 0.01, 0.025, 0.05, 0.1, 1.0]
        )
        .unwrap()
    });

static LEAN_ATTESTATIONS_PRODUCTION_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_attestations_production_time_seconds",
            "Time taken to produce attestation",
            vec![0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 0.75, 1.0]
        )
        .unwrap()
    });

static LEAN_PQ_SIG_ATTESTATION_VERIFICATION_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_pq_sig_attestation_verification_time_seconds",
            "Time taken to verify an attestation signature",
            vec![0.005, 0.01, 0.025, 0.05, 0.1, 1.0]
        )
        .unwrap()
    });

static LEAN_PQ_SIG_AGGREGATED_SIGNATURES_BUILDING_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_pq_sig_aggregated_signatures_building_time_seconds",
            "Time taken to build an aggregated attestation signature",
            vec![0.1, 0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 2.0, 4.0]
        )
        .unwrap()
    });

static LEAN_PQ_SIG_AGGREGATED_SIGNATURES_VERIFICATION_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_pq_sig_aggregated_signatures_verification_time_seconds",
            "Time taken to verify an aggregated attestation signature",
            vec![0.1, 0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 2.0, 4.0]
        )
        .unwrap()
    });

static LEAN_AGGREGATED_PROOF_SIZE_BYTES: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_aggregated_proof_size_bytes",
            "Bytes size of an aggregated signature proof's proof_data field",
            vec![
                1024.0,
                4096.0,
                16384.0,
                65536.0,
                131_072.0,
                262_144.0,
                524_288.0,
                1_048_576.0
            ]
        )
        .unwrap()
    });

static LEAN_COMMITTEE_SIGNATURES_AGGREGATION_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_committee_signatures_aggregation_time_seconds",
            "Time taken to aggregate committee signatures",
            vec![0.05, 0.1, 0.25, 0.5, 0.75, 1.0, 2.0, 3.0, 4.0]
        )
        .unwrap()
    });

static LEAN_FORK_CHOICE_REORG_DEPTH: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_fork_choice_reorg_depth",
            "Depth of fork choice reorgs (in blocks)",
            vec![1.0, 2.0, 3.0, 5.0, 7.0, 10.0, 20.0, 30.0, 50.0, 100.0]
        )
        .unwrap()
    });

static LEAN_AGGREGATION_EARLY_START_LEAD_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_aggregation_early_start_lead_seconds",
            "How far before the interval-2 boundary an early aggregation session started",
            vec![0.075, 0.15, 0.225, 0.3, 0.375, 0.45, 0.525, 0.6]
        )
        .unwrap()
    });

static LEAN_AGGREGATION_WINDOW_WIDTH: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_aggregation_window_width",
            "Width in subnets of the subnet window derived for one aggregation candidate",
            vec![1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0]
        )
        .unwrap()
    });

/// Buckets clustered just past 0.8 s, the interval width of the default
/// 4-second cadence ([`crate::DEFAULT_MILLISECONDS_PER_SLOT`]). Prometheus
/// fixes buckets at registration, so a network on a different slot duration
/// reads this histogram against the default grid rather than its own.
static LEAN_TICK_INTERVAL_DURATION_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_tick_interval_duration_seconds",
            "Elapsed time between clock ticks in seconds",
            vec![
                0.4, 0.6, 0.75, 0.8, 0.805, 0.81, 0.815, 0.82, 0.825, 0.85, 0.9, 1.0, 1.2, 1.6
            ]
        )
        .unwrap()
    });

// --- Block Production ---

static LEAN_BLOCK_AGGREGATED_PAYLOADS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_block_aggregated_payloads",
            "Number of aggregated_payloads in a block",
            vec![1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0]
        )
        .unwrap()
    });

static LEAN_BLOCK_BUILDING_PAYLOAD_AGGREGATION_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_block_building_payload_aggregation_time_seconds",
            "Time taken to build aggregated_payloads during block building",
            vec![0.1, 0.25, 0.5, 0.75, 1.0, 2.0, 3.0, 4.0]
        )
        .unwrap()
    });

// Widened past the leanMetrics bucket set: block builds regularly exceed its top bound,
// which collapsed every sample into `+Inf` and pinned the reported quantiles to that
// bound. The range mirrors the phase timings this metric encloses.
static LEAN_BLOCK_BUILDING_TIME_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_block_building_time_seconds",
            "Time taken to build a block",
            vec![0.1, 0.25, 0.5, 0.75, 1.0, 2.0, 4.0, 8.0]
        )
        .unwrap()
    });

static LEAN_BLOCK_BUILDING_SUCCESS_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_block_building_success_total",
            "Successful block builds"
        )
        .unwrap()
    });

static LEAN_BLOCK_BUILDING_FAILURES_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!("lean_block_building_failures_total", "Failed block builds").unwrap()
    });

// --- Block Proposal (build_block phases, then the seal in seal_block) ---

static LEAN_BLOCK_PROPOSAL_ATTESTATION_BUILD_PHASE_SECONDS: std::sync::LazyLock<HistogramVec> =
    std::sync::LazyLock::new(|| {
        register_histogram_vec!(
            "lean_block_proposal_attestation_build_phase_seconds",
            "Phase-level time in block proposal: select_payloads (greedy per-AttestationData \
             proof pick), compact (recursive merge of proofs per AttestationData), \
             stf_simulate (candidate block state transition), sign_proposer (XMSS block-root \
             signature), wrap_proposer (singleton single-message aggregate over it), \
             merge_type2 (multi-message aggregate merge).",
            &["phase"],
            vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0
            ]
        )
        .unwrap()
    });

// --- Block import (the sections `import_timing` marks off) ---

static LEAN_BLOCK_IMPORT_PHASE_SECONDS: std::sync::LazyLock<HistogramVec> =
    std::sync::LazyLock::new(|| {
        register_histogram_vec!(
            "lean_block_import_phase_seconds",
            "Time one section of a block's journey from the wire to a post-state took. `phase` \
             is one of [`BLOCK_IMPORT_PHASES`]: the per-block sections, `total` for a whole \
             completed import, and the per-arrival sections an arrival is charged once for \
             however many blocks its cascade imported. A section that did not run writes \
             nothing, so a lean node never reports the beacon-only phases and vice versa.",
            &["phase", "source"],
            // One bucket set spans the whole range deliberately: `guards` is
            // tens of microseconds, `parent_wait` is tens of seconds, and
            // splitting them into two metrics would mean choosing which
            // sections may ever be compared against which.
            //
            // Above half a second the edges step by 1.5x and 1.33x rather than
            // doubling. That is where a mainnet block's state transition,
            // `block_atts`, `queue` and `total` all sit, and with doubling
            // edges a 16% drop in the mean `stf` (since split into `cl` and
            // `store` on beacon) left its percentiles interpolated inside
            // the same two buckets. The ladder also puts an edge on one
            // mainnet slot. It stops at 32 s, so a longer section (in
            // practice a `parent_wait`) lands in `+Inf`.
            vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 4.0,
                6.0, 8.0, 12.0, 16.0, 32.0,
            ]
        )
        .unwrap()
    });

static LEAN_BLOCK_IMPORT_CASCADE_BLOCKS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_block_import_cascade_blocks",
            "Blocks one arrival put through the import path. Attempts, not imports: a block \
             that ends the pass held or pended counted here all the same, because the question \
             is how much work the arrival caused. Above one means it unblocked children waiting \
             on it, which is when the per-arrival sections are amortised and a late sibling's \
             `cascade_wait` is not the network's fault.",
            vec![1.0, 2.0, 3.0, 5.0, 8.0, 16.0, 32.0, 64.0, 128.0]
        )
        .unwrap()
    });

static LEAN_BLOCK_PROPOSAL_ATTESTATION_BUILDS_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_block_proposal_attestation_builds_total",
            "Attestations selected during block-proposal selection (one increment per \
             selection-loop round that picks an AttestationData)."
        )
        .unwrap()
    });

static LEAN_BLOCK_PROPOSAL_CHILD_PAYLOADS_CONSUMED_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_block_proposal_child_payloads_consumed_total",
            "Child aggregated payloads selected during greedy proof picking (before compaction)."
        )
        .unwrap()
    });

static LEAN_BLOCK_PROPOSAL_ATTESTATION_DATA_SELECTED: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_block_proposal_attestation_data_selected",
            "Distinct AttestationData entries in the proposal block body",
            vec![0.0, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0]
        )
        .unwrap()
    });

static LEAN_BLOCK_PROPOSAL_AGGREGATES_SELECTED: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_block_proposal_aggregates_selected",
            "Aggregated signature proofs in the proposal result after compaction",
            vec![0.0, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0]
        )
        .unwrap()
    });

// --- Gossip Arrival Timing ---

/// Bucket boundaries shared by the three gossip arrival-delay histograms.
///
/// Fixed rather than derived from the configured slot duration: Prometheus
/// bakes buckets in at registration, and these are the interval and slot
/// boundaries of the default 4-second cadence
/// ([`crate::DEFAULT_MILLISECONDS_PER_SLOT`]). A network running a different
/// cadence still gets usable buckets, just ones that no longer line up with
/// its interval edges.
fn gossip_arrival_delay_buckets() -> Vec<f64> {
    vec![0.05, 0.1, 0.2, 0.4, 0.8, 1.2, 1.6, 2.4, 4.0, 8.0, 16.0]
}

static LEAN_GOSSIP_BLOCK_ARRIVAL_DELAY_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_gossip_block_arrival_delay_seconds",
            "Absolute delay between a gossip block's arrival and the start of the interval it \
             was due in",
            gossip_arrival_delay_buckets()
        )
        .unwrap()
    });

static LEAN_GOSSIP_ATTESTATION_ARRIVAL_DELAY_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_gossip_attestation_arrival_delay_seconds",
            "Absolute delay between a gossip attestation's arrival and the start of the interval \
             it was due in",
            gossip_arrival_delay_buckets()
        )
        .unwrap()
    });

static LEAN_GOSSIP_AGGREGATION_ARRIVAL_DELAY_SECONDS: std::sync::LazyLock<Histogram> =
    std::sync::LazyLock::new(|| {
        register_histogram!(
            "lean_gossip_aggregation_arrival_delay_seconds",
            "Absolute delay between an aggregate becoming available, whether received on gossip \
             or produced locally, and the most recent aggregation-interval boundary at or before \
             it. A locally produced aggregate is held until that boundary, so it normally lands \
             near zero and only registers a delay when proving overran its interval",
            gossip_arrival_delay_buckets()
        )
        .unwrap()
    });

static LEAN_GOSSIP_BLOCK_ARRIVAL_TOTAL: std::sync::LazyLock<IntCounterVec> =
    std::sync::LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_gossip_block_arrival_total",
            "Gossip blocks by arrival position relative to the interval they were due in",
            &["position"]
        )
        .unwrap()
    });

static LEAN_GOSSIP_ATTESTATION_ARRIVAL_TOTAL: std::sync::LazyLock<IntCounterVec> =
    std::sync::LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_gossip_attestation_arrival_total",
            "Gossip attestations by arrival position relative to the interval they were due in",
            &["position"]
        )
        .unwrap()
    });

static LEAN_GOSSIP_AGGREGATION_ARRIVAL_TOTAL: std::sync::LazyLock<IntCounterVec> =
    std::sync::LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_gossip_aggregation_arrival_total",
            "Aggregates, received on gossip or produced locally, by arrival position relative to \
             the most recent aggregation-interval boundary. Anchored to the latest such boundary \
             rather than the aggregate's own data slot, so an arrival can never precede it: only \
             `inside` and `after` occur, never `before`.",
            &["position"]
        )
        .unwrap()
    });

/// Signed milliseconds from the start of `interval` in `anchor_slot` to
/// `arrival_ms`. Negative means the message arrived before it was due.
fn interval_delta_ms(
    arrival_ms: u64,
    config: &ChainConfig,
    anchor_slot: u64,
    interval: crate::SlotInterval,
) -> i64 {
    let expected_ms = config.genesis_time_ms() + interval.to_ms_since_genesis(anchor_slot, config);
    arrival_ms as i64 - expected_ms as i64
}

/// Milliseconds since the most recent `interval` boundary at or before
/// `arrival_ms`. Always in `[0, milliseconds_per_slot)`, so it never reports
/// a negative delta.
fn latest_interval_delta_ms(
    arrival_ms: u64,
    config: &ChainConfig,
    interval: crate::SlotInterval,
) -> i64 {
    let since_genesis = arrival_ms.saturating_sub(config.genesis_time_ms()) as i64;
    // Slot 0 makes `to_ms_since_genesis` yield just the offset within a slot.
    let anchor_offset = interval.to_ms_since_genesis(0, config) as i64;
    (since_genesis - anchor_offset).rem_euclid(config.milliseconds_per_slot as i64)
}

/// Classify a signed delta against the interval width: `inside` is the
/// half-open range from the interval's start up to its end.
fn position_from_delta(delta_ms: i64, config: &ChainConfig) -> SlotPosition {
    if delta_ms < 0 {
        SlotPosition::Before
    } else if delta_ms < config.milliseconds_per_interval() as i64 {
        SlotPosition::Inside
    } else {
        SlotPosition::After
    }
}

/// Observe a gossip block's arrival against the start of its own slot's
/// [`crate::SlotInterval::BlockPublication`] interval. Zero point: `block_slot`'s
/// slot boundary.
pub fn observe_gossip_block_arrival(arrival_ms: u64, config: &ChainConfig, block_slot: u64) {
    let delta_ms = interval_delta_ms(
        arrival_ms,
        config,
        block_slot,
        crate::SlotInterval::BlockPublication,
    );
    LEAN_GOSSIP_BLOCK_ARRIVAL_DELAY_SECONDS
        .observe(Duration::from_millis(delta_ms.unsigned_abs()).as_secs_f64());
    LEAN_GOSSIP_BLOCK_ARRIVAL_TOTAL
        .with_label_values(&[position_from_delta(delta_ms, config).as_str()])
        .inc();
}

/// Observe a gossip attestation's arrival against its data slot's
/// [`crate::SlotInterval::AttestationProduction`] interval. Zero point:
/// `data_slot`'s interval-1 boundary.
pub fn observe_gossip_attestation_arrival(arrival_ms: u64, config: &ChainConfig, data_slot: u64) {
    let delta_ms = interval_delta_ms(
        arrival_ms,
        config,
        data_slot,
        crate::SlotInterval::AttestationProduction,
    );
    LEAN_GOSSIP_ATTESTATION_ARRIVAL_DELAY_SECONDS
        .observe(Duration::from_millis(delta_ms.unsigned_abs()).as_secs_f64());
    LEAN_GOSSIP_ATTESTATION_ARRIVAL_TOTAL
        .with_label_values(&[position_from_delta(delta_ms, config).as_str()])
        .inc();
}

/// Observe a gossip aggregate's arrival against the most recent
/// [`crate::SlotInterval::Aggregation`] boundary at or before `arrival_ms`.
/// Zero point: that boundary — not the aggregate's own `data.slot`.
///
/// Deliberately takes no slot argument. An aggregate published at interval 2
/// of slot N can carry `data.slot < N` (the stale-group catch-up path in
/// `aggregation.rs`), so anchoring to `data.slot` would fill the histogram
/// with large values that are not a health problem. Assuming the latest
/// aggregation interval bounds the value to one slot.
pub fn observe_gossip_aggregation_arrival(arrival_ms: u64, config: &ChainConfig) {
    let delta_ms = latest_interval_delta_ms(arrival_ms, config, crate::SlotInterval::Aggregation);
    LEAN_GOSSIP_AGGREGATION_ARRIVAL_DELAY_SECONDS
        .observe(Duration::from_millis(delta_ms.unsigned_abs()).as_secs_f64());
    LEAN_GOSSIP_AGGREGATION_ARRIVAL_TOTAL
        .with_label_values(&[position_from_delta(delta_ms, config).as_str()])
        .inc();
}

// --- Sync Status ---

/// Node synchronization status.
///
/// The explicit discriminants are the wire encoding used by
/// [`crate::SyncStatusController`] (`*self as u8` / [`SyncStatus::from_u8`]);
/// keep them stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStatus {
    Idle = 0,
    Syncing = 1,
    Synced = 2,
}

impl SyncStatus {
    fn as_str(&self) -> &'static str {
        match self {
            SyncStatus::Idle => "idle",
            SyncStatus::Syncing => "syncing",
            SyncStatus::Synced => "synced",
        }
    }

    /// Decode a discriminant produced by `*self as u8`. Unknown values fall
    /// back to [`SyncStatus::Idle`].
    pub(crate) fn from_u8(value: u8) -> Self {
        match value {
            1 => SyncStatus::Syncing,
            2 => SyncStatus::Synced,
            _ => SyncStatus::Idle,
        }
    }

    const ALL: &[&str] = &["idle", "syncing", "synced"];
}

static LEAN_NODE_SYNC_STATUS: std::sync::LazyLock<IntGaugeVec> = std::sync::LazyLock::new(|| {
    register_int_gauge_vec!("lean_node_sync_status", "Node sync status", &["status"]).unwrap()
});

// --- Aggregator Skips ---

/// Cross-client label set for `lean_aggregator_skipped_total` (leanMetrics).
///
/// `not_synced`, `missing_state` and `spawn_failed` never fire in ethlambda
/// today: aggregation is not gated on sync status, needs no per-target
/// pre-state resolution, and the `spawn_blocking` worker cannot fail to
/// start. They are seeded at zero so fleet-wide dashboards see the full
/// series.
const AGGREGATOR_SKIP_REASONS: &[&str] = &[
    "not_aggregator",
    "not_synced",
    "missing_state",
    "spawn_failed",
    "other",
];

static LEAN_AGGREGATOR_SKIPPED_TOTAL: std::sync::LazyLock<IntCounterVec> =
    std::sync::LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_aggregator_skipped_total",
            "Aggregation submissions skipped, by reason",
            &["reason"]
        )
        .unwrap()
    });

// --- Data Column Sidecars ---
//
// The sidecar checks run in the p2p layer, so their counters live there
// (`lean_data_columns_rejected_total`) and in `ethlambda-state-transition`
// (`lean_data_column_kzg_verify_seconds`). These are the chain actor's own.

static LEAN_DATA_COLUMNS_STORED_TOTAL: std::sync::LazyLock<IntCounter> =
    std::sync::LazyLock::new(|| {
        register_int_counter!(
            "lean_data_columns_stored_total",
            "Data column sidecars verified and written to the store"
        )
        .unwrap()
    });

static LEAN_BLOCKS_HELD_FOR_COLUMNS: std::sync::LazyLock<IntGauge> =
    std::sync::LazyLock::new(|| {
        register_int_gauge!(
            "lean_blocks_held_for_columns",
            "Blocks held from fork choice pending their custody columns"
        )
        .unwrap()
    });

static LEAN_BEACON_BLOCKS_REFUSED_BEFORE_WAITING_TOTAL: std::sync::LazyLock<IntCounterVec> =
    std::sync::LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_beacon_blocks_refused_before_waiting_total",
            "Beacon blocks the chain actor refused instead of keeping them waiting, by the \
             precheck rule they broke and what they would have waited for",
            &["reason", "wait"]
        )
        .unwrap()
    });

static LEAN_BEACON_BLOCKS_REFUSED_BEFORE_TRANSITION_TOTAL: std::sync::LazyLock<IntCounterVec> =
    std::sync::LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_beacon_blocks_refused_before_transition_total",
            "Beacon blocks with a parent state that the chain actor refused before running their \
             state transition, by the rule they broke",
            &["reason"]
        )
        .unwrap()
    });

static LEAN_ENVELOPES_AWAITING_BLOCK: std::sync::LazyLock<IntGauge> =
    std::sync::LazyLock::new(|| {
        register_int_gauge!(
            "lean_envelopes_awaiting_block",
            "Execution payload envelopes held until their block is imported"
        )
        .unwrap()
    });

static LEAN_ENVELOPES_AWAITING_COLUMNS: std::sync::LazyLock<IntGauge> =
    std::sync::LazyLock::new(|| {
        register_int_gauge!(
            "lean_envelopes_awaiting_columns",
            "Execution payload envelopes held until their custody columns are stored"
        )
        .unwrap()
    });

static LEAN_BLOCKS_AWAITING_PARENT_PAYLOAD: std::sync::LazyLock<IntGauge> =
    std::sync::LazyLock::new(|| {
        register_int_gauge!(
            "lean_blocks_awaiting_parent_payload",
            "Blocks held until their FULL parent's execution payload envelope is verified"
        )
        .unwrap()
    });

static LEAN_SIDECARS_AWAITING_PARENT: std::sync::LazyLock<IntGauge> =
    std::sync::LazyLock::new(|| {
        register_int_gauge!(
            "lean_sidecars_awaiting_parent",
            "Data column sidecars parked until their block's parent has a post-state"
        )
        .unwrap()
    });

// --- Initialization ---

/// Register all metrics with the Prometheus registry so they appear in `/metrics` from startup.
pub fn init() {
    // Gauges
    std::sync::LazyLock::force(&LEAN_HEAD_SLOT);
    std::sync::LazyLock::force(&LEAN_LATEST_JUSTIFIED_SLOT);
    std::sync::LazyLock::force(&LEAN_LATEST_FINALIZED_SLOT);
    std::sync::LazyLock::force(&LEAN_CURRENT_SLOT);
    std::sync::LazyLock::force(&LEAN_VALIDATORS_COUNT);
    std::sync::LazyLock::force(&LEAN_SAFE_TARGET_SLOT);
    std::sync::LazyLock::force(&LEAN_NODE_INFO);
    std::sync::LazyLock::force(&LEAN_NODE_START_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_GOSSIP_SIGNATURES);
    std::sync::LazyLock::force(&LEAN_LATEST_NEW_AGGREGATED_PAYLOADS);
    std::sync::LazyLock::force(&LEAN_LATEST_KNOWN_AGGREGATED_PAYLOADS);
    std::sync::LazyLock::force(&LEAN_IS_AGGREGATOR);
    std::sync::LazyLock::force(&LEAN_ATTESTATION_COMMITTEE_COUNT);
    std::sync::LazyLock::force(&LEAN_TABLE_BYTES);
    // Attestation aggregate coverage (leanMetrics: Fork-Choice Metrics).
    // Per upstream leanSpec, seed only the combined-subnet series for each
    // section; per-subnet series appear lazily when instrumentation writes them.
    std::sync::LazyLock::force(&LEAN_ATTESTATION_AGGREGATE_COVERAGE_VALIDATORS);
    std::sync::LazyLock::force(&LEAN_ATTESTATION_AGGREGATE_COVERAGE_SUBNETS);
    std::sync::LazyLock::force(&LEAN_ATTESTATION_AGGREGATE_COVERAGE_DIFF_VALIDATORS);
    for &section in ATTESTATION_AGGREGATE_COVERAGE_SECTIONS {
        LEAN_ATTESTATION_AGGREGATE_COVERAGE_VALIDATORS
            .with_label_values(&[section, "combined"])
            .set(0);
        LEAN_ATTESTATION_AGGREGATE_COVERAGE_SUBNETS
            .with_label_values(&[section])
            .set(0);
    }
    for &direction in ATTESTATION_AGGREGATE_COVERAGE_DIFF_DIRECTIONS {
        LEAN_ATTESTATION_AGGREGATE_COVERAGE_DIFF_VALIDATORS
            .with_label_values(&[direction])
            .set(0);
    }
    // Counters
    std::sync::LazyLock::force(&LEAN_ATTESTATIONS_VALID_TOTAL);
    std::sync::LazyLock::force(&LEAN_ATTESTATIONS_INVALID_TOTAL);
    std::sync::LazyLock::force(&LEAN_FORK_CHOICE_REORGS_TOTAL);
    std::sync::LazyLock::force(&LEAN_PQ_SIG_AGGREGATED_SIGNATURES_TOTAL);
    std::sync::LazyLock::force(&LEAN_PQ_SIG_ATTESTATIONS_IN_AGGREGATED_SIGNATURES_TOTAL);
    std::sync::LazyLock::force(&LEAN_PQ_SIG_AGGREGATED_SIGNATURES_VALID_TOTAL);
    std::sync::LazyLock::force(&LEAN_PQ_SIG_AGGREGATED_SIGNATURES_INVALID_TOTAL);
    std::sync::LazyLock::force(&LEAN_PQ_SIG_ATTESTATION_SIGNATURES_TOTAL);
    std::sync::LazyLock::force(&LEAN_PQ_SIG_ATTESTATION_SIGNATURES_VALID_TOTAL);
    std::sync::LazyLock::force(&LEAN_PQ_SIG_ATTESTATION_SIGNATURES_INVALID_TOTAL);
    std::sync::LazyLock::force(&LEAN_AGGREGATION_EARLY_STARTS_TOTAL);
    std::sync::LazyLock::force(&LEAN_AGGREGATION_SKIPPED_REDUNDANT_TOTAL);
    std::sync::LazyLock::force(&LEAN_AGGREGATION_WINDOW_FALLBACK_TOTAL);
    // Histograms
    std::sync::LazyLock::force(&LEAN_FORK_CHOICE_BLOCK_PROCESSING_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_ATTESTATION_VALIDATION_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_BEACON_HEAD_COMPUTE_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_PQ_SIG_ATTESTATION_SIGNING_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_ATTESTATIONS_PRODUCTION_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_PQ_SIG_ATTESTATION_VERIFICATION_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_PQ_SIG_AGGREGATED_SIGNATURES_BUILDING_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_PQ_SIG_AGGREGATED_SIGNATURES_VERIFICATION_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_COMMITTEE_SIGNATURES_AGGREGATION_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_AGGREGATED_PROOF_SIZE_BYTES);
    std::sync::LazyLock::force(&LEAN_FORK_CHOICE_REORG_DEPTH);
    std::sync::LazyLock::force(&LEAN_AGGREGATION_EARLY_START_LEAD_SECONDS);
    std::sync::LazyLock::force(&LEAN_AGGREGATION_WINDOW_WIDTH);
    std::sync::LazyLock::force(&LEAN_TICK_INTERVAL_DURATION_SECONDS);
    // Block production
    std::sync::LazyLock::force(&LEAN_BLOCK_AGGREGATED_PAYLOADS);
    std::sync::LazyLock::force(&LEAN_BLOCK_BUILDING_PAYLOAD_AGGREGATION_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_BLOCK_BUILDING_TIME_SECONDS);
    std::sync::LazyLock::force(&LEAN_BLOCK_BUILDING_SUCCESS_TOTAL);
    std::sync::LazyLock::force(&LEAN_BLOCK_BUILDING_FAILURES_TOTAL);
    // Block proposal attestation selection
    std::sync::LazyLock::force(&LEAN_BLOCK_PROPOSAL_ATTESTATION_BUILD_PHASE_SECONDS);
    std::sync::LazyLock::force(&LEAN_BLOCK_PROPOSAL_ATTESTATION_BUILDS_TOTAL);
    std::sync::LazyLock::force(&LEAN_BLOCK_PROPOSAL_CHILD_PAYLOADS_CONSUMED_TOTAL);
    std::sync::LazyLock::force(&LEAN_BLOCK_PROPOSAL_ATTESTATION_DATA_SELECTED);
    std::sync::LazyLock::force(&LEAN_BLOCK_PROPOSAL_AGGREGATES_SELECTED);
    // Block import timing. The label combinations are left to appear as
    // blocks arrive: seeding every phase against every source would publish
    // over fifty series a lean node can never write to, since a third of the
    // phases are beacon-only and a third of the sources are too.
    std::sync::LazyLock::force(&LEAN_BLOCK_IMPORT_PHASE_SECONDS);
    std::sync::LazyLock::force(&LEAN_BLOCK_IMPORT_CASCADE_BLOCKS);
    // Gossip arrival timing
    std::sync::LazyLock::force(&LEAN_GOSSIP_BLOCK_ARRIVAL_DELAY_SECONDS);
    std::sync::LazyLock::force(&LEAN_GOSSIP_ATTESTATION_ARRIVAL_DELAY_SECONDS);
    std::sync::LazyLock::force(&LEAN_GOSSIP_AGGREGATION_ARRIVAL_DELAY_SECONDS);
    std::sync::LazyLock::force(&LEAN_GOSSIP_BLOCK_ARRIVAL_TOTAL);
    std::sync::LazyLock::force(&LEAN_GOSSIP_ATTESTATION_ARRIVAL_TOTAL);
    std::sync::LazyLock::force(&LEAN_GOSSIP_AGGREGATION_ARRIVAL_TOTAL);
    // Seed every reachable position so the series exist at zero from startup,
    // mirroring AGGREGATOR_SKIP_REASONS above. The aggregate counter seeds
    // only the non-negative positions: its anchor never follows the arrival,
    // so `before` is unreachable and must not appear as a zero series.
    for &position in SlotPosition::ALL {
        LEAN_GOSSIP_BLOCK_ARRIVAL_TOTAL.with_label_values(&[position]);
        LEAN_GOSSIP_ATTESTATION_ARRIVAL_TOTAL.with_label_values(&[position]);
    }
    for &position in SlotPosition::NON_NEGATIVE {
        LEAN_GOSSIP_AGGREGATION_ARRIVAL_TOTAL.with_label_values(&[position]);
    }
    // Sync status
    std::sync::LazyLock::force(&LEAN_NODE_SYNC_STATUS);
    // Aggregator skip counter: instantiate every cross-client reason so the
    // full series is visible from startup, including reasons ethlambda
    // never fires.
    std::sync::LazyLock::force(&LEAN_AGGREGATOR_SKIPPED_TOTAL);
    for &reason in AGGREGATOR_SKIP_REASONS {
        LEAN_AGGREGATOR_SKIPPED_TOTAL.with_label_values(&[reason]);
    }
    // Data column sidecars.
    std::sync::LazyLock::force(&LEAN_DATA_COLUMNS_STORED_TOTAL);
    LEAN_BLOCKS_HELD_FOR_COLUMNS.set(0);
    LEAN_ENVELOPES_AWAITING_BLOCK.set(0);
    LEAN_ENVELOPES_AWAITING_COLUMNS.set(0);
    LEAN_BLOCKS_AWAITING_PARENT_PAYLOAD.set(0);
}

// --- Public API ---

pub fn inc_aggregation_early_starts() {
    LEAN_AGGREGATION_EARLY_STARTS_TOTAL.inc();
}

pub fn observe_aggregation_early_start_lead(lead: Duration) {
    LEAN_AGGREGATION_EARLY_START_LEAD_SECONDS.observe(lead.as_secs_f64());
}

pub fn update_head_slot(slot: u64) {
    LEAN_HEAD_SLOT.set(slot.try_into().unwrap());
}

pub fn update_latest_justified_slot(slot: u64) {
    LEAN_LATEST_JUSTIFIED_SLOT.set(slot.try_into().unwrap());
}

pub fn update_latest_finalized_slot(slot: u64) {
    LEAN_LATEST_FINALIZED_SLOT.set(slot.try_into().unwrap());
}

pub fn update_current_slot(slot: u64) {
    LEAN_CURRENT_SLOT.set(slot.try_into().unwrap());
}

pub fn update_validators_count(count: u64) {
    LEAN_VALIDATORS_COUNT.set(count.try_into().unwrap());
}

pub fn update_safe_target_slot(slot: u64) {
    LEAN_SAFE_TARGET_SLOT.set(slot.try_into().unwrap());
}

pub fn set_node_info(name: &str, version: &str) {
    LEAN_NODE_INFO.with_label_values(&[name, version]).set(1);
}

pub fn set_node_start_time() {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    LEAN_NODE_START_TIME_SECONDS.set(timestamp as i64);
}

/// Increment the valid attestations counter by one.
///
/// Counts one per gossip attestation (single or aggregated) that passes all
/// validation checks, symmetric with [`inc_attestations_invalid`]. Matches
/// leanSpec's `lean_attestations_valid_total`, a validation-pipeline counter.
pub fn inc_attestations_valid() {
    LEAN_ATTESTATIONS_VALID_TOTAL.inc();
}

/// Increment the invalid attestations counter.
pub fn inc_attestations_invalid() {
    LEAN_ATTESTATIONS_INVALID_TOTAL.inc();
}

/// Increment the fork choice reorgs counter.
pub fn inc_fork_choice_reorgs() {
    LEAN_FORK_CHOICE_REORGS_TOTAL.inc();
}

/// Start timing fork choice block processing. Records duration when the guard is dropped.
pub fn time_fork_choice_block_processing() -> TimingGuard {
    TimingGuard::new(&LEAN_FORK_CHOICE_BLOCK_PROCESSING_TIME_SECONDS)
}

/// Start timing attestation validation. Records duration when the guard is dropped.
pub fn time_attestation_validation() -> TimingGuard {
    TimingGuard::new(&LEAN_ATTESTATION_VALIDATION_TIME_SECONDS)
}

/// Start timing a beacon fork-choice head computation. Records duration when
/// the guard is dropped, including on the error path: a head computation that
/// fails still spent the time, and the failing one was the expensive one.
pub fn time_beacon_head_compute() -> TimingGuard {
    TimingGuard::new(&LEAN_BEACON_HEAD_COMPUTE_TIME_SECONDS)
}

/// Start timing one beacon Fast Confirmation Rule run. Records when the guard
/// is dropped, including on the error path, like [`time_beacon_head_compute`].
pub fn time_beacon_fast_confirmation() -> TimingGuard {
    TimingGuard::new(&LEAN_BEACON_FAST_CONFIRMATION_TIME_SECONDS)
}

/// Increment the PQ aggregated signatures counter.
pub fn inc_pq_sig_aggregated_signatures() {
    LEAN_PQ_SIG_AGGREGATED_SIGNATURES_TOTAL.inc();
}

/// Increment the attestations in aggregated signatures counter.
pub fn inc_pq_sig_attestations_in_aggregated_signatures(count: u64) {
    LEAN_PQ_SIG_ATTESTATIONS_IN_AGGREGATED_SIGNATURES_TOTAL.inc_by(count);
}

/// Increment the valid aggregated signatures counter.
pub fn inc_pq_sig_aggregated_signatures_valid() {
    LEAN_PQ_SIG_AGGREGATED_SIGNATURES_VALID_TOTAL.inc();
}

/// Increment the invalid aggregated signatures counter.
pub fn inc_pq_sig_aggregated_signatures_invalid() {
    LEAN_PQ_SIG_AGGREGATED_SIGNATURES_INVALID_TOTAL.inc();
}

/// Increment the individual attestation signatures counter.
pub fn inc_pq_sig_attestation_signatures() {
    LEAN_PQ_SIG_ATTESTATION_SIGNATURES_TOTAL.inc();
}

/// Increment the valid individual attestation signatures counter.
pub fn inc_pq_sig_attestation_signatures_valid() {
    LEAN_PQ_SIG_ATTESTATION_SIGNATURES_VALID_TOTAL.inc();
}

/// Increment the invalid individual attestation signatures counter.
pub fn inc_pq_sig_attestation_signatures_invalid() {
    LEAN_PQ_SIG_ATTESTATION_SIGNATURES_INVALID_TOTAL.inc();
}

/// Start timing individual attestation signing. Records duration when the guard is dropped.
pub fn time_pq_sig_attestation_signing() -> TimingGuard {
    TimingGuard::new(&LEAN_PQ_SIG_ATTESTATION_SIGNING_TIME_SECONDS)
}

/// Start timing attestation production. Records duration when the guard is dropped.
pub fn time_attestations_production() -> TimingGuard {
    TimingGuard::new(&LEAN_ATTESTATIONS_PRODUCTION_TIME_SECONDS)
}

/// Start timing individual attestation signature verification. Records duration when the guard is dropped.
pub fn time_pq_sig_attestation_verification() -> TimingGuard {
    TimingGuard::new(&LEAN_PQ_SIG_ATTESTATION_VERIFICATION_TIME_SECONDS)
}

/// Start timing aggregated signature building. Records duration when the guard is dropped.
pub fn time_pq_sig_aggregated_signatures_building() -> TimingGuard {
    TimingGuard::new(&LEAN_PQ_SIG_AGGREGATED_SIGNATURES_BUILDING_TIME_SECONDS)
}

/// Start timing aggregated signature verification. Records duration when the guard is dropped.
pub fn time_pq_sig_aggregated_signatures_verification() -> TimingGuard {
    TimingGuard::new(&LEAN_PQ_SIG_AGGREGATED_SIGNATURES_VERIFICATION_TIME_SECONDS)
}

/// Observe the size of an aggregated signature proof's `proof_data` bytes.
pub fn observe_aggregated_proof_size(bytes: usize) {
    LEAN_AGGREGATED_PROOF_SIZE_BYTES.observe(bytes as f64);
}

/// Observe committee-signature aggregation duration. Measured in the
/// off-thread worker and reported back via an `AggregationDone` message, so a
/// drop-guard that crosses the thread boundary is not appropriate here.
pub fn observe_committee_signatures_aggregation(elapsed: std::time::Duration) {
    LEAN_COMMITTEE_SIGNATURES_AGGREGATION_TIME_SECONDS.observe(elapsed.as_secs_f64());
}

/// One aggregation cycle (interval-2 tick) skipped because this node has no
/// aggregation duty. Bookkeeping label that lets dashboards separate "no
/// duty" from genuine misses.
pub fn inc_aggregator_skipped_not_aggregator() {
    LEAN_AGGREGATOR_SKIPPED_TOTAL
        .with_label_values(&["not_aggregator"])
        .inc();
}

/// Aggregation jobs dropped without being attempted, e.g. because the
/// session deadline cancelled the worker before it reached them.
pub fn inc_aggregator_skipped_other(count: u64) {
    LEAN_AGGREGATOR_SKIPPED_TOTAL
        .with_label_values(&["other"])
        .inc_by(count);
}

/// Observe one candidate's derived subnet window width. Climbs as the proof
/// pool climbs the reduction tree, pinning at the committee count once the
/// best proof reaches half the committees; a candidate pinned there means the
/// window no longer restricts selection.
pub fn observe_aggregation_window_width(width: u64) {
    LEAN_AGGREGATION_WINDOW_WIDTH.observe(width as f64);
}

/// Increment the count of candidates this aggregator sat out because the
/// redundancy-skipping rotation gave their level to another duty subnet.
pub fn inc_aggregation_skipped_redundant() {
    LEAN_AGGREGATION_SKIPPED_REDUNDANT_TOTAL.inc();
}

/// Increment the count of merges recovered by the full-committee-width retry:
/// the windowed selection produced no viable job (a strided proof pool can
/// leave a contiguous window holding a single proof) and the retry did.
/// Recoveries, not attempts, so candidates that no window could have made
/// viable are not counted.
pub fn inc_aggregation_window_fallback() {
    LEAN_AGGREGATION_WINDOW_FALLBACK_TOTAL.inc();
}

/// Update a table byte size gauge.
pub fn update_table_bytes(table_name: &str, bytes: u64) {
    LEAN_TABLE_BYTES
        .with_label_values(&[table_name])
        .set(bytes as i64);
}

/// Update the gossip signatures gauge.
pub fn update_gossip_signatures(count: usize) {
    LEAN_GOSSIP_SIGNATURES.set(count as i64);
}

/// Update the new aggregated payloads gauge.
pub fn update_latest_new_aggregated_payloads(count: usize) {
    LEAN_LATEST_NEW_AGGREGATED_PAYLOADS.set(count as i64);
}

/// Update the known aggregated payloads gauge.
pub fn update_latest_known_aggregated_payloads(count: usize) {
    LEAN_LATEST_KNOWN_AGGREGATED_PAYLOADS.set(count as i64);
}

/// Set the is_aggregator gauge.
pub fn set_is_aggregator(is_aggregator: bool) {
    LEAN_IS_AGGREGATOR.set(i64::from(is_aggregator));
}

/// Set the attestation committee count gauge.
pub fn set_attestation_committee_count(count: u64) {
    LEAN_ATTESTATION_COMMITTEE_COUNT.set(count.try_into().unwrap_or_default());
}

/// Set `lean_attestation_aggregate_coverage_validators{section, subnet}`.
pub fn set_attestation_aggregate_coverage_validators(section: &str, subnet: &str, value: i64) {
    LEAN_ATTESTATION_AGGREGATE_COVERAGE_VALIDATORS
        .with_label_values(&[section, subnet])
        .set(value);
}

/// Set `lean_attestation_aggregate_coverage_subnets{section}`.
pub fn set_attestation_aggregate_coverage_subnets(section: &str, value: i64) {
    LEAN_ATTESTATION_AGGREGATE_COVERAGE_SUBNETS
        .with_label_values(&[section])
        .set(value);
}

/// Set `lean_attestation_aggregate_coverage_diff_validators{direction}`.
pub fn set_attestation_aggregate_coverage_diff_validators(direction: &str, value: i64) {
    LEAN_ATTESTATION_AGGREGATE_COVERAGE_DIFF_VALIDATORS
        .with_label_values(&[direction])
        .set(value);
}

/// Observe the depth of a fork choice reorg.
pub fn observe_fork_choice_reorg_depth(depth: u64) {
    LEAN_FORK_CHOICE_REORG_DEPTH.observe(depth as f64);
}

/// Observe the duration between consecutive tick intervals in seconds.
pub fn observe_tick_interval_duration(duration: Duration) {
    LEAN_TICK_INTERVAL_DURATION_SECONDS.observe(duration.as_secs_f64());
}

/// Observe the number of aggregated payloads in a built block.
pub fn observe_block_aggregated_payloads(count: usize) {
    LEAN_BLOCK_AGGREGATED_PAYLOADS.observe(count as f64);
}

/// Start timing payload aggregation during block building. Records duration when the guard is dropped.
pub fn time_block_building_payload_aggregation() -> TimingGuard {
    TimingGuard::new(&LEAN_BLOCK_BUILDING_PAYLOAD_AGGREGATION_TIME_SECONDS)
}

/// Start timing block building. Records duration when the guard is dropped.
pub fn time_block_building() -> TimingGuard {
    TimingGuard::new(&LEAN_BLOCK_BUILDING_TIME_SECONDS)
}

/// Increment the successful block builds counter.
pub fn inc_block_building_success() {
    LEAN_BLOCK_BUILDING_SUCCESS_TOTAL.inc();
}

/// Increment the failed block builds counter.
pub fn inc_block_building_failures() {
    LEAN_BLOCK_BUILDING_FAILURES_TOTAL.inc();
}

/// Observe the duration of a block-proposal phase. `phase` must be one of
/// [`BLOCK_PROPOSAL_ATTESTATION_BUILD_PHASES`] or [`BLOCK_PROPOSAL_SEAL_PHASES`].
pub fn observe_block_proposal_phase(phase: &str, elapsed: Duration) {
    LEAN_BLOCK_PROPOSAL_ATTESTATION_BUILD_PHASE_SECONDS
        .with_label_values(&[phase])
        .observe(elapsed.as_secs_f64());
}

/// Observe one section of a block's import or of the arrival that carried it.
///
/// `phase` must be one of [`BLOCK_IMPORT_PHASES`], [`BLOCK_ARRIVAL_PHASES`] or
/// [`BLOCK_IMPORT_TOTAL_PHASE`]. `source` is `gossip` or `sync`; a block this
/// node built itself is not observed at all, since it crossed no wire and its
/// arrival sections would be zeroes that drag every percentile down.
pub fn observe_block_import_phase(phase: &str, source: &str, elapsed: Duration) {
    LEAN_BLOCK_IMPORT_PHASE_SECONDS
        .with_label_values(&[phase, source])
        .observe(elapsed.as_secs_f64());
}

/// Observe how many blocks one arrival put through the import path.
pub fn observe_block_import_cascade_blocks(blocks: usize) {
    LEAN_BLOCK_IMPORT_CASCADE_BLOCKS.observe(blocks as f64);
}

/// Increment the completed block-proposal attestation selection runs counter.
pub fn inc_block_proposal_attestation_builds() {
    LEAN_BLOCK_PROPOSAL_ATTESTATION_BUILDS_TOTAL.inc();
}

/// Increment the greedily-selected child payloads counter (before compaction).
pub fn inc_block_proposal_child_payloads_consumed(count: u64) {
    LEAN_BLOCK_PROPOSAL_CHILD_PAYLOADS_CONSUMED_TOTAL.inc_by(count);
}

/// Observe the number of distinct `AttestationData` entries in the proposal block body.
pub fn observe_block_proposal_attestation_data_selected(count: usize) {
    LEAN_BLOCK_PROPOSAL_ATTESTATION_DATA_SELECTED.observe(count as f64);
}

/// Observe the number of aggregated signature proofs in the proposal result after compaction.
pub fn observe_block_proposal_aggregates_selected(count: usize) {
    LEAN_BLOCK_PROPOSAL_AGGREGATES_SELECTED.observe(count as f64);
}

/// Set the node sync status. Sets the given status label to 1 and all others to 0.
pub fn set_node_sync_status(status: SyncStatus) {
    let active = status.as_str();
    for label in SyncStatus::ALL {
        LEAN_NODE_SYNC_STATUS
            .with_label_values(&[label])
            .set(i64::from(*label == active));
    }
}

/// Increment the sidecars written to the store.
pub fn inc_data_columns_stored(count: u64) {
    LEAN_DATA_COLUMNS_STORED_TOTAL.inc_by(count);
}

/// Mirror `blocks_awaiting_columns.len()`: called on both insertion and
/// removal so the gauge is always exact rather than incremented and
/// decremented independently of the map it reports on.
pub fn set_blocks_held_for_columns(count: u64) {
    LEAN_BLOCKS_HELD_FOR_COLUMNS.set(count as i64);
}

/// A beacon block refused before it waited for its parent or its custody
/// columns. `reason` is a `PrecheckError` label and `wait` one of `parent`,
/// `columns`: both are fixed sets, so a block's contents add no label value.
pub fn inc_beacon_blocks_refused_before_waiting(reason: &'static str, wait: &'static str) {
    LEAN_BEACON_BLOCKS_REFUSED_BEFORE_WAITING_TOTAL
        .with_label_values(&[reason, wait])
        .inc();
}

/// A beacon block refused before its state transition ran (see
/// `BlockChainServer::refuse_before_transition`). `reason` is a
/// `PrecheckError` label, `children_not_after_it`, `parent_state_missing` or
/// `parent_state_read_failed`: a fixed set, so a block's contents add no
/// label value.
pub fn inc_beacon_blocks_refused_before_transition(reason: &'static str) {
    LEAN_BEACON_BLOCKS_REFUSED_BEFORE_TRANSITION_TOTAL
        .with_label_values(&[reason])
        .inc();
}

/// Execution payload envelopes held until their block is imported.
///
/// Nobody has vouched for these (the block that would judge them is not here
/// yet), so a value that stays up means envelopes are arriving for blocks this
/// node never gets.
pub fn set_envelopes_awaiting_block(count: u64) {
    LEAN_ENVELOPES_AWAITING_BLOCK.set(count as i64);
}

/// Execution payload envelopes held until every sampled column is stored.
pub fn set_envelopes_awaiting_columns(count: u64) {
    LEAN_ENVELOPES_AWAITING_COLUMNS.set(count as i64);
}

/// Blocks held until their FULL parent's execution payload is verified.
pub fn set_blocks_awaiting_parent_payload(count: u64) {
    LEAN_BLOCKS_AWAITING_PARENT_PAYLOAD.set(count as i64);
}

/// Sidecars currently parked against a parent root with no post-state.
///
/// Reads as the queue depth of the recovery path the availability gate depends
/// on: a follower keeping up sits at zero, a brief non-zero is a late parent,
/// and a value that climbs and does not come back down means parents are not
/// arriving at all.
///
/// Nothing caps the queue, so this is also the only warning that a peer is
/// parking sidecars under parents it never intends to supply: each one holds a
/// `Table::PendingDataColumns` row until finality passes its slot. Worth an
/// alert at a level an honest late parent never reaches.
pub fn set_sidecars_awaiting_parent(count: u64) {
    LEAN_SIDECARS_AWAITING_PARENT.set(count as i64);
}

/// Blocks not imported because no execution client verdict was obtained.
///
/// A non-zero rate here means the follower is dropping blocks it cannot ask
/// about, and its head will park behind the first one. Nothing re-drives a
/// given-up call, so this is the metric that says the follower has stopped
/// following rather than merely slowed down.
pub fn inc_engine_no_verdict() {
    static LEAN_ENGINE_NO_VERDICT_TOTAL: std::sync::LazyLock<IntCounter> =
        std::sync::LazyLock::new(|| {
            register_int_counter!(
                "lean_engine_no_verdict_total",
                "Blocks not imported because the execution client gave no verdict"
            )
            .unwrap()
        });
    LEAN_ENGINE_NO_VERDICT_TOTAL.inc();
}

/// Speculative state transitions, by what became of them.
///
/// With an execution client, the chain actor runs a block's state transition
/// while the `engine_newPayload` round trip is in flight, for a block that has
/// its parent's post-state and passes the checks `on_block` makes before its
/// own transition (see `fork_choice::speculate_transition`). A block asked
/// about without one is not counted here. `outcome` is `used` (handed to
/// `fork_choice::on_block` with a verdict that lets it stand in for the
/// transition), `discarded_invalidated`
/// (the verdict was `INVALIDATED`, so `on_block` runs its own), `discarded_held`
/// (no verdict, or a non-candidate `SYNCING`/`ACCEPTED`, so the block is not
/// imported) or `discarded_mismatch` (computed for another root or parent;
/// not expected from the actor). A high `discarded_*` share means the overlap
/// is buying nothing.
pub fn inc_engine_speculation(outcome: &str) {
    static LEAN_ENGINE_SPECULATION_TOTAL: std::sync::LazyLock<IntCounterVec> =
        std::sync::LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_engine_speculation_total",
                "Speculative state transitions run during the engine round trip, by outcome",
                &["outcome"]
            )
            .unwrap()
        });
    LEAN_ENGINE_SPECULATION_TOTAL
        .with_label_values(&[outcome])
        .inc();
}

/// How long the execution client took to answer `engine_newPayload*` for a
/// payload, from sending the request to its answer, retry ladder included:
/// a pre-gloas block's payload, and from gloas on the payload an envelope
/// reveals.
///
/// For a pre-gloas block the import computes the state transition meanwhile,
/// so this is not what the import waited: that is
/// `lean_block_import_phase_seconds`'s `el_wait` phase, only the request's
/// construction whenever the answer was in before the transition finished.
/// This is the execution
/// client's own processing time. `outcome` is `valid`, `optimistic`,
/// `invalidated` or `no_verdict`. A `no_verdict` sample is either the whole
/// retry ladder, when no answer came, or a single attempt, when the execution
/// client answered with a JSON-RPC error, which is not retried.
pub fn observe_engine_new_payload(outcome: &str, duration: Duration) {
    static LEAN_ENGINE_NEW_PAYLOAD_SECONDS: std::sync::LazyLock<HistogramVec> =
        std::sync::LazyLock::new(|| {
            register_histogram_vec!(
                "lean_engine_new_payload_seconds",
                "Time the execution client took to answer engine_newPayload for a block's \
                 or an envelope's payload, retries included",
                &["outcome"],
                // Up to the retry ladder's worst case: three attempts at the
                // per-attempt timeout plus the backoff between them.
                vec![
                    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0,
                    8.0, 12.0, 16.0, 32.0,
                ]
            )
            .unwrap()
        });
    LEAN_ENGINE_NEW_PAYLOAD_SECONDS
        .with_label_values(&[outcome])
        .observe(duration.as_secs_f64());
}

/// Blocks not imported because the execution client has not validated them and
/// they do not qualify for an optimistic import.
///
/// Distinct from [`inc_engine_no_verdict`]: there the execution client never
/// answered, here it answered `SYNCING` or `ACCEPTED` for a block that
/// `is_optimistic_candidate_block` refuses. A sustained rate means the
/// execution client is behind and the blocks reaching this node are too recent
/// to import on age alone.
pub fn inc_engine_not_optimistic_candidate() {
    static LEAN_ENGINE_NOT_OPTIMISTIC_CANDIDATE_TOTAL: std::sync::LazyLock<IntCounter> =
        std::sync::LazyLock::new(|| {
            register_int_counter!(
                "lean_engine_not_optimistic_candidate_total",
                "Blocks not imported because they are not optimistic candidates"
            )
            .unwrap()
        });
    LEAN_ENGINE_NOT_OPTIMISTIC_CANDIDATE_TOTAL.inc();
}

// ---------------------------------------------------------------------------
// Beacon aggregate gossip
// ---------------------------------------------------------------------------
//
// Deferring the per-aggregate amortizations (one `block_index()` scan and one
// `EpochCommittees` build per aggregate, rather than one per batch) is only
// safe while their cost is visible. These are what make it visible: without
// them the symptom is an unexplained head lag, which is exactly the situation
// the block-import timing report was added to answer for blocks.

/// Buckets for one aggregate's journey, in seconds.
///
/// Reaching the top of this range means a single aggregate costs more than a
/// mainnet slot's worth of the actor's time at this arrival rate, which is the
/// threshold the deferred amortization exists for.
fn beacon_aggregate_duration_buckets() -> Vec<f64> {
    vec![
        0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
    ]
}

/// How long the chain actor spent on one aggregate, from the moment it was
/// taken off the mailbox to the moment fork choice had it.
///
/// Covers `apply_verified_aggregate` end to end. `ethlambda-p2p`'s gossip
/// validation already resolved the committees and all three signatures before
/// handing the aggregate over, so what this measures now is just
/// `validate_on_attestation_indexed` and recording the vote against an
/// already-built `block_index()`; a slow observation here points at the store
/// itself, not at cryptography. Observed for aggregates that were actually
/// processed, applied or not; one dropped by the applied-bits gate never
/// reaches this.
pub fn observe_beacon_aggregate_processing(duration: Duration) {
    static LEAN_BEACON_AGGREGATE_PROCESSING_SECONDS: std::sync::LazyLock<Histogram> =
        std::sync::LazyLock::new(|| {
            register_histogram!(
                "lean_beacon_aggregate_processing_seconds",
                "Time the chain actor spent applying one gossip aggregate to fork choice",
                beacon_aggregate_duration_buckets()
            )
            .unwrap()
        });
    LEAN_BEACON_AGGREGATE_PROCESSING_SECONDS.observe(duration.as_secs_f64());
}

/// How long an aggregate waited between the p2p actor handing it over and the
/// chain actor picking it up.
///
/// The mailbox hop, and the failure mode this whole path introduces: roughly a
/// thousand aggregates a slot queueing behind block imports arrive too late to
/// move the head while every per-aggregate timing still looks healthy. Invisible
/// from inside the chain actor, which is why the instant rides on the message.
pub fn observe_beacon_aggregate_mailbox_wait(duration: Duration) {
    static LEAN_BEACON_AGGREGATE_MAILBOX_WAIT_SECONDS: std::sync::LazyLock<Histogram> =
        std::sync::LazyLock::new(|| {
            register_histogram!(
                "lean_beacon_aggregate_mailbox_wait_seconds",
                "Time a gossip aggregate spent in the chain actor's mailbox",
                beacon_aggregate_duration_buckets()
            )
            .unwrap()
        });
    LEAN_BEACON_AGGREGATE_MAILBOX_WAIT_SECONDS.observe(duration.as_secs_f64());
}

/// Count one aggregate's outcome.
///
/// `applied` is the one that moved a vote. Everything else names why it did
/// not: `known_subset` is the applied-bits gate, `queue_full` is the deferral
/// queue's cap, and `invalid` is `apply_verified_aggregate` refusing a
/// gossip-accepted aggregate, most often because its target has since been
/// superseded by finality or its own slot has not passed yet.
pub fn inc_beacon_aggregate_outcome(outcome: &str) {
    static LEAN_BEACON_AGGREGATE_TOTAL: std::sync::LazyLock<IntCounterVec> =
        std::sync::LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_beacon_aggregate_total",
                "Gossip aggregates by outcome",
                &["outcome"]
            )
            .unwrap()
        });
    LEAN_BEACON_AGGREGATE_TOTAL
        .with_label_values(&[outcome])
        .inc();
}

/// Count PQ single votes fork choice was handed, `applied` or `invalid`: the
/// second is `apply_verified_aggregate` refusing gossip-accepted votes, most
/// often because finality passed their target while they waited.
pub fn inc_beacon_pq_votes(applied: bool, votes: u64) {
    static LEAN_BEACON_PQ_VOTES_TOTAL: std::sync::LazyLock<IntCounterVec> =
        std::sync::LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_beacon_pq_votes_total",
                "PQ single attestations handed to fork choice, by outcome",
                &["outcome"]
            )
            .unwrap()
        });
    let outcome = if applied { "applied" } else { "invalid" };
    LEAN_BEACON_PQ_VOTES_TOTAL
        .with_label_values(&[outcome])
        .inc_by(votes);
}

/// How many aggregates are held waiting for their own slot to pass.
///
/// A steady value near the queue's cap means aggregates are arriving faster
/// than the once-per-slot drain clears them, which is the backlog the cap
/// turns into a drop rather than into unbounded memory.
pub fn update_beacon_aggregates_deferred(count: usize) {
    static LEAN_BEACON_AGGREGATES_DEFERRED: std::sync::LazyLock<IntGauge> =
        std::sync::LazyLock::new(|| {
            register_int_gauge!(
                "lean_beacon_aggregates_deferred",
                "Gossip aggregates held until their own slot has passed"
            )
            .unwrap()
        });
    LEAN_BEACON_AGGREGATES_DEFERRED.set(count as i64);
}

/// How long one aggregate took from coming off the wire to being applied to
/// fork choice.
///
/// Observed only for aggregates applied on arrival, never for ones released
/// from the deferral queue: those wait a deliberate slot for their own slot to
/// pass, and folding that hold in would report the design as latency. The
/// held path's own health is [`update_beacon_aggregates_deferred`].
pub fn observe_beacon_aggregate_end_to_end(duration: Duration) {
    static LEAN_BEACON_AGGREGATE_END_TO_END_SECONDS: std::sync::LazyLock<Histogram> =
        std::sync::LazyLock::new(|| {
            register_histogram!(
                "lean_beacon_aggregate_end_to_end_seconds",
                "Time from a gossip aggregate arriving on the wire to it reaching fork choice",
                beacon_aggregate_duration_buckets()
            )
            .unwrap()
        });
    LEAN_BEACON_AGGREGATE_END_TO_END_SECONDS.observe(duration.as_secs_f64());
}

/// Count one `engine_getBlobsV2` attempt for a held fulu block, by what came
/// back: `hit` (every blob), `miss` (the execution client answered `null`, so
/// at least one blob is not in its pool) or `error` (transport, timeout or a
/// malformed answer).
pub fn inc_engine_get_blobs(outcome: &str) {
    static LEAN_ENGINE_GET_BLOBS_TOTAL: std::sync::LazyLock<IntCounterVec> =
        std::sync::LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_engine_get_blobs_total",
                "engine_getBlobsV2 attempts for held blocks by outcome (hit, miss, error)",
                &["outcome"]
            )
            .unwrap()
        });
    LEAN_ENGINE_GET_BLOBS_TOTAL
        .with_label_values(&[outcome])
        .inc();
}

/// Held blocks not asked about because the execution-client ask budget was
/// spent (`beacon_blobs::AskBudget`): `slot_budget` (the block's slot already
/// had its share of asks) or `in_flight` (too many asks running).
pub fn inc_engine_get_blobs_skipped(reason: &str) {
    static LEAN_ENGINE_GET_BLOBS_SKIPPED_TOTAL: std::sync::LazyLock<IntCounterVec> =
        std::sync::LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_engine_get_blobs_skipped_total",
                "Held blocks not asked about because the engine_getBlobsV2 ask budget was spent",
                &["reason"]
            )
            .unwrap()
        });
    LEAN_ENGINE_GET_BLOBS_SKIPPED_TOTAL
        .with_label_values(&[reason])
        .inc();
}

/// How long one `engine_getBlobsV2` round trip took, whatever its outcome.
///
/// The buckets stop at the call's own timeout, so a mass in the last bucket
/// means the execution client is not answering inside the window the
/// specification gives it.
pub fn observe_engine_get_blobs_duration(duration: Duration) {
    static LEAN_ENGINE_GET_BLOBS_DURATION_SECONDS: std::sync::LazyLock<Histogram> =
        std::sync::LazyLock::new(|| {
            register_histogram!(
                "lean_engine_get_blobs_duration_seconds",
                "Time for one engine_getBlobsV2 round trip",
                vec![0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0]
            )
            .unwrap()
        });
    LEAN_ENGINE_GET_BLOBS_DURATION_SECONDS.observe(duration.as_secs_f64());
}

/// How long turning an execution client's blobs into custody column sidecars
/// took: the cell computation plus the sidecar build, off the actor thread.
pub fn observe_engine_blobs_to_columns(duration: Duration) {
    static LEAN_ENGINE_BLOBS_TO_COLUMNS_SECONDS: std::sync::LazyLock<Histogram> =
        std::sync::LazyLock::new(|| {
            register_histogram!(
                "lean_engine_blobs_to_columns_seconds",
                "Time to build custody data column sidecars from execution-client blobs",
                vec![0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0]
            )
            .unwrap()
        });
    LEAN_ENGINE_BLOBS_TO_COLUMNS_SECONDS.observe(duration.as_secs_f64());
}

/// One column built from the execution client's blobs that the chain checks
/// refused, so it was neither published nor stored. `reason` is the refusing
/// rule's label (`kzg`, `wrong_proposer`, `inclusion_proof`, ...); a column
/// stored meanwhile by another route is not counted.
pub fn inc_engine_blob_columns_refused(reason: &str) {
    static LEAN_ENGINE_BLOB_COLUMNS_REFUSED_TOTAL: std::sync::LazyLock<IntCounterVec> =
        std::sync::LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_engine_blob_columns_refused_total",
                "Data columns built from execution-client blobs that the chain checks refused, by reason",
                &["reason"]
            )
            .unwrap()
        });
    LEAN_ENGINE_BLOB_COLUMNS_REFUSED_TOTAL
        .with_label_values(&[reason])
        .inc();
}

/// One column rebuilt by reconstruction that the chain checks refused, so it
/// was neither published nor stored: the reconstruction counterpart of
/// [`inc_engine_blob_columns_refused`], with the same `reason` labels.
pub fn inc_reconstructed_columns_refused(reason: &str) {
    static LEAN_RECONSTRUCTED_COLUMNS_REFUSED_TOTAL: std::sync::LazyLock<IntCounterVec> =
        std::sync::LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_reconstructed_columns_refused_total",
                "Data columns rebuilt by reconstruction that the chain checks refused, by reason",
                &["reason"]
            )
            .unwrap()
        });
    LEAN_RECONSTRUCTED_COLUMNS_REFUSED_TOTAL
        .with_label_values(&[reason])
        .inc();
}

/// One step of a supernode's data column reconstruction for one block, by
/// `outcome`: `scheduled`, `complete` (every column had arrived by the time it
/// ran, so nothing was rebuilt), `reconstructed`, `refused` (nothing rebuilt
/// passed the chain checks, or all of it had arrived meanwhile), `failed`
/// (the stored columns did not recover), `finalized` (finality passed the
/// block before it ran), `untracked` (the record of tried blocks was full, so
/// it was not scheduled), `busy` (the queue of jobs was full, so it was not
/// scheduled yet), or, for a try that may be repeated, `read_failed` (the
/// stored columns could not be read), `task_failed` (the blocking task
/// failed), `check_failed` (nothing rebuilt passed the chain checks, and a
/// read inside them failed for some column) or `lost` (the rebuilt columns
/// could not be handed over). A `reconstructed` run in which a read inside
/// the chain checks failed for some column is repeated too.
pub fn inc_data_column_reconstructions(outcome: &str) {
    static LEAN_DATA_COLUMN_RECONSTRUCTIONS_TOTAL: std::sync::LazyLock<IntCounterVec> =
        std::sync::LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_data_column_reconstructions_total",
                "Supernode data column reconstructions per block, by outcome",
                &["outcome"]
            )
            .unwrap()
        });
    LEAN_DATA_COLUMN_RECONSTRUCTIONS_TOTAL
        .with_label_values(&[outcome])
        .inc();
}

/// The columns a reconstruction rebuilt and handed over, after the chain
/// checks.
pub fn inc_data_columns_reconstructed(count: u64) {
    static LEAN_DATA_COLUMNS_RECONSTRUCTED_TOTAL: std::sync::LazyLock<IntCounter> =
        std::sync::LazyLock::new(|| {
            register_int_counter!(
                "lean_data_columns_reconstructed_total",
                "Data column sidecars rebuilt by reconstruction and handed over"
            )
            .unwrap()
        });
    LEAN_DATA_COLUMNS_RECONSTRUCTED_TOTAL.inc_by(count);
}

/// Time to read a block's stored columns, rebuild the missing ones and check
/// them, on the blocking pool.
pub fn observe_data_column_reconstruction(duration: Duration) {
    static LEAN_DATA_COLUMN_RECONSTRUCTION_SECONDS: std::sync::LazyLock<Histogram> =
        std::sync::LazyLock::new(|| {
            register_histogram!(
                "lean_data_column_reconstruction_seconds",
                "Time to rebuild and check a block's missing data columns",
                vec![0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0]
            )
            .unwrap()
        });
    LEAN_DATA_COLUMN_RECONSTRUCTION_SECONDS.observe(duration.as_secs_f64());
}
