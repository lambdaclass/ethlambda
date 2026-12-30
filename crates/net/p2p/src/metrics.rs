//! Prometheus metrics for the P2P network layer.

use std::collections::HashMap;
use std::sync::LazyLock;

use ethlambda_metrics::*;
use libp2p::PeerId;

static LEAN_CONNECTED_PEERS: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    register_int_gauge_vec!(
        "lean_connected_peers",
        "Number of connected peers",
        &["client"]
    )
    .unwrap()
});

static LEAN_GOSSIP_MESH_PEERS: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    register_int_gauge_vec!(
        "lean_gossip_mesh_peers",
        "Number of peers in the gossipsub mesh",
        &["client"]
    )
    .unwrap()
});

static LEAN_PEER_CONNECTION_EVENTS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_peer_connection_events_total",
        "Total number of peer connection events",
        &["direction", "result"]
    )
    .unwrap()
});

static LEAN_PEER_DISCONNECTION_EVENTS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_peer_disconnection_events_total",
        "Total number of peer disconnection events",
        &["direction", "reason"]
    )
    .unwrap()
});

// --- Gossip Message Size Histograms ---
//
// `compression` label values:
// - `"raw"`: size of SSZ-encoded payload before snappy compression
// - `"snappy"`: size of the on-wire snappy-compressed payload

static LEAN_GOSSIP_BLOCK_SIZE_BYTES: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "lean_gossip_block_size_bytes",
        "Bytes size of a gossip block message",
        &["compression"],
        vec![
            10_000.0,
            50_000.0,
            100_000.0,
            250_000.0,
            500_000.0,
            1_000_000.0,
            2_000_000.0,
            5_000_000.0
        ]
    )
    .unwrap()
});

static LEAN_GOSSIP_ATTESTATION_SIZE_BYTES: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "lean_gossip_attestation_size_bytes",
        "Bytes size of a gossip attestation message",
        &["compression"],
        vec![512.0, 1024.0, 2048.0, 4096.0, 8192.0, 16384.0]
    )
    .unwrap()
});

static LEAN_GOSSIP_AGGREGATION_SIZE_BYTES: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "lean_gossip_aggregation_size_bytes",
        "Bytes size of a gossip aggregated attestation message",
        &["compression"],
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

/// Observe the size of a gossip block message, recording both the raw SSZ
/// size and the snappy-compressed on-wire size.
pub fn observe_gossip_block_size(raw: usize, snappy: usize) {
    LEAN_GOSSIP_BLOCK_SIZE_BYTES
        .with_label_values(&["raw"])
        .observe(raw as f64);
    LEAN_GOSSIP_BLOCK_SIZE_BYTES
        .with_label_values(&["snappy"])
        .observe(snappy as f64);
}

/// Observe the size of a gossip attestation message, recording both the raw
/// SSZ size and the snappy-compressed on-wire size.
pub fn observe_gossip_attestation_size(raw: usize, snappy: usize) {
    LEAN_GOSSIP_ATTESTATION_SIZE_BYTES
        .with_label_values(&["raw"])
        .observe(raw as f64);
    LEAN_GOSSIP_ATTESTATION_SIZE_BYTES
        .with_label_values(&["snappy"])
        .observe(snappy as f64);
}

/// Observe the size of a gossip aggregated attestation message, recording both
/// the raw SSZ size and the snappy-compressed on-wire size.
pub fn observe_gossip_aggregation_size(raw: usize, snappy: usize) {
    LEAN_GOSSIP_AGGREGATION_SIZE_BYTES
        .with_label_values(&["raw"])
        .observe(raw as f64);
    LEAN_GOSSIP_AGGREGATION_SIZE_BYTES
        .with_label_values(&["snappy"])
        .observe(snappy as f64);
}

// --- Req/Resp Message Size Histograms ---
//
// `protocol` label: `"status"` or `"blocks_by_root"`.
// `compression` label: `"raw"` (SSZ) or `"snappy"` (on-wire, varint-prefixed
// snappy frame bytes only — the response-code byte is not included).

static LEAN_REQRESP_REQUEST_SIZE_BYTES: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "lean_reqresp_request_size_bytes",
        "Bytes size of a req/resp request",
        &["protocol", "compression"],
        vec![64.0, 128.0, 256.0, 512.0, 1024.0, 4096.0, 16384.0, 65536.0]
    )
    .unwrap()
});

static LEAN_REQRESP_RESPONSE_CHUNK_SIZE_BYTES: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "lean_reqresp_response_chunk_size_bytes",
        "Bytes size of a single req/resp response chunk",
        &["protocol", "compression"],
        vec![
            128.0,
            1024.0,
            10_000.0,
            100_000.0,
            500_000.0,
            1_000_000.0,
            5_000_000.0,
            10_000_000.0
        ]
    )
    .unwrap()
});

/// How many response chunks of `protocol` (its
/// [`crate::beacon::protocols::label`]) this process has read or written.
#[cfg(test)]
pub(crate) fn reqresp_response_chunks(protocol: &str) -> u64 {
    LEAN_REQRESP_RESPONSE_CHUNK_SIZE_BYTES
        .with_label_values(&[protocol, "raw"])
        .get_sample_count()
}

/// Observe the size of a req/resp request, recording both the raw SSZ size
/// and the snappy-compressed on-wire size.
pub fn observe_reqresp_request_size(protocol: &str, raw: usize, snappy: usize) {
    LEAN_REQRESP_REQUEST_SIZE_BYTES
        .with_label_values(&[protocol, "raw"])
        .observe(raw as f64);
    LEAN_REQRESP_REQUEST_SIZE_BYTES
        .with_label_values(&[protocol, "snappy"])
        .observe(snappy as f64);
}

/// Observe the size of a single req/resp response chunk, recording both the
/// raw SSZ size and the snappy-compressed on-wire size.
pub fn observe_reqresp_response_chunk_size(protocol: &str, raw: usize, snappy: usize) {
    LEAN_REQRESP_RESPONSE_CHUNK_SIZE_BYTES
        .with_label_values(&[protocol, "raw"])
        .observe(raw as f64);
    LEAN_REQRESP_RESPONSE_CHUNK_SIZE_BYTES
        .with_label_values(&[protocol, "snappy"])
        .observe(snappy as f64);
}

/// Set the attestation committee subnet gauge.
pub fn set_attestation_committee_subnet(subnet_id: u64) {
    static LEAN_ATTESTATION_COMMITTEE_SUBNET: LazyLock<IntGauge> = LazyLock::new(|| {
        register_int_gauge!(
            "lean_attestation_committee_subnet",
            "Node's attestation committee subnet"
        )
        .unwrap()
    });
    LEAN_ATTESTATION_COMMITTEE_SUBNET.set(subnet_id.try_into().unwrap_or_default());
}

/// Notify that a peer connection event occurred.
///
/// If `result` is "success", the connected peer count is incremented.
/// The connection event counter is always incremented.
pub fn notify_peer_connected(node_name: &str, direction: &str, result: &str) {
    LEAN_PEER_CONNECTION_EVENTS_TOTAL
        .with_label_values(&[direction, result])
        .inc();

    if result == "success" {
        LEAN_CONNECTED_PEERS.with_label_values(&[node_name]).inc();
    }
}

/// Count an established connection against the transport that carried it.
///
/// A separate metric rather than a third label on
/// `lean_peer_connection_events_total`: that one is leanMetrics-specified down
/// to its `direction`/`result` label set, so widening it would put ethlambda
/// off-spec. This is the production-visible answer to "did the TCP fallback
/// actually carry anything", which the `transport` trace field alone cannot give
/// at default verbosity.
///
/// Counts connections, not peers: a peer holding both a QUIC and a TCP
/// connection is counted once per connection, so the total can exceed the
/// `result="success"` count next door, which fires only on a peer's first.
pub fn inc_peer_connection_transport(direction: &str, transport: &str) {
    static LEAN_PEER_CONNECTIONS_BY_TRANSPORT: LazyLock<IntCounterVec> = LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_peer_connections_by_transport_total",
            "Established peer connections by the transport that carried them",
            &["direction", "transport"]
        )
        .unwrap()
    });
    LEAN_PEER_CONNECTIONS_BY_TRANSPORT
        .with_label_values(&[direction, transport])
        .inc();
}

/// Notify that a peer disconnected.
///
/// Decrements the connected peer count and increments the disconnection event counter.
pub fn notify_peer_disconnected(node_name: &str, direction: &str, reason: &str) {
    LEAN_PEER_DISCONNECTION_EVENTS_TOTAL
        .with_label_values(&[direction, reason])
        .inc();

    LEAN_CONNECTED_PEERS.with_label_values(&[node_name]).dec();
}

/// Count a closed connection against what actually ended it.
///
/// A separate metric rather than more values on
/// `lean_peer_disconnection_events_total`'s `reason`, for the same reason
/// [`inc_peer_connection_transport`] is separate: that one is leanMetrics-
/// specified down to its label values, so adding to them would put ethlambda
/// off-spec.
///
/// The specified set is `timeout`/`remote_close`/`local_close`/`error`, and on
/// a mainnet follower nine in ten closes land in `error`, which says only that
/// libp2p handed back a cause. This splits that bucket: see
/// [`crate::disconnect_cause`] for the values and what each one means.
pub fn inc_peer_disconnect_cause(direction: &str, cause: &str) {
    static LEAN_PEER_DISCONNECT_CAUSE: LazyLock<IntCounterVec> = LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_peer_disconnect_cause_total",
            "Closed peer connections by the cause libp2p reported for the close",
            &["direction", "cause"]
        )
        .unwrap()
    });
    LEAN_PEER_DISCONNECT_CAUSE
        .with_label_values(&[direction, cause])
        .inc();
}

/// Count a `goodbye/1` received, against the reason the peer gave.
///
/// The only place a peer states *why* it is leaving. Everything else about a
/// disconnect is inferred from how the socket ended, and the two readings that
/// matter most are indistinguishable there: a peer that is merely full closes
/// exactly like one that has scored us badly or banned us.
///
/// Only what peers sent: the one this node sends, to a peer on another network,
/// is counted by [`inc_beacon_status_digest_mismatch`].
///
/// See [`crate::beacon::messages::Goodbye::reason_label`] for the values, which
/// are bounded there because the wire code is not.
pub fn inc_peer_goodbye(reason: &str) {
    static LEAN_PEER_GOODBYE: LazyLock<IntCounterVec> = LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_peer_goodbye_total",
            "Goodbye messages received, by the reason code the peer sent",
            &["reason"]
        )
        .unwrap()
    });
    LEAN_PEER_GOODBYE.with_label_values(&[reason]).inc();
}

/// Count a dial this node's own limits refused before it started, by what it
/// was for and which limit it was.
///
/// Both labels are closed sets: see `DialClass` and
/// [`crate::swarm_adapter::DialDenial`].
pub(crate) fn inc_dials_denied(class: &str, cause: &str) {
    static LEAN_DIALS_DENIED: LazyLock<IntCounterVec> = LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_dials_denied_total",
            "Dials refused by this node's own limits, by dial class and the limit that refused",
            &["class", "cause"]
        )
        .unwrap()
    });
    LEAN_DIALS_DENIED.with_label_values(&[class, cause]).inc();
}

/// Count a discovered peer dropped after its dials kept being refused.
/// Discovery offers it again on its next cycle.
pub(crate) fn inc_denied_candidates_dropped() {
    static LEAN_DENIED_CANDIDATES_DROPPED: LazyLock<IntCounter> = LazyLock::new(|| {
        register_int_counter!(
            "lean_denied_candidates_dropped_total",
            "Discovered peers given up on after this node's own limits kept refusing the dial"
        )
        .unwrap()
    });
    LEAN_DENIED_CANDIDATES_DROPPED.inc();
}

/// Count a peer this node began disconnecting for what it failed to say:
/// `no_status`, `unresponsive` or `other_network`. Once per close, however
/// often its disconnect is repeated and whichever way it ends.
pub(crate) fn inc_peers_closed(reason: &str) {
    static LEAN_PEERS_CLOSED: LazyLock<IntCounterVec> = LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_peers_closed_total",
            "Peers disconnected for giving no Status, answering nothing, or being on another network",
            &["reason"]
        )
        .unwrap()
    });
    LEAN_PEERS_CLOSED.with_label_values(&[reason]).inc();
}

/// Count a column of one peer's put behind its other custodians, after it
/// answered empty for several blocks it should have had.
pub(crate) fn inc_custody_cooldowns() {
    static LEAN_CUSTODY_COOLDOWNS: LazyLock<IntCounter> = LazyLock::new(|| {
        register_int_counter!(
            "lean_custody_cooldowns_total",
            "Columns asked of other custodians first after one kept answering without them"
        )
        .unwrap()
    });
    LEAN_CUSTODY_COOLDOWNS.inc();
}

/// Counts dials initiated from discv5 discovery, as opposed to static bootnode
/// dials. Connection outcomes are already covered by the peer connect and
/// disconnect metrics.
pub fn inc_discovered_peers_dialed() {
    static LEAN_DISCOVERED_PEERS_DIALED: LazyLock<IntCounter> = LazyLock::new(|| {
        register_int_counter!(
            "lean_discovered_peers_dialed_total",
            "Peers dialed as a result of discv5 discovery"
        )
        .unwrap()
    });
    LEAN_DISCOVERED_PEERS_DIALED.inc();
}

/// Counts peers the subnet hunt handed the dial loop: discovery records on a
/// subscribed attestation subnet too few connected peers advertise. Whether
/// each one connected is in the peer connect and disconnect metrics.
pub fn inc_subnet_hunt_peers(count: u64) {
    static LEAN_DISCOVERY_SUBNET_HUNT_PEERS: LazyLock<IntCounter> = LazyLock::new(|| {
        register_int_counter!(
            "lean_discovery_subnet_hunt_peers_total",
            "Peers found by discv5 subnet hunts, for subscribed attestation subnets short of peers"
        )
        .unwrap()
    });
    LEAN_DISCOVERY_SUBNET_HUNT_PEERS.inc_by(count);
}

/// Refresh the gossipsub mesh peers gauge from the current mesh peer set.
pub fn update_gossip_mesh_peers<'a>(
    peers: impl Iterator<Item = &'a PeerId>,
    node_names: &HashMap<PeerId, String>,
) {
    let mut counts: HashMap<String, i64> = HashMap::new();
    for peer_id in peers {
        let name = node_names
            .get(peer_id)
            .map(String::as_str)
            .unwrap_or("unknown");
        *counts.entry(name.to_string()).or_default() += 1;
    }
    // Seed previously-published labels with 0 so departed clients fall to
    // zero in the single set() pass below.
    for family in LEAN_GOSSIP_MESH_PEERS.collect() {
        for metric in family.get_metric() {
            for label in metric.get_label() {
                counts.entry(label.value().to_string()).or_insert(0);
            }
        }
    }
    for (name, count) in counts {
        LEAN_GOSSIP_MESH_PEERS
            .with_label_values(&[&name])
            .set(count);
    }
}

static LEAN_BEACON_GOSSIP_MESSAGES_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_beacon_gossip_messages_total",
        "Beacon gossip messages received, by topic and decode outcome",
        &["topic", "result"]
    )
    .unwrap()
});

static LEAN_BEACON_STATUS_DIGEST_MISMATCH_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "lean_beacon_status_digest_mismatch_total",
        "Peers disconnected because their beacon Status named another fork digest"
    )
    .unwrap()
});

static LEAN_BEACON_FORK_DIGEST: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    register_int_gauge_vec!(
        "lean_beacon_fork_digest",
        "The fork digest this node currently publishes under, as a label",
        &["digest"]
    )
    .unwrap()
});

/// Count one gossip message. `result` is `decoded`, `decode_failed`,
/// `decompress_failed`, or `unsupported_fork`.
pub fn inc_beacon_gossip(topic: &str, result: &str) {
    LEAN_BEACON_GOSSIP_MESSAGES_TOTAL
        .with_label_values(&[topic, result])
        .inc();
}

static LEAN_BEACON_GOSSIP_VALIDATION_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_beacon_gossip_validation_total",
        "Beacon gossip verdicts, by topic kind, outcome and reason",
        &["kind", "outcome", "reason"]
    )
    .unwrap()
});

static LEAN_BEACON_GOSSIP_VALIDATION_SECONDS: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "lean_beacon_gossip_validation_seconds",
        "Time from a beacon gossip message's arrival to its verdict",
        &["kind"],
        vec![
            0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0
        ]
    )
    .unwrap()
});

static LEAN_BEACON_GOSSIP_VERDICT_EXPIRED_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_beacon_gossip_verdict_expired_total",
        "Beacon gossip verdicts reported after gossipsub had evicted the message",
        &["kind"]
    )
    .unwrap()
});

/// Every reason `beacon::column_checks` can count a sidecar under: the
/// `Outcome` reason labels `column::chain_checks` drops with, less
/// `already_stored`, which is a duplicate rather than a rejection, plus
/// `already_seen`, a `(block, index)` repeated within one call. Seeded at
/// zero by [`init`], so a reason this node never fires is still visible on a
/// dashboard.
const DATA_COLUMN_REJECT_REASONS: &[&str] = &[
    "already_seen",
    "malformed",
    "future_slot",
    "finalized",
    "not_after_parent",
    "unknown_proposer",
    "bad_signature",
    "wrong_proposer",
    "finalized_not_ancestor",
    "parent_not_ready",
    "inclusion_proof",
    "kzg",
    "internal",
];

static LEAN_DATA_COLUMNS_REJECTED_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_data_columns_rejected_total",
        "Data column sidecars the chain checks dropped, by reason (gossip verdicts are counted by lean_beacon_gossip_validation_total)",
        &["reason"]
    )
    .unwrap()
});

/// Count `count` sidecars the chain checks dropped for one reason. `reason` is
/// one of [`DATA_COLUMN_REJECT_REASONS`].
pub fn inc_data_column_rejected(reason: &str, count: u64) {
    LEAN_DATA_COLUMNS_REJECTED_TOTAL
        .with_label_values(&[reason])
        .inc_by(count);
}

/// Register the metrics that should be visible before their first
/// observation.
pub fn init() {
    LazyLock::force(&LEAN_DATA_COLUMNS_REJECTED_TOTAL);
    for &reason in DATA_COLUMN_REJECT_REASONS {
        LEAN_DATA_COLUMNS_REJECTED_TOTAL.with_label_values(&[reason]);
    }
    for &pool in VALIDATION_POOLS {
        LEAN_BEACON_VALIDATION_PERMITS_IN_USE.with_label_values(&[pool]);
        LEAN_BEACON_VALIDATION_PERMIT_EXHAUSTED_TOTAL.with_label_values(&[pool]);
    }
}

/// Count one beacon gossip verdict and how long it took from arrival.
pub fn observe_beacon_gossip_verdict(
    kind: &str,
    outcome: &str,
    reason: &str,
    elapsed: std::time::Duration,
) {
    LEAN_BEACON_GOSSIP_VALIDATION_TOTAL
        .with_label_values(&[kind, outcome, reason])
        .inc();
    LEAN_BEACON_GOSSIP_VALIDATION_SECONDS
        .with_label_values(&[kind])
        .observe(elapsed.as_secs_f64());
}

/// Labels of the permit pools that bound blocking-thread validation work.
/// `column_check` is [`P2PServer::column_check_permits`](crate::P2PServer),
/// shared by the fetched-column and fetched-envelope checks; `recheck` is
/// [`P2PServer::recheck_permits`](crate::P2PServer), for parked votes checked
/// again; the rest are the seven gossip pools.
pub(crate) const VALIDATION_POOLS: &[&str] = &[
    "gossip",
    "column",
    "attestation",
    "attester_slashing",
    "builder",
    "sync",
    "sync_message",
    "column_check",
    "recheck",
];

static LEAN_BEACON_VALIDATION_PERMITS_IN_USE: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    register_int_gauge_vec!(
        "lean_beacon_validation_permits_in_use",
        "Permits held right now, per validation permit pool (one per blocking task queued or running)",
        &["pool"]
    )
    .unwrap()
});

static LEAN_BEACON_VALIDATION_PERMIT_EXHAUSTED_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(
    || {
        register_int_counter_vec!(
            "lean_beacon_validation_permit_exhausted_total",
            "Gossip objects reported Ignore(Overloaded) because their permit pool had no free permit",
            &["pool"]
        )
        .unwrap()
    },
);

/// Buckets for blocking-pool queue delay and closure run time: from a
/// scheduler hop to a verdict that has eaten a whole gossip deadline.
const VALIDATION_TASK_BUCKETS: &[f64] = &[
    0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0,
];

static LEAN_BEACON_VALIDATION_QUEUE_SECONDS: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "lean_beacon_validation_queue_seconds",
        "Time from spawn_blocking being called for a validation task to its closure starting",
        &["kind"],
        VALIDATION_TASK_BUCKETS.to_vec()
    )
    .unwrap()
});

static LEAN_BEACON_VALIDATION_RUN_SECONDS: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "lean_beacon_validation_run_seconds",
        "Run time of a validation task's blocking closure",
        &["kind"],
        VALIDATION_TASK_BUCKETS.to_vec()
    )
    .unwrap()
});

static LEAN_BEACON_COLUMN_CHECK_PERMIT_WAIT_SECONDS: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "lean_beacon_column_check_permit_wait_seconds",
        "Time a block's fetched or replayed columns (their prechecks, or a further KZG sub-batch) or a fetched envelope waited for a column_check permit",
        &["kind"],
        VALIDATION_TASK_BUCKETS.to_vec()
    )
    .unwrap()
});

/// A held permit of the pool `pool`, counted in
/// `lean_beacon_validation_permits_in_use` for as long as the guard lives.
/// Move it into the blocking closure next to the permit itself, so the gauge
/// falls when the permit is released (including on a panic's unwind).
pub(crate) struct PoolInUse(&'static str);

impl PoolInUse {
    pub(crate) fn new(pool: &'static str) -> Self {
        LEAN_BEACON_VALIDATION_PERMITS_IN_USE
            .with_label_values(&[pool])
            .inc();
        Self(pool)
    }
}

impl Drop for PoolInUse {
    fn drop(&mut self) {
        LEAN_BEACON_VALIDATION_PERMITS_IN_USE
            .with_label_values(&[self.0])
            .dec();
    }
}

/// Count one object refused for want of a permit in `pool`.
pub(crate) fn inc_validation_permit_exhausted(pool: &str) {
    LEAN_BEACON_VALIDATION_PERMIT_EXHAUSTED_TOTAL
        .with_label_values(&[pool])
        .inc();
}

static LEAN_BEACON_GOSSIP_PARKED_VOTES_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_beacon_gossip_parked_votes_total",
        "Subnet attestations and aggregates whose verdict waited for their block's post-state, by what happened to them",
        &["kind", "result"]
    )
    .unwrap()
});

/// Count one vote of topic `kind` through the parked-vote queue (see
/// `beacon::parked_votes`): `parked`, `full` (refused by a cap, so it got
/// its verdict at once), `rechecked` (checked again once its block's state was
/// ready) or `expired` (never ready in time, so it got its first verdict).
pub(crate) fn inc_parked_votes(kind: &str, result: &str) {
    LEAN_BEACON_GOSSIP_PARKED_VOTES_TOTAL
        .with_label_values(&[kind, result])
        .inc();
}

static LEAN_BEACON_GOSSIP_EVICTED_STATE_RECHECKS_TOTAL: LazyLock<IntCounterVec> =
    LazyLock::new(|| {
        register_int_counter_vec!(
            "lean_beacon_gossip_evicted_state_rechecks_total",
            "Aggregates checked again against a vote state read back from storage, by result",
            &["result"]
        )
        .unwrap()
    });

/// Count one aggregate checked against its evicted vote state (see
/// `gossip::aggregate::recheck_with_evicted_state`): `accepted`,
/// `unavailable` (no read allowed or none found, so its votes are lost), or
/// `refused` (read back, and the aggregate failed a check).
pub(crate) fn inc_evicted_state_rechecks(result: &str) {
    LEAN_BEACON_GOSSIP_EVICTED_STATE_RECHECKS_TOTAL
        .with_label_values(&[result])
        .inc();
}

/// Set how many votes are parked right now.
pub(crate) fn set_parked_votes(count: usize) {
    static LEAN_BEACON_GOSSIP_PARKED_VOTES: LazyLock<IntGauge> = LazyLock::new(|| {
        register_int_gauge!(
            "lean_beacon_gossip_parked_votes",
            "Subnet attestations and aggregates waiting for their block's post-state before their verdict"
        )
        .unwrap()
    });
    LEAN_BEACON_GOSSIP_PARKED_VOTES.set(count.try_into().unwrap_or(i64::MAX));
}

/// Record how long a column check (`kind` `column_check`: one block's
/// prechecks, or one further KZG sub-batch of its columns) or an envelope
/// check (`envelope_check`) awaited a `column_check` permit.
pub(crate) fn observe_column_check_permit_wait(kind: &str, waited: std::time::Duration) {
    LEAN_BEACON_COLUMN_CHECK_PERMIT_WAIT_SECONDS
        .with_label_values(&[kind])
        .observe(waited.as_secs_f64());
}

/// Times one `spawn_blocking` validation task. Create it immediately before
/// the `spawn_blocking` call, move it into the closure and call
/// [`Self::start`] first thing there: the gap is the tokio blocking pool's
/// queueing, and the returned guard observes the closure's run time when it
/// drops, a panic's unwind included.
pub(crate) struct BlockingTask {
    kind: &'static str,
    spawned_at: std::time::Instant,
}

impl BlockingTask {
    pub(crate) fn new(kind: &'static str) -> Self {
        Self {
            kind,
            spawned_at: std::time::Instant::now(),
        }
    }

    pub(crate) fn start(self) -> BlockingRun {
        observe_validation_queue(self.kind, self.spawned_at.elapsed());
        BlockingRun::start(self.kind)
    }
}

/// Observe how long one validation waited to start.
pub(crate) fn observe_validation_queue(kind: &str, waited: std::time::Duration) {
    LEAN_BEACON_VALIDATION_QUEUE_SECONDS
        .with_label_values(&[kind])
        .observe(waited.as_secs_f64());
}

static LEAN_BEACON_GOSSIP_BATCH_SIZE: LazyLock<HistogramVec> = LazyLock::new(|| {
    register_histogram_vec!(
        "lean_beacon_gossip_batch_size",
        "Gossip messages whose stateful checks ran together, for the kinds checked in batches",
        &["kind"],
        vec![1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0]
    )
    .unwrap()
});

/// Observe how many messages of `kind` one batch checked together.
pub(crate) fn observe_gossip_batch_size(kind: &str, size: usize) {
    LEAN_BEACON_GOSSIP_BATCH_SIZE
        .with_label_values(&[kind])
        .observe(size as f64);
}

/// Observes a blocking validation closure's run time on drop.
pub(crate) struct BlockingRun {
    kind: &'static str,
    started_at: std::time::Instant,
}

impl BlockingRun {
    pub(crate) fn start(kind: &'static str) -> Self {
        Self {
            kind,
            started_at: std::time::Instant::now(),
        }
    }
}

impl Drop for BlockingRun {
    fn drop(&mut self) {
        LEAN_BEACON_VALIDATION_RUN_SECONDS
            .with_label_values(&[self.kind])
            .observe(self.started_at.elapsed().as_secs_f64());
    }
}

/// Count one verdict gossipsub could no longer act on.
pub fn inc_beacon_gossip_verdict_expired(kind: &str) {
    LEAN_BEACON_GOSSIP_VERDICT_EXPIRED_TOTAL
        .with_label_values(&[kind])
        .inc();
}

/// Count a peer whose `Status` has moved onto a fork digest this node does not
/// hold: once when it moves there, not on every `Status` it sends from there,
/// so the periodic refresh does not inflate it with connection age.
pub fn inc_beacon_status_digest_mismatch() {
    LEAN_BEACON_STATUS_DIGEST_MISMATCH_TOTAL.inc();
}

static LEAN_SYNC_PEERS_HELD_BACK: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    register_int_gauge_vec!(
        "lean_sync_peers_held_back",
        "Peers whose Status head does not count towards the sync gate's network head, by reason",
        &["reason"]
    )
    .unwrap()
});

/// Publish how many peers' `Status` heads are held back from the network head
/// the sync gate reads: `suspect` for peers whose range blocks never imported
/// or that kept failing range requests, `cooling` for the others cooling down
/// from a failed range request, `future` for the others whose latest head sat
/// past the wall clock (most peers there points at a slow local clock). Set
/// from a full count whenever the network head is published, which is at
/// least once a slot.
pub(crate) fn set_sync_peers_held_back(held_back: crate::peer_heads::HeldBack) {
    let as_gauge = |count: usize| i64::try_from(count).unwrap_or(i64::MAX);
    let crate::peer_heads::HeldBack {
        suspects,
        cooling,
        future,
    } = held_back;
    for (reason, count) in [
        ("suspect", suspects),
        ("cooling", cooling),
        ("future", future),
    ] {
        LEAN_SYNC_PEERS_HELD_BACK
            .with_label_values(&[reason])
            .set(as_gauge(count));
    }
}

/// Publish the current fork digest as a label, so a dashboard can tell at a
/// glance whether a node is stranded on a boundary it failed to cross.
///
/// Resets the vector first: the digest changes at runtime, and a label left
/// behind at 1 would read as two current digests.
pub fn set_beacon_fork_digest(digest: &str) {
    set_only_label(&LEAN_BEACON_FORK_DIGEST, digest);
}

/// Make `label` the one series of `gauge` that reads 1.
fn set_only_label(gauge: &IntGaugeVec, label: &str) {
    gauge.reset();
    gauge.with_label_values(&[label]).set(1);
}

static LEAN_DATA_COLUMN_FETCH_FAILURES_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_data_column_fetch_failures_total",
        "Data column sidecar lookups abandoned, by reason",
        &["reason"]
    )
    .unwrap()
});

/// Count one `DataColumnsByRoot` lookup this node gave up on. `reason` is
/// `"no_peers"` (nothing connected to ask), `"max_retries"` (the retry ladder
/// ran out on columns some connected peer is known to custody),
/// `"peers_exhausted"` (every connected peer failed a request or sent an
/// invalid sidecar in this lookup) or `"no_custodian"` (nobody connected was
/// found holding the missing columns: none is known to custody them, or every
/// peer asked past the tip answered without them).
pub fn inc_data_column_fetch_failure(reason: &str) {
    LEAN_DATA_COLUMN_FETCH_FAILURES_TOTAL
        .with_label_values(&[reason])
        .inc();
}

/// Count data column sidecars this node built from its own execution client's
/// blobs, by what `beacon::engine_columns` did with them. `result` is
/// `"published"` (newly recorded and sent to its subnet topic), `"no_digest"`
/// (newly recorded and handed to the chain, but no held digest covers its slot
/// so nothing was published),`"already_seen"` (gossip delivered that column
/// first) or `"not_custody"` (not one of this node's columns, so not
/// subscribed and dropped).
pub fn inc_data_columns_from_execution_layer(result: &str, count: u64) {
    static LEAN_DATA_COLUMNS_FROM_EXECUTION_LAYER_TOTAL: LazyLock<IntCounterVec> =
        LazyLock::new(|| {
            register_int_counter_vec!(
                "lean_data_columns_from_execution_layer_total",
                "Data column sidecars built from the local execution client's blobs, by outcome",
                &["result"]
            )
            .unwrap()
        });
    LEAN_DATA_COLUMNS_FROM_EXECUTION_LAYER_TOTAL
        .with_label_values(&[result])
        .inc_by(count);
}

static LEAN_DATA_COLUMNS_FROM_RECONSTRUCTION_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "lean_data_columns_from_reconstruction_total",
        "Data column sidecars rebuilt from half of a block's columns, by outcome",
        &["result"]
    )
    .unwrap()
});

/// Data column sidecars this supernode rebuilt from half of a block's columns
/// and exposed as if gossiped, by `result`: the same outcomes as
/// [`inc_data_columns_from_execution_layer`].
pub fn inc_data_columns_from_reconstruction(result: &str, count: u64) {
    LEAN_DATA_COLUMNS_FROM_RECONSTRUCTION_TOTAL
        .with_label_values(&[result])
        .inc_by(count);
}

/// Test-only readback of [`inc_data_columns_from_reconstruction`]'s counter.
#[cfg(test)]
pub(crate) fn data_columns_from_reconstruction_total(result: &str) -> u64 {
    LEAN_DATA_COLUMNS_FROM_RECONSTRUCTION_TOTAL
        .with_label_values(&[result])
        .get()
}

/// Test-only readback of [`inc_data_column_fetch_failure`]'s counter. The
/// metric otherwise has no consumer inside the crate itself (Prometheus
/// scrapes it), so this is the only way a test can observe that a failure was
/// actually counted rather than merely that the code path returned.
#[cfg(test)]
pub(crate) fn data_column_fetch_failures_total(reason: &str) -> u64 {
    LEAN_DATA_COLUMN_FETCH_FAILURES_TOTAL
        .with_label_values(&[reason])
        .get()
}

// --- Peer composition and custody-column supply ---

/// Connected peers split by which side opened the connection.
///
/// Separate from `lean_connected_peers`, which is labelled by node name and
/// exists to answer "who are we talking to". This one answers "how did we get
/// them", and the difference is operational: inbound supply is unbounded and
/// unchosen, while an outbound peer is one this node picked and is the only
/// kind it can aim at a column it needs. A node pinned at its inbound cap with
/// zero outbound peers looks perfectly healthy on a total peer count and cannot
/// steer its own custody coverage at all.
static LEAN_PEERS_BY_DIRECTION: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    register_int_gauge_vec!(
        "lean_peers_by_direction",
        "Connected peers by the direction the connection was opened in",
        &["direction"]
    )
    .unwrap()
});

/// Established connections as libp2p itself counts them.
///
/// The connection limits are enforced against these, not against
/// [`LEAN_PEERS_BY_DIRECTION`], so publishing both is what makes a leaked
/// connection visible: one the swarm still charges against the cap but that no
/// live peer is using would show up here and nowhere else. The two are not
/// expected to be equal, since this counts connections and the other counts
/// peers, and a peer may hold more than one; what matters is that the gap
/// stays small and does not grow.
static LEAN_SWARM_ESTABLISHED_CONNECTIONS: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    register_int_gauge_vec!(
        "lean_swarm_established_connections",
        "Established connections as counted by the libp2p swarm, which is what \
         the connection limits are enforced against",
        &["direction"]
    )
    .unwrap()
});

/// Connected peers known to custody each column this node samples.
static LEAN_CUSTODY_COLUMN_PEERS: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    register_int_gauge_vec!(
        "lean_custody_column_peers",
        "Connected peers known to custody each data column this node samples",
        &["column"]
    )
    .unwrap()
});

/// Set the peers-by-direction gauges from a full re-count.
pub fn set_peers_by_direction(inbound: usize, outbound: usize) {
    LEAN_PEERS_BY_DIRECTION
        .with_label_values(&["inbound"])
        .set(inbound as i64);
    LEAN_PEERS_BY_DIRECTION
        .with_label_values(&["outbound"])
        .set(outbound as i64);
}

/// Set the swarm's own established-connection gauges.
pub fn set_swarm_established_connections(inbound: u32, outbound: u32) {
    LEAN_SWARM_ESTABLISHED_CONNECTIONS
        .with_label_values(&["inbound"])
        .set(i64::from(inbound));
    LEAN_SWARM_ESTABLISHED_CONNECTIONS
        .with_label_values(&["outbound"])
        .set(i64::from(outbound));
}

/// Set how many gossipsub peers fall in each score band. `bands` names every
/// band, empty ones as zero, so a band that empties does not keep its last
/// count. See `beacon::scoring::score_band`.
pub fn set_gossipsub_peers_by_score(bands: &HashMap<&'static str, i64>) {
    static LEAN_GOSSIPSUB_PEERS_BY_SCORE: LazyLock<IntGaugeVec> = LazyLock::new(|| {
        register_int_gauge_vec!(
            "lean_gossipsub_peers_by_score",
            "Gossipsub peers by score band: non_negative, negative, below_gossip, below_publish, below_graylist",
            &["band"]
        )
        .unwrap()
    });
    for (band, count) in bands {
        LEAN_GOSSIPSUB_PEERS_BY_SCORE
            .with_label_values(&[band])
            .set(*count);
    }
}

/// Set the smallest mesh among the topics of each kind. A kind no longer
/// subscribed to falls to zero.
pub fn set_gossip_topic_mesh_peers(meshes: &HashMap<&str, i64>) {
    static GOSSIP_TOPIC_MESH_PEERS: LazyLock<IntGaugeVec> = LazyLock::new(|| {
        register_int_gauge_vec!(
            "gossip_topic_mesh_peers",
            "Mesh peers on the subscribed gossip topic of each kind, the smallest mesh among its subnets",
            &["topic"]
        )
        .unwrap()
    });
    for family in GOSSIP_TOPIC_MESH_PEERS.collect() {
        for metric in family.get_metric() {
            for label in metric.get_label() {
                if !meshes.contains_key(label.value()) {
                    GOSSIP_TOPIC_MESH_PEERS
                        .with_label_values(&[label.value()])
                        .set(0);
                }
            }
        }
    }
    for (topic, peers) in meshes {
        GOSSIP_TOPIC_MESH_PEERS
            .with_label_values(&[topic])
            .set(*peers);
    }
}

/// Count a peer disconnected for a gossipsub score below the graylist.
pub fn inc_gossipsub_score_disconnects() {
    static LEAN_GOSSIPSUB_SCORE_DISCONNECTS_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
        register_int_counter!(
            "lean_gossipsub_score_disconnects_total",
            "Peers disconnected for a gossipsub score below the graylist threshold"
        )
        .unwrap()
    });
    LEAN_GOSSIPSUB_SCORE_DISCONNECTS_TOTAL.inc();
}

/// Count a peer disconnected for persistently failing to take gossipsub
/// messages.
pub fn inc_gossipsub_slow_peer_disconnects() {
    static LEAN_GOSSIPSUB_SLOW_PEER_DISCONNECTS_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
        register_int_counter!(
            "lean_gossipsub_slow_peer_disconnects_total",
            "Peers disconnected for persistently failing to take gossipsub messages"
        )
        .unwrap()
    });
    LEAN_GOSSIPSUB_SLOW_PEER_DISCONNECTS_TOTAL.inc();
}

/// Whether gossipsub's mesh-delivery term (P3) is being scored: 0 while the
/// head lags or is still warming up after catching up. See
/// `beacon::scoring::MeshDeliveryGate`.
pub fn set_gossipsub_mesh_delivery_scoring(scored: bool) {
    static LEAN_GOSSIPSUB_MESH_DELIVERY_SCORING: LazyLock<IntGauge> = LazyLock::new(|| {
        register_int_gauge!(
            "lean_gossipsub_mesh_delivery_scoring",
            "1 while gossipsub scores mesh message deliveries, 0 while the head lags or is warming up"
        )
        .unwrap()
    });
    LEAN_GOSSIPSUB_MESH_DELIVERY_SCORING.set(i64::from(scored));
}

/// Set how many connected peers are known to custody `column`.
///
/// A peer counts only once it has answered `metadata/3` or arrived with a
/// usable `cgc`, matching `P2PServer::peer_custody`. That makes this a floor on
/// real supply rather than an estimate of it, which is the right direction for
/// a gauge whose job is to show a column running dry.
pub fn set_custody_column_peers(column: u64, peers: usize) {
    LEAN_CUSTODY_COLUMN_PEERS
        .with_label_values(&[&column.to_string()])
        .set(peers as i64);
}

/// How long this actor spent turning one aggregate's bytes into a container.
///
/// The first section of the aggregate path, and the only one that happens
/// before the chain actor's mailbox. Its two siblings
/// (`lean_beacon_aggregate_mailbox_wait_seconds` and
/// `lean_beacon_aggregate_processing_seconds`) live in `ethlambda-blockchain`,
/// where the rest of the path runs; together the three say which layer a slow
/// aggregate was slow in.
pub fn observe_beacon_aggregate_decode(duration: std::time::Duration) {
    static LEAN_BEACON_AGGREGATE_DECODE_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
        register_histogram!(
            "lean_beacon_aggregate_decode_seconds",
            "Time spent decoding one gossip aggregate off the wire",
            vec![
                0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05
            ]
        )
        .unwrap()
    });
    LEAN_BEACON_AGGREGATE_DECODE_SECONDS.observe(duration.as_secs_f64());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_newest_label_reads_one() {
        // A local vector: the global gauge is also written by every transition
        // test running in parallel in this binary.
        let gauge = register_int_gauge_vec!("lean_test_only_label_gauge", "test", &["digest"])
            .expect("a unique name");
        set_only_label(&gauge, "aaaaaaaa");
        set_only_label(&gauge, "bbbbbbbb");
        assert_eq!(gauge.with_label_values(&["bbbbbbbb"]).get(), 1);
        assert_eq!(gauge.with_label_values(&["aaaaaaaa"]).get(), 0);
    }

    #[test]
    fn a_held_permit_is_counted_until_its_guard_drops() {
        // A pool label no real pool uses, so parallel tests cannot move it.
        let gauge = || {
            LEAN_BEACON_VALIDATION_PERMITS_IN_USE
                .with_label_values(&["test_pool"])
                .get()
        };
        let first = PoolInUse::new("test_pool");
        let second = PoolInUse::new("test_pool");
        assert_eq!(gauge(), 2);
        drop(first);
        assert_eq!(gauge(), 1);
        drop(second);
        assert_eq!(gauge(), 0);
    }

    #[test]
    fn a_blocking_task_observes_queue_delay_and_run_time_once() {
        let queue = || {
            LEAN_BEACON_VALIDATION_QUEUE_SECONDS
                .with_label_values(&["test_kind"])
                .get_sample_count()
        };
        let run = || {
            LEAN_BEACON_VALIDATION_RUN_SECONDS
                .with_label_values(&["test_kind"])
                .get_sample_count()
        };
        let task = BlockingTask::new("test_kind");
        assert_eq!((queue(), run()), (0, 0));
        let running = task.start();
        assert_eq!((queue(), run()), (1, 0));
        drop(running);
        assert_eq!((queue(), run()), (1, 1));
    }
}
