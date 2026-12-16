//! Prometheus series for the validator client.
//!
//! Named `ethlambda_validator_*` rather than with this repo's usual `lean_`
//! prefix: this process follows the beacon chain, not the lean chain, and a
//! `lean_` series here would be misleading in a shared dashboard.

use std::sync::LazyLock;

use ethlambda_metrics::{
    GaugeVec, Histogram, IntCounter, IntCounterVec, IntGauge, TimingGuard, register_gauge_vec,
    register_histogram, register_int_counter, register_int_counter_vec, register_int_gauge,
};

use crate::head_monitor::{Duty, Fired};

static VALIDATORS_LOADED: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "ethlambda_validator_validators_loaded",
        "Validator keys loaded by this client"
    )
    .unwrap()
});

static VALIDATORS_RESOLVED: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "ethlambda_validator_validators_resolved",
        "Loaded validator keys with an index on chain, out of validators_loaded"
    )
    .unwrap()
});

/// Loaded keys the chain reports slashed, as of the last epoch refresh. Should
/// read zero forever: see `crate::slashed`.
static VALIDATORS_SLASHED: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "ethlambda_validator_validators_slashed",
        "Loaded validator keys the chain reports slashed"
    )
    .unwrap()
});

static DUTIES_HELD: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "ethlambda_validator_duties_held",
        "Attester duties currently scheduled"
    )
    .unwrap()
});

static ATTESTATIONS_PUBLISHED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_attestations_published_total",
        "Attestations accepted by a beacon node"
    )
    .unwrap()
});

static ATTESTATION_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_attestation_failures_total",
        "Slots where publishing attestations failed"
    )
    .unwrap()
});

static SIGNING_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_signing_failures_total",
        "Attestations that could not be signed"
    )
    .unwrap()
});

/// Slots whose attestation work was abandoned for running past the end of the
/// slot.
///
/// Distinct from `attestation_failures_total`, which counts a duty that failed
/// and returned. This counts one that never returned in time, which points at a
/// slow or hung beacon node rather than at a rejected attestation, and is the
/// series to watch when publication delay starts climbing.
static ATTESTATION_DEADLINE_MISSED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_attestation_deadline_missed_total",
        "Slots whose attestation work was abandoned for overrunning the slot"
    )
    .unwrap()
});

/// Attestations this process declined to sign because slashing protection
/// judged them unsafe, or could not record them.
///
/// Separate from `signing_failures_total`, which counts signatures that were
/// attempted and failed. This counts signatures deliberately not attempted, and
/// it should normally read zero: a non-zero value means the duty loop tried to
/// sign something slashing protection judged a double or surround vote, which
/// is worth investigating even though the attestation was correctly
/// suppressed. See `crate::slashing_protection`.
static ATTESTATIONS_REFUSED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_attestations_refused_total",
        "Attestations refused by slashing protection"
    )
    .unwrap()
});

static BLOCKS_PROPOSED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_blocks_proposed_total",
        "Blocks signed and accepted by a beacon node"
    )
    .unwrap()
});

/// Blocks a beacon node broadcast but could not import into its own database,
/// which is what `publishBlockV2` answers 202 for.
///
/// A subset of `blocks_proposed_total` rather than a failure counter: the block
/// did reach the network. A non-zero rate here points at the beacon node, not
/// at this client, and usually means its execution layer is unsynced.
static BLOCKS_BROADCAST_NOT_IMPORTED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_blocks_broadcast_not_imported_total",
        "Blocks broadcast by a beacon node that could not import them"
    )
    .unwrap()
});

/// Builder registrations a beacon node accepted, counted per registration so a
/// full `REGISTRATION_BATCH` reads as that many.
static BUILDER_REGISTRATIONS_SENT_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_builder_registrations_sent_total",
        "Builder registrations a beacon node accepted"
    )
    .unwrap()
});

/// Registration batches no beacon node accepted. A missed registration costs
/// at most a builder block, never a duty, so this is a warning sign rather
/// than a failure.
static BUILDER_REGISTRATION_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_builder_registration_failures_total",
        "Registration batches no beacon node accepted"
    )
    .unwrap()
});

/// Proposer preferences a beacon node accepted. Counted per preference, so a
/// full epoch's worth reads as that many, and once, when the first node
/// accepts it: the re-sends to nodes that missed it do not count again.
static PROPOSER_PREFERENCES_PUBLISHED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_proposer_preferences_published_total",
        "Proposer preferences a beacon node accepted"
    )
    .unwrap()
});

/// Proposer preference sends some beacon node refused or did not answer, one
/// count per preference per attempt, re-sends included. The next slot retries,
/// so this is a warning sign: a node that misses one never gossips it, and
/// until some node accepts it, builders' bids for the slot are ignored. A send
/// whose slot started before the nodes answered is not counted.
static PROPOSER_PREFERENCES_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_proposer_preferences_failures_total",
        "Proposer preference sends some beacon node refused or did not answer"
    )
    .unwrap()
});

/// v2 proposer-duty fetches no beacon node answered, one count per target epoch
/// per attempt. Without the duties no preference is signed for that epoch, so a
/// node that is syncing or lacks the endpoint shows up here and not as refused
/// preferences.
static PROPOSER_PREFERENCES_DUTY_FETCH_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_proposer_preferences_duty_fetch_failures_total",
        "v2 proposer-duty fetches no beacon node answered"
    )
    .unwrap()
});

/// Blinded blocks a beacon node handed to its builder.
static BLINDED_BLOCKS_PROPOSED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_blinded_blocks_proposed_total",
        "Blinded blocks a beacon node handed to its builder"
    )
    .unwrap()
});

/// Blinded blocks the beacon node did not confirm. The relay may still have
/// published them, so this is not a count of missed proposals.
static BLINDED_BLOCKS_UNCONFIRMED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_blinded_blocks_unconfirmed_total",
        "Blinded blocks the beacon node did not confirm, which the relay may still have published"
    )
    .unwrap()
});

/// Blocks this process declined to sign because slashing protection judged
/// them unsafe, or could not record them.
///
/// The proposal-shaped counterpart to `attestations_refused_total`, and it
/// should read zero for the same reason: a non-zero value means the duty loop
/// tried to propose a slot slashing protection judged already proposed, which
/// is worth investigating even though the block was correctly suppressed. See
/// `crate::slashing_protection`.
static BLOCKS_REFUSED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_blocks_refused_total",
        "Blocks refused by slashing protection"
    )
    .unwrap()
});

/// Slots where a proposal duty was held and failed to produce a published
/// block, for any reason.
static BLOCK_PROPOSAL_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_block_proposal_failures_total",
        "Proposal duties that did not result in a published block"
    )
    .unwrap()
});

/// Envelopes of self-built gloas payloads the node accepted.
static ENVELOPES_PUBLISHED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_envelopes_published_total",
        "Execution payload envelopes published for blocks this client proposed"
    )
    .unwrap()
});

/// Gloas proposals whose block went out but whose envelope did not: the slot's
/// payload is then withheld, which costs the proposer its execution rewards and
/// the chain a payload.
static ENVELOPE_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_envelope_failures_total",
        "Proposed blocks whose self-built envelope was not published"
    )
    .unwrap()
});

static PAYLOAD_ATTESTATIONS_PUBLISHED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_payload_attestations_published_total",
        "Payload timeliness committee votes the beacon node accepted"
    )
    .unwrap()
});

static PAYLOAD_ATTESTATION_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_payload_attestation_failures_total",
        "Slots whose payload timeliness committee duty did not result in published votes"
    )
    .unwrap()
});

/// End to end, from the slot's start to the node accepting the block.
///
/// The buckets are tighter at the low end than the attestation histogram's,
/// because the interesting question is different. An attestation is due a third
/// of the way into the slot; a block is due at the start, and the deadlines it
/// actually faces are the proposer re-org cutoff and the point attesters stop
/// waiting for it.
static BLOCK_PUBLICATION_DELAY_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "ethlambda_validator_block_publication_delay_seconds",
        "Time from slot start to this slot's block being accepted by a beacon node",
        vec![0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0, 8.0]
    )
    .unwrap()
});

/// Blocks whose execution-layer fee recipient was not the address this client
/// asked the beacon node to use.
///
/// Should read zero forever. A non-zero value means every block this validator
/// proposes is paying its execution rewards somewhere else, which is a beacon
/// node misconfiguration and not something this client can fix by refusing:
/// see `crate::proposal::ProposalService::check_fee_recipient` for why it signs
/// anyway.
static FEE_RECIPIENT_MISMATCHES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_fee_recipient_mismatches_total",
        "Blocks paying execution rewards to an address this client did not request"
    )
    .unwrap()
});

/// Aggregates this client signed and a beacon node accepted.
///
/// Expected to be small and bursty rather than steady: a validator is selected
/// to aggregate a few times a day, so a flat zero over hours is normal for a
/// small deployment and only meaningful against `aggregator_duties_total`.
static AGGREGATES_PUBLISHED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_aggregates_published_total",
        "Aggregates accepted by a beacon node"
    )
    .unwrap()
});

/// Slots where an aggregation duty was held and no aggregate was published.
static AGGREGATION_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_aggregation_failures_total",
        "Aggregation duties that did not result in a published aggregate"
    )
    .unwrap()
});

/// Slots the duty loop signed nothing in, because every beacon node that
/// answered the slot's sync probe reported syncing or optimistic. See
/// `beacon_node::health`.
static SLOTS_SKIPPED_SYNCING_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_slots_skipped_syncing_total",
        "Slots with no duty signed because every beacon node that answered the slot's sync probe \
         was syncing or optimistic"
    )
    .unwrap()
});

/// Set on every scrape from the same report `/health` answers with. See
/// `crate::client_health`.
static BEACON_NODE_AVAILABLE: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "ethlambda_validator_beacon_node_available",
        "1 when at least one beacon node answered its latest sync probe neither syncing nor \
         optimistic"
    )
    .unwrap()
});

/// What `/health` answers, as a series: 1 for its `200`, 0 for its `503`.
/// Set on every scrape from the same report, so an alert on it and a probe of
/// the endpoint cannot disagree. See `crate::client_health`.
static HEALTHY: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "ethlambda_validator_healthy",
        "1 when /health answers 200: the client has started, a beacon node is usable and the \
         last slashing-protection write went through"
    )
    .unwrap()
});

/// How long a duty waited for its batch of signatures.
///
/// For local keys that is the signing itself, well under a millisecond a key.
/// With remote keys it is the batch's slowest answer, round trip and
/// verification included, and at most the signing budget
/// (`signing::SIGNING_BUDGET`): a sample at the top bucket means a signer
/// that did not answer in time, not slow arithmetic. What one signer request
/// takes is `remote_signer_request_duration_seconds`.
static SIGNING_DURATION_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "ethlambda_validator_signing_duration_seconds",
        "Time a duty waited for its batch of signatures, remote signer round trips included",
        // The seconds are for PQ, where one leanXMSS signature builds a bottom
        // tree (about a second and a half) unless the batch shares one.
        vec![
            0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0
        ]
    )
    .unwrap()
});

/// One request to a remote signer, from sending it to its answer or failure.
///
/// The top bucket is the client's own request timeout; a request the signing
/// budget cut off before that is recorded at the moment it was dropped.
static REMOTE_SIGNER_REQUEST_DURATION_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "ethlambda_validator_remote_signer_request_duration_seconds",
        "Time one signing request to a remote signer took, whatever its outcome",
        vec![
            0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 8.0
        ]
    )
    .unwrap()
});

/// Time spent durably writing the slashing-protection record: one write per
/// slot's attestation batch and one per block, each flushed to disk before
/// anything is signed. See `crate::slashing_protection`.
static SLASHING_PROTECTION_WRITE_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "ethlambda_validator_slashing_protection_write_seconds",
        "Time spent durably writing the slashing-protection record",
        vec![
            0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0
        ]
    )
    .unwrap()
});

/// Slashing-protection writes that failed, each of which left its messages
/// unsigned. Should read zero; anything else points at the disk under the
/// validators directory.
static SLASHING_PROTECTION_WRITE_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_slashing_protection_write_failures_total",
        "Slashing-protection writes that failed, leaving their messages unsigned"
    )
    .unwrap()
});

static PUBLICATION_DELAY_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "ethlambda_validator_publication_delay_seconds",
        "Time from slot start to this slot's attestations being accepted by a beacon node (the last of them, from PQ on)",
        vec![0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 4.0, 6.0, 8.0, 12.0]
    )
    .unwrap()
});

/// One observation per vote, where [`PUBLICATION_DELAY_SECONDS`] has one per
/// slot. The two differ from PQ on, where a slot's votes go out over a second
/// or more as each is signed: this one's median is the slot's median vote,
/// the number block explorers compare clients by.
static VOTE_PUBLICATION_DELAY_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "ethlambda_validator_attestation_vote_delay_seconds",
        "Time from slot start to each attestation being accepted by a beacon node, one observation per vote",
        vec![0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 4.0, 6.0, 8.0, 12.0]
    )
    .unwrap()
});

static SYNC_COMMITTEE_MESSAGES_PUBLISHED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_sync_committee_messages_published_total",
        "Sync committee messages the beacon node accepted"
    )
    .unwrap()
});

static SYNC_COMMITTEE_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_sync_committee_failures_total",
        "Slots whose sync committee message duty did not result in published messages"
    )
    .unwrap()
});

static SYNC_CONTRIBUTIONS_PUBLISHED_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_sync_contributions_published_total",
        "Sync committee contributions published to the beacon node"
    )
    .unwrap()
});

static SYNC_CONTRIBUTION_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_sync_contribution_failures_total",
        "Sync committee aggregation duties that ended in an error or ran past their slot"
    )
    .unwrap()
});

static SYNC_DUTIES_HELD: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "ethlambda_validator_sync_duties_held",
        "Sync committee duties held for the current period"
    )
    .unwrap()
});

/// Keys doppelganger protection still withholds signatures for.
/// Zero with the protection off, and once every key has passed.
static DOPPELGANGER_DETECTING: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "ethlambda_validator_doppelganger_detecting",
        "Validator keys doppelganger protection has not yet cleared to sign"
    )
    .unwrap()
});

/// Doppelganger checks (one a slot while a key is withheld) that got no
/// liveness answer: a query failed, or every beacon node was syncing. Only a
/// failure at an epoch's last slot costs anything, an epoch of signing.
static DOPPELGANGER_CHECK_FAILURES_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_doppelganger_check_failures_total",
        "Doppelganger checks, one a slot while a key is withheld, that got no liveness answer"
    )
    .unwrap()
});

/// What started each slot's attestation, sync committee message and payload
/// timeliness committee vote, once per duty per slot. See
/// `crate::head_monitor`.
///
/// `event` is the beacon node's event for the slot's block (its payload, for
/// the vote), confirmed by the node's own data. `deadline` is the clock's
/// offset with no such event before it, which is every slot with the event
/// stream off or down. `mismatch` is an event the node's data did not bear
/// out (or had not answered by the deadline), so the duty waited for its
/// deadline after all: a rise there points
/// at beacon nodes that disagree with each other, or a vote whose payload was
/// announced but not seen present.
static DUTY_TRIGGERS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "ethlambda_validator_duty_triggers_total",
        "Slot duties by what started them: the beacon node's event, or the clock's deadline",
        &["duty", "trigger"]
    )
    .unwrap()
});

/// Each beacon node's clock minus this client's, labelled by the node's
/// position in `--beacon-nodes`, from zero. See `clock_check`. Labelled by
/// position, not URL: a URL can carry credentials.
static BEACON_NODE_CLOCK_OFFSET_SECONDS: LazyLock<GaugeVec> = LazyLock::new(|| {
    register_gauge_vec!(
        "ethlambda_validator_beacon_node_clock_offset_seconds",
        "A beacon node's clock minus this client's, from its Date header, else what its sync \
         status's slots allow; positive when this client's clock is behind",
        &["node"]
    )
    .unwrap()
});

/// Event streams open, one per beacon node and topic. Zero with
/// `--disable-event-stream`.
static EVENT_STREAMS_OPEN: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "ethlambda_validator_event_streams_open",
        "Beacon node event streams open, one per node and topic"
    )
    .unwrap()
});

/// Steps of this client's wall clock against its monotonic one, found by the
/// duty loop. See `clock_check::StepWatch`.
static CLOCK_STEPS_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "ethlambda_validator_clock_steps_total",
        "Steps of half a second or more of this client's wall clock, forward or back, against its \
         monotonic clock"
    )
    .unwrap()
});

/// Register every series with the Prometheus registry so `/metrics` lists them
/// at zero from startup, rather than only after whatever first touches them.
///
/// Without this, a function-scoped `LazyLock` only registers on first call, so
/// (for example) `ethlambda_validator_attestations_published_total` is absent
/// rather than zero until the first successful publish. An alert on
/// "attestations stopped" cannot fire on a series that does not exist, and
/// absent-versus-zero is exactly the distinction an operator needs.
pub fn init() {
    LazyLock::force(&VALIDATORS_LOADED);
    LazyLock::force(&VALIDATORS_RESOLVED);
    LazyLock::force(&VALIDATORS_SLASHED);
    LazyLock::force(&DUTIES_HELD);
    LazyLock::force(&ATTESTATIONS_PUBLISHED_TOTAL);
    LazyLock::force(&ATTESTATION_FAILURES_TOTAL);
    LazyLock::force(&SIGNING_FAILURES_TOTAL);
    LazyLock::force(&ATTESTATIONS_REFUSED_TOTAL);
    LazyLock::force(&ATTESTATION_DEADLINE_MISSED_TOTAL);
    LazyLock::force(&BLOCKS_PROPOSED_TOTAL);
    LazyLock::force(&BLOCKS_BROADCAST_NOT_IMPORTED_TOTAL);
    LazyLock::force(&BUILDER_REGISTRATIONS_SENT_TOTAL);
    LazyLock::force(&BUILDER_REGISTRATION_FAILURES_TOTAL);
    LazyLock::force(&PROPOSER_PREFERENCES_PUBLISHED_TOTAL);
    LazyLock::force(&PROPOSER_PREFERENCES_FAILURES_TOTAL);
    LazyLock::force(&PROPOSER_PREFERENCES_DUTY_FETCH_FAILURES_TOTAL);
    LazyLock::force(&BLINDED_BLOCKS_PROPOSED_TOTAL);
    LazyLock::force(&BLINDED_BLOCKS_UNCONFIRMED_TOTAL);
    LazyLock::force(&BLOCKS_REFUSED_TOTAL);
    LazyLock::force(&BLOCK_PROPOSAL_FAILURES_TOTAL);
    LazyLock::force(&ENVELOPES_PUBLISHED_TOTAL);
    LazyLock::force(&ENVELOPE_FAILURES_TOTAL);
    LazyLock::force(&PAYLOAD_ATTESTATIONS_PUBLISHED_TOTAL);
    LazyLock::force(&PAYLOAD_ATTESTATION_FAILURES_TOTAL);
    LazyLock::force(&SYNC_COMMITTEE_MESSAGES_PUBLISHED_TOTAL);
    LazyLock::force(&SYNC_COMMITTEE_FAILURES_TOTAL);
    LazyLock::force(&SYNC_CONTRIBUTIONS_PUBLISHED_TOTAL);
    LazyLock::force(&SYNC_CONTRIBUTION_FAILURES_TOTAL);
    LazyLock::force(&SYNC_DUTIES_HELD);
    LazyLock::force(&DOPPELGANGER_DETECTING);
    LazyLock::force(&DOPPELGANGER_CHECK_FAILURES_TOTAL);
    LazyLock::force(&BLOCK_PUBLICATION_DELAY_SECONDS);
    LazyLock::force(&AGGREGATES_PUBLISHED_TOTAL);
    LazyLock::force(&AGGREGATION_FAILURES_TOTAL);
    LazyLock::force(&FEE_RECIPIENT_MISMATCHES_TOTAL);
    LazyLock::force(&SLOTS_SKIPPED_SYNCING_TOTAL);
    LazyLock::force(&BEACON_NODE_AVAILABLE);
    LazyLock::force(&HEALTHY);
    LazyLock::force(&SIGNING_DURATION_SECONDS);
    LazyLock::force(&REMOTE_SIGNER_REQUEST_DURATION_SECONDS);
    LazyLock::force(&PUBLICATION_DELAY_SECONDS);
    LazyLock::force(&VOTE_PUBLICATION_DELAY_SECONDS);
    LazyLock::force(&SLASHING_PROTECTION_WRITE_SECONDS);
    LazyLock::force(&SLASHING_PROTECTION_WRITE_FAILURES_TOTAL);
    // The per-validator series, which live with what records them.
    crate::performance::init();
    // A labelled series exists only once a label pair is touched.
    for duty in Duty::ALL {
        for fired in Fired::ALL {
            DUTY_TRIGGERS_TOTAL.with_label_values(&[duty.as_str(), fired.as_str()]);
        }
    }
    LazyLock::force(&EVENT_STREAMS_OPEN);
    // A labelled gauge has no series until a node's first answer sets one.
    LazyLock::force(&BEACON_NODE_CLOCK_OFFSET_SECONDS);
    LazyLock::force(&CLOCK_STEPS_TOTAL);
}

pub fn set_validators_loaded(count: u64) {
    VALIDATORS_LOADED.set(count as i64);
}

pub fn set_validators_resolved(count: u64) {
    VALIDATORS_RESOLVED.set(count as i64);
}

pub fn set_validators_slashed(count: u64) {
    VALIDATORS_SLASHED.set(count as i64);
}

pub fn set_duties_held(count: u64) {
    DUTIES_HELD.set(count as i64);
}

pub fn inc_attestations_published(count: u64) {
    ATTESTATIONS_PUBLISHED_TOTAL.inc_by(count);
}

pub fn inc_attestation_failures() {
    ATTESTATION_FAILURES_TOTAL.inc();
}

pub fn inc_signing_failures() {
    SIGNING_FAILURES_TOTAL.inc();
}

pub fn inc_signing_failures_by(count: u64) {
    SIGNING_FAILURES_TOTAL.inc_by(count);
}

pub fn inc_attestations_refused() {
    ATTESTATIONS_REFUSED_TOTAL.inc();
}

pub fn inc_attestations_refused_by(count: u64) {
    ATTESTATIONS_REFUSED_TOTAL.inc_by(count);
}

pub fn inc_attestation_deadline_missed() {
    ATTESTATION_DEADLINE_MISSED_TOTAL.inc();
}

pub fn inc_blocks_proposed() {
    BLOCKS_PROPOSED_TOTAL.inc();
}

pub fn inc_blocks_broadcast_not_imported() {
    BLOCKS_BROADCAST_NOT_IMPORTED_TOTAL.inc();
}

pub fn inc_builder_registrations_sent(count: usize) {
    BUILDER_REGISTRATIONS_SENT_TOTAL.inc_by(count as u64);
}

pub fn inc_builder_registration_failures() {
    BUILDER_REGISTRATION_FAILURES_TOTAL.inc();
}

pub fn inc_proposer_preferences_published(count: usize) {
    PROPOSER_PREFERENCES_PUBLISHED_TOTAL.inc_by(count as u64);
}

pub fn inc_proposer_preferences_failures() {
    PROPOSER_PREFERENCES_FAILURES_TOTAL.inc();
}

pub fn inc_proposer_preferences_duty_fetch_failures() {
    PROPOSER_PREFERENCES_DUTY_FETCH_FAILURES_TOTAL.inc();
}

pub fn inc_blinded_blocks_proposed() {
    BLINDED_BLOCKS_PROPOSED_TOTAL.inc();
}

pub fn inc_blinded_blocks_unconfirmed() {
    BLINDED_BLOCKS_UNCONFIRMED_TOTAL.inc();
}

pub fn inc_blocks_refused() {
    BLOCKS_REFUSED_TOTAL.inc();
}

pub fn inc_block_proposal_failures() {
    BLOCK_PROPOSAL_FAILURES_TOTAL.inc();
}

pub fn inc_envelopes_published() {
    ENVELOPES_PUBLISHED_TOTAL.inc();
}

pub fn inc_envelope_failures() {
    ENVELOPE_FAILURES_TOTAL.inc();
}

/// How many envelope failures were counted, for tests.
#[cfg(test)]
pub(crate) fn envelope_failures() -> u64 {
    ENVELOPE_FAILURES_TOTAL.get()
}

pub fn inc_payload_attestations_published(count: u64) {
    PAYLOAD_ATTESTATIONS_PUBLISHED_TOTAL.inc_by(count);
}

pub fn inc_payload_attestation_failures() {
    PAYLOAD_ATTESTATION_FAILURES_TOTAL.inc();
}

pub fn inc_sync_committee_messages_published(count: u64) {
    SYNC_COMMITTEE_MESSAGES_PUBLISHED_TOTAL.inc_by(count);
}

pub fn inc_sync_committee_failures() {
    SYNC_COMMITTEE_FAILURES_TOTAL.inc();
}

pub fn inc_sync_contributions_published(count: u64) {
    SYNC_CONTRIBUTIONS_PUBLISHED_TOTAL.inc_by(count);
}

pub fn inc_sync_contribution_failures() {
    SYNC_CONTRIBUTION_FAILURES_TOTAL.inc();
}

pub fn set_sync_duties_held(count: u64) {
    SYNC_DUTIES_HELD.set(count as i64);
}

/// Record how long after a slot's start its block was accepted.
pub fn observe_block_publication_delay(seconds: f64) {
    BLOCK_PUBLICATION_DELAY_SECONDS.observe(seconds);
}

pub fn inc_aggregates_published(count: u64) {
    AGGREGATES_PUBLISHED_TOTAL.inc_by(count);
}

pub fn inc_aggregation_failures() {
    AGGREGATION_FAILURES_TOTAL.inc();
}

pub fn inc_fee_recipient_mismatches() {
    FEE_RECIPIENT_MISMATCHES_TOTAL.inc();
}

pub fn inc_slots_skipped_syncing() {
    SLOTS_SKIPPED_SYNCING_TOTAL.inc();
}

pub fn set_beacon_node_available(available: bool) {
    BEACON_NODE_AVAILABLE.set(i64::from(available));
}

pub fn set_healthy(healthy: bool) {
    HEALTHY.set(i64::from(healthy));
}

pub fn set_doppelganger_detecting(count: u64) {
    DOPPELGANGER_DETECTING.set(count as i64);
}

pub fn inc_doppelganger_check_failures() {
    DOPPELGANGER_CHECK_FAILURES_TOTAL.inc();
}

/// Time one duty's batch of signatures. The returned guard records to
/// `ethlambda_validator_signing_duration_seconds` when dropped; hold it
/// across the `signing::sign_all` call and nothing else, or the sample stops
/// meaning "how long the duty waited for its signatures" and starts meaning
/// that plus whatever else shared the guard's scope.
pub fn time_signing() -> TimingGuard {
    TimingGuard::new(&SIGNING_DURATION_SECONDS)
}

/// Time one request to a remote signer. The returned guard records to
/// `ethlambda_validator_remote_signer_request_duration_seconds` when dropped.
pub fn time_remote_signer_request() -> TimingGuard {
    TimingGuard::new(&REMOTE_SIGNER_REQUEST_DURATION_SECONDS)
}

pub fn time_slashing_protection_write() -> TimingGuard {
    TimingGuard::new(&SLASHING_PROTECTION_WRITE_SECONDS)
}

pub fn inc_slashing_protection_write_failures() {
    SLASHING_PROTECTION_WRITE_FAILURES_TOTAL.inc();
}

/// Count what started one slot's `duty`.
pub fn inc_duty_trigger(duty: Duty, fired: Fired) {
    DUTY_TRIGGERS_TOTAL
        .with_label_values(&[duty.as_str(), fired.as_str()])
        .inc();
}

/// One event stream counted as open, for as long as this is held.
///
/// A guard rather than an increment and a decrement: a reader aborted while
/// its stream is open (`HeadMonitor`'s drop) never reaches the code after the
/// stream ends, but its future's locals are still dropped.
pub struct OpenEventStream(());

impl OpenEventStream {
    pub fn count() -> Self {
        EVENT_STREAMS_OPEN.inc();
        Self(())
    }
}

impl Drop for OpenEventStream {
    fn drop(&mut self) {
        EVENT_STREAMS_OPEN.dec();
    }
}

/// Record how long after a slot's start its attestations were accepted: the
/// last of them, from PQ on, where they go out as they are signed.
pub fn observe_publication_delay(seconds: f64) {
    PUBLICATION_DELAY_SECONDS.observe(seconds);
}

/// Record `votes` attestations accepted `seconds` after their slot started.
pub fn observe_vote_publication_delay(seconds: f64, votes: usize) {
    for _ in 0..votes {
        VOTE_PUBLICATION_DELAY_SECONDS.observe(seconds);
    }
}

/// Record what the clock check last read for the node at `position`.
pub fn set_beacon_node_clock_offset(position: usize, seconds: f64) {
    BEACON_NODE_CLOCK_OFFSET_SECONDS
        .with_label_values(&[position.to_string().as_str()])
        .set(seconds);
}

/// Drop the node at `position`'s clock offset series: it did not answer the
/// probe the check read.
pub fn clear_beacon_node_clock_offset(position: usize) {
    // An error only says there was no series yet.
    let _ = BEACON_NODE_CLOCK_OFFSET_SECONDS.remove_label_values(&[position.to_string().as_str()]);
}

pub fn inc_clock_steps() {
    CLOCK_STEPS_TOTAL.inc();
}

/// A Prometheus endpoint for this process, and `/health`, both answered from
/// `health`.
///
/// Deliberately not `ethlambda-rpc`'s router: reaching that would put the
/// blockchain and storage crates, and RocksDB with them, on a process that
/// only signs attestations.
pub fn router(health: std::sync::Arc<crate::client_health::ClientHealth>) -> axum::Router {
    use std::sync::Arc;

    use axum::extract::State;
    use axum::response::IntoResponse;
    use axum::routing::get;

    use crate::client_health::ClientHealth;

    async fn serve(State(health): State<Arc<ClientHealth>>) -> impl IntoResponse {
        // The gauges that mirror `/health`, from the report it would answer
        // now, before the series are read.
        crate::client_health::publish(&health.report());
        match ethlambda_metrics::gather_default_metrics() {
            Ok(body) => (
                [(
                    axum::http::header::CONTENT_TYPE,
                    "text/plain; version=0.0.4",
                )],
                body,
            )
                .into_response(),
            Err(err) => {
                tracing::warn!(%err, "Failed to gather metrics");
                axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }

    /// `200` when the client can do its duties, `503` when it cannot or has
    /// not started yet, with the checks behind the answer. See
    /// `crate::client_health`.
    async fn report(State(health): State<Arc<ClientHealth>>) -> impl IntoResponse {
        let report = health.report();
        (report.status_code(), axum::Json(report))
    }

    axum::Router::new()
        .route("/metrics", get(serve))
        .route("/health", get(report))
        .with_state(health)
}
