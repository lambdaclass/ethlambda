//! PQ aggregation for this node's validator client.
//!
//! A PQ aggregator proves its committee's signatures instead of aggregating
//! them (PQ `validator.md`, "Aggregate stark"), and proving takes leanVM
//! seconds, too long to run inside the `aggregate_attestation` request. So,
//! as Lighthouse's PQ branch does, the node proves ahead: the validator
//! client names the committees it aggregates for through
//! `beacon_committee_subscriptions`, the node collects their validated votes'
//! signatures ([`ethlambda_storage::pools::PqSignaturePool`]), and proves
//! each committee's at its aggregator's cutoff.
//!
//! The aggregators of a committee are staggered by their seat in its
//! aggregation committee (PQ `validator.md`, "Construct aggregate"): the one
//! at `position` stops collecting at `get_aggregation_cutoff_ms(position)` and
//! broadcasts at `get_aggregate_due_ms(position)`. The task here wakes at
//! each seat's cutoff in turn, proves what was collected for the committees
//! one of this node's validators holds that seat in (unless an earlier seat
//! of this node already proved every vote collected), and ends the slot's
//! collection after the last seat's. The endpoint then answers with what was
//! proved, and the aggregate also goes into the pool block production packs
//! from, since gossip never hands a node its own messages.
//!
//! A proof that is not ready by its seat's broadcast time is discarded, and
//! proving takes time in proportion to the signatures proved. So a committee
//! that collected more than the time left can hold is proved in part: as many
//! signatures as [`signatures_that_fit`] at the rate this host's earlier
//! proofs ran at ([`proving_rate`]). An aggregate of some of a committee's
//! attesters is a valid one, where a late proof of all of them is nothing.
//! And no proof is started with less time left than the smallest ones take,
//! since a proof costs something whatever it holds.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ethlambda_state_transition::beacon::{
    fork_choice::{get_aggregation_cutoff_ms, get_pq_aggregate_due_ms},
    helpers::{
        accessors::CommitteeCacheExt as _,
        pq::{get_aggregation_committee, get_attestation_statements},
    },
};
use ethlambda_storage::{
    Store,
    pools::{CommitteeSignatures, PooledPqAggregate},
};
use ethlambda_telemetry::pq_events::duty::SeatResult;
use ethlambda_types::beacon::{
    config::Config,
    constants::AGGREGATORS_PER_COMMITTEE,
    containers::{BeaconState, pq},
    fork::ForkName,
    primitives::Slot,
    signing::compute_epoch_at_slot,
};
use ethlambda_types::primitives::HashTreeRoot;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::beacon::validator::head;
use crate::metrics::{self, PqCommitteeProof};

/// What one signature of a committee proof costs this host's prover, learned
/// from the committee proofs it makes.
///
/// Process-wide, as the prover is. Proving time grows close to linearly with
/// the signatures proved (about 2 ms each on 14 cores of an Apple M4 Max,
/// from 128 signatures to 2,048), so one figure tells how many fit a window.
///
/// A proof of a few signatures does not follow that line: what it costs
/// whatever its size outweighs its signatures. Those proofs tell a second
/// figure instead, what a small proof takes, below which no proof is started.
mod proving_rate {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    /// The rate assumed until a proof was timed: slower than the hosts it was
    /// measured on, so that a node's first large committee is proved in a
    /// part that fits and not in a whole that may not.
    pub(super) const DEFAULT_MICROS_PER_SIGNATURE: u64 = 3_000;

    /// The fewest signatures a proof needs for its time to count: below it,
    /// what a proof costs whatever its size outweighs the signatures'.
    pub(super) const MIN_SAMPLE_SIGNATURES: usize = 64;

    /// The slowest rate kept. A seat's window still holds a few signatures
    /// at it, so a proof is still made, and can show the host is faster. A
    /// rate at which none fit would leave no proof to correct it.
    pub(super) const MAX_MICROS_PER_SIGNATURE: u64 = 100_000;

    /// The longest a small proof is taken to cost, so that one that waited
    /// seconds for the prover does not stop every proof a seat has not most
    /// of its window for. More than a proof of 128 signatures took on the
    /// host the rate was measured on (0.3 s).
    pub(super) const MAX_SMALL_PROOF_MICROS: u64 = 500_000;

    /// Zero until a proof was timed.
    static MICROS_PER_SIGNATURE: AtomicU64 = AtomicU64::new(0);

    /// What a proof below [`MIN_SAMPLE_SIGNATURES`] takes. Zero until one
    /// was timed.
    static SMALL_PROOF_MICROS: AtomicU64 = AtomicU64::new(0);

    pub(super) fn micros_per_signature() -> u64 {
        match MICROS_PER_SIGNATURE.load(Ordering::Relaxed) {
            0 => DEFAULT_MICROS_PER_SIGNATURE,
            rate => rate,
        }
    }

    /// Take a proof of `signatures` that took `proving` into the rate, and
    /// a small one into what a small proof takes. `cut_to_fit` says the rate
    /// left some of what was collected out of it.
    pub(super) fn observe(signatures: usize, proving: Duration, cut_to_fit: bool) {
        let current = MICROS_PER_SIGNATURE.load(Ordering::Relaxed);
        if let Some(rate) = updated(current, signatures, proving, cut_to_fit) {
            MICROS_PER_SIGNATURE.store(rate, Ordering::Relaxed);
        }
        if (1..MIN_SAMPLE_SIGNATURES).contains(&signatures) {
            let current = SMALL_PROOF_MICROS.load(Ordering::Relaxed);
            let small_proof = small_proof_updated(current, proving);
            SMALL_PROOF_MICROS.store(small_proof, Ordering::Relaxed);
        }
    }

    /// Whether `usable` is time enough for a proof, however few signatures
    /// it holds: at least what a small proof takes.
    ///
    /// A refusal lowers that figure a little (see [`after_refusal`]), so
    /// the answer is not the same forever.
    pub(super) fn holds_a_proof(usable: Duration) -> bool {
        let current = SMALL_PROOF_MICROS.load(Ordering::Relaxed);
        if usable.as_micros() >= u128::from(current) {
            return true;
        }
        SMALL_PROOF_MICROS.store(after_refusal(current), Ordering::Relaxed);
        false
    }

    /// What a small proof takes after one that took `proving`, from
    /// `current` (zero for none yet).
    ///
    /// The other way round from the rate. A faster proof is believed at
    /// once: no proof is faster than what every proof costs, and one that
    /// waited for the prover reads as slow. A slower one is believed by
    /// half, so a host that is slow is learned in a few proofs.
    pub(super) fn small_proof_updated(current: u64, proving: Duration) -> u64 {
        let micros = u64::try_from(proving.as_micros()).unwrap_or(u64::MAX);
        let observed = micros.clamp(1, MAX_SMALL_PROOF_MICROS);
        match current {
            0 => observed,
            current if observed <= current => observed,
            current => current.midpoint(observed),
        }
    }

    /// What a small proof is taken to cost after that figure, `current`,
    /// stopped a proof from being started: an eighth less, down to none.
    ///
    /// The figure is only corrected by proofs, and it stops the very proofs
    /// that would correct it. Unless it gave way, one small proof that
    /// waited for the prover would stop every later one a seat has little
    /// time for. On a host where the figure is right, this lets one such
    /// proof in every few be started, and end late.
    pub(super) fn after_refusal(current: u64) -> u64 {
        current.saturating_sub((current / 8).max(1))
    }

    /// The rate after a proof of `signatures` that took `proving`, from
    /// `current` (zero for none yet), or `None` if the proof does not tell.
    ///
    /// A slower proof is believed at once and a faster one by half: a proof
    /// that waited for the prover, which makes one at a time, reads as a
    /// slow one, and the cost of thinking the host fast is a late proof.
    ///
    /// A proof below [`MIN_SAMPLE_SIGNATURES`] tells nothing, with one
    /// exception. A rate slow enough cuts every proof below that size, and
    /// would then never be corrected: one proof that waited seconds for the
    /// prover would shrink the node's aggregates until it restarts. So a
    /// small proof the rate cut (`cut_to_fit`) counts when it ran faster
    /// than the rate, by half like any faster proof. Its figure includes
    /// what a proof costs whatever its size, so it errs on the slow side.
    pub(super) fn updated(
        current: u64,
        signatures: usize,
        proving: Duration,
        cut_to_fit: bool,
    ) -> Option<u64> {
        if signatures == 0 {
            return None;
        }
        let micros = u64::try_from(proving.as_micros()).unwrap_or(u64::MAX);
        let observed = (micros / signatures as u64).clamp(1, MAX_MICROS_PER_SIGNATURE);
        if signatures < MIN_SAMPLE_SIGNATURES {
            let corrects = cut_to_fit && current != 0 && observed < current;
            return corrects.then(|| current.midpoint(observed));
        }
        Some(match current {
            0 => observed,
            current if observed >= current => observed,
            current => current.midpoint(observed),
        })
    }
}

/// The share of the time left before a seat's broadcast that its next proof
/// is sized for. The rest is for what the rate does not tell: one round took
/// up to a fifth longer than another of the same size when measured, larger
/// proofs cost a little more per signature, and the statements are assembled
/// before the proof starts.
const PROVING_WINDOW_SHARE: (u32, u32) = (3, 4);

/// The part of `remaining` a proof is sized for, see [`PROVING_WINDOW_SHARE`].
fn usable(remaining: Duration) -> Duration {
    let (share, of) = PROVING_WINDOW_SHARE;
    remaining * share / of
}

/// How many signatures a proof can hold and still be ready in `remaining`, at
/// `micros_per_signature`.
fn signatures_that_fit(remaining: Duration, micros_per_signature: u64) -> usize {
    let fit = usable(remaining).as_micros() / u128::from(micros_per_signature.max(1));
    usize::try_from(fit).unwrap_or(usize::MAX)
}

/// How much of what a committee collected for one vote a seat proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Portion {
    /// Every signature: they fit.
    All,
    /// This many of them, which is what fits.
    Part(usize),
    /// None: no more fit than an earlier seat of this node proved already.
    /// The pools keep the aggregate with the most attesters, so another part
    /// no larger is of no use to anyone.
    NoMoreThanHeld,
    /// None: no time is left, or less than a proof takes.
    NoTime,
}

/// What to prove of `collected` signatures when `fits` of them fit the time
/// left and this node holds a proof of `held` of them.
fn portion_to_prove(collected: usize, fits: usize, held: usize) -> Portion {
    if fits == 0 {
        Portion::NoTime
    } else if fits >= collected {
        Portion::All
    } else if fits <= held {
        Portion::NoMoreThanHeld
    } else {
        Portion::Part(fits)
    }
}

/// Start proving PQ aggregates at every aggregator's cutoff, if the network
/// schedules PQ. Stops with `shutdown`.
pub(crate) fn spawn(store: Store, shutdown: CancellationToken) {
    let config = store.config();
    if config.fork_epoch(ForkName::Pq) == u64::MAX {
        return;
    }
    tokio::spawn(async move {
        // Never a slot already sealed, even if the wall clock reads a hair
        // short of the cutoff it just slept until.
        let mut next = 0;
        loop {
            let slot = next_slot_to_seal(&config, now_ms()).max(next);
            next = slot + 1;
            for position in 0..AGGREGATORS_PER_COMMITTEE {
                let cutoff =
                    slot_start_ms(&config, slot) + get_aggregation_cutoff_ms(position, &config);
                let wait = Duration::from_millis(cutoff.saturating_sub(now_ms()));
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = tokio::time::sleep(wait) => {}
                }
                if config.fork_at_epoch(compute_epoch_at_slot(slot)) == ForkName::Pq {
                    prove_seat(&store, &config, slot, position).await;
                }
            }
            // The last seat's cutoff has passed: nothing more is collected.
            store.pq_signature_pool().seal(slot);
        }
    });
}

/// The committees of `slot` in which one of this node's aggregators holds
/// seat `position` of the aggregation committee, as `state` names them.
fn committees_at_seat(
    store: &Store,
    state: &BeaconState,
    slot: Slot,
    position: u64,
) -> Vec<(u64, u64)> {
    // Bound first, so the pool's lock is not held while committees are read.
    let aggregators = store.pq_signature_pool().aggregators(slot);
    aggregators
        .into_iter()
        .filter_map(|(committee, validators)| {
            let members = get_aggregation_committee(state, slot, committee).ok()?;
            let member = *members.get(position as usize)?;
            validators.contains(&member).then_some((committee, member))
        })
        .collect()
}

pub(crate) fn schedule_committee_duty(
    config: &Config,
    state: &BeaconState,
    store: &Store,
    slot: Slot,
    committee_index: u64,
    position: u64,
    validator_index: u64,
) -> Option<(ethlambda_telemetry::pq_events::Reference, u64)> {
    if !ethlambda_telemetry::pq_events::is_enabled() {
        return None;
    }
    let epoch = compute_epoch_at_slot(slot);
    let epoch_committees = store.committee_cache().committees(state, epoch);
    let committee = epoch_committees.committee(slot, committee_index).ok()?;
    let committees_per_slot = epoch_committees.committees_per_slot();
    let start_ms = slot_start_ms(config, slot);
    let collection_ns =
        u128::from(start_ms.saturating_add(get_aggregation_cutoff_ms(position, config)))
            .saturating_mul(1_000_000);
    let broadcast_ns =
        u128::from(start_ms.saturating_add(get_pq_aggregate_due_ms(position, config)))
            .saturating_mul(1_000_000);
    ethlambda_telemetry::pq_events::duty::schedule(
        ethlambda_telemetry::pq_events::duty::committee_key(slot, committee_index, position),
        serde_json::json!({
            "kind": "committee",
            "slot": slot,
            "collection_unix_ns": collection_ns.to_string(),
            "scheduled_publish_unix_ns": broadcast_ns.to_string(),
            "aggregator_position": position,
            "committee_index": committee_index,
            "committee_members": committee.len(),
            "committees_per_slot": committees_per_slot,
        }),
        Some(validator_index),
    )
}

/// Prove what `slot` collected for the committees whose aggregator at
/// `position` is this node's, before that aggregator's broadcast time.
async fn prove_seat(store: &Store, config: &Config, slot: Slot, position: u64) {
    if store.pq_signature_pool().aggregators(slot).is_empty() {
        return;
    }
    let deadline_ms = slot_start_ms(config, slot) + get_pq_aggregate_due_ms(position, config);
    // The same cutoff for telemetry: a duty abandoned below was abandoned at it.
    let deadline_ns = deadline_ms.saturating_mul(1_000_000);
    let budget = deadline_ms.saturating_sub(now_ms());
    let deadline = Instant::now() + Duration::from_millis(budget);
    let slot_start = slot_start_ms(config, slot);
    let store = store.clone();
    let cfg = config.clone();
    let spawned = Instant::now();
    let job = tokio::task::spawn_blocking(move || {
        // Time spent waiting for a blocking thread, which comes out of the
        // budget like the proving does.
        let queued_ms = spawned.elapsed().as_millis() as u64;
        let started = Instant::now();
        let state = match head(&store) {
            Ok((_, state)) => state,
            Err(err) => {
                warn!(%slot, position, ?err, "Could not read the head state to prove this seat's PQ aggregates");
                return;
            }
        };
        let seated = committees_at_seat(&store, &state, slot, position);
        if seated.is_empty() {
            return;
        }
        let mut duty_by_committee = std::collections::HashMap::new();
        if ethlambda_telemetry::pq_events::is_enabled() {
            for &(committee, validator) in &seated {
                if let Some(dref) = schedule_committee_duty(
                    &cfg, &state, &store, slot, committee, position, validator,
                ) {
                    duty_by_committee.insert(committee, dref);
                }
            }
        }
        let committee_indices: Vec<u64> = seated.iter().map(|&(c, _)| c).collect();
        let state_ms = started.elapsed().as_millis() as u64;
        let all_groups = store
            .pq_signature_pool()
            .collected(slot, &committee_indices);
        // Collection closes at this snapshot: a vote arriving later is not in
        // what the seat proves.
        if let Some(closed) = ethlambda_telemetry::pq_events::point() {
            for &(committee, _) in &seated {
                let key =
                    ethlambda_telemetry::pq_events::duty::committee_key(slot, committee, position);
                ethlambda_telemetry::pq_events::duty::details(
                    &key,
                    serde_json::json!({ "collection_closed": closed }),
                );
            }
        }
        // A committee seated here that collected no vote has no group, and
        // so nothing to prove: it is counted on its own below, or a quiet
        // committee would leave no trace of the duty at all.
        let seen_committees: std::collections::HashSet<u64> =
            all_groups.iter().map(|g| g.committee_index).collect();
        let quiet: Vec<u64> = committee_indices
            .iter()
            .copied()
            .filter(|committee| !seen_committees.contains(committee))
            .collect();
        if ethlambda_telemetry::pq_events::is_enabled() {
            for &committee in &quiet {
                let key =
                    ethlambda_telemetry::pq_events::duty::committee_key(slot, committee, position);
                ethlambda_telemetry::pq_events::duty::details(
                    &key,
                    serde_json::json!({ "available_signers": 0, "selected_signers": 0 }),
                );
                ethlambda_telemetry::pq_events::duty::complete(&key, "no_inputs", "no_inputs");
            }
        }
        let no_inputs = quiet.len();
        // One aggregate is due per vote a committee collected signatures
        // for: its attesters can disagree within a slot, and each vote is
        // proved on its own.
        let aggregates = all_groups.len();
        let mut groups = Vec::with_capacity(all_groups.len());
        // What became of each committee's vote groups: its duty is sealed
        // once, on all of them (see `note_group`).
        let mut fates: HashMap<u64, SeatResult> = HashMap::new();
        // What an earlier seat of this node already proved in full is not
        // proved again: see `PqSignaturePool::is_proven`.
        for group in all_groups {
            if store.pq_signature_pool().is_proven(&group) {
                note_group(
                    &mut fates,
                    group.committee_index,
                    group.signatures.len(),
                    None,
                    |fate| fate.suppressed = true,
                );
            } else {
                groups.push(group);
            }
        }
        let mut already_proven = aggregates - groups.len();
        let signatures: usize = groups.iter().map(|group| group.signatures.len()).sum();
        // The larger groups first, in case not every one fits before the
        // deadline.
        groups.sort_by_key(|group| std::cmp::Reverse(group.signatures.len()));
        let (mut proved, mut failed, mut late) = (0usize, 0usize, 0usize);
        // Signatures collected and left out of a proof that was made, for
        // the proof to be ready in time.
        let mut left_out = 0usize;
        let mut prove_ms_total = 0u64;
        let mut group_iter = groups.into_iter();
        while let Some(group) = group_iter.next() {
            let committee = group.committee_index;
            let collected = group.signatures.len();
            // A proof of everything collected may not be ready in time: only
            // as many signatures as the time left holds are proved then.
            let remaining = deadline.saturating_duration_since(Instant::now());
            let rate = proving_rate::micros_per_signature();
            let at_rate = signatures_that_fit(remaining, rate);
            // The rate is of proofs large enough to follow it. A proof of a
            // few signatures takes longer than the rate says, and one started
            // with less time left than that would only end late.
            let too_short = at_rate > 0 && !proving_rate::holds_a_proof(usable(remaining));
            let fits = if too_short { 0 } else { at_rate };
            // What an earlier seat of this node proved of this vote, which
            // matters only when not everything fits.
            let held = if fits < collected {
                store
                    .pq_signature_pool()
                    .proven(slot, HashTreeRoot::hash_tree_root(&group.data), committee)
                    .map_or(0, |held| held.attesting_indices.len())
            } else {
                0
            };
            let limit = match portion_to_prove(collected, fits, held) {
                Portion::All => collected,
                Portion::Part(limit) => {
                    info!(
                        %slot,
                        committee,
                        position,
                        collected,
                        proving = limit,
                        remaining_ms = remaining.as_millis() as u64,
                        micros_per_signature = rate,
                        "Proving part of a committee's signatures: all of them would not be ready in time"
                    );
                    limit
                }
                Portion::NoMoreThanHeld => {
                    debug!(
                        %slot,
                        committee,
                        position,
                        collected,
                        held,
                        fits,
                        "No more of this committee's signatures fit than this node already proved"
                    );
                    already_proven += 1;
                    note_group(&mut fates, committee, collected, None, |fate| {
                        fate.suppressed = true
                    });
                    continue;
                }
                Portion::NoTime => {
                    if budget == 0 {
                        warn!(%slot, position, "No time left to prove this seat's PQ aggregates");
                    } else if too_short {
                        // Not a warning: with several votes to prove, the
                        // last of a seat are often left with a moment.
                        debug!(
                            %slot,
                            position,
                            remaining_ms = remaining.as_millis() as u64,
                            "Less time is left than a PQ aggregate takes to prove, with committees left to prove"
                        );
                    } else {
                        warn!(%slot, position, "The PQ aggregate deadline is here with committees left to prove");
                    }
                    let missed =
                        |fate: &mut SeatResult| fate.missed_deadline_unix_ns = Some(deadline_ns);
                    note_group(&mut fates, committee, collected, None, missed);
                    for rem in group_iter {
                        note_group(
                            &mut fates,
                            rem.committee_index,
                            rem.signatures.len(),
                            None,
                            missed,
                        );
                    }
                    break;
                }
            };
            let duty_ref = duty_by_committee.get(&committee).cloned();
            let committee_started = Instant::now();
            let result = prove_committee(&store, &state, group, limit, duty_ref);
            let took_ms = committee_started.elapsed().as_millis() as u64;
            let on_time = Instant::now() < deadline;
            // Every proof made, late ones too: a late one is what the seat's
            // window could not hold.
            if let Ok((aggregate, proving, _)) = &result {
                let cut_to_fit = limit < collected;
                proving_rate::observe(aggregate.attesting_indices.len(), *proving, cut_to_fit);
                let proof = PqCommitteeProof {
                    proving: *proving,
                    ready_offset: Duration::from_millis(now_ms().saturating_sub(slot_start)),
                    signatures: aggregate.attesting_indices.len(),
                    proof_bytes: aggregate.proof.len(),
                };
                metrics::observe_pq_committee_proof(position, &proof);
            }
            match result {
                Ok((aggregate, proving, plan)) if on_time => {
                    let prove_ms = proving.as_millis() as u64;
                    proved += 1;
                    prove_ms_total += prove_ms;
                    left_out += collected.saturating_sub(aggregate.attesting_indices.len());
                    info!(
                        %slot,
                        committee,
                        position,
                        attesters = aggregate.attesting_indices.len(),
                        collected,
                        proof_bytes = aggregate.proof.len(),
                        prove_ms,
                        took_ms,
                        "Proved a PQ aggregate"
                    );
                    // The duty awaits this aggregate from before anyone can ask
                    // for it, so no answer about it finds the duty unaware.
                    let selected = aggregate.attesting_indices.len();
                    if ethlambda_telemetry::pq_events::is_enabled() {
                        ethlambda_telemetry::pq_events::duty::await_broadcast(
                            &ethlambda_telemetry::pq_events::duty::committee_key(
                                slot, committee, position,
                            ),
                            &aggregate.proof,
                            collected,
                            selected,
                        );
                    }
                    note_group(&mut fates, committee, collected, Some(selected), |fate| {
                        fate.proved += 1
                    });
                    store.pq_aggregate_pool().insert((*aggregate).clone());
                    store.pq_signature_pool().insert_proven(aggregate.clone());
                    if let Some(plan) = plan
                        && let Some(op) = plan.ready("committee")
                    {
                        ethlambda_telemetry::pq_events::duty::remember_result(&aggregate.proof, op);
                    }
                }
                Ok((aggregate, proving, plan)) => {
                    let prove_ms = proving.as_millis() as u64;
                    late += 1;
                    prove_ms_total += prove_ms;
                    if let Some(plan) = plan {
                        plan.discard("discarded_late", "deadline");
                    }
                    let missed =
                        |fate: &mut SeatResult| fate.missed_deadline_unix_ns = Some(deadline_ns);
                    note_group(&mut fates, committee, collected, None, missed);
                    warn!(
                        %slot,
                        committee,
                        position,
                        attesters = aggregate.attesting_indices.len(),
                        prove_ms,
                        took_ms,
                        "A PQ aggregate was proved after its deadline"
                    );
                    for rem in group_iter {
                        note_group(
                            &mut fates,
                            rem.committee_index,
                            rem.signatures.len(),
                            None,
                            missed,
                        );
                    }
                    break;
                }
                Err(err) => {
                    failed += 1;
                    note_group(&mut fates, committee, collected, None, |fate| {
                        fate.failed = true
                    });
                    debug!(
                        %slot,
                        committee,
                        position,
                        signatures = collected,
                        took_ms,
                        %err,
                        "Could not prove a PQ aggregate"
                    );
                }
            }
        }
        for (committee, result) in fates {
            ethlambda_telemetry::pq_events::duty::seal(
                &ethlambda_telemetry::pq_events::duty::committee_key(slot, committee, position),
                result,
            );
        }
        let unproved = aggregates - already_proven - proved - failed - late;
        let outcomes = [
            ("proved", proved),
            ("late", late),
            ("failed", failed),
            ("already_proven", already_proven),
            ("unproved", unproved),
            ("no_inputs", no_inputs),
        ];
        for (outcome, count) in outcomes {
            metrics::inc_pq_committee_proofs(position, outcome, count as u64);
        }
        metrics::inc_pq_committee_signatures_left_out(position, left_out as u64);
        // One line for the seat's whole proving pass: what leanVM was asked
        // for, what it cost, and what the budget left undone.
        info!(
            %slot,
            position,
            committees = seated.len(),
            aggregates,
            signatures,
            left_out,
            proved,
            already_proven,
            failed,
            late,
            unproved,
            no_inputs,
            queued_ms,
            state_ms,
            prove_ms = prove_ms_total,
            took_ms = started.elapsed().as_millis() as u64,
            budget_ms = budget,
            "Finished proving this seat's PQ aggregates"
        );
    });
    let _ = job.await;
}

/// Count one vote group of `committee` toward its duty's seat result, when
/// telemetry is on: `available` signers collected, `selected` of them proved
/// on time, and `fate` the rest of what became of it.
fn note_group(
    fates: &mut HashMap<u64, SeatResult>,
    committee: u64,
    available: usize,
    selected: Option<usize>,
    fate: impl FnOnce(&mut SeatResult),
) {
    if !ethlambda_telemetry::pq_events::is_enabled() {
        return;
    }
    let result = fates.entry(committee).or_default();
    result.groups += 1;
    result.single = Some((available, selected));
    fate(result);
}

/// The network aggregate of `group`'s committee and the proof of its
/// signatures, over the committee `state` assigns: bits at the attesters'
/// positions, signatures in committee order, which is the order
/// `get_attestation_statements` lists their keys in.
///
/// At most `limit` signatures are proved, the first in committee order: what
/// the seat's window holds, when the committee collected more.
///
/// Also returns how long the proof itself took: the rest of the call is
/// reading the committee and assembling the statements.
fn prove_committee(
    store: &Store,
    state: &BeaconState,
    group: CommitteeSignatures,
    limit: usize,
    duty_ref: Option<(ethlambda_telemetry::pq_events::Reference, u64)>,
) -> Result<
    (
        Arc<PooledPqAggregate>,
        Duration,
        Option<ethlambda_telemetry::pq_events::proof::Plan>,
    ),
    String,
> {
    let committees = store.committee_cache();
    let epoch_committees = committees.committees(state, group.data.target.epoch);
    let committee = epoch_committees
        .committee(group.data.slot, group.committee_index)
        .map_err(|err| err.to_string())?;
    let committees_per_slot = epoch_committees.committees_per_slot();
    let mut aggregation_bits = pq::AggregationBits::with_length(committee.len());
    let mut attesting_indices = Vec::new();
    let mut signatures = Vec::new();
    for (position, &validator) in committee.iter().enumerate() {
        if signatures.len() >= limit {
            break;
        }
        if let Some(signature) = group.signatures.get(&validator) {
            aggregation_bits
                .set(position, true)
                .map_err(|_| "a position past the committee".to_string())?;
            attesting_indices.push(validator);
            signatures.push(signature.0.to_vec());
        }
    }
    if signatures.is_empty() {
        return Err("no collected signature belongs to the committee".into());
    }
    let sig_count = signatures.len();
    let mut committee_bits = pq::CommitteeBits::default();
    committee_bits
        .set(group.committee_index as usize, true)
        .map_err(|_| "a committee index past MAX_COMMITTEES_PER_SLOT_PQ".to_string())?;
    let attestation = pq::Attestation {
        aggregation_bits,
        data: group.data,
        committee_bits,
    };
    let statements = get_attestation_statements(state, &attestation, &committees)
        .map_err(|err| err.to_string())?;
    let plan = if let Some(dref) = duty_ref
        && ethlambda_telemetry::pq_events::is_enabled()
    {
        ethlambda_telemetry::pq_events::proof::Plan::new(
            ethlambda_telemetry::pq_events::Mode::Production,
            serde_json::json!({
                "kind": "committee",
                "purpose": "committee_duty",
                "vote_slot": group.data.slot,
                "committee_index": group.committee_index,
                "committees_per_slot": committees_per_slot,
                "committee_members": committee.len(),
                "signatures": sig_count,
            }),
            Some(dref),
        )
    } else {
        None
    };
    let proving = Instant::now();
    let proof = ethlambda_state_transition::beacon::helpers::pq::prove_aggregates(
        &statements,
        &[signatures],
    )
    .map_err(|err| err.to_string())?;
    let proving = proving.elapsed();
    if let Some(ref p) = plan {
        p.set_claims(serde_json::json!({ "output_unique": sig_count }));
    }
    // Read in committee order above, the order the proof pairs them in.
    let signers = attesting_indices.clone();
    attesting_indices.sort_unstable();
    let aggregate = Arc::new(PooledPqAggregate {
        attestation,
        committee_index: group.committee_index,
        attesting_indices,
        signers,
        proof: proof
            .try_into()
            .map_err(|_| "the proof exceeds MAX_STARK_PROOF_SIZE".to_string())?,
    });
    Ok((aggregate, proving, plan))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

fn slot_start_ms(config: &Config, slot: Slot) -> u64 {
    config
        .genesis_time
        .saturating_mul(1000)
        .saturating_add(slot.saturating_mul(config.slot_duration_ms))
}

/// The first slot whose signatures are still being collected at `now_ms`:
/// slot 0 before genesis, then the wall clock's slot until its last seat's
/// collection cutoff and the next one after it. Taking the wall clock's slot
/// plus one skipped slot 0 on a node started before genesis, whose
/// aggregators' votes were then never proved.
fn next_slot_to_seal(config: &Config, now_ms: u64) -> Slot {
    let genesis_ms = config.genesis_time.saturating_mul(1000);
    let Some(elapsed) = now_ms.checked_sub(genesis_ms) else {
        return 0;
    };
    let slot = elapsed / config.slot_duration_ms.max(1);
    let last_cutoff = slot_start_ms(config, slot)
        + get_aggregation_cutoff_ms(AGGREGATORS_PER_COMMITTEE - 1, config);
    if now_ms < last_cutoff { slot } else { slot + 1 }
}

#[cfg(test)]
mod tests {
    use ethlambda_metrics::series_value;
    use ethlambda_state_transition::beacon::helpers::pq::initialize_aggregation_committee_window;
    use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
    use ethlambda_types::beacon::containers::shared::{AttestationData, Checkpoint};
    use ethlambda_types::beacon::primitives::Root;

    use super::*;
    use crate::test_utils::{beacon_store_at, beacon_store_with_config};

    /// Held by every test that drives [`prove_seat`], so one proving pass
    /// runs at a time. The metrics are the process's, and the proof size and
    /// signature histograms carry no `position` label to tell two passes
    /// apart: a test reading them while another's pass ran would count that
    /// one's proofs as its own.
    static PROVING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A proof is sized for three quarters of the time left: at 2 ms a
    /// signature, a seat's whole 2.4 s window holds 900 of the 2,048 a single
    /// committee per slot collects on a 65,536-validator network, and all of
    /// the 128 that sixteen committees collect.
    #[test]
    fn a_proof_is_sized_for_the_time_left() {
        let window = Duration::from_millis(2_400);
        assert_eq!(signatures_that_fit(window, 2_000), 900);
        assert_eq!(signatures_that_fit(window / 2, 2_000), 450);
        assert_eq!(signatures_that_fit(Duration::ZERO, 2_000), 0);
        // A rate of zero is not divided by.
        assert_eq!(signatures_that_fit(window, 0), 1_800_000);

        assert_eq!(portion_to_prove(128, 900, 0), Portion::All);
        assert_eq!(portion_to_prove(900, 900, 0), Portion::All);
        assert_eq!(portion_to_prove(2_048, 900, 0), Portion::Part(900));
        // A later seat of this node, with less or as much time: another part
        // no larger than the one held is not proved.
        assert_eq!(portion_to_prove(2_048, 900, 900), Portion::NoMoreThanHeld);
        assert_eq!(portion_to_prove(2_048, 700, 900), Portion::NoMoreThanHeld);
        // With more time it proves a larger part, which replaces the held one.
        assert_eq!(portion_to_prove(2_048, 1_000, 900), Portion::Part(1_000));
        assert_eq!(portion_to_prove(2_048, 0, 0), Portion::NoTime);
        assert_eq!(portion_to_prove(2_048, 0, 900), Portion::NoTime);
    }

    /// The rate is what the host's proofs ran at: a slower proof is believed
    /// at once, a faster one by half, and one too small to tell not at all.
    #[test]
    fn the_proving_rate_follows_the_proofs_made() {
        use proving_rate::{
            DEFAULT_MICROS_PER_SIGNATURE, MAX_MICROS_PER_SIGNATURE, MIN_SAMPLE_SIGNATURES, updated,
        };
        let second = Duration::from_secs(1);

        // The first timed proof replaces the assumption, either way.
        assert_eq!(updated(0, 1_000, 2 * second, false), Some(2_000));
        assert_eq!(updated(0, 1_000, 5 * second, false), Some(5_000));
        // Slower than thought: believed at once.
        assert_eq!(updated(2_000, 1_000, 3 * second, false), Some(3_000));
        // Faster than thought: half way.
        assert_eq!(updated(3_000, 1_000, 2 * second, false), Some(2_500));
        // A handful of signatures cost what any proof costs.
        let few = MIN_SAMPLE_SIGNATURES - 1;
        let sixty_ms = Duration::from_millis(60);
        assert_eq!(updated(2_000, few, sixty_ms, false), None);
        assert!(updated(2_000, MIN_SAMPLE_SIGNATURES, sixty_ms, false).is_some());
        assert_eq!(updated(2_000, 0, sixty_ms, true), None);
        // An instant proof (the reference backend's) still leaves a rate.
        assert_eq!(updated(0, 1_000, Duration::ZERO, false), Some(1));
        // However long a proof took, the rate leaves a window a proof to
        // make.
        let stuck = updated(0, MIN_SAMPLE_SIGNATURES, 3_600 * second, false);
        assert_eq!(stuck, Some(MAX_MICROS_PER_SIGNATURE));
        let window = Duration::from_millis(2_400);
        assert!(signatures_that_fit(window, MAX_MICROS_PER_SIGNATURE) > 0);

        // The assumption is on the slow side of what was measured (about
        // 2 ms a signature), and leaves a first proof a part worth making.
        let first = signatures_that_fit(window, DEFAULT_MICROS_PER_SIGNATURE);
        assert_eq!(first, 600);
    }

    /// A proof of a few signatures takes what any proof takes, whatever the
    /// rate says they cost: the first of them is believed, a faster one at
    /// once and a slower one by half, and no proof is started in less.
    #[test]
    fn what_a_small_proof_takes_follows_the_small_proofs_made() {
        use proving_rate::{MAX_SMALL_PROOF_MICROS, after_refusal, small_proof_updated};
        let ms = Duration::from_millis;

        assert_eq!(small_proof_updated(0, ms(150)), 150_000);
        // No proof is faster than what every proof costs.
        assert_eq!(small_proof_updated(150_000, ms(70)), 70_000);
        // A slower one may have waited for the prover.
        assert_eq!(small_proof_updated(70_000, ms(150)), 110_000);
        // An instant proof (the reference backend's) still leaves a figure.
        assert_eq!(small_proof_updated(0, Duration::ZERO), 1);
        // However long one waited, a seat's whole window still holds a proof.
        let stuck = small_proof_updated(0, Duration::from_secs(3_600));
        assert_eq!(stuck, MAX_SMALL_PROOF_MICROS);
        let window = Duration::from_millis(2_400);
        assert!(usable(window).as_micros() >= u128::from(stuck));

        // A vote a seat is left 150 ms for, of which it sizes a proof for
        // 112: 30 signatures fit at 2 ms each, and the proof takes 150 ms,
        // which is late. Seat after seat the rate says the same. What that
        // proof took says no to the next.
        let left = usable(ms(150));
        assert_eq!(signatures_that_fit(ms(150), 2_000), 56);
        let mut small_proof = 0;
        let mut late = 0;
        while left.as_micros() >= u128::from(small_proof) {
            small_proof = small_proof_updated(small_proof, ms(150));
            late += 1;
        }
        assert_eq!(late, 1, "{small_proof}");

        // A figure that stops a proof gives way, so one a slow proof left
        // too high does not stop them for good: here within a dozen seats,
        // from as high as it gets, and the proof then made corrects it.
        let mut refusals = 0;
        let mut small_proof = MAX_SMALL_PROOF_MICROS;
        while left.as_micros() < u128::from(small_proof) {
            small_proof = after_refusal(small_proof);
            refusals += 1;
        }
        assert_eq!(refusals, 12);
        assert_eq!(small_proof_updated(small_proof, ms(70)), 70_000);
        // And it always gets there.
        assert_eq!(after_refusal(1), 0);
        assert_eq!(after_refusal(0), 0);
    }

    /// One proof that waited for the prover reads as a host too slow for a
    /// proof of [`proving_rate::MIN_SAMPLE_SIGNATURES`], after which no proof
    /// would be large enough to count. The small proofs that rate allows
    /// bring it back.
    #[test]
    fn a_rate_too_slow_for_a_sample_recovers() {
        use proving_rate::{MIN_SAMPLE_SIGNATURES, updated};
        let window = Duration::from_millis(2_400);
        // What the host really proves at.
        let real = Duration::from_millis(2);

        // 64 signatures that took 3.2 s: 50 ms each, and 36 fit a window.
        let waited = Duration::from_millis(3_200);
        let slow = updated(2_000, MIN_SAMPLE_SIGNATURES, waited, false).unwrap();
        assert_eq!(slow, 50_000);
        let fits = signatures_that_fit(window, slow);
        assert_eq!(fits, 36);
        assert!(fits < MIN_SAMPLE_SIGNATURES);

        // A small proof the rate did not cut tells nothing, and neither does
        // one that ran no faster than the rate.
        assert_eq!(updated(slow, fits, real * 36, false), None);
        assert_eq!(updated(slow, fits, 2 * waited, true), None);
        // Nor does one before any proof was timed.
        assert_eq!(updated(0, fits, real * 36, true), None);

        // The part the rate allowed ran at the real rate: believed by half,
        // which already makes the next part large enough to count.
        let mut rate = updated(slow, fits, real * 36, true).unwrap();
        assert_eq!(rate, 26_000);
        assert!(signatures_that_fit(window, rate) >= MIN_SAMPLE_SIGNATURES);

        // A few more windows, each proving the part that fits, and the rate
        // is the host's again.
        for _ in 0..10 {
            let part = signatures_that_fit(window, rate);
            rate = updated(rate, part, real * part as u32, true).unwrap();
        }
        assert!(rate <= 2_050, "{rate}");
        assert!(signatures_that_fit(window, rate) >= 850);
    }

    /// A committee proved in part is the first of its attesters in committee
    /// order, as many as asked: a valid aggregate of those, with their bits
    /// alone set.
    #[tokio::test]
    async fn a_committee_is_proved_in_part_when_asked() {
        let _proving = PROVING.lock().await;
        let mut state = with_validators_at(ForkName::Pq, 256);
        let window = initialize_aggregation_committee_window(&state).unwrap();
        let BeaconState::Pq(inner) = &mut state else {
            unreachable!("built at PQ")
        };
        inner.aggregation_committee_window = window;
        let slot = state.slot();
        let epoch = compute_epoch_at_slot(slot);
        let (store, _root) = beacon_store_at(state.clone());
        let committee = 0;
        let members = store
            .committee_cache()
            .committees(&state, epoch)
            .committee(slot, committee)
            .unwrap()
            .to_vec();
        assert!(members.len() >= 4, "a committee to prove a part of");
        let data = AttestationData {
            slot,
            index: 0,
            beacon_block_root: Root::repeat_byte(1),
            source: state.current_justified_checkpoint(),
            target: Checkpoint {
                epoch,
                root: Root::repeat_byte(2),
            },
        };
        let group = CommitteeSignatures {
            data,
            committee_index: committee,
            signatures: members
                .iter()
                .map(|&member| (member, Default::default()))
                .collect(),
        };

        let part = 3;
        let (proved, _, _) = prove_committee(&store, &state, group.clone(), part, None).unwrap();
        let mut expected = members[..part].to_vec();
        expected.sort_unstable();
        assert_eq!(proved.attesting_indices, expected);
        let bits = &proved.attestation.aggregation_bits;
        assert_eq!(bits.len(), members.len());
        for position in 0..members.len() {
            assert_eq!(
                bits.get(position).unwrap(),
                position < part,
                "bit {position}"
            );
        }
        // Asked for all of them, or more, it proves every one.
        let (all, _, _) = prove_committee(&store, &state, group, usize::MAX, None).unwrap();
        assert_eq!(all.attesting_indices.len(), members.len());
        // The reference proof is the signatures themselves: fewer of them.
        assert!(proved.proof.len() < all.proof.len());
    }

    /// A committee proved in part, from real signatures, is an aggregate the
    /// network accepts: its bitfield spans the whole committee with only the
    /// proved attesters' bits set. Wrapped and signed by one of the
    /// committee's aggregators, it passes every rule of PQ's
    /// `beacon_aggregate_and_proof` gossip validation, and its proof the one
    /// block import checks. The same proof claimed for any more of the
    /// committee does not, however validly the wrapper is signed.
    #[tokio::test]
    async fn a_committee_proved_in_part_verifies_as_the_network_checks_it() {
        use ethlambda_crypto::lean_xmss;
        use ethlambda_state_transition::beacon::constants::{
            DOMAIN_AGGREGATE_AND_PROOF, LEAF_OFFSET_AGGREGATE_AND_PROOF,
        };
        use ethlambda_state_transition::beacon::gossip::pq::{
            aggregate_cheap_checks, aggregate_stateful_checks,
        };
        use ethlambda_state_transition::beacon::gossip::{Outcome, RejectReason, SeenAggregates};
        use ethlambda_state_transition::beacon::helpers::accessors::{
            get_beacon_committee, get_domain_from_schedule,
        };
        use ethlambda_state_transition::beacon::helpers::misc::{
            compute_signing_root, compute_start_slot_at_epoch,
        };
        use ethlambda_state_transition::beacon::helpers::pq::{
            attestation_message, compute_xmss_attestation_leaf_index, compute_xmss_leaf_index,
            get_aggregation_committee, get_attesting_indices,
        };
        use ethlambda_state_transition::beacon::stf::pq::process_stark;
        use ethlambda_types::beacon::config::Config;
        use ethlambda_types::beacon::containers::shared::Fork;
        use ethlambda_types::beacon::primitives::{ValidatorIndex, XmssPubkey, XmssSignature};
        use ethlambda_types::primitives::HashTreeRoot as _;

        let _proving = PROVING.lock().await;
        let config = Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_fork_epoch(ForkName::Eip8483, 0)
            .with_fork_epoch(ForkName::Pq, 0);
        let mut state = with_validators_at(ForkName::Pq, 256);
        *state.fork_mut() = Fork {
            previous_version: config.eip8483_fork_version,
            current_version: config.pq_fork_version,
            epoch: 0,
        };
        let window = initialize_aggregation_committee_window(&state).unwrap();
        let BeaconState::Pq(inner) = &mut state else {
            unreachable!("built at PQ")
        };
        inner.aggregation_committee_window = window;
        let slot = state.slot();
        let epoch = compute_epoch_at_slot(slot);
        let committee = 0;
        let members = get_beacon_committee(&state, slot, committee)
            .unwrap()
            .to_vec();
        let part = 3;
        assert!(
            members.len() > part + 1,
            "a committee to prove a part of, with more than one attester left out"
        );

        // A key that signs at `leaf` alone, recorded as `validator`'s.
        let mut give_key = |validator: ValidatorIndex, leaf: u64| {
            let leaf = u32::try_from(leaf).expect("a leaf of the key");
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(validator + 1).to_le_bytes());
            let secret = lean_xmss::range_key(&seed, leaf, leaf);
            let BeaconState::Pq(inner) = &mut state else {
                unreachable!("built at PQ")
            };
            inner
                .validators
                .get_mut(validator as usize)
                .expect("a validator of the registry")
                .record
                .pubkey = XmssPubkey(secret.public_key().to_bytes()).to_request_key();
            move |message: &Root| {
                let signature = secret
                    .sign(&message.0, leaf)
                    .expect("the key covers the leaf")
                    .to_bytes();
                XmssSignature(signature.try_into().expect("XMSS_SIGNATURE_SIZE bytes"))
            }
        };
        // The first `part` members hold real keys for the epoch's attestation
        // leaf; the rest keep keys no signature verifies against. One of
        // those, an aggregator, holds a real key for the slot's aggregate.
        let vote_leaf = compute_xmss_attestation_leaf_index(epoch).unwrap();
        let sign_vote: Vec<_> = members[..part]
            .iter()
            .map(|&member| give_key(member, vote_leaf))
            .collect();
        let aggregator = members[part];
        let aggregate_leaf =
            compute_xmss_leaf_index(slot, LEAF_OFFSET_AGGREGATE_AND_PROOF).unwrap();
        let sign_wrapper = give_key(aggregator, aggregate_leaf);
        state.apply_pending_mutations();
        assert!(
            get_aggregation_committee(&state, slot, committee)
                .unwrap()
                .contains(&aggregator)
        );

        // The vote is for the store's own block, at the first slot of its
        // epoch and so its target too.
        let (store, block_root) = beacon_store_with_config(state.clone(), config.clone());
        assert_eq!(slot, compute_start_slot_at_epoch(epoch));
        let data = AttestationData {
            slot,
            index: 0,
            beacon_block_root: block_root,
            source: state.current_justified_checkpoint(),
            target: Checkpoint {
                epoch,
                root: block_root,
            },
        };
        let (message, signed_leaf) = attestation_message(&state, &data).unwrap();
        assert_eq!(signed_leaf, vote_leaf);
        // Every member's signature collected, more than the seat has time for:
        // only the first `part`, which are real, are proved.
        let mut signatures: std::collections::BTreeMap<_, _> = members
            .iter()
            .map(|&member| (member, XmssSignature::default()))
            .collect();
        for (sign, member) in sign_vote.iter().zip(&members) {
            signatures.insert(*member, sign(&message));
        }
        let group = CommitteeSignatures {
            data,
            committee_index: committee,
            signatures,
        };

        let (proved, _, _) = prove_committee(&store, &state, group, part, None).unwrap();
        let attestation = &proved.attestation;
        assert_eq!(attestation.aggregation_bits.len(), members.len());
        for position in 0..members.len() {
            assert_eq!(
                attestation.aggregation_bits.get(position).unwrap(),
                position < part,
                "bit {position}"
            );
        }
        let committees = store.committee_cache();
        let mut expected = members[..part].to_vec();
        expected.sort_unstable();
        assert_eq!(proved.attesting_indices, expected);
        assert_eq!(
            get_attesting_indices(&state, attestation, &committees).unwrap(),
            expected
        );

        // Gossip's verdict on `aggregate` with the proof, under the
        // aggregator's own signature: the rules the network actor runs, on a
        // seen cache that has seen nothing.
        let config = store.config();
        let now_ms = config.genesis_time * 1000 + slot * config.slot_duration_ms;
        let gossip_verdict = |aggregate: &pq::Attestation| {
            let message = pq::AggregateAndProof {
                aggregator_index: aggregator,
                aggregate: aggregate.clone(),
                proof: proved.proof.clone(),
            };
            let domain =
                get_domain_from_schedule(&config, &state, DOMAIN_AGGREGATE_AND_PROOF, epoch);
            let signing_root = compute_signing_root(message.hash_tree_root(), domain);
            let signed = pq::SignedAggregateAndProof {
                signature: sign_wrapper(&signing_root),
                message,
            };
            let capacity = std::num::NonZeroUsize::MIN;
            let seen = SeenAggregates::new(capacity, capacity);
            aggregate_cheap_checks(&seen, &store, &signed, now_ms)
                .and_then(|()| aggregate_stateful_checks(&store, &signed))
        };
        assert_eq!(gossip_verdict(attestation), Ok(expected));
        // The same aggregate naming a second committee beside its own is
        // refused for its committee bits, under the same valid signature.
        let mut two_committees = attestation.clone();
        two_committees
            .committee_bits
            .set(committee as usize + 1, true)
            .unwrap();
        assert_eq!(
            gossip_verdict(&two_committees),
            Err(Outcome::Reject(RejectReason::CommitteeBits))
        );
        // Block import's: a body carrying it, and its proof as the block's.
        let mut body = pq::BeaconBlockBody::empty();
        body.attestations = vec![attestation.clone()].try_into().unwrap();
        body.proof = proved.proof.clone();
        process_stark(&state, &body, &committees).expect("the block's proof verifies");

        // The same proof, claimed for one more attester and for every member
        // of the committee, proves neither.
        for claimed in [part + 1, members.len()] {
            let mut more = attestation.clone();
            for position in part..claimed {
                more.aggregation_bits.set(position, true).unwrap();
            }
            assert_eq!(
                gossip_verdict(&more),
                Err(Outcome::Reject(RejectReason::AggregateProof)),
                "{claimed} attesters claimed"
            );
        }
    }

    /// A seat's proving pass leaves its work on `/metrics`: the proof's
    /// proving time, readiness, signatures and size under the seat's
    /// position, and each committee it was due to prove under its outcome.
    /// The next seat, with nothing new to prove, counts the committee as
    /// already proven and times nothing.
    #[tokio::test]
    async fn a_seats_proving_pass_is_timed_and_counted() {
        let _proving = PROVING.lock().await;
        let mut state = with_validators_at(ForkName::Pq, 256);
        // The builder leaves the aggregation committees empty; the fork
        // upgrade fills them like this.
        let window = initialize_aggregation_committee_window(&state).unwrap();
        let BeaconState::Pq(inner) = &mut state else {
            unreachable!("built at PQ")
        };
        inner.aggregation_committee_window = window;
        let slot = state.slot();
        let epoch = compute_epoch_at_slot(slot);
        let (store, _root) = beacon_store_at(state.clone());
        // A wall clock between 5 and 6 s into `slot`: before seat 0's
        // broadcast at 7.2 s and seat 1's at 7.8 s, so both have time left.
        let mut config = Config::mainnet();
        config.genesis_time = (now_ms() - 5_000 - slot * config.slot_duration_ms) / 1000;

        let committee = 0;
        let aggregators = get_aggregation_committee(&state, slot, committee).unwrap();
        let members = store
            .committee_cache()
            .committees(&state, epoch)
            .committee(slot, committee)
            .unwrap()
            .to_vec();
        let data = AttestationData {
            slot,
            index: 0,
            beacon_block_root: Root::repeat_byte(1),
            source: state.current_justified_checkpoint(),
            target: Checkpoint {
                epoch,
                root: Root::repeat_byte(2),
            },
        };
        {
            let mut pool = store.pq_signature_pool();
            for &aggregator in aggregators.iter().take(2) {
                assert!(pool.subscribe(slot, slot, committee, aggregator));
            }
            for &attester_index in &members {
                let attestation = pq::SingleAttestation {
                    committee_index: committee,
                    attester_index,
                    data,
                    signature: Default::default(),
                };
                assert!(pool.insert(slot, &attestation));
            }
        }

        let count = |outcome: &str, position: u64| {
            let series = format!(
                r#"lean_beacon_pq_committee_proofs_total{{outcome="{outcome}",position="{position}"}}"#
            );
            series_value(&series).unwrap_or(0.0)
        };
        let timed = |position: u64| {
            let series =
                format!(r#"lean_beacon_pq_committee_proof_seconds_count{{position="{position}"}}"#);
            series_value(&series).unwrap_or(0.0)
        };
        // Not labelled by position: read as what this pass adds.
        let unlabelled = || {
            [
                "lean_beacon_pq_committee_proof_signatures_sum",
                "lean_beacon_pq_committee_proof_size_bytes_count",
            ]
            .map(|series| series_value(series).unwrap_or(0.0))
        };
        let [signatures_before, sized_before] = unlabelled();

        prove_seat(&store, &config, slot, 0).await;
        assert_eq!(store.pq_aggregate_pool().candidates(slot).len(), 1);
        assert_eq!(count("proved", 0), 1.0);
        for outcome in ["late", "failed", "already_proven", "unproved", "no_inputs"] {
            assert_eq!(count(outcome, 0), 0.0, "{outcome}");
        }
        assert_eq!(timed(0), 1.0);
        let ready = series_value(
            r#"lean_beacon_pq_committee_proof_ready_offset_seconds_sum{position="0"}"#,
        )
        .unwrap();
        assert!((5.0..7.2).contains(&ready), "ready {ready} s into the slot");
        let [signatures, sized] = unlabelled();
        assert_eq!(signatures - signatures_before, members.len() as f64);
        assert_eq!(sized - sized_before, 1.0);

        prove_seat(&store, &config, slot, 1).await;
        assert_eq!(count("already_proven", 1), 1.0);
        assert_eq!(count("proved", 1), 0.0);
        assert_eq!(timed(1), 0.0);
        assert_eq!(unlabelled(), [signatures, sized]);
    }

    /// A seat reached after its broadcast deadline (for example after an
    /// earlier seat's blocking proof overran) still accounts for every
    /// committee it was due to prove on `/metrics`, separating committees an
    /// earlier seat already proved from committees left `unproved`, without
    /// starting leanVM.
    #[tokio::test]
    async fn a_seat_reached_after_its_deadline_counts_its_unproved_committees() {
        use ethlambda_types::beacon::preset;

        let _proving = PROVING.lock().await;
        let validators = 2 * preset::slots_per_epoch() * preset::target_committee_size();
        let mut state = with_validators_at(ForkName::Pq, validators as usize);
        let window = initialize_aggregation_committee_window(&state).unwrap();
        let BeaconState::Pq(inner) = &mut state else {
            unreachable!("built at PQ")
        };
        inner.aggregation_committee_window = window;
        let slot = state.slot();
        let epoch = compute_epoch_at_slot(slot);
        let (store, _root) = beacon_store_at(state.clone());

        // 10 s into a 12 s slot: past seat 2's broadcast deadline (8.4 s).
        let position = 2;
        let mut config = Config::mainnet();
        config.genesis_time = (now_ms() - 10_000 - slot * config.slot_duration_ms) / 1000;

        let data = AttestationData {
            slot,
            index: 0,
            beacon_block_root: Root::repeat_byte(3),
            source: state.current_justified_checkpoint(),
            target: Checkpoint {
                epoch,
                root: Root::repeat_byte(4),
            },
        };
        for committee in [0, 1] {
            let aggregators = get_aggregation_committee(&state, slot, committee).unwrap();
            let seat_aggregator = aggregators[position as usize];
            let members = store
                .committee_cache()
                .committees(&state, epoch)
                .committee(slot, committee)
                .unwrap()
                .to_vec();
            let mut pool = store.pq_signature_pool();
            assert!(pool.subscribe(slot, slot, committee, seat_aggregator));
            for &attester_index in members.iter().take(4) {
                let attestation = pq::SingleAttestation {
                    committee_index: committee,
                    attester_index,
                    data,
                    signature: Default::default(),
                };
                assert!(pool.insert(slot, &attestation));
            }
        }
        // Mark committee 0 as already proven by an earlier seat, leaving
        // committee 1 unproved.
        let group_0 = store
            .pq_signature_pool()
            .collected(slot, &[0])
            .into_iter()
            .next()
            .unwrap();
        let (proved_0, _, _) = prove_committee(&store, &state, group_0, usize::MAX, None).unwrap();
        store.pq_signature_pool().insert_proven(proved_0);

        let count = |outcome: &str| {
            let series = format!(
                r#"lean_beacon_pq_committee_proofs_total{{outcome="{outcome}",position="{position}"}}"#
            );
            series_value(&series).unwrap_or(0.0)
        };
        let timed = || {
            let series =
                format!(r#"lean_beacon_pq_committee_proof_seconds_count{{position="{position}"}}"#);
            series_value(&series).unwrap_or(0.0)
        };
        let unproved_before = count("unproved");
        let already_proven_before = count("already_proven");
        let timed_before = timed();

        prove_seat(&store, &config, slot, position).await;

        assert_eq!(count("unproved") - unproved_before, 1.0);
        assert_eq!(count("already_proven") - already_proven_before, 1.0);
        for outcome in ["proved", "late", "failed", "no_inputs"] {
            assert_eq!(count(outcome), 0.0, "{outcome}");
        }
        assert_eq!(timed() - timed_before, 0.0);
        assert!(store.pq_aggregate_pool().candidates(slot).is_empty());
    }

    /// The counter's unit is the aggregate, one committee's signatures on
    /// one vote: a committee whose attesters disagree is due one per vote,
    /// and a committee that collected no signature, which has none to prove,
    /// is still counted, once, as `no_inputs`.
    #[tokio::test]
    async fn a_split_committee_counts_per_vote_and_a_quiet_one_as_no_inputs() {
        use ethlambda_types::beacon::preset;

        let _proving = PROVING.lock().await;
        let validators = 2 * preset::slots_per_epoch() * preset::target_committee_size();
        let mut state = with_validators_at(ForkName::Pq, validators as usize);
        let window = initialize_aggregation_committee_window(&state).unwrap();
        let BeaconState::Pq(inner) = &mut state else {
            unreachable!("built at PQ")
        };
        inner.aggregation_committee_window = window;
        let slot = state.slot();
        let epoch = compute_epoch_at_slot(slot);
        let (store, _root) = beacon_store_at(state.clone());

        // 5 s into a 12 s slot: seat 3 broadcasts at 9.0 s, so it has time.
        let position = 3;
        let mut config = Config::mainnet();
        config.genesis_time = (now_ms() - 5_000 - slot * config.slot_duration_ms) / 1000;

        // Both committees are this seat's. Committee 0's attesters split
        // over two heads; committee 1's are not heard from.
        let (split, quiet) = (0, 1);
        for committee in [split, quiet] {
            let aggregators = get_aggregation_committee(&state, slot, committee).unwrap();
            let seat_aggregator = aggregators[position as usize];
            let mut pool = store.pq_signature_pool();
            assert!(pool.subscribe(slot, slot, committee, seat_aggregator));
        }
        let members = store
            .committee_cache()
            .committees(&state, epoch)
            .committee(slot, split)
            .unwrap()
            .to_vec();
        let (seeing, missing) = members.split_at(members.len() / 2);
        for (head, attesters) in [(5, seeing), (6, missing)] {
            let data = AttestationData {
                slot,
                index: 0,
                beacon_block_root: Root::repeat_byte(head),
                source: state.current_justified_checkpoint(),
                target: Checkpoint {
                    epoch,
                    root: Root::repeat_byte(4),
                },
            };
            for &attester_index in attesters {
                let attestation = pq::SingleAttestation {
                    committee_index: split,
                    attester_index,
                    data,
                    signature: Default::default(),
                };
                assert!(store.pq_signature_pool().insert(slot, &attestation));
            }
        }

        let outcomes = [
            "proved",
            "late",
            "failed",
            "already_proven",
            "unproved",
            "no_inputs",
        ];
        let counts = || {
            outcomes.map(|outcome| {
                let series = format!(
                    r#"lean_beacon_pq_committee_proofs_total{{outcome="{outcome}",position="{position}"}}"#
                );
                series_value(&series).unwrap_or(0.0)
            })
        };
        let before = counts();

        prove_seat(&store, &config, slot, position).await;

        let after = counts();
        let added: Vec<f64> = after.iter().zip(before).map(|(a, b)| a - b).collect();
        // Two aggregates proved for the split committee, one quiet committee.
        assert_eq!(added, [2.0, 0.0, 0.0, 0.0, 0.0, 1.0], "{outcomes:?}");
        assert_eq!(store.pq_aggregate_pool().candidates(slot).len(), 2);
    }

    #[test]
    fn each_seat_proves_between_its_cutoff_and_its_broadcast() {
        let mut config = Config::mainnet();
        config.genesis_time = 100;
        assert_eq!(slot_start_ms(&config, 2), 100_000 + 24_000);
        for position in 0..AGGREGATORS_PER_COMMITTEE {
            let cutoff = get_aggregation_cutoff_ms(position, &config);
            let due = get_pq_aggregate_due_ms(position, &config);
            // 2.4 s to prove on a 12 s slot, whatever the seat.
            assert_eq!(due - cutoff, 2_400);
        }
    }

    #[test]
    fn the_next_slot_to_seal_starts_at_genesis() {
        let mut config = Config::mainnet();
        config.genesis_time = 100;
        // Before genesis: slot 0, whose last seat (3) stops collecting
        // 40% + 3 * 5% of 12 s in, at 6.6 s.
        assert_eq!(next_slot_to_seal(&config, 0), 0);
        assert_eq!(next_slot_to_seal(&config, 99_999), 0);
        assert_eq!(next_slot_to_seal(&config, 106_599), 0);
        assert_eq!(next_slot_to_seal(&config, 106_600), 1);
        // Mid-slot: that slot until its last cutoff, the next one from then on.
        assert_eq!(next_slot_to_seal(&config, 124_000), 2);
        assert_eq!(next_slot_to_seal(&config, 130_599), 2);
        assert_eq!(next_slot_to_seal(&config, 130_600), 3);
        assert_eq!(next_slot_to_seal(&config, 135_999), 3);
    }
}
