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
use ethlambda_types::beacon::{
    config::Config,
    constants::AGGREGATORS_PER_COMMITTEE,
    containers::{BeaconState, pq},
    fork::ForkName,
    primitives::Slot,
    signing::compute_epoch_at_slot,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::beacon::validator::head;
use crate::metrics::{self, PqCommitteeProof};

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
        // What became of each committee's vote groups: its duty closes once,
        // on all of them (see `CommitteeFate`).
        let mut fates: HashMap<u64, CommitteeFate> = HashMap::new();
        // What an earlier seat of this node already proved in full is not
        // proved again: see `PqSignaturePool::is_proven`.
        for group in all_groups {
            if store.pq_signature_pool().is_proven(&group) {
                if ethlambda_telemetry::pq_events::is_enabled() {
                    let key = ethlambda_telemetry::pq_events::duty::committee_key(
                        slot,
                        group.committee_index,
                        position,
                    );
                    ethlambda_telemetry::pq_events::duty::details(
                        &key,
                        serde_json::json!({ "available_signers": group.signatures.len() }),
                    );
                    fates.entry(group.committee_index).or_default().suppressed = true;
                }
            } else {
                groups.push(group);
            }
        }
        let already_proven = aggregates - groups.len();
        let signatures: usize = groups.iter().map(|group| group.signatures.len()).sum();
        // The larger groups first, in case not every one fits before the
        // deadline.
        groups.sort_by_key(|group| std::cmp::Reverse(group.signatures.len()));
        let (mut proved, mut failed, mut late) = (0usize, 0usize, 0usize);
        let mut prove_ms_total = 0u64;
        let mut group_iter = groups.into_iter();
        while let Some(group) = group_iter.next() {
            let committee = group.committee_index;
            let collected = group.signatures.len();
            let duty_key =
                ethlambda_telemetry::pq_events::duty::committee_key(slot, committee, position);
            ethlambda_telemetry::pq_events::duty::details(
                &duty_key,
                serde_json::json!({ "available_signers": collected }),
            );
            if Instant::now() >= deadline {
                if budget == 0 {
                    warn!(%slot, position, "No time left to prove this seat's PQ aggregates");
                } else {
                    warn!(%slot, position, "The PQ aggregate deadline passed with committees left to prove");
                }
                fates.entry(committee).or_default().missed = true;
                for rem in group_iter {
                    let rem_key = ethlambda_telemetry::pq_events::duty::committee_key(
                        slot,
                        rem.committee_index,
                        position,
                    );
                    ethlambda_telemetry::pq_events::duty::details(
                        &rem_key,
                        serde_json::json!({ "available_signers": rem.signatures.len() }),
                    );
                    fates.entry(rem.committee_index).or_default().missed = true;
                }
                break;
            }
            let duty_ref = duty_by_committee.get(&committee).cloned();
            let committee_started = Instant::now();
            let result = prove_committee(&store, &state, group, duty_ref);
            let took_ms = committee_started.elapsed().as_millis() as u64;
            let on_time = Instant::now() < deadline;
            // Every proof made, late ones too: a late one is what the seat's
            // window could not hold.
            if let Ok((aggregate, proving, _)) = &result {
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
                    info!(
                        %slot,
                        committee,
                        position,
                        attesters = aggregate.attesting_indices.len(),
                        proof_bytes = aggregate.proof.len(),
                        prove_ms,
                        took_ms,
                        "Proved a PQ aggregate"
                    );
                    store.pq_aggregate_pool().insert((*aggregate).clone());
                    store.pq_signature_pool().insert_proven(aggregate.clone());
                    ethlambda_telemetry::pq_events::duty::details(
                        &duty_key,
                        serde_json::json!({
                            "selected_signers": aggregate.attesting_indices.len(),
                        }),
                    );
                    if let Some(plan) = plan
                        && let Some(op) = plan.ready("committee")
                    {
                        ethlambda_telemetry::pq_events::duty::remember_result(&aggregate.proof, op);
                    }
                    if ethlambda_telemetry::pq_events::is_enabled() {
                        fates.entry(committee).or_default().proved.push(aggregate);
                    }
                }
                Ok((aggregate, proving, plan)) => {
                    let prove_ms = proving.as_millis() as u64;
                    late += 1;
                    prove_ms_total += prove_ms;
                    if let Some(plan) = plan {
                        plan.discard("discarded_late", "deadline");
                    }
                    fates.entry(committee).or_default().missed = true;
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
                        let rem_key = ethlambda_telemetry::pq_events::duty::committee_key(
                            slot,
                            rem.committee_index,
                            position,
                        );
                        ethlambda_telemetry::pq_events::duty::details(
                            &rem_key,
                            serde_json::json!({ "available_signers": rem.signatures.len() }),
                        );
                        fates.entry(rem.committee_index).or_default().missed = true;
                    }
                    break;
                }
                Err(err) => {
                    failed += 1;
                    fates.entry(committee).or_default().failed = true;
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
        for (committee, fate) in fates {
            fate.close(
                &ethlambda_telemetry::pq_events::duty::committee_key(slot, committee, position),
                deadline_ns,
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
        // One line for the seat's whole proving pass: what leanVM was asked
        // for, what it cost, and what the budget left undone.
        info!(
            %slot,
            position,
            committees = seated.len(),
            aggregates,
            signatures,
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

/// The network aggregate of `group`'s committee and the proof of its
/// signatures, over the committee `state` assigns: bits at the attesters'
/// positions, signatures in committee order, which is the order
/// `get_attestation_statements` lists their keys in.
///
/// Also returns how long the proof itself took: the rest of the call is
/// reading the committee and assembling the statements.
/// What became of the vote groups one committee of a seat collected. A
/// committee whose attesters disagreed has several, and its one duty must
/// not be closed by the first group's fate while another is still to be
/// broadcast.
#[derive(Default)]
struct CommitteeFate {
    /// Proved on time: each awaits its broadcast.
    proved: Vec<Arc<PooledPqAggregate>>,
    /// Abandoned at the seat's deadline, unproved or proved too late.
    missed: bool,
    /// The prover failed.
    failed: bool,
    /// Already proved in full by an earlier seat.
    suppressed: bool,
}

impl CommitteeFate {
    /// Close the committee's duty on all of its groups: open until each
    /// proved aggregate settles, else missed, failed or suppressed, in that
    /// order.
    fn close(self, key: &str, deadline_ns: u64) {
        use ethlambda_telemetry::pq_events::duty;
        if !self.proved.is_empty() {
            for aggregate in &self.proved {
                duty::await_broadcast(key, &aggregate.proof);
            }
        } else if self.missed {
            duty::missed_deadline(key, deadline_ns);
        } else if self.failed {
            duty::complete(key, "failed", "backend_error");
        } else if self.suppressed {
            duty::complete(key, "suppressed", "already_covered");
        }
    }
}

fn prove_committee(
    store: &Store,
    state: &BeaconState,
    group: CommitteeSignatures,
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
    attesting_indices.sort_unstable();
    let aggregate = Arc::new(PooledPqAggregate {
        attestation,
        committee_index: group.committee_index,
        attesting_indices,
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
    use crate::test_utils::beacon_store_at;

    /// Held by every test that drives [`prove_seat`], so one proving pass
    /// runs at a time. The metrics are the process's, and the proof size and
    /// signature histograms carry no `position` label to tell two passes
    /// apart: a test reading them while another's pass ran would count that
    /// one's proofs as its own.
    static PROVING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
        let (proved_0, _, _) = prove_committee(&store, &state, group_0, None).unwrap();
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
