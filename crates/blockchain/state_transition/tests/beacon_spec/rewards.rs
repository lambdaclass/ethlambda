//! The `rewards` runner.
//!
//! Unlike the other suites, these cases do not compare states. They compare
//! per-component delta vectors directly, each as a `Deltas` container of
//! rewards and penalties indexed by validator. That is a much sharper instrument
//! than a post-state comparison: `process_rewards_and_penalties` sums every
//! component into balances, so a sign error in one component and a compensating
//! error in another would produce the right balances and the wrong deltas.
//!
//! Phase0 and altair ship different components, because altair pays an
//! attestation's reward the moment it is included rather than at the epoch
//! boundary (see [`super::epoch_processing`]'s module doc for the same point
//! made about the epoch-processing steps this reward change is entangled
//! with). Phase0 ships `source_deltas`, `target_deltas`, `head_deltas`,
//! `inclusion_delay_deltas`, and `inactivity_penalty_deltas`. Altair ships the
//! same five minus `inclusion_delay_deltas`, since there is no inclusion-delay
//! reward left to isolate once inclusion itself is when the reward is paid;
//! its first three come from
//! [`altair_helpers::get_flag_index_deltas`] called once per timeliness flag
//! (source, target, head, in that order), and its `inactivity_penalty_deltas`
//! from [`altair_helpers::get_inactivity_penalty_deltas`]. [`components`]
//! below is where each fork's file list is declared, so the absence of
//! `inclusion_delay_deltas` for altair is an expected shape, not a missing
//! file to fall back from.
//!
//! Every fork's own `beacon-chain.md` was checked for a "Modified"
//! `get_flag_index_deltas` or `get_inactivity_penalty_deltas` section, since
//! either would mean altair's four-file shape stops applying somewhere past
//! it. Only bellatrix's carries one, "Modified `get_inactivity_penalty_deltas`",
//! and the change it documents is a swapped denominator constant
//! (`INACTIVITY_PENALTY_QUOTIENT_BELLATRIX` for
//! `INACTIVITY_PENALTY_QUOTIENT_ALTAIR`), not a different set of files or a
//! different function shape; capella, deneb, electra, and fulu redefine
//! neither function at all. So altair's four components, and the two helper
//! functions that produce them, serve every fork through fulu; the fixture
//! directories confirm this, shipping the same four files from altair on.
//!
//! Every case is also what checks the Beacon API's attestation rewards:
//! [`compare_snapshot`] holds an [`EpochRewardSnapshot`] of the same pre-state
//! to the same files, component by component. The fixtures take the state's
//! finality and inactivity scores as they are, so the snapshot is built with
//! [`compute_attestation_rewards_from_pre_epoch_state`]; building it from an
//! accounting state would run justification and the inactivity updates on top.

use std::collections::BTreeMap;
use std::slice;
use std::sync::Arc;

use ethlambda_state_transition::beacon::ForkName;
use ethlambda_state_transition::beacon::Result as BeaconResult;
use ethlambda_state_transition::beacon::config::Config;
use ethlambda_state_transition::beacon::constants::{
    TIMELY_HEAD_FLAG_INDEX, TIMELY_SOURCE_FLAG_INDEX, TIMELY_TARGET_FLAG_INDEX,
};
use ethlambda_state_transition::beacon::containers::BeaconState;
use ethlambda_state_transition::beacon::helpers::accessors::get_previous_epoch;
use ethlambda_state_transition::beacon::helpers::altair as altair_helpers;
use ethlambda_state_transition::beacon::preset;
use ethlambda_state_transition::beacon::primitives::{Gwei, ValidatorIndex};
use ethlambda_state_transition::beacon::rewards::{
    AttestationRewardComponents, EpochRewardSnapshot, RewardsError,
    compute_attestation_rewards_from_pre_epoch_state,
};
use ethlambda_state_transition::beacon::stf::epoch::pq as pq_epoch;
use ethlambda_state_transition::beacon::stf::epoch::{
    get_matching_source_attestations, get_unslashed_attesting_indices, rewards,
};
use libssz::SszDecode;
use libssz_derive::{HashTreeRoot, SszDecode, SszEncode};
use libssz_types::SszList;
use libtest_mimic::Trial;

use super::{collect_all_handlers, lean_is_not_a_fixture_fork, preset};

/// One component's reward and penalty per validator, as the fixtures encode it.
///
/// Declared here rather than in the crate because the specification has no such
/// container: it is purely how the test format packages the two vectors that
/// every delta function returns as a pair.
#[derive(Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, HashTreeRoot)]
struct Deltas {
    rewards: SszList<Gwei, { preset::VALIDATOR_REGISTRY_LIMIT }>,
    penalties: SszList<Gwei, { preset::VALIDATOR_REGISTRY_LIMIT }>,
}

/// One delta function's output: a reward and a penalty per validator.
type DeltaPair = (Vec<Gwei>, Vec<Gwei>);

/// Compares one component against its fixture file.
fn compare(name: &str, expected: &Deltas, actual: &DeltaPair) -> Result<(), String> {
    let (rewards, penalties) = actual;

    for (label, computed, want) in [
        ("rewards", rewards, &*expected.rewards),
        ("penalties", penalties, &*expected.penalties),
    ] {
        if computed.len() != want.len() {
            return Err(format!(
                "{name} {label}: {} entries, expected {}",
                computed.len(),
                want.len()
            ));
        }
        // Report the first differing validator rather than the whole vector,
        // since a systematic error differs at every index and the first one is
        // enough to find it.
        if let Some((index, (got, want))) = computed
            .iter()
            .zip(want.iter())
            .enumerate()
            .find(|(_, (got, want))| got != want)
        {
            return Err(format!(
                "{name} {label}: validator {index} got {got}, expected {want}"
            ));
        }
    }

    Ok(())
}

/// The named delta components a fork's `rewards` cases ship, in the order the
/// fixture computed them.
///
/// One place to look up "what should this fork's case directory hold," so
/// [`rewards`] itself does not have to know why the two lists differ.
fn components(
    fork: ForkName,
    state: &BeaconState,
    config: &Config,
) -> Result<Vec<(&'static str, DeltaPair)>, String> {
    let raw: Vec<(&'static str, BeaconResult<DeltaPair>)> = match fork {
        ForkName::Phase0 => vec![
            ("source_deltas", rewards::get_source_deltas(state, config)),
            ("target_deltas", rewards::get_target_deltas(state, config)),
            ("head_deltas", rewards::get_head_deltas(state, config)),
            (
                "inclusion_delay_deltas",
                rewards::get_inclusion_delay_deltas(state, config),
            ),
            (
                "inactivity_penalty_deltas",
                rewards::get_inactivity_penalty_deltas(state, config),
            ),
        ],
        // No `inclusion_delay_deltas` here: see this module's doc for why
        // altair has nothing left for that component to compute. Bellatrix
        // through fulu reuse this same list; see this module's doc for why
        // none of them changes it. Gloas reuses it too:
        // `BeaconState::altair_validator_lists` now reaches a gloas state's
        // participation and inactivity lists too, as `ParticipationRef` and
        // `InactivityScoresRef`, which read a bounded and a progressive list
        // alike (EIP-7688). That read access is all
        // `altair_helpers::get_flag_index_deltas`/
        // `get_inactivity_penalty_deltas` ever need; see that accessor's own
        // doc. Heze keeps gloas's lists, so it reuses the list as well.
        ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb
        | ForkName::Electra
        | ForkName::Fulu
        | ForkName::Gloas
        | ForkName::Heze => vec![
            (
                "source_deltas",
                altair_helpers::get_flag_index_deltas(state, TIMELY_SOURCE_FLAG_INDEX),
            ),
            (
                "target_deltas",
                altair_helpers::get_flag_index_deltas(state, TIMELY_TARGET_FLAG_INDEX),
            ),
            (
                "head_deltas",
                altair_helpers::get_flag_index_deltas(state, TIMELY_HEAD_FLAG_INDEX),
            ),
            (
                "inactivity_penalty_deltas",
                altair_helpers::get_inactivity_penalty_deltas(state, config),
            ),
        ],
        // PQ scales the flag rewards for the orbit and pays only the attesting
        // sets (EIP-8558), so both functions are its own; the files are the same.
        ForkName::Pq => vec![
            (
                "source_deltas",
                pq_epoch::get_flag_index_deltas(state, TIMELY_SOURCE_FLAG_INDEX),
            ),
            (
                "target_deltas",
                pq_epoch::get_flag_index_deltas(state, TIMELY_TARGET_FLAG_INDEX),
            ),
            (
                "head_deltas",
                pq_epoch::get_flag_index_deltas(state, TIMELY_HEAD_FLAG_INDEX),
            ),
            (
                "inactivity_penalty_deltas",
                pq_epoch::get_inactivity_penalty_deltas(state, config),
            ),
        ],
        ForkName::Lean => lean_is_not_a_fixture_fork("rewards"),
    };

    raw.into_iter()
        .map(|(name, result)| {
            result
                .map(|deltas| (name, deltas))
                .map_err(|err| format!("{name}: {err:?}"))
        })
        .collect()
}

/// Compares what the Beacon API would report for `state` against the fixture's
/// own files, `expected`.
fn compare_snapshot(
    state: &BeaconState,
    config: &Config,
    expected: &[(&'static str, Deltas)],
) -> Result<(), String> {
    let snapshot = compute_attestation_rewards_from_pre_epoch_state(state, config)
        .map_err(|err| format!("reward snapshot: {err}"))?;
    let components = reported_components(&snapshot)?;
    let proposer_rewards: BTreeMap<ValidatorIndex, Gwei> = snapshot
        .proposer_inclusion_rewards()
        .iter()
        .copied()
        .collect();

    for (name, expected) in expected {
        let component = |reward: &AttestationRewardComponents| match *name {
            "source_deltas" => Ok(reward.source),
            "target_deltas" => Ok(reward.target),
            "head_deltas" => Ok(reward.head),
            "inclusion_delay_deltas" => reward
                .inclusion_delay
                .ok_or("no inclusion delay component".to_string()),
            "inactivity_penalty_deltas" => Ok(reward.inactivity),
            _ => Err("the snapshot has no such component".to_string()),
        };
        let mut deltas: DeltaPair = components
            .iter()
            .map(|reward| {
                let amount = component(reward)?;
                // No component rewards and penalizes one validator at once.
                Ok((amount.max(0) as Gwei, amount.min(0).unsigned_abs()))
            })
            .collect::<Result<Vec<_>, String>>()
            .map_err(|err| format!("{name}: {err}"))?
            .into_iter()
            .unzip();
        // One file holds both what attesters and what proposers get for an
        // inclusion; the snapshot keeps the two apart.
        if *name == "inclusion_delay_deltas" {
            compare_proposer_rewards(state, &proposer_rewards)?;
            for (&proposer, reward) in &proposer_rewards {
                deltas.0[proposer as usize] += reward;
            }
        }
        compare(&format!("snapshot {name}"), expected, &deltas)?;
    }

    let has_inclusion_rewards = expected
        .iter()
        .any(|(name, _)| *name == "inclusion_delay_deltas");
    if !has_inclusion_rewards
        && (!proposer_rewards.is_empty()
            || components
                .iter()
                .any(|reward| reward.inclusion_delay.is_some()))
    {
        return Err("the snapshot has inclusion rewards and the fixture does not".to_string());
    }
    Ok(())
}

/// Every registered validator's components, checked to be the same whether they
/// are asked for one validator at a time or for all eligible ones at once. One
/// that the second leaves out has to be all zero in the first.
fn reported_components(
    snapshot: &EpochRewardSnapshot,
) -> Result<Vec<AttestationRewardComponents>, String> {
    let mut listed = snapshot.rewards().peekable();
    let components = (0..snapshot.validator_count() as ValidatorIndex)
        .map(|index| {
            let reward = snapshot
                .reward(index)
                .ok_or(format!("snapshot: validator {index} is missing"))?;
            let expected = match listed.next_if(|listed| listed.validator_index == index) {
                Some(listed) => listed.components,
                None => AttestationRewardComponents {
                    source: 0,
                    target: 0,
                    head: 0,
                    inclusion_delay: reward.components.inclusion_delay.map(|_| 0),
                    inactivity: 0,
                },
            };
            if reward.components != expected {
                return Err(format!(
                    "snapshot: validator {index} got {:?} alone, {expected:?} among all",
                    reward.components
                ));
            }
            Ok(reward.components)
        })
        .collect::<Result<_, _>>()?;
    match listed.next() {
        Some(stray) => Err(format!("snapshot: unexpected row {stray:?}")),
        None => Ok(components),
    }
}

/// Checks phase0's proposer side of the inclusion rewards on its own: with only
/// the fixture's sum of the two sides, an amount reported on the wrong one
/// would go unnoticed.
fn compare_proposer_rewards(
    state: &BeaconState,
    reported: &BTreeMap<ValidatorIndex, Gwei>,
) -> Result<(), String> {
    let failed = |err| format!("proposer inclusion rewards: {err:?}");
    let epoch = get_previous_epoch(state);

    // Each attester's first inclusion at the smallest delay, and its proposer.
    let mut inclusions: BTreeMap<ValidatorIndex, (u64, ValidatorIndex)> = BTreeMap::new();
    for attestation in get_matching_source_attestations(state, epoch).map_err(failed)? {
        let inclusion = (attestation.inclusion_delay, attestation.proposer_index);
        for attester in
            get_unslashed_attesting_indices(state, slice::from_ref(&attestation)).map_err(failed)?
        {
            let best = inclusions.entry(attester).or_insert(inclusion);
            if inclusion.0 < best.0 {
                *best = inclusion;
            }
        }
    }
    let mut expected: BTreeMap<ValidatorIndex, Gwei> = BTreeMap::new();
    for (attester, (_, proposer)) in inclusions {
        *expected.entry(proposer).or_default() +=
            rewards::get_proposer_reward(state, attester).map_err(failed)?;
    }

    if *reported != expected {
        return Err(format!(
            "proposer inclusion rewards: got {reported:?}, expected {expected:?}"
        ));
    }
    Ok(())
}

pub fn trials() -> Vec<Trial> {
    let config = Arc::new(Config::active());
    let cases = collect_all_handlers(preset(), "rewards");
    let mut trials = vec![super::discovery_trial("rewards", cases.len())];

    for (_handler, case) in cases {
        let config = Arc::clone(&config);
        trials.push(super::case_trial("rewards", case, move |case| {
            let state = BeaconState::from_ssz(case.fork, &case.ssz_bytes("pre"))
                .map_err(|err| format!("the fixture's pre-state does not decode: {err:?}"))?;

            let mut fixture = Vec::new();
            for (name, computed) in components(case.fork, &state, &config)? {
                let bytes = case.ssz_bytes(name);
                let expected = Deltas::from_ssz_bytes(&bytes)
                    .map_err(|err| format!("{name} does not decode: {err:?}"))?;
                compare(name, &expected, &computed)?;
                fixture.push((name, expected));
            }

            // The Beacon API's attestation rewards do not cover PQ yet: they
            // refuse the fork. Asserted, so that support cannot land without
            // being compared here.
            if case.fork == ForkName::Pq {
                return match compute_attestation_rewards_from_pre_epoch_state(&state, &config) {
                    Err(RewardsError::UnsupportedFork { .. }) => Ok(()),
                    Err(err) => Err(format!("reward snapshot: {err}")),
                    Ok(_) => Err("the snapshot covers PQ now: compare it here".to_string()),
                };
            }
            compare_snapshot(&state, &config, &fixture)
        }));
    }

    trials
}
