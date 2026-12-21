//! Fulu's proposer lookahead.
//!
//! Every fork through electra computes a slot's proposer on demand: it
//! shuffles that slot's epoch's active set under a seed drawn from the
//! randao mix, and that seed only exists once the mix it reads is
//! `MIN_SEED_LOOKAHEAD` epochs old (see [`super::accessors::get_seed`]). A
//! validator therefore cannot know its own proposer duty for next epoch,
//! only for the current one, because next epoch's seed is not fixed yet.
//!
//! Fulu breaks that coupling by moving the computation off the read path.
//! `BeaconState::proposer_lookahead` (`crate::beacon::containers::fulu::BeaconState`)
//! precomputes a rolling window of upcoming proposers, one epoch at a time,
//! as far ahead as a seed is ever knowable: [`initialize_proposer_lookahead`]
//! fills the window from scratch at genesis and when upgrading to fulu, and
//! the specification's `process_proposer_lookahead` (`beacon-chain.md`'s
//! "Epoch processing", not implemented in this file, see below) shifts it
//! forward by one epoch at every later epoch boundary. Reading a duty is then
//! a lookup into whatever the window last computed, rather than a shuffle run
//! at the moment something asks: [`get_beacon_proposer_index`] becomes
//! `state.proposer_lookahead[state.slot % SLOTS_PER_EPOCH]`, an index into
//! already-settled answers instead of a computation over the current
//! shuffling seed.
//!
//! [`get_beacon_proposer_index`] here does not replace
//! [`super::accessors::get_beacon_proposer_index`] in place: the two coexist,
//! this one reading the precomputed window (for fulu and, unchanged, gloas
//! too; see `containers::gloas`'s module doc) and every earlier fork
//! computing on demand, and that accessor dispatches between them by fork
//! itself, rather than each of *its* own callers doing so, the same split
//! [`super::altair::altair_state_ref`] documents for altair's
//! participation-flag fields. A state with no `proposer_lookahead` to read
//! fails through the narrower `proposer_lookahead` projection rather than
//! falling back to the on-demand computation; that projection is scoped to
//! this one field, not [`fulu_state_ref`], since gloas does not carry every
//! field that one gates (`latest_execution_payload_header` among them).
//!
//! [`compute_proposer_indices`] and [`get_beacon_proposer_indices`] are the
//! building blocks the window is filled from. Both take a [`BeaconState`] of
//! any fork, not only fulu's, because both read the state only through
//! fork-invariant accessors (`get_active_validator_indices`, `get_seed`,
//! `state.validator`) and never touch `proposer_lookahead` themselves; the
//! specification's own `upgrade_to_fulu` (`fork.md`) relies on exactly that,
//! calling [`initialize_proposer_lookahead`] on the electra state being
//! upgraded, one slot before a `proposer_lookahead` field exists anywhere to
//! read back out of.
//!
//! This file does not implement `process_proposer_lookahead` itself: that
//! function mutates state at an epoch boundary, and every other fork's
//! equivalent epoch-processing step lives in `crate::beacon::stf`, not in a
//! `helpers::<fork>` module (see [`super::altair`]'s module docs, which make
//! the same point about `process_attestation`). It is
//! `crate::beacon::stf::epoch::fulu::process_proposer_lookahead`, which writes
//! the window through [`proposer_lookahead_mut`] rather than [`fulu_state`].

use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::{BeaconState, fulu};
use crate::beacon::error::{Error, Result};
use crate::beacon::fork::ForkName;
use crate::beacon::hash::hash;
use crate::beacon::preset;
use crate::beacon::primitives::{Bytes32, Epoch, Slot, ValidatorIndex};

use super::accessors::{get_active_validator_indices, get_current_epoch, get_seed};
use super::electra::compute_proposer_index;
use super::misc::{compute_epoch_at_slot, compute_start_slot_at_epoch};

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

// spec-ref: fulu/beacon-chain.md#compute_proposer_indices
/// The proposer for every slot of `epoch`, drawn from `indices` under `seed`.
///
/// One shuffling seed per epoch is not enough on its own: every slot of that
/// epoch would otherwise draw the same proposer. The specification mixes
/// `seed` with each slot number first (shadowing its own `seed` parameter
/// with the result, one hash per slot, inside a single list comprehension);
/// this keeps that per-slot hash in its own binding, `slot_seed`, instead.
///
/// Calls [`super::electra::compute_proposer_index`], not
/// [`super::shuffling::compute_proposer_index`]: fulu's specification builds
/// on electra's (`beacon-chain.md`'s own introduction says as much), so the
/// `compute_proposer_index` this function's own spec text calls is already
/// electra's widened-draw, `MAX_EFFECTIVE_BALANCE_ELECTRA`-weighted version,
/// not phase0's. A fulu validator can hold exactly the same balances an
/// electra one can, so nothing here would justify falling back to the
/// narrower, pre-electra acceptance test.
pub fn compute_proposer_indices(
    state: &BeaconState,
    epoch: Epoch,
    seed: Bytes32,
    indices: &[ValidatorIndex],
) -> Result<Vec<ValidatorIndex>> {
    let start_slot = compute_start_slot_at_epoch(epoch);

    let mut proposer_indices = Vec::with_capacity(preset::slots_per_epoch() as usize);
    for offset in 0..preset::slots_per_epoch() {
        let mut input = Vec::with_capacity(32 + 8);
        input.extend_from_slice(&seed.0);
        input.extend_from_slice(&(start_slot + offset).to_le_bytes());
        let slot_seed = hash(&input);

        let proposer_index = compute_proposer_index(indices, slot_seed, |index| {
            Ok(state.validator(index)?.effective_balance)
        })?;
        proposer_indices.push(proposer_index);
    }
    Ok(proposer_indices)
}

// ---------------------------------------------------------------------------
// Beacon state accessors
// ---------------------------------------------------------------------------

/// The proposer for every slot of `epoch`, computed fresh from that epoch's
/// active set and shuffling seed.
///
/// What [`initialize_proposer_lookahead`] calls once per epoch of the window,
/// and what the specification's `process_proposer_lookahead` (not implemented
/// in this file, see the module docs) calls once more each epoch boundary to
/// extend the window by one epoch.
pub fn get_beacon_proposer_indices(
    state: &BeaconState,
    epoch: Epoch,
) -> Result<Vec<ValidatorIndex>> {
    let indices = get_active_validator_indices(state, epoch);
    let seed = get_seed(state, epoch, constants::DOMAIN_BEACON_PROPOSER);
    compute_proposer_indices(state, epoch, seed, &indices)
}

/// The `proposer_lookahead` field, for whichever fork's state carries it.
///
/// Fulu introduces it; gloas keeps it at the identical type unchanged (see
/// `containers::gloas`'s module doc), so both variants read through here
/// rather than gloas carrying a duplicate accessor of its own. Scoped to
/// this one field rather than widening [`fulu_state_ref`], which also gates
/// `latest_execution_payload_header`, a field gloas does not carry at all,
/// so that projection has nothing true to answer for a gloas state.
fn proposer_lookahead<'a>(
    state: &'a BeaconState,
    function: &'static str,
) -> Result<&'a fulu::ProposerLookahead> {
    match state {
        BeaconState::Fulu(inner) => Ok(&inner.proposer_lookahead),
        BeaconState::Gloas(inner) => Ok(&inner.proposer_lookahead),
        BeaconState::Heze(inner) => Ok(&inner.proposer_lookahead),
        BeaconState::Pq(inner) => Ok(&inner.proposer_lookahead),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

/// The `proposer_lookahead` field, mutably. See [`proposer_lookahead`] for
/// why this is scoped to fulu and gloas rather than widening
/// [`fulu_state`]/[`fulu_state_ref`].
///
/// `pub(crate)`: `crate::beacon::stf::epoch::fulu::process_proposer_lookahead`,
/// shared by both forks (see that module's own doc), is the one caller.
pub(crate) fn proposer_lookahead_mut<'a>(
    state: &'a mut BeaconState,
    function: &'static str,
) -> Result<&'a mut fulu::ProposerLookahead> {
    match state {
        BeaconState::Fulu(inner) => Ok(&mut inner.proposer_lookahead),
        BeaconState::Gloas(inner) => Ok(&mut inner.proposer_lookahead),
        BeaconState::Heze(inner) => Ok(&mut inner.proposer_lookahead),
        BeaconState::Pq(inner) => Ok(&mut inner.proposer_lookahead),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

/// The proposer for the state's current slot.
///
/// Fulu's replacement for [`super::accessors::get_beacon_proposer_index`]: a
/// lookup into the current epoch's slice of `proposer_lookahead` rather than
/// a shuffle computed on demand. See the module docs for why that lookup is
/// possible at all and why the on-demand version is not simply reused here.
///
/// Also gloas's: gloas does not redefine this function (`containers::gloas`'s
/// module doc), so [`super::accessors::get_beacon_proposer_index`] routes
/// both `Fulu` and `Gloas` here rather than gloas carrying a copy of its own.
pub fn get_beacon_proposer_index(state: &BeaconState) -> Result<ValidatorIndex> {
    let lookahead = proposer_lookahead(state, "get_beacon_proposer_index")?;
    let index = (state.slot() % preset::slots_per_epoch()) as usize;
    lookahead
        .get(index)
        .copied()
        .ok_or(Error::IndexOutOfBounds {
            index,
            len: lookahead.len(),
        })
}

/// The proposer of `slot` as `state`'s `proposer_lookahead` names it, without
/// advancing the state: `None` when `slot` is before the state's epoch, past
/// the window's `MIN_SEED_LOOKAHEAD` epochs beyond it, or the state predates
/// fulu.
///
/// Exact, not an estimate: an epoch transition only shifts the window and
/// appends a new last epoch, so the entry a state holds for a later slot is the
/// one that slot's own state will hold.
///
/// Except across the PQ upgrade, which draws the proposers of its epoch and
/// the next again from the upgraded state (`upgrade_to_pq`, run with Izar's
/// upgrade): the entries a pre-PQ state holds for those slots are the
/// previous fork's draw, which can name a validator the upgrade exits. So a
/// pre-PQ state names no proposer at or after `PQ_FORK_EPOCH`.
pub fn lookahead_proposer(
    state: &BeaconState,
    slot: Slot,
    config: &Config,
) -> Option<ValidatorIndex> {
    let is_pq_state = matches!(state, BeaconState::Pq(_));
    if !is_pq_state && compute_epoch_at_slot(slot) >= config.fork_epoch(ForkName::Pq) {
        return None;
    }
    let lookahead = proposer_lookahead(state, "lookahead_proposer").ok()?;
    let window_start = compute_start_slot_at_epoch(get_current_epoch(state));
    let index = usize::try_from(slot.checked_sub(window_start)?).ok()?;
    lookahead.get(index).copied()
}

// ---------------------------------------------------------------------------
// Fork upgrade
// ---------------------------------------------------------------------------

/// The full lookahead window for `state`'s current epoch: every proposer from
/// the start of the current epoch through `MIN_SEED_LOOKAHEAD` full epochs
/// beyond it.
///
/// Used to seed `BeaconState::proposer_lookahead` from nothing, at genesis and
/// when upgrading to fulu, which is the only time the whole window has to be
/// computed at once; every later epoch only needs one more epoch appended; see
/// the module docs for why that step is not implemented here. The loop runs
/// `MIN_SEED_LOOKAHEAD + 1` times (the current epoch, plus that many ahead of
/// it) because that many epochs of `SLOTS_PER_EPOCH` proposers each is exactly
/// [`preset::PROPOSER_LOOKAHEAD_LENGTH`] slots, the window's fixed length.
pub fn initialize_proposer_lookahead(state: &BeaconState) -> Result<Vec<ValidatorIndex>> {
    let current_epoch = get_current_epoch(state);

    let mut lookahead = Vec::with_capacity(preset::proposer_lookahead_length());
    for offset in 0..=preset::MIN_SEED_LOOKAHEAD {
        lookahead.extend(get_beacon_proposer_indices(state, current_epoch + offset)?);
    }
    Ok(lookahead)
}

// ---------------------------------------------------------------------------
// Fork projection
// ---------------------------------------------------------------------------

/// The fulu state, mutably, or an error naming the function that needs one.
///
/// The write-side counterpart of [`fulu_state_ref`], for code that writes
/// fulu-only fields directly, such as `latest_execution_payload_header`, and
/// must refuse any other fork by name rather than panic. Its callers are
/// `process_execution_payload` and `assemble_blinded_block`.
///
/// `proposer_lookahead` deliberately does not go through here: see
/// [`proposer_lookahead_mut`].
pub(crate) fn fulu_state<'a>(
    state: &'a mut BeaconState,
    function: &'static str,
) -> Result<&'a mut fulu::BeaconState> {
    match state {
        BeaconState::Fulu(state) => Ok(state),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

/// The fulu state, immutably. See [`fulu_state`].
pub(crate) fn fulu_state_ref<'a>(
    state: &'a BeaconState,
    function: &'static str,
) -> Result<&'a fulu::BeaconState> {
    match state {
        BeaconState::Fulu(state) => Ok(state),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::fork::ForkName;

    /// A fulu state with `count` fully active, full-balance validators and a
    /// `proposer_lookahead` filled by [`initialize_proposer_lookahead`],
    /// positioned the same way `crate::beacon::helpers::test_state::with_validators`
    /// positions its phase0 state: one epoch in, so the previous epoch and
    /// the block-root history window both have entries.
    ///
    /// The shared builder leaves `proposer_lookahead` zeroed, since that field
    /// is fulu-specific and most of this module's per-fork test states never
    /// touch it; this is the caller that does, so it runs the real
    /// computation on top before handing the state back.
    fn fulu_state_with_validators(count: usize) -> BeaconState {
        let mut state =
            crate::beacon::helpers::test_state::with_validators_at(ForkName::Fulu, count);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        if let BeaconState::Fulu(fulu_state) = &mut state {
            fulu_state.proposer_lookahead = lookahead.try_into().expect(
                "initialize_proposer_lookahead returns exactly PROPOSER_LOOKAHEAD_LENGTH indices",
            );
        }
        state
    }

    #[test]
    fn initialize_proposer_lookahead_fills_the_whole_window() {
        let state = fulu_state_with_validators(32);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        assert_eq!(lookahead.len(), preset::proposer_lookahead_length());
        assert!(lookahead.iter().all(|index| *index < 32));
    }

    #[test]
    fn initialize_proposer_lookahead_matches_get_beacon_proposer_indices_epoch_by_epoch() {
        // The window is just those two (or more, at MIN_SEED_LOOKAHEAD greater
        // than one) epochs' worth of proposers concatenated, so recomputing
        // each epoch independently must reproduce the same slice.
        let state = fulu_state_with_validators(32);
        let current_epoch = get_current_epoch(&state);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();

        let mut expected = Vec::new();
        for offset in 0..=preset::MIN_SEED_LOOKAHEAD {
            expected.extend(get_beacon_proposer_indices(&state, current_epoch + offset).unwrap());
        }
        assert_eq!(lookahead, expected);
    }

    #[test]
    fn get_beacon_proposer_index_reads_the_current_slot_out_of_the_lookahead() {
        let state = fulu_state_with_validators(32);
        let expected = if let BeaconState::Fulu(fulu_state) = &state {
            fulu_state.proposer_lookahead[(state.slot() % preset::slots_per_epoch()) as usize]
        } else {
            unreachable!()
        };
        assert_eq!(get_beacon_proposer_index(&state).unwrap(), expected);
    }

    #[test]
    fn get_beacon_proposer_index_rejects_a_state_older_than_fulu() {
        let phase0_state = crate::beacon::helpers::test_state::with_validators(4);
        assert!(get_beacon_proposer_index(&phase0_state).is_err());
    }

    #[test]
    fn lookahead_proposer_reads_any_slot_of_the_window() {
        let state = fulu_state_with_validators(32);
        let config = Config::mainnet();
        assert_eq!(
            lookahead_proposer(&state, state.slot(), &config),
            Some(get_beacon_proposer_index(&state).unwrap())
        );
        let next_epoch = get_current_epoch(&state) + 1;
        let next_epoch_proposers = get_beacon_proposer_indices(&state, next_epoch).unwrap();
        for (offset, expected) in next_epoch_proposers.into_iter().enumerate() {
            let slot = compute_start_slot_at_epoch(next_epoch) + offset as u64;
            assert_eq!(lookahead_proposer(&state, slot, &config), Some(expected));
        }
    }

    #[test]
    fn lookahead_proposer_is_none_outside_the_window() {
        let state = fulu_state_with_validators(32);
        let config = Config::mainnet();
        let window_start = compute_start_slot_at_epoch(get_current_epoch(&state));
        assert_eq!(lookahead_proposer(&state, window_start - 1, &config), None);
        let past_window = window_start + preset::proposer_lookahead_length() as u64;
        assert_eq!(lookahead_proposer(&state, past_window, &config), None);
        let phase0_state = crate::beacon::helpers::test_state::with_validators(4);
        assert_eq!(
            lookahead_proposer(&phase0_state, phase0_state.slot(), &config),
            None
        );
    }

    /// The last heze state before the PQ upgrade holds the previous fork's
    /// draw for the upgrade epoch, which the upgrade replaces: it names no
    /// proposer there (a caller advances the state across the upgrade
    /// instead), while its own epoch's slots still read out of the window. A
    /// PQ state names every slot of its window.
    #[test]
    fn a_state_before_the_pq_upgrade_names_no_proposer_past_it() {
        let mut state = crate::beacon::helpers::test_state::with_validators_at(ForkName::Heze, 32);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let BeaconState::Heze(inner) = &mut state else {
            unreachable!("built as heze")
        };
        inner.proposer_lookahead = lookahead.clone().try_into().unwrap();
        let current_epoch = get_current_epoch(&state);
        let pq_epoch = current_epoch + 1;
        let config = Config::mainnet().with_fork_epoch(ForkName::Pq, pq_epoch);
        let window_start = compute_start_slot_at_epoch(current_epoch);
        let fork_slot = compute_start_slot_at_epoch(pq_epoch);

        assert_eq!(
            lookahead_proposer(&state, fork_slot - 1, &config),
            Some(lookahead[(fork_slot - 1 - window_start) as usize])
        );
        for slot in fork_slot..fork_slot + preset::slots_per_epoch() {
            assert_eq!(lookahead_proposer(&state, slot, &config), None, "{slot}");
        }
        // With no PQ upgrade scheduled, the same slots read out of the window.
        let unscheduled = Config::mainnet();
        assert_eq!(
            lookahead_proposer(&state, fork_slot, &unscheduled),
            Some(lookahead[(fork_slot - window_start) as usize])
        );

        let mut pq = crate::beacon::helpers::test_state::with_validators_at(ForkName::Pq, 32);
        let BeaconState::Pq(inner) = &mut pq else {
            unreachable!("built as PQ")
        };
        inner.proposer_lookahead = lookahead.clone().try_into().unwrap();
        let next_epoch_start = compute_start_slot_at_epoch(get_current_epoch(&pq) + 1);
        let pq_window_start = compute_start_slot_at_epoch(get_current_epoch(&pq));
        let config = Config::mainnet().with_fork_epoch(ForkName::Pq, 0);
        assert_eq!(
            lookahead_proposer(&pq, next_epoch_start, &config),
            Some(lookahead[(next_epoch_start - pq_window_start) as usize])
        );
    }
}
