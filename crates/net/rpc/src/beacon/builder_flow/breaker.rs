//! The circuit breaker: when the chain looks unhealthy, propose a local
//! block rather than a builder's.
//!
//! builder-specs leaves the conditions to the client; these follow
//! Lighthouse's. They read the proposal state alone, so two nodes holding
//! the same state agree. The empty slots right before the proposal are the
//! ones since the head block, which the state keeps as its latest block
//! header. Across the epoch's worth of slots before the proposal, a slot `i`
//! was empty iff `block_roots[i] == block_roots[i - 1]`, since
//! `process_slots` carries the previous root forward over an empty slot.
//!
//! From gloas a builder that fails leaves no empty slot: the block lands and
//! its payload never does. So there ([`check_gloas`]) the same thresholds count
//! withheld payloads, and slots without a block, which are a proposer's failure
//! and not a builder's, are not counted. See [`withheld_payloads`] for which
//! payloads those are.

use ethlambda_state_transition::beacon::helpers::accessors::get_block_root_at_slot;
use ethlambda_types::beacon::containers::{BeaconState, gloas};
use ethlambda_types::beacon::preset::{slots_per_epoch, slots_per_historical_root};
use ethlambda_types::beacon::primitives::{Epoch, Gwei, Slot};
use ethlambda_types::beacon::signing::compute_epoch_at_slot;

/// How unhealthy the chain may look before block production skips the
/// builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackThresholds {
    /// The most consecutive empty slots allowed right before the proposal; on
    /// gloas, the most payloads withheld in a row.
    pub skips: u64,
    /// The most empty slots allowed in the epoch's worth of slots before the
    /// proposal; on gloas, the most withheld payloads.
    pub skips_per_epoch: u64,
    /// The most epochs the proposal may be past the finalized checkpoint.
    pub epochs_since_finalization: u64,
}

impl FallbackThresholds {
    /// Lighthouse's defaults.
    pub const DEFAULT: Self = Self {
        skips: 3,
        skips_per_epoch: 8,
        epochs_since_finalization: 3,
    };
}

impl Default for FallbackThresholds {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why the breaker kept the builder out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trip {
    Syncing,
    OptimisticHead,
    /// Reads the state's realized `finalized_checkpoint`, not fork choice's.
    NoFinality,
    ConsecutiveSkips,
    SkipsPerEpoch,
    ConsecutiveWithheld,
    WithheldPerEpoch,
}

impl Trip {
    /// The metric label.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Syncing => "syncing",
            Self::OptimisticHead => "optimistic_head",
            Self::NoFinality => "no_finality",
            Self::ConsecutiveSkips => "consecutive_skips",
            Self::SkipsPerEpoch => "skips_per_epoch",
            Self::ConsecutiveWithheld => "consecutive_withheld",
            Self::WithheldPerEpoch => "withheld_per_epoch",
        }
    }
}

/// Whether the builder may be used for a block at `state`'s slot, before gloas.
///
/// `state` is the head state advanced to the proposal slot. `optimistic` and
/// `syncing` are the node's own view, which the state cannot know.
pub(crate) fn check(
    state: &BeaconState,
    thresholds: &FallbackThresholds,
    optimistic: bool,
    syncing: bool,
) -> Result<(), Trip> {
    if syncing {
        return Err(Trip::Syncing);
    }
    if optimistic {
        return Err(Trip::OptimisticHead);
    }
    let slot = state.slot();
    check_finality(slot, state.finalized_checkpoint().epoch, thresholds)?;
    // Every slot between the head block and the proposal was empty, so the
    // run is the distance between them: Lighthouse's `head_skips`.
    let head_slot = state.latest_block_header().slot;
    let consecutive = slot.saturating_sub(1).saturating_sub(head_slot);
    if consecutive > thresholds.skips {
        return Err(Trip::ConsecutiveSkips);
    }
    let window_start = slot.saturating_sub(slots_per_epoch()).max(1);
    let in_window = (window_start..slot).filter(|&i| is_empty(state, i)).count() as u64;
    if in_window > thresholds.skips_per_epoch {
        return Err(Trip::SkipsPerEpoch);
    }
    Ok(())
}

fn check_finality(
    slot: Slot,
    finalized: Epoch,
    thresholds: &FallbackThresholds,
) -> Result<(), Trip> {
    if compute_epoch_at_slot(slot).saturating_sub(finalized) > thresholds.epochs_since_finalization
    {
        return Err(Trip::NoFinality);
    }
    Ok(())
}

/// A payload its builder owed the chain and did not deliver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Withheld {
    pub(crate) slot: Slot,
    pub(crate) builder: gloas::BuilderIndex,
}

/// The payloads withheld on `state`'s chain since the start of the previous
/// epoch, in slot order. `quorum` is the builder payment quorum
/// (`builder_payment_quorum_threshold_for`).
///
/// Read off `builder_pending_payments`: a bid's payment stays there until its
/// payload lands, which clears it, or its epoch is settled. One still there at
/// the quorum is a builder the chain charges for a block whose payload never
/// came. That leaves out what is no builder's fault or not known to be: a
/// self-build (no payment), a block too few attested to, whose builder may
/// rightly hold back, and a block whose proposer was slashed (its payment is
/// deleted). It also leaves out a bid that pays only off chain, which the state
/// does not record.
///
/// The head block is never here, whether or not its payload arrived: votes for
/// it are only counted by the blocks after it. So a builder is held to account
/// one block late.
///
/// A payload revealed in time but skipped by the next proposer reads the same
/// as one withheld.
pub(crate) fn withheld_payloads(state: &gloas::BeaconState, quorum: Gwei) -> Vec<Withheld> {
    // The first half of the list is the previous epoch's slots, the second
    // the current one's.
    let first_slot_plus_epoch = state.slot - state.slot % slots_per_epoch();
    state
        .builder_pending_payments
        .iter()
        .enumerate()
        .filter(|(_, payment)| payment.withdrawal.amount > 0 && payment.weight >= quorum)
        .filter_map(|(index, payment)| {
            Some(Withheld {
                slot: (first_slot_plus_epoch + index as u64).checked_sub(slots_per_epoch())?,
                builder: payment.withdrawal.builder_index,
            })
        })
        .collect()
}

/// Whether external builders may be trusted with a gloas block at `state`'s
/// slot: [`check`] with withheld payloads in place of empty slots.
///
/// `state` is the head state advanced to the proposal slot, `withheld` its
/// [`withheld_payloads`], and `on_full_parent` whether the block extends the
/// head's payload, which the state does not show yet and which ends a run.
/// Blocks without a payload that are not in `withheld` neither extend a run nor
/// end it.
pub(crate) fn check_gloas(
    state: &gloas::BeaconState,
    thresholds: &FallbackThresholds,
    withheld: &[Withheld],
    on_full_parent: bool,
) -> Result<(), Trip> {
    let slot = state.slot;
    check_finality(slot, state.finalized_checkpoint.epoch, thresholds)?;
    let revealed = |slot: &Slot| {
        let index = (slot % slots_per_historical_root() as u64) as usize;
        state.execution_payload_availability.get(index) == Some(true)
    };
    let consecutive = match withheld.first() {
        Some(first) if !on_full_parent => {
            let run_start = (first.slot..slot).rev().find(revealed).unwrap_or(0);
            withheld.iter().filter(|w| w.slot >= run_start).count() as u64
        }
        _ => 0,
    };
    if consecutive > thresholds.skips {
        return Err(Trip::ConsecutiveWithheld);
    }
    let window_start = slot.saturating_sub(slots_per_epoch());
    let in_window = withheld.iter().filter(|w| w.slot >= window_start).count() as u64;
    if in_window > thresholds.skips_per_epoch {
        return Err(Trip::WithheldPerEpoch);
    }
    Ok(())
}

/// Whether slot `i` (with `0 < i < state.slot()`) had no block.
fn is_empty(state: &BeaconState, i: Slot) -> bool {
    match (
        get_block_root_at_slot(state, i),
        get_block_root_at_slot(state, i - 1),
    ) {
        (Ok(root), Ok(previous)) => root == previous,
        // Older than the state remembers: count it as filled, so a short
        // history never trips the breaker on its own.
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::primitives::{Epoch, H256};

    use super::*;

    /// A fulu state at `slot` whose every earlier slot had a block except
    /// those in `empty`, finalized at `finalized_epoch`. Its latest block
    /// header is the last of those blocks, as slot processing leaves it.
    fn state_at(slot: Slot, empty: &[Slot], finalized_epoch: Epoch) -> BeaconState {
        let mut state = with_signing_validators_at(ForkName::Fulu, 8);
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.slot = slot;
        fulu.finalized_checkpoint.epoch = finalized_epoch;
        let history = fulu.block_roots.len() as u64;
        let mut root = H256([0; 32]);
        for i in 0..slot {
            if !empty.contains(&i) {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&(i + 1).to_le_bytes());
                root = H256(bytes);
                fulu.latest_block_header.slot = i;
            }
            fulu.block_roots[(i % history) as usize] = root;
        }
        state
    }

    const LENIENT_SYNC: (bool, bool) = (false, false);

    fn check_at(state: &BeaconState) -> Result<(), Trip> {
        let (optimistic, syncing) = LENIENT_SYNC;
        check(state, &FallbackThresholds::DEFAULT, optimistic, syncing)
    }

    #[test]
    fn a_healthy_chain_uses_the_builder() {
        assert_eq!(check_at(&state_at(100, &[], 2)), Ok(()));
    }

    #[test]
    fn three_empty_slots_in_a_row_are_tolerated_and_four_are_not() {
        assert_eq!(check_at(&state_at(100, &[97, 98, 99], 2)), Ok(()));
        assert_eq!(
            check_at(&state_at(100, &[96, 97, 98, 99], 2)),
            Err(Trip::ConsecutiveSkips)
        );
    }

    #[test]
    fn eight_scattered_empty_slots_in_an_epoch_are_tolerated_and_nine_are_not() {
        let eight = [70, 72, 74, 76, 78, 80, 82, 84];
        assert_eq!(check_at(&state_at(100, &eight, 2)), Ok(()));
        let nine = [70, 72, 74, 76, 78, 80, 82, 84, 86];
        assert_eq!(check_at(&state_at(100, &nine, 2)), Err(Trip::SkipsPerEpoch));
    }

    #[test]
    fn empty_slots_outside_the_epoch_window_do_not_count() {
        let old = [10, 12, 14, 16, 18, 20, 22, 24, 26, 28];
        assert_eq!(check_at(&state_at(100, &old, 2)), Ok(()));
    }

    #[test]
    fn three_epochs_without_finality_are_tolerated_and_four_are_not() {
        // Slot 200 is in epoch 6.
        assert_eq!(check_at(&state_at(200, &[], 3)), Ok(()));
        assert_eq!(check_at(&state_at(200, &[], 2)), Err(Trip::NoFinality));
    }

    #[test]
    fn a_proposal_near_genesis_counts_no_slot_before_slot_one() {
        assert_eq!(check_at(&state_at(1, &[], 0)), Ok(()));
        assert_eq!(check_at(&state_at(5, &[], 0)), Ok(()));
        // Slots 1 to 4 are all empty: four in a row, and slot 0 is never judged.
        assert_eq!(
            check_at(&state_at(5, &[1, 2, 3, 4], 0)),
            Err(Trip::ConsecutiveSkips)
        );
        assert_eq!(check_at(&state_at(4, &[1, 2, 3], 0)), Ok(()));
    }

    #[test]
    fn a_history_that_wraps_is_read_at_its_wrapped_index() {
        let wrapped = 8192 + 100;
        assert_eq!(check_at(&state_at(wrapped, &[], 300)), Ok(()));
        let run = [wrapped - 4, wrapped - 3, wrapped - 2, wrapped - 1];
        assert_eq!(
            check_at(&state_at(wrapped, &run, 300)),
            Err(Trip::ConsecutiveSkips)
        );
    }

    #[test]
    fn a_slot_older_than_the_history_counts_as_filled() {
        let slot = 8192 + 100;
        let all_empty: Vec<Slot> = (1..slot).collect();
        let state = state_at(slot, &all_empty, 300);
        // Slot 1 is out of the state's reach, so its roots are not compared.
        assert!(!is_empty(&state, 1));
        assert!(is_empty(&state, slot - 1));
    }

    /// Slot processing leaves the latest block header at the head block, so
    /// the run counted from it holds on a state advanced the real way.
    #[test]
    fn the_run_is_counted_from_the_head_block_slot_processing_leaves() {
        use ethlambda_state_transition::beacon::block_production::advance_to_slot;
        use ethlambda_types::beacon::config::Config;

        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        // A head state as its block leaves it: the header at the state's slot.
        let mut head = with_signing_validators_at(ForkName::Fulu, 8);
        let BeaconState::Fulu(fulu) = &mut head else {
            unreachable!("built as fulu")
        };
        fulu.latest_block_header.slot = fulu.slot;
        let head_slot = head.slot();
        // The fixture's history is all zero roots, so only the consecutive
        // count is judged here.
        let thresholds = FallbackThresholds {
            skips_per_epoch: u64::MAX,
            ..FallbackThresholds::DEFAULT
        };
        let check_at = |slot| {
            let state = advance_to_slot(&head, slot, &config).unwrap();
            check(&state, &thresholds, false, false)
        };
        // Slots head+1 to head+3 empty: three in a row. Then four.
        assert_eq!(check_at(head_slot + 4), Ok(()));
        assert_eq!(check_at(head_slot + 5), Err(Trip::ConsecutiveSkips));
    }

    #[test]
    fn an_empty_run_that_does_not_end_right_before_the_proposal_is_not_consecutive() {
        // Five empty slots, but slot 99 had a block.
        assert_eq!(check_at(&state_at(100, &[90, 91, 92, 93, 94], 2)), Ok(()));
    }

    const QUORUM: Gwei = 1_000;

    /// A gloas state at slot 100 (epoch 3), finalized at epoch 2, where every
    /// payload landed except those of `withheld`, whose payments reached
    /// `weight`. Slot 64 is the first whose payments the state still holds.
    fn gloas_at_100(withheld: &[Slot], weight: Gwei) -> gloas::BeaconState {
        let BeaconState::Gloas(mut state) = with_signing_validators_at(ForkName::Gloas, 8) else {
            unreachable!("built as gloas")
        };
        state.slot = 100;
        state.finalized_checkpoint.epoch = 2;
        for slot in 0..99u64 {
            let landed = !withheld.contains(&slot);
            state
                .execution_payload_availability
                .set(slot as usize, landed)
                .unwrap();
        }
        for &slot in withheld {
            let payment = &mut state.builder_pending_payments[(slot - 64) as usize];
            payment.weight = weight;
            payment.withdrawal.amount = 1;
            payment.withdrawal.builder_index = slot % 2;
        }
        state
    }

    fn check_withheld(state: &gloas::BeaconState, on_full_parent: bool) -> Result<(), Trip> {
        let withheld = withheld_payloads(state, QUORUM);
        check_gloas(
            state,
            &FallbackThresholds::DEFAULT,
            &withheld,
            on_full_parent,
        )
    }

    #[test]
    fn a_withheld_payload_is_one_whose_builder_the_chain_charges() {
        let state = gloas_at_100(&[70, 97], QUORUM);
        let withheld = [(70, 0), (97, 1)].map(|(slot, builder)| Withheld { slot, builder });
        assert_eq!(withheld_payloads(&state, QUORUM), withheld);
        assert_eq!(
            withheld_payloads(&gloas_at_100(&[70, 97], QUORUM - 1), QUORUM),
            []
        );
        // Epoch 0 has no epoch before it for the first half to stand for.
        let mut early = gloas_at_100(&[70, 97], QUORUM);
        early.slot = 40 - 32;
        assert_eq!(withheld_payloads(&early, QUORUM).len(), 1);
    }

    #[test]
    fn four_payloads_withheld_in_a_row_trip_and_a_revealed_one_ends_the_run() {
        let trip = Err(Trip::ConsecutiveWithheld);
        assert_eq!(
            check_withheld(&gloas_at_100(&[96, 97, 98], QUORUM), false),
            Ok(())
        );
        let four = gloas_at_100(&[95, 96, 97, 98], QUORUM);
        assert_eq!(check_withheld(&four, false), trip);
        // The block extends the head's payload, so the run is over.
        assert_eq!(check_withheld(&four, true), Ok(()));
        // Slot 96's payload landed.
        assert_eq!(
            check_withheld(&gloas_at_100(&[93, 94, 95, 97, 98], QUORUM), false),
            Ok(())
        );
        // Slot 96 had no payload and nobody to blame: the run goes on over it.
        let mut gap = gloas_at_100(&[94, 95, 97, 98], QUORUM);
        gap.execution_payload_availability.set(96, false).unwrap();
        assert_eq!(check_withheld(&gap, false), trip);
    }

    #[test]
    fn nine_payloads_withheld_in_an_epoch_trip_and_older_ones_do_not_count() {
        let nine = [70, 72, 74, 76, 78, 80, 82, 84, 86];
        let state = gloas_at_100(&nine, QUORUM);
        assert_eq!(check_withheld(&state, true), Err(Trip::WithheldPerEpoch));
        // Slot 66 is more than an epoch back.
        let eight_recent = [66, 72, 74, 76, 78, 80, 82, 84, 86];
        assert_eq!(
            check_withheld(&gloas_at_100(&eight_recent, QUORUM), true),
            Ok(())
        );
    }

    #[test]
    fn slots_without_a_block_do_not_trip_gloas_and_lost_finality_does() {
        let mut state = gloas_at_100(&[], QUORUM);
        for slot in 60..100 {
            state
                .execution_payload_availability
                .set(slot, false)
                .unwrap();
        }
        assert_eq!(check_withheld(&state, false), Ok(()));
        state.slot = 200;
        assert_eq!(check_withheld(&state, false), Err(Trip::NoFinality));
    }

    #[test]
    fn an_optimistic_head_or_a_syncing_node_keeps_the_builder_out() {
        let state = state_at(100, &[], 2);
        let thresholds = FallbackThresholds::DEFAULT;
        assert_eq!(
            check(&state, &thresholds, true, false),
            Err(Trip::OptimisticHead)
        );
        assert_eq!(check(&state, &thresholds, false, true), Err(Trip::Syncing));
    }
}
