//! Weak subjectivity (phase0, electra and gloas `weak-subjectivity.md`, as of
//! consensus-specs v1.7.1, the release the spec tests are pinned to):
//! how long a finalized state stays safe to start from, and the checks a node
//! starting from one makes.
//!
//! A node that starts from a recent checkpoint instead of genesis trusts that
//! checkpoint. Within the weak subjectivity period, a conflicting checkpoint
//! cannot be finalized without at least `1/3 - SAFETY_DECAY/100` of the stake
//! being slashable; past it, the validator set may have turned over enough
//! that it can. So a node must not start from a state older than its period.
//!
//! The period is `MIN_VALIDATOR_WITHDRAWABILITY_DELAY` plus the epochs the
//! churn needs to move the safety margin, and the churn has three forms:
//!
//! - phase0 through deneb count validators: the churn limit of validators
//!   against the top-ups `MAX_DEPOSITS` deposits a slot can make, by phase0's
//!   `compute_weak_subjectivity_period` exactly as v1.7.1 writes it
//!   (the larger of the two terms when the average balance is high enough);
//! - electra and fulu count Gwei, since EIP-7251 lets one validator hold more
//!   than 32 ether: the balance churn limit;
//! - gloas gives activations, exits and consolidations churns of their own
//!   (EIP-8061, "Churn computations"), weighted two thirds, one third and one.
//!
//! EthLib's formalization (`EthLib/Consensus/WeakSubjectivity.lean`) agrees
//! with the last two, and with the check that a checkpoint is within its period
//! (`isWithinWeakSubjectivityPeriod`), case for case. It differs on phase0
//! through deneb: where the average balance is high enough, its
//! `phase0PeriodEpochs` adds what the validator churn takes alone, and
//! v1.7.1 the larger of that and what the top-ups take
//! (`max(epochs_for_validator_set_churn, epochs_for_balance_top_ups)`). This
//! module follows the specification ([`phase0_period_epochs`]), so its period
//! there is never shorter than EthLib's, and longer when the top-ups dominate.
//!
//! Every operation is on `u64`, as the specification's `uint64` is: a product
//! or a sum past `u64::MAX`, a difference below zero and a division by zero
//! are each an error here, never a wrapped value or a panic. The churn
//! helpers this module reads divide by configuration quotients without a
//! check, so a zero quotient is refused before they are called, and the
//! total active balance is summed here with a checked sum, where the shared
//! accessor saturates.

use crate::beacon::config::Config;
use crate::beacon::containers::{BeaconState, shared::Checkpoint};
use crate::beacon::helpers::accessors::{
    get_active_validator_indices, get_current_epoch, get_validator_churn_limit,
};
use crate::beacon::helpers::predicates::is_active_validator;
use crate::beacon::helpers::{electra, gloas};
use crate::beacon::primitives::{Epoch, Gwei, Root};
use crate::beacon::{ForkName, lean_fork_unreachable, preset};
use ethlambda_types::primitives::{H256, HashTreeRoot as _};

/// `SAFETY_DECAY`: the largest loss, in percent, of the `1/3` safety margin
/// the weak subjectivity period allows.
pub const SAFETY_DECAY: u64 = 10;

/// Gwei in one ether, the unit phase0's analysis counts balances in.
const ETH_TO_GWEI: u64 = 1_000_000_000;

/// Why weak subjectivity has no answer for a state or a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WeakSubjectivityError {
    /// A product or a sum of the named quantity is past `u64::MAX`.
    #[error("{0} overflows a u64")]
    Overflow(&'static str),
    /// A difference of the named quantity is below zero.
    #[error("{0} is below zero")]
    Underflow(&'static str),
    /// The named quantity divides by zero: no active validator, a zero churn
    /// or a zero configuration quotient.
    #[error("{0} divides by zero")]
    DivisionByZero(&'static str),
    /// The state is not at the checkpoint's epoch.
    #[error(
        "the state is at epoch {state_epoch}, not at the checkpoint's epoch {checkpoint_epoch}"
    )]
    EpochMismatch {
        checkpoint_epoch: Epoch,
        state_epoch: Epoch,
    },
    /// The state holds another block root at the checkpoint's epoch.
    #[error(
        "the state holds block root {state_root:?} at epoch {epoch}, not the checkpoint's \
         {checkpoint_root:?}"
    )]
    BlockRootMismatch {
        epoch: Epoch,
        checkpoint_root: Root,
        state_root: Root,
    },
    /// The state holds no block root for the epoch: the epoch starts after
    /// the state's slot, or before its `block_roots` window.
    #[error("the state at slot {state_slot} holds no block root for epoch {epoch}")]
    BlockRootUnavailable { epoch: Epoch, state_slot: u64 },
}

type Result<T> = std::result::Result<T, WeakSubjectivityError>;

fn mul(a: u64, b: u64, what: &'static str) -> Result<u64> {
    a.checked_mul(b)
        .ok_or(WeakSubjectivityError::Overflow(what))
}

fn add(a: u64, b: u64, what: &'static str) -> Result<u64> {
    a.checked_add(b)
        .ok_or(WeakSubjectivityError::Overflow(what))
}

fn sub(a: u64, b: u64, what: &'static str) -> Result<u64> {
    a.checked_sub(b)
        .ok_or(WeakSubjectivityError::Underflow(what))
}

fn div(a: u64, b: u64, what: &'static str) -> Result<u64> {
    a.checked_div(b)
        .ok_or(WeakSubjectivityError::DivisionByZero(what))
}

/// Refuses a configuration quotient a churn helper would divide by.
fn nonzero_quotient(quotient: u64, name: &'static str) -> Result<()> {
    if quotient == 0 {
        return Err(WeakSubjectivityError::DivisionByZero(name));
    }
    Ok(())
}

/// The epochs phase0's analysis adds to the withdrawal delay, from counts of
/// validators and ether, exactly as phase0's `compute_weak_subjectivity_period`
/// computes them in consensus-specs v1.7.1 (`specs/phase0/
/// weak-subjectivity.md`), which deneb and the forks between inherit.
///
/// - `n`: the number of active validators (`N`);
/// - `t`: their average balance, in ether (`t`);
/// - `max_balance`: the largest effective balance, in ether (`T`);
/// - `churn`: the validator churn limit, validators per epoch (`delta`);
/// - `top_ups`: the deposits one epoch can carry (`Delta`).
///
/// When `t * (200 + 12 * D) > T * (200 + 3 * D)` the period adds the larger of
/// what the validator churn and the balance top-ups take; otherwise what the
/// top-ups take on balances short of the largest.
pub fn phase0_period_epochs(
    n: u64,
    t: u64,
    max_balance: u64,
    churn: u64,
    top_ups: u64,
) -> Result<Epoch> {
    let d = SAFETY_DECAY;
    let low = mul(max_balance, 200 + 3 * d, "T * (200 + 3 * D)")?;
    let high = mul(t, 200 + 12 * d, "t * (200 + 12 * D)")?;
    if high > low {
        let numerator = mul(
            n,
            high - low,
            "N * (t * (200 + 12 * D) - T * (200 + 3 * D))",
        )?;
        let denominator = mul(
            mul(600, churn, "600 * delta")?,
            add(mul(2, t, "2 * t")?, max_balance, "2 * t + T")?,
            "600 * delta * (2 * t + T)",
        )?;
        let epochs_for_validator_set_churn = div(numerator, denominator, "the churn epochs")?;
        let epochs_for_balance_top_ups = div(
            mul(n, 200 + 3 * d, "N * (200 + 3 * D)")?,
            mul(600, top_ups, "600 * Delta")?,
            "the top-up epochs",
        )?;
        Ok(epochs_for_validator_set_churn.max(epochs_for_balance_top_ups))
    } else {
        let numerator = mul(
            mul(mul(3, n, "3 * N")?, d, "3 * N * D")?,
            t,
            "3 * N * D * t",
        )?;
        let denominator = mul(
            mul(200, top_ups, "200 * Delta")?,
            sub(max_balance, t, "T - t")?,
            "200 * Delta * (T - t)",
        )?;
        div(numerator, denominator, "the top-up epochs")
    }
}

/// From electra: the period of a total active balance against a churn, both in
/// Gwei. The churn must move the decayed margin, `SAFETY_DECAY / 100` of half
/// the balance: `min_delay + SAFETY_DECAY * total // (2 * churn * 100)`.
pub fn balance_churn_period(min_delay: Epoch, total: Gwei, churn: Gwei) -> Result<Epoch> {
    let numerator = mul(SAFETY_DECAY, total, "SAFETY_DECAY * t")?;
    let denominator = mul(mul(2, churn, "2 * delta")?, 100, "2 * delta * 100")?;
    let epochs_for_validator_set_churn = div(numerator, denominator, "the churn epochs")?;
    add(
        min_delay,
        epochs_for_validator_set_churn,
        "the weak subjectivity period",
    )
}

/// Gloas's weighted churn (EIP-8061, "Churn computations"), from the three
/// churn limits in Gwei: `2 * exit // 3 + activation // 3 + consolidation`.
pub fn gloas_weighted_churn(exit: Gwei, activation: Gwei, consolidation: Gwei) -> Result<Gwei> {
    let exit_part = mul(2, exit, "2 * exit churn")? / 3;
    let sum = add(exit_part, activation / 3, "the weighted churn")?;
    add(sum, consolidation, "the weighted churn")
}

/// `compute_weak_subjectivity_period`: the weak subjectivity period of
/// `state`, by the rule of its fork.
pub fn compute_weak_subjectivity_period(state: &BeaconState, config: &Config) -> Result<Epoch> {
    let min_delay = config.min_validator_withdrawability_delay;
    match state.fork_name() {
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb => {
            nonzero_quotient(config.churn_limit_quotient, "CHURN_LIMIT_QUOTIENT")?;
            let n = get_active_validator_indices(state, get_current_epoch(state)).len() as u64;
            let total = total_active_balance(state)?;
            let t = div(total, n, "the average balance (no active validator)")? / ETH_TO_GWEI;
            let max_balance = preset::MAX_EFFECTIVE_BALANCE / ETH_TO_GWEI;
            let churn = get_validator_churn_limit(state, config);
            let top_ups = mul(
                preset::MAX_DEPOSITS as u64,
                preset::slots_per_epoch(),
                "MAX_DEPOSITS * SLOTS_PER_EPOCH",
            )?;
            let epochs = phase0_period_epochs(n, t, max_balance, churn, top_ups)?;
            add(min_delay, epochs, "the weak subjectivity period")
        }
        ForkName::Electra | ForkName::Fulu => {
            nonzero_quotient(config.churn_limit_quotient, "CHURN_LIMIT_QUOTIENT")?;
            let total = total_active_balance(state)?;
            let churn = electra::balance_churn_limit_for(total, config);
            balance_churn_period(min_delay, total, churn)
        }
        ForkName::Gloas => {
            nonzero_quotient(
                config.churn_limit_quotient_gloas,
                "CHURN_LIMIT_QUOTIENT_GLOAS",
            )?;
            nonzero_quotient(
                config.consolidation_churn_limit_quotient,
                "CONSOLIDATION_CHURN_LIMIT_QUOTIENT",
            )?;
            let total = total_active_balance(state)?;
            let churn = gloas_weighted_churn(
                gloas::exit_churn_limit_for(total, config),
                gloas::activation_churn_limit_for(total, config),
                gloas::consolidation_churn_limit_for(total, config),
            )?;
            balance_churn_period(min_delay, total, churn)
        }
        ForkName::Lean => lean_fork_unreachable("compute_weak_subjectivity_period"),
    }
}

/// `get_total_active_balance` with a checked sum: the specification's
/// `uint64` sum fails past `u64::MAX`, where the shared accessor saturates.
/// Floored at one `EFFECTIVE_BALANCE_INCREMENT`, as the accessor is.
fn total_active_balance(state: &BeaconState) -> Result<Gwei> {
    let epoch = get_current_epoch(state);
    let total = state
        .iter_validators()
        .filter(|validator| is_active_validator(validator, epoch))
        .try_fold(0u64, |sum: Gwei, validator| {
            sum.checked_add(validator.effective_balance)
        })
        .ok_or(WeakSubjectivityError::Overflow("the total active balance"))?;
    Ok(total.max(preset::EFFECTIVE_BALANCE_INCREMENT))
}

/// The root of the block a checkpoint at `epoch` names, as `state` holds it:
/// the last block at or before the epoch's first slot.
///
/// At that very slot the state holds no root for its own slot yet, so the
/// root is its latest block header's. A block at that slot leaves the
/// header's `state_root` zero until the next slot's processing fills it in,
/// so the zero is replaced with the state's own root, which is what the
/// header commits to; a header whose root is already filled in names an
/// earlier block and is taken as it is. At a later slot, the state's
/// `block_roots` hold the epoch's block, for an epoch start at most
/// `SLOTS_PER_HISTORICAL_ROOT` slots back.
///
/// That window is checked here as a distance, `state.slot - start` in
/// `1..=SLOTS_PER_HISTORICAL_ROOT`, rather than through `get_block_root`,
/// whose `start + SLOTS_PER_HISTORICAL_ROOT` overflows a `u64` near its top:
/// wrapping there would refuse a root the state holds, and panic where
/// overflow is checked.
pub fn checkpoint_block_root(state: &BeaconState, epoch: Epoch) -> Result<Root> {
    let start = mul(epoch, preset::slots_per_epoch(), "the epoch's first slot")?;
    if state.slot() == start {
        let mut header = state.latest_block_header().clone();
        if header.state_root == H256::ZERO {
            header.state_root = state.hash_tree_root();
        }
        return Ok(header.hash_tree_root());
    }
    let window = preset::slots_per_historical_root() as u64;
    match state.slot().checked_sub(start) {
        Some(distance) if (1..=window).contains(&distance) => {
            Ok(state.block_roots()[(start % window) as usize])
        }
        _ => Err(WeakSubjectivityError::BlockRootUnavailable {
            epoch,
            state_slot: state.slot(),
        }),
    }
}

/// `is_within_weak_subjectivity_period`, at `current_epoch` (the epoch of the
/// store's current slot, `compute_epoch_at_slot(get_current_slot(store))`).
///
/// `ws_state` is the state at `ws_checkpoint`, which must be at the
/// checkpoint's epoch and hold its block root there
/// ([`checkpoint_block_root`]), or the call is an error rather than an
/// answer. The checkpoint is within its period while `current_epoch <=
/// ws_state_epoch + ws_period`.
pub fn is_within_weak_subjectivity_period(
    current_epoch: Epoch,
    ws_state: &BeaconState,
    ws_checkpoint: &Checkpoint,
    config: &Config,
) -> Result<bool> {
    let ws_state_epoch = get_current_epoch(ws_state);
    if ws_state_epoch != ws_checkpoint.epoch {
        return Err(WeakSubjectivityError::EpochMismatch {
            checkpoint_epoch: ws_checkpoint.epoch,
            state_epoch: ws_state_epoch,
        });
    }
    let state_root = checkpoint_block_root(ws_state, ws_checkpoint.epoch)?;
    if state_root != ws_checkpoint.root {
        return Err(WeakSubjectivityError::BlockRootMismatch {
            epoch: ws_checkpoint.epoch,
            checkpoint_root: ws_checkpoint.root,
            state_root,
        });
    }
    let ws_period = compute_weak_subjectivity_period(ws_state, config)?;
    let last_epoch = add(ws_state_epoch, ws_period, "ws_state_epoch + ws_period")?;
    Ok(current_epoch <= last_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::helpers::test_state::with_validators_at;

    const ETH: Gwei = ETH_TO_GWEI;

    /// `count` active validators of `balance` Gwei each, at `fork`, at the
    /// first slot of epoch 1.
    fn state_at(fork: ForkName, count: usize, balance: Gwei) -> BeaconState {
        let mut state = with_validators_at(fork, count);
        for index in 0..count as u64 {
            state.validator_mut(index).unwrap().effective_balance = balance;
        }
        state.apply_pending_mutations();
        state
    }

    /// Mainnet's config with a validator churn floor of `churn`, so a small
    /// registry still gives a churn term worth telling apart.
    fn phase0_config(churn: u64) -> Config {
        let mut config = Config::mainnet();
        config.min_per_epoch_churn_limit = churn;
        config
    }

    #[test]
    fn the_phase0_churn_branch_takes_the_larger_of_churn_and_top_ups() {
        // Mainnet's shape: 1M validators at 32 ETH, a churn of 15 and 512
        // deposits an epoch. The churn term is the larger.
        assert_eq!(phase0_period_epochs(1_000_000, 32, 32, 15, 512), Ok(3333));
        // A churn so large its own term falls below the top-ups' (748): the
        // specification adds the larger of the two.
        assert_eq!(phase0_period_epochs(1_000_000, 32, 32, 100, 512), Ok(748));
    }

    #[test]
    fn the_phase0_top_up_branch_counts_balances_short_of_the_largest() {
        // 20 ETH on average: 20 * 320 is not above 32 * 230.
        assert_eq!(phase0_period_epochs(100_000, 20, 32, 4, 512), Ok(48));
        // At the boundary, 23 * 320 == 32 * 230, the top-up branch.
        assert_eq!(phase0_period_epochs(100_000, 23, 32, 4, 512), Ok(74));
    }

    #[test]
    fn phase0_arithmetic_errors_instead_of_wrapping_or_panicking() {
        assert_eq!(
            phase0_period_epochs(1_000, 32, 32, 0, 512),
            Err(WeakSubjectivityError::DivisionByZero("the churn epochs"))
        );
        assert_eq!(
            phase0_period_epochs(1_000, 20, 32, 4, 0),
            Err(WeakSubjectivityError::DivisionByZero("the top-up epochs"))
        );
        assert!(matches!(
            phase0_period_epochs(u64::MAX, 32, 32, 4, 512),
            Err(WeakSubjectivityError::Overflow(_))
        ));
        assert!(matches!(
            phase0_period_epochs(1_000, u64::MAX, 32, 4, 512),
            Err(WeakSubjectivityError::Overflow(_))
        ));
    }

    #[test]
    fn the_balance_churn_period_is_the_decayed_margin_over_the_churn() {
        // 2,048 ETH against 1 ETH an epoch: 10 * 2048e9 / (2 * 1e9 * 100).
        assert_eq!(balance_churn_period(256, 2_048 * ETH, ETH), Ok(256 + 102));
        // Mainnet's shape: 34M ETH against a churn of 518 ETH.
        assert_eq!(
            balance_churn_period(256, 34_000_000 * ETH, 518 * ETH),
            Ok(256 + 3281)
        );
        assert_eq!(
            balance_churn_period(256, 2_048 * ETH, 0),
            Err(WeakSubjectivityError::DivisionByZero("the churn epochs"))
        );
        assert!(matches!(
            balance_churn_period(256, u64::MAX, ETH),
            Err(WeakSubjectivityError::Overflow(_))
        ));
        assert!(matches!(
            balance_churn_period(u64::MAX, 2_048 * ETH, ETH),
            Err(WeakSubjectivityError::Overflow(_))
        ));
    }

    #[test]
    fn gloas_weighs_exits_two_thirds_activations_one_third_and_consolidations_whole() {
        assert_eq!(
            gloas_weighted_churn(8 * ETH, 2 * ETH, 4 * ETH),
            Ok(5_333_333_333 + 666_666_666 + 4 * ETH)
        );
        assert!(matches!(
            gloas_weighted_churn(u64::MAX, 0, 0),
            Err(WeakSubjectivityError::Overflow(_))
        ));
    }

    /// Phase0 through deneb read the same rule off the state: 64 validators
    /// at 32 ETH and a churn of 1 add `64 * 2880 / (600 * 96)` epochs.
    #[test]
    fn phase0_to_deneb_states_take_the_phase0_rule() {
        let config = phase0_config(1);
        for fork in [
            ForkName::Phase0,
            ForkName::Altair,
            ForkName::Bellatrix,
            ForkName::Capella,
            ForkName::Deneb,
        ] {
            let state = state_at(fork, 64, 32 * ETH);
            assert_eq!(
                compute_weak_subjectivity_period(&state, &config),
                Ok(256 + 3),
                "{fork}"
            );
        }
    }

    /// The top-ups' term, when it is the larger, is the one added. 4,096
    /// validators against a churn of 1,000 add none for the churn, and
    /// `4096 * 230 / (600 * 16 * SLOTS_PER_EPOCH)` for the top-ups.
    #[test]
    fn a_phase0_state_whose_top_ups_outlast_its_churn_adds_the_top_ups() {
        let state = state_at(ForkName::Deneb, 4_096, 32 * ETH);
        let top_ups = if preset::slots_per_epoch() == 32 {
            3
        } else {
            12
        };
        assert_eq!(
            compute_weak_subjectivity_period(&state, &phase0_config(1_000)),
            Ok(256 + top_ups)
        );
    }

    /// 4,096 validators at 20 ETH take the top-up branch:
    /// `3 * 4096 * 10 * 20 / (200 * 16 * SLOTS_PER_EPOCH * 12)` epochs.
    #[test]
    fn a_phase0_state_short_of_the_largest_balance_takes_the_top_up_branch() {
        let state = state_at(ForkName::Phase0, 4_096, 20 * ETH);
        let epochs = if preset::slots_per_epoch() == 32 {
            2
        } else {
            8
        };
        assert_eq!(
            compute_weak_subjectivity_period(&state, &phase0_config(4)),
            Ok(256 + epochs)
        );
    }

    /// Electra and fulu count the balance churn: 2,048 ETH against a churn
    /// floor of 1 ETH add 102 epochs.
    #[test]
    fn electra_and_fulu_states_take_the_balance_churn_rule() {
        let mut config = Config::mainnet();
        config.min_per_epoch_churn_limit_electra = ETH;
        for fork in [ForkName::Electra, ForkName::Fulu] {
            let state = state_at(fork, 64, 32 * ETH);
            assert_eq!(
                compute_weak_subjectivity_period(&state, &config),
                Ok(256 + 102),
                "{fork}"
            );
        }
    }

    /// Gloas counts the weighted churn of three distinct limits: exits of 8
    /// ETH, activations capped at 2 ETH and consolidations of 4 ETH weigh
    /// 9,999,999,999 Gwei, so 2,048 ETH add 10 epochs. Electra's rule on the
    /// same config, or the limits swapped, would add 102 or 12.
    #[test]
    fn a_gloas_state_takes_the_weighted_churn_rule() {
        let mut config = Config::mainnet();
        config.min_per_epoch_churn_limit_electra = ETH;
        config.churn_limit_quotient_gloas = 256;
        config.max_per_epoch_activation_churn_limit_gloas = 2 * ETH;
        config.consolidation_churn_limit_quotient = 512;
        let state = state_at(ForkName::Gloas, 64, 32 * ETH);
        let total = 2_048 * ETH;
        assert_eq!(gloas::exit_churn_limit_for(total, &config), 8 * ETH);
        assert_eq!(gloas::activation_churn_limit_for(total, &config), 2 * ETH);
        assert_eq!(
            gloas::consolidation_churn_limit_for(total, &config),
            4 * ETH
        );
        assert_eq!(
            compute_weak_subjectivity_period(&state, &config),
            Ok(256 + 10)
        );
    }

    /// A zero quotient the churn helpers would divide by, a state with no
    /// active validator, a zero churn and a delay past `u64::MAX` are each an
    /// error, never a panic or a wrapped period.
    #[test]
    fn a_period_that_cannot_be_computed_is_an_error() {
        let mut zero_quotient = Config::mainnet();
        zero_quotient.churn_limit_quotient = 0;
        for fork in [ForkName::Deneb, ForkName::Electra, ForkName::Fulu] {
            let state = state_at(fork, 64, 32 * ETH);
            assert_eq!(
                compute_weak_subjectivity_period(&state, &zero_quotient),
                Err(WeakSubjectivityError::DivisionByZero(
                    "CHURN_LIMIT_QUOTIENT"
                )),
                "{fork}"
            );
        }
        let gloas_state = state_at(ForkName::Gloas, 64, 32 * ETH);
        let mut zero_gloas = Config::mainnet();
        zero_gloas.churn_limit_quotient_gloas = 0;
        assert_eq!(
            compute_weak_subjectivity_period(&gloas_state, &zero_gloas),
            Err(WeakSubjectivityError::DivisionByZero(
                "CHURN_LIMIT_QUOTIENT_GLOAS"
            ))
        );
        let mut zero_consolidation = Config::mainnet();
        zero_consolidation.consolidation_churn_limit_quotient = 0;
        assert_eq!(
            compute_weak_subjectivity_period(&gloas_state, &zero_consolidation),
            Err(WeakSubjectivityError::DivisionByZero(
                "CONSOLIDATION_CHURN_LIMIT_QUOTIENT"
            ))
        );
        let mut no_churn = Config::mainnet();
        no_churn.min_per_epoch_churn_limit_electra = 0;
        no_churn.max_per_epoch_activation_churn_limit_gloas = 0;
        no_churn.consolidation_churn_limit_quotient = u64::MAX;
        assert_eq!(
            compute_weak_subjectivity_period(&gloas_state, &no_churn),
            Err(WeakSubjectivityError::DivisionByZero("the churn epochs"))
        );

        let mut exited = state_at(ForkName::Phase0, 64, 32 * ETH);
        for index in 0..64 {
            exited.validator_mut(index).unwrap().exit_epoch = 0;
        }
        assert_eq!(
            compute_weak_subjectivity_period(&exited, &phase0_config(1)),
            Err(WeakSubjectivityError::DivisionByZero(
                "the average balance (no active validator)"
            ))
        );

        let heavy = state_at(ForkName::Electra, 4, u64::MAX / 2);
        assert_eq!(
            compute_weak_subjectivity_period(&heavy, &Config::mainnet()),
            Err(WeakSubjectivityError::Overflow("the total active balance"))
        );

        let mut long_delay = phase0_config(1);
        long_delay.min_validator_withdrawability_delay = u64::MAX;
        let state = state_at(ForkName::Phase0, 64, 32 * ETH);
        assert!(matches!(
            compute_weak_subjectivity_period(&state, &long_delay),
            Err(WeakSubjectivityError::Overflow(_))
        ));
    }

    fn root(byte: u8) -> Root {
        H256::repeat_byte(byte)
    }

    /// At its epoch's first slot, a state holding the block of that slot
    /// names it by its header, whose zero `state_root` stands for the state's
    /// own root; a header already filled in names an earlier block as it is.
    #[test]
    fn at_the_epochs_first_slot_the_root_is_the_latest_headers() {
        let mut state = state_at(ForkName::Phase0, 8, 32 * ETH);
        let start = preset::slots_per_epoch();
        assert_eq!(state.slot(), start);
        state.latest_block_header_mut().slot = start;
        state.latest_block_header_mut().parent_root = root(1);
        state.latest_block_header_mut().state_root = H256::ZERO;

        let mut filled = state.latest_block_header().clone();
        filled.state_root = state.hash_tree_root();
        assert_eq!(
            checkpoint_block_root(&state, 1),
            Ok(filled.hash_tree_root())
        );
        assert_ne!(
            checkpoint_block_root(&state, 1),
            Ok(state.latest_block_header().hash_tree_root()),
            "the zero state root is replaced"
        );

        state.latest_block_header_mut().slot = start - 2;
        state.latest_block_header_mut().state_root = root(7);
        let header = state.latest_block_header().clone();
        assert_eq!(
            checkpoint_block_root(&state, 1),
            Ok(header.hash_tree_root())
        );
    }

    /// Past the epoch's first slot, the root is the one `block_roots` holds
    /// for that slot; an epoch after the state, or older than its window,
    /// has none.
    #[test]
    fn past_the_epochs_first_slot_the_root_is_read_from_block_roots() {
        let mut state = state_at(ForkName::Phase0, 8, 32 * ETH);
        let spe = preset::slots_per_epoch();
        *state.slot_mut() = 3 * spe + 1;
        for epoch in 0..=3u64 {
            let slot = (epoch * spe) as usize % preset::slots_per_historical_root();
            state.block_roots_mut()[slot] = root(epoch as u8 + 1);
        }
        for epoch in 0..=3u64 {
            assert_eq!(
                checkpoint_block_root(&state, epoch),
                Ok(root(epoch as u8 + 1))
            );
        }
        assert_eq!(
            checkpoint_block_root(&state, 4),
            Err(WeakSubjectivityError::BlockRootUnavailable {
                epoch: 4,
                state_slot: 3 * spe + 1
            })
        );
        *state.slot_mut() = preset::slots_per_historical_root() as u64 + 2 * spe;
        assert!(matches!(
            checkpoint_block_root(&state, 0),
            Err(WeakSubjectivityError::BlockRootUnavailable { epoch: 0, .. })
        ));
    }

    /// The checkpoint stays within its period up to and including epoch
    /// `ws_state_epoch + ws_period`, and not one epoch more.
    #[test]
    fn the_period_ends_at_the_state_epoch_plus_the_period() {
        let state = state_at(ForkName::Phase0, 64, 32 * ETH);
        let config = phase0_config(1);
        let checkpoint = Checkpoint {
            epoch: 1,
            root: checkpoint_block_root(&state, 1).unwrap(),
        };
        let last = 1 + 259;
        for (current, within) in [(0, true), (1, true), (last, true), (last + 1, false)] {
            assert_eq!(
                is_within_weak_subjectivity_period(current, &state, &checkpoint, &config),
                Ok(within),
                "{current}"
            );
        }
        assert_eq!(
            is_within_weak_subjectivity_period(u64::MAX, &state, &checkpoint, &config),
            Ok(false)
        );
    }

    /// The state must be the checkpoint's: at its epoch, holding its root.
    #[test]
    fn a_state_that_is_not_the_checkpoints_is_an_error() {
        let state = state_at(ForkName::Phase0, 64, 32 * ETH);
        let config = phase0_config(1);
        let own = checkpoint_block_root(&state, 1).unwrap();
        let elsewhere = Checkpoint {
            epoch: 2,
            root: own,
        };
        assert_eq!(
            is_within_weak_subjectivity_period(1, &state, &elsewhere, &config),
            Err(WeakSubjectivityError::EpochMismatch {
                checkpoint_epoch: 2,
                state_epoch: 1
            })
        );
        let other = Checkpoint {
            epoch: 1,
            root: root(9),
        };
        assert_eq!(
            is_within_weak_subjectivity_period(1, &state, &other, &config),
            Err(WeakSubjectivityError::BlockRootMismatch {
                epoch: 1,
                checkpoint_root: root(9),
                state_root: own
            })
        );
    }

    /// Near the top of `u64`, an epoch start the state's `block_roots` still
    /// reach is answered from them: the window is a distance from the state's
    /// slot, never `start + SLOTS_PER_HISTORICAL_ROOT`, which overflows there.
    /// Neither a start past the state nor one a whole window back is.
    #[test]
    fn the_block_roots_window_holds_at_the_top_of_u64() {
        let mut state = state_at(ForkName::Phase0, 8, 32 * ETH);
        let spe = preset::slots_per_epoch();
        let window = preset::slots_per_historical_root() as u64;
        *state.slot_mut() = u64::MAX;
        // The last epoch whose first slot is before the state's.
        let last_start = (u64::MAX - 1) / spe * spe;
        let last = last_start / spe;
        state.block_roots_mut()[(last_start % window) as usize] = root(0x42);
        assert!(
            last_start.checked_add(window).is_none(),
            "the old sum overflows"
        );
        assert_eq!(checkpoint_block_root(&state, last), Ok(root(0x42)));

        // The earliest epoch start still inside the window, and one before it.
        let earliest = (u64::MAX - window).div_ceil(spe);
        let earliest_start = earliest * spe;
        assert!(u64::MAX - earliest_start <= window);
        state.block_roots_mut()[(earliest_start % window) as usize] = root(0x43);
        assert_eq!(checkpoint_block_root(&state, earliest), Ok(root(0x43)));
        assert_eq!(
            checkpoint_block_root(&state, earliest - 1),
            Err(WeakSubjectivityError::BlockRootUnavailable {
                epoch: earliest - 1,
                state_slot: u64::MAX
            })
        );

        // A state one slot short of the top asked for the epoch after it.
        *state.slot_mut() = last_start - 1;
        assert_eq!(
            checkpoint_block_root(&state, last),
            Err(WeakSubjectivityError::BlockRootUnavailable {
                epoch: last,
                state_slot: last_start - 1
            })
        );
    }
}
