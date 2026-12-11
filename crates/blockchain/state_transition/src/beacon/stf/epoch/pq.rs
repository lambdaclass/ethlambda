//! The PQ fork's epoch processing (consensus-specs
//! `specs/_features/pq/beacon-chain.md`, on the `pq` branch at
//! `66f143ec87da07452e3059b0954584014043125e`).
//!
//! Gloas's driver without `process_sync_committee_updates` (sync committees are
//! gone), with [`process_aggregation_committee_window`] and
//! [`process_preregistration_expiry`] appended, and its own
//! [`process_pending_deposits`]: a deposit names an XMSS key after 16 zero
//! bytes or a legacy BLS key, carries a VRF root where its signature was, and
//! is never signature-checked.

use crate::beacon::config::Config;
use crate::beacon::constants::FAR_FUTURE_EPOCH;
use crate::beacon::containers::{BeaconState, electra, pq, shared::Validator};
use crate::beacon::error::{Error, Result};
use crate::beacon::helpers::accessors::{CommitteeCache, get_current_epoch};
use crate::beacon::helpers::electra::{get_max_effective_balance, pending_queue_fields};
use crate::beacon::helpers::gloas::get_activation_churn_limit;
use crate::beacon::helpers::misc::{compute_epoch_at_slot, compute_start_slot_at_epoch};
use crate::beacon::helpers::mutators::increase_balance;
use crate::beacon::helpers::pq::{
    compute_aggregation_committees, compute_deposit_pubkey, compute_deposit_vrf_root,
    is_legacy_pubkey, pq_state,
};
use crate::beacon::preset;
use crate::beacon::primitives::{Gwei, ValidatorIndex};

/// `process_epoch` (modified in PQ).
pub fn process_epoch(state: &mut BeaconState, config: &Config) -> Result<()> {
    super::altair::process_justification_and_finalization(state)?;
    super::altair::process_inactivity_updates(state, config)?;
    super::altair::process_rewards_and_penalties(state, config)?;
    super::electra::process_registry_updates(state, config)?;
    super::electra::process_slashings(state, config)?;
    super::process_eth1_data_reset(state)?;
    // [Modified in PQ]
    process_pending_deposits(state, config)?;
    super::electra::process_pending_consolidations(state, config)?;
    super::gloas::process_builder_pending_payments(state)?;
    super::electra::process_effective_balance_updates(state)?;
    super::process_slashings_reset(state)?;
    super::process_randao_mixes_reset(state)?;
    super::capella::process_historical_summaries_update(state)?;
    super::gloas::process_participation_flag_updates(state)?;
    // [Modified in PQ] Removed `process_sync_committee_updates`.
    super::fulu::process_proposer_lookahead(state)?;
    super::gloas::process_ptc_window(state)?;
    // [New in PQ]
    process_aggregation_committee_window(state)?;
    // [New in PQ:EIP8205]
    process_preregistration_expiry(state)?;
    if ethlambda_types::beacon::config::x_committee_counts_enabled() {
        let current = get_current_epoch(state);
        let now_active =
            crate::beacon::helpers::accessors::get_active_validator_indices(state, current).len();
        let next_active =
            crate::beacon::helpers::accessors::get_active_validator_indices(state, current + 1)
                .len();
        if now_active != next_active {
            tracing::warn!(
                next_epoch = current + 1,
                previous_active_validators = now_active,
                active_validators = next_active,
                "PQ rotating geometry active validator set changed; configured schedule stays unchanged, measurements are outside the fixed-size experiment"
            );
        }
    }
    Ok(())
}

/// `process_aggregation_committee_window`: shifts the window down one epoch
/// and fills the newly visible epoch's aggregation committees.
pub fn process_aggregation_committee_window(state: &mut BeaconState) -> Result<()> {
    let next_epoch = get_current_epoch(state) + preset::MIN_SEED_LOOKAHEAD + 1;
    let start_slot = compute_start_slot_at_epoch(next_epoch);
    let committees = CommitteeCache::default();
    let mut new_slice = Vec::with_capacity(preset::slots_per_epoch() as usize);
    for slot in start_slot..start_slot + preset::slots_per_epoch() {
        new_slice.push(compute_aggregation_committees(state, slot, &committees)?);
    }

    let inner = pq_state(state, "process_aggregation_committee_window")?;
    let slots_per_epoch = preset::slots_per_epoch() as usize;
    let mut window = Vec::with_capacity(preset::aggregation_committee_window_length());
    window.extend_from_slice(&inner.aggregation_committee_window[slots_per_epoch..]);
    window.extend(new_slice);
    inner.aggregation_committee_window = window.try_into().expect(
        "dropping SLOTS_PER_EPOCH entries and appending SLOTS_PER_EPOCH more preserves the length",
    );
    Ok(())
}

/// `process_preregistration_expiry`: drops the records whose `expiry_epoch`
/// the latest payload's epoch has reached.
///
/// The latest payload's epoch, not the state's: that payload's execution
/// requests are applied by the next block, so a record is kept until every
/// payload before its `expiry_epoch` has had its requests checked against it,
/// across empty epochs too.
pub fn process_preregistration_expiry(state: &mut BeaconState) -> Result<()> {
    let inner = pq_state(state, "process_preregistration_expiry")?;
    let latest_payload_epoch = compute_epoch_at_slot(inner.latest_execution_payload_bid.slot);
    let validators: Vec<pq::ValidatorPreregistration> = inner
        .validator_preregistrations
        .iter()
        .filter(|record| latest_payload_epoch < record.expiry_epoch)
        .cloned()
        .collect();
    let builders: Vec<pq::BuilderPreregistration> = inner
        .builder_preregistrations
        .iter()
        .filter(|record| latest_payload_epoch < record.expiry_epoch)
        .cloned()
        .collect();
    inner.validator_preregistrations = validators.into();
    inner.builder_preregistrations = builders.into();
    Ok(())
}

/// `process_pending_deposits` (modified in PQ): gloas's activation-only churn
/// budget, each deposit's validator found by [`compute_deposit_pubkey`].
/// A legacy deposit consumes churn like any other deposit.
/// Otherwise anyone could deposit for the key derived from a BLS key and top
/// that active validator up with legacy deposits outside the churn.
pub fn process_pending_deposits(state: &mut BeaconState, config: &Config) -> Result<()> {
    let next_epoch = get_current_epoch(state) + 1;
    let churn_limit = get_activation_churn_limit(state, config)?;
    let finalized_slot = compute_start_slot_at_epoch(state.finalized_checkpoint().epoch);

    let (available_for_processing, deposits) = {
        let mut fields = pending_queue_fields(state, "process_pending_deposits")?;
        let available = fields
            .deposit_balance_to_consume()
            .checked_add(churn_limit)
            .ok_or(Error::ArithmeticOverflow(
                "deposit_balance_to_consume + get_activation_churn_limit(state)",
            ))?;
        (available, fields.take_pending_deposits())
    };

    let mut processed_amount: Gwei = 0;
    let mut next_deposit_index = 0usize;
    let mut deposits_to_postpone: Vec<electra::PendingDeposit> = Vec::new();
    let mut is_churn_limit_reached = false;

    for deposit in &deposits {
        if deposit.slot > finalized_slot {
            break;
        }
        if next_deposit_index >= preset::MAX_PENDING_DEPOSITS_PER_EPOCH as usize {
            break;
        }

        let record_key = compute_deposit_pubkey(&deposit.pubkey).to_request_key();
        let (is_validator_exited, is_validator_withdrawn) = state
            .iter_validators()
            .find(|validator| validator.pubkey == record_key)
            .map(|validator| {
                (
                    validator.exit_epoch < FAR_FUTURE_EPOCH,
                    validator.withdrawable_epoch < next_epoch,
                )
            })
            .unwrap_or((false, false));

        if is_validator_withdrawn {
            // Deposited balance will never become active: credited without
            // consuming churn.
            apply_pending_deposit(state, deposit, config)?;
        } else if is_validator_exited {
            deposits_to_postpone.push(deposit.clone());
        } else {
            match processed_amount.checked_add(deposit.amount) {
                Some(sum) if sum <= available_for_processing => {
                    processed_amount = sum;
                    apply_pending_deposit(state, deposit, config)?;
                }
                _ => {
                    is_churn_limit_reached = true;
                    break;
                }
            }
        }
        next_deposit_index += 1;
    }

    let remaining: Vec<electra::PendingDeposit> = deposits
        .into_iter()
        .skip(next_deposit_index)
        .chain(deposits_to_postpone)
        .collect();
    let deposit_balance_to_consume = if is_churn_limit_reached {
        available_for_processing
            .checked_sub(processed_amount)
            .ok_or(Error::ArithmeticOverflow(
                "available_for_processing - processed_amount",
            ))?
    } else {
        0
    };

    let mut fields = pending_queue_fields(state, "process_pending_deposits")?;
    fields.set_pending_deposits(remaining)?;
    *fields.deposit_balance_to_consume_mut() = deposit_balance_to_consume;
    Ok(())
}

/// `apply_pending_deposit` (modified in PQ): a deposit for a new validator is
/// not verified, its validator takes the deposit's VRF root, and a legacy
/// deposit's validator is exited at once, without consuming exit churn, since
/// it was never active.
/// A legacy deposit tops up a validator only if their withdrawal credentials
/// are equal, and is discarded otherwise.
pub fn apply_pending_deposit(
    state: &mut BeaconState,
    deposit: &electra::PendingDeposit,
    config: &Config,
) -> Result<()> {
    let record_key = compute_deposit_pubkey(&deposit.pubkey).to_request_key();
    let existing = state
        .iter_validators()
        .position(|validator| validator.pubkey == record_key);
    if let Some(index) = existing {
        let index = index as ValidatorIndex;
        // Anyone can make a regular deposit for the key derived from a BLS key.
        // So the BLS key's own deposit must not credit a validator it does not own.
        if is_legacy_pubkey(&deposit.pubkey)
            && state.validator(index)?.withdrawal_credentials != deposit.withdrawal_credentials
        {
            return Ok(());
        }
        return increase_balance(state, index, deposit.amount);
    }

    let index = state.validator_count() as ValidatorIndex;
    let mut validator = Validator {
        pubkey: record_key,
        withdrawal_credentials: deposit.withdrawal_credentials,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
        ..Default::default()
    };
    let max_effective_balance = get_max_effective_balance(&validator);
    validator.effective_balance = (deposit.amount
        - deposit.amount % preset::EFFECTIVE_BALANCE_INCREMENT)
        .min(max_effective_balance);
    let validator = pq::Validator {
        record: validator,
        vrf_root: compute_deposit_vrf_root(deposit),
    };
    state.push_pq_validator(validator, deposit.amount)?;
    pending_queue_fields(state, "apply_pending_deposit")?
        .push_empty_participation_and_inactivity()?;

    if is_legacy_pubkey(&deposit.pubkey) {
        let epoch = get_current_epoch(state);
        let validator = state.validator_mut(index)?;
        validator.exit_epoch = epoch;
        validator.withdrawable_epoch = epoch
            .checked_add(config.min_validator_withdrawability_delay)
            .ok_or(Error::ArithmeticOverflow(
                "epoch + MIN_VALIDATOR_WITHDRAWABILITY_DELAY",
            ))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX;
    use crate::beacon::fork::ForkName;
    use crate::beacon::helpers::pq::compute_legacy_xmss_pubkey;
    use crate::beacon::helpers::test_state::with_validators_at;
    use crate::beacon::primitives::{BlsPubkey, BlsSignature, Bytes32};

    fn pq_inner(state: &mut BeaconState) -> &mut pq::BeaconState {
        match state {
            BeaconState::Pq(inner) => inner,
            _ => unreachable!("a PQ state"),
        }
    }

    /// A BLS key: its first 16 bytes are not all zero.
    fn bls_pubkey() -> BlsPubkey {
        let mut pubkey = BlsPubkey::default();
        pubkey.0[0] = 0x80;
        pubkey.0[47] = 0x01;
        pubkey
    }

    fn credentials(byte: u8) -> Bytes32 {
        let mut credentials = Bytes32::repeat_byte(byte);
        credentials.0[0] = ETH1_ADDRESS_WITHDRAWAL_PREFIX;
        credentials.0[1..12].fill(0);
        credentials
    }

    fn deposit(pubkey: BlsPubkey, credentials: Bytes32, amount: Gwei) -> electra::PendingDeposit {
        electra::PendingDeposit {
            pubkey,
            withdrawal_credentials: credentials,
            amount,
            signature: BlsSignature::default(),
            slot: 0,
        }
    }

    #[test]
    fn a_legacy_deposit_does_not_top_up_a_validator_with_other_credentials() {
        let mut state = with_validators_at(ForkName::Pq, 64);
        let index = state.validator_count() as ValidatorIndex;
        let bls = bls_pubkey();
        // An attacker deposits first for the XMSS key derived from the victim's
        // BLS key, with the attacker's own credentials.
        let derived = compute_legacy_xmss_pubkey(&bls).to_request_key();
        let regular = deposit(
            derived,
            credentials(0x77),
            preset::EFFECTIVE_BALANCE_INCREMENT,
        );
        // The victim's legacy deposit maps to the same validator.
        let legacy = deposit(bls, credentials(0x11), preset::MIN_ACTIVATION_BALANCE);
        let inner = pq_inner(&mut state);
        inner.pending_deposits.push(regular.clone()).unwrap();
        inner.pending_deposits.push(legacy.clone()).unwrap();
        inner.deposit_balance_to_consume = regular.amount + legacy.amount;

        process_pending_deposits(&mut state, &Config::active()).unwrap();

        // The legacy deposit is discarded: the attacker's validator keeps only
        // its own deposit, and the queue is empty.
        assert_eq!(state.validator_count() as ValidatorIndex, index + 1);
        let validator = state.validator(index).unwrap();
        assert_eq!(
            validator.withdrawal_credentials,
            regular.withdrawal_credentials
        );
        assert_eq!(state.balance(index).unwrap(), regular.amount);
        assert!(pq_inner(&mut state).pending_deposits.is_empty());
    }

    #[test]
    fn a_legacy_deposit_tops_up_a_validator_with_the_same_credentials() {
        let mut state = with_validators_at(ForkName::Pq, 64);
        let index = 0;
        let bls = bls_pubkey();
        let legacy = deposit(bls, credentials(0x11), preset::EFFECTIVE_BALANCE_INCREMENT);
        // A withdrawn validator under the derived key, with the deposit's
        // credentials: credited at once, without churn.
        let epoch = get_current_epoch(&state);
        let validator = state.validator_mut(index).unwrap();
        validator.pubkey = compute_legacy_xmss_pubkey(&bls).to_request_key();
        validator.withdrawal_credentials = legacy.withdrawal_credentials;
        validator.exit_epoch = epoch;
        validator.withdrawable_epoch = epoch;
        let before = state.balance(index).unwrap();
        let inner = pq_inner(&mut state);
        inner.pending_deposits.push(legacy.clone()).unwrap();
        inner.deposit_balance_to_consume = 0;

        process_pending_deposits(&mut state, &Config::active()).unwrap();

        assert_eq!(state.balance(index).unwrap(), before + legacy.amount);
        assert!(pq_inner(&mut state).pending_deposits.is_empty());
    }

    #[test]
    fn a_legacy_deposit_consumes_churn() {
        let mut state = with_validators_at(ForkName::Pq, 64);
        let count = state.validator_count();
        let config = Config::active();
        let churn = get_activation_churn_limit(&state, &config).unwrap();
        // A legacy deposit for a new validator, larger than one epoch's churn.
        let legacy = deposit(
            bls_pubkey(),
            credentials(0x11),
            churn + preset::EFFECTIVE_BALANCE_INCREMENT,
        );
        let inner = pq_inner(&mut state);
        inner.pending_deposits.push(legacy.clone()).unwrap();
        inner.deposit_balance_to_consume = 0;

        process_pending_deposits(&mut state, &config).unwrap();

        // It waits in the queue like any other deposit.
        assert_eq!(state.validator_count(), count);
        let inner = pq_inner(&mut state);
        assert_eq!(inner.pending_deposits.to_vec(), [legacy]);
        assert_eq!(inner.deposit_balance_to_consume, churn);
    }
}
