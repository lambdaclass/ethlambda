//! Izar's validator record rules (consensus-specs `specs/izar/beacon-chain.md`
//! on the `pq-orbit` branch, at `9fbec5e4`), which PQ inherits.
//!
//! Izar replaces a validator's withdrawal credentials with an execution
//! address and a maximum effective balance of its own, which the validator
//! sets through a sweep threshold request (EIP-8148), and raises the
//! effective balance ceiling to `MAX_EFFECTIVE_BALANCE_IZAR` (EIP-8561). The
//! sweep pays out what is above a validator's maximum effective balance, and
//! nothing to a validator without an execution address.
//!
//! This build runs Izar only as the first half of the PQ upgrade (the two
//! share an epoch), so every rule here runs on a PQ state and reads PQ's
//! records ([`pq::Validator`]).

use crate::beacon::containers::pq;
use crate::beacon::preset;
use crate::beacon::primitives::{Bytes32, Epoch, ExecutionAddress, Gwei};

/// `bytes_to_uint16`: two bytes read little-endian.
pub fn bytes_to_uint16(data: [u8; 2]) -> u16 {
    u16::from_le_bytes(data)
}

/// The sweep threshold a deposit asks for through its withdrawal credentials
/// (`get_validator_from_deposit`): bytes 1 and 2, in increments of
/// `EFFECTIVE_BALANCE_INCREMENT`. A request below `MIN_ACTIVATION_BALANCE`,
/// zero included, or above `MAX_EFFECTIVE_BALANCE_IZAR`, gets the maximum.
pub fn deposit_sweep_threshold(withdrawal_credentials: &Bytes32) -> Gwei {
    let increments = bytes_to_uint16([withdrawal_credentials.0[1], withdrawal_credentials.0[2]]);
    let requested = Gwei::from(increments) * preset::EFFECTIVE_BALANCE_INCREMENT;
    if !(preset::MIN_ACTIVATION_BALANCE..=preset::MAX_EFFECTIVE_BALANCE_IZAR).contains(&requested) {
        preset::MAX_EFFECTIVE_BALANCE_IZAR
    } else {
        requested
    }
}

/// Whether `validator` has an execution address to be paid at. One without
/// (BLS credentials before the upgrade) is never withdrawable: its balance
/// stays in the state rather than going to the zero address
/// (consensus-specs #6019).
fn has_execution_address(validator: &pq::Validator) -> bool {
    validator.execution_address() != ExecutionAddress::default()
}

/// `is_fully_withdrawable_validator` (modified in Izar): with an execution
/// address, past its withdrawable epoch, with a balance left.
pub fn is_fully_withdrawable_validator(
    validator: &pq::Validator,
    balance: Gwei,
    epoch: Epoch,
) -> bool {
    has_execution_address(validator)
        && validator.record().withdrawable_epoch <= epoch
        && balance > 0
}

/// `is_partially_withdrawable_validator` (modified in Izar): with an
/// execution address, at its maximum effective balance, with a balance above
/// it.
pub fn is_partially_withdrawable_validator(validator: &pq::Validator, balance: Gwei) -> bool {
    let has_max_effective_balance =
        validator.record().effective_balance == validator.max_effective_balance();
    let has_excess_balance = balance > validator.max_effective_balance();
    has_execution_address(validator) && has_max_effective_balance && has_excess_balance
}

/// What the validator sweep pays `validator` with `balance` at `epoch`
/// (`get_validators_sweep_withdrawals`, modified in Izar): the whole balance
/// once withdrawable, the part above its maximum effective balance while it
/// sits at it, and nothing otherwise, nor ever without an execution address.
pub fn sweep_amount(validator: &pq::Validator, balance: Gwei, epoch: Epoch) -> Option<Gwei> {
    if is_fully_withdrawable_validator(validator, balance, epoch) {
        Some(balance)
    } else if is_partially_withdrawable_validator(validator, balance) {
        Some(balance - validator.max_effective_balance())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credentials(prefix: u8, increments: u16) -> Bytes32 {
        let mut credentials = Bytes32::ZERO;
        credentials.0[0] = prefix;
        credentials.0[1..3].copy_from_slice(&increments.to_le_bytes());
        credentials
    }

    #[test]
    fn a_deposit_names_its_sweep_threshold_in_increments() {
        // 2,048 ETH, little-endian in bytes 1 and 2.
        assert_eq!(
            deposit_sweep_threshold(&credentials(0x02, 2_048)),
            2_048_000_000_000
        );
        assert_eq!(
            deposit_sweep_threshold(&credentials(0x01, 32)),
            32_000_000_000
        );
        assert_eq!(
            deposit_sweep_threshold(&credentials(0x01, 8_192)),
            preset::MAX_EFFECTIVE_BALANCE_IZAR
        );
    }

    #[test]
    fn an_out_of_range_or_zero_request_gets_the_maximum() {
        for increments in [0, 1, 31, 8_193, u16::MAX] {
            assert_eq!(
                deposit_sweep_threshold(&credentials(0x02, increments)),
                preset::MAX_EFFECTIVE_BALANCE_IZAR,
                "{increments}"
            );
        }
    }

    fn validator(
        max_effective_balance: Gwei,
        effective_balance: Gwei,
        withdrawable: Epoch,
    ) -> pq::Validator {
        pq::Validator::from(pq::ValidatorRecord {
            execution_address: ExecutionAddress::repeat_byte(0x42),
            max_effective_balance,
            effective_balance,
            withdrawable_epoch: withdrawable,
            exit_epoch: withdrawable,
            ..Default::default()
        })
    }

    /// `validator`'s record with a zero execution address.
    fn without_address(validator: &pq::Validator) -> pq::Validator {
        let mut record = pq::ValidatorRecord::from(validator);
        record.execution_address = ExecutionAddress::default();
        pq::Validator::from(record)
    }

    #[test]
    fn the_sweep_pays_what_is_above_the_threshold_or_everything_once_withdrawable() {
        let threshold = 64_000_000_000;
        let at_threshold = validator(threshold, threshold, u64::MAX);
        assert_eq!(sweep_amount(&at_threshold, threshold + 5, 3), Some(5));
        assert_eq!(sweep_amount(&at_threshold, threshold, 3), None);
        let below = validator(threshold, threshold - 1_000_000_000, u64::MAX);
        assert_eq!(sweep_amount(&below, threshold + 5, 3), None);
        let withdrawable = validator(threshold, 0, 3);
        assert_eq!(sweep_amount(&withdrawable, 7, 3), Some(7));
        assert_eq!(sweep_amount(&withdrawable, 0, 3), None);
        assert_eq!(sweep_amount(&withdrawable, 7, 2), None);
    }

    /// A validator without an execution address keeps its balance: neither
    /// its excess nor, once withdrawable, the whole of it is swept
    /// (consensus-specs #6019).
    #[test]
    fn the_sweep_pays_nothing_without_an_execution_address() {
        let threshold = 64_000_000_000;
        let at_threshold = without_address(&validator(threshold, threshold, u64::MAX));
        assert!(!is_partially_withdrawable_validator(
            &at_threshold,
            threshold + 5
        ));
        assert_eq!(sweep_amount(&at_threshold, threshold + 5, 3), None);
        let withdrawable = without_address(&validator(threshold, 0, 3));
        assert!(!is_fully_withdrawable_validator(&withdrawable, 7, 3));
        assert_eq!(sweep_amount(&withdrawable, 7, 3), None);
    }
}
