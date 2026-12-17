//! Izar's validator record rules (consensus-specs `specs/izar/beacon-chain.md`
//! on the `pq-orbit` branch, at `da18cb1f`), which PQ inherits.
//!
//! Izar replaces a validator's withdrawal credentials with an execution
//! address and a sweep threshold (EIP-8148), and raises the effective balance
//! ceiling to `MAX_EFFECTIVE_BALANCE_IZAR` (EIP-8561). A validator's ceiling
//! is its own sweep threshold, and the sweep pays out what is above it.
//!
//! This build runs Izar only as the first half of the PQ upgrade (the two
//! share an epoch), so every rule here runs on a PQ state and reads PQ's
//! records ([`pq::Validator`]).

use crate::beacon::containers::pq;
use crate::beacon::preset;
use crate::beacon::primitives::{Bytes32, Epoch, Gwei};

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

/// `is_fully_withdrawable_validator` (modified in Izar): past its
/// withdrawable epoch with a balance left. No credential check: every
/// validator has an execution address, a zero one included.
pub fn is_fully_withdrawable_validator(
    validator: &pq::Validator,
    balance: Gwei,
    epoch: Epoch,
) -> bool {
    validator.record().withdrawable_epoch <= epoch && balance > 0
}

/// `is_partially_withdrawable_validator` (modified in Izar): at its sweep
/// threshold, with a balance above it.
pub fn is_partially_withdrawable_validator(validator: &pq::Validator, balance: Gwei) -> bool {
    let has_max_effective_balance =
        validator.record().effective_balance == validator.sweep_threshold();
    let has_excess_balance = balance > validator.sweep_threshold();
    has_max_effective_balance && has_excess_balance
}

/// What the validator sweep pays `validator` with `balance` at `epoch`
/// (`get_validators_sweep_withdrawals`, modified in Izar): the whole balance
/// once withdrawable, the part above its sweep threshold while it sits at
/// it, and nothing otherwise.
pub fn sweep_amount(validator: &pq::Validator, balance: Gwei, epoch: Epoch) -> Option<Gwei> {
    if is_fully_withdrawable_validator(validator, balance, epoch) {
        Some(balance)
    } else if is_partially_withdrawable_validator(validator, balance) {
        Some(balance - validator.sweep_threshold())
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
        sweep_threshold: Gwei,
        effective_balance: Gwei,
        withdrawable: Epoch,
    ) -> pq::Validator {
        let mut validator = pq::Validator::from(pq::ValidatorRecord {
            sweep_threshold,
            effective_balance,
            withdrawable_epoch: withdrawable,
            exit_epoch: withdrawable,
            ..Default::default()
        });
        validator.set_sweep_threshold(sweep_threshold);
        validator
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
}
