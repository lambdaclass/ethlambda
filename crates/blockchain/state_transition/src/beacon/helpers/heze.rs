//! Heze's new and changed helper functions: EIP-8148's custom sweep
//! threshold.
//!
//! A compounding (`0x02`) validator can choose how much balance the
//! withdrawal sweep leaves it, from `MIN_ACTIVATION_BALANCE` to
//! `MAX_EFFECTIVE_BALANCE_ELECTRA`, instead of always being swept down to the
//! latter. The choice is stored in its withdrawal credentials, in two bytes
//! no fork before heze reads:
//!
//! | Bytes    | Contents                                         |
//! | -------- | ------------------------------------------------ |
//! | `0`      | `COMPOUNDING_WITHDRAWAL_PREFIX` (`0x02`)         |
//! | `1..2`   | Threshold in `EFFECTIVE_BALANCE_INCREMENT` units |
//! | `3..11`  | Reserved                                         |
//! | `12..31` | Execution address                                |
//!
//! [`get_sweep_threshold`] reads it and [`set_sweep_threshold`] writes it.
//! The threshold replaces `get_max_effective_balance` in three places: the
//! cap on a validator's effective balance (epoch processing and a new
//! validator's first effective balance), and what the sweep leaves behind
//! ([`is_partially_withdrawable_validator`] and the sweep's amount).
//!
//! Those places are shared with the forks before heze, which must keep
//! reading `get_max_effective_balance`: before heze the two bytes are not a
//! threshold, and a deposit may have put anything there.
//! [`has_custom_sweep_thresholds`] is the one place that says which forks
//! read them.

use crate::beacon::constants::{
    SWEEP_THRESHOLD_CREDENTIAL_LENGTH, SWEEP_THRESHOLD_CREDENTIAL_OFFSET,
};
use crate::beacon::containers::shared::Validator;
use crate::beacon::error::{Error, Result};
use crate::beacon::fork::ForkName;
use crate::beacon::preset;
use crate::beacon::primitives::Gwei;

use super::electra::{
    get_max_effective_balance, has_compounding_withdrawal_credential,
    has_execution_withdrawal_credential,
};

/// Whether `fork` reads a compounding validator's sweep threshold from its
/// withdrawal credentials (heze, EIP-8148).
///
/// Every fork is named, so the fork after heze has to say whether it keeps
/// the rule.
pub fn has_custom_sweep_thresholds(fork: ForkName) -> bool {
    match fork {
        ForkName::Heze => true,
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb
        | ForkName::Electra
        | ForkName::Fulu
        | ForkName::Gloas => false,
        ForkName::Lean => {
            crate::beacon::lean_boundary::lean_fork_unreachable("has_custom_sweep_thresholds")
        }
    }
}

/// The ceiling `fork` caps a validator's effective balance at: its sweep
/// threshold from heze on, [`get_max_effective_balance`] before.
pub fn effective_balance_ceiling(fork: ForkName) -> fn(&Validator) -> Gwei {
    if has_custom_sweep_thresholds(fork) {
        get_sweep_threshold
    } else {
        get_max_effective_balance
    }
}

/// `get_sweep_threshold` (new in heze): the balance the withdrawal sweep
/// leaves `validator`.
///
/// A non-compounding validator's is [`get_max_effective_balance`]. A
/// compounding validator's is the threshold its credentials carry, or
/// `MAX_EFFECTIVE_BALANCE_ELECTRA` when that is out of range (zero
/// included): deposits, the switch to compounding credentials and the
/// upgrade to heze all store a valid threshold, so an out-of-range one is
/// read as the default but never stored.
pub fn get_sweep_threshold(validator: &Validator) -> Gwei {
    if !has_compounding_withdrawal_credential(validator) {
        return get_max_effective_balance(validator);
    }

    let start = SWEEP_THRESHOLD_CREDENTIAL_OFFSET;
    let credentials = &validator.withdrawal_credentials.0;
    let increments = u16::from_le_bytes([credentials[start], credentials[start + 1]]);
    // At most `u16::MAX` increments of 10^9 Gwei, far below `u64::MAX`.
    let threshold = Gwei::from(increments) * preset::EFFECTIVE_BALANCE_INCREMENT;

    if !(preset::MIN_ACTIVATION_BALANCE..=preset::MAX_EFFECTIVE_BALANCE_ELECTRA)
        .contains(&threshold)
    {
        return preset::MAX_EFFECTIVE_BALANCE_ELECTRA;
    }
    threshold
}

/// `set_sweep_threshold` (new in heze): stores `threshold` in `validator`'s
/// compounding withdrawal credentials, leaving every other byte as it was.
///
/// Every caller passes a valid threshold (a multiple of
/// `EFFECTIVE_BALANCE_INCREMENT` within `MIN_ACTIVATION_BALANCE` and
/// `MAX_EFFECTIVE_BALANCE_ELECTRA`). A threshold whose increment count does
/// not fit the two bytes is an error rather than a truncation, where the
/// specification's `Uint16` would raise.
pub fn set_sweep_threshold(validator: &mut Validator, threshold: Gwei) -> Result<()> {
    let increments =
        u16::try_from(threshold / preset::EFFECTIVE_BALANCE_INCREMENT).map_err(|_| {
            Error::ArithmeticOverflow(
                "set_sweep_threshold: Uint16(threshold // EFFECTIVE_BALANCE_INCREMENT)",
            )
        })?;
    let start = SWEEP_THRESHOLD_CREDENTIAL_OFFSET;
    let end = start + SWEEP_THRESHOLD_CREDENTIAL_LENGTH;
    validator.withdrawal_credentials.0[start..end].copy_from_slice(&increments.to_le_bytes());
    Ok(())
}

/// `is_partially_withdrawable_validator` (modified in heze): electra's, with
/// the sweep threshold in place of [`get_max_effective_balance`].
///
/// The effective balance must be *at least* the threshold, not equal to it:
/// a validator can lower its threshold below its effective balance, which
/// then waits for the next epoch to come down, and its excess is swept
/// meanwhile.
pub fn is_partially_withdrawable_validator(validator: &Validator, balance: Gwei) -> bool {
    let sweep_threshold = get_sweep_threshold(validator);
    let has_sweep_threshold = validator.effective_balance >= sweep_threshold;
    let has_excess_balance = balance > sweep_threshold;
    has_execution_withdrawal_credential(validator) && has_sweep_threshold && has_excess_balance
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::constants::{
        BLS_WITHDRAWAL_PREFIX, COMPOUNDING_WITHDRAWAL_PREFIX, ETH1_ADDRESS_WITHDRAWAL_PREFIX,
    };
    use crate::beacon::primitives::Bytes32;

    const ETH: Gwei = 1_000_000_000;

    /// A validator whose credentials have `prefix`, `increments` in bytes 1
    /// and 2, a marker in the reserved bytes and an address of `0xaa`s.
    fn validator_with(prefix: u8, increments: u16) -> Validator {
        let mut credentials = Bytes32::ZERO;
        credentials.0[0] = prefix;
        credentials.0[1..3].copy_from_slice(&increments.to_le_bytes());
        credentials.0[3..12].fill(0x5c);
        credentials.0[12..].fill(0xaa);
        Validator {
            withdrawal_credentials: credentials,
            ..Default::default()
        }
    }

    #[test]
    fn only_heze_reads_sweep_thresholds() {
        assert!(has_custom_sweep_thresholds(ForkName::Heze));
        for fork in ForkName::ALL {
            assert_eq!(has_custom_sweep_thresholds(fork), fork == ForkName::Heze);
        }
    }

    #[test]
    fn a_compounding_validators_threshold_is_read_from_its_credentials() {
        let read = |increments| {
            get_sweep_threshold(&validator_with(COMPOUNDING_WITHDRAWAL_PREFIX, increments))
        };
        // In range, both ends included.
        assert_eq!(read(32), 32 * ETH);
        assert_eq!(read(128), 128 * ETH);
        // 1000 ETH is `0xe803` little-endian: `0x02e803...`.
        assert_eq!(read(1000), 1000 * ETH);
        assert_eq!(read(2048), 2048 * ETH);
        // Out of range, zero included, reads as the default.
        for increments in [0, 1, 31, 2049, u16::MAX] {
            assert_eq!(
                read(increments),
                preset::MAX_EFFECTIVE_BALANCE_ELECTRA,
                "{increments}"
            );
        }
    }

    #[test]
    fn a_non_compounding_validators_threshold_is_its_max_effective_balance() {
        for prefix in [BLS_WITHDRAWAL_PREFIX, ETH1_ADDRESS_WITHDRAWAL_PREFIX] {
            // Whatever the two bytes hold.
            for increments in [0, 128, 2048, u16::MAX] {
                assert_eq!(
                    get_sweep_threshold(&validator_with(prefix, increments)),
                    preset::MIN_ACTIVATION_BALANCE
                );
            }
        }
    }

    #[test]
    fn setting_a_threshold_writes_bytes_1_and_2_only() {
        let mut validator = validator_with(COMPOUNDING_WITHDRAWAL_PREFIX, u16::MAX);
        let before = validator.withdrawal_credentials;
        set_sweep_threshold(&mut validator, 1000 * ETH).unwrap();
        let after = validator.withdrawal_credentials;
        assert_eq!(after.0[..3], [0x02, 0xe8, 0x03]);
        assert_eq!(
            after.0[3..],
            before.0[3..],
            "reserved bytes and address kept"
        );
        assert_eq!(get_sweep_threshold(&validator), 1000 * ETH);

        for threshold in [32 * ETH, 128 * ETH, 2048 * ETH] {
            set_sweep_threshold(&mut validator, threshold).unwrap();
            assert_eq!(get_sweep_threshold(&validator), threshold);
            assert_eq!(validator.withdrawal_credentials.0[3..], before.0[3..]);
        }
    }

    /// The two bytes hold at most `u16::MAX` increments; one more is refused
    /// rather than wrapped.
    #[test]
    fn a_threshold_past_two_bytes_is_refused() {
        let mut validator = validator_with(COMPOUNDING_WITHDRAWAL_PREFIX, 2048);
        set_sweep_threshold(&mut validator, Gwei::from(u16::MAX) * ETH).unwrap();
        assert_eq!(validator.withdrawal_credentials.0[1..3], [0xff, 0xff]);

        let before = validator.withdrawal_credentials;
        assert!(set_sweep_threshold(&mut validator, (Gwei::from(u16::MAX) + 1) * ETH).is_err());
        assert_eq!(validator.withdrawal_credentials, before);
    }

    #[test]
    fn the_ceiling_is_the_threshold_from_heze_on() {
        let validator = validator_with(COMPOUNDING_WITHDRAWAL_PREFIX, 128);
        assert_eq!(
            effective_balance_ceiling(ForkName::Heze)(&validator),
            128 * ETH
        );
        for fork in [ForkName::Electra, ForkName::Fulu, ForkName::Gloas] {
            assert_eq!(
                effective_balance_ceiling(fork)(&validator),
                preset::MAX_EFFECTIVE_BALANCE_ELECTRA
            );
        }
    }

    #[test]
    fn a_validator_is_partially_withdrawable_above_its_threshold() {
        let mut validator = validator_with(COMPOUNDING_WITHDRAWAL_PREFIX, 128);
        validator.effective_balance = 128 * ETH;
        assert!(is_partially_withdrawable_validator(
            &validator,
            128 * ETH + 1
        ));
        assert!(!is_partially_withdrawable_validator(&validator, 128 * ETH));

        // An effective balance above the threshold still counts (`>=`).
        validator.effective_balance = 200 * ETH;
        assert!(is_partially_withdrawable_validator(&validator, 150 * ETH));
        // One below it does not.
        validator.effective_balance = 127 * ETH;
        assert!(!is_partially_withdrawable_validator(&validator, 150 * ETH));

        // A `0x01` validator's threshold is `MIN_ACTIVATION_BALANCE`, and a
        // `0x00` one has nowhere to be withdrawn to.
        let mut eth1 = validator_with(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 128);
        eth1.effective_balance = 32 * ETH;
        assert!(is_partially_withdrawable_validator(&eth1, 33 * ETH));
        let mut bls = validator_with(BLS_WITHDRAWAL_PREFIX, 128);
        bls.effective_balance = 32 * ETH;
        assert!(!is_partially_withdrawable_validator(&bls, 33 * ETH));
    }
}
