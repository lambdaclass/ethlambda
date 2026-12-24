//! Validators whose withdrawal credentials are still BLS (`0x00`) ones: the
//! client warns the operator to migrate them.
//!
//! # Why
//!
//! A validator deposited with `0x00` credentials has no execution address to
//! be paid to: its rewards and, once it exits, its balance stay locked until
//! its BLS withdrawal key signs a `BLSToExecutionChange` moving it to `0x01`
//! credentials. Those credentials are being deprecated, and that operation is
//! being removed in a later fork, after which a validator left on `0x00`
//! cannot change them that way. So the warning asks for the migration now,
//! and links <https://deprecatebls.com/> for how.
//!
//! # How a key is found
//!
//! The withdrawal credentials are on chain, not in a keystore, so the client
//! learns them where it learns a key's index: each epoch's refresh resolves
//! every loaded key through `POST /eth/v1/beacon/states/head/validators`,
//! whose answer carries each validator's `withdrawal_credentials`. The duty
//! loop keeps what the last refresh that got through resolved, and a key is
//! warned about when one finds it with `0x00` credentials and the one before
//! did not. That covers every way a key is added: loaded at startup (the
//! first refresh has nothing before it), imported through the keymanager API
//! (found by the next refresh, normally within an epoch), or loaded before its
//! deposit was processed (found by the first refresh that resolves it).
//!
//! A key is warned about once while it stays loaded, not every epoch. One
//! the node left out of an answer is warned about again when it comes back,
//! and so is one deleted and imported again, once a refresh ran while it was
//! gone: the comparison is between refreshes, and a deletion no refresh saw
//! leaves the key in both. A refresh abandoned part of the way through
//! changes nothing, so the one that retries it warns.
//!
//! Every status counts, pending and exited ones included: a pending
//! validator's credentials are as stuck, and an exited one's balance is
//! locked until they change. A node that leaves the credentials out, or sends
//! malformed ones, warns about nothing (see
//! [`crate::beacon_node::dto::withdrawal_prefix`]): the warning is advice,
//! and never costs a key anything.
//!
//! One warning per refresh lists every validator newly found, by index, which
//! is what the tools that sign the change ask for. A client loading hundreds
//! of such keys at once logs one line, not hundreds.

use std::collections::HashSet;

use ethlambda_types::beacon::primitives::{BlsPubkey, ValidatorIndex};
use tracing::warn;

use crate::beacon_node::ValidatorEntry;

/// Warn about the validators [`newly_found`] names, if any, in one line.
pub fn warn_newly_found(previous: &[ValidatorEntry], current: &[ValidatorEntry]) {
    let validators = newly_found(previous, current);
    if validators.is_empty() {
        return;
    }
    let count = validators.len();
    warn!(
        count,
        ?validators,
        "Validators with 0x00 (BLS) withdrawal credentials loaded. 0x00 withdrawal credentials \
         are in the process of being deprecated, and the operation to change them \
         (BLSToExecutionChange) is being removed in a later fork: migrate these validators' \
         withdrawal credentials as soon as possible. See https://deprecatebls.com/"
    );
}

/// The indices, in ascending order, of the validators `current` reports with
/// BLS withdrawal credentials whose keys `previous` did not report with them.
fn newly_found(previous: &[ValidatorEntry], current: &[ValidatorEntry]) -> Vec<ValidatorIndex> {
    let known: HashSet<&BlsPubkey> = previous
        .iter()
        .filter(|entry| entry.has_bls_withdrawal_credentials())
        .map(|entry| &entry.pubkey)
        .collect();
    let mut found: Vec<ValidatorIndex> = current
        .iter()
        .filter(|entry| entry.has_bls_withdrawal_credentials())
        .filter(|entry| !known.contains(&entry.pubkey))
        .map(|entry| entry.index)
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::constants::{
        BLS_WITHDRAWAL_PREFIX, COMPOUNDING_WITHDRAWAL_PREFIX, ETH1_ADDRESS_WITHDRAWAL_PREFIX,
    };

    use super::*;

    fn entry(byte: u8, index: ValidatorIndex, prefix: Option<u8>, status: &str) -> ValidatorEntry {
        ValidatorEntry {
            index,
            pubkey: BlsPubkey([byte; 48]),
            status: status.to_string(),
            slashed: false,
            withdrawal_prefix: prefix,
        }
    }

    fn bls(byte: u8, index: ValidatorIndex) -> ValidatorEntry {
        entry(byte, index, Some(BLS_WITHDRAWAL_PREFIX), "active_ongoing")
    }

    /// The first refresh has nothing before it, so every key it finds on
    /// `0x00` credentials is named, in index order, whatever its status;
    /// `0x01`, `0x02` and unknown credentials are not.
    #[test]
    fn the_first_refresh_names_every_bls_validator_it_finds() {
        let current = [
            bls(3, 30),
            entry(
                1,
                10,
                Some(ETH1_ADDRESS_WITHDRAWAL_PREFIX),
                "active_ongoing",
            ),
            entry(2, 20, Some(COMPOUNDING_WITHDRAWAL_PREFIX), "active_ongoing"),
            entry(4, 40, None, "active_ongoing"),
            entry(5, 5, Some(BLS_WITHDRAWAL_PREFIX), "pending_queued"),
            entry(6, 60, Some(BLS_WITHDRAWAL_PREFIX), "exited_unslashed"),
        ];
        assert_eq!(newly_found(&[], &current), vec![5, 30, 60]);
    }

    /// A key is named once while it stays loaded: the next refresh, finding
    /// it again, names only what is new.
    #[test]
    fn a_key_already_found_is_not_named_again() {
        let previous = [bls(1, 10)];
        assert!(newly_found(&previous, &previous).is_empty());
        let current = [bls(1, 10), bls(2, 20)];
        assert_eq!(newly_found(&previous, &current), vec![20]);
    }

    /// A key the last refresh did not resolve, deleted since, never deposited
    /// until now, or left out by the node, is named when it comes back.
    #[test]
    fn a_key_that_comes_back_is_named_again() {
        let loaded = [bls(1, 10), bls(2, 20)];
        let deleted = [bls(2, 20)];
        assert!(newly_found(&loaded, &deleted).is_empty());
        assert_eq!(newly_found(&deleted, &loaded), vec![10]);
        // Every key deleted: the refresh resolves nothing, so the next import
        // of any of them is named again.
        assert_eq!(newly_found(&[], &loaded), vec![10, 20]);
    }

    /// A validator whose credentials were changed is no longer one to name,
    /// and one whose credentials the node left out is not named either. That
    /// one is named again once an answer says them again, as a key the node
    /// left out altogether is.
    #[test]
    fn a_validator_migrated_or_unknown_is_not_named() {
        let previous = [bls(1, 10), bls(2, 20)];
        let current = [
            entry(
                1,
                10,
                Some(ETH1_ADDRESS_WITHDRAWAL_PREFIX),
                "active_ongoing",
            ),
            entry(2, 20, None, "active_ongoing"),
        ];
        assert!(newly_found(&previous, &current).is_empty());
        assert_eq!(newly_found(&current, &[bls(2, 20)]), vec![20]);
    }
}
