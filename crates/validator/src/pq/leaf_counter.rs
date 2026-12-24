//! The leaves a leanXMSS key has used: the honest validator guide's
//! `XMSSLeafCounter`, kept so that no leaf ever signs twice.
//!
//! A leanXMSS key signs each message at a one-time leaf. Two different
//! messages at one leaf expose it, and anyone can then forge signatures
//! there. The slashing-protection record keeps each key's next unused leaf,
//! by the key's 40 bytes, and every signature moves it past the leaf it
//! takes, in the transaction that records the block or attestation the leaf
//! signs, before the signature exists ([`super::keys::reserve_leaves`]): a
//! crash wastes the leaf, never reuses it, and a restart, however quick,
//! starts past it.
//!
//! # A key with no leaves recorded
//!
//! It is not a key that has used none: it may have signed elsewhere, or its
//! record may have been lost, and starting at the first leaf again would
//! reuse every leaf it spent. Its leaves are started only for a key the
//! operator says has never signed ([`MISSING`],
//! [`super::keys::PqKeyStore::bind_leaf_counters`]), past the range's first
//! leaf, which eth2-val-tools' registration signs its proof of possession at,
//! or past a later leaf the operator names, or from an imported EIP-8559
//! history, which names every leaf the key used.

use std::ops::RangeInclusive;

/// Why a key with no leaves recorded does not sign.
pub const MISSING: &str = "there is no record of the leaves this key has used, so any leaf may \
                           already have signed: restore the slashing-protection record, or, for \
                           a key that has never signed anywhere, start once with \
                           --init-slashing-protection";

/// One past the last of `leaves`: the next leaf of a spent key.
pub(crate) fn end_of(leaves: &RangeInclusive<u32>) -> u64 {
    u64::from(*leaves.end()) + 1
}

/// Whether a key over `leaves` may start at `first_unused`: past the range's
/// first leaf, which its proof of possession used, and at most one past its
/// last, where nothing is left to sign at.
pub(crate) fn check_first_unused(
    leaves: &RangeInclusive<u32>,
    first_unused: u64,
) -> std::result::Result<(), String> {
    let allowed = u64::from(*leaves.start()) + 1..=end_of(leaves);
    if allowed.contains(&first_unused) {
        return Ok(());
    }
    Err(format!(
        "first unused leaf {first_unused} is not within {}..={}: the key is over leaves \
         {}..={}, and its first is the one its proof of possession was signed at",
        allowed.start(),
        allowed.end(),
        leaves.start(),
        leaves.end()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_may_start_past_its_first_leaf_up_to_one_past_its_last() {
        assert!(check_first_unused(&(10..=20), 10).is_err());
        assert!(check_first_unused(&(10..=20), 11).is_ok());
        assert!(check_first_unused(&(10..=20), 21).is_ok());
        assert!(check_first_unused(&(10..=20), 22).is_err());
        assert_eq!(end_of(&(10..=20)), 21);
    }
}
