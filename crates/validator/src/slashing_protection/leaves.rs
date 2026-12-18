//! The leaves leanXMSS keys have used, which the record keeps beside the
//! watermarks: per key, the next leaf it may sign at, every leaf below it
//! spent (see [`super::database`] for the table).
//!
//! # Claims
//!
//! A leanXMSS signature spends one leaf, and two messages signed at one leaf
//! expose the key. So a leaf is taken, and its taking is on disk, before the
//! signature exists ([`super::SlashingProtection::claim_leaves`]): a signature
//! that escapes is always at a leaf the record already counts as spent,
//! whether the process then crashes or the message is dropped. Each claim
//! takes its key's next leaf within the range the key is built over
//! ([`LeafClaim`]); a key listed twice in one batch takes two.

use std::collections::HashMap;
use std::ops::RangeInclusive;

use ethlambda_types::beacon::primitives::XmssPubkey;

/// One leaf to take: the key, and the range of leaves its tree is built over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafClaim {
    pub key: XmssPubkey,
    pub leaves: RangeInclusive<u32>,
}

/// A claim whose key has no unused leaf left in its range: every leaf up to
/// `last` is spent, and the key must be rotated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeavesExhausted {
    pub last: u64,
}

/// Each claim's leaf, in order, against `next` (the record's next leaf per
/// key), and each key's next leaf once they are taken: what a claim writes.
/// A key listed twice takes two leaves; a key with no unused leaf in its
/// range takes none.
pub(crate) fn take(
    next: impl Fn(&XmssPubkey) -> Option<u64>,
    claims: &[LeafClaim],
) -> (
    Vec<std::result::Result<u64, LeavesExhausted>>,
    HashMap<XmssPubkey, u64>,
) {
    let mut taken: HashMap<XmssPubkey, u64> = HashMap::new();
    let outcomes = claims
        .iter()
        .map(|claim| {
            let first = u64::from(*claim.leaves.start());
            let last = u64::from(*claim.leaves.end());
            let leaf = taken
                .get(&claim.key)
                .copied()
                .or_else(|| next(&claim.key))
                .unwrap_or(first)
                .max(first);
            if leaf > last {
                return Err(LeavesExhausted { last });
            }
            taken.insert(claim.key, leaf + 1);
            Ok(leaf)
        })
        .collect();
    (outcomes, taken)
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::constants::XMSS_PUBKEY_SIZE;

    use super::*;

    fn key(byte: u8) -> XmssPubkey {
        XmssPubkey([byte; XMSS_PUBKEY_SIZE])
    }

    fn claim(byte: u8, leaves: RangeInclusive<u32>) -> LeafClaim {
        LeafClaim {
            key: key(byte),
            leaves,
        }
    }

    /// Each claim takes its key's next leaf, a key listed twice two of them,
    /// a range that starts later starts there, and a key past its last leaf
    /// takes none.
    #[test]
    fn each_claim_takes_the_next_unused_leaf() {
        let held = HashMap::from([(key(1), 2)]);
        let claims = [
            claim(1, 0..=3),
            claim(2, 0..=3),
            claim(1, 0..=3),
            claim(3, 10..=20),
            claim(1, 0..=3),
        ];
        let (outcomes, taken) = take(|key| held.get(key).copied(), &claims);
        assert_eq!(
            outcomes,
            vec![
                Ok(2),
                Ok(0),
                Ok(3),
                Ok(10),
                Err(LeavesExhausted { last: 3 })
            ]
        );
        let expected = HashMap::from([(key(1), 4), (key(2), 1), (key(3), 11)]);
        assert_eq!(taken, expected);
    }
}
