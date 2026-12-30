//! What is left of `beacon_aggregate_and_proof`'s validation, now that its
//! gossip conditions have moved to
//! `ethlambda_state_transition::beacon::gossip::aggregate` (validated in
//! `ethlambda-p2p`, off the chain actor) and
//! [`super::fork_choice::apply_verified_aggregate`] only applies what gossip
//! already accepted.
//!
//! Two pieces the actor's own applied-bits gate
//! (`ethlambda_blockchain::beacon_aggregates::AggregateGossip`) still needs:
//! [`is_non_strict_superset`], the same "does one committee's coverage already
//! include this aggregate's bits" test the spec's `Seen` uses, and
//! [`max_aggregates_per_slot`], which sizes that gate's deferral queue. Neither
//! reads a state or a store, so neither had a reason to move with the rest.

use crate::beacon::constants;
use crate::beacon::preset;

/// Whether `seen` already covers every bit `candidate` sets.
///
/// The specification's `is_non_strict_superset`, which is what makes a
/// committee's sixteen aggregators cost one verification rather than sixteen:
/// once the union of what has been seen for one `AttestationData` covers a
/// later aggregate, that aggregate can add no vote and is dropped before any
/// pairing.
///
/// A `candidate` of a different length is not covered, whatever the overlap
/// says (consensus-specs #5766, v1.7.0-beta.5): a bitset of a different length
/// cannot be a superset.
pub fn is_non_strict_superset(seen: &[bool], candidate: &[bool]) -> bool {
    if candidate.len() != seen.len() {
        return false;
    }
    candidate
        .iter()
        .zip(seen.iter())
        .all(|(wanted, have)| !*wanted || *have)
}

/// How many aggregates one slot can carry at most, which is what sizes the
/// actor's per-slot expectations and the deferral queue's bound.
///
/// [`preset::max_committees_per_slot()`] committees each selecting
/// [`constants::TARGET_AGGREGATORS_PER_COMMITTEE`] aggregators. An upper
/// bound rather than a forecast: a chain with fewer active validators has
/// fewer committees per slot, and selection is probabilistic around the
/// target rather than exact.
pub fn max_aggregates_per_slot() -> u64 {
    preset::max_committees_per_slot() as u64 * constants::TARGET_AGGREGATORS_PER_COMMITTEE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_superset_covers_what_it_contains() {
        // Everything the candidate wants is already held.
        assert!(is_non_strict_superset(
            &[true, true, true],
            &[true, false, true]
        ));
        // Equal sets are non-strict supersets of each other.
        assert!(is_non_strict_superset(
            &[true, false, true],
            &[true, false, true]
        ));
        // The empty candidate adds nothing to anything.
        assert!(is_non_strict_superset(&[false, false], &[false, false]));
    }

    #[test]
    fn a_candidate_with_a_new_bit_is_not_covered() {
        // Position 1 is new, so this aggregate carries a vote the seen union
        // does not have and must not be dropped.
        assert!(!is_non_strict_superset(
            &[true, false, true],
            &[true, true, false]
        ));
    }

    /// A longer candidate is never covered, however much of its prefix
    /// overlaps: the positions past the end are ones the seen union has no
    /// opinion about, and treating them as covered would drop real votes.
    #[test]
    fn a_longer_candidate_is_never_covered() {
        assert!(!is_non_strict_superset(&[true], &[true, true]));
        assert!(!is_non_strict_superset(&[true, true], &[true, true, false]));
    }

    /// Nor a shorter one (consensus-specs #5766).
    #[test]
    fn a_shorter_candidate_is_never_covered() {
        assert!(!is_non_strict_superset(&[true, true, true], &[true, true]));
    }

    /// Pinned per preset rather than against the definition, which would
    /// restate the arithmetic instead of checking it. This bound is what sizes
    /// the actor's deferral queue, so the number each preset actually produces
    /// is worth having written down.
    #[test]
    fn the_per_slot_bound_is_committees_times_aggregators() {
        let expected = match crate::beacon::preset::Preset::active() {
            crate::beacon::preset::Preset::Mainnet => 1024,
            crate::beacon::preset::Preset::Minimal => 64,
        };
        assert_eq!(max_aggregates_per_slot(), expected);
    }
}
