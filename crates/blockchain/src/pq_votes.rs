//! PQ votes held until fork choice may count them.
//!
//! PQ's attestation subnet is the only place a vote outside a block comes
//! from (EIP-8558), and fork choice counts a vote only from the slot after the
//! one it was cast in (`validate_on_attestation`). Votes are cast within their
//! own slot, so every one of them waits here for the next tick.
//!
//! Votes on one `AttestationData` are kept together, since fork choice judges
//! the data once for all of them, and each attester once however often its vote
//! is handed over: a vote can come from a peer and from a validator client of
//! this node.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ethlambda_types::beacon::containers::{AttestationData, pq};
use ethlambda_types::beacon::primitives::{Root, Slot, ValidatorIndex};
use ethlambda_types::primitives::HashTreeRoot as _;

/// The attesters of one `AttestationData`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DataVotes {
    pub(crate) data: AttestationData,
    pub(crate) attesters: Vec<ValidatorIndex>,
}

/// Votes by the slot they were cast in.
///
/// Bounded by what its callers accept: a vote reaches this only once its
/// signature and committee seat were verified, and an attester has one seat
/// an epoch, in a slot no later than the clock's.
#[derive(Debug, Default)]
pub(crate) struct HeldVotes {
    slots: BTreeMap<Slot, HashMap<Root, (AttestationData, BTreeSet<ValidatorIndex>)>>,
}

impl HeldVotes {
    pub(crate) fn hold(&mut self, attestation: &pq::SingleAttestation) {
        let data = attestation.data;
        let (_, attesters) = self
            .slots
            .entry(data.slot)
            .or_default()
            .entry(data.hash_tree_root())
            .or_insert_with(|| (data, BTreeSet::new()));
        attesters.insert(attestation.attester_index);
    }

    /// Takes every vote cast before `current_slot`, oldest slot first.
    pub(crate) fn take_ready(&mut self, current_slot: Slot) -> Vec<DataVotes> {
        let later = self.slots.split_off(&current_slot);
        std::mem::replace(&mut self.slots, later)
            .into_values()
            .flat_map(HashMap::into_values)
            .map(|(data, attesters)| DataVotes {
                data,
                attesters: attesters.into_iter().collect(),
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.slots
            .values()
            .flat_map(HashMap::values)
            .map(|(_, attesters)| attesters.len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::primitives::XmssSignature;

    fn vote(slot: Slot, attester_index: ValidatorIndex) -> pq::SingleAttestation {
        pq::SingleAttestation {
            committee_index: 0,
            attester_index,
            data: AttestationData {
                slot,
                ..Default::default()
            },
            signature: XmssSignature::default(),
        }
    }

    #[test]
    fn votes_wait_for_their_slot_to_pass_and_are_grouped_by_data() {
        let mut held = HeldVotes::default();
        for (slot, attester) in [(5, 1), (5, 2), (6, 3)] {
            held.hold(&vote(slot, attester));
        }
        assert_eq!(held.len(), 3);
        assert!(held.take_ready(5).is_empty(), "slot 5 has not passed");
        let ready = held.take_ready(6);
        assert_eq!(ready.len(), 1);
        assert_eq!((ready[0].data.slot, &ready[0].attesters), (5, &vec![1, 2]));
        assert_eq!(held.len(), 1);
    }

    #[test]
    fn a_vote_handed_over_twice_is_held_once() {
        let mut held = HeldVotes::default();
        for attester in [2, 1, 2, 2] {
            held.hold(&vote(5, attester));
        }
        assert_eq!(held.len(), 2);
        let ready = held.take_ready(6);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].attesters, [1, 2]);
    }
}
