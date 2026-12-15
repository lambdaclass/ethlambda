//! PQ network aggregates this node has validated, held until a block packs
//! them.
//!
//! A PQ attestation carries no signature: each network aggregate covers one
//! committee and travels with an `AttestationProof` of its attesters'
//! signatures, and a proposer merges the proofs of the aggregates it packs
//! into the block's single `proof` (PQ `validator.md`, "Attestations" and
//! "Proof"). A proof proves an exact set of signers, so two aggregates for
//! one committee cannot be combined the way BLS aggregates are. The pool
//! keeps the one covering the most attesters per `(AttestationData,
//! committee)` instead.
//!
//! Only aggregates that passed gossip validation go in, and each keeps the
//! attesting indices it was validated with, so a proposer on another branch
//! can tell whether the committee it read still names the same signers. In
//! memory only.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use ethlambda_types::{
    beacon::{
        containers::pq::{Attestation, AttestationProof},
        preset,
        primitives::{Root, Slot, ValidatorIndex},
    },
    primitives::HashTreeRoot as _,
};

/// How many slots of aggregates the pool holds below the newest one it has
/// seen: an attestation is includable through the end of the epoch after its
/// own, so two epochs cover every one a block could still pack.
fn retained_slots() -> Slot {
    2 * preset::slots_per_epoch()
}

/// One validated network aggregate.
#[derive(Debug, Clone)]
pub struct PooledPqAggregate {
    /// Covers exactly one committee.
    pub attestation: Attestation,
    pub committee_index: u64,
    /// The attesters the aggregate was validated with, sorted.
    pub attesting_indices: Vec<ValidatorIndex>,
    /// The same attesters in the order the proof pairs their signatures with
    /// keys: their committee's, as the state the aggregate was validated or
    /// proven with places them. Another branch's committee can hold them in
    /// another order, where the proof does not verify.
    pub signers: Vec<ValidatorIndex>,
    /// The proof of their signatures over the attestation's message.
    pub proof: AttestationProof,
}

/// What [`PqAggregatePool::insert_outcome`] did with an aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqPoolInsert {
    /// Kept: it covers more attesters than what the pool held for its data
    /// and committee, or the pool held nothing.
    Inserted,
    /// Not kept: its slot is below the retention window.
    BelowRetention,
    /// Not kept: the pool already holds an aggregate whose attesters include
    /// all of this one's.
    Covered,
    /// Not kept: the pool holds an aggregate with as many attesters or more,
    /// but not all of this one's.
    NotBetter,
}

/// Validated PQ aggregates by slot, then by `(data root, committee)`.
#[derive(Debug, Default)]
pub struct PqAggregatePool {
    by_slot: BTreeMap<Slot, HashMap<(Root, u64), Arc<PooledPqAggregate>>>,
}

impl PqAggregatePool {
    /// Hold `aggregate` unless the pool already has one for its data and
    /// committee covering at least as many attesters. Returns whether it was
    /// kept. Drops everything more than [`retained_slots`] below the newest
    /// slot held.
    pub fn insert(&mut self, aggregate: PooledPqAggregate) -> bool {
        self.insert_outcome(aggregate, false) == PqPoolInsert::Inserted
    }

    /// [`Self::insert`], saying why an aggregate was not kept. Only a caller
    /// that reports the reason asks to `classify` a refusal: telling
    /// [`PqPoolInsert::Covered`] from [`PqPoolInsert::NotBetter`] costs a
    /// search of the held aggregate's attesters, under the pool's lock, that
    /// keeping or refusing does not need. Unclassified, a refusal is
    /// `NotBetter`.
    pub fn insert_outcome(
        &mut self,
        mut aggregate: PooledPqAggregate,
        classify: bool,
    ) -> PqPoolInsert {
        aggregate.attesting_indices.sort_unstable();
        let slot = aggregate.attestation.data.slot;
        let newest = self
            .by_slot
            .last_key_value()
            .map_or(slot, |(&newest, _)| newest.max(slot));
        let floor = newest.saturating_sub(retained_slots());
        if slot < floor {
            return PqPoolInsert::BelowRetention;
        }
        self.by_slot = self.by_slot.split_off(&floor);
        let key = (
            aggregate.attestation.data.hash_tree_root(),
            aggregate.committee_index,
        );
        let held = self.by_slot.entry(slot).or_default();
        match held.get(&key) {
            Some(current)
                if aggregate.attesting_indices.len() <= current.attesting_indices.len() =>
            {
                // Both lists are sorted.
                let covered = classify
                    && aggregate
                        .attesting_indices
                        .iter()
                        .all(|index| current.attesting_indices.binary_search(index).is_ok());
                if covered {
                    PqPoolInsert::Covered
                } else {
                    PqPoolInsert::NotBetter
                }
            }
            _ => {
                held.insert(key, Arc::new(aggregate));
                PqPoolInsert::Inserted
            }
        }
    }

    /// Whether the pool holds an aggregate for `slot`, `data_root` and
    /// `committee` whose attesters include all of `attesting_indices`, which
    /// are distinct and need not be sorted: an aggregate of those attesters
    /// would not improve on it. Searches the held aggregate's sorted attesters
    /// for each, allocating nothing.
    pub fn is_covered(
        &self,
        slot: Slot,
        data_root: Root,
        committee: u64,
        attesting_indices: &[ValidatorIndex],
    ) -> bool {
        self.by_slot
            .get(&slot)
            .and_then(|held| held.get(&(data_root, committee)))
            .is_some_and(|current| {
                attesting_indices.len() <= current.attesting_indices.len()
                    && attesting_indices
                        .iter()
                        .all(|index| current.attesting_indices.binary_search(index).is_ok())
            })
    }

    /// Every aggregate held for a slot at or below `latest_slot`.
    pub fn candidates(&self, latest_slot: Slot) -> Vec<Arc<PooledPqAggregate>> {
        self.by_slot
            .range(..=latest_slot)
            .flat_map(|(_, held)| held.values().cloned())
            .collect()
    }

    /// How many aggregates the pool holds.
    pub fn len(&self) -> usize {
        self.by_slot.values().map(HashMap::len).sum()
    }

    /// Whether the pool holds nothing.
    pub fn is_empty(&self) -> bool {
        self.by_slot.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::containers::{pq::AggregationBits, shared::AttestationData};

    fn aggregate(slot: Slot, committee: u64, attesters: &[ValidatorIndex]) -> PooledPqAggregate {
        PooledPqAggregate {
            attestation: Attestation {
                aggregation_bits: AggregationBits::default(),
                data: AttestationData {
                    slot,
                    ..Default::default()
                },
                committee_bits: Default::default(),
            },
            committee_index: committee,
            attesting_indices: attesters.to_vec(),
            signers: attesters.to_vec(),
            proof: AttestationProof::default(),
        }
    }

    #[test]
    fn the_aggregate_covering_more_attesters_wins_its_committee() {
        let mut pool = PqAggregatePool::default();
        assert!(pool.insert(aggregate(5, 0, &[3])));
        assert!(pool.insert(aggregate(5, 0, &[3, 1])));
        assert!(!pool.insert(aggregate(5, 0, &[2])));
        assert!(!pool.insert(aggregate(5, 0, &[4, 2])));
        // Another committee of the same data is kept beside it.
        assert!(pool.insert(aggregate(5, 1, &[9])));

        let held = pool.candidates(5);
        assert_eq!(held.len(), 2);
        let committee_zero = held.iter().find(|held| held.committee_index == 0).unwrap();
        assert_eq!(committee_zero.attesting_indices, vec![1, 3]);
    }

    #[test]
    fn candidates_stop_at_the_latest_slot() {
        let mut pool = PqAggregatePool::default();
        pool.insert(aggregate(3, 0, &[1]));
        pool.insert(aggregate(4, 0, &[2]));
        pool.insert(aggregate(6, 0, &[3]));
        let slots: Vec<Slot> = pool
            .candidates(4)
            .iter()
            .map(|held| held.attestation.data.slot)
            .collect();
        assert_eq!(slots.len(), 2);
        assert!(slots.iter().all(|&slot| slot <= 4));
    }

    #[test]
    fn slots_two_epochs_below_the_newest_are_dropped() {
        let mut pool = PqAggregatePool::default();
        pool.insert(aggregate(1, 0, &[1]));
        pool.insert(aggregate(1 + retained_slots(), 0, &[2]));
        assert_eq!(pool.len(), 2);
        pool.insert(aggregate(2 + retained_slots(), 0, &[3]));
        assert_eq!(pool.len(), 2);
        assert!(!pool.insert(aggregate(1, 0, &[4, 5])));
    }

    #[test]
    fn a_refusal_is_told_apart_only_when_asked() {
        let mut pool = PqAggregatePool::default();
        assert_eq!(
            pool.insert_outcome(aggregate(5, 0, &[1, 2, 3]), true),
            PqPoolInsert::Inserted
        );
        // A subset of the held attesters, and a set as large but different.
        assert_eq!(
            pool.insert_outcome(aggregate(5, 0, &[2, 3]), true),
            PqPoolInsert::Covered
        );
        assert_eq!(
            pool.insert_outcome(aggregate(5, 0, &[1, 2, 4]), true),
            PqPoolInsert::NotBetter
        );
        // Unclassified, no search: every refusal is `NotBetter`.
        assert_eq!(
            pool.insert_outcome(aggregate(5, 0, &[2, 3]), false),
            PqPoolInsert::NotBetter
        );
    }

    #[test]
    fn an_aggregate_is_covered_by_a_held_one_with_all_of_its_attesters() {
        let data_root = |slot| {
            AttestationData {
                slot,
                ..Default::default()
            }
            .hash_tree_root()
        };
        let mut pool = PqAggregatePool::default();
        assert!(!pool.is_covered(5, data_root(5), 0, &[1]), "an empty pool");

        // Held sorted, asked about in committee order.
        pool.insert(aggregate(5, 0, &[7, 3, 5]));
        for attesters in [&[5, 3, 7][..], &[7, 3], &[5]] {
            assert!(
                pool.is_covered(5, data_root(5), 0, attesters),
                "{attesters:?}"
            );
        }
        // One attester more, or another one.
        for attesters in [&[3, 5, 7, 9][..], &[3, 4], &[9]] {
            assert!(
                !pool.is_covered(5, data_root(5), 0, attesters),
                "{attesters:?}"
            );
        }
        // Another committee, vote or slot.
        assert!(!pool.is_covered(5, data_root(5), 1, &[3]));
        assert!(!pool.is_covered(5, Root::repeat_byte(1), 0, &[3]));
        assert!(!pool.is_covered(6, data_root(6), 0, &[3]));
    }
}
