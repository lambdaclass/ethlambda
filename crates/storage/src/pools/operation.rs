//! Proposer slashings, attester slashings, voluntary exits and BLS changes
//! this node has validated, held until a block packs them.
//!
//! Only operations that already passed gossip (or Beacon API pool) validation
//! go in, so this is pure data: it never checks a signature. Each kind is
//! keyed by what makes a second entry redundant, and the first one wins.
//! [`OperationPool::prune`] drops what the finalized state has made pointless
//! for good.
//!
//! The PQ fork's slashings are containers of their own (leanXMSS header
//! signatures, a proof of each vote's signatures), so they are held beside
//! the BLS forks', never in the same map: a block packs only its own fork's.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use ethlambda_types::{
    beacon::{
        constants::{BLS_WITHDRAWAL_PREFIX, FAR_FUTURE_EPOCH},
        containers::{
            BeaconState,
            capella::SignedBLSToExecutionChange,
            electra::AttesterSlashing,
            pq,
            shared::{ProposerSlashing, SignedVoluntaryExit, Validator},
        },
        operation::BeaconOperation,
        primitives::{Epoch, Root, ValidatorIndex},
        signing::compute_epoch_at_slot,
    },
    primitives::HashTreeRoot as _,
};

/// Operations awaiting inclusion in a block, one map per kind.
#[derive(Debug, Default)]
pub struct OperationPool {
    /// Keyed by the slashed proposer.
    proposer_slashings: BTreeMap<ValidatorIndex, ProposerSlashing>,
    /// Keyed by the slashing's `hash_tree_root`.
    attester_slashings: BTreeMap<Root, AttesterSlashing>,
    /// Keyed by the exiting validator.
    voluntary_exits: BTreeMap<ValidatorIndex, SignedVoluntaryExit>,
    /// Keyed by the validator whose credentials change.
    bls_to_execution_changes: BTreeMap<ValidatorIndex, SignedBLSToExecutionChange>,
    /// The PQ fork's, keyed by the slashed proposer.
    pq_proposer_slashings: BTreeMap<ValidatorIndex, pq::ProposerSlashing>,
    /// The PQ fork's, keyed by the slashing's `hash_tree_root`. At most
    /// [`MAX_PQ_ATTESTER_SLASHINGS`]. Shared, so a reader takes the list
    /// without copying megabytes of proofs under the pool's lock.
    pq_attester_slashings: BTreeMap<Root, Arc<pq::AttesterSlashing>>,
}

/// How many PQ attester slashings the pool holds. A block packs one
/// (`MAX_ATTESTER_SLASHINGS_ELECTRA`), and each carries two proofs, up to
/// `MAX_ATTESTER_SLASHING_SIZE_PQ` (2.5 MiB) in all, so the pool is bounded
/// by count where the BLS forks' is bounded only by the registry. Full, it
/// takes a slashing only in place of one whose loss leaves more validators
/// convicted than before ([`OperationPool::insert_pq_attester_slashing`]).
pub const MAX_PQ_ATTESTER_SLASHINGS: usize = 32;

/// The validators both of `slashing`'s attestations name.
fn pq_slashed_indices(slashing: &pq::AttesterSlashing) -> impl Iterator<Item = ValidatorIndex> {
    let first: HashSet<ValidatorIndex> = slashing
        .attestation_1
        .attesting_indices
        .iter()
        .copied()
        .collect();
    slashing
        .attestation_2
        .attesting_indices
        .iter()
        .copied()
        .filter(move |index| first.contains(index))
}

/// Whether `validator` can never be slashed again, seen from a state at
/// `epoch`: it is slashed already, or past its withdrawable epoch. Both hold
/// in every later state. The rest of the specification's
/// `is_slashable_validator`, `activation_epoch <= epoch`, does not: a
/// validator not yet active at `epoch` is slashable later.
fn is_past_slashing(validator: &Validator, epoch: Epoch) -> bool {
    validator.slashed || epoch >= validator.withdrawable_epoch
}

impl OperationPool {
    /// Keeps the first slashing per proposer. Returns whether this one was new.
    /// Callers insert only validated operations.
    pub fn insert_proposer_slashing(&mut self, slashing: ProposerSlashing) -> bool {
        let key = slashing.signed_header_1.message.proposer_index;
        insert_first(&mut self.proposer_slashings, key, slashing)
    }

    /// Keeps the first slashing per `hash_tree_root`. Returns whether this one
    /// was new. Callers insert only validated operations.
    pub fn insert_attester_slashing(&mut self, slashing: AttesterSlashing) -> bool {
        let key = slashing.hash_tree_root();
        insert_first(&mut self.attester_slashings, key, slashing)
    }

    /// Keeps the first exit per validator. Returns whether this one was new.
    /// Callers insert only validated operations.
    pub fn insert_voluntary_exit(&mut self, exit: SignedVoluntaryExit) -> bool {
        let key = exit.message.validator_index;
        insert_first(&mut self.voluntary_exits, key, exit)
    }

    /// Keeps the first change per validator. Returns whether this one was new.
    /// Callers insert only validated operations.
    pub fn insert_bls_to_execution_change(&mut self, change: SignedBLSToExecutionChange) -> bool {
        let key = change.message.validator_index;
        insert_first(&mut self.bls_to_execution_changes, key, change)
    }

    /// The PQ fork's [`Self::insert_proposer_slashing`].
    pub fn insert_pq_proposer_slashing(&mut self, slashing: pq::ProposerSlashing) -> bool {
        let key = slashing.signed_header_1.message.proposer_index;
        insert_first(&mut self.pq_proposer_slashings, key, slashing)
    }

    /// The PQ fork's [`Self::insert_attester_slashing`], within
    /// [`MAX_PQ_ATTESTER_SLASHINGS`]. Returns whether the slashing is now
    /// held. Two more are not kept:
    ///
    /// - one convicting nobody the slashings held do not already convict,
    ///   since a block needs one slashing per validator and each costs up to
    ///   2.5 MiB to hold;
    /// - with the pool full, one that no exchange makes room for. It takes
    ///   the place of the slashing held whose loss costs the fewest
    ///   convictions (the validators that one alone convicts, and the
    ///   newcomer does not), and only when it convicts more validators
    ///   nothing else held does than that. So the validators the pool
    ///   convicts between its slashings only ever grow in number: counting
    ///   each slashing's own convictions instead would let a newcomer
    ///   repeating validators already convicted push out the only evidence
    ///   against others.
    ///
    /// An exchange counts only the validators `head`, the head state the
    /// gossip rules accepted the slashing on, can still slash. The rules ask
    /// for one such validator, so a slashing may name any number that are
    /// slashed already, or withdrawable: counted, those would let a slashing
    /// convicting one new validator push out the only evidence against
    /// several. A validator `head` does not know counts, and so does every
    /// validator when there is no head state to ask. While there is room the
    /// head is not asked: a slashing whose validators a head block has
    /// already slashed is back in demand when that block is reorged out. A
    /// full pool gives that up, for what the head has a use for.
    ///
    /// Gossip's seen record keeps a peer from sending either again, so what
    /// is refused or pushed out here is not offered a second time.
    pub fn insert_pq_attester_slashing(
        &mut self,
        slashing: pq::AttesterSlashing,
        head: Option<&BeaconState>,
    ) -> bool {
        let key = slashing.hash_tree_root();
        if self.pq_attester_slashings.contains_key(&key) {
            return false;
        }
        // How many slashings held convict each validator.
        let mut convicted_by: HashMap<ValidatorIndex, usize> = HashMap::new();
        for held in self.pq_attester_slashings.values() {
            for index in pq_slashed_indices(held) {
                *convicted_by.entry(index).or_default() += 1;
            }
        }
        let convicts: HashSet<ValidatorIndex> = pq_slashed_indices(&slashing).collect();
        let new_convictions = || {
            convicts
                .iter()
                .filter(|index| !convicted_by.contains_key(index))
        };
        if new_convictions().next().is_none() {
            return false;
        }
        if self.pq_attester_slashings.len() >= MAX_PQ_ATTESTER_SLASHINGS {
            let slashable = |index: ValidatorIndex| {
                !head.is_some_and(|head| {
                    let epoch = compute_epoch_at_slot(head.slot());
                    head.validator(index)
                        .is_ok_and(|validator| is_past_slashing(validator, epoch))
                })
            };
            let gained = new_convictions().filter(|index| slashable(**index)).count();
            // What losing each slashing held would cost, the least first,
            // and among equals the lowest root.
            let cheapest = self
                .pq_attester_slashings
                .iter()
                .map(|(root, held)| {
                    let lost = pq_slashed_indices(held)
                        .filter(|index| {
                            convicted_by[index] == 1
                                && !convicts.contains(index)
                                && slashable(*index)
                        })
                        .count();
                    (lost, *root)
                })
                .min();
            match cheapest {
                Some((lost, root)) if lost < gained => {
                    self.pq_attester_slashings.remove(&root);
                }
                _ => return false,
            }
        }
        self.pq_attester_slashings.insert(key, Arc::new(slashing));
        true
    }

    /// Insert `operation` into its list. `false` if its key was already held.
    pub fn insert(&mut self, operation: BeaconOperation) -> bool {
        match operation {
            BeaconOperation::ProposerSlashing(op) => self.insert_proposer_slashing(op),
            BeaconOperation::AttesterSlashing(op) => self.insert_attester_slashing(op),
            BeaconOperation::VoluntaryExit(op) => self.insert_voluntary_exit(op),
            BeaconOperation::BlsToExecutionChange(op) => self.insert_bls_to_execution_change(op),
        }
    }

    /// Every proposer slashing held, in proposer order.
    pub fn proposer_slashings(&self) -> Vec<ProposerSlashing> {
        self.proposer_slashings.values().cloned().collect()
    }

    /// Every attester slashing held, in root order.
    pub fn attester_slashings(&self) -> Vec<AttesterSlashing> {
        self.attester_slashings.values().cloned().collect()
    }

    /// Whether a PQ slashing of `proposer` is held.
    pub fn holds_pq_proposer_slashing(&self, proposer: ValidatorIndex) -> bool {
        self.pq_proposer_slashings.contains_key(&proposer)
    }

    /// Whether the PQ attester slashing of this `hash_tree_root` is held.
    pub fn holds_pq_attester_slashing(&self, root: &Root) -> bool {
        self.pq_attester_slashings.contains_key(root)
    }

    /// Every PQ proposer slashing held, in proposer order.
    pub fn pq_proposer_slashings(&self) -> Vec<pq::ProposerSlashing> {
        self.pq_proposer_slashings.values().cloned().collect()
    }

    /// A copy of every PQ attester slashing held, in root order: megabytes
    /// each, so a caller that only reads them takes
    /// [`Self::shared_pq_attester_slashings`].
    pub fn pq_attester_slashings(&self) -> Vec<pq::AttesterSlashing> {
        let held = self.pq_attester_slashings.values();
        held.map(|slashing| pq::AttesterSlashing::clone(slashing))
            .collect()
    }

    /// Every PQ attester slashing held with its `hash_tree_root`, in root
    /// order, shared with the pool and not copied.
    pub fn shared_pq_attester_slashings(&self) -> Vec<(Root, Arc<pq::AttesterSlashing>)> {
        let held = self.pq_attester_slashings.iter();
        held.map(|(root, slashing)| (*root, slashing.clone()))
            .collect()
    }

    /// Every voluntary exit held, in validator order.
    pub fn voluntary_exits(&self) -> Vec<SignedVoluntaryExit> {
        self.voluntary_exits.values().cloned().collect()
    }

    /// Every BLS-to-execution change held, in validator order.
    pub fn bls_to_execution_changes(&self) -> Vec<SignedBLSToExecutionChange> {
        self.bls_to_execution_changes.values().cloned().collect()
    }

    /// Drop what `state` has made pointless for good: exits of validators
    /// whose `exit_epoch != FAR_FUTURE_EPOCH`, proposer slashings whose
    /// proposer is slashed or past its withdrawable epoch, attester slashings
    /// whose attesting-index intersection holds only such validators, and BLS
    /// changes whose validator's credentials no longer start with
    /// `BLS_WITHDRAWAL_PREFIX`.
    ///
    /// The caller passes the finalized state, not the head's: an operation a
    /// head block carries is back in demand when that block is reorged out,
    /// and gossip's seen record, which is never pruned, keeps peers from
    /// sending it a second time. Block production packs only what its own
    /// pre-state still accepts, so an operation held past its inclusion is
    /// not packed twice.
    ///
    /// That state is older than the one the operation was validated on, so
    /// only what no later state undoes counts here. A validator the state
    /// does not know yet, or one not active at its epoch, is no reason to
    /// drop anything: the head knows it, and the finalized state will.
    pub fn prune(&mut self, state: &BeaconState) {
        let epoch = compute_epoch_at_slot(state.slot());
        let past_slashing = |index: ValidatorIndex| {
            state
                .validator(index)
                .is_ok_and(|validator| is_past_slashing(validator, epoch))
        };

        self.voluntary_exits.retain(|&index, _| {
            !state
                .validator(index)
                .is_ok_and(|validator| validator.exit_epoch != FAR_FUTURE_EPOCH)
        });
        self.bls_to_execution_changes.retain(|&index, _| {
            !state.validator(index).is_ok_and(|validator| {
                validator.withdrawal_credentials.0[0] != BLS_WITHDRAWAL_PREFIX
            })
        });
        self.proposer_slashings
            .retain(|&index, _| !past_slashing(index));
        self.attester_slashings.retain(|_, slashing| {
            let first: HashSet<ValidatorIndex> = slashing
                .attestation_1
                .attesting_indices
                .iter()
                .copied()
                .collect();
            slashing
                .attestation_2
                .attesting_indices
                .iter()
                .any(|index| first.contains(index) && !past_slashing(*index))
        });
        self.pq_proposer_slashings
            .retain(|&index, _| !past_slashing(index));
        self.pq_attester_slashings
            .retain(|_, slashing| pq_slashed_indices(slashing).any(|index| !past_slashing(index)));
    }
}

/// Inserts `value` unless `key` is taken; returns whether it was inserted.
fn insert_first<K: Ord, V>(map: &mut BTreeMap<K, V>, key: K, value: V) -> bool {
    match map.entry(key) {
        std::collections::btree_map::Entry::Vacant(slot) => {
            slot.insert(value);
            true
        }
        std::collections::btree_map::Entry::Occupied(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::{
        containers::{
            capella::BLSToExecutionChange,
            electra::{AttestingIndices, IndexedAttestation},
            phase0,
            shared::{
                Balances, BeaconBlockHeader, BlockRoots, RandaoMixes, Slashings, StateRoots,
                Validators, VoluntaryExit,
            },
        },
        preset,
        primitives::{Bytes32, Gwei},
    };

    const NOW_EPOCH: Epoch = 10;

    fn active_validator() -> Validator {
        Validator {
            effective_balance: 32_000_000_000 as Gwei,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE_EPOCH,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
            ..Default::default()
        }
    }

    /// A phase0 state at `NOW_EPOCH` holding `validators`. The pool reads only
    /// the registry and the slot, which every fork carries the same way.
    fn state_with(validators: Vec<Validator>) -> BeaconState {
        let count = validators.len();
        let validators: Validators = validators.try_into().expect("far below the limit");
        let balances: Balances = vec![0; count].try_into().expect("far below the limit");
        let roots: BlockRoots = vec![Root::ZERO; preset::slots_per_historical_root()]
            .try_into()
            .expect("built at exact length");
        let state_roots: StateRoots = roots.clone();
        let randao: RandaoMixes = vec![Bytes32::ZERO; preset::epochs_per_historical_vector()]
            .try_into()
            .expect("built at exact length");
        let slashings: Slashings = vec![0; preset::epochs_per_slashings_vector()]
            .try_into()
            .expect("built at exact length");
        BeaconState::Phase0(phase0::BeaconState {
            genesis_time: 0,
            genesis_validators_root: Root::ZERO,
            slot: NOW_EPOCH * preset::slots_per_epoch(),
            fork: Default::default(),
            latest_block_header: Default::default(),
            block_roots: roots,
            state_roots,
            historical_roots: Default::default(),
            eth1_data: Default::default(),
            eth1_data_votes: Default::default(),
            eth1_deposit_index: 0,
            validators,
            balances,
            randao_mixes: randao,
            slashings,
            previous_epoch_attestations: Default::default(),
            current_epoch_attestations: Default::default(),
            justification_bits: Default::default(),
            previous_justified_checkpoint: Default::default(),
            current_justified_checkpoint: Default::default(),
            finalized_checkpoint: Default::default(),
        })
    }

    fn exit(validator_index: ValidatorIndex, epoch: Epoch) -> SignedVoluntaryExit {
        SignedVoluntaryExit {
            message: VoluntaryExit {
                epoch,
                validator_index,
            },
            signature: Default::default(),
        }
    }

    fn proposer_slashing(proposer_index: ValidatorIndex, slot: u64) -> ProposerSlashing {
        let mut slashing = ProposerSlashing::default();
        slashing.signed_header_1.message = BeaconBlockHeader {
            slot,
            proposer_index,
            ..Default::default()
        };
        slashing.signed_header_2.message = slashing.signed_header_1.message.clone();
        slashing
    }

    fn attester_slashing(first: &[u64], second: &[u64], slot: u64) -> AttesterSlashing {
        let attestation = |indices: &[u64]| {
            let attesting_indices: AttestingIndices =
                indices.to_vec().try_into().expect("far below the limit");
            let mut attestation = IndexedAttestation {
                attesting_indices,
                data: Default::default(),
                signature: Default::default(),
            };
            attestation.data.slot = slot;
            attestation
        };
        AttesterSlashing {
            attestation_1: attestation(first),
            attestation_2: attestation(second),
        }
    }

    /// `byte` goes into the target address, so two changes for one validator
    /// can differ.
    fn bls_change(validator_index: ValidatorIndex, byte: u8) -> SignedBLSToExecutionChange {
        let mut message = BLSToExecutionChange {
            validator_index,
            from_bls_pubkey: Default::default(),
            to_execution_address: Default::default(),
        };
        message.to_execution_address.0[0] = byte;
        SignedBLSToExecutionChange {
            message,
            signature: Default::default(),
        }
    }

    fn with_credentials(prefix: u8) -> Validator {
        let mut validator = active_validator();
        validator.withdrawal_credentials.0[0] = prefix;
        validator
    }

    #[test]
    fn the_first_exit_per_validator_is_kept() {
        let mut pool = OperationPool::default();
        assert!(pool.insert_voluntary_exit(exit(7, 1)));
        assert!(!pool.insert_voluntary_exit(exit(7, 2)));
        assert_eq!(pool.voluntary_exits(), vec![exit(7, 1)]);
    }

    #[test]
    fn prune_drops_exits_of_validators_already_exiting() {
        let mut pool = OperationPool::default();
        pool.insert_voluntary_exit(exit(0, 1));
        pool.insert_voluntary_exit(exit(1, 1));
        let mut exiting = active_validator();
        exiting.exit_epoch = NOW_EPOCH + 1;
        pool.prune(&state_with(vec![active_validator(), exiting]));
        assert_eq!(pool.voluntary_exits(), vec![exit(0, 1)]);
    }

    /// The finalized state is older than the one an operation was validated
    /// on: a validator it does not hold yet, or one not active at its epoch,
    /// is in the head's registry and will be in its own. Nothing about them
    /// is dropped.
    #[test]
    fn prune_keeps_what_the_state_is_too_old_to_judge() {
        let mut pool = OperationPool::default();
        // Validator 0 is known and not active yet; validator 5 is not known.
        let mut pending = active_validator();
        pending.activation_epoch = NOW_EPOCH + 1;
        for index in [0, 5] {
            pool.insert_voluntary_exit(exit(index, 1));
            pool.insert_bls_to_execution_change(bls_change(index, 0));
            pool.insert_proposer_slashing(proposer_slashing(index, 1));
            pool.insert_pq_proposer_slashing(pq_proposer_slashing(index, 1));
            pool.insert_attester_slashing(attester_slashing(&[index], &[index], 1));
        }
        hold(&mut pool, pq_attester_slashing(&[0], &[0], 1));
        hold(&mut pool, pq_attester_slashing(&[5], &[5], 1));

        pool.prune(&state_with(vec![pending]));
        assert_eq!(pool.voluntary_exits().len(), 2);
        assert_eq!(pool.bls_to_execution_changes().len(), 2);
        assert_eq!(pool.proposer_slashings().len(), 2);
        assert_eq!(pool.pq_proposer_slashings().len(), 2);
        assert_eq!(pool.attester_slashings().len(), 2);
        assert_eq!(pool.pq_attester_slashings().len(), 2);
    }

    #[test]
    fn the_first_proposer_slashing_per_proposer_is_kept() {
        let mut pool = OperationPool::default();
        assert!(pool.insert_proposer_slashing(proposer_slashing(3, 1)));
        assert!(!pool.insert_proposer_slashing(proposer_slashing(3, 2)));
        assert_eq!(pool.proposer_slashings(), vec![proposer_slashing(3, 1)]);
    }

    #[test]
    fn prune_drops_proposer_slashings_of_unslashable_proposers() {
        let mut pool = OperationPool::default();
        pool.insert_proposer_slashing(proposer_slashing(0, 1));
        pool.insert_proposer_slashing(proposer_slashing(1, 1));
        pool.insert_proposer_slashing(proposer_slashing(2, 1));
        let mut slashed = active_validator();
        slashed.slashed = true;
        let mut withdrawable = active_validator();
        withdrawable.withdrawable_epoch = NOW_EPOCH;
        pool.prune(&state_with(vec![active_validator(), slashed, withdrawable]));
        assert_eq!(pool.proposer_slashings(), vec![proposer_slashing(0, 1)]);
    }

    #[test]
    fn the_first_attester_slashing_per_root_is_kept() {
        let mut pool = OperationPool::default();
        assert!(pool.insert_attester_slashing(attester_slashing(&[1, 2], &[2, 3], 1)));
        assert!(!pool.insert_attester_slashing(attester_slashing(&[1, 2], &[2, 3], 1)));
        assert!(pool.insert_attester_slashing(attester_slashing(&[1, 2], &[2, 3], 2)));
        assert_eq!(pool.attester_slashings().len(), 2);
    }

    #[test]
    fn prune_keeps_an_attester_slashing_while_one_intersecting_validator_is_slashable() {
        let mut slashed = active_validator();
        slashed.slashed = true;
        // Validators 1 and 2 are in both attestations; 1 is slashed, 2 is not.
        let state = state_with(vec![active_validator(), slashed, active_validator()]);
        let mut pool = OperationPool::default();
        pool.insert_attester_slashing(attester_slashing(&[0, 1, 2], &[1, 2], 1));
        pool.prune(&state);
        assert_eq!(pool.attester_slashings().len(), 1);
    }

    #[test]
    fn prune_drops_an_attester_slashing_whose_intersection_is_all_slashed() {
        let mut slashed = active_validator();
        slashed.slashed = true;
        // Validator 0 is slashable but only in the first attestation.
        let state = state_with(vec![active_validator(), slashed.clone(), slashed]);
        let mut pool = OperationPool::default();
        pool.insert_attester_slashing(attester_slashing(&[0, 1, 2], &[1, 2], 1));
        pool.prune(&state);
        assert!(pool.attester_slashings().is_empty());
    }

    fn pq_proposer_slashing(proposer_index: ValidatorIndex, slot: u64) -> pq::ProposerSlashing {
        let mut slashing = pq::ProposerSlashing::default();
        slashing.signed_header_1.message = BeaconBlockHeader {
            slot,
            proposer_index,
            ..Default::default()
        };
        slashing.signed_header_2.message = slashing.signed_header_1.message.clone();
        slashing
    }

    fn pq_attester_slashing(first: &[u64], second: &[u64], slot: u64) -> pq::AttesterSlashing {
        let attestation = |indices: &[u64]| {
            let mut attestation = pq::IndexedAttestation {
                attesting_indices: indices.to_vec().into(),
                data: Default::default(),
                proof: Default::default(),
            };
            attestation.data.slot = slot;
            attestation
        };
        pq::AttesterSlashing {
            attestation_1: attestation(first),
            attestation_2: attestation(second),
        }
    }

    /// The PQ fork's slashings are held apart from the BLS forks', under the
    /// same keys, and pruned by the same rule.
    #[test]
    fn pq_slashings_are_held_apart_and_pruned_like_the_others() {
        let mut pool = OperationPool::default();
        assert!(pool.insert_pq_proposer_slashing(pq_proposer_slashing(0, 1)));
        assert!(!pool.insert_pq_proposer_slashing(pq_proposer_slashing(0, 2)));
        assert!(pool.insert_pq_proposer_slashing(pq_proposer_slashing(1, 1)));
        assert!(hold(&mut pool, pq_attester_slashing(&[1], &[1], 1)));
        assert!(hold(
            &mut pool,
            pq_attester_slashing(&[0, 1, 2], &[1, 2], 1)
        ));
        assert!(!hold(
            &mut pool,
            pq_attester_slashing(&[0, 1, 2], &[1, 2], 1)
        ));
        assert!(pool.proposer_slashings().is_empty());
        assert!(pool.attester_slashings().is_empty());

        // Validator 1 is slashed: its proposer slashing goes, and so does the
        // attester slashing convicting it alone; the one that also convicts
        // validator 2 stays.
        let mut slashed = active_validator();
        slashed.slashed = true;
        pool.prune(&state_with(vec![
            active_validator(),
            slashed,
            active_validator(),
        ]));
        assert_eq!(
            pool.pq_proposer_slashings(),
            vec![pq_proposer_slashing(0, 1)]
        );
        assert_eq!(
            pool.pq_attester_slashings(),
            vec![pq_attester_slashing(&[0, 1, 2], &[1, 2], 1)]
        );
    }

    /// Pools `slashing` with no head state to ask, so every validator it
    /// names counts.
    fn hold(pool: &mut OperationPool, slashing: pq::AttesterSlashing) -> bool {
        pool.insert_pq_attester_slashing(slashing, None)
    }

    /// `pairs` slashings, each convicting two validators of its own (`2 *
    /// pair` and the next), from `first_pair` on.
    fn fill_with_pairs(pool: &mut OperationPool, first_pair: u64, pairs: usize) {
        for pair in first_pair..first_pair + pairs as u64 {
            let indices = [2 * pair, 2 * pair + 1];
            assert!(hold(pool, pq_attester_slashing(&indices, &indices, 0)));
        }
    }

    /// The validators the pool's PQ attester slashings convict between them.
    fn pq_convicted(pool: &OperationPool) -> HashSet<ValidatorIndex> {
        let held = pool.shared_pq_attester_slashings();
        held.iter()
            .flat_map(|(_, slashing)| pq_slashed_indices(slashing))
            .collect()
    }

    /// A PQ attester slashing carries two proofs, so the pool holds a bounded
    /// number of them, and full it takes one only in place of a slashing
    /// whose loss it more than makes up for.
    #[test]
    fn a_full_pq_attester_slashing_pool_keeps_the_most_convictions() {
        let mut pool = OperationPool::default();
        // One convicting a single validator, the rest two each.
        let single = pq_attester_slashing(&[1000], &[1000], 0);
        assert!(hold(&mut pool, single.clone()));
        fill_with_pairs(&mut pool, 1, MAX_PQ_ATTESTER_SLASHINGS - 1);
        assert_eq!(
            pool.pq_attester_slashings().len(),
            MAX_PQ_ATTESTER_SLASHINGS
        );

        // One conviction gained for the one the cheapest loss costs: not kept.
        assert!(!hold(&mut pool, pq_attester_slashing(&[2000], &[2000], 0)));
        assert!(pool.pq_attester_slashings().contains(&single));

        // Three gained for one lost: it takes that slashing's place.
        let wider = pq_attester_slashing(&[3000, 3001, 3002], &[3000, 3001, 3002], 0);
        assert!(hold(&mut pool, wider.clone()));
        let held = pool.pq_attester_slashings();
        assert_eq!(held.len(), MAX_PQ_ATTESTER_SLASHINGS);
        assert!(held.contains(&wider));
        assert!(!held.contains(&single));
    }

    /// What counts in a full pool is the validators convicted between its
    /// slashings, not each slashing's own count: a newcomer convicting three,
    /// two of them convicted already, does not push out the only evidence
    /// against two others. One whose single new validator replaces evidence
    /// the pool holds twice does get in.
    #[test]
    fn a_full_pq_attester_slashing_pool_never_convicts_fewer_validators() {
        let mut pool = OperationPool::default();
        // The review's case: {1, 2} and {3, 4, 7} held, {3, 4, 6} arriving.
        assert!(hold(&mut pool, pq_attester_slashing(&[1, 2], &[1, 2], 0)));
        let overlapped = pq_attester_slashing(&[3, 4, 7], &[3, 4, 7], 0);
        assert!(hold(&mut pool, overlapped));
        fill_with_pairs(&mut pool, 100, MAX_PQ_ATTESTER_SLASHINGS - 2);
        let before = pq_convicted(&pool);

        // Gains validator 6. The cheapest loss is {3, 4, 7}, which costs
        // validator 7 alone, so there is nothing to win: every other
        // slashing held costs two.
        assert!(!hold(
            &mut pool,
            pq_attester_slashing(&[3, 4, 6], &[3, 4, 6], 0)
        ));
        assert_eq!(pq_convicted(&pool), before);

        // Gains 6 and 8 for the loss of 7: taken, in place of {3, 4, 7}.
        let better = pq_attester_slashing(&[3, 4, 6, 8], &[3, 4, 6, 8], 0);
        assert!(hold(&mut pool, better));
        let after = pq_convicted(&pool);
        assert_eq!(after.len(), before.len() + 1);
        assert!(after.is_superset(&HashSet::from([1, 2, 3, 4, 6, 8])));
        assert!(!after.contains(&7));

        // A slashing all of whose validators others also convict costs
        // nothing to lose: one new validator is enough to take its place.
        let mut pool = OperationPool::default();
        assert!(hold(&mut pool, pq_attester_slashing(&[1], &[1], 0)));
        assert!(hold(&mut pool, pq_attester_slashing(&[1, 2], &[1, 2], 0)));
        fill_with_pairs(&mut pool, 100, MAX_PQ_ATTESTER_SLASHINGS - 2);
        let before = pq_convicted(&pool);
        assert!(hold(&mut pool, pq_attester_slashing(&[9], &[9], 0)));
        assert_eq!(pq_convicted(&pool).len(), before.len() + 1);
        assert_eq!(
            pool.pq_attester_slashings().len(),
            MAX_PQ_ATTESTER_SLASHINGS
        );
    }

    /// The gossip rules ask a slashing for one validator still slashable, so
    /// it may name any number that are slashed already. In a full pool those
    /// win it nothing, and cost nothing to lose.
    #[test]
    fn a_full_pq_attester_slashing_pool_counts_only_validators_still_slashable() {
        // Validators 1 to 5 are slashed on the head; the rest are not.
        let slashed = Validator {
            slashed: true,
            ..active_validator()
        };
        let mut validators = vec![active_validator()];
        validators.extend(std::iter::repeat_n(slashed, 5));
        let head = state_with(validators);
        let head = Some(&head);

        let mut pool = OperationPool::default();
        fill_with_pairs(&mut pool, 100, MAX_PQ_ATTESTER_SLASHINGS);
        let before = pq_convicted(&pool);
        // Six validators nothing held convicts, one of them slashable: no
        // match for the two any slashing held would cost.
        let padded = pq_attester_slashing(&[1, 2, 3, 4, 5, 60], &[1, 2, 3, 4, 5, 60], 0);
        assert!(!pool.insert_pq_attester_slashing(padded, head));
        assert_eq!(pq_convicted(&pool), before);
        // Three that are slashable are.
        let wider = pq_attester_slashing(&[60, 61, 62], &[60, 61, 62], 0);
        assert!(pool.insert_pq_attester_slashing(wider, head));

        // A slashing held whose validators the head has all slashed costs
        // nothing to lose: one slashable validator takes its place.
        let mut pool = OperationPool::default();
        let spent = pq_attester_slashing(&[1, 2, 3], &[1, 2, 3], 0);
        let spent_root = spent.hash_tree_root();
        assert!(pool.insert_pq_attester_slashing(spent, head));
        fill_with_pairs(&mut pool, 100, MAX_PQ_ATTESTER_SLASHINGS - 1);
        assert!(pool.insert_pq_attester_slashing(pq_attester_slashing(&[70], &[70], 0), head));
        assert!(!pool.holds_pq_attester_slashing(&spent_root));
        assert_eq!(
            pool.pq_attester_slashings().len(),
            MAX_PQ_ATTESTER_SLASHINGS
        );

        // With room, the head is not asked: its block may be reorged out.
        let mut pool = OperationPool::default();
        assert!(pool.insert_pq_attester_slashing(pq_attester_slashing(&[1, 2], &[1, 2], 0), head));
    }

    /// A slashing whose validators the pool's slashings already convict adds
    /// nothing a block could use, whatever votes it shows.
    #[test]
    fn a_pq_attester_slashing_convicting_nobody_new_is_not_held() {
        let mut pool = OperationPool::default();
        assert!(hold(&mut pool, pq_attester_slashing(&[1, 2], &[1, 2], 0)));
        assert!(hold(&mut pool, pq_attester_slashing(&[3], &[3], 0)));
        // Other votes, the same validators.
        assert!(!hold(&mut pool, pq_attester_slashing(&[1], &[1], 5)));
        assert!(!hold(&mut pool, pq_attester_slashing(&[2, 3], &[2, 3], 5)));
        // One validator more.
        assert!(hold(&mut pool, pq_attester_slashing(&[3, 4], &[3, 4], 5)));
        assert_eq!(pool.pq_attester_slashings().len(), 3);
    }

    #[test]
    fn the_first_bls_change_per_validator_is_kept() {
        let mut pool = OperationPool::default();
        assert!(pool.insert_bls_to_execution_change(bls_change(4, 0)));
        assert!(!pool.insert_bls_to_execution_change(bls_change(4, 1)));
        assert_eq!(pool.bls_to_execution_changes().len(), 1);
    }

    #[test]
    fn prune_drops_bls_changes_whose_credentials_already_moved_on() {
        let mut pool = OperationPool::default();
        pool.insert_bls_to_execution_change(bls_change(0, 0));
        pool.insert_bls_to_execution_change(bls_change(1, 0));
        let state = state_with(vec![with_credentials(0x00), with_credentials(0x01)]);
        pool.prune(&state);
        assert_eq!(pool.bls_to_execution_changes(), vec![bls_change(0, 0)]);
    }
}
