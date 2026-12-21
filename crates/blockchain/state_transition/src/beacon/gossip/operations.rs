//! Gossip validation for `voluntary_exit`, `proposer_slashing`,
//! `attester_slashing` and `bls_to_execution_change`.
//!
//! The rules are the specification's `validate_voluntary_exit_gossip`
//! (`phase0/p2p-interface.md`, modified in `deneb/p2p-interface.md` to pin the
//! signature domain to the capella fork version), `validate_proposer_slashing_gossip`,
//! `validate_attester_slashing_gossip` (phase0; electra and gloas change only
//! the `AttesterSlashing` type) and `validate_bls_to_execution_change_gossip`
//! (`capella/p2p-interface.md`), as of consensus-specs v1.7.0-beta.5, which is
//! what the conformance vectors are generated from. Electra modifies the exit
//! rule (consensus-specs #5764): an exit for a validator with pending partial
//! withdrawals is ignored. They apply under an electra, fulu or gloas head.
//! One rule is stricter than the specification's: an attester slashing whose
//! target is in a fork ahead of the wall clock or of the head state is ignored
//! (`docs/spec_deviations.md`).
//!
//! Each function splits where the specification first reads `state`:
//! `cheap_checks` is everything before it (the seen records, the clock, and
//! stateless message checks), `stateful_checks` everything from it on. The
//! state is the fork-choice head's post-state, read as it is and never
//! advanced: an operation has no block of its own to name one, and the
//! specification checks it against the head without a slot transition. The
//! rules do not run `process_*`, so they apply a block's own extra conditions
//! only where the specification's gossip rule repeats one (an exit's pending
//! balance); block packing filters the rest.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use ethlambda_types::beacon::containers::capella::SignedBLSToExecutionChange;
use ethlambda_types::beacon::containers::electra::AttesterSlashing;
use ethlambda_types::beacon::containers::shared::{ProposerSlashing, SignedVoluntaryExit};
use ethlambda_types::beacon::operation::BeaconOperation;

use super::{IgnoreReason, Outcome, RejectReason, is_future_epoch};
use crate::beacon::ForkName;
use crate::beacon::bls;
use crate::beacon::config::Config;
use crate::beacon::constants::{
    BLS_WITHDRAWAL_PREFIX, DOMAIN_BEACON_PROPOSER, DOMAIN_BLS_TO_EXECUTION_CHANGE,
    DOMAIN_VOLUNTARY_EXIT, FAR_FUTURE_EPOCH,
};
use crate::beacon::containers::BeaconState;
use crate::beacon::fork_choice::Store;
use crate::beacon::hash::hash;
use crate::beacon::helpers::accessors::{get_current_epoch, get_domain};
use crate::beacon::helpers::electra::{
    get_pending_balance_to_withdraw, is_valid_indexed_attestation,
};
use crate::beacon::helpers::misc::{compute_domain, compute_epoch_at_slot, compute_signing_root};
use crate::beacon::helpers::predicates::{
    is_active_validator, is_slashable_attestation_data, is_slashable_validator,
};
use crate::beacon::primitives::{HashTreeRoot as _, ValidatorIndex};

/// How many threads check attester slashings' signatures.
const ATTESTER_SLASHING_THREADS: usize = 2;

/// The thread pool attester slashings' signature checks run on, instead of
/// rayon's global pool.
///
/// An attester slashing names up to two attestations' worth of signers,
/// `MAX_VALIDATORS_PER_SLOT` each, and checking it validates every signer's
/// public key that the process-wide key cache does not hold yet: `bls`
/// spreads those validations over the rayon pool its caller runs in. After a
/// restart the cache is cold, so the first slashings to name a large part of
/// the registry validate that many keys, and any slashing can name the whole
/// of `MAX_VALIDATORS_PER_SLOT` twice. On the global pool that work would
/// queue ahead of block import's and the other gossip checks' signature work,
/// which share that pool; here it waits only for other slashings. blst's own
/// thread pool still runs the key sum of a large aggregate (see
/// `bls::sum_validated_projective`) and the pairing; that is not rayon's and
/// is not isolated by this.
///
/// Started by the first slashing that needs it. A start that fails (the
/// process could not spawn its threads) is not remembered: that slashing is
/// ignored as an internal failure, and the next one tries to start the pool
/// again, so a passing shortage of threads does not refuse every slashing
/// until a restart.
static ATTESTER_SLASHING_POOL: Mutex<Option<Arc<rayon::ThreadPool>>> = Mutex::new(None);

/// The pool held in `slot`, or one `build` starts now and leaves there; `None`
/// when `build` fails, leaving `slot` empty for the next caller to try again.
fn pool_or_start<E: std::fmt::Display>(
    slot: &Mutex<Option<Arc<rayon::ThreadPool>>>,
    build: impl FnOnce() -> Result<rayon::ThreadPool, E>,
) -> Option<Arc<rayon::ThreadPool>> {
    let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(pool) = slot.as_ref() {
        return Some(Arc::clone(pool));
    }
    let pool = Arc::new(
        build()
            .inspect_err(
                |err| tracing::error!(%err, "Failed to start the attester slashing thread pool"),
            )
            .ok()?,
    );
    *slot = Some(Arc::clone(&pool));
    Some(pool)
}

/// Run `check` on [`ATTESTER_SLASHING_POOL`]. Without the pool the slashing
/// is ignored as an internal failure rather than checked on rayon's global
/// pool, which the pool exists to keep it off.
fn on_attester_slashing_pool(check: impl FnOnce() -> Verdict + Send) -> Verdict {
    let pool = pool_or_start(&ATTESTER_SLASHING_POOL, || {
        rayon::ThreadPoolBuilder::new()
            .num_threads(ATTESTER_SLASHING_THREADS)
            .thread_name(|index| format!("attester-slashing-{index}"))
            .build()
    });
    match pool {
        Some(pool) => pool.install(check),
        None => Err(Outcome::Ignore(IgnoreReason::Internal)),
    }
}

/// What `voluntary_exit`, `proposer_slashing`, `attester_slashing` and
/// `bls_to_execution_change` have already accepted: the specification's
/// "first valid" records. Recorded only on `Accept`. Never pruned: an entry
/// needs a validator to really exit, be slashed or change credentials, so the
/// sets stay small and are bounded by the registry, and they must outlive the
/// pool so an included operation re-gossiped later is ignored, not rejected.
#[derive(Debug, Default)]
pub struct SeenOperations {
    voluntary_exits: HashSet<ValidatorIndex>,
    proposer_slashings: HashSet<ValidatorIndex>,
    attester_slashed: HashSet<ValidatorIndex>,
    bls_to_execution_changes: HashSet<ValidatorIndex>,
}

/// The indices both of an attester slashing's attestations name: the
/// validators it slashes.
fn slashed_indices(slashing: &AttesterSlashing) -> Vec<ValidatorIndex> {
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
        .filter(|index| first.contains(index))
        .collect()
}

impl SeenOperations {
    /// The validator indices `operation` would be the first valid one for:
    /// the validator an exit, proposer slashing or BLS change names, unless
    /// one is recorded for it, and every index an attester slashing slashes
    /// that no recorded one did. Empty exactly when [`Self::is_new`] is
    /// `false`. The keys a caller publishing several at once must not let
    /// two of them hold.
    pub fn new_indices(&self, operation: &BeaconOperation) -> Vec<ValidatorIndex> {
        let unless_in = |seen: &HashSet<ValidatorIndex>, index: ValidatorIndex| {
            if seen.contains(&index) {
                Vec::new()
            } else {
                vec![index]
            }
        };
        match operation {
            BeaconOperation::VoluntaryExit(exit) => {
                unless_in(&self.voluntary_exits, exit.message.validator_index)
            }
            BeaconOperation::ProposerSlashing(slashing) => unless_in(
                &self.proposer_slashings,
                slashing.signed_header_1.message.proposer_index,
            ),
            BeaconOperation::AttesterSlashing(slashing) => slashed_indices(slashing)
                .into_iter()
                .filter(|index| !self.attester_slashed.contains(index))
                .collect(),
            BeaconOperation::BlsToExecutionChange(change) => unless_in(
                &self.bls_to_execution_changes,
                change.message.validator_index,
            ),
        }
    }

    /// `false` when the specification's IGNORE condition holds.
    pub fn is_new(&self, operation: &BeaconOperation) -> bool {
        match operation {
            BeaconOperation::VoluntaryExit(exit) => {
                !self.voluntary_exits.contains(&exit.message.validator_index)
            }
            BeaconOperation::ProposerSlashing(slashing) => !self
                .proposer_slashings
                .contains(&slashing.signed_header_1.message.proposer_index),
            BeaconOperation::AttesterSlashing(slashing) => slashed_indices(slashing)
                .iter()
                .any(|index| !self.attester_slashed.contains(index)),
            BeaconOperation::BlsToExecutionChange(change) => !self
                .bls_to_execution_changes
                .contains(&change.message.validator_index),
        }
    }

    /// Record an accepted operation. `false` if another verdict recorded the
    /// same key first (two copies validating at once): the caller then
    /// downgrades its `Accept` to `Ignore(AlreadySeen)`.
    pub fn record(&mut self, operation: &BeaconOperation) -> bool {
        match operation {
            BeaconOperation::VoluntaryExit(exit) => {
                self.voluntary_exits.insert(exit.message.validator_index)
            }
            BeaconOperation::ProposerSlashing(slashing) => self
                .proposer_slashings
                .insert(slashing.signed_header_1.message.proposer_index),
            BeaconOperation::AttesterSlashing(slashing) => {
                // Every index is recorded, so one new index is enough to
                // count as new.
                // An explicit loop rather than `any`, which would short-circuit.
                let mut any_new = false;
                for index in slashed_indices(slashing) {
                    any_new |= self.attester_slashed.insert(index);
                }
                any_new
            }
            BeaconOperation::BlsToExecutionChange(change) => self
                .bls_to_execution_changes
                .insert(change.message.validator_index),
        }
    }
}

/// Everything the specification checks before it reads the head state: the
/// seen records, the clock and the message's own shape. Inline in the p2p
/// actor.
///
/// `Err` carries the verdict; `Ok` sends the operation on to
/// [`stateful_checks`].
pub fn cheap_checks(
    seen: &SeenOperations,
    store: &Store,
    operation: &BeaconOperation,
    now_ms: u64,
) -> Result<(), Outcome> {
    let config = store.config();
    match operation {
        BeaconOperation::VoluntaryExit(exit) => {
            // [IGNORE] The first valid exit for the validator.
            if !seen.is_new(operation) {
                return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
            }
            // [IGNORE] The exit's epoch is not in the future.
            if is_future_epoch(&config, exit.message.epoch, now_ms) {
                return Err(Outcome::Ignore(IgnoreReason::FutureEpoch));
            }
        }
        BeaconOperation::ProposerSlashing(slashing) => {
            let header_1 = &slashing.signed_header_1.message;
            let header_2 = &slashing.signed_header_2.message;
            // [IGNORE] The first valid slashing for the proposer.
            if !seen.is_new(operation) {
                return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
            }
            // [REJECT] The header slots, and proposer indices, match, and the
            // headers differ.
            if header_1.slot != header_2.slot
                || header_1.proposer_index != header_2.proposer_index
                || header_1 == header_2
            {
                return Err(Outcome::Reject(RejectReason::InvalidOperation));
            }
        }
        BeaconOperation::AttesterSlashing(slashing) => {
            // [IGNORE] At least one overlapping index is unseen.
            if !seen.is_new(operation) {
                return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
            }
            // [IGNORE] Neither target is in a fork the wall clock has not
            // reached. Stricter than consensus-specs (see
            // spec_deviations.md): before a fork, `get_domain` answers the
            // current fork's version for the fork's epochs, so a slashing
            // signed that way would pass, mark its validators equivocating in
            // fork choice, and become invalid on chain once the fork
            // activates. No honest validator signs for a fork not yet active.
            // The exact clock: the disparity allowance would move the fork
            // forward before its first slot.
            let current_slot =
                now_ms.saturating_sub(config.genesis_time_ms()) / config.slot_duration_ms;
            let current_fork = config.fork_at_epoch(compute_epoch_at_slot(current_slot));
            if targets_a_later_fork(&config, slashing, current_fork) {
                return Err(Outcome::Ignore(IgnoreReason::FutureFork));
            }
            // [REJECT] The data is a double or surround vote.
            if !is_slashable_attestation_data(
                &slashing.attestation_1.data,
                &slashing.attestation_2.data,
            ) {
                return Err(Outcome::Reject(RejectReason::InvalidOperation));
            }
        }
        BeaconOperation::BlsToExecutionChange(_) => {
            // [IGNORE] The first valid change for the validator.
            if !seen.is_new(operation) {
                return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
            }
            // [IGNORE] The clock has reached the capella fork.
            if is_future_epoch(&config, config.capella_fork_epoch, now_ms) {
                return Err(Outcome::Ignore(IgnoreReason::BeforeFork));
            }
        }
    }
    Ok(())
}

/// The remaining conditions, checked against the head state as it stands
/// (never advanced). Runs on a blocking thread.
///
/// `Ignore(StateUnavailable)` when there is no head state, or when it is
/// older than electra. That is a deliberate deviation: this build serves the
/// operations of electra onward, where the specification would validate older
/// forks' shapes too.
///
/// Gloas changes none of these four rules. Its attester slashing has electra's
/// fields (only the merkle root differs), so the gossip layer hands it over in
/// electra's shape (see [`BeaconOperation`]), and gloas's
/// `is_valid_indexed_attestation` bounds the indices by
/// `MAX_VALIDATORS_PER_SLOT` exactly as electra's container does.
pub fn stateful_checks(store: &Store, operation: &BeaconOperation) -> Outcome {
    let Some((_slot, head_root)) = store.beacon_head() else {
        return Outcome::Ignore(IgnoreReason::StateUnavailable);
    };
    let Ok(Some(state)) = store.get_state(&head_root) else {
        return Outcome::Ignore(IgnoreReason::StateUnavailable);
    };
    if !matches!(
        state.fork_name(),
        ForkName::Electra | ForkName::Fulu | ForkName::Gloas
    ) {
        return Outcome::Ignore(IgnoreReason::StateUnavailable);
    }
    let config = store.config();
    let verdict = match operation {
        BeaconOperation::VoluntaryExit(op) => voluntary_exit(&state, op, &config),
        BeaconOperation::ProposerSlashing(op) => proposer_slashing(&state, op),
        BeaconOperation::AttesterSlashing(op) => {
            on_attester_slashing_pool(|| attester_slashing(&state, op, &config))
        }
        BeaconOperation::BlsToExecutionChange(op) => bls_to_execution_change(&state, op, &config),
    };
    verdict.map_or_else(|outcome| outcome, |()| Outcome::Accept)
}

type Verdict = Result<(), Outcome>;

fn voluntary_exit(state: &BeaconState, signed: &SignedVoluntaryExit, config: &Config) -> Verdict {
    let exit = &signed.message;
    // [REJECT] The validator index is valid.
    let validator = state
        .validator(exit.validator_index)
        .map_err(|_| Outcome::Reject(RejectReason::UnknownValidator))?;
    let current_epoch = get_current_epoch(state);
    // [IGNORE] The validator has not already initiated its exit.
    if validator.exit_epoch != FAR_FUTURE_EPOCH {
        return Err(Outcome::Ignore(IgnoreReason::AlreadyExiting));
    }
    // [REJECT] The validator is active, and has been for long enough.
    if !is_active_validator(validator, current_epoch)
        || current_epoch
            < validator
                .activation_epoch
                .saturating_add(config.shard_committee_period)
    {
        return Err(Outcome::Reject(RejectReason::InvalidOperation));
    }
    // [New in Electra:EIP7251] [IGNORE] The validator has no pending partial
    // withdrawals (consensus-specs #5764): `process_voluntary_exit` would
    // refuse the exit, so it is not forwarded.
    let pending = get_pending_balance_to_withdraw(state, exit.validator_index)
        .map_err(|_| Outcome::Ignore(IgnoreReason::Internal))?;
    if pending != 0 {
        return Err(Outcome::Ignore(IgnoreReason::PendingPartialWithdrawals));
    }
    // [Modified in Deneb:EIP7044] [REJECT] The signature, under the capella
    // fork version so exits stay valid across forks.
    let domain = compute_domain(
        DOMAIN_VOLUNTARY_EXIT,
        config.capella_fork_version,
        state.genesis_validators_root(),
    );
    let signing_root = compute_signing_root(exit.hash_tree_root(), domain);
    let validator = bls::IndexedPubkey {
        index: exit.validator_index,
        pubkey: validator.pubkey,
    };
    if !bls::verify(&validator, signing_root, &signed.signature) {
        return Err(Outcome::Reject(RejectReason::BadSignature));
    }
    Ok(())
}

fn proposer_slashing(state: &BeaconState, slashing: &ProposerSlashing) -> Verdict {
    let proposer_index = slashing.signed_header_1.message.proposer_index;
    // [REJECT] The proposer index is valid.
    let proposer = state
        .validator(proposer_index)
        .map_err(|_| Outcome::Reject(RejectReason::UnknownValidator))?;
    // [REJECT] The proposer is slashable.
    if !is_slashable_validator(proposer, get_current_epoch(state)) {
        return Err(Outcome::Reject(RejectReason::InvalidOperation));
    }
    let proposer = bls::IndexedPubkey {
        index: proposer_index,
        pubkey: proposer.pubkey,
    };
    // [REJECT] Both signatures are valid.
    for signed_header in [&slashing.signed_header_1, &slashing.signed_header_2] {
        let header = &signed_header.message;
        let domain = get_domain(
            state,
            DOMAIN_BEACON_PROPOSER,
            Some(compute_epoch_at_slot(header.slot)),
        );
        let signing_root = compute_signing_root(header.hash_tree_root(), domain);
        if !bls::verify(&proposer, signing_root, &signed_header.signature) {
            return Err(Outcome::Reject(RejectReason::BadSignature));
        }
    }
    Ok(())
}

/// Whether either of `slashing`'s attestations targets an epoch of a fork
/// later than `fork`.
fn targets_a_later_fork(config: &Config, slashing: &AttesterSlashing, fork: ForkName) -> bool {
    [&slashing.attestation_1, &slashing.attestation_2]
        .iter()
        .any(|attestation| config.fork_at_epoch(attestation.data.target.epoch) > fork)
}

fn attester_slashing(state: &BeaconState, slashing: &AttesterSlashing, config: &Config) -> Verdict {
    // [IGNORE] Neither target is in a fork the head state has not reached,
    // as `cheap_checks` asks of the wall clock (stricter than
    // consensus-specs). The signatures are checked under this state's
    // `fork`, so in a new fork's empty first slots, with the clock past the
    // boundary and the head still on the previous fork, a slashing signed
    // under the old version for a new-fork target would pass, and an
    // honest one signed under the new version would be REJECTed.
    if targets_a_later_fork(config, slashing, state.fork_name()) {
        return Err(Outcome::Ignore(IgnoreReason::FutureFork));
    }
    // The rest differs in order from the specification, which interleaves
    // each attestation's checks with its signature check: every condition
    // from here on is a REJECT, so running the cheap ones first cannot
    // change a verdict, and a forged slashing is rejected before any pairing
    // work.
    let attestations = [&slashing.attestation_1, &slashing.attestation_2];
    let validator_count = state.validator_count() as u64;
    // [REJECT] Every index is a validator.
    if attestations.iter().any(|attestation| {
        attestation
            .attesting_indices
            .iter()
            .any(|index| *index >= validator_count)
    }) {
        return Err(Outcome::Reject(RejectReason::UnknownValidator));
    }
    // [REJECT] Each indexed attestation is non-empty, sorted and unique.
    if attestations.iter().any(|attestation| {
        let indices = &attestation.attesting_indices;
        indices.is_empty() || !indices.windows(2).all(|pair| pair[0] < pair[1])
    }) {
        return Err(Outcome::Reject(RejectReason::InvalidOperation));
    }
    // [REJECT] At least one overlapping validator is slashable.
    let current_epoch = get_current_epoch(state);
    let any_slashable = slashed_indices(slashing).into_iter().any(|index| {
        state
            .validator(index)
            .is_ok_and(|validator| is_slashable_validator(validator, current_epoch))
    });
    if !any_slashable {
        return Err(Outcome::Reject(RejectReason::InvalidOperation));
    }
    // [REJECT] Both aggregate signatures verify.
    if !attestations
        .iter()
        .all(|attestation| is_valid_indexed_attestation(state, attestation))
    {
        return Err(Outcome::Reject(RejectReason::InvalidOperation));
    }
    Ok(())
}

fn bls_to_execution_change(
    state: &BeaconState,
    signed: &SignedBLSToExecutionChange,
    config: &Config,
) -> Verdict {
    let change = &signed.message;
    // [REJECT] The validator index is valid.
    let validator = state
        .validator(change.validator_index)
        .map_err(|_| Outcome::Reject(RejectReason::UnknownValidator))?;
    let credentials = &validator.withdrawal_credentials.0;
    // [REJECT] The validator still has BLS withdrawal credentials, for the
    // change's pubkey.
    if credentials[0] != BLS_WITHDRAWAL_PREFIX
        || credentials[1..] != hash(&change.from_bls_pubkey.0).0[1..]
    {
        return Err(Outcome::Reject(RejectReason::InvalidOperation));
    }
    // [REJECT] The signature, under the genesis fork version.
    let domain = compute_domain(
        DOMAIN_BLS_TO_EXECUTION_CHANGE,
        config.genesis_fork_version,
        state.genesis_validators_root(),
    );
    let signing_root = compute_signing_root(change.hash_tree_root(), domain);
    if !bls::verify(&change.from_bls_pubkey, signing_root, &signed.signature) {
        return Err(Outcome::Reject(RejectReason::BadSignature));
    }
    Ok(())
}

/// Both halves in one call: what the fixture runner and the Beacon API's pool
/// POSTs run, the latter with a fresh seen set.
pub fn validate(
    seen: &SeenOperations,
    store: &Store,
    operation: &BeaconOperation,
    now_ms: u64,
) -> Outcome {
    if let Err(outcome) = cheap_checks(seen, store, operation, now_ms) {
        return outcome;
    }
    stateful_checks(store, operation)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ethlambda_storage::CacheKey;
    use ethlambda_types::beacon::containers::{capella, electra, shared};

    use super::*;
    use crate::beacon::constants::DOMAIN_BEACON_ATTESTER;
    use crate::beacon::containers::SignedBeaconBlock;
    use crate::beacon::gossip::test_support::{
        fulu_parent, slot_start_ms, store, store_with_config,
    };
    use crate::beacon::helpers::misc::compute_start_slot_at_epoch;
    use crate::beacon::helpers::test_state::{sign_for, with_signing_validators_at};
    use crate::beacon::primitives::{BlsSignature, Epoch, Root, Slot};

    fn exit_for(validator_index: ValidatorIndex) -> BeaconOperation {
        BeaconOperation::VoluntaryExit(shared::SignedVoluntaryExit {
            message: shared::VoluntaryExit {
                epoch: 0,
                validator_index,
            },
            signature: BlsSignature::default(),
        })
    }

    fn slashing_over(first: &[u64], second: &[u64]) -> BeaconOperation {
        let indexed = |indices: &[u64]| electra::IndexedAttestation {
            attesting_indices: indices.to_vec().try_into().unwrap(),
            data: Default::default(),
            signature: BlsSignature::default(),
        };
        BeaconOperation::AttesterSlashing(electra::AttesterSlashing {
            attestation_1: indexed(first),
            attestation_2: indexed(second),
        })
    }

    /// A store whose head is a block with `state` as its post-state.
    fn store_with_head(state: crate::beacon::containers::BeaconState) -> Store {
        with_head(store(0), state)
    }

    /// `store`, headed by a block with `state` as its post-state.
    fn with_head(mut store: Store, state: crate::beacon::containers::BeaconState) -> Store {
        store
            .insert_pending_block(
                Root::ZERO,
                SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
                    message: electra::BeaconBlock {
                        slot: 0,
                        proposer_index: 0,
                        parent_root: Root::ZERO,
                        state_root: Root::ZERO,
                        body: electra::BeaconBlockBody::empty(),
                    },
                    signature: Default::default(),
                }),
            )
            .expect("insert pending block");
        store.cache_state(CacheKey::BlockState(Root::ZERO), Arc::new(state));
        store
    }

    /// A slashing pool that failed to start is not remembered as failed: the
    /// next caller starts it, and a started pool is kept and shared.
    #[test]
    fn a_failed_slashing_pool_start_is_retried() {
        let slot = Mutex::new(None);
        let failed = pool_or_start(&slot, || Err::<rayon::ThreadPool, _>("no threads left"));
        assert!(failed.is_none());
        assert!(
            slot.lock().unwrap().is_none(),
            "a failed start is not remembered"
        );

        let started = pool_or_start(&slot, || {
            rayon::ThreadPoolBuilder::new().num_threads(1).build()
        })
        .expect("the next caller starts the pool");
        let again = pool_or_start(&slot, || Err::<rayon::ThreadPool, _>("not asked again"))
            .expect("a started pool is kept");
        assert!(Arc::ptr_eq(&started, &again));
    }

    /// An attester slashing's signature check runs on its own thread pool, so
    /// it finishes while every thread of rayon's global pool is held busy.
    ///
    /// The signers' registry keys are zero, which is not a curve point: a key
    /// that fails validation is never cached, so every one goes through
    /// `bls`'s parallel validation, on whichever rayon pool the check runs
    /// in. The signatures are a real point, since one that is not would be
    /// refused before any key is looked at. The verdict is a rejection either
    /// way; what is checked is that it comes back while the global pool is
    /// taken.
    #[test]
    fn an_attester_slashing_is_checked_while_rayons_global_pool_is_busy() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Condvar, Mutex, mpsc};
        use std::time::{Duration, Instant};

        const SIGNERS: u64 = 32;
        let mut state = crate::beacon::helpers::test_state::with_validators_at(
            ForkName::Fulu,
            SIGNERS as usize,
        );
        for index in 0..SIGNERS {
            state.validator_mut(index).expect("in the registry").pubkey =
                crate::beacon::primitives::BlsPubkey::default();
        }
        state.apply_pending_mutations();
        let store = store_with_head(state);
        let signers: Vec<u64> = (0..SIGNERS).collect();
        let mut slashing = slashing_over(&signers, &signers);
        if let BeaconOperation::AttesterSlashing(slashing) = &mut slashing {
            slashing.attestation_1.signature = sign_for(0, Root::ZERO);
            slashing.attestation_2.signature = sign_for(1, Root::ZERO);
        }

        struct OpenOnDrop(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for OpenOnDrop {
            fn drop(&mut self) {
                *self.0.0.lock().unwrap() = true;
                self.0.1.notify_all();
            }
        }
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let _open = OpenOnDrop(Arc::clone(&gate));
        let busy = Arc::new(AtomicUsize::new(0));
        let workers = rayon::current_num_threads();
        for _ in 0..workers {
            let (gate, busy) = (Arc::clone(&gate), Arc::clone(&busy));
            rayon::spawn(move || {
                busy.fetch_add(1, Ordering::SeqCst);
                let mut open = gate.0.lock().unwrap();
                while !*open {
                    open = gate.1.wait(open).unwrap();
                }
            });
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while busy.load(Ordering::SeqCst) < workers {
            assert!(
                Instant::now() < deadline,
                "rayon's global pool never filled"
            );
            std::thread::sleep(Duration::from_millis(1));
        }

        let (verdict_tx, verdict_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = verdict_tx.send(stateful_checks(&store, &slashing));
        });
        let verdict = verdict_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the slashing was checked while rayon's global pool was busy");
        assert_eq!(verdict, Outcome::Reject(RejectReason::InvalidOperation));
    }

    #[test]
    fn a_recorded_exit_is_ignored_on_resubmission() {
        let mut seen = SeenOperations::default();
        let store = store(0);
        let exit = exit_for(3);
        let now = slot_start_ms(&store, 0);
        assert_eq!(cheap_checks(&seen, &store, &exit, now), Ok(()));
        assert!(seen.record(&exit));
        assert_eq!(
            cheap_checks(&seen, &store, &exit, now),
            Err(Outcome::Ignore(IgnoreReason::AlreadySeen))
        );
        assert!(!seen.record(&exit));
        assert_eq!(cheap_checks(&seen, &store, &exit_for(4), now), Ok(()));
    }

    #[test]
    fn an_attester_slashing_is_ignored_only_when_every_overlap_index_was_seen() {
        let mut seen = SeenOperations::default();
        assert!(seen.record(&slashing_over(&[1, 2, 3], &[2, 3, 4])));
        // Overlap {2, 3}: both seen.
        assert!(!seen.is_new(&slashing_over(&[2, 3, 9], &[2, 3, 10])));
        // Overlap {3, 4}: 4 is new.
        assert!(seen.is_new(&slashing_over(&[3, 4], &[3, 4, 5])));
        // Indices only one side names are not slashed.
        assert!(!seen.is_new(&slashing_over(&[2, 3, 7], &[2, 3])));
        // The new indices are the unseen overlap, and none exactly when the
        // slashing is not new.
        assert_eq!(
            seen.new_indices(&slashing_over(&[3, 4], &[3, 4, 5])),
            vec![4]
        );
        assert!(
            seen.new_indices(&slashing_over(&[2, 3, 9], &[2, 3, 10]))
                .is_empty()
        );
        assert_eq!(seen.new_indices(&exit_for(3)), vec![3]);
        assert!(seen.record(&exit_for(3)));
        assert!(seen.new_indices(&exit_for(3)).is_empty());
    }

    #[test]
    fn a_bls_change_before_capella_is_ignored() {
        let seen = SeenOperations::default();
        let config = crate::beacon::config::Config::mainnet();
        let store = Store::init_beacon(
            Arc::new(ethlambda_storage::backend::InMemoryBackend::new()),
            crate::beacon::gossip::test_support::GENESIS_TIME,
            config.clone(),
            Root::ZERO,
            ethlambda_types::checkpoint::Checkpoint {
                root: Root::ZERO,
                slot: 0,
            },
            0,
        );
        let change = BeaconOperation::BlsToExecutionChange(capella::SignedBLSToExecutionChange {
            message: capella::BLSToExecutionChange {
                validator_index: 1,
                from_bls_pubkey: Default::default(),
                to_execution_address: Default::default(),
            },
            signature: BlsSignature::default(),
        });
        let before = slot_start_ms(&store, 0);
        assert_eq!(
            cheap_checks(&seen, &store, &change, before),
            Err(Outcome::Ignore(IgnoreReason::BeforeFork))
        );
        let at_capella = slot_start_ms(
            &store,
            config.capella_fork_epoch * crate::beacon::preset::slots_per_epoch(),
        );
        assert_eq!(cheap_checks(&seen, &store, &change, at_capella), Ok(()));
    }

    #[test]
    fn no_head_state_is_ignored() {
        let store = store(0);
        assert_eq!(
            stateful_checks(&store, &exit_for(0)),
            Outcome::Ignore(IgnoreReason::StateUnavailable)
        );
    }

    #[test]
    fn an_exit_for_an_unknown_validator_is_rejected() {
        let store = store_with_head(fulu_parent(0));
        assert_eq!(
            stateful_checks(&store, &exit_for(1_000)),
            Outcome::Reject(RejectReason::UnknownValidator)
        );
    }

    #[test]
    fn a_validly_signed_exit_is_accepted() {
        assert_eq!(signed_exit_verdict(fulu_parent(0)), Outcome::Accept);
    }

    #[test]
    fn a_validly_signed_exit_is_accepted_under_a_gloas_head() {
        let state =
            crate::beacon::helpers::test_state::with_signing_validators_at(ForkName::Gloas, 8);
        assert_eq!(signed_exit_verdict(state), Outcome::Accept);
    }

    /// The verdict on validator 2's exit, signed by its own key, under a head
    /// whose post-state is `state` moved past `SHARD_COMMITTEE_PERIOD`.
    fn signed_exit_verdict(mut state: crate::beacon::containers::BeaconState) -> Outcome {
        // Past `SHARD_COMMITTEE_PERIOD` epochs since activation.
        let config = crate::beacon::config::Config::mainnet();
        *state.slot_mut() =
            (config.shard_committee_period + 1) * crate::beacon::preset::slots_per_epoch();
        let message = shared::VoluntaryExit {
            epoch: 0,
            validator_index: 2,
        };
        let domain = crate::beacon::helpers::misc::compute_domain(
            crate::beacon::constants::DOMAIN_VOLUNTARY_EXIT,
            config.capella_fork_version,
            state.genesis_validators_root(),
        );
        let signing_root =
            crate::beacon::helpers::misc::compute_signing_root(message.hash_tree_root(), domain);
        state.apply_pending_mutations();
        let store = store_with_head(state);
        let exit = BeaconOperation::VoluntaryExit(shared::SignedVoluntaryExit {
            message,
            signature: sign_for(2, signing_root),
        });
        stateful_checks(&store, &exit)
    }

    /// The epoch gloas activates at under [`fulu_then_gloas`].
    const GLOAS_EPOCH: Epoch = 2;

    /// Fulu from genesis, gloas from [`GLOAS_EPOCH`].
    fn fulu_then_gloas() -> Config {
        Config::mainnet()
            .with_fork_epoch(ForkName::Fulu, 0)
            .with_fork_epoch(ForkName::Gloas, GLOAS_EPOCH)
    }

    /// Validator 0's unsigned vote from `source` to `target`, for the block
    /// `block` names.
    fn vote(source: Epoch, target: Epoch, block: u8) -> electra::IndexedAttestation {
        electra::IndexedAttestation {
            attesting_indices: vec![0].try_into().unwrap(),
            data: shared::AttestationData {
                slot: compute_start_slot_at_epoch(target),
                beacon_block_root: Root::repeat_byte(block),
                source: shared::Checkpoint {
                    epoch: source,
                    root: Root::ZERO,
                },
                target: shared::Checkpoint {
                    epoch: target,
                    root: Root::ZERO,
                },
                ..Default::default()
            },
            signature: BlsSignature::default(),
        }
    }

    fn slashing_of(
        attestation_1: electra::IndexedAttestation,
        attestation_2: electra::IndexedAttestation,
    ) -> BeaconOperation {
        BeaconOperation::AttesterSlashing(electra::AttesterSlashing {
            attestation_1,
            attestation_2,
        })
    }

    /// Validator 0's double vote at `epoch`, signed under the domain `state`
    /// gives that epoch, as `is_valid_indexed_attestation` checks it.
    fn signed_double_vote(state: &BeaconState, epoch: Epoch) -> BeaconOperation {
        let domain = get_domain(state, DOMAIN_BEACON_ATTESTER, Some(epoch));
        let signed = |block: u8| {
            let mut attestation = vote(epoch - 1, epoch, block);
            let signing_root = compute_signing_root(attestation.data.hash_tree_root(), domain);
            attestation.signature = sign_for(0, signing_root);
            attestation
        };
        slashing_of(signed(1), signed(2))
    }

    /// A `fork` head state at `slot` with real validator keys, its `fork`
    /// field what `config` schedules for `fork`.
    fn head_state(config: &Config, fork: ForkName, slot: Slot) -> BeaconState {
        let mut state = with_signing_validators_at(fork, 8);
        *state.slot_mut() = slot;
        *state.fork_mut() = shared::Fork {
            previous_version: config.fork_version(fork.previous().expect("not phase0")),
            current_version: config.fork_version(fork),
            epoch: config.fork_epoch(fork),
        };
        state.apply_pending_mutations();
        state
    }

    /// A target in a fork the wall clock has not reached is ignored, read
    /// from either attestation, up to the fork's first slot with no clock
    /// disparity allowance.
    #[test]
    fn an_attester_slashing_targeting_a_fork_the_clock_has_not_reached_is_ignored() {
        let seen = SeenOperations::default();
        let store = store_with_config(0, fulu_then_gloas());
        let gloas_start = slot_start_ms(&store, compute_start_slot_at_epoch(GLOAS_EPOCH));
        // A surround vote whose first target is gloas's first epoch, and the
        // same pair the other way round, which leaves only the second target
        // there. `is_slashable_attestation_data` is ordered, as in
        // consensus-specs: `attestation_1` must be the surrounding vote, so
        // the mirrored pair is not slashable, and no slashable pair has only
        // its second target in the later fork. The fork check reads both
        // targets anyway, before the slashability rule.
        let first_in_gloas = slashing_of(vote(0, GLOAS_EPOCH, 1), vote(1, GLOAS_EPOCH - 1, 1));
        let second_in_gloas = slashing_of(vote(1, GLOAS_EPOCH - 1, 1), vote(0, GLOAS_EPOCH, 1));
        for slashing in [&first_in_gloas, &second_in_gloas] {
            for now in [slot_start_ms(&store, 0), gloas_start - 1] {
                assert_eq!(
                    cheap_checks(&seen, &store, slashing, now),
                    Err(Outcome::Ignore(IgnoreReason::FutureFork))
                );
            }
        }
        // From the fork's first slot the remaining rules decide: the surround
        // vote passes, its mirror is not slashable.
        assert_eq!(
            cheap_checks(&seen, &store, &first_in_gloas, gloas_start),
            Ok(())
        );
        assert_eq!(
            cheap_checks(&seen, &store, &second_in_gloas, gloas_start),
            Err(Outcome::Reject(RejectReason::InvalidOperation))
        );
    }

    /// In a new fork's empty first slots the clock is past the boundary and
    /// the head state is not: a new-fork target is ignored against that
    /// head, whether it is signed under the previous fork's version (which
    /// the head state would verify) or honestly under the new one (which it
    /// would reject). Once the head is in the new fork, the honest one is
    /// accepted and the one signed under the previous fork's version is
    /// rejected.
    #[test]
    fn an_attester_slashing_targeting_a_fork_the_head_has_not_reached_is_ignored() {
        let config = fulu_then_gloas();
        let gloas_start_slot = compute_start_slot_at_epoch(GLOAS_EPOCH);
        let fulu_head = head_state(&config, ForkName::Fulu, gloas_start_slot - 1);
        let gloas_head = head_state(&config, ForkName::Gloas, gloas_start_slot);
        let fulu_signed = signed_double_vote(&fulu_head, GLOAS_EPOCH);
        let gloas_signed = signed_double_vote(&gloas_head, GLOAS_EPOCH);
        let seen = SeenOperations::default();

        let under_fulu = with_head(store_with_config(0, config.clone()), fulu_head);
        let now = slot_start_ms(&under_fulu, gloas_start_slot);
        for slashing in [&fulu_signed, &gloas_signed] {
            assert_eq!(
                validate(&seen, &under_fulu, slashing, now),
                Outcome::Ignore(IgnoreReason::FutureFork)
            );
        }

        let under_gloas = with_head(store_with_config(0, config), gloas_head);
        assert_eq!(
            validate(&seen, &under_gloas, &fulu_signed, now),
            Outcome::Reject(RejectReason::InvalidOperation)
        );
        assert_eq!(
            validate(&seen, &under_gloas, &gloas_signed, now),
            Outcome::Accept
        );
    }
}
