//! Gossip validation for `voluntary_exit`, `proposer_slashing`,
//! `attester_slashing` and `bls_to_execution_change`.
//!
//! The rules are the specification's `validate_voluntary_exit_gossip`
//! (`phase0/p2p-interface.md`, modified in `deneb/p2p-interface.md` to pin the
//! signature domain to the capella fork version), `validate_proposer_slashing_gossip`,
//! `validate_attester_slashing_gossip` (phase0; electra changes only the
//! `AttesterSlashing` type, and fulu ignores every one from
//! `ATTESTER_SLASHINGS_DISABLED_EPOCH` on, EIP-8560) and
//! `validate_bls_to_execution_change_gossip` (`capella/p2p-interface.md`), as
//! of consensus-specs v1.7.3, which is what the conformance vectors are
//! generated from. Electra modifies the exit
//! rule (consensus-specs #5764): an exit for a validator with pending partial
//! withdrawals is ignored. They apply under an electra, fulu, gloas or heze
//! head.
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
//!
//! The head can be behind the wall clock (a node catching up, or the first
//! slots of an epoch being empty), and then two of the specification's rules
//! would charge an honest peer for it. [`WallClock`] holds both departures: a
//! validator the head state does not know, or not as active for long enough,
//! is IGNOREd rather than REJECTed, and a slashing's domain is the one the
//! head state would give once it reached the clock's epoch.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use ethlambda_types::beacon::containers::capella::SignedBLSToExecutionChange;
use ethlambda_types::beacon::containers::electra::AttesterSlashing;
use ethlambda_types::beacon::containers::shared::{
    ProposerSlashing, SignedVoluntaryExit, Validator,
};
use ethlambda_types::beacon::operation::BeaconOperation;

use super::{IgnoreReason, Outcome, RejectReason, is_future_epoch, slot_with_disparity};
use crate::beacon::ForkName;
use crate::beacon::bls;
use crate::beacon::config::Config;
use crate::beacon::constants::{
    BLS_WITHDRAWAL_PREFIX, DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_PROPOSER,
    DOMAIN_BLS_TO_EXECUTION_CHANGE, DOMAIN_VOLUNTARY_EXIT, FAR_FUTURE_EPOCH,
};
use crate::beacon::containers::BeaconState;
use crate::beacon::fork_choice::Store;
use crate::beacon::hash::hash;
use crate::beacon::helpers::accessors::{get_current_epoch, get_domain, get_domain_from_schedule};
use crate::beacon::helpers::attestation::attesters_signature_set;
use crate::beacon::helpers::electra::get_pending_balance_to_withdraw;
use crate::beacon::helpers::misc::{compute_domain, compute_epoch_at_slot, compute_signing_root};
use crate::beacon::helpers::predicates::{
    is_active_validator, is_slashable_attestation_data, is_slashable_validator,
};
use crate::beacon::primitives::{Domain, DomainType, Epoch, HashTreeRoot as _, ValidatorIndex};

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

/// Whether EIP-8560 applies to an attester slashing that arrives on its own
/// (gossip or the Beacon API) at `now_ms`: enforcement is on and
/// `ATTESTER_SLASHINGS_DISABLED_EPOCH` has come ([`Store::eip_8560_applies`]).
///
/// The clock is read as `validate_attester_slashing_gossip` reads it (fulu
/// `p2p-interface.md`), through `not is_future_epoch(store,
/// ATTESTER_SLASHINGS_DISABLED_EPOCH, current_time_ms)`: with the gossip clock disparity allowance, so the rule
/// starts that much before the epoch's first slot. On a chain that disables them
/// from genesis that slot is genesis itself, and before it nothing is disabled.
///
/// The one reading of the clock for this rule: the topic's gossip checks
/// ([`cheap_checks`]), the p2p actor (ahead of decompressing a message on the
/// `attester_slashing` topic) and the Beacon API's pool submission all ask
/// it, so the three cannot disagree about when the rule starts.
pub fn attester_slashings_disabled(store: &Store, now_ms: u64) -> bool {
    slot_with_disparity(&store.config(), now_ms)
        .is_some_and(|slot| store.eip_8560_applies(compute_epoch_at_slot(slot)))
}

/// Everything the specification checks before it reads the head state: the
/// seen records, the clock and the message's own shape. Inline in the p2p
/// actor.
///
/// For an attester slashing, EIP-8560's `[IGNORE]` comes before every other
/// rule ([`attester_slashings_disabled`]). The p2p actor already asks it
/// before decoding; it is asked here again for every other caller (the
/// Beacon API, the spec vectors).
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
            // [IGNORE] (EIP-8560) EIP-8560 does not apply at the wall clock's
            // epoch: it is before `ATTESTER_SLASHINGS_DISABLED_EPOCH`, or enforcement is off.
            // First, ahead of every other rule of the topic.
            if attester_slashings_disabled(store, now_ms) {
                return Err(Outcome::Ignore(IgnoreReason::AttesterSlashingsDisabled));
            }
            // [IGNORE] At least one overlapping index is unseen.
            if !seen.is_new(operation) {
                return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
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
/// (never advanced). Runs on a blocking thread. `now_ms` tells how far behind
/// the clock that state is (see [`WallClock`]).
///
/// `Ignore(StateUnavailable)` when there is no head state, or when it is
/// older than electra. That is a deliberate deviation: this build serves the
/// operations of electra onward, where the specification would validate older
/// forks' shapes too.
///
/// Gloas changes none of these four rules, and neither does heze. Gloas's
/// attester slashing (heze's too) has electra's
/// fields (only the merkle root differs), so the gossip layer hands it over in
/// electra's shape (see [`BeaconOperation`]), and gloas's
/// `is_valid_indexed_attestation` bounds the indices by
/// `MAX_VALIDATORS_PER_SLOT` exactly as electra's container does.
pub fn stateful_checks(store: &Store, operation: &BeaconOperation, now_ms: u64) -> Outcome {
    let Some((_slot, head_root)) = store.beacon_head() else {
        return Outcome::Ignore(IgnoreReason::StateUnavailable);
    };
    let Ok(Some(state)) = store.get_state(&head_root) else {
        return Outcome::Ignore(IgnoreReason::StateUnavailable);
    };
    if !matches!(
        state.fork_name(),
        ForkName::Electra | ForkName::Fulu | ForkName::Gloas | ForkName::Heze
    ) {
        return Outcome::Ignore(IgnoreReason::StateUnavailable);
    }
    let config = store.config();
    let clock = WallClock::at(&config, now_ms);
    let verdict = match operation {
        BeaconOperation::VoluntaryExit(op) => voluntary_exit(&state, op, &config, clock),
        BeaconOperation::ProposerSlashing(op) => proposer_slashing(&state, op, &config, clock),
        BeaconOperation::AttesterSlashing(op) => {
            on_attester_slashing_pool(|| attester_slashing(&state, op, &config, clock))
        }
        BeaconOperation::BlsToExecutionChange(op) => {
            bls_to_execution_change(&state, op, &config, clock)
        }
    };
    verdict.map_or_else(|outcome| outcome, |()| Outcome::Accept)
}

type Verdict = Result<(), Outcome>;

/// The wall clock's epoch, with the gossip clock disparity allowance, which
/// the head state may not have reached. Epoch 0 before genesis, which no state
/// is behind.
#[derive(Clone, Copy)]
struct WallClock {
    epoch: Epoch,
}

impl WallClock {
    fn at(config: &Config, now_ms: u64) -> Self {
        Self {
            epoch: slot_with_disparity(config, now_ms).map_or(0, compute_epoch_at_slot),
        }
    }

    /// The verdict on a rule `state` breaks only by not having come far enough:
    /// a validator deposited or activated since is unknown, or too recently
    /// active, to it. The specification's REJECT, for `reason`, once `state` is
    /// at the clock's epoch. Before that, an IGNORE: the sender may be right,
    /// and gossipsub's penalty for invalid messages grows with their square.
    fn unless_behind(self, state: &BeaconState, reason: RejectReason) -> Outcome {
        if get_current_epoch(state) < self.epoch {
            return Outcome::Ignore(IgnoreReason::StateUnavailable);
        }
        Outcome::Reject(reason)
    }

    /// `get_domain(state, domain_type, epoch)`, with `state.fork` as it will
    /// read once `state` reaches the clock's epoch.
    ///
    /// Past a fork's first slot the head is still in the fork before it until a
    /// block of the new one is imported, and its own `fork` names the old
    /// version for every epoch since. A message's epoch past the clock's gets
    /// the clock's version, as `get_domain` gives the state's current one: a
    /// slashable header may name any slot, and its signature is not bound to a
    /// fork still to come.
    fn domain(
        self,
        config: &Config,
        state: &BeaconState,
        domain_type: DomainType,
        epoch: Epoch,
    ) -> Domain {
        let reached = epoch.min(self.epoch);
        if reached > get_current_epoch(state) {
            get_domain_from_schedule(config, state, domain_type, reached)
        } else {
            get_domain(state, domain_type, Some(epoch))
        }
    }
}

fn voluntary_exit(
    state: &BeaconState,
    signed: &SignedVoluntaryExit,
    config: &Config,
    clock: WallClock,
) -> Verdict {
    let exit = &signed.message;
    // [REJECT] The validator index is valid.
    let validator = state
        .validator(exit.validator_index)
        .map_err(|_| clock.unless_behind(state, RejectReason::UnknownValidator))?;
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
        // Its exit has not begun, so only the epoch can be what is missing.
        return Err(clock.unless_behind(state, RejectReason::InvalidOperation));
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

fn proposer_slashing(
    state: &BeaconState,
    slashing: &ProposerSlashing,
    config: &Config,
    clock: WallClock,
) -> Verdict {
    let proposer_index = slashing.signed_header_1.message.proposer_index;
    // [REJECT] The proposer index is valid.
    let proposer = state
        .validator(proposer_index)
        .map_err(|_| clock.unless_behind(state, RejectReason::UnknownValidator))?;
    // [REJECT] The proposer is slashable.
    if !is_slashable_validator(proposer, get_current_epoch(state)) {
        return Err(if not_yet_active(proposer, state) {
            clock.unless_behind(state, RejectReason::InvalidOperation)
        } else {
            Outcome::Reject(RejectReason::InvalidOperation)
        });
    }
    let proposer = bls::IndexedPubkey {
        index: proposer_index,
        pubkey: proposer.pubkey,
    };
    // [REJECT] Both signatures are valid.
    for signed_header in [&slashing.signed_header_1, &slashing.signed_header_2] {
        let header = &signed_header.message;
        let epoch = compute_epoch_at_slot(header.slot);
        let domain = clock.domain(config, state, DOMAIN_BEACON_PROPOSER, epoch);
        let signing_root = compute_signing_root(header.hash_tree_root(), domain);
        if !bls::verify(&proposer, signing_root, &signed_header.signature) {
            return Err(Outcome::Reject(RejectReason::BadSignature));
        }
    }
    Ok(())
}

/// Whether `validator` is one `state` has not come far enough to find active,
/// rather than one it knows to be slashed or gone.
fn not_yet_active(validator: &Validator, state: &BeaconState) -> bool {
    !validator.slashed && get_current_epoch(state) < validator.activation_epoch
}

fn attester_slashing(
    state: &BeaconState,
    slashing: &AttesterSlashing,
    config: &Config,
    clock: WallClock,
) -> Verdict {
    // The order differs from the specification's, which interleaves each
    // attestation's checks with its signature check: every condition here is a
    // REJECT (or, on a state behind the clock, an IGNORE that holds whatever
    // the signatures say), so running the cheap ones first cannot turn an
    // ACCEPT, and a forged slashing is refused before any pairing work.
    let attestations = [&slashing.attestation_1, &slashing.attestation_2];
    let validator_count = state.validator_count() as u64;
    // [REJECT] Every index is a validator.
    if attestations.iter().any(|attestation| {
        attestation
            .attesting_indices
            .iter()
            .any(|index| *index >= validator_count)
    }) {
        return Err(clock.unless_behind(state, RejectReason::UnknownValidator));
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
    let overlap = slashed_indices(slashing);
    let any = |holds: &dyn Fn(&Validator) -> bool| {
        overlap
            .iter()
            .any(|index| state.validator(*index).is_ok_and(holds))
    };
    if !any(&|validator| is_slashable_validator(validator, current_epoch)) {
        return Err(if any(&|validator| not_yet_active(validator, state)) {
            clock.unless_behind(state, RejectReason::InvalidOperation)
        } else {
            Outcome::Reject(RejectReason::InvalidOperation)
        });
    }
    // [REJECT] Both aggregate signatures verify: `is_valid_indexed_attestation`,
    // under the clock's domain.
    if !attestations.iter().all(|attestation| {
        let data = &attestation.data;
        let domain = clock.domain(config, state, DOMAIN_BEACON_ATTESTER, data.target.epoch);
        attesters_signature_set(
            state,
            &attestation.attesting_indices,
            data,
            &attestation.signature,
            Some(domain),
        )
        .is_some_and(|set| set.verify())
    }) {
        return Err(Outcome::Reject(RejectReason::InvalidOperation));
    }
    Ok(())
}

fn bls_to_execution_change(
    state: &BeaconState,
    signed: &SignedBLSToExecutionChange,
    config: &Config,
    clock: WallClock,
) -> Verdict {
    let change = &signed.message;
    // [REJECT] The validator index is valid.
    let validator = state
        .validator(change.validator_index)
        .map_err(|_| clock.unless_behind(state, RejectReason::UnknownValidator))?;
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
    stateful_checks(store, operation, now_ms)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ethlambda_storage::CacheKey;
    use ethlambda_types::beacon::containers::{capella, electra, shared};

    use super::*;
    use crate::beacon::constants::MAXIMUM_GOSSIP_CLOCK_DISPARITY as DISPARITY;
    use crate::beacon::containers::SignedBeaconBlock;
    use crate::beacon::gossip::test_support::{fulu_parent, slot_start_ms, store};
    use crate::beacon::helpers::test_state::sign_for;
    use crate::beacon::primitives::{BlsSignature, Root};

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
        store_with_head_on(store(0), state)
    }

    /// [`store_with_head`], over a store of the caller's own.
    fn store_with_head_on(
        mut store: Store,
        state: crate::beacon::containers::BeaconState,
    ) -> Store {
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
        let now = slot_start_ms(&store, 0);
        std::thread::spawn(move || {
            let _ = verdict_tx.send(stateful_checks(&store, &slashing, now));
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

    /// A store fulu from genesis, with attester slashings disabled from epoch
    /// 2 and gloas only later, so a clock reading can be put on either side of
    /// `ATTESTER_SLASHINGS_DISABLED_EPOCH`.
    fn disabled_at_epoch_2() -> Store {
        crate::beacon::gossip::test_support::store_with_config(
            0,
            crate::beacon::config::Config::mainnet()
                .with_fork_epoch(ForkName::Fulu, 0)
                .with_fork_epoch(ForkName::Gloas, 4)
                .with_attester_slashings_disabled_epoch(2),
        )
    }

    /// From `ATTESTER_SLASHINGS_DISABLED_EPOCH`, EIP-8560 ignores an attester slashing ahead
    /// of every other rule of the topic: one whose every validator was seen
    /// slashed, which `AlreadySeen` would answer, and one whose data is no
    /// double or surround vote, which `InvalidOperation` would reject.
    #[test]
    fn eip_8560_ignores_an_attester_slashing_before_every_other_rule() {
        let store = disabled_at_epoch_2();
        assert!(store.enforce_eip_8560(), "on by default");
        let at_epoch_2 = slot_start_ms(&store, 2 * crate::beacon::preset::slots_per_epoch());
        let disabled = Err(Outcome::Ignore(IgnoreReason::AttesterSlashingsDisabled));

        let mut seen = SeenOperations::default();
        let seen_slashing = slashing_over(&[1, 2], &[1, 2]);
        assert!(seen.record(&seen_slashing));
        assert_eq!(
            cheap_checks(&seen, &store, &seen_slashing, at_epoch_2),
            disabled
        );

        // Identical (default) data: not slashable.
        let not_slashable = slashing_over(&[3], &[3]);
        let fresh = SeenOperations::default();
        assert_eq!(
            cheap_checks(&fresh, &store, &not_slashable, at_epoch_2),
            disabled
        );
        assert!(attester_slashings_disabled(&store, at_epoch_2));
        assert_eq!(
            IgnoreReason::AttesterSlashingsDisabled.label(),
            "attester_slashings_disabled"
        );

        // Every other operation is unchanged.
        assert_eq!(
            cheap_checks(&fresh, &store, &exit_for(3), at_epoch_2),
            Ok(())
        );
    }

    /// Before `ATTESTER_SLASHINGS_DISABLED_EPOCH` the topic's own rules answer, as ever, up to
    /// the last millisecond the gossip clock disparity allowance leaves out.
    #[test]
    fn eip_8560_leaves_an_attester_slashing_before_the_fork_to_its_rules() {
        let store = disabled_at_epoch_2();
        let epoch_2_start = slot_start_ms(&store, 2 * crate::beacon::preset::slots_per_epoch());
        let before = epoch_2_start - DISPARITY - 1;
        assert!(!attester_slashings_disabled(&store, before));

        let mut seen = SeenOperations::default();
        let seen_slashing = slashing_over(&[1, 2], &[1, 2]);
        assert!(seen.record(&seen_slashing));
        assert_eq!(
            cheap_checks(&seen, &store, &seen_slashing, before),
            Err(Outcome::Ignore(IgnoreReason::AlreadySeen))
        );
        assert_eq!(
            cheap_checks(
                &SeenOperations::default(),
                &store,
                &slashing_over(&[3], &[3]),
                before
            ),
            Err(Outcome::Reject(RejectReason::InvalidOperation))
        );
    }

    /// The rule starts at the first clock reading the gossip clock disparity
    /// allowance places in `ATTESTER_SLASHINGS_DISABLED_EPOCH`, as `is_future_epoch` does.
    #[test]
    fn eip_8560_starts_a_clock_disparity_before_the_fork() {
        let mut store = disabled_at_epoch_2();
        let epoch_2_start = slot_start_ms(&store, 2 * crate::beacon::preset::slots_per_epoch());
        for (now_ms, disabled) in [
            (epoch_2_start - DISPARITY - 1, false),
            (epoch_2_start - DISPARITY, true),
            (epoch_2_start - 1, true),
            (epoch_2_start, true),
            (u64::MAX, true),
        ] {
            assert_eq!(
                attester_slashings_disabled(&store, now_ms),
                disabled,
                "{now_ms}"
            );
            assert_eq!(
                attester_slashings_disabled(&store, now_ms),
                !is_future_epoch(&store.config(), 2, now_ms),
                "{now_ms}"
            );
        }

        store.set_enforce_eip_8560(false);
        for now_ms in [epoch_2_start - DISPARITY, epoch_2_start, u64::MAX] {
            assert!(!attester_slashings_disabled(&store, now_ms), "{now_ms}");
        }
    }

    /// On a chain that disables them from genesis every epoch is still in the
    /// future until the allowance reaches genesis, so the rule does not apply
    /// before that.
    #[test]
    fn eip_8560_does_not_apply_before_genesis() {
        let mut store = crate::beacon::gossip::test_support::store_with_config(
            0,
            crate::beacon::config::Config::mainnet()
                .with_fork_epoch(ForkName::Fulu, 0)
                .with_fork_epoch(ForkName::Gloas, 0)
                .with_attester_slashings_disabled_epoch(0),
        );
        let genesis = slot_start_ms(&store, 0);
        assert!(!attester_slashings_disabled(&store, 0));
        assert!(!attester_slashings_disabled(
            &store,
            genesis - DISPARITY - 1
        ));
        assert!(attester_slashings_disabled(&store, genesis - DISPARITY));
        assert!(attester_slashings_disabled(&store, genesis));

        store.set_enforce_eip_8560(false);
        assert!(!attester_slashings_disabled(&store, genesis));
    }

    /// With enforcement off, the topic's own rules answer at
    /// `ATTESTER_SLASHINGS_DISABLED_EPOCH` too.
    #[test]
    fn eip_8560_disabled_leaves_an_attester_slashing_to_its_rules() {
        let mut store = disabled_at_epoch_2();
        store.set_enforce_eip_8560(false);
        let at_epoch_2 = slot_start_ms(&store, 2 * crate::beacon::preset::slots_per_epoch());
        assert!(!attester_slashings_disabled(&store, at_epoch_2));
        assert_eq!(
            cheap_checks(
                &SeenOperations::default(),
                &store,
                &slashing_over(&[3], &[3]),
                at_epoch_2
            ),
            Err(Outcome::Reject(RejectReason::InvalidOperation))
        );
    }

    /// Heze keeps the rule: a slashing under a schedule past heze is ignored
    /// like one at gloas.
    #[test]
    fn eip_8560_still_applies_at_heze() {
        let store = crate::beacon::gossip::test_support::store_with_config(
            0,
            crate::beacon::config::Config::mainnet()
                .with_fork_epoch(ForkName::Fulu, 0)
                .with_fork_epoch(ForkName::Gloas, 1)
                .with_fork_epoch(ForkName::Heze, 2)
                .with_attester_slashings_disabled_epoch(1),
        );
        let at_heze = slot_start_ms(&store, 2 * crate::beacon::preset::slots_per_epoch());
        assert_eq!(
            cheap_checks(
                &SeenOperations::default(),
                &store,
                &slashing_over(&[3], &[3]),
                at_heze
            ),
            Err(Outcome::Ignore(IgnoreReason::AttesterSlashingsDisabled))
        );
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
            stateful_checks(&store, &exit_for(0), slot_start_ms(&store, 0)),
            Outcome::Ignore(IgnoreReason::StateUnavailable)
        );
    }

    #[test]
    fn an_exit_for_an_unknown_validator_is_rejected() {
        let state = fulu_parent(0);
        let at_head = state.slot();
        let store = store_with_head(state);
        assert_eq!(
            stateful_checks(&store, &exit_for(1_000), slot_start_ms(&store, at_head)),
            Outcome::Reject(RejectReason::UnknownValidator)
        );
    }

    /// Electra from genesis and fulu from epoch 2, under a head still in
    /// electra's last epoch, with `edit` applied to its post-state.
    fn electra_head_before_fulu(
        edit: impl FnOnce(&mut crate::beacon::containers::BeaconState),
    ) -> Store {
        let config = Config::mainnet()
            .with_fork_epoch(ForkName::Electra, 0)
            .with_fork_epoch(ForkName::Fulu, 2);
        let mut state =
            crate::beacon::helpers::test_state::with_signing_validators_at(ForkName::Electra, 8);
        *state.fork_mut() = shared::Fork {
            previous_version: config.deneb_fork_version,
            current_version: config.electra_fork_version,
            epoch: 0,
        };
        assert_eq!(get_current_epoch(&state), 1);
        edit(&mut state);
        state.apply_pending_mutations();
        store_with_head_on(
            crate::beacon::gossip::test_support::store_with_config(0, config),
            state,
        )
    }

    /// The first slot of `epoch`, and the clock at its start.
    fn epoch_start(store: &Store, epoch: Epoch) -> (u64, u64) {
        let slot = epoch * crate::beacon::preset::slots_per_epoch();
        (slot, slot_start_ms(store, slot))
    }

    /// Validator `proposer`'s two headers for `slot`, signed under `version`.
    fn double_proposal(proposer: ValidatorIndex, slot: u64, version: [u8; 4]) -> BeaconOperation {
        let signed = |body_root: u8| {
            let message = shared::BeaconBlockHeader {
                slot,
                proposer_index: proposer,
                body_root: Root::repeat_byte(body_root),
                ..Default::default()
            };
            let domain = compute_domain(DOMAIN_BEACON_PROPOSER, version, Root::ZERO);
            let signing_root = compute_signing_root(message.hash_tree_root(), domain);
            shared::SignedBeaconBlockHeader {
                message,
                signature: sign_for(proposer as usize, signing_root),
            }
        };
        BeaconOperation::ProposerSlashing(shared::ProposerSlashing {
            signed_header_1: signed(1),
            signed_header_2: signed(2),
        })
    }

    /// Validator `attester`'s two votes for the target `epoch`, signed under
    /// `version`.
    fn double_vote(attester: ValidatorIndex, epoch: Epoch, version: [u8; 4]) -> BeaconOperation {
        let signed = |target_root: u8| {
            let data = shared::AttestationData {
                target: shared::Checkpoint {
                    epoch,
                    root: Root::repeat_byte(target_root),
                },
                ..Default::default()
            };
            let domain = compute_domain(DOMAIN_BEACON_ATTESTER, version, Root::ZERO);
            let signing_root = compute_signing_root(data.hash_tree_root(), domain);
            electra::IndexedAttestation {
                attesting_indices: vec![attester].try_into().unwrap(),
                data,
                signature: sign_for(attester as usize, signing_root),
            }
        };
        BeaconOperation::AttesterSlashing(electra::AttesterSlashing {
            attestation_1: signed(1),
            attestation_2: signed(2),
        })
    }

    /// Fulu has begun and none of its blocks is imported, so the head state
    /// still names electra's version as current. A slashing over fulu's first
    /// slots is signed under fulu's, and so is what a block packs once the
    /// head crosses: accepted. The same one signed under electra's is not.
    #[test]
    fn a_slashing_is_judged_under_the_new_fork_before_the_head_reaches_it() {
        let store = electra_head_before_fulu(|_| {});
        let config = store.config();
        let (slot, now) = epoch_start(&store, 2);
        let (fulu, electra) = (config.fulu_fork_version, config.electra_fork_version);
        assert_ne!(fulu, electra);
        let verdict = |operation| stateful_checks(&store, &operation, now);

        assert_eq!(verdict(double_proposal(3, slot, fulu)), Outcome::Accept);
        assert_eq!(
            verdict(double_proposal(3, slot, electra)),
            Outcome::Reject(RejectReason::BadSignature)
        );
        assert_eq!(verdict(double_vote(3, 2, fulu)), Outcome::Accept);
        assert_eq!(
            verdict(double_vote(3, 2, electra)),
            Outcome::Reject(RejectReason::InvalidOperation)
        );
        // The head's own epoch is electra's either way.
        let (at_head, _) = epoch_start(&store, 1);
        assert_eq!(
            verdict(double_proposal(3, at_head, electra)),
            Outcome::Accept
        );
        assert_eq!(verdict(double_vote(3, 1, electra)), Outcome::Accept);
    }

    /// A slashable header or vote may name any slot, one of a fork still to
    /// come included, and `get_domain` gives those the state's current version.
    /// The schedule's would refuse, and charge a peer for, a slashing every
    /// other client takes.
    #[test]
    fn a_slashing_over_a_fork_still_to_come_is_judged_under_the_current_one() {
        let store = electra_head_before_fulu(|_| {});
        let config = store.config();
        let (at_fulu, _) = epoch_start(&store, 2);
        let (_, now) = epoch_start(&store, 1);
        let (fulu, electra) = (config.fulu_fork_version, config.electra_fork_version);
        let verdict = |operation| stateful_checks(&store, &operation, now);

        assert_eq!(
            verdict(double_proposal(3, at_fulu, electra)),
            Outcome::Accept
        );
        assert_eq!(verdict(double_vote(3, 2, electra)), Outcome::Accept);
        assert_eq!(
            verdict(double_proposal(3, at_fulu, fulu)),
            Outcome::Reject(RejectReason::BadSignature)
        );
        assert_eq!(
            verdict(double_vote(3, 2, fulu)),
            Outcome::Reject(RejectReason::InvalidOperation)
        );
    }

    /// What a head behind the clock cannot answer for is not held against the
    /// sender: a validator deposited or activated since is unknown to it, or
    /// not active yet, or not for long enough. Each is the specification's
    /// REJECT once the head is at the clock's epoch.
    #[test]
    fn a_validator_newer_than_a_lagging_head_is_ignored_and_rejected_at_the_head() {
        const NEW: ValidatorIndex = 5;
        const UNKNOWN: ValidatorIndex = 1_000;
        let store = electra_head_before_fulu(|state| {
            state
                .validator_mut(NEW)
                .expect("in the registry")
                .activation_epoch = 2;
        });
        let (head_slot, at_head) = epoch_start(&store, 1);
        let (_, ahead) = epoch_start(&store, 2);
        let version = [0; 4];
        let change = BeaconOperation::BlsToExecutionChange(capella::SignedBLSToExecutionChange {
            message: capella::BLSToExecutionChange {
                validator_index: UNKNOWN,
                from_bls_pubkey: Default::default(),
                to_execution_address: Default::default(),
            },
            signature: BlsSignature::default(),
        });

        for (case, operation, reason) in [
            (
                "exit, unknown",
                exit_for(UNKNOWN),
                RejectReason::UnknownValidator,
            ),
            (
                "exit, not active yet",
                exit_for(NEW),
                RejectReason::InvalidOperation,
            ),
            (
                "exit, active for too short",
                exit_for(0),
                RejectReason::InvalidOperation,
            ),
            (
                "proposer slashing, unknown",
                double_proposal(UNKNOWN, head_slot, version),
                RejectReason::UnknownValidator,
            ),
            (
                "proposer slashing, not active yet",
                double_proposal(NEW, head_slot, version),
                RejectReason::InvalidOperation,
            ),
            (
                "attester slashing, unknown",
                double_vote(UNKNOWN, 1, version),
                RejectReason::UnknownValidator,
            ),
            (
                "attester slashing, not active yet",
                double_vote(NEW, 1, version),
                RejectReason::InvalidOperation,
            ),
            (
                "credential change, unknown",
                change,
                RejectReason::UnknownValidator,
            ),
        ] {
            assert_eq!(
                stateful_checks(&store, &operation, ahead),
                Outcome::Ignore(IgnoreReason::StateUnavailable),
                "{case}: the head is an epoch behind"
            );
            // The last reading of the clock, disparity allowance included,
            // that is still in the head's epoch.
            for now in [at_head, ahead - DISPARITY - 1] {
                assert_eq!(
                    stateful_checks(&store, &operation, now),
                    Outcome::Reject(reason),
                    "{case}: the head is at the clock's epoch"
                );
            }
        }
    }

    /// A lagging head still rejects what no later state could accept: a
    /// validator already slashed, a signature by another key, and credentials
    /// the change's key does not match.
    #[test]
    fn a_lagging_head_still_rejects_what_no_later_state_accepts() {
        let store = electra_head_before_fulu(|state| {
            state.validator_mut(4).expect("in the registry").slashed = true;
        });
        let electra = store.config().electra_fork_version;
        let (head_slot, _) = epoch_start(&store, 1);
        let (_, ahead) = epoch_start(&store, 2);
        let verdict = |operation| stateful_checks(&store, &operation, ahead);

        for slashed in [
            double_proposal(4, head_slot, electra),
            double_vote(4, 1, electra),
        ] {
            assert_eq!(
                verdict(slashed),
                Outcome::Reject(RejectReason::InvalidOperation)
            );
        }
        let mut forged = double_proposal(3, head_slot, electra);
        if let BeaconOperation::ProposerSlashing(slashing) = &mut forged {
            slashing.signed_header_2.signature = slashing.signed_header_1.signature;
        }
        assert_eq!(verdict(forged), Outcome::Reject(RejectReason::BadSignature));
        let change = BeaconOperation::BlsToExecutionChange(capella::SignedBLSToExecutionChange {
            message: capella::BLSToExecutionChange {
                validator_index: 3,
                from_bls_pubkey: Default::default(),
                to_execution_address: Default::default(),
            },
            signature: BlsSignature::default(),
        });
        assert_eq!(
            verdict(change),
            Outcome::Reject(RejectReason::InvalidOperation)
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

    #[test]
    fn a_validly_signed_exit_is_accepted_under_a_heze_head() {
        let state =
            crate::beacon::helpers::test_state::with_signing_validators_at(ForkName::Heze, 8);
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
        let at_head = state.slot();
        let store = store_with_head(state);
        let now = slot_start_ms(&store, at_head);
        let exit = BeaconOperation::VoluntaryExit(shared::SignedVoluntaryExit {
            message,
            signature: sign_for(2, signing_root),
        });
        stateful_checks(&store, &exit, now)
    }
}
