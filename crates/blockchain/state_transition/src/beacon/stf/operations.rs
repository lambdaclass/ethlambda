//! Block operations: the five lists a proposer packs into a block body.
//!
//! Each list is processed independently and in a fixed order (proposer
//! slashings, then attester slashings, then attestations, then deposits, then
//! voluntary exits), which is why [`process_operations`] is nothing more than
//! five loops. What makes this section worth its own module is that three of
//! the five operations end in a slashing, one has a two-phase signature domain
//! rule unlike anything else in the state transition, and the deposit path
//! silently tolerates the one kind of invalidity (a bad signature) that every
//! other operation treats as fatal to the whole block. Getting each of those
//! exactly right is the point; the loops around them are incidental.

use std::collections::HashSet;

use crate::beacon::bls::{self, IndexedPubkey, SignatureSet};
use crate::beacon::config::Config;
use crate::beacon::constants::{self, FAR_FUTURE_EPOCH};
use crate::beacon::containers::BeaconState;
use crate::beacon::containers::phase0;
use crate::beacon::containers::shared::{
    Deposit, DepositMessage, ProposerSlashing, SignedVoluntaryExit, Validator,
};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::fork::ForkName;
use crate::beacon::helpers::accessors::{
    ActiveBalanceCache, CommitteeCache, CommitteeCacheExt, get_beacon_proposer_index,
    get_current_epoch, get_domain, get_previous_epoch,
};
use crate::beacon::helpers::attestation::{
    get_indexed_attestation, indexed_attestation_signature_set,
};
use crate::beacon::helpers::misc::{
    compute_deposit_domain, compute_epoch_at_slot, compute_signing_root, is_valid_merkle_branch,
};
use crate::beacon::helpers::mutators::{
    increase_balance, initiate_validator_exit, slash_validator,
};
use crate::beacon::helpers::predicates::{
    is_active_validator, is_slashable_attestation_data, is_slashable_validator,
};
use crate::beacon::helpers::target_balances::TargetBalanceDelta;
use crate::beacon::lean_state_unreachable;
use crate::beacon::preset;
use crate::beacon::primitives::{Gwei, HashTreeRoot as _, ValidatorIndex};
use crate::beacon::rewards::RewardCollector;
use crate::beacon::stf::signatures::SignatureBatch;
use crate::metrics::{StfPhase, timed, try_for_each_timed};

/// Runs every operation in a block, in the specification's order.
///
/// Takes each operation list as a slice rather than a whole body, which is
/// what lets this one function serve every fork through capella even though
/// their body types are all distinct: nothing here needs to know what else a
/// fork's body carries alongside these five lists. Capella's body adds a sixth
/// list (BLS-to-execution changes), and electra reshapes the attestation types
/// this signature assumes, so both get their own `process_operations` once that
/// work lands, rather than this one growing parameters to cover them.
///
/// The deposit count check comes first and covers every deposit at once rather
/// than any one operation: a block must include exactly as many deposits as are
/// outstanding, up to the per-block cap, so a proposer cannot fall behind the
/// deposit contract by including too few, nor claim more than exist.
///
/// Eight parameters, one past clippy's default limit, for the same reason
/// capella's and deneb's own `process_operations` carry the identical
/// allowance: this mirrors the specification's `process_operations(state,
/// body)` unpacked into the lists it reads, which is the point rather than an
/// accident (see [`crate::beacon::stf`]'s module documentation), and the
/// committee cache is threaded rather than rebuilt here because its lifetime
/// is the caller's to decide (see
/// [`crate::beacon::helpers::accessors::CommitteeCache`]).
#[allow(clippy::too_many_arguments)]
pub fn process_operations(
    state: &mut BeaconState,
    proposer_slashings: &[ProposerSlashing],
    attester_slashings: &[phase0::AttesterSlashing],
    attestations: &[phase0::Attestation],
    deposits: &[Deposit],
    voluntary_exits: &[SignedVoluntaryExit],
    config: &Config,
    committees: &CommitteeCache,
    active_balances: &ActiveBalanceCache,
    target_delta: Option<&TargetBalanceDelta>,
    signatures: &mut SignatureBatch,
    rewards: &mut impl RewardCollector,
) -> Result<()> {
    // Checked before anything below can mutate `state`, and unconditionally
    // rather than only when `attestations` is non-empty: a refused fork must
    // not be able to slip an all-empty attestation list past this check and
    // have its proposer- and attester-slashings run anyway.
    //
    // Deneb never reaches here: it has its own `process_operations`
    // (`deneb.rs`), which calls its own `process_attestation` for this loop
    // instead of this shared one. Electra and fulu each have their own
    // `process_operations` too (`electra.rs` and `fulu.rs` respectively), and
    // gloas will need one of its own as well (its bodies carry progressive
    // attestations and slashings, plus the payload-attestation and
    // builder-registry operations this signature has no parameters for), so
    // all four are refused rather than guessed at.
    let altair_attestations = match state.fork_name() {
        ForkName::Phase0 => false,
        ForkName::Altair | ForkName::Bellatrix | ForkName::Capella => true,
        fork @ (ForkName::Deneb
        | ForkName::Electra
        | ForkName::Fulu
        | ForkName::Gloas
        | ForkName::Heze
        | ForkName::Pq) => {
            return Err(Error::UnsupportedForFork {
                function: "process_operations",
                fork,
            });
        }
        ForkName::Lean => lean_state_unreachable("process_operations"),
    };

    // `eth1_deposit_index` only ever advances by one per processed deposit,
    // and `deposit_count` only ever grows, so in a correctly-derived state the
    // index never exceeds the count. Nothing here re-derives that invariant,
    // so a malformed pre-state (or a future bug) must not be allowed to wrap
    // this into a huge outstanding count that no block could ever satisfy.
    let outstanding = state
        .eth1_data()?
        .deposit_count
        .checked_sub(state.eth1_deposit_index()?)
        .ok_or(Error::ArithmeticOverflow(
            "eth1_data.deposit_count - eth1_deposit_index",
        ))?;
    verify(
        deposits.len() as u64 == outstanding.min(preset::MAX_DEPOSITS as u64),
        "len(body.deposits) == min(MAX_DEPOSITS, eth1_data.deposit_count - eth1_deposit_index)",
    )?;

    try_for_each_timed(
        StfPhase::ProposerSlashings,
        proposer_slashings,
        |slashing| {
            rewards.proposer_slashing(process_proposer_slashing(
                state,
                slashing,
                config,
                active_balances,
                signatures,
            )?)
        },
    )?;
    try_for_each_timed(
        StfPhase::AttesterSlashings,
        attester_slashings,
        |slashing| {
            rewards.attester_slashing(process_attester_slashing(
                state,
                slashing,
                config,
                active_balances,
                signatures,
            )?)
        },
    )?;
    // The proposer every attestation below pays (phase0: records), resolved
    // once for the list where the specification's `process_attestation` reads
    // `get_beacon_proposer_index(state)` each time. Before fulu that lookup
    // scans the whole registry for the active set, and a block carries up to
    // `MAX_ATTESTATIONS` attestations, so one lookup each was most of the
    // time a mainnet deneb block took to process.
    //
    // The loop cannot change the answer. The proposer is drawn from the slot,
    // an earlier epoch's RANDAO mix, and each validator's activation epoch,
    // exit epoch and effective balance; an attestation writes participation
    // flags (phase0: a pending attestation) and the proposer's balance, none
    // of which is among them.
    //
    // An empty list asks nothing, as it did when the lookup was per
    // attestation, and observes nothing. A non-empty one is timed as one
    // `attestations` observation that includes the lookup, which is work the
    // step did when the lookup was per attestation.
    if !attestations.is_empty() {
        timed(StfPhase::Attestations, || -> Result<()> {
            let proposer_index = get_beacon_proposer_index(state)?;
            for attestation in attestations {
                // Phase0 defers an attestation's reward to the epoch boundary,
                // so it needs its own version of this step; altair scores one
                // the moment it is processed instead, and nothing about that
                // changed through capella, so every later fork this signature
                // serves shares altair's version rather than getting one of
                // its own. This is the same coexisting-by-fork pattern
                // `crate::beacon::helpers::altair` and
                // `crate::beacon::stf::epoch::rewards` already use for the two
                // `get_base_reward` implementations: neither is renamed, and
                // the call site picks between them by fully-qualified path.
                if altair_attestations {
                    let reward = crate::beacon::stf::altair::process_attestation(
                        state,
                        attestation,
                        proposer_index,
                        committees,
                        active_balances,
                        target_delta,
                        signatures,
                    )?;
                    rewards.attestation(reward)?;
                } else {
                    process_attestation(
                        state,
                        attestation,
                        proposer_index,
                        config,
                        committees,
                        signatures,
                    )?;
                }
            }
            Ok(())
        })?;
    }
    try_for_each_timed(StfPhase::Deposits, deposits, |deposit| {
        process_deposit(state, deposit, config)
    })?;
    try_for_each_timed(StfPhase::VoluntaryExits, voluntary_exits, |exit| {
        process_voluntary_exit(state, exit, config, signatures)
    })?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Proposer slashings
// ---------------------------------------------------------------------------

/// Checks a proposer slashing's evidence without slashing anyone: the two
/// headers agree on slot and proposer, differ from each other, name a
/// still-slashable proposer, and both signatures check out. The signatures go
/// through `signatures` and are verified, with every set still pending, before
/// this returns, since the caller slashes on the strength of them (see
/// [`SignatureBatch::verify_pending`]).
///
/// Returns the slashed proposer's index. Every fork runs this function since
/// consensus-specs #5719 (v1.7.0-beta.4) moved gloas's own modification,
/// clearing the slashed proposer's `BuilderPendingPayment`s, into
/// `slash_validator`.
///
/// The two headers must actually differ: a proposer can be asked to co-sign
/// the same header twice (by different requesters, or the same one twice),
/// and that is not evidence of anything. Only a genuine equivocation, two
/// distinct headers for the one slot, is slashable.
fn verify_proposer_slashing(
    state: &BeaconState,
    proposer_slashing: &ProposerSlashing,
    signatures: &mut SignatureBatch,
) -> Result<ValidatorIndex> {
    let header_1 = &proposer_slashing.signed_header_1.message;
    let header_2 = &proposer_slashing.signed_header_2.message;

    verify(
        header_1.slot == header_2.slot,
        "header_1.slot == header_2.slot",
    )?;
    verify(
        header_1.proposer_index == header_2.proposer_index,
        "header_1.proposer_index == header_2.proposer_index",
    )?;
    verify(header_1 != header_2, "header_1 != header_2")?;

    let proposer_index = header_1.proposer_index;
    let current_epoch = get_current_epoch(state);
    let proposer = state.validator(proposer_index)?;
    verify(
        is_slashable_validator(proposer, current_epoch),
        "is_slashable_validator(proposer, get_current_epoch(state))",
    )?;
    // Copied out rather than re-borrowed per iteration below: both signatures
    // are checked against the same proposer, and holding the borrow across
    // the loop would conflict with `get_domain`'s borrow of `state`.
    let pubkey = IndexedPubkey {
        index: proposer_index,
        pubkey: proposer.pubkey,
    };

    for signed_header in [
        &proposer_slashing.signed_header_1,
        &proposer_slashing.signed_header_2,
    ] {
        let epoch = compute_epoch_at_slot(signed_header.message.slot);
        let domain = get_domain(state, constants::DOMAIN_BEACON_PROPOSER, Some(epoch));
        let signing_root = compute_signing_root(signed_header.message.hash_tree_root(), domain);
        signatures.push(
            SignatureSet::single(&pubkey, signing_root, &signed_header.signature),
            "bls.Verify(proposer.pubkey, signing_root, signed_header.signature)",
        )?;
    }
    signatures.verify_pending()?;

    Ok(proposer_index)
}

// spec-ref: phase0/beacon-chain.md#process_proposer_slashing
/// Slashes a proposer caught signing two different headers for the same
/// slot. See [`verify_proposer_slashing`] for the shared prologue this
/// delegates to.
///
/// Returns what the block's proposer was credited for it.
pub fn process_proposer_slashing(
    state: &mut BeaconState,
    proposer_slashing: &ProposerSlashing,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    signatures: &mut SignatureBatch,
) -> Result<Gwei> {
    let proposer_index = verify_proposer_slashing(state, proposer_slashing, signatures)?;
    slash_validator(state, proposer_index, None, config, Some(active_balances))
}

// ---------------------------------------------------------------------------
// Attester slashings
// ---------------------------------------------------------------------------

/// Slashes every slashable validator in the overlap of two attesting index
/// sets, given each attestation's own already-verified indices.
///
/// The shared tail of `process_attester_slashing`, unchanged across every
/// fork that has its own copy (phase0's below, electra's and gloas's own):
/// what differs between them is only the prologue above this, validating an
/// indexed attestation against that fork's own container type
/// (`is_valid_indexed_attestation`). Once both are valid, this walk needs
/// nothing fork-specific, only the two already-sorted, already-deduplicated
/// index slices.
///
/// The two indexed attestations must each be independently valid (sorted,
/// unique, unslashed-signature-correct) before their overlap means anything:
/// evidence built from a forged or malformed attestation proves nothing. It
/// is not enough for the overlap to be non-empty either. If every validator
/// in it has already been slashed (and so is past
/// [`is_slashable_validator`]'s reach) or has already withdrawn, the
/// operation has no effect and including it would let a block waste space
/// (or, worse, let a proposer replay old evidence) for free.
///
/// `attesting_indices_1` walked in order while filtering by membership in
/// `attesting_indices_2`'s set yields the intersection already sorted,
/// matching the specification's `sorted(indices)` without a separate sort:
/// `is_valid_indexed_attestation` already required both to be sorted and
/// unique before either reaches here.
///
/// Returns what the block's proposer was credited, summed over the validators
/// this call slashed: one an earlier operation already slashed is no longer
/// slashable, so it is neither slashed nor paid for again.
pub(crate) fn slash_attesting_index_intersection(
    state: &mut BeaconState,
    attesting_indices_1: &[ValidatorIndex],
    attesting_indices_2: &[ValidatorIndex],
    config: &Config,
    active_balances: &ActiveBalanceCache,
) -> Result<Gwei> {
    let current_epoch = get_current_epoch(state);
    let indices_2: HashSet<ValidatorIndex> = attesting_indices_2.iter().copied().collect();

    let mut slashed_any = false;
    let mut proposer_reward: Gwei = 0;
    for &index in attesting_indices_1 {
        if !indices_2.contains(&index) {
            continue;
        }
        if is_slashable_validator(state.validator(index)?, current_epoch) {
            let reward = slash_validator(state, index, None, config, Some(active_balances))?;
            proposer_reward = proposer_reward
                .checked_add(reward)
                .ok_or(Error::ArithmeticOverflow("attester slashing rewards"))?;
            slashed_any = true;
        }
    }
    verify(
        slashed_any,
        "at least one validator in the intersection of the two attesting index sets was slashed",
    )?;
    Ok(proposer_reward)
}

// spec-ref: phase0/beacon-chain.md#process_attester_slashing
/// Slashes every slashable validator in the overlap of two conflicting
/// attestations' attesting sets. See [`slash_attesting_index_intersection`]
/// for the shared walk this delegates to once both indexed attestations
/// check out against phase0's own container type, and for what it returns.
pub fn process_attester_slashing(
    state: &mut BeaconState,
    attester_slashing: &phase0::AttesterSlashing,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    signatures: &mut SignatureBatch,
) -> Result<Gwei> {
    let attestation_1 = &attester_slashing.attestation_1;
    let attestation_2 = &attester_slashing.attestation_2;

    verify(
        is_slashable_attestation_data(&attestation_1.data, &attestation_2.data),
        "is_slashable_attestation_data(attestation_1.data, attestation_2.data)",
    )?;
    signatures.push(
        indexed_attestation_signature_set(state, attestation_1),
        "is_valid_indexed_attestation(state, attestation_1)",
    )?;
    signatures.push(
        indexed_attestation_signature_set(state, attestation_2),
        "is_valid_indexed_attestation(state, attestation_2)",
    )?;
    // Before anyone is slashed on the strength of them.
    signatures.verify_pending()?;

    slash_attesting_index_intersection(
        state,
        &attestation_1.attesting_indices,
        &attestation_2.attesting_indices,
        config,
        active_balances,
    )
}

// ---------------------------------------------------------------------------
// Attestations
// ---------------------------------------------------------------------------

/// Records an attestation for later reward accounting, and checks its
/// signature.
///
/// Phase0 cannot score an attestation on arrival, so this only validates its
/// shape (target epoch, inclusion window, committee) and its claimed source
/// checkpoint, then defers the actual reward to the epoch boundary by
/// appending a [`phase0::PendingAttestation`] to whichever of the state's two
/// attestation lists matches the target epoch. The specification checks the
/// signature last, after that append, so a block with a well-formed but
/// unsigned attestation still leaves the append in place before the whole
/// block is rejected; callers that need the pre-state intact must clone it
/// first (see [`crate::beacon::stf`]'s module documentation).
///
/// `proposer_index` is `get_beacon_proposer_index(state)`, which the
/// specification reads here to record who included the attestation. The
/// caller supplies it so a block resolves it once for all its attestations
/// rather than once each; see the attestation loop in [`process_operations`].
///
/// Takes `config` only for symmetry with the other operation processors
/// [`process_operations`] dispatches to uniformly; nothing this function
/// calls needs a runtime configuration value.
pub fn process_attestation(
    state: &mut BeaconState,
    attestation: &phase0::Attestation,
    proposer_index: ValidatorIndex,
    _config: &Config,
    committees: &CommitteeCache,
    signatures: &mut SignatureBatch,
) -> Result<()> {
    let data = attestation.data;
    let current_epoch = get_current_epoch(state);
    let previous_epoch = get_previous_epoch(state);

    verify(
        data.target.epoch == previous_epoch || data.target.epoch == current_epoch,
        "data.target.epoch in (get_previous_epoch(state), get_current_epoch(state))",
    )?;
    verify(
        data.target.epoch == compute_epoch_at_slot(data.slot),
        "data.target.epoch == compute_epoch_at_slot(data.slot)",
    )?;

    // Both bounds are driven directly by `data.slot`, which comes straight off
    // the wire, so a hostile value close to `u64::MAX` must not be allowed to
    // wrap either bound into something that vacuously accepts the attestation.
    let min_slot = data
        .slot
        .checked_add(preset::MIN_ATTESTATION_INCLUSION_DELAY)
        .ok_or(Error::ArithmeticOverflow(
            "data.slot + MIN_ATTESTATION_INCLUSION_DELAY",
        ))?;
    let max_slot = data
        .slot
        .checked_add(preset::slots_per_epoch())
        .ok_or(Error::ArithmeticOverflow("data.slot + SLOTS_PER_EPOCH"))?;
    verify(
        min_slot <= state.slot() && state.slot() <= max_slot,
        "data.slot + MIN_ATTESTATION_INCLUSION_DELAY <= state.slot <= data.slot + SLOTS_PER_EPOCH",
    )?;
    // The committee count read off the shared shuffling rather than through
    // `get_committee_count_per_slot`, which would scan the whole registry per
    // attestation for the same value.
    let epoch_committees = committees.committees(state, data.target.epoch);
    verify(
        data.index < epoch_committees.committees_per_slot(),
        "data.index < get_committee_count_per_slot(state, data.target.epoch)",
    )?;

    let committee_len = epoch_committees.committee(data.slot, data.index)?.len();
    verify(
        attestation.aggregation_bits.len() == committee_len,
        "len(attestation.aggregation_bits) == len(committee)",
    )?;

    // Safe: `min_slot <= state.slot()` above and `min_slot >= data.slot`
    // (the inclusion delay is non-negative), so `data.slot <= state.slot()`.
    let pending_attestation = phase0::PendingAttestation {
        data,
        aggregation_bits: attestation.aggregation_bits.clone(),
        inclusion_delay: state.slot() - data.slot,
        proposer_index,
    };

    if data.target.epoch == current_epoch {
        verify(
            data.source == state.current_justified_checkpoint(),
            "data.source == state.current_justified_checkpoint",
        )?;
        super::phase0_state(state, "process_attestation")?
            .current_epoch_attestations
            .push(pending_attestation)?;
    } else {
        verify(
            data.source == state.previous_justified_checkpoint(),
            "data.source == state.previous_justified_checkpoint",
        )?;
        super::phase0_state(state, "process_attestation")?
            .previous_epoch_attestations
            .push(pending_attestation)?;
    }

    let indexed_attestation = get_indexed_attestation(state, attestation, committees)?;
    signatures.push(
        indexed_attestation_signature_set(state, &indexed_attestation),
        "is_valid_indexed_attestation(state, get_indexed_attestation(state, attestation))",
    )?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Deposits
// ---------------------------------------------------------------------------

/// Builds the registry entry a new deposit creates.
///
/// The effective balance rounds the deposit amount down to a multiple of
/// `EFFECTIVE_BALANCE_INCREMENT` before capping it. Subtracting the remainder
/// can never underflow: a modulus is always at most the value it divides.
pub fn get_validator_from_deposit(
    pubkey: crate::beacon::primitives::BlsPubkey,
    withdrawal_credentials: crate::beacon::primitives::Bytes32,
    amount: Gwei,
) -> Validator {
    let effective_balance =
        (amount - amount % preset::EFFECTIVE_BALANCE_INCREMENT).min(preset::MAX_EFFECTIVE_BALANCE);

    Validator {
        pubkey,
        withdrawal_credentials,
        effective_balance,
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    }
}

/// Appends a brand-new validator and its starting balance.
///
/// Every per-validator list is positionally parallel and must be grown
/// together; nothing about this operation should ever be run for a `pubkey`
/// already in the registry (see [`apply_deposit`], the only caller).
///
/// From altair on there are five such lists, not two. Altair adds
/// `previous_epoch_participation`, `current_epoch_participation`, and
/// `inactivity_scores`, each indexed by validator, and its specification grows
/// all three here alongside `validators` and `balances`. Missing them does not
/// fail loudly: every later read is bounds-checked, so the state simply carries
/// lists one entry short of the registry and produces a `hash_tree_root` that
/// disagrees with every other client. That is exactly how it showed up here,
/// as seven altair `deposit` cases failing on a post-state root with no other
/// symptom.
///
/// Electra replaces this function outright, since a deposit there is queued
/// rather than credited, so `crate::beacon::stf::electra` has its own
/// (`electra::add_validator_to_registry`); this one serves phase0 through
/// deneb (deneb reaches it through this module's own [`process_deposit`],
/// which every fork through deneb calls, even the fork that no longer calls
/// [`process_operations`] for the rest of a block's operations). Electra and
/// fulu are refused rather than folded into the altair branch: pushing the
/// three altair-onward lists the way altair through deneb do would be the
/// wrong answer for either even setting reachability aside, since electra
/// queues a deposit instead of crediting it through this function at all.
pub fn add_validator_to_registry(
    state: &mut BeaconState,
    pubkey: crate::beacon::primitives::BlsPubkey,
    withdrawal_credentials: crate::beacon::primitives::Bytes32,
    amount: Gwei,
) -> Result<()> {
    // Checked before either list is touched, so a refused fork leaves the
    // state exactly as it found it rather than half-applying a mutation the
    // caller's `?` then discards.
    let grows_altair_lists = match state.fork_name() {
        ForkName::Phase0 => false,
        ForkName::Altair | ForkName::Bellatrix | ForkName::Capella | ForkName::Deneb => true,
        // Gloas queues deposits the way electra does (see the pending-deposit
        // queue in `containers::gloas`), and its three altair-onward lists
        // are progressive rather than `SszList` (see `BeaconState::altair_validator_lists`'s
        // own documentation), so it is refused for both reasons rather than
        // folded into either branch above.
        // A PQ registry entry also needs a VRF root (EIP-8530), which this
        // signature has no parameter for.
        fork @ (ForkName::Electra
        | ForkName::Fulu
        | ForkName::Gloas
        | ForkName::Heze
        | ForkName::Pq) => {
            return Err(Error::UnsupportedForFork {
                function: "add_validator_to_registry",
                fork,
            });
        }
        ForkName::Lean => lean_state_unreachable("add_validator_to_registry"),
    };

    state.push_validator(
        get_validator_from_deposit(pubkey, withdrawal_credentials, amount),
        amount,
    )?;

    if grows_altair_lists {
        let (previous, current, scores) = state.altair_validator_lists_mut()?;
        previous.push(0)?;
        current.push(0)?;
        scores.push(0)?;
    }
    Ok(())
}

/// Credits a deposit: to a new validator if the public key is unseen, or as a
/// balance top-up if it already has an entry.
///
/// The signature check here is the one place in the whole state transition
/// that does not use [`get_domain`]: a deposit is signed by a depositor who
/// has no way to know which fork, or even which chain, will eventually accept
/// it, so it cannot commit to a genesis validators root or a fork version the
/// way every other signed message does. [`compute_deposit_domain`] instead
/// mixes in only the network's genesis fork version with an all-zero
/// validators root, giving every deposit across every fork of one network the
/// same signing domain.
///
/// A signature that fails this check is not an error: the deposit is simply
/// not credited to a new validator; see [`process_deposit`], the only caller,
/// for why that is safe.
pub fn apply_deposit(
    state: &mut BeaconState,
    pubkey: crate::beacon::primitives::BlsPubkey,
    withdrawal_credentials: crate::beacon::primitives::Bytes32,
    amount: Gwei,
    signature: crate::beacon::primitives::BlsSignature,
    config: &Config,
) -> Result<()> {
    let existing_index = state
        .iter_validators()
        .position(|validator| validator.pubkey == pubkey);

    match existing_index {
        None => {
            let deposit_message = DepositMessage {
                pubkey,
                withdrawal_credentials,
                amount,
            };
            let domain = compute_deposit_domain(config.genesis_fork_version);
            let signing_root = compute_signing_root(deposit_message.hash_tree_root(), domain);
            if bls::verify(&pubkey, signing_root, &signature) {
                add_validator_to_registry(state, pubkey, withdrawal_credentials, amount)?;
            }
        }
        Some(index) => {
            increase_balance(state, index as ValidatorIndex, amount)?;
        }
    }

    Ok(())
}

// spec-ref: phase0/beacon-chain.md#process_deposit
/// Verifies a deposit's merkle proof, then applies it.
///
/// The index advances before the deposit is applied, and advances
/// unconditionally, whether or not the signature inside turns out to be
/// valid. Deposits are processed strictly in the order the deposit contract
/// received them, so the index is really "how many deposits have been
/// consumed", not "how many produced a validator"; conflating the two would
/// let one depositor's bad signature desynchronize every subsequent deposit's
/// expected merkle position from the contract's own tree.
pub fn process_deposit(state: &mut BeaconState, deposit: &Deposit, config: &Config) -> Result<()> {
    verify(
        is_valid_merkle_branch(
            deposit.data.hash_tree_root(),
            &deposit.proof,
            (constants::DEPOSIT_CONTRACT_TREE_DEPTH + 1) as u64,
            state.eth1_deposit_index()?,
            state.eth1_data()?.deposit_root,
        ),
        "is_valid_merkle_branch(hash_tree_root(deposit.data), deposit.proof, DEPOSIT_CONTRACT_TREE_DEPTH + 1, state.eth1_deposit_index, state.eth1_data.deposit_root)",
    )?;

    *state.eth1_deposit_index_mut()? += 1;

    apply_deposit(
        state,
        deposit.data.pubkey,
        deposit.data.withdrawal_credentials,
        deposit.data.amount,
        deposit.data.signature,
        config,
    )
}

// ---------------------------------------------------------------------------
// Voluntary exits
// ---------------------------------------------------------------------------

/// Starts a validator's voluntary exit.
///
/// Four conditions gate it, each guarding against a different way an exit
/// could be abused: the validator must still be active (an exited or
/// unactivated validator has nothing left to exit from), not already
/// exiting (so this cannot be replayed to push the exit queue further out),
/// past its own requested epoch (an exit cannot be redeemed early), and past
/// `SHARD_COMMITTEE_PERIOD` since activation (so a validator cannot buy a
/// committee assignment and immediately leave before it can be held to
/// account for anything done in it).
pub fn process_voluntary_exit(
    state: &mut BeaconState,
    signed_voluntary_exit: &SignedVoluntaryExit,
    config: &Config,
    signatures: &mut SignatureBatch,
) -> Result<()> {
    let voluntary_exit = signed_voluntary_exit.message;
    let current_epoch = get_current_epoch(state);
    let validator = state.validator(voluntary_exit.validator_index)?;

    verify(
        is_active_validator(validator, current_epoch),
        "is_active_validator(validator, get_current_epoch(state))",
    )?;
    verify(
        validator.exit_epoch == FAR_FUTURE_EPOCH,
        "validator.exit_epoch == FAR_FUTURE_EPOCH",
    )?;
    verify(
        current_epoch >= voluntary_exit.epoch,
        "get_current_epoch(state) >= voluntary_exit.epoch",
    )?;
    // `validator.activation_epoch` is settled, previously-validated state
    // (assigned by registry updates from the chain's own current epoch), not
    // a value an attacker supplies directly the way `data.slot` is above, but
    // checked anyway since the cost of doing so is free.
    let eligible_epoch = validator
        .activation_epoch
        .checked_add(config.shard_committee_period)
        .ok_or(Error::ArithmeticOverflow(
            "validator.activation_epoch + SHARD_COMMITTEE_PERIOD",
        ))?;
    verify(
        current_epoch >= eligible_epoch,
        "get_current_epoch(state) >= validator.activation_epoch + SHARD_COMMITTEE_PERIOD",
    )?;

    let domain = get_domain(
        state,
        constants::DOMAIN_VOLUNTARY_EXIT,
        Some(voluntary_exit.epoch),
    );
    let signing_root = compute_signing_root(voluntary_exit.hash_tree_root(), domain);
    signatures.push(
        SignatureSet::single(
            &IndexedPubkey {
                index: voluntary_exit.validator_index,
                pubkey: validator.pubkey,
            },
            signing_root,
            &signed_voluntary_exit.signature,
        ),
        "bls.Verify(validator.pubkey, signing_root, signed_voluntary_exit.signature)",
    )?;
    // Before the exit is initiated on the strength of it.
    signatures.verify_pending()?;

    initiate_validator_exit(state, voluntary_exit.validator_index, config)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use blst::min_pk::SecretKey;

    use super::*;
    use crate::beacon::containers::phase0::{AttesterSlashing, IndexedAttestation};
    use crate::beacon::containers::shared::{
        AttestationData, BeaconBlockHeader, Checkpoint, SignedBeaconBlockHeader,
    };
    use crate::beacon::primitives::{BlsPubkey, BlsSignature, Root};
    use crate::beacon::stf::signatures::checked;

    #[test]
    fn identical_proposer_slashing_headers_are_rejected() {
        let mut state = crate::beacon::helpers::test_state::with_validators(4);
        let config = Config::mainnet();

        let header = BeaconBlockHeader {
            slot: state.slot(),
            proposer_index: 0,
            ..Default::default()
        };
        let signed_header = SignedBeaconBlockHeader {
            message: header,
            signature: BlsSignature::default(),
        };
        // Two identical headers carry no evidence of equivocation: the spec
        // requires them to differ before anything else about the slashing
        // (proposer identity, signatures) is even inspected.
        let slashing = ProposerSlashing {
            signed_header_1: signed_header.clone(),
            signed_header_2: signed_header,
        };

        assert!(
            checked(|s| {
                process_proposer_slashing(
                    &mut state,
                    &slashing,
                    &config,
                    &ActiveBalanceCache::default(),
                    s,
                )
            })
            .is_err()
        );
    }

    #[test]
    fn an_attester_slashing_that_slashes_nobody_is_rejected() {
        let mut state = crate::beacon::helpers::test_state::with_validators(4);
        let config = Config::mainnet();

        // A real key pair rather than a placeholder: `is_valid_indexed_attestation`
        // genuinely checks the aggregate signature, and only a valid one lets this
        // test reach (and so actually exercise) the "at least one validator
        // slashed" check rather than failing earlier for an unrelated reason.
        let secret_key = SecretKey::key_gen(&[7u8; 32], &[]).expect("32 bytes of key material");
        let public_key = secret_key.sk_to_pk();
        {
            let validator = state.validator_mut(0).expect("validator 0 exists");
            validator.pubkey = BlsPubkey(public_key.to_bytes());
            // Already slashed, so the one validator in the overlap of the two
            // attestations' attesting sets is not slashable, and the
            // operation must still be rejected even though the overlap
            // itself is non-empty.
            validator.slashed = true;
        }

        let target_epoch = 1;
        let data_1 = AttestationData {
            slot: preset::slots_per_epoch(),
            index: 0,
            beacon_block_root: Root::repeat_byte(1),
            source: Checkpoint::default(),
            target: Checkpoint {
                epoch: target_epoch,
                root: Root::repeat_byte(1),
            },
        };
        // A double vote: same target epoch, different content, both from
        // validator 0. That is enough for `is_slashable_attestation_data`
        // without needing a surround vote's separate source/target spread.
        let data_2 = AttestationData {
            beacon_block_root: Root::repeat_byte(2),
            target: Checkpoint {
                epoch: target_epoch,
                root: Root::repeat_byte(2),
            },
            ..data_1
        };

        // Both attestations share a target epoch, so they share a domain;
        // signing under exactly what `is_valid_indexed_attestation` will
        // recompute is what makes these signatures genuinely valid rather
        // than merely well-formed.
        let domain = get_domain(
            &state,
            constants::DOMAIN_BEACON_ATTESTER,
            Some(target_epoch),
        );
        const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        let sign = |data: &AttestationData| {
            let signing_root = compute_signing_root(data.hash_tree_root(), domain);
            BlsSignature(
                secret_key
                    .sign(signing_root.as_slice(), DST, &[])
                    .to_bytes(),
            )
        };

        let attestation_1 = IndexedAttestation {
            attesting_indices: vec![0]
                .try_into()
                .expect("one index, far below the committee limit"),
            data: data_1,
            signature: sign(&data_1),
        };
        let attestation_2 = IndexedAttestation {
            attesting_indices: vec![0]
                .try_into()
                .expect("one index, far below the committee limit"),
            data: data_2,
            signature: sign(&data_2),
        };
        let slashing = AttesterSlashing {
            attestation_1,
            attestation_2,
        };

        assert!(
            checked(|s| {
                process_attester_slashing(
                    &mut state,
                    &slashing,
                    &config,
                    &ActiveBalanceCache::default(),
                    s,
                )
            })
            .is_err()
        );
    }
}
