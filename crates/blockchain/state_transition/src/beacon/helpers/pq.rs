//! The PQ fork's helpers (consensus-specs `specs/izar/beacon-chain.md` and
//! `fork.md`): leanXMSS signing roots and verification, the leanVRF RANDAO
//! proof, the legacy key derivations, and the attesting set (a core and an
//! orbit, EIP-8558) with the accessors built on it.
//!
//! # The attesting set replaces the active set
//!
//! PQ redefines `get_active_validator_indices` as the attesting set of the
//! epoch, sorted: the core and the orbit together. Every inherited helper
//! that calls it therefore means the attesting set at PQ: committees and
//! their count, the total active balance (and with it the builder payment
//! quorum and `process_slashings`), and the unslashed participating indices.
//! The churn limits are shares of the core's balance alone. [`crate::beacon::helpers::accessors`] dispatches
//! there for a PQ state. What the specification keeps on the whole active
//! stake it names [`get_total_active_stake`]: the base reward, and the
//! proposer draw ([`get_attesting_candidates`]).
//!
//! A state holds the attesting sets of three epochs: the previous, the
//! current and the next. Asked about another epoch, [`get_attesting_set`]
//! fails, as the specification's assertion does.

use std::collections::{BTreeSet, HashSet};

use ethlambda_crypto::{lean_vrf, lean_xmss};

use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::{BeaconState, pq};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::hash::hash;
use crate::beacon::helpers::accessors::{
    CommitteeCache, get_current_epoch, get_domain, get_previous_epoch, get_seed,
};
use crate::beacon::helpers::altair::has_flag;
use crate::beacon::helpers::electra::attesting_indices_from_committee_bits;
use crate::beacon::helpers::finality::is_in_inactivity_leak;
use crate::beacon::helpers::math::{bytes_to_uint64, integer_squareroot};
use crate::beacon::helpers::misc::compute_signing_root;
use crate::beacon::helpers::predicates::is_active_validator;
use crate::beacon::helpers::shuffling::compute_shuffled_index;
use crate::beacon::preset;
use crate::beacon::primitives::{
    BlsPubkey, Bytes32, Domain, DomainType, Epoch, Gwei, HashTreeRoot as _, Root, Slot,
    ValidatorIndex, VrfRoot, XmssPubkey, XmssSignature,
};

// ---------------------------------------------------------------------------
// The PQ state
// ---------------------------------------------------------------------------

/// The PQ state, or an error naming the function that needs one: its
/// attesting sets and core entry budget are its own fields, outside the
/// gloas-family view.
pub fn pq_state<'a>(state: &'a BeaconState, function: &'static str) -> Result<&'a pq::BeaconState> {
    match state {
        BeaconState::Pq(inner) => Ok(inner),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

/// [`pq_state`], mutably.
pub fn pq_state_mut<'a>(
    state: &'a mut BeaconState,
    function: &'static str,
) -> Result<&'a mut pq::BeaconState> {
    match state {
        BeaconState::Pq(inner) => Ok(inner),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Crypto
// ---------------------------------------------------------------------------

/// `compute_signing_root` (modified in PQ): the 32-byte signing root of
/// `object_root` under `domain`, followed by 8 zero bytes, the 40 bytes
/// leanXMSS signs.
pub fn compute_xmss_signing_root(object_root: Root, domain: Domain) -> lean_xmss::Message {
    lean_xmss::message_from_signing_root(&compute_signing_root(object_root, domain).0)
}

/// `xmss_verify`: whether `signature` signs `message` under `pubkey`, at the
/// leaf the signature names. Bytes that are no key or no signature verify
/// nothing.
pub fn xmss_verify(
    pubkey: &XmssPubkey,
    message: &lean_xmss::Message,
    signature: &XmssSignature,
) -> bool {
    lean_xmss::verify_container(pubkey, message, signature)
}

/// Whether `signature` is `pubkey`'s over `object_root`, under `state`'s
/// `domain_type` domain at `epoch` (the current epoch when `None`).
pub fn verify_xmss_signed_root(
    state: &BeaconState,
    pubkey: &XmssPubkey,
    object_root: Root,
    domain_type: DomainType,
    epoch: Option<Epoch>,
    signature: &XmssSignature,
) -> bool {
    let domain = get_domain(state, domain_type, epoch);
    xmss_verify(
        pubkey,
        &compute_xmss_signing_root(object_root, domain),
        signature,
    )
}

// ---------------------------------------------------------------------------
// Keys and their derivations (EIP-8530)
// ---------------------------------------------------------------------------

/// `is_legacy_pubkey`: whether a 48-byte key is a BLS public key rather than
/// a prefixed XMSS one.
pub fn is_legacy_pubkey(pubkey: &BlsPubkey) -> bool {
    XmssPubkey::is_legacy_request_key(pubkey)
}

/// `compute_legacy_xmss_pubkey`: the XMSS key derived from a BLS key, its
/// first 40 bytes (consensus-specs #6111). Nobody holds a secret for it, so
/// nothing it would sign verifies.
pub fn compute_legacy_xmss_pubkey(pubkey: &BlsPubkey) -> XmssPubkey {
    let mut key = [0u8; 40];
    key.copy_from_slice(&pubkey.0[..40]);
    XmssPubkey(key)
}

// ---------------------------------------------------------------------------
// Predicates
// ---------------------------------------------------------------------------

/// `is_valid_vrf_proof`: whether `proof` reveals the secret that the leaf at
/// `slot` of the tree under `validator_index`'s VRF root commits to. The
/// RANDAO reveal of a PQ block.
pub fn is_valid_vrf_proof(
    state: &BeaconState,
    validator_index: ValidatorIndex,
    slot: Slot,
    proof: &pq::VrfProof,
) -> Result<bool> {
    let vrf_root = validator_vrf_root(state, validator_index)?;
    let values: &[crate::beacon::primitives::Bytes40; constants::VRF_TREE_DEPTH + 1] = (&proof[..])
        .try_into()
        .map_err(|_| Error::SpecAssert("is_valid_vrf_proof: len(proof) == VRF_TREE_DEPTH + 1"))?;
    Ok(lean_vrf::verify_proof(
        &vrf_root,
        slot,
        &lean_vrf::proof_from_values(values),
    ))
}

/// The VRF root of the validator at `index`.
pub fn validator_vrf_root(state: &BeaconState, index: ValidatorIndex) -> Result<VrfRoot> {
    let inner = pq_state(state, "validator_vrf_root")?;
    inner
        .validators
        .get(index as usize)
        .map(pq::Validator::vrf_root)
        .ok_or(Error::UnknownValidator(index))
}

/// The XMSS key of the validator at `index`.
pub fn validator_xmss_pubkey(state: &BeaconState, index: ValidatorIndex) -> Result<XmssPubkey> {
    let inner = pq_state(state, "validator_xmss_pubkey")?;
    inner
        .validators
        .get(index as usize)
        .map(pq::Validator::pubkey)
        .ok_or(Error::UnknownValidator(index))
}

/// The XMSS key of the builder at `index`.
pub fn builder_xmss_pubkey(state: &BeaconState, index: u64) -> Result<XmssPubkey> {
    let inner = pq_state(state, "builder_xmss_pubkey")?;
    inner
        .builders
        .get(index as usize)
        .map(|builder| XmssPubkey::from_request_tail(&builder.pubkey))
        .ok_or(Error::IndexOutOfBounds {
            index: index as usize,
            len: inner.builders.len(),
        })
}

/// The checks of `is_valid_indexed_attestation` that need no signature: the
/// indices are not empty, sorted and unique, and there is one signature for
/// each of them. What a caller verifying the cheapest checks first runs
/// before [`indexed_attestation_signatures_are_valid`].
pub fn indexed_attestation_shape_is_valid(attestation: &pq::IndexedAttestation) -> bool {
    let indices = &attestation.attesting_indices;
    !indices.is_empty()
        && indices.windows(2).all(|pair| pair[0] < pair[1])
        && attestation.signature.len() == indices.len()
}

/// The signature half of `is_valid_indexed_attestation`: every attester's own
/// XMSS signature over the attestation data, in the order of the indices.
/// An index outside the registry fails.
pub fn indexed_attestation_signatures_are_valid(
    state: &BeaconState,
    attestation: &pq::IndexedAttestation,
) -> Result<bool> {
    indexed_attestation_signatures_are_valid_observed(state, attestation, None)
}

/// [`indexed_attestation_signatures_are_valid`], each verification and the
/// result reported to `observer` when one is given. An error, which is no
/// verdict on a signature, reports none.
pub fn indexed_attestation_signatures_are_valid_observed(
    state: &BeaconState,
    attestation: &pq::IndexedAttestation,
    observer: Option<&crate::beacon::observation::AttestationSignatureObserver>,
) -> Result<bool> {
    if let Some(observer) = observer {
        observer.checks_started();
    }
    let domain = get_domain(
        state,
        constants::DOMAIN_BEACON_ATTESTER,
        Some(attestation.data.target.epoch),
    );
    let message = compute_xmss_signing_root(attestation.data.hash_tree_root(), domain);
    let mut valid = true;
    for (index, signature) in attestation
        .attesting_indices
        .iter()
        .zip(attestation.signature.iter())
    {
        let pubkey = validator_xmss_pubkey(state, *index)?;
        if let Some(observer) = observer {
            observer.verifying();
        }
        if !xmss_verify(&pubkey, &message, signature) {
            valid = false;
            break;
        }
    }
    if let Some(observer) = observer {
        observer.checks_ended(valid);
    }
    Ok(valid)
}

/// `is_valid_indexed_attestation` (modified in PQ): not empty, sorted and
/// unique indices, one signature for each, every one valid.
pub fn is_valid_indexed_attestation(
    state: &BeaconState,
    attestation: &pq::IndexedAttestation,
) -> Result<bool> {
    is_valid_indexed_attestation_observed(state, attestation, None)
}

/// [`is_valid_indexed_attestation`], its signature checks reported to
/// `observer` when one is given.
pub fn is_valid_indexed_attestation_observed(
    state: &BeaconState,
    attestation: &pq::IndexedAttestation,
    observer: Option<&crate::beacon::observation::AttestationSignatureObserver>,
) -> Result<bool> {
    if !indexed_attestation_shape_is_valid(attestation) {
        return Ok(false);
    }
    indexed_attestation_signatures_are_valid_observed(state, attestation, observer)
}

// ---------------------------------------------------------------------------
// The attesting set (EIP-8558)
// ---------------------------------------------------------------------------

/// `get_attesting_set`: the attesting set of `epoch`, which must be one of
/// the three the state holds.
pub fn get_attesting_set(state: &BeaconState, epoch: Epoch) -> Result<&pq::AttestingSet> {
    let inner = pq_state(state, "get_attesting_set")?;
    attesting_set_of(inner, epoch)
}

/// [`get_attesting_set`] on the PQ state itself.
pub fn attesting_set_of(state: &pq::BeaconState, epoch: Epoch) -> Result<&pq::AttestingSet> {
    let position = (epoch % preset::ATTESTING_SET_EPOCHS as u64) as usize;
    let set = &state.attesting_sets[position];
    verify(
        set.epoch == epoch,
        "get_attesting_set: attesting_set.epoch == epoch",
    )?;
    Ok(set)
}

/// The attesting set of `epoch`, core and orbit together, sorted: PQ's
/// `get_active_validator_indices`. `None` for an epoch the state holds no
/// attesting set for.
pub fn attesting_set_indices(state: &pq::BeaconState, epoch: Epoch) -> Option<Vec<ValidatorIndex>> {
    let set = attesting_set_of(state, epoch).ok()?;
    let mut indices: Vec<ValidatorIndex> =
        set.core.iter().chain(set.orbit.iter()).copied().collect();
    indices.sort_unstable();
    Some(indices)
}

/// `get_active_validator_indices` (modified in PQ): the attesting set of
/// `epoch`, which must be one the state holds.
pub fn get_active_validator_indices(
    state: &BeaconState,
    epoch: Epoch,
) -> Result<Vec<ValidatorIndex>> {
    let inner = pq_state(state, "get_active_validator_indices")?;
    attesting_set_indices(inner, epoch).ok_or(Error::SpecAssert(
        "get_attesting_set: attesting_set.epoch == epoch",
    ))
}

/// `get_eligible_validator_indices` (modified in PQ): the previous epoch's
/// attesting set, and the slashed validators not yet withdrawable.
pub fn get_eligible_validator_indices(state: &BeaconState) -> Result<Vec<ValidatorIndex>> {
    let previous_epoch = get_previous_epoch(state);
    let attesting: HashSet<ValidatorIndex> = get_active_validator_indices(state, previous_epoch)?
        .into_iter()
        .collect();
    Ok(state
        .iter_validators()
        .enumerate()
        .filter(|(index, validator)| {
            attesting.contains(&(*index as ValidatorIndex))
                || (validator.slashed && previous_epoch + 1 < validator.withdrawable_epoch)
        })
        .map(|(index, _)| index as ValidatorIndex)
        .collect())
}

/// `get_attesting_candidates`: the validators that can be in the attesting
/// set at `epoch`, active and not slashed.
pub fn get_attesting_candidates(state: &BeaconState, epoch: Epoch) -> Vec<ValidatorIndex> {
    state
        .iter_validators()
        .enumerate()
        .filter(|(_, validator)| is_active_validator(validator, epoch) && !validator.slashed)
        .map(|(index, _)| index as ValidatorIndex)
        .collect()
}

/// `get_total_active_stake`: the combined effective balance of every active
/// validator, in the attesting set or not. Floored at one increment, as
/// `get_total_balance` is.
pub fn get_total_active_stake(state: &BeaconState) -> Gwei {
    let epoch = get_current_epoch(state);
    let total = state
        .iter_validators()
        .filter(|validator| is_active_validator(validator, epoch))
        .fold(0, |sum: Gwei, validator| {
            sum.saturating_add(validator.effective_balance)
        });
    total.max(preset::EFFECTIVE_BALANCE_INCREMENT)
}

/// The combined effective balance of `indices`, each counted once, floored
/// at one increment (`get_total_balance` over a set).
pub fn total_balance_of<'a>(
    state: &BeaconState,
    indices: impl IntoIterator<Item = &'a ValidatorIndex>,
) -> Result<Gwei> {
    let unique: BTreeSet<ValidatorIndex> = indices.into_iter().copied().collect();
    let mut total: Gwei = 0;
    for index in unique {
        total = total.saturating_add(state.validator(index)?.effective_balance);
    }
    Ok(total.max(preset::EFFECTIVE_BALANCE_INCREMENT))
}

/// `get_total_core_balance`: the combined effective balance of the current
/// epoch's core.
pub fn get_total_core_balance(state: &BeaconState) -> Result<Gwei> {
    let core = &get_attesting_set(state, get_current_epoch(state))?.core;
    total_balance_of(state, core.iter())
}

/// `get_core_target_balance`: the combined effective balance of `epoch`'s
/// core that voted for the target.
pub fn get_core_target_balance(state: &BeaconState, epoch: Epoch) -> Result<Gwei> {
    let participants: HashSet<ValidatorIndex> =
        get_unslashed_participating_indices(state, constants::TIMELY_TARGET_FLAG_INDEX, epoch)?
            .into_iter()
            .collect();
    let core = &get_attesting_set(state, epoch)?.core;
    total_balance_of(
        state,
        core.iter().filter(|index| participants.contains(index)),
    )
}

/// `get_unslashed_participating_indices` at PQ: the members of `epoch`'s
/// attesting set that are unslashed and carry `flag_index`. `epoch` must be
/// the current or the previous one. Ascending.
pub fn get_unslashed_participating_indices(
    state: &BeaconState,
    flag_index: usize,
    epoch: Epoch,
) -> Result<Vec<ValidatorIndex>> {
    let current_epoch = get_current_epoch(state);
    verify(
        epoch == get_previous_epoch(state) || epoch == current_epoch,
        "epoch in (get_previous_epoch(state), get_current_epoch(state))",
    )?;
    let (previous, current, _) = state.altair_validator_lists()?;
    let participation = if epoch == current_epoch {
        current
    } else {
        previous
    };
    let mut indices = Vec::new();
    for index in get_active_validator_indices(state, epoch)? {
        let flags = participation
            .get(index as usize)
            .copied()
            .ok_or(Error::IndexOutOfBounds {
                index: index as usize,
                len: participation.len(),
            })?;
        if has_flag(flags, flag_index) && !state.validator(index)?.slashed {
            indices.push(index);
        }
    }
    Ok(indices)
}

/// `get_beacon_proposer_indices` (modified in PQ): the proposers of `epoch`,
/// drawn from every attesting candidate, not the attesting set alone.
pub fn get_beacon_proposer_indices(
    state: &BeaconState,
    epoch: Epoch,
) -> Result<Vec<ValidatorIndex>> {
    let indices = get_attesting_candidates(state, epoch);
    let seed = get_seed(state, epoch, constants::DOMAIN_BEACON_PROPOSER);
    crate::beacon::helpers::gloas::compute_proposer_indices(state, epoch, seed, &indices)
}

/// `get_activation_churn_limit` (modified in Izar): a share of the core's
/// stake, on which the weak subjectivity period depends, with no fixed
/// maximum. The exit and consolidation limits are gloas's formulas over that
/// stake (`helpers::electra::churn_balance`).
pub fn get_activation_churn_limit(state: &BeaconState, config: &Config) -> Result<Gwei> {
    let quotient = config.activation_churn_limit_quotient_izar.0;
    Ok(floored_churn_limit(
        get_total_core_balance(state)?,
        quotient,
        config,
    ))
}

/// `get_core_entry_churn_limit`: the per-epoch budget for core entry, in
/// units of quorum drift (an entrant's balance once, a displaced validator's
/// twice).
pub fn get_core_entry_churn_limit(state: &BeaconState, config: &Config) -> Result<Gwei> {
    let quotient = config.core_entry_churn_limit_quotient.0;
    Ok(floored_churn_limit(
        get_total_core_balance(state)?,
        quotient,
        config,
    ))
}

/// `balance / quotient`, no less than electra's minimum churn, rounded down to
/// an effective balance increment.
fn floored_churn_limit(balance: Gwei, quotient: u64, config: &Config) -> Gwei {
    let churn = config
        .min_per_epoch_churn_limit_electra
        .max(balance / quotient);
    churn - churn % preset::EFFECTIVE_BALANCE_INCREMENT
}

/// The rank `get_core_rank` gives a validator of effective balance
/// `effective_balance` at `index` under `seed` (`get_seed(state, epoch,
/// DOMAIN_ORBIT)`), lowest first: the largest balance first, ties broken by a
/// per-epoch hash, then by index.
pub fn core_rank(
    seed: &Bytes32,
    effective_balance: Gwei,
    index: ValidatorIndex,
) -> (Gwei, u64, ValidatorIndex) {
    let mut input = Vec::with_capacity(32 + 8);
    input.extend_from_slice(&seed.0);
    input.extend_from_slice(&index.to_le_bytes());
    (
        // [Modified in Izar:EIP8561]
        preset::MAX_EFFECTIVE_BALANCE_IZAR.saturating_sub(effective_balance),
        bytes_to_uint64(&hash(&input).0[0..8]),
        index,
    )
}

/// `indices` sorted by their rank for the core of `epoch`, best first.
pub fn sort_by_core_rank(
    state: &BeaconState,
    epoch: Epoch,
    indices: impl IntoIterator<Item = ValidatorIndex>,
) -> Result<Vec<ValidatorIndex>> {
    let seed = get_seed(state, epoch, constants::DOMAIN_ORBIT);
    let mut ranked = indices
        .into_iter()
        .map(|index| {
            let balance = state.validator(index)?.effective_balance;
            Ok((core_rank(&seed, balance, index), index))
        })
        .collect::<Result<Vec<_>>>()?;
    ranked.sort_unstable();
    Ok(ranked.into_iter().map(|(_, index)| index).collect())
}

/// `compute_orbit_indices`: `ORBIT_SIZE` of `orbit_candidates`, drawn
/// uniformly without replacement, sorted by index.
pub fn compute_orbit_indices(
    state: &BeaconState,
    epoch: Epoch,
    orbit_candidates: &[ValidatorIndex],
    config: &Config,
) -> Result<Vec<ValidatorIndex>> {
    let seed = get_seed(state, epoch, constants::DOMAIN_ORBIT);
    let total = orbit_candidates.len() as u64;
    let mut orbit = Vec::with_capacity(config.orbit_size.0.min(total) as usize);
    for position in 0..config.orbit_size.0.min(total) {
        let drawn = compute_shuffled_index(position, total, seed)?;
        orbit.push(orbit_candidates[drawn as usize]);
    }
    orbit.sort_unstable();
    Ok(orbit)
}

/// `compute_core_indices_and_update_churn`: updates the core entry budget and
/// returns the core of `epoch`, sorted by validator index. Used while the core
/// has a fixed size; see [`compute_ranked_core`] for the measurements cycle.
///
/// Core validators stay while active (a slashed one until its exit epoch). No
/// validator enters a non-empty core during an inactivity leak. Otherwise the
/// target core is the best `CORE_SIZE` of the staying core and the
/// non-exiting candidates, and its members outside the core enter in rank
/// order while the budget lasts: an entrant costs its effective balance, and
/// twice the balance of the lowest-ranked core validator it displaces once
/// the core is full.
pub fn compute_core_indices_and_update_churn(
    state: &mut BeaconState,
    epoch: Epoch,
    config: &Config,
) -> Result<Vec<ValidatorIndex>> {
    let previous_epoch = epoch.checked_sub(1).ok_or(Error::ArithmeticOverflow(
        "compute_core_indices_and_update_churn: epoch - 1",
    ))?;
    let previous_core: Vec<ValidatorIndex> =
        get_attesting_set(state, previous_epoch)?.core.to_vec();
    let mut core = HashSet::new();
    for index in &previous_core {
        if is_active_validator(state.validator(*index)?, epoch) {
            core.insert(*index);
        }
    }
    if is_in_inactivity_leak(state)? && !core.is_empty() {
        let mut core: Vec<ValidatorIndex> = core.into_iter().collect();
        core.sort_unstable();
        return Ok(core);
    }
    let core_entry_balance =
        pq_state(state, "compute_core_indices_and_update_churn")?.core_entry_balance;
    let mut budget = core_entry_balance
        .checked_add(get_core_entry_churn_limit(state, config)?)
        .ok_or(Error::ArithmeticOverflow(
            "compute_core_indices_and_update_churn: core_entry_balance + churn",
        ))?;

    let mut eligible: BTreeSet<ValidatorIndex> = core.iter().copied().collect();
    for index in get_attesting_candidates(state, epoch) {
        if state.validator(index)?.exit_epoch == constants::FAR_FUTURE_EPOCH {
            eligible.insert(index);
        }
    }
    let core_size = config.core_size.0 as usize;
    let mut target = sort_by_core_rank(state, epoch, eligible)?;
    target.truncate(core_size);
    let entrants: Vec<ValidatorIndex> = target
        .into_iter()
        .filter(|index| !core.contains(index))
        .collect();
    let mut staying = sort_by_core_rank(state, epoch, core.iter().copied())?;
    let mut admitted: Vec<ValidatorIndex> = Vec::new();
    for index in &entrants {
        let mut cost = state.validator(*index)?.effective_balance;
        let displaces = staying.len() + admitted.len() >= core_size;
        if displaces {
            let lowest = *staying.last().ok_or(Error::SpecAssert(
                "compute_core_indices_and_update_churn: a displacement leaves a core validator",
            ))?;
            let displaced = state.validator(lowest)?.effective_balance;
            cost = cost
                .checked_add(displaced.checked_mul(2).ok_or(Error::ArithmeticOverflow(
                    "compute_core_indices_and_update_churn: 2 * effective_balance",
                ))?)
                .ok_or(Error::ArithmeticOverflow(
                    "compute_core_indices_and_update_churn: cost",
                ))?;
        }
        if cost > budget {
            break;
        }
        if displaces {
            staying.pop();
        }
        admitted.push(*index);
        budget -= cost;
    }
    pq_state_mut(state, "compute_core_indices_and_update_churn")?.core_entry_balance =
        if admitted.len() < entrants.len() {
            budget
        } else {
            0
        };
    staying.extend(admitted);
    staying.sort_unstable();
    Ok(staying)
}

/// `compute_ranked_core` (consensus-specs `orbit-measurements-v1.7.5`): the
/// best [`Config::compute_core_size`] non-exiting candidates of `epoch`, with
/// no entry budget, sorted by validator index.
pub fn compute_ranked_core(
    state: &BeaconState,
    epoch: Epoch,
    config: &Config,
) -> Result<Vec<ValidatorIndex>> {
    let core_size = config.compute_core_size(epoch).ok_or(Error::SpecAssert(
        "compute_core_size: CORE_SIZE_CYCLE_EPOCHS >= 1, CORE_SIZE_HOLD_EPOCHS >= 1, \
         CORE_SIZE <= CORE_SIZE_MAX, both multiples of SLOTS_PER_EPOCH",
    ))?;
    let mut eligible = Vec::new();
    for index in get_attesting_candidates(state, epoch) {
        if state.validator(index)?.exit_epoch == constants::FAR_FUTURE_EPOCH {
            eligible.push(index);
        }
    }
    let mut core = sort_by_core_rank(state, epoch, eligible)?;
    core.truncate(core_size as usize);
    core.sort_unstable();
    Ok(core)
}

/// Whether the core of `epoch` is ranked anew because a size of the
/// measurements cycle starts there. Every other epoch keeps the core of the
/// one before it, exactly, whoever has exited since.
pub fn starts_core_size(epoch: Epoch, config: &Config) -> bool {
    config.core_size_cycles() && epoch.is_multiple_of(config.core_size_hold_epochs.0)
}

/// An attesting set for `epoch` with `core`, and its orbit drawn from the
/// candidates of `epoch` outside the core.
pub fn compute_attesting_set(
    state: &BeaconState,
    epoch: Epoch,
    core: Vec<ValidatorIndex>,
    config: &Config,
) -> Result<pq::AttestingSet> {
    let core_indices: HashSet<ValidatorIndex> = core.iter().copied().collect();
    let orbit_candidates: Vec<ValidatorIndex> = get_attesting_candidates(state, epoch)
        .into_iter()
        .filter(|index| !core_indices.contains(index))
        .collect();
    let orbit = compute_orbit_indices(state, epoch, &orbit_candidates, config)?;
    Ok(pq::AttestingSet {
        epoch,
        core: core.try_into()?,
        orbit: orbit.try_into()?,
        orbit_candidate_count: orbit_candidates.len() as u64,
    })
}

/// Writes `set` into the state's attesting sets, at its epoch's position.
pub fn set_attesting_set(state: &mut BeaconState, set: pq::AttestingSet) -> Result<()> {
    let position = (set.epoch % preset::ATTESTING_SET_EPOCHS as u64) as usize;
    pq_state_mut(state, "set_attesting_set")?.attesting_sets[position] = set;
    Ok(())
}

/// `initialize_attesting_sets` (`fork.md`): an empty attesting set for the
/// epoch before the current one (if any), and the attesting sets of the
/// current and the next epoch, whose core is the current epoch's largest
/// non-exiting candidates with no entry budget. The next epoch ranks a core of
/// its own instead when a size of the measurements cycle starts there.
pub fn initialize_attesting_sets(state: &mut BeaconState, config: &Config) -> Result<()> {
    let epoch = get_current_epoch(state);
    if epoch > constants::GENESIS_EPOCH {
        set_attesting_set(
            state,
            pq::AttestingSet {
                epoch: epoch - 1,
                ..Default::default()
            },
        )?;
    }
    let upgrade_core = compute_ranked_core(state, epoch, config)?;
    let next_core = if starts_core_size(epoch + 1, config) {
        compute_ranked_core(state, epoch + 1, config)?
    } else {
        upgrade_core.clone()
    };
    for (next_epoch, core) in [(epoch, upgrade_core), (epoch + 1, next_core)] {
        let set = compute_attesting_set(state, next_epoch, core, config)?;
        set_attesting_set(state, set)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Signature budgets (EIP-8558)
// ---------------------------------------------------------------------------

/// `has_valid_signature_counts`: no more attestation signatures than a block
/// can carry. Checked by block processing before any operation, and by the
/// `beacon_block` gossip topic.
pub fn has_valid_signature_counts(body: &pq::BeaconBlockBody) -> bool {
    let signatures: u64 = body
        .attestations
        .iter()
        .map(|attestation| attestation.aggregation_bits.count_ones() as u64)
        .sum();
    signatures <= preset::max_attestation_signatures_per_block()
}

/// Whether each attestation of `body` has one signature for each set
/// aggregation bit. [`has_valid_signature_counts`] counts attesters, not
/// signatures, so the `beacon_block` topic asks both (consensus-specs #6076).
pub fn has_one_signature_per_attester(body: &pq::BeaconBlockBody) -> bool {
    body.attestations
        .iter()
        .all(|attestation| attestation.signature.len() == attestation.aggregation_bits.count_ones())
}

/// The validators `attestation` names, from its bits and committees.
pub fn get_attesting_indices(
    state: &BeaconState,
    attestation: &pq::Attestation,
    committees: &CommitteeCache,
) -> Result<Vec<ValidatorIndex>> {
    attesting_indices_from_committee_bits(
        state,
        attestation.data.slot,
        &attestation.committee_bits,
        |bit| attestation.aggregation_bits.get(bit).unwrap_or(false),
        committees,
    )
}

/// The same attestation with its attesters named: the indices sorted, the
/// signatures as the attestation carries them (one per attester, in the
/// order of their indices).
pub fn get_indexed_attestation(
    state: &BeaconState,
    attestation: &pq::Attestation,
    committees: &CommitteeCache,
) -> Result<pq::IndexedAttestation> {
    let indices = get_attesting_indices(state, attestation, committees)?;
    Ok(pq::IndexedAttestation {
        attesting_indices: indices.try_into().map_err(|_| {
            Error::SpecAssert(
                "get_indexed_attestation: len(attesting_indices) <= MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT",
            )
        })?,
        data: attestation.data,
        signature: attestation.signature.clone(),
    })
}

/// `get_orbit_attestation_signature_count`: how many of the attesters the
/// attestations of `body` name are in their target epoch's orbit.
pub fn get_orbit_attestation_signature_count(
    state: &BeaconState,
    body: &pq::BeaconBlockBody,
    committees: &CommitteeCache,
) -> Result<u64> {
    let mut count = 0u64;
    for attestation in body.attestations.iter() {
        let orbit: HashSet<ValidatorIndex> =
            get_attesting_set(state, attestation.data.target.epoch)?
                .orbit
                .iter()
                .copied()
                .collect();
        count += get_attesting_indices(state, attestation, committees)?
            .iter()
            .filter(|index| orbit.contains(index))
            .count() as u64;
    }
    Ok(count)
}

// ---------------------------------------------------------------------------
// Rewards (EIP-8558)
// ---------------------------------------------------------------------------

/// `get_base_reward_per_increment` (modified in PQ): from all active stake,
/// not the attesting set alone.
pub fn get_base_reward_per_increment(state: &BeaconState) -> Gwei {
    preset::EFFECTIVE_BALANCE_INCREMENT * preset::BASE_REWARD_FACTOR
        / integer_squareroot(get_total_active_stake(state))
}

/// `get_base_reward` with PQ's base reward per increment.
pub fn get_base_reward(state: &BeaconState, index: ValidatorIndex) -> Result<Gwei> {
    Ok(base_reward_with(
        state.validator(index)?.effective_balance,
        get_base_reward_per_increment(state),
    ))
}

/// A validator's base reward from its effective balance and the base reward
/// per increment.
pub fn base_reward_with(effective_balance: Gwei, per_increment: Gwei) -> Gwei {
    effective_balance / preset::EFFECTIVE_BALANCE_INCREMENT * per_increment
}

/// An orbit validator's reward or penalty, scaled by the candidates its orbit
/// was drawn from over the orbit's size.
pub fn scale_for_orbit(amount: Gwei, set: &pq::AttestingSet) -> Result<Gwei> {
    let orbit_len = set.orbit.len() as u128;
    verify(orbit_len > 0, "len(orbit) > 0")?;
    let scaled = amount as u128 * set.orbit_candidate_count as u128 / orbit_len;
    u64::try_from(scaled).map_err(|_| Error::ArithmeticOverflow("orbit reward scaling"))
}

/// [`get_attester_base_reward`] from parts a caller already holds: `index`'s
/// effective balance, the base reward per increment, and the attesting set
/// of the attestation's target epoch.
pub fn attester_base_reward_with(
    set: &pq::AttestingSet,
    index: ValidatorIndex,
    effective_balance: Gwei,
    per_increment: Gwei,
) -> Result<Gwei> {
    let base_reward = base_reward_with(effective_balance, per_increment);
    if !set.orbit.contains(&index) {
        return Ok(base_reward);
    }
    scale_for_orbit(base_reward, set)
}

/// `get_attester_base_reward`: the base reward of `index` for attesting at
/// `epoch`, multiplied for an orbit validator as its flag rewards are.
pub fn get_attester_base_reward(
    state: &BeaconState,
    index: ValidatorIndex,
    epoch: Epoch,
) -> Result<Gwei> {
    let base_reward = get_base_reward(state, index)?;
    let set = get_attesting_set(state, epoch)?;
    if !set.orbit.contains(&index) {
        return Ok(base_reward);
    }
    scale_for_orbit(base_reward, set)
}

/// The participation flags of `index` in `epoch`'s participation list, for
/// the current or the previous epoch.
pub fn participation_flags(state: &BeaconState, index: ValidatorIndex, epoch: Epoch) -> Result<u8> {
    let (previous, current, _) = state.altair_validator_lists()?;
    let list = if epoch == get_current_epoch(state) {
        current
    } else {
        previous
    };
    list.get(index as usize)
        .copied()
        .ok_or(Error::IndexOutOfBounds {
            index: index as usize,
            len: list.len(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 48 bytes `0x80..=0xaf`: a legacy (BLS) key, its prefix non-zero.
    fn bls_key() -> BlsPubkey {
        BlsPubkey(core::array::from_fn(|i| 0x80 + i as u8))
    }

    /// A legacy validator's key is its BLS key's first 40 bytes
    /// (consensus-specs #6111).
    #[test]
    fn legacy_keys_are_derived_from_the_bls_key() {
        let pubkey = bls_key();
        assert_eq!(compute_legacy_xmss_pubkey(&pubkey).0, pubkey.0[..40]);
    }

    /// Every churn limit is its own quotient's share of the core's stake, not
    /// of the attesting set's (consensus-specs #6133, #6134), through block
    /// processing's cache too, which also holds the set's total.
    #[test]
    fn churn_limits_are_shares_of_the_cores_stake() {
        use crate::beacon::fork::ForkName;
        use crate::beacon::helpers::accessors::{
            get_total_active_balance, total_active_balance_or_compute,
        };
        use crate::beacon::helpers::electra::{
            compute_exit_epoch_and_update_churn, get_consolidation_churn_limit_for_fork,
        };
        use crate::beacon::helpers::test_state::with_validators_at;
        use ethlambda_storage::ActiveBalanceCache;

        const ETH: Gwei = 1_000_000_000;
        let mut state = with_validators_at(ForkName::Pq, 64);
        let epoch = get_current_epoch(&state);
        let position = (epoch % preset::ATTESTING_SET_EPOCHS as u64) as usize;
        let set = &mut pq_state_mut(&mut state, "test").unwrap().attesting_sets[position];
        set.core = (0..32).collect::<Vec<_>>().try_into().unwrap();
        set.orbit = (32..64).collect::<Vec<_>>().try_into().unwrap();
        assert_eq!(get_total_core_balance(&state).unwrap(), 1_024 * ETH);
        assert_eq!(get_total_active_balance(&state).unwrap(), 2_048 * ETH);

        let mut config = Config::active();
        config.min_per_epoch_churn_limit_electra = ETH;
        config.max_per_epoch_activation_churn_limit_gloas = ETH;
        config.activation_churn_limit_quotient_izar.0 = 4;
        config.churn_limit_quotient_gloas = 8;
        config.core_entry_churn_limit_quotient.0 = 16;
        config.consolidation_churn_limit_quotient = 32;
        assert_eq!(
            get_activation_churn_limit(&state, &config).unwrap(),
            256 * ETH,
            "gloas's maximum does not apply"
        );
        assert_eq!(
            get_core_entry_churn_limit(&state, &config).unwrap(),
            64 * ETH
        );

        let cache = ActiveBalanceCache::default();
        for cache in [None, Some(&cache), Some(&cache)] {
            assert_eq!(
                total_active_balance_or_compute(&state, cache).unwrap(),
                2_048 * ETH
            );
            assert_eq!(
                get_consolidation_churn_limit_for_fork(&state, &config, cache).unwrap(),
                32 * ETH
            );
            let mut exited = state.clone();
            compute_exit_epoch_and_update_churn(&mut exited, ETH, &config, cache).unwrap();
            let left = pq_state(&exited, "test").unwrap().exit_balance_to_consume;
            assert_eq!(left, 127 * ETH);
        }
    }
}
