//! Altair's two block-processing changes.
//!
//! Phase0 cannot score an attestation the moment it arrives: whether an
//! attester's vote turns out to matter depends on facts that are not settled
//! until the epoch boundary (whether the target became the epoch's canonical
//! block, whether the chain finalized at all), so phase0 defers scoring by
//! appending a whole `PendingAttestation` to the state and replaying the
//! backlog in [`crate::beacon::stf::epoch`]. Altair restructures the state instead of
//! the schedule: [`crate::beacon::helpers::altair::get_attestation_participation_flag_indices`]
//! already knows, the moment an attestation is processed, exactly which of the
//! three timeliness conditions it satisfies, so this module's
//! [`process_attestation`] scores it right there, flips the matching
//! participation bits, and pays the including proposer immediately rather than
//! waiting for an epoch boundary to replay anything. That is both cheaper (one
//! bit per validator per epoch instead of a growing list of whole
//! attestations) and bounded (the participation record can never grow past the
//! size of the validator registry, unlike phase0's attestation lists).
//!
//! [`process_sync_aggregate`] is new in altair, with no phase0 analogue: it
//! pays the rotating sync committee (see [`crate::beacon::helpers::altair`] for how
//! that committee is drawn) for having signed the previous slot's block root.
//! The reward split between the committee and the proposer, and between reward
//! and penalty, is fixed entirely by [`crate::beacon::constants`]'s weight constants
//! rather than anything computed here, so a non-participating member is
//! charged precisely the `participant_reward` a participating one earns: the
//! two are the same number applied with opposite sign, not two independently
//! derived quantities that happen to match.

use crate::beacon::bls::{EthFastAggregate, SignatureSet};
use crate::beacon::constants;
use crate::beacon::containers::{BeaconState, altair, phase0};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::helpers::accessors::{
    ActiveBalanceCache, ActiveBalanceCacheExt, CommitteeCache, CommitteeCacheExt, PubkeyIndexCache,
    PubkeyIndexCacheExt, get_beacon_proposer_index, get_block_root_at_slot, get_current_epoch,
    get_domain, get_previous_epoch,
};
use crate::beacon::helpers::altair::{
    add_flag, base_reward_per_increment, get_attestation_participation_flag_indices, has_flag,
};
use crate::beacon::helpers::attestation::{
    get_indexed_attestation, indexed_attestation_signature_set,
};
use crate::beacon::helpers::misc::{compute_epoch_at_slot, compute_signing_root};
use crate::beacon::helpers::mutators::{decrease_balance, increase_balance};
use crate::beacon::helpers::target_balances::TargetBalanceDelta;
use crate::beacon::preset;
use crate::beacon::primitives::{BlsPubkey, Gwei, ParticipationFlags, ValidatorIndex};
use crate::beacon::stf::signatures::SignatureBatch;
#[cfg(test)]
use crate::beacon::stf::signatures::checked;
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Attestations
// ---------------------------------------------------------------------------

/// Scores an attestation against the three timeliness conditions and pays the
/// including proposer for whichever of them it newly satisfies.
///
/// Shares its entire validation prologue with phase0's
/// [`crate::beacon::stf::operations::process_attestation`] (target epoch, inclusion
/// window, committee shape, then the signature): none of that changed in
/// altair. What changed is what happens to a *valid* attestation. Phase0
/// appends it, whole, to one of two epoch-scoped lists and leaves every reward
/// decision for the epoch boundary. Altair instead asks
/// [`get_attestation_participation_flag_indices`] which of the three
/// timeliness flags this attestation satisfies, sets exactly the ones each
/// attester does not already have (a repeat vote earns nothing twice), and
/// converts each newly-set flag directly into a share of the proposer's
/// reward, paid before this function returns rather than at the next epoch
/// boundary.
///
/// Reading which flags are already set and computing the reward for newly-set
/// ones (`get_base_reward`) only ever needs `&state`, while flipping the bits
/// needs `&mut state`; those two cannot be interleaved in one pass the way the
/// specification's single loop does, since holding the mutable participation
/// borrow across a call that needs to read the rest of `state` does not
/// borrow-check (see `process_effective_balance_updates` in
/// `crate::beacon::stf::epoch` for the same trade-off spelled out in more depth). This
/// runs as two passes instead: a read phase that decides which flags each
/// attester newly earns and totals the proposer's reward for them, then a
/// write phase that only ever applies what the first phase already decided.
///
/// `proposer_index` is `get_beacon_proposer_index(state)`, which the
/// specification reads here to pay the including proposer. The caller
/// supplies it so a block resolves it once for all its attestations rather
/// than once each; see the attestation loop in
/// [`crate::beacon::stf::operations::process_operations`].
///
/// Returns the reward paid to the proposer. It is rounded down here, once per
/// attestation, so a block's total is the sum of these and not one division
/// over the block's summed numerators.
///
/// Takes no [`crate::beacon::config::Config`]: every quantity this needs is either a
/// [`crate::beacon::constants`] weight or a [`preset`] value, and the specification
/// lists none of them under a network's "Configuration" table.
pub fn process_attestation(
    state: &mut BeaconState,
    attestation: &phase0::Attestation,
    proposer_index: ValidatorIndex,
    committees: &CommitteeCache,
    active_balances: &ActiveBalanceCache,
    target_delta: Option<&TargetBalanceDelta>,
    signatures: &mut SignatureBatch,
) -> Result<Gwei> {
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

    // Safe: `min_slot <= state.slot()` above and `min_slot >= data.slot` (the
    // inclusion delay is non-negative), so `data.slot <= state.slot()`.
    let inclusion_delay = state.slot() - data.slot;
    let participation_flag_indices =
        get_attestation_participation_flag_indices(state, &data, inclusion_delay)?;

    let indexed_attestation = get_indexed_attestation(state, attestation, committees)?;
    signatures.push(
        indexed_attestation_signature_set(state, &indexed_attestation),
        "is_valid_indexed_attestation(state, get_indexed_attestation(state, attestation))",
    )?;

    // Read phase: for every attester, decide which flags this attestation
    // newly satisfies and add up the proposer's reward for granting them.
    // Everything here only ever reads `state`, so it can run to completion
    // before the write phase below needs a mutable borrow of the same
    // participation list.
    //
    // `indexed_attestation`'s indices rather than a second
    // `get_attesting_indices` call, for the reason given on the same line in
    // `electra::process_attestation`.
    let attesting_indices = indexed_attestation.attesting_indices.to_vec();
    let current_epoch_target = data.target.epoch == current_epoch;
    let (previous_epoch_participation, current_epoch_participation, _) =
        state.altair_validator_lists()?;
    let epoch_participation = if current_epoch_target {
        current_epoch_participation
    } else {
        previous_epoch_participation
    };

    // Hoisted: see the comment on the same line in `electra::process_attestation`.
    let base_reward_per_increment =
        base_reward_per_increment(active_balances.total_active_balance(state)?);

    let mut proposer_reward_numerator: Gwei = 0;
    let mut updates: Vec<(ValidatorIndex, ParticipationFlags)> = Vec::new();
    // `is_valid_indexed_attestation` above refused any `attesting_indices` that
    // is not strictly ascending, so the reader walks each leaf once rather than
    // descending the tree for every attester.
    let mut reader = epoch_participation.sorted_reader();
    for index in attesting_indices {
        let current_flags = reader
            .get(index as usize)
            .copied()
            .ok_or(Error::IndexOutOfBounds {
                index: index as usize,
                len: epoch_participation.len(),
            })?;

        let mut new_flags: ParticipationFlags = 0;
        // The attester's validator is read at most once, on the first flag it
        // newly earns: each read is a tree descent, and neither the effective
        // balance nor `slashed` can change inside this read-only phase. Its
        // reward increments are divided out once there too, and the effective
        // balance and `slashed` kept beside them for the target-balance delta
        // below.
        let mut attester: Option<(Gwei, Gwei, bool)> = None;
        for &flag_index in &participation_flag_indices {
            if has_flag(current_flags, flag_index) {
                continue;
            }
            new_flags = add_flag(new_flags, flag_index);
            let weight = constants::PARTICIPATION_FLAG_WEIGHTS[flag_index];
            // `get_base_reward(state, index)` inlined against the hoisted
            // per-increment value, in the helper's own order of operations so
            // the result is bit-identical. See `electra::process_attestation`
            // for why the hoist is not a tidy-up but the difference between
            // importing a block at mainnet scale and not.
            let (increments, _, _) = match attester {
                Some(attester) => attester,
                None => {
                    let validator = state.validator(index)?;
                    let effective_balance = validator.effective_balance;
                    let increments = effective_balance / preset::EFFECTIVE_BALANCE_INCREMENT;
                    let read = (increments, effective_balance, validator.slashed);
                    attester = Some(read);
                    read
                }
            };
            let reward = (increments * base_reward_per_increment)
                .checked_mul(weight)
                .ok_or(Error::ArithmeticOverflow(
                    "get_base_reward(state, index) * weight",
                ))?;
            proposer_reward_numerator = proposer_reward_numerator
                .checked_add(reward)
                .ok_or(Error::ArithmeticOverflow("proposer_reward_numerator"))?;
        }
        if let Some(delta) = target_delta
            && has_flag(new_flags, constants::TIMELY_TARGET_FLAG_INDEX)
        {
            // Earning the target flag means the loop above reached that flag
            // and so read the attester.
            let (_, effective_balance, slashed) =
                attester.expect("a newly earned flag read the attester");
            delta.record_new_target(current_epoch_target, effective_balance, slashed);
        }
        if new_flags != 0 {
            updates.push((index, current_flags | new_flags));
        }
    }

    // Write phase: apply exactly the flags the read phase decided on. Nothing
    // from here on reads `state` any further, so this is free to take the
    // mutable borrow the read phase could not.
    let (previous_epoch_participation, current_epoch_participation, _) =
        state.altair_validator_lists_mut()?;
    let epoch_participation = if current_epoch_target {
        current_epoch_participation
    } else {
        previous_epoch_participation
    };
    let epoch_participation_len = epoch_participation.len();
    // A blind write of `current_flags | new_flags`, which the read phase
    // stored, rather than `|=` on the stored value. That is exact:
    // `is_valid_indexed_attestation` above refused a repeated index, so each
    // index is written once, and nothing writes this list between the read
    // phase and here, so the stored value is still `current_flags`. It saves
    // the tree descent `get_mut` makes to copy the old value into the write
    // buffer.
    for (index, flags) in updates {
        if !epoch_participation.set(index as usize, flags) {
            return Err(Error::IndexOutOfBounds {
                index: index as usize,
                len: epoch_participation_len,
            });
        }
    }

    // The weights partition `WEIGHT_DENOMINATOR` between the three flags, the
    // sync committee, and the proposer (see `crate::beacon::constants`'s module
    // documentation), so taking the proposer's share out of the denominator
    // and multiplying back up by the full denominator is what turns "the
    // proposer's flat share of a reward" into the multiplier that inflates a
    // validator's own reward for a flag into what the proposer earns for
    // having included the vote that granted it.
    const NON_PROPOSER_WEIGHT: u64 = constants::WEIGHT_DENOMINATOR - constants::PROPOSER_WEIGHT;
    const PROPOSER_REWARD_DENOMINATOR: u64 =
        NON_PROPOSER_WEIGHT * constants::WEIGHT_DENOMINATOR / constants::PROPOSER_WEIGHT;
    let proposer_reward = proposer_reward_numerator / PROPOSER_REWARD_DENOMINATOR;
    increase_balance(state, proposer_index, proposer_reward)?;

    Ok(proposer_reward)
}

// ---------------------------------------------------------------------------
// Sync aggregate
// ---------------------------------------------------------------------------

// spec-ref: altair/beacon-chain.md#process_sync_aggregate
/// Verifies the sync committee's aggregate signature over the previous slot's
/// block root, then pays each participating committee member (and the
/// proposer, once per participant) and penalizes each one that did not.
///
/// The specification chooses which pubkeys to aggregate by a three-way branch:
/// reuse the committee's precomputed `aggregate_pubkey` when everyone signed,
/// subtract the non-participants from it via elliptic-curve point negation
/// when more than half did, or aggregate the participants directly otherwise.
/// All three branches assert the identical claim, that the signature verifies
/// against the aggregate of exactly the participating members, so the branch
/// is a `blst`-level performance optimization rather than a difference in what
/// is checked. [`crate::beacon::bls`] has no point-subtraction primitive (nothing else
/// in this module needs one) and its own aggregation already batches every
/// point in a single pass, so this collapses the three cases into one direct
/// aggregation of the participating members' pubkeys.
/// [`crate::beacon::bls::eth_fast_aggregate_verify`]'s own convention for an empty list
/// (accept only when the signature is the point at infinity), written once in
/// [`SignatureSet::eth_fast_aggregate`] and read here through it, covers the
/// case nobody participated exactly the way the specification's own "less
/// than half" branch does when zero bits are set.
///
/// Every reward and penalty here is the same `participant_reward`, applied
/// with opposite sign: [`crate::beacon::constants::SYNC_REWARD_WEIGHT`] and
/// [`crate::beacon::constants::PROPOSER_WEIGHT`] fix the whole split ahead of time, so
/// there is no independently-derived penalty formula that could drift out of
/// sync with the reward one.
///
/// Resolving each committee seat's validator index is, in the specification, a
/// linear scan of `state.validators` (sync committee membership is recorded as
/// pubkeys, not indices); here it goes through the [`PubkeyIndexCache`], with
/// that scan as the fallback. The specification does the scan inside the very loop that
/// also calls `get_beacon_proposer_index` and adjusts balances. Doing the scan
/// there would need `state` borrowed immutably (to search) and mutably (to
/// pay or penalize) at the same time, which does not borrow-check; this
/// resolves every seat's index, and the proposer's index, into owned values
/// first, then runs the payment loop against those, the same shape
/// `process_effective_balance_updates` (`crate::beacon::stf::epoch`) uses for the
/// identical reason.
///
/// Takes no [`crate::beacon::config::Config`]: [`constants::DOMAIN_SYNC_COMMITTEE`]
/// and the weight constants are fixed, and [`preset::SYNC_COMMITTEE_SIZE`],
/// [`preset::EFFECTIVE_BALANCE_INCREMENT`], and [`preset::slots_per_epoch()`]
/// are preset values; the specification lists none of them under a network's
/// "Configuration" table.
///
/// Returns what the proposer was paid for including the participants' votes.
pub fn process_sync_aggregate(
    state: &mut BeaconState,
    sync_aggregate: &altair::SyncAggregate,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
    signatures: &mut SignatureBatch,
) -> Result<Gwei> {
    // Timed here, not at the six forks' call sites, since every fork from
    // altair on reaches this one function.
    crate::metrics::timed(crate::metrics::StfPhase::SyncAggregate, || {
        apply_sync_aggregate(
            state,
            sync_aggregate,
            active_balances,
            pubkey_indices,
            signatures,
        )
    })
}

fn apply_sync_aggregate(
    state: &mut BeaconState,
    sync_aggregate: &altair::SyncAggregate,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
    signatures: &mut SignatureBatch,
) -> Result<Gwei> {
    let committee_bits = &sync_aggregate.sync_committee_bits;

    let (current_sync_committee, _) = state.sync_committees()?;
    let committee_pubkeys = &current_sync_committee.pubkeys;

    let mut participant_pubkeys = Vec::new();
    for (position, pubkey) in committee_pubkeys.iter().enumerate() {
        if committee_bits.get(position).unwrap_or(false) {
            participant_pubkeys.push(*pubkey);
        }
    }

    // `max(state.slot, 1) - 1`, rewritten as a saturating subtraction: the two
    // are equal for every `Slot`, including genesis, and this way there is no
    // intermediate `max` to explain.
    let previous_slot = state.slot().saturating_sub(1);
    let domain = get_domain(
        state,
        constants::DOMAIN_SYNC_COMMITTEE,
        Some(compute_epoch_at_slot(previous_slot)),
    );
    let signing_root = compute_signing_root(get_block_root_at_slot(state, previous_slot)?, domain);
    // `eth_fast_aggregate_verify`, the same constructor block production's
    // check of a pooled aggregate goes through. No participants is decided
    // there and then, with nothing to pair; otherwise the pairing is deferred.
    let eth_fast_aggregate_verify = "eth_fast_aggregate_verify(participant_pubkeys, signing_root, sync_aggregate.sync_committee_signature)";
    match SignatureSet::eth_fast_aggregate(
        &participant_pubkeys,
        signing_root,
        &sync_aggregate.sync_committee_signature,
    ) {
        EthFastAggregate::Valid => {}
        EthFastAggregate::Invalid => verify(false, eth_fast_aggregate_verify)?,
        EthFastAggregate::Pairing(set) => signatures.push(Some(set), eth_fast_aggregate_verify)?,
    }

    // Resolve every committee seat's validator index up front; see this
    // function's documentation for why the mutation loop below cannot do its
    // own scan of `state.validators` the way the specification's single loop
    // does.
    let committee_indices = sync_committee_indices(state, pubkey_indices)?;

    let participant_reward = sync_participant_reward(active_balances.total_active_balance(state)?)?;

    const NON_PROPOSER_WEIGHT: u64 = constants::WEIGHT_DENOMINATOR - constants::PROPOSER_WEIGHT;
    let proposer_reward = participant_reward
        .checked_mul(constants::PROPOSER_WEIGHT)
        .ok_or(Error::ArithmeticOverflow(
            "participant_reward * PROPOSER_WEIGHT",
        ))?
        / NON_PROPOSER_WEIGHT;

    // Stable across every iteration below: nothing in this loop changes the
    // slot or the seed a proposer is drawn from, so resolving it once here
    // (rather than once per seat, as the specification's own pseudocode does)
    // is a straightforward optimization, not a behavior change.
    let proposer_index = get_beacon_proposer_index(state)?;

    let mut proposer_total: Gwei = 0;
    for (position, participant_index) in committee_indices.into_iter().enumerate() {
        if committee_bits.get(position).unwrap_or(false) {
            increase_balance(state, participant_index, participant_reward)?;
            increase_balance(state, proposer_index, proposer_reward)?;
            proposer_total = proposer_total
                .checked_add(proposer_reward)
                .ok_or(Error::ArithmeticOverflow("sync aggregate proposer rewards"))?;
        } else {
            decrease_balance(state, participant_index, participant_reward)?;
        }
    }

    Ok(proposer_total)
}

/// What one sync committee seat earns for signing, and pays for not signing,
/// in a state whose total active balance is `total_active_balance`.
pub(crate) fn sync_participant_reward(total_active_balance: Gwei) -> Result<Gwei> {
    let total_active_increments = total_active_balance / preset::EFFECTIVE_BALANCE_INCREMENT;
    let total_base_rewards = base_reward_per_increment(total_active_balance)
        .checked_mul(total_active_increments)
        .ok_or(Error::ArithmeticOverflow(
            "get_base_reward_per_increment(state) * total_active_increments",
        ))?;
    let max_participant_rewards = total_base_rewards
        .checked_mul(constants::SYNC_REWARD_WEIGHT)
        .ok_or(Error::ArithmeticOverflow(
            "total_base_rewards * SYNC_REWARD_WEIGHT",
        ))?
        / constants::WEIGHT_DENOMINATOR
        / preset::slots_per_epoch();
    Ok(max_participant_rewards / preset::sync_committee_size() as u64)
}

/// The validator index behind every seat of the current sync committee, in seat
/// order. A validator holding several seats appears once per seat.
///
/// Through the pubkey index cache: the specification writes this as a search
/// per committee member, which at mainnet's registry size was the largest
/// single cost of a live import (a hash probe per validator, every block),
/// where the cache answers each seat with a lookup and one verifying tree
/// descent.
pub(crate) fn sync_committee_indices(
    state: &BeaconState,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<Vec<ValidatorIndex>> {
    let (current_sync_committee, _) = state.sync_committees()?;
    let committee_pubkeys = &current_sync_committee.pubkeys;
    let mut resolved: Vec<Option<ValidatorIndex>> = committee_pubkeys
        .iter()
        .map(|pubkey| pubkey_indices.verified_index(state, pubkey))
        .collect();
    let missing = resolved.iter().filter(|index| index.is_none()).count();
    crate::metrics::inc_pubkey_index_lookups("hit", (resolved.len() - missing) as u64);
    if missing > 0 {
        crate::metrics::inc_pubkey_index_lookups("fallback", missing as u64);
        resolve_missing_seats_by_scan(state, committee_pubkeys, &mut resolved, pubkey_indices);
    }
    resolved
        .into_iter()
        .map(|index| {
            index.ok_or(Error::SpecAssert(
                "state.current_sync_committee.pubkeys[i] in [v.pubkey for v in state.validators]",
            ))
        })
        .collect()
}

/// Fills every seat of `resolved` the pubkey index cache could not verify, by
/// one pass over the registry, and records each index it finds in the cache
/// so the next block's lookup of that seat is a hit.
///
/// Only the missing seats are searched for: the cache vouched for the rest,
/// so one unconfirmable member costs one scan, not a scan for the whole
/// committee.
///
/// One pass, not one per seat. The specification writes this as a search per
/// committee member, which is `SYNC_COMMITTEE_SIZE` scans of the whole
/// validator set: at mainnet's ~1M validators that is hundreds of millions of
/// 48-byte pubkey comparisons per block. Inverting the loop makes it one scan
/// against a map of the missing seats, which stops once every one is found.
///
/// A pubkey may hold more than one seat, since sync-committee selection
/// samples with replacement, so each key maps to every seat it occupies
/// rather than to one. A key's first position is taken, as the
/// specification's `.index()` does; a seat whose pubkey is not registered is
/// left `None` for the caller to reject.
fn resolve_missing_seats_by_scan(
    state: &BeaconState,
    committee_pubkeys: &[BlsPubkey],
    resolved: &mut [Option<ValidatorIndex>],
    pubkey_indices: &PubkeyIndexCache,
) {
    let mut seats_by_pubkey: HashMap<&BlsPubkey, Vec<usize>> = HashMap::new();
    for (seat, pubkey) in committee_pubkeys.iter().enumerate() {
        if resolved[seat].is_none() {
            seats_by_pubkey.entry(pubkey).or_default().push(seat);
        }
    }
    for (index, validator) in state.iter_validators().enumerate() {
        if seats_by_pubkey.is_empty() {
            break;
        }
        if let Some(seats) = seats_by_pubkey.remove(&validator.pubkey) {
            let index = index as ValidatorIndex;
            for seat in seats {
                resolved[seat] = Some(index);
            }
            pubkey_indices.insert(&validator.pubkey, index);
        }
    }
}

#[cfg(test)]
mod tests {
    use blst::min_pk::SecretKey;

    use super::*;
    use crate::beacon::bls;
    use crate::beacon::containers::altair::SyncCommittee;
    use crate::beacon::containers::shared::{AttestationData, Checkpoint, Validator};
    use crate::beacon::helpers::accessors::{get_beacon_committee, get_total_active_balance};
    use crate::beacon::helpers::altair::get_base_reward_per_increment;
    use crate::beacon::helpers::participation::ParticipationTotals;
    use crate::beacon::primitives::{
        BLS_SIGNATURE_SIZE, BlsPubkey, BlsSignature, Bytes32, HashTreeRoot as _, Root,
    };

    /// An altair state with `count` fully active, full-balance validators, each
    /// with a real (signable) BLS keypair, positioned one epoch in so the
    /// previous epoch and the block-root history window both have entries.
    ///
    /// A near-duplicate of `crate::beacon::helpers::altair::tests::altair_state_with_validators`,
    /// which builds the same shape of state but with placeholder (unsigned,
    /// invalid) keys; that builder cannot be reused here since it is private to
    /// its module and returns no secret keys, and this module has no shared
    /// altair test-state builder yet. The two should probably be merged into
    /// one the next time either needs a change.
    fn altair_state_with_keypairs(count: usize) -> (BeaconState, Vec<SecretKey>) {
        let secret_keys: Vec<SecretKey> = (0..count)
            .map(|index| {
                let mut ikm = [0u8; 32];
                ikm[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
                SecretKey::key_gen(&ikm, &[])
                    .expect("32 bytes of input material is enough for key generation")
            })
            .collect();

        let validators: Vec<Validator> = secret_keys
            .iter()
            .map(|secret_key| Validator {
                pubkey: BlsPubkey(secret_key.sk_to_pk().to_bytes()),
                effective_balance: preset::MAX_EFFECTIVE_BALANCE,
                activation_eligibility_epoch: 0,
                activation_epoch: 0,
                exit_epoch: constants::FAR_FUTURE_EPOCH,
                withdrawable_epoch: constants::FAR_FUTURE_EPOCH,
                ..Default::default()
            })
            .collect();

        let empty_sync_committee = || SyncCommittee {
            pubkeys: vec![BlsPubkey::default(); preset::sync_committee_size()]
                .try_into()
                .expect("built at exactly SYNC_COMMITTEE_SIZE"),
            aggregate_pubkey: BlsPubkey::default(),
        };

        let state = BeaconState::Altair(altair::BeaconState {
            genesis_time: 0,
            genesis_validators_root: Root::ZERO,
            slot: preset::slots_per_epoch(),
            fork: Default::default(),
            latest_block_header: Default::default(),
            block_roots: vec![Root::ZERO; preset::slots_per_historical_root()]
                .try_into()
                .expect("the vector is built at its exact length"),
            state_roots: vec![Root::ZERO; preset::slots_per_historical_root()]
                .try_into()
                .expect("the vector is built at its exact length"),
            historical_roots: Default::default(),
            eth1_data: Default::default(),
            eth1_data_votes: Default::default(),
            eth1_deposit_index: 0,
            validators: validators
                .try_into()
                .expect("count is far below VALIDATOR_REGISTRY_LIMIT"),
            balances: vec![preset::MAX_EFFECTIVE_BALANCE; count]
                .try_into()
                .expect("count is far below VALIDATOR_REGISTRY_LIMIT"),
            randao_mixes: vec![Bytes32::ZERO; preset::epochs_per_historical_vector()]
                .try_into()
                .expect("the vector is built at its exact length"),
            slashings: vec![0; preset::epochs_per_slashings_vector()]
                .try_into()
                .expect("the vector is built at its exact length"),
            previous_epoch_participation: vec![0; count]
                .try_into()
                .expect("count is far below VALIDATOR_REGISTRY_LIMIT"),
            current_epoch_participation: vec![0; count]
                .try_into()
                .expect("count is far below VALIDATOR_REGISTRY_LIMIT"),
            justification_bits: Default::default(),
            previous_justified_checkpoint: Default::default(),
            current_justified_checkpoint: Default::default(),
            finalized_checkpoint: Default::default(),
            inactivity_scores: vec![0; count]
                .try_into()
                .expect("count is far below VALIDATOR_REGISTRY_LIMIT"),
            current_sync_committee: empty_sync_committee(),
            next_sync_committee: empty_sync_committee(),
        });

        (state, secret_keys)
    }

    /// `specs/altair/bls.md`'s `G2_POINT_AT_INFINITY`: the compressed encoding
    /// of the identity element of G2, and the only signature
    /// `eth_fast_aggregate_verify` accepts for an empty participant list.
    fn g2_point_at_infinity() -> BlsSignature {
        let mut bytes = [0u8; BLS_SIGNATURE_SIZE];
        bytes[0] = 0b1100_0000;
        BlsSignature(bytes)
    }

    #[test]
    fn process_attestation_sets_new_flags_once_and_pays_the_proposer_only_for_them() {
        let (mut state, secret_keys) = altair_state_with_keypairs(64);

        // The last slot of the previous epoch: `state.slot()` sits at
        // `SLOTS_PER_EPOCH` (one epoch in, matching `altair_state_with_keypairs`),
        // so an attestation for this slot has an inclusion delay of exactly
        // `MIN_ATTESTATION_INCLUSION_DELAY`, which is what makes it eligible
        // for all three timeliness flags rather than just source and target.
        let data_slot = preset::slots_per_epoch() - 1;
        let target_epoch = compute_epoch_at_slot(data_slot);
        assert_eq!(target_epoch, 0, "the previous epoch, by construction");

        let committee = get_beacon_committee(&state, data_slot, 0).expect("committee exists");
        assert!(
            !committee.is_empty(),
            "64 validators spread finely enough across the shuffle that every \
             slot's first committee has at least one member, under either preset"
        );

        let data = AttestationData {
            slot: data_slot,
            index: 0,
            // Matches the all-zero synthetic block-root history exactly, which
            // is what makes both the target and the head vote "matching".
            beacon_block_root: Root::ZERO,
            source: Checkpoint::default(),
            target: Checkpoint {
                epoch: target_epoch,
                root: Root::ZERO,
            },
        };

        let mut aggregation_bits =
            crate::beacon::containers::phase0::AggregationBits::with_length(committee.len())
                .expect("committee.len() is far below MAX_VALIDATORS_PER_COMMITTEE");
        for position in 0..committee.len() {
            aggregation_bits.set(position, true).unwrap();
        }

        let domain = get_domain(
            &state,
            constants::DOMAIN_BEACON_ATTESTER,
            Some(target_epoch),
        );
        let signing_root = compute_signing_root(data.hash_tree_root(), domain);
        const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        let signatures: Vec<BlsSignature> = committee
            .iter()
            .map(|&index| {
                BlsSignature(
                    secret_keys[index as usize]
                        .sign(signing_root.as_slice(), DST, &[])
                        .to_bytes(),
                )
            })
            .collect();
        let signature = bls::aggregate(&signatures).unwrap();

        let attestation = phase0::Attestation {
            aggregation_bits,
            data,
            signature,
        };

        let proposer_index = get_beacon_proposer_index(&state).unwrap();
        let balance_before = state.balance(proposer_index).unwrap();

        checked(|s| {
            process_attestation(
                &mut state,
                &attestation,
                proposer_index,
                &CommitteeCache::default(),
                &ActiveBalanceCache::default(),
                None,
                s,
            )
        })
        .unwrap();

        let (previous_epoch_participation, _, _) = state.altair_validator_lists().unwrap();
        for &index in &committee {
            let flags = previous_epoch_participation[index as usize];
            assert!(
                has_flag(flags, constants::TIMELY_SOURCE_FLAG_INDEX),
                "validator {index} should have earned the timely-source flag"
            );
            assert!(
                has_flag(flags, constants::TIMELY_TARGET_FLAG_INDEX),
                "validator {index} should have earned the timely-target flag"
            );
            assert!(
                has_flag(flags, constants::TIMELY_HEAD_FLAG_INDEX),
                "validator {index} should have earned the timely-head flag, since \
                 the inclusion delay is exactly MIN_ATTESTATION_INCLUSION_DELAY"
            );
        }

        let balance_after = state.balance(proposer_index).unwrap();
        assert!(
            balance_after > balance_before,
            "the proposer must be paid for newly granting three flags to every attester"
        );

        // Idempotency: every flag this attestation could grant is already set,
        // so reprocessing the identical attestation must grant nothing new, and
        // the proposer's balance must not move.
        let balance_before_replay = state.balance(proposer_index).unwrap();
        checked(|s| {
            process_attestation(
                &mut state,
                &attestation,
                proposer_index,
                &CommitteeCache::default(),
                &ActiveBalanceCache::default(),
                None,
                s,
            )
        })
        .unwrap();
        let balance_after_replay = state.balance(proposer_index).unwrap();
        assert_eq!(
            balance_before_replay, balance_after_replay,
            "a repeat vote must earn nothing, since every flag it could set is already set"
        );
    }

    /// A signed attestation by every member of `data_slot`'s first committee,
    /// targeting that slot's epoch, for the all-zero synthetic root history.
    fn full_committee_attestation(
        state: &BeaconState,
        secret_keys: &[SecretKey],
        data_slot: u64,
    ) -> phase0::Attestation {
        let target_epoch = compute_epoch_at_slot(data_slot);
        let committee = get_beacon_committee(state, data_slot, 0).expect("committee exists");
        let data = AttestationData {
            slot: data_slot,
            index: 0,
            beacon_block_root: Root::ZERO,
            source: Checkpoint::default(),
            target: Checkpoint {
                epoch: target_epoch,
                root: Root::ZERO,
            },
        };
        let mut aggregation_bits =
            crate::beacon::containers::phase0::AggregationBits::with_length(committee.len())
                .expect("committee.len() is far below MAX_VALIDATORS_PER_COMMITTEE");
        for position in 0..committee.len() {
            aggregation_bits.set(position, true).unwrap();
        }
        let domain = get_domain(state, constants::DOMAIN_BEACON_ATTESTER, Some(target_epoch));
        let signing_root = compute_signing_root(data.hash_tree_root(), domain);
        const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        let signatures: Vec<BlsSignature> = committee
            .iter()
            .map(|&index| {
                BlsSignature(
                    secret_keys[index as usize]
                        .sign(signing_root.as_slice(), DST, &[])
                        .to_bytes(),
                )
            })
            .collect();
        phase0::Attestation {
            aggregation_bits,
            data,
            signature: bls::aggregate(&signatures).unwrap(),
        }
    }

    /// The invariant `compute_pulled_up_tip` relies on: the unslashed
    /// timely-target balances after a block equal the balances before it plus
    /// the delta `process_attestation` collected, for the previous and current
    /// epoch alike, with a slashed attester left out and a repeated vote
    /// counted once.
    #[test]
    fn the_target_delta_is_what_a_registry_scan_gains() {
        let (mut state, secret_keys) = altair_state_with_keypairs(64);
        // Slot after the first slot of epoch 1: both the previous epoch's last
        // slot and the current epoch's first slot are attestable.
        *state.slot_mut() = preset::slots_per_epoch() + 1;
        let previous_slot = preset::slots_per_epoch() - 1;
        let current_slot = preset::slots_per_epoch();

        let previous_committee = get_beacon_committee(&state, previous_slot, 0).unwrap();
        state.validator_mut(previous_committee[0]).unwrap().slashed = true;

        let before = ParticipationTotals::compute_raw_target(&state).unwrap();
        let committees = CommitteeCache::default();
        let active_balances = ActiveBalanceCache::default();
        let delta = TargetBalanceDelta::default();
        // Resolved once, as a block's `process_operations` does.
        let proposer_index = get_beacon_proposer_index(&state).unwrap();
        for slot in [previous_slot, current_slot] {
            let attestation = full_committee_attestation(&state, &secret_keys, slot);
            // Twice: the second pass sets no new flag and must add nothing.
            for _ in 0..2 {
                checked(|s| {
                    process_attestation(
                        &mut state,
                        &attestation,
                        proposer_index,
                        &committees,
                        &active_balances,
                        Some(&delta),
                        s,
                    )
                })
                .unwrap();
            }
        }
        let after = ParticipationTotals::compute_raw_target(&state).unwrap();

        assert!(
            delta.previous() > 0 && delta.current() > 0,
            "both epochs voted"
        );
        assert_eq!(after.0, before.0 + delta.previous());
        assert_eq!(after.1, before.1 + delta.current());
        // Every previous-slot attester's balance but the slashed one's,
        // summed rather than assumed equal.
        let unslashed_share = previous_committee[1..]
            .iter()
            .map(|&index| state.validator(index).unwrap().effective_balance)
            .sum::<u64>();
        assert_eq!(
            delta.previous(),
            unslashed_share,
            "the slashed attester adds nothing"
        );
    }

    #[test]
    fn process_sync_aggregate_rewards_participants_and_penalizes_a_repeated_non_participant() {
        // Five validators: the first four hold one participating seat each,
        // and the fifth's key fills every one of the remaining committee
        // seats, all marked non-participating. That exercises the same
        // validator index being resolved, and paid or penalized, more than
        // once per call, which is exactly what the borrow-checker fix (resolve
        // every seat's index before the mutation loop) has to get right.
        let (mut state, secret_keys) = altair_state_with_keypairs(5);

        let participant_pubkeys: Vec<BlsPubkey> = secret_keys[0..4]
            .iter()
            .map(|secret_key| BlsPubkey(secret_key.sk_to_pk().to_bytes()))
            .collect();
        let filler_pubkey = BlsPubkey(secret_keys[4].sk_to_pk().to_bytes());

        let mut pubkeys_vec = participant_pubkeys.clone();
        pubkeys_vec.resize(preset::sync_committee_size(), filler_pubkey);
        let aggregate_pubkey = bls::eth_aggregate_pubkeys(&pubkeys_vec).unwrap();
        let pubkeys = pubkeys_vec
            .try_into()
            .expect("built at exactly SYNC_COMMITTEE_SIZE");

        let mut sync_committee_bits = altair::SyncCommitteeBits::default();
        for position in 0..participant_pubkeys.len() {
            sync_committee_bits.set(position, true).unwrap();
        }

        {
            let (current_sync_committee, _) = state.sync_committees_mut().unwrap();
            *current_sync_committee = SyncCommittee {
                pubkeys,
                aggregate_pubkey,
            };
        }

        let previous_slot = state.slot() - 1;
        let domain = get_domain(
            &state,
            constants::DOMAIN_SYNC_COMMITTEE,
            Some(compute_epoch_at_slot(previous_slot)),
        );
        // Matches the all-zero synthetic block-root history.
        let signing_root = compute_signing_root(Root::ZERO, domain);

        const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        let signatures: Vec<BlsSignature> = secret_keys[0..4]
            .iter()
            .map(|secret_key| {
                BlsSignature(
                    secret_key
                        .sign(signing_root.as_slice(), DST, &[])
                        .to_bytes(),
                )
            })
            .collect();
        let sync_committee_signature = bls::aggregate(&signatures).unwrap();

        let sync_aggregate = altair::SyncAggregate {
            sync_committee_bits,
            sync_committee_signature,
        };

        let proposer_index = get_beacon_proposer_index(&state).unwrap();
        let balances_before: Vec<Gwei> = (0..5u64)
            .map(|index| state.balance(index).unwrap())
            .collect();

        checked(|s| {
            process_sync_aggregate(
                &mut state,
                &sync_aggregate,
                &ActiveBalanceCache::default(),
                &PubkeyIndexCache::default(),
                s,
            )
        })
        .unwrap();

        // Independently derived expected rewards, sharing only the
        // already-tested building blocks (`get_total_active_balance`,
        // `get_base_reward_per_increment`) with `process_sync_aggregate`
        // itself, not the arithmetic under test.
        let total_active_increments =
            get_total_active_balance(&state).unwrap() / preset::EFFECTIVE_BALANCE_INCREMENT;
        let total_base_rewards =
            get_base_reward_per_increment(&state).unwrap() * total_active_increments;
        let max_participant_rewards = total_base_rewards * constants::SYNC_REWARD_WEIGHT
            / constants::WEIGHT_DENOMINATOR
            / preset::slots_per_epoch();
        let participant_reward = max_participant_rewards / preset::sync_committee_size() as u64;
        let proposer_reward = participant_reward * constants::PROPOSER_WEIGHT
            / (constants::WEIGHT_DENOMINATOR - constants::PROPOSER_WEIGHT);

        let filler_seats = (preset::sync_committee_size() - 4) as u64;
        for index in 0..5u64 {
            let mut expected = balances_before[index as usize] as i128;
            if index < 4 {
                expected += participant_reward as i128;
            } else {
                expected -= (participant_reward * filler_seats) as i128;
            }
            if index == proposer_index {
                expected += (proposer_reward * 4) as i128;
            }
            assert_eq!(
                state.balance(index).unwrap() as i128,
                expected,
                "validator {index}'s balance did not match its expected reward or penalty"
            );
        }
    }

    /// A seat the shared pubkey cache cannot verify (here, because the table
    /// was fed by a fork whose registry holds another key at that index) is
    /// scanned for, gives the same post-state as a fresh cache, and is
    /// recorded so the next block's lookup is a hit.
    #[test]
    fn process_sync_aggregate_scans_for_an_unverifiable_seat_and_records_it() {
        let (mut state, secret_keys) = altair_state_with_keypairs(3);
        let pubkeys_vec: Vec<BlsPubkey> = (0..preset::sync_committee_size())
            .map(|seat| BlsPubkey(secret_keys[seat % 3].sk_to_pk().to_bytes()))
            .collect();
        let aggregate_pubkey = bls::eth_aggregate_pubkeys(&pubkeys_vec).unwrap();
        {
            let (current_sync_committee, _) = state.sync_committees_mut().unwrap();
            *current_sync_committee = SyncCommittee {
                pubkeys: pubkeys_vec.try_into().unwrap(),
                aggregate_pubkey,
            };
        }
        let sync_aggregate = altair::SyncAggregate {
            sync_committee_bits: altair::SyncCommitteeBits::default(),
            sync_committee_signature: g2_point_at_infinity(),
        };

        let cache = PubkeyIndexCache::default();
        let mut other_fork = state.clone();
        other_fork.validator_mut(1).unwrap().pubkey = BlsPubkey([0xCD; 48]);
        cache.verified_index(&other_fork, &BlsPubkey([0xCD; 48]));
        let member = state.validator(1).unwrap().pubkey;
        assert_eq!(cache.verified_index(&state, &member), None);

        let mut with_fresh = state.clone();
        checked(|s| {
            process_sync_aggregate(
                &mut with_fresh,
                &sync_aggregate,
                &ActiveBalanceCache::default(),
                &PubkeyIndexCache::default(),
                s,
            )
        })
        .unwrap();
        checked(|s| {
            process_sync_aggregate(
                &mut state,
                &sync_aggregate,
                &ActiveBalanceCache::default(),
                &cache,
                s,
            )
        })
        .unwrap();

        assert_eq!(state, with_fresh);
        assert_eq!(cache.verified_index(&state, &member), Some(1));
    }

    #[test]
    fn process_sync_aggregate_rejects_a_non_infinity_signature_for_zero_participants() {
        let (mut state, secret_keys) = altair_state_with_keypairs(1);
        let filler_pubkey = BlsPubkey(secret_keys[0].sk_to_pk().to_bytes());
        let pubkeys_vec = vec![filler_pubkey; preset::sync_committee_size()];
        let aggregate_pubkey = bls::eth_aggregate_pubkeys(&pubkeys_vec).unwrap();
        let pubkeys = pubkeys_vec
            .try_into()
            .expect("built at exactly SYNC_COMMITTEE_SIZE");

        {
            let (current_sync_committee, _) = state.sync_committees_mut().unwrap();
            *current_sync_committee = SyncCommittee {
                pubkeys,
                aggregate_pubkey,
            };
        }

        // Every bit left at zero: nobody participated, so
        // `eth_fast_aggregate_verify` demands the point-at-infinity signature
        // and nothing else, matching the specification's convention for an
        // aggregate over an empty key set.
        let sync_committee_bits = altair::SyncCommitteeBits::default();

        let wrong = altair::SyncAggregate {
            sync_committee_bits: sync_committee_bits.clone(),
            sync_committee_signature: BlsSignature::default(),
        };
        assert!(
            checked(|s| {
                process_sync_aggregate(
                    &mut state.clone(),
                    &wrong,
                    &ActiveBalanceCache::default(),
                    &PubkeyIndexCache::default(),
                    s,
                )
            })
            .is_err(),
            "the all-zero signature is not the point at infinity, so this must be rejected"
        );

        let correct = altair::SyncAggregate {
            sync_committee_bits,
            sync_committee_signature: g2_point_at_infinity(),
        };
        let balance_before = state.balance(0).unwrap();
        checked(|s| {
            process_sync_aggregate(
                &mut state,
                &correct,
                &ActiveBalanceCache::default(),
                &PubkeyIndexCache::default(),
                s,
            )
        })
        .unwrap();

        // The sole validator holds every seat and none of them participated,
        // so it is penalized once per seat and the proposer (itself, the only
        // validator in this registry) earns nothing extra.
        let total_active_increments =
            get_total_active_balance(&state).unwrap() / preset::EFFECTIVE_BALANCE_INCREMENT;
        let total_base_rewards =
            get_base_reward_per_increment(&state).unwrap() * total_active_increments;
        let max_participant_rewards = total_base_rewards * constants::SYNC_REWARD_WEIGHT
            / constants::WEIGHT_DENOMINATOR
            / preset::slots_per_epoch();
        let participant_reward = max_participant_rewards / preset::sync_committee_size() as u64;
        let expected_penalty = participant_reward * preset::sync_committee_size() as u64;

        assert_eq!(
            state.balance(0).unwrap(),
            balance_before.saturating_sub(expected_penalty)
        );
    }
}
