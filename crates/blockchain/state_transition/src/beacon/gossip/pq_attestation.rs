//! `beacon_attestation_{subnet_id}` gossip validation at PQ: the
//! specification's modified `validate_beacon_attestation_gossip`
//! (`specs/izar/p2p-interface.md`), over PQ's [`pq::SingleAttestation`] and its
//! leanXMSS signature.
//!
//! What changes from gloas's rule ([`super::attestation`]):
//!
//! - There is one attestation subnet and no aggregate topic (EIP-8558), so
//!   every vote reaches the node here, and an accepted one goes both to fork
//!   choice and to the pool the block producer packs from.
//! - The committees come from the voted block's post-state processed to the
//!   target epoch (consensus-specs #6108). A PQ state holds the attesting sets
//!   of three epochs only, so a vote whose block's state no longer holds the
//!   target epoch's is ignored.
//! - A vote whose target is before the upgrade is ignored: no block may
//!   include one.
//!
//! Deviations from the specification are [`super::attestation`]'s: a voted
//! block without a stored post-state is `IGNORE` rather than `REJECT`, since
//! it is still importing, and the ancestry rules read the voted block's own
//! `block_roots`, except for a finalized checkpoint past their window, which
//! [`super::vote_descends_from_finalized`] answers from the voted state's own
//! justification record or fork choice's block tree.
//!
//! # A state that left the cache
//!
//! The store keeps a few dozen states in memory, and a vote can name a block
//! whose state has left them: at PQ no aggregate brings such a vote back, so
//! ignoring it would lose it. The state is read back from storage instead
//! ([`stored_state`]), on the blocking thread these rules run on. What that
//! can cost is bounded by three things: the caller's permits, one per check
//! under way; the store, which rebuilds a state once however many checks wait
//! for it; and [`verify_ahead_of_state_work`], which verifies the signature
//! first when the voted block's state would have to be rebuilt or advanced, so
//! only an attester can ask for that, and one has one vote an epoch.

use std::sync::Arc;

use ethlambda_storage::CacheKey;

use super::attestation::SeenAttestations;
use super::execution_payload_bid::advanced_checkpoint_state;
use super::{
    IgnoreReason, Outcome, RejectReason, ancestor_at, is_current_or_previous_epoch, is_future_slot,
    verify_attestation_payload_status, vote_descends_from_finalized,
};
use crate::beacon::config::Config;
use crate::beacon::constants::DOMAIN_BEACON_ATTESTER;
use crate::beacon::containers::{BeaconState, pq};
use crate::beacon::fork::ForkName;
use crate::beacon::fork_choice::{self, Store};
use crate::beacon::helpers::accessors::{CommitteeCacheExt, get_current_epoch};
use crate::beacon::helpers::misc::{compute_epoch_at_slot, compute_start_slot_at_epoch};
use crate::beacon::helpers::pq as pq_helpers;
use crate::beacon::preset;
use crate::beacon::primitives::{CommitteeIndex, Epoch, HashTreeRoot as _, Root, Slot, XmssPubkey};

/// PQ's `compute_subnet_for_attestation` (EIP-8558), over
/// `ATTESTATION_SUBNET_COUNT_IZAR` subnets: subnet 0 for every attestation
/// while that is one.
pub fn compute_subnet_for_attestation(
    committees_per_slot: u64,
    slot: Slot,
    committee_index: CommitteeIndex,
    config: &Config,
) -> u64 {
    let slots_since_epoch_start = slot % preset::slots_per_epoch();
    let committees_since_epoch_start = committees_per_slot.saturating_mul(slots_since_epoch_start);
    committees_since_epoch_start.saturating_add(committee_index)
        % config.attestation_subnet_count_izar.0.max(1)
}

/// The conditions that read only the message, the clock and the seen cache,
/// up to the epoch rules, which the specification runs before any committee
/// is read. The voted block's two rules sit among them in the specification;
/// they need the store, so [`stateful_checks`] runs them first.
///
/// `Err` carries the verdict; `Ok` sends the attestation on to
/// [`stateful_checks`].
pub fn cheap_checks(
    seen: &SeenAttestations,
    store: &Store,
    attestation: &pq::SingleAttestation,
    now_ms: u64,
) -> Result<(), Outcome> {
    let config = store.config();
    let data = &attestation.data;
    let target_epoch = data.target.epoch;

    // [IGNORE] No other valid attestation seen for this target epoch and
    // validator.
    if seen.contains(target_epoch, attestation.attester_index) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    // [New in Gloas:EIP7732] [REJECT] The attestation's data index is 0 or 1.
    if data.index > 1 {
        return Err(Outcome::Reject(RejectReason::DataIndexOutOfRange));
    }
    // [IGNORE] Not from a future slot.
    if is_future_slot(&config, data.slot, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::FutureSlot));
    }
    // [IGNORE] The current or the previous epoch.
    let attestation_epoch = compute_epoch_at_slot(data.slot);
    if !is_current_or_previous_epoch(&config, attestation_epoch, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::OutsideEpochWindow));
    }
    // [REJECT] The epoch matches its target.
    if target_epoch != attestation_epoch {
        return Err(Outcome::Reject(RejectReason::EpochMismatch));
    }
    // [New in PQ:EIP8558] [IGNORE] For the upgrade epoch or later.
    if target_epoch < config.fork_epoch(ForkName::Pq) {
        return Err(Outcome::Ignore(IgnoreReason::BeforePqUpgrade));
    }
    Ok(())
}

/// The conditions that need states. Runs on a blocking thread.
pub fn stateful_checks(
    store: &Store,
    attestation: &pq::SingleAttestation,
    subnet_id: u64,
) -> Outcome {
    match stateful_rules(store, attestation, subnet_id) {
        Ok(_pubkey) => Outcome::Accept,
        Err(outcome) => outcome,
    }
}

/// [`stateful_checks`], answering `Ok` with the key the signature verified
/// under where that answers [`Outcome::Accept`]: what the vote is pooled
/// with, so a block producer whose state has the same key for the attester
/// does not verify it again.
pub fn stateful_rules(
    store: &Store,
    attestation: &pq::SingleAttestation,
    subnet_id: u64,
) -> Result<XmssPubkey, Outcome> {
    judge(store, attestation, Some(subnet_id)).map(|(pubkey, _)| pubkey)
}

/// [`stateful_rules`] for a vote this node publishes itself, which has no
/// subnet yet: every rule but the subnet's, and the subnet the vote belongs
/// on with the attester's key.
pub fn submission_rules(
    store: &Store,
    attestation: &pq::SingleAttestation,
) -> Result<(XmssPubkey, u64), Outcome> {
    judge(store, attestation, None)
}

/// The stateful rules, with the subnet's checked when `subnet_id` names the
/// one the vote arrived on.
fn judge(
    store: &Store,
    attestation: &pq::SingleAttestation,
    subnet_id: Option<u64>,
) -> Result<(XmssPubkey, u64), Outcome> {
    let data = &attestation.data;
    let target_epoch = data.target.epoch;
    let block_root = data.beacon_block_root;
    let config = store.config();

    // [IGNORE] The block being voted for has been seen.
    if !store.has_block(&block_root) {
        return Err(Outcome::Ignore(IgnoreReason::UnknownBlock));
    }
    // [REJECT] It passes validation: see the module documentation. Only
    // whether its state is stored, since a block being imported is what this
    // answer waits for.
    match store.has_state(&block_root) {
        Ok(true) => {}
        Ok(false) => return Err(Outcome::Ignore(IgnoreReason::StateUnavailable)),
        Err(_) => return Err(Outcome::Ignore(IgnoreReason::Internal)),
    }

    // The committees of the target epoch, from the voted block's state
    // processed to it.
    let verified = verify_ahead_of_state_work(store, attestation, &config)?;
    let voted_state = stored_state(store, block_root)?;
    // [New in Izar:EIP8558] [IGNORE] The voted block's state holds the
    // attesting set of the target epoch.
    if target_epoch + 1 < get_current_epoch(&voted_state) {
        return Err(Outcome::Ignore(IgnoreReason::OutsideEpochWindow));
    }
    let state = if get_current_epoch(&voted_state) < target_epoch {
        match advanced_checkpoint_state(store, target_epoch, block_root, voted_state.clone()) {
            Some(state) => state,
            None => return Err(Outcome::Ignore(IgnoreReason::StateUnavailable)),
        }
    } else {
        voted_state.clone()
    };

    let committees = store.committee_cache();
    let epoch_committees = committees.committees(&state, target_epoch);
    // [REJECT] The committee index is within range.
    if attestation.committee_index >= epoch_committees.committees_per_slot() {
        return Err(Outcome::Reject(RejectReason::CommitteeIndex));
    }
    // [REJECT] The correct subnet.
    let expected_subnet = compute_subnet_for_attestation(
        epoch_committees.committees_per_slot(),
        data.slot,
        attestation.committee_index,
        &config,
    );
    if subnet_id.is_some_and(|subnet_id| subnet_id != expected_subnet) {
        return Err(Outcome::Reject(RejectReason::WrongSubnet));
    }
    // [REJECT] The attester, of the core or the orbit, is a member of the
    // named committee.
    let Ok(committee) = epoch_committees.committee(data.slot, attestation.committee_index) else {
        // Both were just checked against this same `epoch_committees`.
        return Err(Outcome::Ignore(IgnoreReason::Internal));
    };
    if !committee.contains(&attestation.attester_index) {
        return Err(Outcome::Reject(RejectReason::NotInCommittee));
    }

    // [Modified in PQ:EIP8530] [REJECT] The attester's leanXMSS signature.
    let Ok(pubkey) = pq_helpers::validator_xmss_pubkey(&state, attestation.attester_index) else {
        return Err(Outcome::Reject(RejectReason::UnknownValidator));
    };
    if verified != Some(pubkey) && !signed_by(&state, &pubkey, attestation) {
        return Err(Outcome::Reject(RejectReason::BadSignature));
    }

    // [REJECT] The target is the voted block's ancestor at the target epoch.
    let target_start_slot = compute_start_slot_at_epoch(target_epoch);
    let Some(checkpoint_block) = ancestor_at(&voted_state, block_root, target_start_slot) else {
        return Err(Outcome::Ignore(IgnoreReason::AncestryUnknown));
    };
    if checkpoint_block != data.target.root {
        return Err(Outcome::Reject(RejectReason::TargetNotAncestor));
    }
    // [IGNORE] The finalized checkpoint is the voted block's ancestor.
    vote_descends_from_finalized(store, &voted_state, block_root)?;

    // [New in Gloas:EIP7732] The attested payload status is consistent with
    // the block's execution payload.
    verify_attestation_payload_status(store, data)?;
    Ok((pubkey, expected_subnet))
}

/// Whether `attestation` carries `pubkey`'s signature over its data, under the
/// domain `state` gives its target epoch.
fn signed_by(
    state: &BeaconState,
    pubkey: &XmssPubkey,
    attestation: &pq::SingleAttestation,
) -> bool {
    pq_helpers::verify_xmss_signed_root(
        state,
        pubkey,
        attestation.data.hash_tree_root(),
        DOMAIN_BEACON_ATTESTER,
        Some(attestation.data.target.epoch),
        &attestation.signature,
    )
}

/// Verifies the signature before the voted block's state is rebuilt from
/// storage or advanced to the target epoch, so a forged vote cannot ask for
/// either. `Ok(Some)` is the key it verified under, which the caller need not
/// verify again; `Ok(None)` leaves the signature to the caller, since the state
/// it needs costs nothing to read.
///
/// Our own ordering, not the specification's. A key never changes hands within
/// one chain, so where the voted block's state is at hand its own key answers,
/// and a bad signature is `REJECT`. Where it is not, the head's key stands in
/// for it. The two can differ only if they are on different branches, which is
/// not the sender's fault, so a signature that key does not verify is `IGNORE`.
fn verify_ahead_of_state_work(
    store: &Store,
    attestation: &pq::SingleAttestation,
    config: &Config,
) -> Result<Option<XmssPubkey>, Outcome> {
    let target_epoch = attestation.data.target.epoch;
    let root = attestation.data.beacon_block_root;
    let (state, otherwise) = match store.cached_state(CacheKey::BlockState(root)) {
        Some(state) if is_ready(store, &state, target_epoch, root) => return Ok(None),
        Some(state) if matches!(*state, BeaconState::Pq(_)) => {
            (state, Outcome::Reject(RejectReason::BadSignature))
        }
        // From before the upgrade, which is what gives the attester its key.
        // Only the last blocks before the fork are such, and each is advanced
        // across it once.
        Some(_) => return Ok(None),
        None => match fork_choice::get_head_state(store, config) {
            Ok(state) => (state, Outcome::Ignore(IgnoreReason::StateUnavailable)),
            Err(_) => return Err(Outcome::Ignore(IgnoreReason::StateUnavailable)),
        },
    };
    match pq_helpers::validator_xmss_pubkey(&state, attestation.attester_index) {
        Ok(pubkey) if signed_by(&state, &pubkey, attestation) => Ok(Some(pubkey)),
        _ => Err(otherwise),
    }
}

/// Whether `state`, the post-state of the block at `root`, answers for
/// `target_epoch` without being advanced, or has been already.
fn is_ready(store: &Store, state: &BeaconState, target_epoch: Epoch, root: Root) -> bool {
    get_current_epoch(state) >= target_epoch
        || store
            .cached_state(CacheKey::CheckpointState {
                epoch: target_epoch,
                root,
            })
            .is_some()
}

/// The post-state of the block at `root`, from the cache or read back from
/// storage: see the module documentation for what bounds the second.
fn stored_state(store: &Store, root: Root) -> Result<Arc<BeaconState>, Outcome> {
    match store.get_state(&root) {
        Ok(Some(state)) => Ok(state),
        Ok(None) => Err(Outcome::Ignore(IgnoreReason::StateUnavailable)),
        // Logged where the read failed.
        Err(_) => Err(Outcome::Ignore(IgnoreReason::Internal)),
    }
}

/// [`cheap_checks`] then [`stateful_checks`], for callers with no reason to
/// split them, such as the Beacon API's pool.
pub fn validate(
    seen: &SeenAttestations,
    store: &Store,
    attestation: &pq::SingleAttestation,
    subnet_id: u64,
    now_ms: u64,
) -> Outcome {
    if let Err(outcome) = cheap_checks(seen, store, attestation, now_ms) {
        return outcome;
    }
    stateful_checks(store, attestation, subnet_id)
}
