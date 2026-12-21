//! `beacon_attestation_{subnet_id}` gossip validation: electra's modified
//! `validate_beacon_attestation_gossip` (`specs/electra/p2p-interface.md`),
//! which fulu inherits unchanged, and gloas's modification of it
//! (`specs/gloas/p2p-interface.md`), picked by the attestation's slot since
//! gloas keeps [`SingleAttestation`].
//!
//! EIP-7549 replaced the wire type for this topic with [`SingleAttestation`]:
//! one attester's vote, with its committee named explicitly
//! (`committee_index`) rather than inferred from the bit position in a
//! committee-scoped bitfield. This module, like the specification's own
//! modified function, only ever sees that shape; a pre-electra,
//! phase0-shaped attestation on this topic is not this module's problem; see
//! the design spec's split for where that answers `Ignore(NoConsumer)`
//! instead.
//!
//! # Deviations from the specification
//!
//! Both are shared with [`super::aggregate`], which explains them in more
//! depth:
//!
//! - **"Block passes validation" becomes "post-state is cached"**: an
//!   uncached vote-block state is [`IgnoreReason::StateUnavailable`], not
//!   the specification's `REJECT`. The vector this cannot satisfy
//!   (`reject_block_failed_validation`) is skipped, not forced to pass.
//! - **The attester's signature is checked before any committee
//!   derivation.** The specification checks committee membership first;
//!   this checks the pubkey-only signature first instead, so a forged
//!   attestation cannot force [`store.committee_cache()`](crate::beacon::fork_choice::Store::committee_cache)
//!   to derive a shuffling it did not need to.
//! - **Ancestry through the vote state's own `block_roots`**
//!   ([`super::ancestor_at`]), not a `Store::block_index` scan: the vote
//!   state's own history reaches back to the target checkpoint, and to the
//!   finalized one while finality keeps within `SLOTS_PER_HISTORICAL_ROOT`
//!   slots of the vote. Past that, the finalized checkpoint is answered by
//!   [`super::vote_descends_from_finalized`].
//!
//! # Seen state
//!
//! [`SeenAttestations`] is this module's copy of the specification's
//! `Seen.attestation_validator_epochs`: bounded by capacity like every other
//! seen cache in this crate (see [`super::SeenBlocks`]), rather than pruned
//! on finality.

use std::num::NonZeroUsize;

use lru::LruCache;

use super::signatures::{self, Collect, Signatures, Unverified};
use super::{
    IgnoreReason, Outcome, RejectReason, ancestor_at, is_current_or_previous_epoch, is_future_slot,
    is_gloas_slot, verify_attestation_payload_status, vote_descends_from_finalized,
};
use crate::beacon::bls;
use crate::beacon::config::Config;
use crate::beacon::constants::DOMAIN_BEACON_ATTESTER;
use crate::beacon::containers::electra::SingleAttestation;
use crate::beacon::fork_choice::Store;
use crate::beacon::helpers::accessors::CommitteeCacheExt;
use crate::beacon::helpers::accessors::get_domain_from_schedule;
use crate::beacon::helpers::misc::{
    compute_epoch_at_slot, compute_signing_root, compute_start_slot_at_epoch,
};
use crate::beacon::preset;
use crate::beacon::primitives::{CommitteeIndex, Epoch, HashTreeRoot as _, Slot, ValidatorIndex};
use ethlambda_storage::CacheKey;

/// Accepted subnet attestations by `(target_epoch, attester_index)`.
///
/// Bounded by capacity, like [`super::SeenBlocks`], rather than pruned on
/// finality: the capacity is the caller's (`ethlambda-p2p` defines the
/// constant, next to its other seen-cache sizes).
pub struct SeenAttestations(LruCache<(Epoch, ValidatorIndex), ()>);

impl SeenAttestations {
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self(LruCache::new(capacity))
    }

    /// Read-only ([`LruCache::contains`] does not touch recency), so
    /// [`cheap_checks`] can use it without mutating anything on a message
    /// that turns out invalid.
    fn contains(&self, target_epoch: Epoch, attester_index: ValidatorIndex) -> bool {
        self.0.contains(&(target_epoch, attester_index))
    }

    /// Record an accepted attestation. Returns `false`, recording nothing,
    /// when its attester is already recorded for the target epoch: the same
    /// race [`super::aggregate::SeenAggregates::record`] documents can land
    /// two racing `Accept`s here too, and this settles the second as
    /// `Ignore(AlreadySeen)` rather than double-recording.
    pub fn record(&mut self, attestation: &SingleAttestation) -> bool {
        let key = (attestation.data.target.epoch, attestation.attester_index);
        if self.0.contains(&key) {
            return false;
        }
        self.0.put(key, ());
        true
    }
}

/// `validator.md`'s `compute_subnet_for_attestation`, kept here rather than
/// imported from `ethlambda-p2p` (which has its own copy, used for a
/// validator's own gossip publication): the dependency between the two
/// crates only runs one way, `ethlambda-p2p` depends on
/// `ethlambda-state-transition`, so this side cannot reach across to reuse
/// it.
///
/// `committees_per_slot` is the caller's, since it is a function of the
/// state at the attestation's epoch and this function holds no state.
///
/// Public for the Beacon API, which computes the subnet of each attestation a
/// validator client submits before publishing it.
pub fn compute_subnet_for_attestation(
    committees_per_slot: u64,
    slot: Slot,
    committee_index: CommitteeIndex,
    config: &Config,
) -> u64 {
    let slots_since_epoch_start = slot % preset::slots_per_epoch();
    let committees_since_epoch_start = committees_per_slot.saturating_mul(slots_since_epoch_start);
    committees_since_epoch_start.saturating_add(committee_index) % config.attestation_subnet_count
}

/// The conditions that read only the message, the clock and the seen cache.
///
/// `Err` carries the verdict; `Ok` sends the attestation on to
/// [`stateful_checks`].
pub fn cheap_checks(
    seen: &SeenAttestations,
    store: &Store,
    attestation: &SingleAttestation,
    now_ms: u64,
) -> Result<(), Outcome> {
    let config = store.config();
    let data = &attestation.data;
    let target_epoch = data.target.epoch;

    // [Modified in Electra:EIP7549] [IGNORE] No other valid attestation seen
    // for this target epoch and validator.
    if seen.contains(target_epoch, attestation.attester_index) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    if is_gloas_slot(&config, data.slot) {
        // [New in Gloas:EIP7732] [REJECT] `data.index` is 0 or 1: it is the
        // payload-present flag now.
        if data.index > 1 {
            return Err(Outcome::Reject(RejectReason::DataIndexOutOfRange));
        }
    } else if data.index != 0 {
        // [New in Electra:EIP7549] [REJECT] `data.index` is zero: the committee
        // now travels in `committee_index` instead.
        return Err(Outcome::Reject(RejectReason::NonZeroDataIndex));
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
    Ok(())
}

/// The conditions that need the voted block's state. Runs on a blocking
/// thread. See [`super::aggregate::stateful_checks`] for why this reads the
/// vote block's own cached post-state rather than the head's, and why the
/// pubkey-only signature check runs before any committee derivation.
pub fn stateful_checks(store: &Store, attestation: &SingleAttestation, subnet_id: u64) -> Outcome {
    match stateful_checks_checked(store, attestation, subnet_id) {
        Ok(_) => Outcome::Accept,
        Err(outcome) => outcome,
    }
}

/// [`stateful_checks`], answering an accepted attestation with what its
/// checks established ([`CheckedAttestation`]): its committee position, which
/// the attestation pool keys its vote by, and its verified signature, which
/// the pool sums without checking it again.
pub fn stateful_checks_checked(
    store: &Store,
    attestation: &SingleAttestation,
    subnet_id: u64,
) -> Result<CheckedAttestation, Outcome> {
    let beacon_block_root = attestation.data.beacon_block_root;

    // [IGNORE] The block being voted for has been seen.
    if !store.has_block(&beacon_block_root) {
        return Err(Outcome::Ignore(IgnoreReason::UnknownBlock));
    }
    let Some(state) = store.cached_state(CacheKey::BlockState(beacon_block_root)) else {
        return Err(Outcome::Ignore(IgnoreReason::StateUnavailable));
    };

    checks_against_vote_state(store, &state, attestation, Some(subnet_id))
}

/// What [`checks_against_vote_state`] establishes about an attestation it
/// accepts: the subnet it belongs on, the attester's place in its committee,
/// which the attestation pool keys its signature slots by, and the signature
/// as its pairing verified it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedAttestation {
    pub subnet_id: u64,
    pub committee_position: usize,
    pub committee_len: usize,
    /// `attestation.signature`, verified against the attester's key: only a
    /// pairing makes one, so the pool can add it to its sums unchecked.
    pub signature: bls::CheckedSignature,
}

/// [`stateful_checks`] after the voted block's state has been found: the
/// signature, the committee, the subnet, ancestry to the target and to the
/// finalized checkpoint, and gloas's payload-status rule, in that order.
///
/// Shared with the Beacon API, which validates a validator client's
/// submissions by the same rules gossip applies to a peer's, so the two
/// cannot drift. `state` must be `attestation.data.beacon_block_root`'s
/// post-state. `subnet_id` is the topic a gossip message arrived on, checked
/// against the computed one; `None` (a submission, which names no topic)
/// skips that check, and the computed subnet is returned either way.
pub fn checks_against_vote_state(
    store: &Store,
    state: &crate::beacon::containers::BeaconState,
    attestation: &SingleAttestation,
    subnet_id: Option<u64>,
) -> Result<CheckedAttestation, Outcome> {
    let verified = attester_signature(store, state, attestation)?;
    checks_after_signature(store, state, attestation, verified, subnet_id)
}

/// Proof that an attestation's signature verified against the voted block's
/// state, carrying the signature as its pairing verified it: what
/// [`checks_after_signature`] takes, so nothing derives a committee for an
/// attestation whose signature has not verified. Only a pairing makes one:
/// [`attester_signature`]'s, or the batch [`settle_attesters`] runs.
#[derive(Debug)]
pub struct AttesterVerified(bls::CheckedSignature);

/// The first stage of [`checks_against_vote_state`]: the attester is known,
/// and its signature verifies. Its failure is the exact verdict.
pub fn attester_signature(
    store: &Store,
    state: &crate::beacon::containers::BeaconState,
    attestation: &SingleAttestation,
) -> Result<AttesterVerified, Outcome> {
    // `bls::verify`'s check.
    let set = attester_signature_set(store, state, attestation)?;
    let checked = set
        .verify_checked()
        .ok_or(Outcome::Reject(RejectReason::BadSignature))?;
    Ok(AttesterVerified(checked))
}

/// An attester's signature check collected by
/// [`attester_signature_unverified`], waiting for [`settle_attesters`].
#[must_use = "an unverified attester is usable only once `settle_attesters` has verified it"]
pub struct UnverifiedAttester(Unverified<()>);

/// [`attester_signature`] for a submitted attestation, its signature check
/// collected rather than run, for the Beacon API to verify a whole batch's
/// signatures together ([`settle_attesters`]) before any of them goes on to
/// [`checks_after_signature`]. That keeps an unauthenticated attestation from
/// costing a committee derivation, as the order
/// [`checks_against_vote_state`] runs its rules in does.
///
/// An `Err` is reached before the signature is checked (an unknown attester,
/// or a key or signature that does not decode); the caller still runs
/// [`attester_signature`] for it (see [`super::signatures`]), which needs no
/// pairing to fail the same way.
pub fn attester_signature_unverified(
    store: &Store,
    state: &crate::beacon::containers::BeaconState,
    attestation: &SingleAttestation,
) -> Result<UnverifiedAttester, Outcome> {
    let set = attester_signature_set(store, state, attestation)?;
    let mut signatures = Collect::default();
    signatures.check(Some(set), Outcome::Reject(RejectReason::BadSignature))?;
    Ok(UnverifiedAttester(signatures.hold(())))
}

/// Every attester's signature check verified together, in one pairing batch
/// ([`signatures::settle_checked`], falling back to one check at a time only
/// when it fails): for each, in order, the proof [`checks_after_signature`]
/// takes, or the exact verdict [`attester_signature`] would have given.
pub fn settle_attesters(items: Vec<UnverifiedAttester>) -> Vec<Result<AttesterVerified, Outcome>> {
    let items = items.into_iter().map(|item| item.0).collect();
    signatures::settle_checked(items)
        .into_iter()
        .map(|settled| {
            let ((), checked) = settled?;
            match checked[..] {
                [signature] => Ok(AttesterVerified(signature)),
                // `attester_signature_unverified` collects exactly one check.
                _ => Err(Outcome::Ignore(IgnoreReason::Internal)),
            }
        })
        .collect()
}

/// The attester's signature check, resolved short of its pairing: the
/// attester's registry key, the signing root under the target epoch's
/// domain, and the signature, each validated. `Err` when the attester is not
/// in the registry or a key or the signature does not decode, which no
/// pairing could save.
fn attester_signature_set(
    store: &Store,
    state: &crate::beacon::containers::BeaconState,
    attestation: &SingleAttestation,
) -> Result<bls::SignatureSet, Outcome> {
    let data = &attestation.data;
    let config = store.config();

    // The pubkey-only signature, before any committee derivation, under the
    // schedule's domain: the voted block's state may predate the target's fork.
    let Ok(attester) = state.validator(attestation.attester_index) else {
        return Err(Outcome::Reject(RejectReason::UnknownValidator));
    };
    let domain =
        get_domain_from_schedule(&config, state, DOMAIN_BEACON_ATTESTER, data.target.epoch);
    let signing_root = compute_signing_root(data.hash_tree_root(), domain);
    let attester_key = bls::IndexedPubkey {
        index: attestation.attester_index,
        pubkey: attester.pubkey,
    };
    bls::SignatureSet::single(&attester_key, signing_root, &attestation.signature)
        .ok_or(Outcome::Reject(RejectReason::BadSignature))
}

/// The rest of [`checks_against_vote_state`], for an attestation whose
/// signature verified: the committee, the subnet, ancestry to the target and
/// to the finalized checkpoint, and gloas's payload-status rule. Checks no
/// signature, so its verdict is exact.
pub fn checks_after_signature(
    store: &Store,
    state: &crate::beacon::containers::BeaconState,
    attestation: &SingleAttestation,
    verified: AttesterVerified,
    subnet_id: Option<u64>,
) -> Result<CheckedAttestation, Outcome> {
    let data = &attestation.data;
    let beacon_block_root = data.beacon_block_root;
    let target_epoch = data.target.epoch;
    let config = store.config();

    // Committees for the target epoch, through the shared cache.
    let committees = store.committee_cache();
    let epoch_committees = committees.committees(state, target_epoch);
    // [REJECT] The committee index is within range.
    if attestation.committee_index >= epoch_committees.committees_per_slot() {
        return Err(Outcome::Reject(RejectReason::CommitteeIndex));
    }
    // [New in Electra:EIP7549] [REJECT] The correct subnet.
    let expected_subnet = compute_subnet_for_attestation(
        epoch_committees.committees_per_slot(),
        data.slot,
        attestation.committee_index,
        &config,
    );
    if subnet_id.is_some_and(|subnet_id| subnet_id != expected_subnet) {
        return Err(Outcome::Reject(RejectReason::WrongSubnet));
    }
    let Ok(committee) = epoch_committees.committee(data.slot, attestation.committee_index) else {
        // `committee_index` and `data.slot`'s epoch were both just checked
        // against this same `epoch_committees`, so this cannot fail.
        return Err(Outcome::Ignore(IgnoreReason::Internal));
    };
    // [New in Electra:EIP7549] [REJECT] The attester is a member of the
    // named committee.
    let Some(committee_position) = committee
        .iter()
        .position(|&member| member == attestation.attester_index)
    else {
        return Err(Outcome::Reject(RejectReason::NotInCommittee));
    };
    let committee_len = committee.len();

    // Ancestry, via the vote state's own history.
    let target_start_slot = compute_start_slot_at_epoch(target_epoch);
    // [REJECT] The target is the vote block's ancestor at the target epoch.
    let Some(checkpoint_block) = ancestor_at(state, beacon_block_root, target_start_slot) else {
        return Err(Outcome::Ignore(IgnoreReason::AncestryUnknown));
    };
    if checkpoint_block != data.target.root {
        return Err(Outcome::Reject(RejectReason::TargetNotAncestor));
    }
    // [IGNORE] The finalized checkpoint is an ancestor of the vote block.
    vote_descends_from_finalized(store, state, beacon_block_root)?;

    // [New in Gloas:EIP7732] The attested payload status is consistent with the
    // block's execution payload.
    if is_gloas_slot(&store.config(), data.slot) {
        verify_attestation_payload_status(store, data)?;
    }

    Ok(CheckedAttestation {
        signature: verified.0,
        subnet_id: expected_subnet,
        committee_position,
        committee_len,
    })
}

/// `cheap_checks` then `stateful_checks`, for callers with no reason to
/// split them, such as the spec vectors.
pub fn validate(
    seen: &SeenAttestations,
    store: &Store,
    attestation: &SingleAttestation,
    subnet_id: u64,
    now_ms: u64,
) -> Outcome {
    if let Err(outcome) = cheap_checks(seen, store, attestation, now_ms) {
        return outcome;
    }
    stateful_checks(store, attestation, subnet_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::gossip::test_support::{seen_attestations, slot_start_ms, store};
    use crate::beacon::primitives::Root;

    fn capacity(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).expect("non-zero")
    }

    fn attestation_at(
        target_epoch: Epoch,
        attester_index: ValidatorIndex,
        committee_index: CommitteeIndex,
    ) -> SingleAttestation {
        SingleAttestation {
            committee_index,
            attester_index,
            data: crate::beacon::containers::shared::AttestationData {
                slot: compute_start_slot_at_epoch(target_epoch),
                index: 0,
                beacon_block_root: Root::repeat_byte(1),
                source: Default::default(),
                target: crate::beacon::containers::shared::Checkpoint {
                    epoch: target_epoch,
                    root: Root::repeat_byte(2),
                },
            },
            signature: Default::default(),
        }
    }

    // -- SeenAttestations ----------------------------------------------------

    #[test]
    fn the_first_attestation_for_an_epoch_and_attester_is_recorded_once() {
        let mut seen = seen_attestations();
        let first = attestation_at(3, 7, 0);
        assert!(!seen.contains(3, 7));
        assert!(seen.record(&first));
        assert!(seen.contains(3, 7));
        // A second attestation from the same attester and epoch, even with
        // different data, is already seen.
        let second = attestation_at(3, 7, 1);
        assert!(!seen.record(&second));
    }

    #[test]
    fn a_different_attester_or_epoch_is_recorded_independently() {
        let mut seen = seen_attestations();
        assert!(seen.record(&attestation_at(3, 1, 0)));
        assert!(seen.record(&attestation_at(3, 2, 0)));
        assert!(seen.record(&attestation_at(4, 1, 0)));
    }

    #[test]
    fn the_cache_forgets_its_oldest_entry_past_capacity() {
        let mut seen = SeenAttestations::new(capacity(2));
        seen.record(&attestation_at(1, 1, 0));
        seen.record(&attestation_at(1, 2, 0));
        seen.record(&attestation_at(1, 3, 0));
        assert!(!seen.contains(1, 1));
        assert!(seen.contains(1, 3));
    }

    // -- compute_subnet_for_attestation --------------------------------------

    #[test]
    fn an_attestation_maps_to_its_subnet() {
        let config = Config::mainnet();
        assert_eq!(compute_subnet_for_attestation(4, 0, 0, &config), 0);
        assert_eq!(compute_subnet_for_attestation(4, 0, 2, &config), 2);
        assert_eq!(compute_subnet_for_attestation(4, 1, 0, &config), 4);
        assert_eq!(compute_subnet_for_attestation(4, 1, 3, &config), 7);
    }

    #[test]
    fn the_subnet_mapping_wraps_at_the_subnet_count() {
        let config = Config::mainnet();
        let count = config.attestation_subnet_count;
        assert_eq!(compute_subnet_for_attestation(count, 1, 0, &config), 0);
    }

    // -- cheap_checks --------------------------------------------------------

    #[test]
    fn an_already_seen_attester_and_epoch_is_ignored() {
        let store = store(0);
        let mut seen = seen_attestations();
        let attestation = attestation_at(0, 1, 0);
        seen.record(&attestation);
        let now = slot_start_ms(&store, 0);
        assert_eq!(
            cheap_checks(&seen, &store, &attestation, now),
            Err(Outcome::Ignore(IgnoreReason::AlreadySeen))
        );
    }

    #[test]
    fn a_nonzero_data_index_is_rejected() {
        let store = store(0);
        let seen = seen_attestations();
        let mut attestation = attestation_at(0, 1, 0);
        attestation.data.index = 1;
        let now = slot_start_ms(&store, 0);
        assert_eq!(
            cheap_checks(&seen, &store, &attestation, now),
            Err(Outcome::Reject(RejectReason::NonZeroDataIndex))
        );
    }

    #[test]
    fn a_future_slot_is_ignored() {
        let store = store(0);
        let seen = seen_attestations();
        let target_epoch = 5;
        let attestation = attestation_at(target_epoch, 1, 0);
        let slot = compute_start_slot_at_epoch(target_epoch);
        let too_early = slot_start_ms(&store, slot)
            - (crate::beacon::constants::MAXIMUM_GOSSIP_CLOCK_DISPARITY + 100);
        assert_eq!(
            cheap_checks(&seen, &store, &attestation, too_early),
            Err(Outcome::Ignore(IgnoreReason::FutureSlot))
        );
    }

    #[test]
    fn an_epoch_far_from_current_is_ignored() {
        let store = store(0);
        let seen = seen_attestations();
        // The attestation names a stale epoch; its own slot is safely in the
        // past (not a future slot), but the clock has since moved many
        // epochs ahead, so the epoch itself is no longer current or previous.
        let stale_epoch = 0;
        let attestation = attestation_at(stale_epoch, 1, 0);
        let now_epoch = 10;
        let now = slot_start_ms(&store, compute_start_slot_at_epoch(now_epoch));
        assert_eq!(
            cheap_checks(&seen, &store, &attestation, now),
            Err(Outcome::Ignore(IgnoreReason::OutsideEpochWindow))
        );
    }

    #[test]
    fn an_epoch_mismatched_with_the_slot_is_rejected() {
        let store = store(0);
        let seen = seen_attestations();
        let mut attestation = attestation_at(0, 1, 0);
        attestation.data.slot = crate::beacon::preset::slots_per_epoch();
        let now = slot_start_ms(&store, crate::beacon::preset::slots_per_epoch());
        assert_eq!(
            cheap_checks(&seen, &store, &attestation, now),
            Err(Outcome::Reject(RejectReason::EpochMismatch))
        );
    }

    // -- stateful_checks -------------------------------------------------

    #[test]
    fn a_vote_for_an_unseen_block_is_ignored() {
        let store = store(0);
        let attestation = attestation_at(0, 1, 0);
        assert_eq!(
            stateful_checks(&store, &attestation, 0),
            Outcome::Ignore(IgnoreReason::UnknownBlock)
        );
    }

    /// A vote cast in a fork's first slot while that slot has no block: the
    /// voted block, and so the state it is checked against, is still the
    /// previous fork's, but the vote is signed under the new fork's version.
    #[test]
    fn a_vote_across_a_fork_boundary_verifies_under_the_new_forks_version() {
        use crate::beacon::containers::shared::{AttestationData, Checkpoint, Fork};
        use crate::beacon::containers::{SignedBeaconBlock, electra};
        use crate::beacon::fork::ForkName;
        use crate::beacon::gossip::test_support::store_with_config;
        use crate::beacon::helpers::accessors::get_beacon_committee;
        use crate::beacon::helpers::misc::compute_domain;
        use crate::beacon::helpers::test_state::{sign_for, with_signing_validators_at};

        let fulu_epoch = 2;
        let config = Config::mainnet()
            .with_fork_epoch(ForkName::Electra, 0)
            .with_fork_epoch(ForkName::Fulu, fulu_epoch);
        let mut state = with_signing_validators_at(ForkName::Electra, 64);
        let pre_fork_slot = compute_start_slot_at_epoch(fulu_epoch) - 1;
        *state.slot_mut() = pre_fork_slot;
        *state.fork_mut() = Fork {
            previous_version: config.deneb_fork_version,
            current_version: config.electra_fork_version,
            epoch: 0,
        };
        state.apply_pending_mutations();

        let mut store = store_with_config(0, config.clone());
        let block_root = Root::repeat_byte(7);
        let block = SignedBeaconBlock::Electra(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: pre_fork_slot,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        });
        store
            .insert_pending_block(block_root, block)
            .expect("insert the voted block");
        store.cache_state(
            CacheKey::BlockState(block_root),
            std::sync::Arc::new(state.clone()),
        );

        let slot = compute_start_slot_at_epoch(fulu_epoch);
        let committee = get_beacon_committee(&state, slot, 0).expect("committee");
        let attester_index = committee[0];
        let data = AttestationData {
            slot,
            index: 0,
            beacon_block_root: block_root,
            source: Default::default(),
            target: Checkpoint {
                epoch: fulu_epoch,
                root: block_root,
            },
        };
        let domain = compute_domain(
            DOMAIN_BEACON_ATTESTER,
            config.fulu_fork_version,
            state.genesis_validators_root(),
        );
        let attestation = SingleAttestation {
            committee_index: 0,
            attester_index,
            signature: sign_for(
                attester_index as usize,
                compute_signing_root(data.hash_tree_root(), domain),
            ),
            data,
        };
        let committees_per_slot = store
            .committee_cache()
            .committees(&state, fulu_epoch)
            .committees_per_slot();
        let subnet_id = compute_subnet_for_attestation(committees_per_slot, slot, 0, &config);

        assert_eq!(
            stateful_checks(&store, &attestation, subnet_id),
            Outcome::Accept
        );
    }

    /// Once finality lags more than a `block_roots` window behind the vote,
    /// the vote state cannot name the finalized block, and fork choice's
    /// block tree answers instead. Every such vote used to be ignored, so a
    /// network whose finality stalled that long packed none of them.
    #[test]
    fn a_vote_past_the_finalized_blocks_window_is_judged_by_the_block_tree() {
        use crate::beacon::containers::shared::{AttestationData, Checkpoint};
        use crate::beacon::gossip::test_support::{PastTheWindow, votes_past_the_window};
        use crate::beacon::helpers::accessors::get_beacon_committee;
        use crate::beacon::helpers::test_state::sign_for;

        let PastTheWindow {
            store,
            state,
            epoch,
            slot,
            on_finalized_chain,
            off_finalized_chain,
        } = votes_past_the_window();
        let config = store.config();
        let attester_index = get_beacon_committee(&state, slot, 0).expect("committee")[0];
        let committees_per_slot = store
            .committee_cache()
            .committees(&state, epoch)
            .committees_per_slot();
        let subnet_id = compute_subnet_for_attestation(committees_per_slot, slot, 0, &config);
        let domain = get_domain_from_schedule(&config, &state, DOMAIN_BEACON_ATTESTER, epoch);
        let vote_for = |block_root: Root| {
            let data = AttestationData {
                slot,
                index: 0,
                beacon_block_root: block_root,
                source: Default::default(),
                target: Checkpoint {
                    epoch,
                    root: block_root,
                },
            };
            SingleAttestation {
                committee_index: 0,
                attester_index,
                signature: sign_for(
                    attester_index as usize,
                    compute_signing_root(data.hash_tree_root(), domain),
                ),
                data,
            }
        };

        assert_eq!(
            stateful_checks(&store, &vote_for(on_finalized_chain), subnet_id),
            Outcome::Accept
        );
        assert_eq!(
            stateful_checks(&store, &vote_for(off_finalized_chain), subnet_id),
            Outcome::Ignore(IgnoreReason::FinalizedNotAncestor)
        );
    }
}
