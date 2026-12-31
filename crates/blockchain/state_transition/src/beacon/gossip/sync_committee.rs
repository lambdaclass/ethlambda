//! Gossip validation for the altair `sync_committee_{subnet_id}` and
//! `sync_committee_contribution_and_proof` topics.
//!
//! The rules are the specification's `validate_sync_committee_message_gossip`
//! and the contribution-and-proof section of `specs/altair/p2p-interface.md`,
//! split by cost like [`super::payload_attestation`]'s: the `*_cheap_checks`
//! read the message, the clock and the seen caches; the `*_stateful_checks`
//! read the head state and verify signatures. Neither fulu nor gloas changes
//! the rules. The signing domain comes from the config's fork schedule at the
//! message's epoch (see [`crate::beacon::helpers::sync_committee`]).
//!
//! A deliberate departure from the specification:
//!
//! - The head state is read from the state cache, never rebuilt. A miss is
//!   `IGNORE`, like the other topics' uncached states, and so is a period the
//!   head state's committees cannot answer for ([`IgnoreReason::SyncCommitteeUnavailable`]).

use std::num::NonZeroUsize;
use std::sync::MutexGuard;

use ethlambda_storage::CacheKey;
use lru::LruCache;

use super::signatures::{Collect, Signatures, Unverified, VerifyNow, settle};
use super::{IgnoreReason, Outcome, RejectReason, is_current_slot};
use crate::beacon::bls;
use crate::beacon::config::Config;
use crate::beacon::constants::SYNC_COMMITTEE_SUBNET_COUNT;
use crate::beacon::containers::BeaconState;
use crate::beacon::containers::altair::{
    SignedContributionAndProof, SyncCommitteeMessage, sync_subcommittee_size,
};
use crate::beacon::fork_choice::Store;
use crate::beacon::helpers::sync_committee::{
    contribution_and_proof_signing_root, get_sync_subcommittee_pubkeys,
    is_sync_committee_aggregator, sync_committee_for_slot, sync_committee_message_signing_root,
    sync_committee_seats, sync_selection_proof_signing_root,
};
use crate::beacon::primitives::{Root, Slot, ValidatorIndex};
use crate::beacon::sync_committee_pool::{SharedSyncCommitteePool, SyncCommitteePool};

/// The pool behind `shared`, locked.
fn locked(shared: &SharedSyncCommitteePool) -> MutexGuard<'_, SyncCommitteePool> {
    shared.lock().expect("sync committee pool lock poisoned")
}

/// The first valid message per `(slot, validator index, subnet)`: the
/// specification's `seen.sync_message_validator_slots`. Bounded by capacity,
/// like [`super::SeenPayloadAttestations`], and by slot through
/// [`Self::prune_before`].
///
/// The key holds no block root: a second message from the same validator for
/// the same slot and subnet is ignored whatever root it signs.
///
/// The pool holds one of these, which is the node's own record of what it
/// admitted. Any other is a cache beside it, and reads the pool's first
/// ([`Self::with_shared_pool`]).
pub struct SeenSyncCommitteeMessages {
    keys: LruCache<(Slot, ValidatorIndex, u64), ()>,
    /// No key is for a slot before this one, `None` when none is held. A
    /// lower bound only (an evicted key may have been the oldest), so
    /// [`Self::prune_before`] scans only when a key may be due.
    oldest: Option<Slot>,
    /// The node's pool, asked before `keys`; see [`Self::with_shared_pool`].
    shared: Option<SharedSyncCommitteePool>,
}

impl SeenSyncCommitteeMessages {
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            keys: LruCache::new(capacity),
            oldest: None,
            shared: None,
        }
    }

    /// Ask `pool` first, whose record of what the node admitted is the
    /// authoritative one: the Beacon API admits through the pool alone, and a
    /// cache of fewer keys may have dropped one the pool still holds. So
    /// [`Self::contains`] takes the pool's lock, and must not be called by its
    /// holder. [`Self::record`] still records here alone.
    pub fn with_shared_pool(mut self, pool: SharedSyncCommitteePool) -> Self {
        self.shared = Some(pool);
        self
    }

    pub fn contains(&self, slot: Slot, validator_index: ValidatorIndex, subnet_id: u64) -> bool {
        self.shared
            .as_ref()
            .is_some_and(|pool| locked(pool).message_seen(slot, validator_index, subnet_id))
            || self.keys.contains(&(slot, validator_index, subnet_id))
    }

    /// The seen rule for a peer's copy of `message` on `subnet_id`, before its
    /// other checks: whether its key is taken, unless it is by that very
    /// message, admitted from the Beacon API and not yet with any peer. Such a
    /// copy goes on to its verdict, which relays it in that message's place
    /// ([`SyncCommitteePool::settle_gossip_message`]). The pool is read once
    /// for both, so no admission comes between them.
    pub fn ignores_copy(&self, message: &SyncCommitteeMessage, subnet_id: u64) -> bool {
        let (slot, validator_index) = (message.slot, message.validator_index);
        if let Some(shared) = &self.shared {
            let pool = locked(shared);
            if pool.holds_unbroadcast_message(message, subnet_id) {
                return false;
            }
            if pool.message_seen(slot, validator_index, subnet_id) {
                return true;
            }
        }
        self.keys.contains(&(slot, validator_index, subnet_id))
    }

    /// Record the first valid message for its key. Returns `false`, changing
    /// nothing, when one is already recorded.
    pub fn record(&mut self, slot: Slot, validator_index: ValidatorIndex, subnet_id: u64) -> bool {
        if self.keys.contains(&(slot, validator_index, subnet_id)) {
            return false;
        }
        self.keys.put((slot, validator_index, subnet_id), ());
        self.oldest = Some(self.oldest.map_or(slot, |oldest| oldest.min(slot)));
        true
    }

    /// Forget every key for a slot before `slot`. Returns at once when none
    /// can be.
    pub fn prune_before(&mut self, slot: Slot) {
        if !self.oldest.is_some_and(|oldest| oldest < slot) {
            return;
        }
        let stale: Vec<_> = self
            .keys
            .iter()
            .map(|(key, ())| *key)
            .filter(|&(key_slot, _, _)| key_slot < slot)
            .collect();
        for key in &stale {
            self.keys.pop(key);
        }
        self.oldest = self
            .keys
            .iter()
            .map(|(&(key_slot, _, _), ())| key_slot)
            .min();
    }
}

impl std::fmt::Debug for SeenSyncCommitteeMessages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeenSyncCommitteeMessages")
            .field("keys", &self.keys.len())
            .field("oldest", &self.oldest)
            .finish()
    }
}

/// A subcommittee's aggregation bits, packed into one word.
fn pack_bits(signed: &SignedContributionAndProof) -> u128 {
    let bits = &signed.message.contribution.aggregation_bits;
    (0..sync_subcommittee_size())
        .filter(|&index| bits.get(index).unwrap_or(false))
        .fold(0u128, |packed, index| packed | (1 << index))
}

/// Accepted contributions, keyed the way the specification's `Seen` keys them:
/// `sync_contribution_aggregator_slots` and `sync_contribution_data`.
///
/// Both are bounded by capacity, and by slot through [`Self::prune_before`].
/// See [`super::SeenAggregates`] for why capacity beats pruning on finality,
/// and for the race [`Self::record`] closes.
///
/// `sync_contribution_data` keeps each accepted participation mask apart: a
/// candidate is covered only when one earlier mask holds every one of its
/// bits, never by the union of several.
///
/// The pool's is the node's own record, and any other a cache beside it, as
/// with [`SeenSyncCommitteeMessages`].
pub struct SeenSyncContributions {
    aggregators: LruCache<(Slot, ValidatorIndex, u64), ()>,
    data: LruCache<(Slot, Root, u64), Vec<u128>>,
    /// No key of either map is for a slot before this one, `None` when none
    /// is held. A lower bound only, as in [`SeenSyncCommitteeMessages`].
    oldest: Option<Slot>,
    /// The node's pool, asked before the maps; see [`Self::with_shared_pool`].
    shared: Option<SharedSyncCommitteePool>,
}

impl SeenSyncContributions {
    pub fn new(aggregators: NonZeroUsize, data: NonZeroUsize) -> Self {
        Self {
            aggregators: LruCache::new(aggregators),
            data: LruCache::new(data),
            oldest: None,
            shared: None,
        }
    }

    /// Ask `pool` first, for the reason and with the caution
    /// [`SeenSyncCommitteeMessages::with_shared_pool`] gives.
    pub fn with_shared_pool(mut self, pool: SharedSyncCommitteePool) -> Self {
        self.shared = Some(pool);
        self
    }

    /// The two seen verdicts, in the specification's order: a superset already
    /// accepted for the same data, then an aggregator already accepted for the
    /// slot and subcommittee. The shared pool's, when there is one, then this
    /// cache's own. Read-only.
    pub fn verdict(&self, signed: &SignedContributionAndProof) -> Result<(), Outcome> {
        if let Some(pool) = &self.shared {
            locked(pool).contribution_seen(signed)?;
        }
        self.own_verdict(signed)
    }

    /// [`Self::verdict`] for a peer's copy of `signed`, before its other
    /// checks: `Ok` when it copies a contribution admitted from the Beacon API
    /// and not yet with any peer, as [`SeenSyncCommitteeMessages::ignores_copy`]
    /// does.
    pub fn verdict_on_copy(&self, signed: &SignedContributionAndProof) -> Result<(), Outcome> {
        if let Some(shared) = &self.shared {
            let pool = locked(shared);
            if pool.holds_unbroadcast_contribution(signed) {
                return Ok(());
            }
            pool.contribution_seen(signed)?;
        }
        self.own_verdict(signed)
    }

    /// [`Self::verdict`] from these maps alone.
    fn own_verdict(&self, signed: &SignedContributionAndProof) -> Result<(), Outcome> {
        let contribution = &signed.message.contribution;
        let bits = pack_bits(signed);
        let covered = self
            .data
            .peek(&(
                contribution.slot,
                contribution.beacon_block_root,
                contribution.subcommittee_index,
            ))
            .is_some_and(|seen| seen.iter().any(|prior| bits & !prior == 0));
        if covered {
            return Err(Outcome::Ignore(IgnoreReason::CoveredBits));
        }
        let aggregator_seen = self.aggregators.contains(&(
            contribution.slot,
            signed.message.aggregator_index,
            contribution.subcommittee_index,
        ));
        if aggregator_seen {
            return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
        }
        Ok(())
    }

    /// Whether one mask recorded for `signed`'s slot, root and subcommittee
    /// holds every one of its bits, leaving out those of `excluded`. From this
    /// cache alone.
    ///
    /// A mask is recorded once (an equal one is covered, so never recorded),
    /// so a recorded mask equal to an excluded contribution's is that
    /// contribution's, while it was recorded and not evicted since. Otherwise
    /// another one's is left out with it, and the answer errs towards `false`.
    pub fn covered_except<'a>(
        &self,
        signed: &SignedContributionAndProof,
        excluded: impl IntoIterator<Item = &'a SignedContributionAndProof>,
    ) -> bool {
        let contribution = &signed.message.contribution;
        let key = (
            contribution.slot,
            contribution.beacon_block_root,
            contribution.subcommittee_index,
        );
        let Some(seen) = self.data.peek(&key) else {
            return false;
        };
        let excluded: Vec<u128> = excluded.into_iter().map(pack_bits).collect();
        let bits = pack_bits(signed);
        seen.iter()
            .any(|&prior| bits & !prior == 0 && !excluded.contains(&prior))
    }

    /// Record an accepted contribution. Re-runs both seen verdicts, so of two
    /// validation tasks that both passed [`contribution_cheap_checks`] before
    /// either settled, only the first records. Returns `false`, recording
    /// nothing, for the second. Judged from this cache alone.
    pub fn record(&mut self, signed: &SignedContributionAndProof) -> bool {
        if self.own_verdict(signed).is_err() {
            return false;
        }
        let contribution = &signed.message.contribution;
        self.aggregators.put(
            (
                contribution.slot,
                signed.message.aggregator_index,
                contribution.subcommittee_index,
            ),
            (),
        );
        let key = (
            contribution.slot,
            contribution.beacon_block_root,
            contribution.subcommittee_index,
        );
        let bits = pack_bits(signed);
        match self.data.get_mut(&key) {
            Some(existing) => existing.push(bits),
            None => {
                self.data.put(key, vec![bits]);
            }
        }
        let slot = contribution.slot;
        self.oldest = Some(self.oldest.map_or(slot, |oldest| oldest.min(slot)));
        true
    }

    /// Forget every key for a slot before `slot`, in both maps. Returns at
    /// once when none can be.
    pub fn prune_before(&mut self, slot: Slot) {
        if !self.oldest.is_some_and(|oldest| oldest < slot) {
            return;
        }
        let stale: Vec<_> = self
            .aggregators
            .iter()
            .map(|(key, ())| *key)
            .filter(|&(key_slot, _, _)| key_slot < slot)
            .collect();
        for key in &stale {
            self.aggregators.pop(key);
        }
        let stale: Vec<_> = self
            .data
            .iter()
            .map(|(key, _)| *key)
            .filter(|&(key_slot, _, _)| key_slot < slot)
            .collect();
        for key in &stale {
            self.data.pop(key);
        }
        self.oldest = self
            .aggregators
            .iter()
            .map(|(&(key_slot, _, _), ())| key_slot)
            .chain(self.data.iter().map(|(&(key_slot, _, _), _)| key_slot))
            .min();
    }
}

impl std::fmt::Debug for SeenSyncContributions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeenSyncContributions")
            .field("aggregators", &self.aggregators.len())
            .field("data", &self.data.len())
            .field("oldest", &self.oldest)
            .finish()
    }
}

// --- sync_committee_{subnet_id} -------------------------------------------

/// The rules that read only the message, the clock and the seen cache. The
/// caller records the message in `seen` once the whole rule answers
/// [`Outcome::Accept`].
pub fn message_cheap_checks(
    seen: &SeenSyncCommitteeMessages,
    store: &Store,
    message: &SyncCommitteeMessage,
    subnet_id: u64,
    now_ms: u64,
) -> Result<(), Outcome> {
    // [REJECT] The subnet exists. Defensive: the topic parser never yields one
    // that does not.
    if subnet_id >= SYNC_COMMITTEE_SUBNET_COUNT as u64 {
        return Err(Outcome::Reject(RejectReason::WrongSubnet));
    }
    // [IGNORE] This is the first valid message from this validator for this
    // slot and subnet, or a copy of this node's own that no peer has yet.
    if seen.ignores_copy(message, subnet_id) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    // [IGNORE] The message's slot is the current slot.
    if !is_current_slot(&store.config(), message.slot, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::NotCurrentSlot));
    }
    Ok(())
}

/// The cached head state, or the verdict that says it is unavailable.
fn head_state(store: &Store) -> Result<std::sync::Arc<BeaconState>, Outcome> {
    // `head` is the root alone: `beacon_head` would decode the whole head block
    // for a slot nothing here reads.
    let Ok(head_root) = store.head() else {
        return Err(Outcome::Ignore(IgnoreReason::Internal));
    };
    store
        .cached_state(CacheKey::BlockState(head_root))
        .ok_or(Outcome::Ignore(IgnoreReason::StateUnavailable))
}

/// The rules that read the head state and verify the signature. Runs on a
/// blocking thread. Returns the `(subcommittee, position)` seats the message
/// covers on `subnet_id`.
pub fn message_stateful_checks(
    store: &Store,
    message: &SyncCommitteeMessage,
    subnet_id: u64,
) -> Result<Vec<(u64, usize)>, Outcome> {
    let state = head_state(store)?;
    check_message(&state, &store.config(), message, Some(subnet_id))
}

/// [`message_stateful_checks`] over several messages, each with the subnet it
/// came on: the same verdicts, in order, from one read of the head state and
/// one signature batch ([`settle`]). For the gossip queue, since a slot's
/// messages all arrive at about the same moment.
pub fn message_stateful_checks_batch(
    store: &Store,
    messages: &[(&SyncCommitteeMessage, u64)],
) -> Vec<Result<Vec<(u64, usize)>, Outcome>> {
    // A batch of columns alone has none, and needs no head state.
    if messages.is_empty() {
        return Vec::new();
    }
    let state = match head_state(store) {
        Ok(state) => state,
        Err(outcome) => return vec![Err(outcome); messages.len()],
    };
    let config = store.config();
    // The signature is the rule's one check and its last, so an `Err` here is
    // the exact verdict, an undecodable signature's included.
    let mut unverified = Vec::with_capacity(messages.len());
    let refused: Vec<Option<Outcome>> = messages
        .iter()
        .map(|&(message, subnet_id)| {
            let mut signatures = Collect::default();
            let subnet_id = Some(subnet_id);
            match check_message_with(&state, &config, message, subnet_id, &mut signatures) {
                Ok(seats) => {
                    unverified.push(signatures.hold(seats));
                    None
                }
                Err(outcome) => Some(outcome),
            }
        })
        .collect();
    let mut settled = settle(unverified).into_iter();
    refused
        .into_iter()
        .map(|refused| match refused {
            Some(outcome) => Err(outcome),
            // One answer per message held, in order.
            None => settled
                .next()
                .unwrap_or(Err(Outcome::Ignore(IgnoreReason::Internal))),
        })
        .collect()
}

/// The state-dependent rules for one message. With `subnet_id`, the seats kept
/// are those on that subnet; without one (the Beacon API, which accepts a
/// message for every subnet its validator sits on), all of them.
pub fn check_message(
    state: &BeaconState,
    config: &Config,
    message: &SyncCommitteeMessage,
    subnet_id: Option<u64>,
) -> Result<Vec<(u64, usize)>, Outcome> {
    check_message_with(state, config, message, subnet_id, &mut VerifyNow)
}

/// [`check_message`], its signature check run by `signatures`.
fn check_message_with(
    state: &BeaconState,
    config: &Config,
    message: &SyncCommitteeMessage,
    subnet_id: Option<u64>,
    signatures: &mut impl Signatures,
) -> Result<Vec<(u64, usize)>, Outcome> {
    // A period the head state's committees cannot answer for is not the
    // sender's fault. Asked first: a head that far behind may not know the
    // validator either.
    let Ok(committee) = sync_committee_for_slot(state, message.slot) else {
        return Err(Outcome::Ignore(IgnoreReason::SyncCommitteeUnavailable));
    };
    // [REJECT] The validator index is valid.
    let Ok(validator) = state.validator(message.validator_index) else {
        return Err(Outcome::Reject(RejectReason::UnknownValidator));
    };
    let mut seats = sync_committee_seats(committee, &validator.pubkey);
    match subnet_id {
        Some(subnet) => {
            seats.retain(|&(seat_subnet, _)| seat_subnet == subnet);
            // [REJECT] The validator is in the subcommittee of this subnet.
            if seats.is_empty() {
                return Err(Outcome::Reject(RejectReason::WrongSubnet));
            }
        }
        None => {
            // [REJECT] The validator is in the sync committee.
            if seats.is_empty() {
                return Err(Outcome::Reject(RejectReason::NotInCommittee));
            }
        }
    }
    // [REJECT] The signature is valid.
    let signing_root = sync_committee_message_signing_root(
        config,
        state.genesis_validators_root(),
        message.slot,
        message.beacon_block_root,
    );
    let validator = bls::IndexedPubkey {
        index: message.validator_index,
        pubkey: validator.pubkey,
    };
    // `bls::verify`'s check.
    signatures.check(
        bls::SignatureSet::single(&validator, signing_root, &message.signature),
        Outcome::Reject(RejectReason::BadSignature),
    )?;
    Ok(seats)
}

/// The rules for a message submitted through the Beacon API: the clock, then
/// [`check_message`] over every subnet, so the signature is checked once.
pub fn check_submitted_message(
    state: &BeaconState,
    config: &Config,
    message: &SyncCommitteeMessage,
    now_ms: u64,
) -> Result<Vec<(u64, usize)>, Outcome> {
    // [IGNORE] The message's slot is the current slot.
    if !is_current_slot(config, message.slot, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::NotCurrentSlot));
    }
    check_message(state, config, message, None)
}

/// [`check_submitted_message`] with the signature check collected rather than
/// run, for the Beacon API to verify a whole batch's signatures together
/// ([`super::signatures::settle`]). The signature is the message's last
/// check, so an `Err` here is the exact verdict, except for a signature or
/// key that does not decode, which the caller learns by running
/// [`check_submitted_message`] for it (see [`super::signatures`]).
pub fn check_submitted_message_unverified(
    state: &BeaconState,
    config: &Config,
    message: &SyncCommitteeMessage,
    now_ms: u64,
) -> Result<Unverified<Vec<(u64, usize)>>, Outcome> {
    if !is_current_slot(config, message.slot, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::NotCurrentSlot));
    }
    let mut signatures = Collect::default();
    let seats = check_message_with(state, config, message, None, &mut signatures)?;
    Ok(signatures.hold(seats))
}

/// [`message_cheap_checks`] then [`message_stateful_checks`], for callers with
/// no reason to split them, such as the spec vectors. The caller records the
/// message in `seen` on success.
pub fn validate_message(
    seen: &SeenSyncCommitteeMessages,
    store: &Store,
    message: &SyncCommitteeMessage,
    subnet_id: u64,
    now_ms: u64,
) -> Result<Vec<(u64, usize)>, Outcome> {
    message_cheap_checks(seen, store, message, subnet_id, now_ms)?;
    message_stateful_checks(store, message, subnet_id)
}

// --- sync_committee_contribution_and_proof --------------------------------

/// The rules that read only the message, the clock and the seen caches, in the
/// specification's order.
pub fn contribution_cheap_checks(
    seen: &SeenSyncContributions,
    store: &Store,
    signed: &SignedContributionAndProof,
    now_ms: u64,
) -> Result<(), Outcome> {
    // [IGNORE] A superset was already seen; [IGNORE] this aggregator was.
    // Neither for a copy of this node's own that no peer has yet.
    seen.verdict_on_copy(signed)?;
    contribution_stateless_checks(&store.config(), signed, now_ms)
}

/// The rules of [`contribution_cheap_checks`] after the seen caches': the
/// clock and the message alone. For the Beacon API, which judges a request's
/// seen verdicts apart, against the node's own caches, once its signatures
/// have settled.
pub fn contribution_stateless_checks(
    config: &Config,
    signed: &SignedContributionAndProof,
    now_ms: u64,
) -> Result<(), Outcome> {
    let contribution = &signed.message.contribution;
    // [IGNORE] The contribution's slot is the current slot.
    if !is_current_slot(config, contribution.slot, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::NotCurrentSlot));
    }
    // [REJECT] The subcommittee index is in range.
    if contribution.subcommittee_index >= SYNC_COMMITTEE_SUBNET_COUNT as u64 {
        return Err(Outcome::Reject(RejectReason::SubcommitteeIndex));
    }
    // [REJECT] The contribution has at least one participant.
    if contribution.aggregation_bits.count_ones() == 0 {
        return Err(Outcome::Reject(RejectReason::NoParticipants));
    }
    // [REJECT] The selection proof selects the aggregator.
    if !is_sync_committee_aggregator(&signed.message.selection_proof) {
        return Err(Outcome::Reject(RejectReason::NotAggregator));
    }
    Ok(())
}

/// The rules that read the head state and verify three signatures. Runs on a
/// blocking thread.
pub fn contribution_stateful_checks(store: &Store, signed: &SignedContributionAndProof) -> Outcome {
    match head_state(store) {
        Ok(state) => check_contribution(&state, &store.config(), signed),
        Err(outcome) => outcome,
    }
}

/// The state-dependent rules for one contribution.
pub fn check_contribution(
    state: &BeaconState,
    config: &Config,
    signed: &SignedContributionAndProof,
) -> Outcome {
    match check_contribution_with(state, config, signed, &mut VerifyNow) {
        Ok(()) => Outcome::Accept,
        Err(outcome) => outcome,
    }
}

/// [`check_contribution`] with its three signature checks collected rather
/// than run, for the Beacon API to verify a whole batch's signatures together
/// ([`super::signatures::settle`]). The signatures are the contribution's
/// last checks, so an `Err` here is the exact verdict, except for a
/// signature or key that does not decode, which the caller learns by running
/// [`check_contribution`] for it (see [`super::signatures`]).
pub fn check_contribution_unverified(
    state: &BeaconState,
    config: &Config,
    signed: &SignedContributionAndProof,
) -> Result<Unverified<()>, Outcome> {
    let mut signatures = Collect::default();
    check_contribution_with(state, config, signed, &mut signatures)?;
    Ok(signatures.hold(()))
}

/// [`check_contribution`], its signature checks run by `signatures`; `Ok` is
/// `Accept`.
fn check_contribution_with(
    state: &BeaconState,
    config: &Config,
    signed: &SignedContributionAndProof,
    signatures: &mut impl Signatures,
) -> Result<(), Outcome> {
    let message = &signed.message;
    let contribution = &message.contribution;
    let gvr = state.genesis_validators_root();
    if contribution.subcommittee_index >= SYNC_COMMITTEE_SUBNET_COUNT as u64 {
        return Err(Outcome::Reject(RejectReason::SubcommitteeIndex));
    }
    // As for a message: the committee before the validator.
    let Ok(pubkeys) =
        get_sync_subcommittee_pubkeys(state, contribution.slot, contribution.subcommittee_index)
    else {
        return Err(Outcome::Ignore(IgnoreReason::SyncCommitteeUnavailable));
    };
    // [REJECT] The aggregator's validator index is valid.
    let Ok(aggregator) = state.validator(message.aggregator_index) else {
        return Err(Outcome::Reject(RejectReason::UnknownValidator));
    };
    // [REJECT] The aggregator is in the subcommittee.
    if !pubkeys.contains(&aggregator.pubkey) {
        return Err(Outcome::Reject(RejectReason::NotInCommittee));
    }
    // [REJECT] The selection proof is valid.
    let selection_root = sync_selection_proof_signing_root(
        config,
        gvr,
        contribution.slot,
        contribution.subcommittee_index,
    );
    let aggregator_pubkey = bls::IndexedPubkey {
        index: message.aggregator_index,
        pubkey: aggregator.pubkey,
    };
    // `bls::verify`'s check, as are the envelope's below.
    signatures.check(
        bls::SignatureSet::single(&aggregator_pubkey, selection_root, &message.selection_proof),
        Outcome::Reject(RejectReason::SelectionProof),
    )?;
    // [REJECT] The aggregator's signature over the envelope is valid.
    let envelope_root = contribution_and_proof_signing_root(config, gvr, message);
    signatures.check(
        bls::SignatureSet::single(&aggregator_pubkey, envelope_root, &signed.signature),
        Outcome::Reject(RejectReason::AggregatorSignature),
    )?;
    // [REJECT] The aggregate signature is valid over the participants.
    let participants: Vec<_> = pubkeys
        .iter()
        .enumerate()
        .filter(|(index, _)| contribution.aggregation_bits.get(*index).unwrap_or(false))
        .map(|(_, pubkey)| *pubkey)
        .collect();
    let signing_root = sync_committee_message_signing_root(
        config,
        gvr,
        contribution.slot,
        contribution.beacon_block_root,
    );
    // `bls::eth_fast_aggregate_verify`'s check.
    signatures.check_eth_fast_aggregate(
        bls::SignatureSet::eth_fast_aggregate(&participants, signing_root, &contribution.signature),
        Outcome::Reject(RejectReason::AggregateSignature),
    )
}

/// [`contribution_cheap_checks`] then [`contribution_stateful_checks`], for
/// callers with no reason to split them. The caller records the contribution in
/// `seen` on [`Outcome::Accept`].
pub fn validate_contribution(
    seen: &SeenSyncContributions,
    store: &Store,
    signed: &SignedContributionAndProof,
    now_ms: u64,
) -> Outcome {
    if let Err(outcome) = contribution_cheap_checks(seen, store, signed, now_ms) {
        return outcome;
    }
    contribution_stateful_checks(store, signed)
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::containers::altair::{
        ContributionAndProof, SyncCommitteeContribution,
    };
    use ethlambda_types::beacon::primitives::BlsSignature;

    use super::*;
    use crate::beacon::gossip::test_support::{slot_start_ms, store};
    use crate::beacon::helpers::sync_committee::tests::state_with_committees;
    use crate::beacon::helpers::test_state::sign_for;
    use crate::beacon::preset;

    const SLOT: Slot = 5;
    fn validators() -> usize {
        preset::sync_committee_size()
    }

    fn root() -> Root {
        Root::repeat_byte(4)
    }

    fn caches() -> (SeenSyncCommitteeMessages, SeenSyncContributions) {
        let capacity = NonZeroUsize::new(8).expect("non-zero");
        (
            SeenSyncCommitteeMessages::new(capacity),
            SeenSyncContributions::new(capacity, capacity),
        )
    }

    /// A store whose head state is the committee state, cached.
    fn store_with_head() -> (Store, std::sync::Arc<BeaconState>) {
        let mut store = store(0);
        let state = state_with_committees(validators());
        let head = store.head().expect("head root");
        store.insert_state(head, state).expect("insert head state");
        let cached = store
            .cached_state(CacheKey::BlockState(head))
            .expect("the head state is cached");
        (store, cached)
    }

    /// Validator `index` is at position `index` of the current committee.
    fn message_from(index: u64, signer: usize) -> SyncCommitteeMessage {
        let signing_root = sync_committee_message_signing_root(
            &Config::mainnet().with_fork_epoch(crate::beacon::ForkName::Fulu, 0),
            Root::ZERO,
            SLOT,
            root(),
        );
        SyncCommitteeMessage {
            slot: SLOT,
            beacon_block_root: root(),
            validator_index: index,
            signature: sign_for(signer, signing_root),
        }
    }

    fn subnet_of(index: u64) -> u64 {
        index / sync_subcommittee_size() as u64
    }

    #[test]
    fn the_message_seen_cache_records_once_per_slot_validator_and_subnet() {
        let (mut seen, _) = caches();
        assert!(!seen.contains(5, 9, 1));
        assert!(seen.record(5, 9, 1));
        assert!(seen.contains(5, 9, 1));
        assert!(!seen.record(5, 9, 1));
        assert!(seen.record(5, 9, 2));
    }

    #[test]
    fn a_message_outside_the_current_slot_is_ignored() {
        let (store, _) = store_with_head();
        let (seen, _) = caches();
        let message = message_from(0, 0);
        let later = slot_start_ms(&store, SLOT + 3);
        assert_eq!(
            message_cheap_checks(&seen, &store, &message, 0, later),
            Err(Outcome::Ignore(IgnoreReason::NotCurrentSlot))
        );
        let now = slot_start_ms(&store, SLOT);
        assert_eq!(
            message_cheap_checks(&seen, &store, &message, 0, now),
            Ok(())
        );
        assert_eq!(
            message_cheap_checks(&seen, &store, &message, 4, now),
            Err(Outcome::Reject(RejectReason::WrongSubnet))
        );
    }

    #[test]
    fn a_duplicate_is_ignored_on_the_same_subnet_and_not_on_another() {
        let (store, _) = store_with_head();
        let (mut seen, _) = caches();
        let message = message_from(0, 0);
        let now = slot_start_ms(&store, SLOT);
        seen.record(SLOT, 0, 0);
        assert_eq!(
            message_cheap_checks(&seen, &store, &message, 0, now),
            Err(Outcome::Ignore(IgnoreReason::AlreadySeen))
        );
        assert_eq!(
            message_cheap_checks(&seen, &store, &message, 1, now),
            Ok(())
        );
    }

    #[test]
    fn a_valid_message_returns_exactly_its_seats() {
        let (store, _) = store_with_head();
        let message = message_from(1, 1);
        assert_eq!(
            message_stateful_checks(&store, &message, subnet_of(1)),
            Ok(vec![(subnet_of(1), 1 % sync_subcommittee_size())])
        );
    }

    #[test]
    fn the_wrong_subnet_a_non_member_and_a_bad_signature_are_rejected() {
        let (store, state) = store_with_head();
        let config = store.config();
        let message = message_from(1, 1);
        assert_eq!(
            message_stateful_checks(&store, &message, (subnet_of(1) + 1) % 4),
            Err(Outcome::Reject(RejectReason::WrongSubnet))
        );
        // A validator the registry has but the committee lacks: add one.
        let mut forged = message_from(1, 2);
        assert_eq!(
            check_message(&state, &config, &forged, None),
            Err(Outcome::Reject(RejectReason::BadSignature))
        );
        forged.validator_index = 100_000;
        assert_eq!(
            check_message(&state, &config, &forged, None),
            Err(Outcome::Reject(RejectReason::UnknownValidator))
        );
        // With fewer validators than seats a committee still has non-members
        // only when the registry is larger than the committee.
        let big = state_with_committees(validators() + 1);
        let outsider = validators() as u64;
        big.validator(outsider).expect("the outsider is registered");
        let outsider_message = message_from(outsider, validators());
        assert_eq!(
            check_message(&big, &config, &outsider_message, None),
            Err(Outcome::Reject(RejectReason::NotInCommittee))
        );
    }

    #[test]
    fn an_uncached_head_state_is_ignored() {
        let store = store(0);
        assert_eq!(
            message_stateful_checks(&store, &message_from(0, 0), 0),
            Err(Outcome::Ignore(IgnoreReason::StateUnavailable))
        );
    }

    /// Every way a message can end, judged together: each gets the verdict it
    /// gets alone, the good ones accepted beside a forged one.
    #[test]
    fn a_batch_gives_each_message_the_verdict_it_gets_alone() {
        let (store, _) = store_with_head();
        let mut undecodable = message_from(4, 4);
        undecodable.signature = BlsSignature([0xff; 96]);
        let mut unknown = message_from(5, 5);
        unknown.validator_index = 100_000;
        let messages = [
            (message_from(1, 1), subnet_of(1)),
            // Signed by someone else.
            (message_from(2, 3), subnet_of(2)),
            (message_from(3, 3), (subnet_of(3) + 1) % 4),
            (undecodable, subnet_of(4)),
            (unknown, 0),
            (message_from(6, 6), subnet_of(6)),
        ];
        let batch: Vec<_> = messages
            .iter()
            .map(|(message, on)| (message, *on))
            .collect();
        let together = message_stateful_checks_batch(&store, &batch);
        let alone: Vec<_> = messages
            .iter()
            .map(|(message, on)| message_stateful_checks(&store, message, *on))
            .collect();
        assert_eq!(together, alone);
        let bad_signature = Err(Outcome::Reject(RejectReason::BadSignature));
        assert!(together[0].is_ok() && together[5].is_ok());
        assert_eq!(together[1], bad_signature);
        assert_eq!(together[2], Err(Outcome::Reject(RejectReason::WrongSubnet)));
        assert_eq!(together[3], bad_signature);
        assert_eq!(
            together[4],
            Err(Outcome::Reject(RejectReason::UnknownValidator))
        );

        // With no head state to read, every one of them is.
        let no_state = super::super::test_support::store(0);
        assert_eq!(
            message_stateful_checks_batch(&no_state, &batch),
            vec![Err(Outcome::Ignore(IgnoreReason::StateUnavailable)); batch.len()]
        );
    }

    #[test]
    fn a_period_the_head_cannot_answer_is_ignored() {
        let (store, state) = store_with_head();
        let mut message = message_from(0, 0);
        message.slot = 3 * preset::slots_per_epoch() * preset::epochs_per_sync_committee_period();
        assert_eq!(
            check_message(&state, &store.config(), &message, None),
            Err(Outcome::Ignore(IgnoreReason::SyncCommitteeUnavailable))
        );
    }

    /// A head too far behind to have the slot's committee may lack a validator
    /// deposited since: the message and the contribution are ignored for the
    /// first, not rejected for the second.
    #[test]
    fn a_period_the_head_cannot_answer_is_ignored_even_from_an_unknown_validator() {
        const UNKNOWN: u64 = 100_000;
        let (store, state) = store_with_head();
        let config = store.config();
        let past = 3 * preset::slots_per_epoch() * preset::epochs_per_sync_committee_period();
        assert!(state.validator(UNKNOWN).is_err());

        let mut message = message_from(0, 0);
        message.validator_index = UNKNOWN;
        let mut signed = contribution_from(&mainnet_fulu(), 1, &[0]);
        signed.message.aggregator_index = UNKNOWN;
        // In a period the head answers for, neither validator exists.
        assert_eq!(
            check_message(&state, &config, &message, None),
            Err(Outcome::Reject(RejectReason::UnknownValidator))
        );
        assert_eq!(
            check_contribution(&state, &config, &signed),
            Outcome::Reject(RejectReason::UnknownValidator)
        );

        message.slot = past;
        signed.message.contribution.slot = past;
        assert_eq!(
            check_message(&state, &config, &message, None),
            Err(Outcome::Ignore(IgnoreReason::SyncCommitteeUnavailable))
        );
        assert_eq!(
            check_contribution(&state, &config, &signed),
            Outcome::Ignore(IgnoreReason::SyncCommitteeUnavailable)
        );
    }

    // --- contributions ----------------------------------------------------

    /// Searches for an aggregator among the subcommittee's first members: a
    /// selection proof only selects one in `modulo` of them.
    fn contribution_from(
        config: &Config,
        subcommittee: u64,
        participants: &[usize],
    ) -> SignedContributionAndProof {
        let base = subcommittee as usize * sync_subcommittee_size();
        let signing_root = sync_committee_message_signing_root(config, Root::ZERO, SLOT, root());
        let signatures: Vec<BlsSignature> = participants
            .iter()
            .map(|&position| sign_for(base + position, signing_root))
            .collect();
        let mut bits = <SyncCommitteeContribution as Clone>::clone(&SyncCommitteeContribution {
            slot: SLOT,
            beacon_block_root: root(),
            subcommittee_index: subcommittee,
            aggregation_bits: Default::default(),
            signature: BlsSignature::default(),
        });
        for &position in participants {
            bits.aggregation_bits.set(position, true).unwrap();
        }
        bits.signature = bls::aggregate(&signatures).unwrap();
        let selection_root =
            sync_selection_proof_signing_root(config, Root::ZERO, SLOT, subcommittee);
        // The first member whose selection proof selects it.
        let (aggregator, selection_proof) = (0..sync_subcommittee_size())
            .map(|position| (base + position, sign_for(base + position, selection_root)))
            .find(|(_, proof)| is_sync_committee_aggregator(proof))
            .expect("some member of the subcommittee is selected");
        let message = ContributionAndProof {
            aggregator_index: aggregator as u64,
            contribution: bits,
            selection_proof,
        };
        let envelope = contribution_and_proof_signing_root(config, Root::ZERO, &message);
        SignedContributionAndProof {
            signature: sign_for(aggregator, envelope),
            message,
        }
    }

    fn mainnet_fulu() -> Config {
        Config::mainnet().with_fork_epoch(crate::beacon::ForkName::Fulu, 0)
    }

    #[test]
    fn a_valid_contribution_is_accepted() {
        let (store, state) = store_with_head();
        let signed = contribution_from(&mainnet_fulu(), 1, &[0, 3]);
        assert_eq!(
            check_contribution(&state, &store.config(), &signed),
            Outcome::Accept
        );
        let (_, seen) = caches();
        let now = slot_start_ms(&store, SLOT);
        assert_eq!(
            validate_contribution(&seen, &store, &signed, now),
            Outcome::Accept
        );
    }

    #[test]
    fn forged_signatures_are_each_rejected() {
        let (store, state) = store_with_head();
        let config = store.config();
        let good = contribution_from(&mainnet_fulu(), 1, &[0, 3]);

        let mut bad = good.clone();
        bad.message.selection_proof = sign_for(0, Root::repeat_byte(1));
        // Either not selected, or a forged proof: only the latter reaches the signature.
        if is_sync_committee_aggregator(&bad.message.selection_proof) {
            assert_eq!(
                check_contribution(&state, &config, &bad),
                Outcome::Reject(RejectReason::SelectionProof)
            );
        }

        let mut bad = good.clone();
        bad.signature = sign_for(0, Root::repeat_byte(1));
        assert_eq!(
            check_contribution(&state, &config, &bad),
            Outcome::Reject(RejectReason::AggregatorSignature)
        );

        let mut bad = good.clone();
        bad.message.contribution.signature = sign_for(0, Root::repeat_byte(1));
        // Re-sign the envelope so only the aggregate is wrong.
        let aggregator = bad.message.aggregator_index as usize;
        let envelope = contribution_and_proof_signing_root(&config, Root::ZERO, &bad.message);
        bad.signature = sign_for(aggregator, envelope);
        assert_eq!(
            check_contribution(&state, &config, &bad),
            Outcome::Reject(RejectReason::AggregateSignature)
        );
    }

    #[test]
    fn a_forged_selection_proof_is_rejected() {
        let (store, state) = store_with_head();
        let config = store.config();
        let good = contribution_from(&mainnet_fulu(), 1, &[0]);
        // Another member's proof for the same data is validly signed, but not by this aggregator.
        let selection_root = sync_selection_proof_signing_root(&config, Root::ZERO, SLOT, 1);
        let impostor = (0..sync_subcommittee_size() * 4)
            .map(|index| sign_for(index, selection_root))
            .find(|proof| {
                is_sync_committee_aggregator(proof) && *proof != good.message.selection_proof
            })
            .expect("another selected signature exists");
        let mut bad = good;
        bad.message.selection_proof = impostor;
        assert_eq!(
            check_contribution(&state, &config, &bad),
            Outcome::Reject(RejectReason::SelectionProof)
        );
    }

    #[test]
    fn contribution_cheap_checks_cover_each_rule() {
        let (store, _) = store_with_head();
        let (_, mut seen) = caches();
        let now = slot_start_ms(&store, SLOT);
        let good = contribution_from(&mainnet_fulu(), 1, &[0, 3]);
        assert_eq!(contribution_cheap_checks(&seen, &store, &good, now), Ok(()));

        // Not the current slot.
        let later = slot_start_ms(&store, SLOT + 3);
        assert_eq!(
            contribution_cheap_checks(&seen, &store, &good, later),
            Err(Outcome::Ignore(IgnoreReason::NotCurrentSlot))
        );
        // Subcommittee out of range.
        let mut bad = good.clone();
        bad.message.contribution.subcommittee_index = 4;
        assert_eq!(
            contribution_cheap_checks(&seen, &store, &bad, now),
            Err(Outcome::Reject(RejectReason::SubcommitteeIndex))
        );
        // No participants.
        let mut bad = good.clone();
        bad.message.contribution.aggregation_bits = Default::default();
        assert_eq!(
            contribution_cheap_checks(&seen, &store, &bad, now),
            Err(Outcome::Reject(RejectReason::NoParticipants))
        );
        // Not selected. Minimal's subcommittee is smaller than
        // `TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE`, so the modulo clamps to 1
        // and every proof selects: the rule cannot fire there.
        let unselected = (0u8..=255)
            .map(|byte| BlsSignature([byte; 96]))
            .find(|proof| !is_sync_committee_aggregator(proof));
        if crate::beacon::preset::Preset::active() == crate::beacon::preset::Preset::Minimal {
            assert!(unselected.is_none());
        } else {
            let mut bad = good.clone();
            bad.message.selection_proof = unselected.expect("an unselected value exists");
            assert_eq!(
                contribution_cheap_checks(&seen, &store, &bad, now),
                Err(Outcome::Reject(RejectReason::NotAggregator))
            );
        }

        // Seen: the same aggregator, then a covered subset from another.
        assert!(seen.record(&good));
        assert_eq!(
            contribution_cheap_checks(&seen, &store, &good, now),
            Err(Outcome::Ignore(IgnoreReason::CoveredBits))
        );
        let mut other_aggregator = good.clone();
        other_aggregator.message.contribution.aggregation_bits = Default::default();
        other_aggregator
            .message
            .contribution
            .aggregation_bits
            .set(0, true)
            .unwrap();
        other_aggregator.message.aggregator_index += 1;
        assert_eq!(
            contribution_cheap_checks(&seen, &store, &other_aggregator, now),
            Err(Outcome::Ignore(IgnoreReason::CoveredBits))
        );
        // The same aggregator with a bit the data lacks is still AlreadySeen.
        let mut same_aggregator = good.clone();
        same_aggregator
            .message
            .contribution
            .aggregation_bits
            .set(5, true)
            .unwrap();
        assert_eq!(
            contribution_cheap_checks(&seen, &store, &same_aggregator, now),
            Err(Outcome::Ignore(IgnoreReason::AlreadySeen))
        );
    }

    #[test]
    fn recording_a_contribution_twice_reports_the_second_as_lost() {
        let (_, mut seen) = caches();
        let good = contribution_from(&mainnet_fulu(), 1, &[0, 3]);
        assert!(seen.record(&good));
        assert!(!seen.record(&good));
    }

    /// A contribution with only what the seen caches read: no signature in it
    /// is valid.
    fn unsigned_contribution(
        slot: Slot,
        aggregator: ValidatorIndex,
        beacon_block_root: Root,
        positions: &[usize],
    ) -> SignedContributionAndProof {
        let mut contribution = SyncCommitteeContribution {
            slot,
            beacon_block_root,
            subcommittee_index: 1,
            aggregation_bits: Default::default(),
            signature: BlsSignature::default(),
        };
        for &position in positions {
            contribution.aggregation_bits.set(position, true).unwrap();
        }
        SignedContributionAndProof {
            message: ContributionAndProof {
                aggregator_index: aggregator,
                contribution,
                selection_proof: BlsSignature::default(),
            },
            signature: BlsSignature::default(),
        }
    }

    #[test]
    fn a_covered_mask_is_ignored_before_a_seen_aggregator() {
        let (_, mut seen) = caches();
        assert!(seen.record(&unsigned_contribution(SLOT, 1, root(), &[0, 1])));
        // Equal bits, and a strict subset, from other aggregators.
        for positions in [&[0, 1][..], &[1]] {
            assert_eq!(
                seen.verdict(&unsigned_contribution(SLOT, 2, root(), positions)),
                Err(Outcome::Ignore(IgnoreReason::CoveredBits))
            );
        }
        // The aggregator already seen, with a covered mask: covered first.
        assert_eq!(
            seen.verdict(&unsigned_contribution(SLOT, 1, root(), &[0])),
            Err(Outcome::Ignore(IgnoreReason::CoveredBits))
        );
        // The aggregator already seen, with a larger mask, or over another
        // root: only the aggregator rule applies.
        assert_eq!(
            seen.verdict(&unsigned_contribution(SLOT, 1, root(), &[0, 1, 2])),
            Err(Outcome::Ignore(IgnoreReason::AlreadySeen))
        );
        assert_eq!(
            seen.verdict(&unsigned_contribution(SLOT, 1, Root::repeat_byte(5), &[3])),
            Err(Outcome::Ignore(IgnoreReason::AlreadySeen))
        );
    }

    #[test]
    fn masks_are_never_merged_and_incomparable_ones_are_each_accepted() {
        let (_, mut seen) = caches();
        assert!(seen.record(&unsigned_contribution(SLOT, 1, root(), &[0])));
        assert!(seen.record(&unsigned_contribution(SLOT, 2, root(), &[1])));
        // Covered by the two masks together, but by neither alone.
        let union = unsigned_contribution(SLOT, 3, root(), &[0, 1]);
        assert_eq!(seen.verdict(&union), Ok(()));
        assert!(seen.record(&union));
    }

    #[test]
    fn pruning_forgets_only_the_slots_before_the_bound() {
        let (mut messages, mut contributions) = caches();
        for slot in [SLOT, SLOT + 1, SLOT + 2] {
            assert!(messages.record(slot, 9, 1));
            assert!(contributions.record(&unsigned_contribution(slot, 1, root(), &[0])));
        }
        messages.prune_before(SLOT + 1);
        contributions.prune_before(SLOT + 1);
        assert!(!messages.contains(SLOT, 9, 1));
        assert!(messages.contains(SLOT + 1, 9, 1));
        assert!(messages.contains(SLOT + 2, 9, 1));
        assert_eq!(
            contributions.verdict(&unsigned_contribution(SLOT, 1, root(), &[0])),
            Ok(())
        );
        for slot in [SLOT + 1, SLOT + 2] {
            assert_eq!(
                contributions.verdict(&unsigned_contribution(slot, 1, root(), &[0])),
                Err(Outcome::Ignore(IgnoreReason::CoveredBits))
            );
        }
        // A key for a pruned slot can be recorded again, and pruned again.
        assert!(messages.record(SLOT, 9, 1));
        messages.prune_before(SLOT + 3);
        assert!(!messages.contains(SLOT + 2, 9, 1));
        assert!(!messages.contains(SLOT, 9, 1));
        contributions.prune_before(SLOT + 3);
        assert_eq!(
            contributions.verdict(&unsigned_contribution(SLOT + 2, 1, root(), &[0])),
            Ok(())
        );
    }

    /// The pool's record decides the seen rules of a cache that shares it,
    /// whether that cache lags behind it or has dropped the key: the verdict
    /// is the seen rule's `IGNORE`, also for an object a later rule would
    /// reject. Here a contribution with no participants, and one whose proof
    /// selects nobody.
    #[test]
    fn a_shared_pools_record_is_read_before_an_empty_or_smaller_cache() {
        let store = store(0);
        let config = store.config();
        // Halfway through the slot, past any clock disparity with its neighbours.
        let now_ms =
            config.genesis_time_ms() + SLOT * config.slot_duration_ms + config.slot_duration_ms / 2;
        let one = NonZeroUsize::new(1).expect("non-zero");
        let pool = SharedSyncCommitteePool::default();
        let mut messages = SeenSyncCommitteeMessages::new(one).with_shared_pool(pool.clone());
        let mut contributions = SeenSyncContributions::new(one, one).with_shared_pool(pool.clone());
        let admitted = unsigned_contribution(SLOT, 1, root(), &[0, 1]);
        let mut message = message_from(9, 9);
        let empty = unsigned_contribution(SLOT, 2, root(), &[]);
        let larger = unsigned_contribution(SLOT, 1, root(), &[0, 1, 2]);
        let message_verdict = |messages: &SeenSyncCommitteeMessages,
                               message: &SyncCommitteeMessage| {
            message_cheap_checks(messages, &store, message, 0, now_ms)
        };
        let contribution_verdict = |contributions: &SeenSyncContributions, signed| {
            contribution_cheap_checks(contributions, &store, signed, now_ms)
        };

        // Nothing admitted: the later rules speak.
        assert_eq!(message_verdict(&messages, &message), Ok(()));
        assert_eq!(
            contribution_verdict(&contributions, &empty),
            Err(Outcome::Reject(RejectReason::NoParticipants))
        );

        {
            let mut pool = pool.lock().unwrap();
            assert!(pool.claim_message(SLOT, 9, 0));
            assert_eq!(pool.claim_contribution(&admitted), Ok(()));
        }
        // Each cache has room for one key, which is another object's.
        for other in [10, 11] {
            messages.record(SLOT, other, 0);
            contributions.record(&unsigned_contribution(SLOT, other, Root::ZERO, &[5]));
        }
        let already_seen = Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
        assert_eq!(message_verdict(&messages, &message), already_seen);
        message.slot = SLOT - 1;
        assert_eq!(
            message_verdict(&messages, &message),
            Err(Outcome::Ignore(IgnoreReason::NotCurrentSlot)),
            "another slot is another key"
        );
        let covered_bits = Err(Outcome::Ignore(IgnoreReason::CoveredBits));
        assert_eq!(contribution_verdict(&contributions, &empty), covered_bits);
        assert_eq!(contribution_verdict(&contributions, &larger), already_seen);

        // What a cache records itself it still knows without the pool.
        assert_eq!(
            contributions.verdict(&unsigned_contribution(SLOT, 12, Root::ZERO, &[5])),
            covered_bits
        );
        assert!(messages.contains(SLOT, 11, 0));
        assert!(!pool.lock().unwrap().message_seen(SLOT, 11, 0));
    }
}
