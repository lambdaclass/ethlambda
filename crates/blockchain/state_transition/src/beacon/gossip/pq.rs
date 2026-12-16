//! Gossip validation for the PQ fork's topics
//! (`specs/_features/pq/p2p-interface.md`, consensus-specs' `pq` branch at
//! `66f143ec87da07452e3059b0954584014043125e`).
//!
//! Every topic whose message carries a validator's or builder's signature
//! carries an XMSS one instead, at the leaf the fork assigns that message, and
//! an aggregate proves its attesters' signatures with a STARK proof rather
//! than an aggregate BLS signature. Aggregators come from the state's
//! aggregation committee rather than a selection proof, and attestations
//! travel on `ATTESTATION_SUBNET_COUNT_PQ` subnets. `voluntary_exit`,
//! `bls_to_execution_change` and the sync committee topics are gone.
//!
//! # What is ported
//!
//! The branch restates every rule it touches on a consensus-specs `master`
//! newer than this repository's pin, with head-state reads and checks in a
//! different order. This module applies only the lines marked `[Modified in
//! PQ]` or `[New in PQ]` to the gloas rules the neighbouring modules already
//! implement, keeping their deliberate departures (the vote block's own
//! post-state rather than the head's, except for the header of a Waggle
//! aggregate, the pubkey-only signature before any committee derivation,
//! "post-state is cached" for "passes validation"); see
//! `docs/spec_deviations.md`. The topics with a gloas counterpart that differs
//! only in the signature (bids, preferences, payload attestation messages)
//! reuse that module's rules through its fork trait or `*_with` function.
//!
//! # States
//!
//! A PQ rule reads XMSS keys, which only a PQ state holds. A rule whose state
//! is of another fork answers [`IgnoreReason::StateUnavailable`], never a
//! REJECT: the node does not follow PQ (`ForkName::is_followed`), so on a live
//! node no PQ block is imported and every stateful rule here ends in an
//! IGNORE or a queue, while the cheap rules judge what arrives on a PQ digest
//! that a network schedules.

use std::collections::HashMap;
use std::sync::Arc;

use ethlambda_storage::CacheKey;

use super::aggregate::AggregateKey;
use super::column::judgeable_block_gloas;
use super::execution_payload_bid::cached_checkpoint_state;
use super::operations::SeenOperations;
use super::{
    IgnoreReason, Outcome, QueueReason, RejectReason, SeenAggregates, SeenAttestations, SeenBlocks,
    SeenEnvelopes, SeenPayloadAttestations, ancestor_at, finalized_start_slot,
    is_current_or_previous_epoch, is_future_slot, verify_attestation_payload_status,
};
use crate::beacon::config::Config;
use crate::beacon::constants::{
    DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_BEACON_ATTESTER, DOMAIN_PTC_ATTESTER,
    LEAF_OFFSET_AGGREGATE_AND_PROOF, LEAF_OFFSET_PTC_ATTESTER,
};
use crate::beacon::containers::proof_chunks::compute_proof_chunks_root;
use crate::beacon::containers::shared::{AttestationData, Checkpoint};
use crate::beacon::containers::{BeaconState, SignedBeaconBlock, pq};
use crate::beacon::fork::ForkName;
use crate::beacon::fork_choice::{Store, checkpoint_state};
use crate::beacon::helpers::accessors::{
    CommitteeCacheExt, get_current_epoch, get_domain, get_domain_from_schedule,
    max_committees_per_slot,
};
use crate::beacon::helpers::misc::{
    compute_epoch_at_slot, compute_signing_root, compute_start_slot_at_epoch,
};
use crate::beacon::helpers::pq::{
    AggregateStatement, aggregators_window, attestation_message,
    compute_xmss_attestation_leaf_index, compute_xmss_leaf_index, get_aggregation_committee,
    get_attestation_signers, get_attestation_statements, get_attesting_indices,
    get_committee_indices, is_valid_indexed_attestation, pubkeys_of, slot_aggregators,
    verify_aggregates, xmss_verify,
};
use crate::beacon::helpers::predicates::{is_slashable_attestation_data, is_slashable_validator};
use crate::beacon::lean_boundary::lean_block_unreachable;
use crate::beacon::preset;
use crate::beacon::primitives::{
    CommitteeIndex, Epoch, HashTreeRoot as _, Root, Slot, ValidatorIndex, XmssSignature,
};
use crate::beacon::stf;

/// How many epochs past the vote block's own a PQ rule advances its state to
/// reach the attestation's epoch. Advancing runs every slot between, so an
/// unbounded advance is work any peer could ask for: on a node that does not
/// follow PQ, every head is far behind a PQ slot. The aggregation committee
/// window already reaches `MIN_SEED_LOOKAHEAD` epochs ahead, so a vote block
/// that recent needs no advance at all.
pub const MAX_VOTE_STATE_ADVANCE_EPOCHS: u64 = preset::MIN_SEED_LOOKAHEAD + 1;

/// The most aggregation bits a PQ aggregate may carry: every committee of a
/// slot at full size, under the PQ committee cap. The progressive bitlist has
/// no bound of its own, so the rules enforce this one before reading the bits.
pub fn max_aggregation_bits() -> usize {
    preset::MAX_VALIDATORS_PER_COMMITTEE * preset::max_committees_per_slot_pq()
}

// ---------------------------------------------------------------------------
// Shared
// ---------------------------------------------------------------------------

/// `compute_subnet_for_attestation` (modified in PQ, `pq/validator.md`): the
/// subnet an attestation travels on, among `ATTESTATION_SUBNET_COUNT_PQ`.
pub fn compute_subnet_for_attestation(
    committees_per_slot: u64,
    slot: Slot,
    committee_index: CommitteeIndex,
    config: &Config,
) -> u64 {
    let slots_since_epoch_start = slot % preset::slots_per_epoch();
    let committees_since_epoch_start = committees_per_slot.saturating_mul(slots_since_epoch_start);
    committees_since_epoch_start.saturating_add(committee_index)
        % config.attestation_subnet_count_pq.max(1)
}

/// The vote block's post-state, as a PQ state that can name `attestation_epoch`'s
/// committees and aggregation committees. A Waggle header is judged by the
/// head's instead ([`aggregate_header_checks`]), under the same rules.
///
/// The vote block's own cached post-state when it is a PQ state whose
/// aggregation-committee window reaches the epoch, else that state advanced to
/// the epoch's start, the specification's `[New in PQ]` `process_slots` for an
/// epoch past `MIN_SEED_LOOKAHEAD` (here also for a vote block of an earlier
/// fork, whose state holds no XMSS keys), at most
/// [`MAX_VOTE_STATE_ADVANCE_EPOCHS`] ahead. Cached-only, as every gossip rule
/// reads states: a miss is an IGNORE, and so is a state that is not PQ.
fn pq_vote_state(
    store: &Store,
    block_root: Root,
    attestation_epoch: Epoch,
) -> Result<Arc<BeaconState>, Outcome> {
    // [IGNORE] The block being voted for has been seen.
    if !store.has_block(&block_root) {
        return Err(Outcome::Ignore(IgnoreReason::UnknownBlock));
    }
    // "Passes validation" is "post-state is cached"; see `super::aggregate`.
    let Some(state) = store.cached_state(CacheKey::BlockState(block_root)) else {
        return Err(Outcome::Ignore(IgnoreReason::StateUnavailable));
    };
    let state = if is_to_be_advanced(&state, attestation_epoch)? {
        cached_checkpoint_state(store, attestation_epoch, block_root)
            .ok_or(Outcome::Ignore(IgnoreReason::StateUnavailable))?
    } else {
        state
    };
    if !matches!(*state, BeaconState::Pq(_)) {
        return Err(Outcome::Ignore(IgnoreReason::StateUnavailable));
    }
    Ok(state)
}

/// Whether `state`, a block's post-state, has to be advanced to the start of
/// `epoch` to name that epoch's committees and aggregation committees: it is
/// of an earlier fork, or its window does not reach the epoch. An epoch
/// before the window, or more than [`MAX_VOTE_STATE_ADVANCE_EPOCHS`] ahead, is
/// refused, before anything is advanced.
fn is_to_be_advanced(state: &BeaconState, epoch: Epoch) -> Result<bool, Outcome> {
    let state_epoch = get_current_epoch(state);
    let window_reaches =
        epoch + 1 >= state_epoch && epoch <= state_epoch + preset::MIN_SEED_LOOKAHEAD;
    if matches!(state, BeaconState::Pq(_)) && window_reaches {
        return Ok(false);
    }
    if epoch < state_epoch || epoch - state_epoch > MAX_VOTE_STATE_ADVANCE_EPOCHS {
        return Err(Outcome::Ignore(IgnoreReason::StateUnavailable));
    }
    Ok(true)
}

/// The two ancestry rules every attestation topic ends with, against the vote
/// state's own history ([`ancestor_at`]).
fn check_ancestry(
    store: &Store,
    state: &BeaconState,
    block_root: Root,
    target_epoch: Epoch,
    target_root: Root,
) -> Result<(), Outcome> {
    // [REJECT] The target is the vote block's ancestor at the target epoch.
    let target_start_slot = compute_start_slot_at_epoch(target_epoch);
    let Some(checkpoint_block) = ancestor_at(state, block_root, target_start_slot) else {
        return Err(Outcome::Ignore(IgnoreReason::AncestryUnknown));
    };
    if checkpoint_block != target_root {
        return Err(Outcome::Reject(RejectReason::TargetNotAncestor));
    }
    // [IGNORE] The finalized checkpoint is an ancestor of the vote block.
    let finalized = store.beacon_finalized_checkpoint();
    let finalized_start_slot = compute_start_slot_at_epoch(finalized.epoch);
    let Some(finalized_block) = ancestor_at(state, block_root, finalized_start_slot) else {
        return Err(Outcome::Ignore(IgnoreReason::AncestryUnknown));
    };
    if finalized_block != finalized.root {
        return Err(Outcome::Ignore(IgnoreReason::FinalizedNotAncestor));
    }
    Ok(())
}

/// The fork-choice head's post-state when it is a PQ state: what the operation
/// topics check against, as the specification and `super::operations` do.
fn pq_head_state(store: &Store) -> Result<Arc<BeaconState>, Outcome> {
    let Some((_slot, head_root)) = store.beacon_head() else {
        return Err(Outcome::Ignore(IgnoreReason::StateUnavailable));
    };
    let Ok(Some(state)) = store.get_state(&head_root) else {
        return Err(Outcome::Ignore(IgnoreReason::StateUnavailable));
    };
    if !matches!(*state, BeaconState::Pq(_)) {
        return Err(Outcome::Ignore(IgnoreReason::StateUnavailable));
    }
    Ok(state)
}

// ---------------------------------------------------------------------------
// beacon_aggregate_and_proof
// ---------------------------------------------------------------------------

/// The keys [`SeenAggregates`] records a PQ aggregate under, or `None` when its
/// committee bits do not name exactly one committee.
pub fn aggregate_key(signed: &pq::SignedAggregateAndProof) -> Option<AggregateKey> {
    let aggregate = &signed.message.aggregate;
    let [committee_index] = get_committee_indices(&aggregate.committee_bits)[..] else {
        return None;
    };
    Some(key_of(
        aggregate,
        committee_index,
        signed.message.aggregator_index,
    ))
}

/// The aggregate's bits, expanded. Only after [`aggregate_cheap_checks`] has
/// bounded their length.
pub fn aggregation_bits(signed: &pq::SignedAggregateAndProof) -> Vec<bool> {
    expand_bits(&signed.message.aggregate)
}

/// The rules that read only the message, the clock and the seen cache: the
/// gloas aggregate's, with no selection proof to read.
pub fn aggregate_cheap_checks(
    seen: &SeenAggregates,
    store: &Store,
    signed: &pq::SignedAggregateAndProof,
    now_ms: u64,
) -> Result<(), Outcome> {
    let aggregate = &signed.message.aggregate;
    let seen = (seen, signed.message.aggregator_index);
    attestation_message_rules(Some(seen), store, aggregate, now_ms).map(|_| ())
}

/// The rules [`aggregate_cheap_checks`] applies, for an aggregate by
/// `aggregator_index` when `seen` names the cache to check it against, and
/// without that cache's two rules otherwise. Returns the one committee the
/// aggregate names.
fn attestation_message_rules(
    seen: Option<(&SeenAggregates, ValidatorIndex)>,
    store: &Store,
    aggregate: &pq::Attestation,
    now_ms: u64,
) -> Result<CommitteeIndex, Outcome> {
    let config = store.config();
    let data = &aggregate.data;
    // [REJECT] The bitfield fits every committee of a slot, read without
    // expanding it: everything below expands it.
    if aggregate.aggregation_bits.len() > max_aggregation_bits() {
        return Err(Outcome::Reject(RejectReason::BitsLength));
    }
    // [REJECT] The aggregate attestation's data index is 0 or 1.
    if data.index > 1 {
        return Err(Outcome::Reject(RejectReason::DataIndexOutOfRange));
    }
    // [REJECT] Exactly one committee is specified by the committee bits.
    let [committee_index] = get_committee_indices(&aggregate.committee_bits)[..] else {
        return Err(Outcome::Reject(RejectReason::CommitteeBits));
    };
    let bits = expand_bits(aggregate);
    // [IGNORE] Not a covered superset, and [IGNORE] the first for this epoch
    // and aggregator.
    if let Some((seen, aggregator_index)) = seen {
        let key = key_of(aggregate, committee_index, aggregator_index);
        seen.verdict_parts(&key, &bits)?;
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
    if data.target.epoch != attestation_epoch {
        return Err(Outcome::Reject(RejectReason::EpochMismatch));
    }
    // [REJECT] The aggregate has participants. One named committee, so a set
    // bit is a real attester whichever committee it is.
    if !bits.iter().any(|&bit| bit) {
        return Err(Outcome::Reject(RejectReason::NoParticipants));
    }
    Ok(committee_index)
}

fn key_of(
    aggregate: &pq::Attestation,
    committee_index: CommitteeIndex,
    aggregator_index: ValidatorIndex,
) -> AggregateKey {
    AggregateKey {
        data_root: aggregate.data.hash_tree_root(),
        committee_index,
        target_epoch: aggregate.data.target.epoch,
        aggregator_index,
    }
}

fn expand_bits(aggregate: &pq::Attestation) -> Vec<bool> {
    let bits = &aggregate.aggregation_bits;
    (0..bits.len())
        .map(|index| bits.get(index).unwrap_or(false))
        .collect()
}

/// The rules that need the vote block's state. `Ok` is `Accept`, carrying the
/// attesting indices the proof covers, in committee order: the order the proof
/// pairs their signatures with keys in.
pub fn aggregate_stateful_checks(
    store: &Store,
    signed: &pq::SignedAggregateAndProof,
) -> Result<Vec<ValidatorIndex>, Outcome> {
    let aggregate_and_proof = &signed.message;
    let signed_message = SignedMessage {
        aggregator_index: aggregate_and_proof.aggregator_index,
        aggregate: &aggregate_and_proof.aggregate,
        message_root: aggregate_and_proof.hash_tree_root(),
        signature: &signed.signature,
    };
    let data = &aggregate_and_proof.aggregate.data;
    let state = pq_vote_state(
        store,
        data.beacon_block_root,
        compute_epoch_at_slot(data.slot),
    )
    .inspect_err(|_| ethlambda_telemetry::pq_events::gossip::committee_missing_state())?;
    let checked = aggregate_committee_rules(store, &state, &signed_message)?;
    aggregate_vote_rules(store, &state, data)?;
    // [Modified in PQ] [REJECT] The aggregate stark is valid.
    verify_aggregate_proof(&checked.statements, &aggregate_and_proof.proof)?;
    Ok(checked.signers)
}

/// What an aggregator signed, whichever container carries it: an
/// `AggregateAndProof` on gossipsub, an `AggregateHeader` on Waggle.
struct SignedMessage<'a> {
    aggregator_index: ValidatorIndex,
    aggregate: &'a pq::Attestation,
    /// The `hash_tree_root` of the signed container.
    message_root: Root,
    signature: &'a XmssSignature,
}

/// What [`aggregate_committee_rules`] found: everything the proof is then
/// checked against.
struct StateChecked {
    committee_index: CommitteeIndex,
    attesting_indices: Vec<ValidatorIndex>,
    /// The attesters in committee order, the statements' order.
    signers: Vec<ValidatorIndex>,
    statements: Vec<AggregateStatement>,
}

/// The rules of an aggregate that need its committee, read off `state`: the
/// aggregator's signature, the committee index, the number of aggregation
/// bits and the aggregator's seat. They are the ones a signed message alone
/// is enough for, whichever block it votes for.
fn aggregate_committee_rules(
    store: &Store,
    state: &BeaconState,
    signed: &SignedMessage<'_>,
) -> Result<StateChecked, Outcome> {
    let aggregate = signed.aggregate;
    let data = &aggregate.data;
    let target_epoch = data.target.epoch;
    let config = store.config();

    // The pubkey-only signature first, before any committee derivation.
    let aggregator_index = signed.aggregator_index;
    let Ok(aggregator) = state.pq_validator(aggregator_index) else {
        return Err(Outcome::Reject(RejectReason::UnknownValidator));
    };
    // [Modified in PQ] [REJECT] The aggregator's XMSS signature at the slot's
    // aggregate leaf.
    let domain = get_domain_from_schedule(&config, state, DOMAIN_AGGREGATE_AND_PROOF, target_epoch);
    let signing_root = compute_signing_root(signed.message_root, domain);
    let leaf_index = compute_xmss_leaf_index(data.slot, LEAF_OFFSET_AGGREGATE_AND_PROOF)
        .map_err(|_| Outcome::Reject(RejectReason::AggregatorSignature))?;
    if !xmss_verify(
        &aggregator.pubkey(),
        leaf_index,
        signing_root,
        signed.signature,
    ) {
        return Err(Outcome::Reject(RejectReason::AggregatorSignature));
    }

    let committees = store.committee_cache();
    let epoch_committees = committees.committees(state, target_epoch);
    let [committee_index] = get_committee_indices(&aggregate.committee_bits)[..] else {
        return Err(Outcome::Reject(RejectReason::CommitteeBits));
    };
    // [REJECT] The committee index is within the expected range.
    if committee_index >= epoch_committees.committees_per_slot() {
        return Err(Outcome::Reject(RejectReason::CommitteeIndex));
    }
    let Ok(committee) = epoch_committees.committee(data.slot, committee_index) else {
        return Err(Outcome::Ignore(IgnoreReason::Internal));
    };
    ethlambda_telemetry::pq_events::gossip::committee_members(committee.len(), None);
    // [REJECT] The number of aggregation bits matches the committee size.
    if aggregate.aggregation_bits.len() != committee.len() {
        return Err(Outcome::Reject(RejectReason::BitsLength));
    }
    // [Modified in PQ] [REJECT] The validator is one of the committee's
    // aggregators: a member of its aggregation committee.
    let aggregators = get_aggregation_committee(state, data.slot, committee_index)
        .map_err(|_| Outcome::Ignore(IgnoreReason::StateUnavailable))?;
    if !aggregators.contains(&aggregator_index) {
        return Err(Outcome::Reject(RejectReason::NotAggregator));
    }
    let statements = get_attestation_statements(state, aggregate, &committees)
        .map_err(|_| Outcome::Reject(RejectReason::AggregateProof))?;
    let attesting_indices = get_attesting_indices(state, aggregate, &committees)
        .map_err(|_| Outcome::Ignore(IgnoreReason::Internal))?;
    let signers = get_attestation_signers(state, aggregate, &committees)
        .map_err(|_| Outcome::Ignore(IgnoreReason::Internal))?
        .concat();
    Ok(StateChecked {
        committee_index,
        attesting_indices,
        signers,
        statements,
    })
}

/// The rules of an aggregate that are about the block it votes for, off that
/// block's own `state`: the target and the finalized checkpoint are its
/// ancestors, and the attested payload status is consistent with its payload.
fn aggregate_vote_rules(
    store: &Store,
    state: &BeaconState,
    data: &AttestationData,
) -> Result<(), Outcome> {
    check_ancestry(
        store,
        state,
        data.beacon_block_root,
        data.target.epoch,
        data.target.root,
    )?;
    // The attested payload status is consistent with the block's payload.
    verify_attestation_payload_status(store, data)
}

/// [Modified in PQ] [REJECT] The aggregate stark is valid.
fn verify_aggregate_proof(
    statements: &[AggregateStatement],
    proof: &pq::AttestationProof,
) -> Result<(), Outcome> {
    let verifying = std::time::Instant::now();
    let proven = verify_aggregates(statements, proof);
    let elapsed = verifying.elapsed();
    crate::metrics::observe_pq_proof_verification("aggregate", elapsed);
    if ethlambda_telemetry::pq_events::is_enabled() {
        ethlambda_telemetry::pq_events::gossip::record_current_proof_verify_ns(
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX),
        );
    }
    if !proven {
        return Err(Outcome::Reject(RejectReason::AggregateProof));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// beacon_aggregate_and_proof over Waggle
// ---------------------------------------------------------------------------

/// The header of an aggregate broadcast over Waggle (EIP-8529) that passed
/// [`aggregate_header_checks`]: its chunks can be checked and forwarded on its
/// `proof_chunks_root` before the proof is whole.
#[derive(Debug, Clone)]
pub struct CheckedHeader {
    pub signed_header: pq::SignedAggregateHeader,
    /// The `hash_tree_root` of the `AggregateHeader`, the aggregate's id on
    /// the wire with its slot and aggregator.
    pub header_root: Root,
    pub committee_index: CommitteeIndex,
    /// The attesters, sorted.
    pub attesting_indices: Vec<ValidatorIndex>,
    /// The attesters in committee order: the order the proof pairs their
    /// signatures with keys in.
    pub signers: Vec<ValidatorIndex>,
    /// What the proof is to prove.
    pub statements: Vec<AggregateStatement>,
}

impl CheckedHeader {
    /// The header of an aggregate whose header and proof the caller already
    /// checked ([`aggregate_header_checks`], then
    /// [`aggregate_completion_checks`]), rebuilt from what those checks
    /// resolved: the committee and its `signers`, in committee order. It
    /// carries no statements: it is for disseminating the aggregate, and no
    /// proof is checked against it again.
    pub fn proven(
        signed_header: pq::SignedAggregateHeader,
        committee_index: CommitteeIndex,
        signers: Vec<ValidatorIndex>,
    ) -> Self {
        let mut attesting_indices = signers.clone();
        attesting_indices.sort_unstable();
        Self {
            header_root: signed_header.message.hash_tree_root(),
            signed_header,
            committee_index,
            attesting_indices,
            signers,
            statements: Vec::new(),
        }
    }

    pub fn aggregate(&self) -> &pq::Attestation {
        &self.signed_header.message.aggregate
    }

    pub fn aggregator_index(&self) -> ValidatorIndex {
        self.signed_header.message.aggregator_index
    }

    pub fn proof_chunks_root(&self) -> Root {
        self.signed_header.message.proof_chunks_root
    }

    /// The keys [`SeenAggregates`] records the aggregate under.
    pub fn seen_key(&self) -> AggregateKey {
        key_of(
            self.aggregate(),
            self.committee_index,
            self.aggregator_index(),
        )
    }

    /// The aggregate's bits, expanded.
    pub fn aggregation_bits(&self) -> Vec<bool> {
        expand_bits(self.aggregate())
    }

    /// The seen cache's two rules, which the header was not checked for:
    /// [IGNORE] not a covered superset, and [IGNORE] the first for its epoch
    /// and aggregator.
    pub fn seen_check(&self, seen: &SeenAggregates) -> Result<(), Outcome> {
        seen.verdict_parts(&self.seen_key(), &self.aggregation_bits())
    }
}

/// The rules a node applies to an aggregate's header when it arrives with a
/// chunk of its proof (EIP-8529, "Validation"): the ones of PQ's
/// `beacon_aggregate_and_proof` a header is enough for. The data index is 0 or
/// 1, exactly one committee is named, the epoch matches the target, the
/// committee index is in range, the aggregation bits match the committee
/// size, the aggregate has participants, the validator is one of the
/// committee's aggregators, and its signature is valid, over the
/// `AggregateHeader`.
///
/// The rest of that validation is [`aggregate_completion_checks`]', once
/// every chunk is held, and the seen cache's ([`CheckedHeader::seen_check`]).
/// A `Reject` here is the sender's fault, unless a peer whose head is on
/// another fork can have found the header valid ([`is_invalid_on_every_fork`]);
/// nothing found later is.
///
/// The committee, its aggregators and the keys are read off the head's state,
/// as the specification's `beacon_aggregate_and_proof` reads them, and not off
/// the vote block's, whose branch can name other aggregators than the head's
/// after a reorg. The vote block need not be imported yet: the header is all
/// a node needs to check and forward chunks, and whether the vote itself
/// stands, by its own block's ancestry, is decided once the proof is whole.
pub fn aggregate_header_checks(
    store: &Store,
    signed_header: &pq::SignedAggregateHeader,
    now_ms: u64,
) -> Result<CheckedHeader, Outcome> {
    let header = &signed_header.message;
    let data = &header.aggregate.data;
    attestation_message_rules(None, store, &header.aggregate, now_ms)?;
    let header_root = header.hash_tree_root();
    let signed = SignedMessage {
        aggregator_index: header.aggregator_index,
        aggregate: &header.aggregate,
        message_root: header_root,
        signature: &signed_header.signature,
    };
    let epoch = compute_epoch_at_slot(data.slot);
    let state = store
        .head()
        .map_err(|_| Outcome::Ignore(IgnoreReason::StateUnavailable))
        .and_then(|head_root| pq_vote_state(store, head_root, epoch))
        .inspect_err(|_| ethlambda_telemetry::pq_events::gossip::committee_missing_state())?;
    let checked = aggregate_committee_rules(store, &state, &signed)?;
    Ok(CheckedHeader {
        signed_header: signed_header.clone(),
        header_root,
        committee_index: checked.committee_index,
        attesting_indices: checked.attesting_indices,
        signers: checked.signers,
        statements: checked.statements,
    })
}

/// Whether a header refused for `reason` ([`aggregate_header_checks`]), that
/// of `aggregate`, is invalid whichever fork's head it is judged by.
///
/// The rules read off the head's committees are not decisive by themselves:
/// who aggregates for a committee, how large it is and how many a slot has
/// follow from the RANDAO mix and the active validators of two epochs before,
/// which another fork can have otherwise. Two limits on them are the same on
/// every fork: the most bits an aggregate can have ([`max_aggregation_bits`]),
/// and how many committees a slot of the epoch has at most, which is how many
/// it has under an `X_COMMITTEE_COUNTS` schedule.
///
/// Nor is the aggregator's signature, until the PQ upgrade is final
/// (`pq_upgrade_finalized`, see [`is_pq_upgrade_finalized`]): the upgrade gives
/// each validator the XMSS key registered for it on that branch, so two
/// branches that upgraded apart can hold other keys for one index. Once it is
/// final every branch has the same, and a signature that fails is forged.
pub fn is_invalid_on_every_fork(
    reason: RejectReason,
    aggregate: &pq::Attestation,
    pq_upgrade_finalized: bool,
) -> bool {
    match reason {
        RejectReason::NotAggregator => false,
        RejectReason::AggregatorSignature => pq_upgrade_finalized,
        RejectReason::BitsLength => aggregate.aggregation_bits.len() > max_aggregation_bits(),
        RejectReason::CommitteeIndex => {
            let epoch = compute_epoch_at_slot(aggregate.data.slot);
            let most = ethlambda_types::beacon::config::x_committee_count_at_epoch(epoch)
                .unwrap_or_else(|| max_committees_per_slot(ForkName::Pq));
            get_committee_indices(&aggregate.committee_bits)
                .iter()
                .any(|&committee_index| committee_index >= most)
        }
        _ => true,
    }
}

/// Whether the PQ upgrade is in the finalized chain, which every branch then
/// shares. It always is on a network that starts at PQ.
pub fn is_pq_upgrade_finalized(store: &Store) -> bool {
    store.beacon_finalized_checkpoint().epoch >= store.config().fork_epoch(ForkName::Pq)
}

/// What is left of PQ's `beacon_aggregate_and_proof` rules for an aggregate
/// whose header passed [`aggregate_header_checks`], once its proof is
/// reassembled from its chunks (EIP-8529, "Aggregate state"): the proof is
/// the one the header commits to, the vote block is known and the vote is
/// consistent with it, and the proof proves the attesters' signatures. The
/// seen cache's two rules are the caller's, which owns the cache.
///
/// Reassembly accepts only the canonical split, so chunks that all verified
/// against the header's root are this proof's; the root is compared anyway,
/// for a proof that did not come from chunks. The proof is verified last, as
/// it costs the most.
///
/// `Ok` carries the validators fork choice counts the vote for
/// ([`fork_choice_voters`]), which need not be the header's attesters.
///
/// A `Reject` makes the aggregate invalid, but no peer is to be penalized for
/// it: peers forward chunks before anyone can verify the proof.
pub fn aggregate_completion_checks(
    store: &Store,
    header: &CheckedHeader,
    proof: &pq::AttestationProof,
) -> Result<Vec<ValidatorIndex>, Outcome> {
    if compute_proof_chunks_root(proof).ok() != Some(header.proof_chunks_root()) {
        return Err(Outcome::Reject(RejectReason::AggregateProof));
    }
    let data = &header.aggregate().data;
    // [IGNORE] The block being voted for has been seen, and it passes
    // validation.
    let state = pq_vote_state(
        store,
        data.beacon_block_root,
        compute_epoch_at_slot(data.slot),
    )?;
    aggregate_vote_rules(store, &state, data)?;
    // [Modified in PQ] [REJECT] The aggregate stark is valid.
    verify_aggregate_proof(&header.statements, proof)?;
    Ok(fork_choice_voters(store, header, &state))
}

/// `on_attestation`'s `attesting_indices` (PQ `fork-choice.md`): the validators
/// the bits of `header`'s aggregate name in its committee as the target
/// checkpoint's state has it, sorted. Not the header's attesters, which are
/// the head's: after a reorg the head's branch can have shuffled the slot's
/// validators otherwise, and the bits then name others there.
///
/// The target's state is taken from the cache, as every gossip rule takes a
/// state, and only if it is there: the target block's own may be epochs behind
/// the target, and advancing it would run every slot between. Without it,
/// `vote_state` answers, the vote block's, which names the same committees: the
/// target is its ancestor ([`aggregate_vote_rules`]), and an epoch's committees
/// are settled before it begins, so the two share all they follow from.
///
/// Empty when the bits fit no committee there: the specification's handler
/// refuses such an attestation, and one without attesters.
fn fork_choice_voters(
    store: &Store,
    header: &CheckedHeader,
    vote_state: &Arc<BeaconState>,
) -> Vec<ValidatorIndex> {
    let aggregate = header.aggregate();
    let (slot, target) = (aggregate.data.slot, &aggregate.data.target);
    let target_state = CacheKey::CheckpointState {
        epoch: target.epoch,
        root: target.root,
    };
    let state = store
        .cached_state(target_state)
        .unwrap_or_else(|| vote_state.clone());
    let committees = store.committee_cache();
    let fits = committees
        .committees(&state, target.epoch)
        .committee(slot, header.committee_index)
        .is_ok_and(|committee| committee.len() <= aggregate.aggregation_bits.len());
    if !fits {
        return Vec::new();
    }
    get_attesting_indices(&state, aggregate, &committees).unwrap_or_default()
}

/// The aggregators of every slot the window of the head `head_root`'s state
/// covers ([`aggregators_window`]), and of the slots of `epoch` if that is past
/// the window: off the head's state advanced to the epoch's start then
/// (EIP-8529, "Validation"), under the bound and into the cache a header of
/// that epoch is judged with ([`aggregate_header_checks`]). A slot neither
/// state names aggregators for is left out, as every one is for a head before
/// PQ. `None` when the head's state can't be read, or can't be advanced to
/// `epoch`: the read failed, rather than found `epoch` out of the head's
/// reach, and may succeed once tried again.
///
/// Reads the head's state, which may be a rebuild from storage, and may run
/// epochs of slots on it: a caller on an async task runs this on a blocking
/// one.
pub fn aggregators_in_head_window(
    store: &Store,
    head_root: Root,
    epoch: Epoch,
) -> Option<HashMap<Slot, Vec<ValidatorIndex>>> {
    let state = store.get_state(&head_root).ok()??;
    let mut window = aggregators_window(&state).unwrap_or_default();
    if is_to_be_advanced(&state, epoch) == Ok(true) {
        let checkpoint = Checkpoint {
            epoch,
            root: head_root,
        };
        let advanced = checkpoint_state(store, &checkpoint, &store.config()).ok()?;
        let start = compute_start_slot_at_epoch(epoch);
        window.extend(
            (start..start + preset::slots_per_epoch())
                .filter_map(|slot| Some((slot, slot_aggregators(&advanced, slot)?))),
        );
    }
    Some(window)
}

// ---------------------------------------------------------------------------
// beacon_attestation_{subnet_id}
// ---------------------------------------------------------------------------

/// The rules that read only the message, the clock and the seen cache: the
/// gloas attestation's.
pub fn attestation_cheap_checks(
    seen: &SeenAttestations,
    store: &Store,
    attestation: &pq::SingleAttestation,
    now_ms: u64,
) -> Result<(), Outcome> {
    let config = store.config();
    let data = &attestation.data;
    // [IGNORE] No other valid attestation seen for this target epoch and
    // validator.
    if seen.contains(data.target.epoch, attestation.attester_index) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    // [REJECT] The attestation's data index is 0 or 1.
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
    if data.target.epoch != attestation_epoch {
        return Err(Outcome::Reject(RejectReason::EpochMismatch));
    }
    Ok(())
}

/// The rules that need the vote block's state.
pub fn attestation_stateful_checks(
    store: &Store,
    attestation: &pq::SingleAttestation,
    subnet_id: u64,
) -> Outcome {
    match attestation_stateful_rules(store, attestation, subnet_id) {
        Ok(()) => Outcome::Accept,
        Err(outcome) => outcome,
    }
}

fn attestation_stateful_rules(
    store: &Store,
    attestation: &pq::SingleAttestation,
    subnet_id: u64,
) -> Result<(), Outcome> {
    let data = &attestation.data;
    let target_epoch = data.target.epoch;
    let config = store.config();
    let state = pq_vote_state(
        store,
        data.beacon_block_root,
        compute_epoch_at_slot(data.slot),
    )?;

    // The pubkey-only signature first, before any committee derivation.
    let Ok(attester) = state.pq_validator(attestation.attester_index) else {
        return Err(Outcome::Reject(RejectReason::UnknownValidator));
    };
    // [Modified in PQ] [REJECT] The attester's XMSS signature at the target
    // epoch's attestation leaf.
    let domain = get_domain_from_schedule(&config, &state, DOMAIN_BEACON_ATTESTER, target_epoch);
    let signing_root = compute_signing_root(data.hash_tree_root(), domain);
    let leaf_index = compute_xmss_attestation_leaf_index(target_epoch)
        .map_err(|_| Outcome::Reject(RejectReason::BadSignature))?;
    if !xmss_verify(
        &attester.pubkey(),
        leaf_index,
        signing_root,
        &attestation.signature,
    ) {
        return Err(Outcome::Reject(RejectReason::BadSignature));
    }

    let committees = store.committee_cache();
    let epoch_committees = committees.committees(&state, target_epoch);
    // [REJECT] The committee index is within the expected range.
    if attestation.committee_index >= epoch_committees.committees_per_slot() {
        return Err(Outcome::Reject(RejectReason::CommitteeIndex));
    }
    // [Modified in PQ] [REJECT] The attestation is for the correct subnet, one
    // of `ATTESTATION_SUBNET_COUNT_PQ`.
    let expected_subnet = compute_subnet_for_attestation(
        epoch_committees.committees_per_slot(),
        data.slot,
        attestation.committee_index,
        &config,
    );
    if expected_subnet != subnet_id {
        return Err(Outcome::Reject(RejectReason::WrongSubnet));
    }
    let Ok(committee) = epoch_committees.committee(data.slot, attestation.committee_index) else {
        return Err(Outcome::Ignore(IgnoreReason::Internal));
    };
    // [REJECT] The attester is a member of the committee.
    if !committee.contains(&attestation.attester_index) {
        return Err(Outcome::Reject(RejectReason::NotInCommittee));
    }

    check_ancestry(
        store,
        &state,
        data.beacon_block_root,
        target_epoch,
        data.target.root,
    )?;
    // The attested payload status is consistent with the block's payload.
    verify_attestation_payload_status(store, data)
}

// ---------------------------------------------------------------------------
// proposer_slashing, attester_slashing
// ---------------------------------------------------------------------------

/// The rules that read only the message and the seen record.
pub fn proposer_slashing_cheap_checks(
    seen: &SeenOperations,
    slashing: &pq::ProposerSlashing,
) -> Result<(), Outcome> {
    let header_1 = &slashing.signed_header_1.message;
    let header_2 = &slashing.signed_header_2.message;
    // [IGNORE] The first valid proposer slashing for this proposer.
    if !seen.proposer_slashing_is_new(header_1.proposer_index) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    // [REJECT] The header slots and proposer indices match, and the headers
    // differ.
    if header_1.slot != header_2.slot
        || header_1.proposer_index != header_2.proposer_index
        || header_1 == header_2
    {
        return Err(Outcome::Reject(RejectReason::InvalidOperation));
    }
    Ok(())
}

/// The rules that read the head state.
pub fn proposer_slashing_stateful_checks(
    store: &Store,
    slashing: &pq::ProposerSlashing,
) -> Outcome {
    let state = match pq_head_state(store) {
        Ok(state) => state,
        Err(outcome) => return outcome,
    };
    let proposer_index = slashing.signed_header_1.message.proposer_index;
    // [REJECT] The proposer index is a valid validator index.
    let Ok(proposer) = state.pq_validator(proposer_index) else {
        return Outcome::Reject(RejectReason::UnknownValidator);
    };
    // [REJECT] The proposer is slashable.
    if !is_slashable_validator(&proposer.record, get_current_epoch(&state)) {
        return Outcome::Reject(RejectReason::InvalidOperation);
    }
    // [Modified in PQ] [REJECT] Both XMSS signatures, each at its header slot's
    // proposer leaf.
    let pubkey = proposer.pubkey();
    for signed_header in [&slashing.signed_header_1, &slashing.signed_header_2] {
        let valid = stf::pq::header_signature_valid(
            &state,
            &pubkey,
            &signed_header.message,
            &signed_header.signature,
        );
        if !matches!(valid, Ok(true)) {
            return Outcome::Reject(RejectReason::BadSignature);
        }
    }
    Outcome::Accept
}

/// The indices both of a PQ attester slashing's attestations name: the
/// validators it slashes.
pub fn slashed_indices(slashing: &pq::AttesterSlashing) -> Vec<ValidatorIndex> {
    let first: std::collections::HashSet<ValidatorIndex> = slashing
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

/// The rules that read only the message and the seen record.
pub fn attester_slashing_cheap_checks(
    seen: &SeenOperations,
    slashing: &pq::AttesterSlashing,
) -> Result<(), Outcome> {
    // [IGNORE] At least one overlapping index is unseen.
    if !seen.attester_slashing_is_new(&slashed_indices(slashing)) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    // [REJECT] The data is a double or surround vote.
    if !is_slashable_attestation_data(&slashing.attestation_1.data, &slashing.attestation_2.data) {
        return Err(Outcome::Reject(RejectReason::InvalidOperation));
    }
    Ok(())
}

/// The rules that read the head state. In `super::operations`'s order: the
/// cheap REJECTs before any proof is verified.
pub fn attester_slashing_stateful_checks(
    store: &Store,
    slashing: &pq::AttesterSlashing,
) -> Outcome {
    match pq_head_state(store) {
        Ok(state) => attester_slashing_checks_on(&state, slashing),
        Err(outcome) => outcome,
    }
}

/// [`attester_slashing_stateful_checks`], and for an accepted slashing the
/// validators fork choice is to stop counting
/// ([`attester_slashing_equivocators`]), both read off one head state.
pub fn attester_slashing_verdict(
    store: &Store,
    slashing: &pq::AttesterSlashing,
) -> (Outcome, Vec<ValidatorIndex>) {
    let state = match pq_head_state(store) {
        Ok(state) => state,
        Err(outcome) => return (outcome, Vec::new()),
    };
    let outcome = attester_slashing_checks_on(&state, slashing);
    let equivocators = if outcome == Outcome::Accept {
        attester_slashing_equivocators(store, &state, slashing)
    } else {
        Vec::new()
    };
    (outcome, equivocators)
}

/// Holds `slashing`, which [`attester_slashing_verdict`] accepted, for block
/// production. Returns whether the pool keeps it: see
/// `OperationPool::insert_pq_attester_slashing`, which weighs it against the
/// slashings held by the validators the head state can still slash. The head
/// state is read before the pool is locked.
pub fn pool_attester_slashing(store: &Store, slashing: pq::AttesterSlashing) -> bool {
    let head = pq_head_state(store).ok();
    store
        .operation_pool()
        .insert_pq_attester_slashing(slashing, head.as_deref())
}

/// The validators fork choice marks equivocating for `slashing`, which
/// `validated_on` (the head state) has just accepted.
///
/// The gossip rules judge a slashing on the head state, and the
/// specification's `on_attester_slashing` judges it again on the *justified*
/// state: its attestations must be valid indexed attestations there. Checking
/// that directly would verify both proofs a second time. A proof proves one
/// statement, the attesters' keys over the vote's signing root, so it holds
/// on the justified state exactly when that state gives the same statement:
/// every attester there under the same key, and the same domain for the
/// vote. When it does, the answer is the validators both attestations name;
/// when it does not, or there is no justified PQ state to read, nobody, and
/// the slashing is still relayed and pooled on the head state's verdict.
pub fn attester_slashing_equivocators(
    store: &Store,
    validated_on: &BeaconState,
    slashing: &pq::AttesterSlashing,
) -> Vec<ValidatorIndex> {
    let justified_root = store.beacon_justified_checkpoint().root;
    let Ok(Some(justified)) = store.get_state(&justified_root) else {
        return Vec::new();
    };
    if !matches!(*justified, BeaconState::Pq(_)) {
        return Vec::new();
    }
    let same_statement = [&slashing.attestation_1, &slashing.attestation_2]
        .into_iter()
        .all(|attestation| {
            let message = |state: &BeaconState| attestation_message(state, &attestation.data).ok();
            let keys = |state: &BeaconState| pubkeys_of(state, &attestation.attesting_indices).ok();
            let on_justified = (message(&justified), keys(&justified));
            on_justified.0.is_some()
                && on_justified.1.is_some()
                && on_justified == (message(validated_on), keys(validated_on))
        });
    if same_statement {
        slashed_indices(slashing)
    } else {
        Vec::new()
    }
}

/// The rules that read `state`, the head's.
fn attester_slashing_checks_on(state: &BeaconState, slashing: &pq::AttesterSlashing) -> Outcome {
    let attestations = [&slashing.attestation_1, &slashing.attestation_2];
    let validator_count = state.validator_count() as u64;
    // [REJECT] Every index is a validator.
    if attestations.iter().any(|attestation| {
        attestation
            .attesting_indices
            .iter()
            .any(|index| *index >= validator_count)
    }) {
        return Outcome::Reject(RejectReason::UnknownValidator);
    }
    // [REJECT] At least one overlapping validator is slashable.
    let current_epoch = get_current_epoch(state);
    let any_slashable = slashed_indices(slashing).into_iter().any(|index| {
        state
            .validator(index)
            .is_ok_and(|validator| is_slashable_validator(validator, current_epoch))
    });
    if !any_slashable {
        return Outcome::Reject(RejectReason::InvalidOperation);
    }
    // [Modified in PQ] [REJECT] Each indexed attestation is non-empty, sorted
    // and unique, and its proof proves its attesters' signatures.
    if !attestations
        .iter()
        .all(|attestation| matches!(is_valid_indexed_attestation(state, attestation), Ok(true)))
    {
        return Outcome::Reject(RejectReason::InvalidOperation);
    }
    Outcome::Accept
}

// ---------------------------------------------------------------------------
// payload_attestation_message
// ---------------------------------------------------------------------------

/// The gloas rules that read only the message, the clock and the seen cache.
pub fn payload_attestation_cheap_checks(
    seen: &SeenPayloadAttestations,
    store: &Store,
    message: &pq::PayloadAttestationMessage,
    now_ms: u64,
) -> Result<(), Outcome> {
    super::payload_attestation::cheap_checks_parts(
        seen,
        store,
        message.data.slot,
        message.validator_index,
        now_ms,
    )
}

/// The gloas rules that need the head state, with `[Modified in PQ]` the
/// validator's XMSS signature at the slot's PTC leaf.
pub fn payload_attestation_stateful_checks(
    store: &Store,
    message: &pq::PayloadAttestationMessage,
) -> Outcome {
    let data = &message.data;
    super::payload_attestation::stateful_checks_with(
        store,
        message.validator_index,
        data,
        |state| matches!(state, BeaconState::Pq(_)),
        |state, validator_index| {
            let Ok(validator) = state.pq_validator(validator_index) else {
                return false;
            };
            let domain = get_domain(
                state,
                DOMAIN_PTC_ATTESTER,
                Some(compute_epoch_at_slot(data.slot)),
            );
            let signing_root = compute_signing_root(data.hash_tree_root(), domain);
            let Ok(leaf_index) = compute_xmss_leaf_index(data.slot, LEAF_OFFSET_PTC_ATTESTER)
            else {
                return false;
            };
            xmss_verify(
                &validator.pubkey(),
                leaf_index,
                signing_root,
                &message.signature,
            )
        },
    )
}

// ---------------------------------------------------------------------------
// execution_payload
// ---------------------------------------------------------------------------

/// `verify_execution_requests_limits` (modified in PQ): gloas's four lists,
/// then the three PQ adds. EIP-8483's registration lists are gone.
pub fn execution_requests_within_limits(requests: &pq::ExecutionRequests) -> bool {
    requests.withdrawals.len() <= preset::MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD
        && requests.consolidations.len() <= preset::MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD
        && requests.builder_deposits.len() as u64
            <= preset::MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD
        && requests.builder_exits.len() as u64 <= preset::MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD
        && requests.validator_preregistrations.len() as u64
            <= preset::MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD
        && requests.builder_preregistrations.len() as u64
            <= preset::MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD
        && requests.voluntary_exits.len() as u64 <= preset::MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD
}

/// The gloas envelope rules that read only the message and the seen cache,
/// with PQ's execution request limits.
pub fn envelope_cheap_checks(
    seen: &SeenEnvelopes,
    store: &Store,
    envelope: &pq::SignedExecutionPayloadEnvelope,
) -> Result<(), Outcome> {
    let message = &envelope.message;
    // [IGNORE] The first envelope for this block and builder.
    if seen.contains(message.beacon_block_root, message.builder_index) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    // [IGNORE] Not from before the finalized epoch.
    if message.payload.slot_number < finalized_start_slot(store) {
        return Err(Outcome::Ignore(IgnoreReason::Finalized));
    }
    // [REJECT] The withdrawals and execution requests are within their limits.
    if message.payload.withdrawals.len() > preset::max_withdrawals_per_payload() {
        return Err(Outcome::Reject(RejectReason::TooManyWithdrawals));
    }
    if !execution_requests_within_limits(&message.execution_requests) {
        return Err(Outcome::Reject(RejectReason::OperationLimit));
    }
    Ok(())
}

/// The gloas envelope rules that need the block, with `[Modified in PQ]` the
/// builder's (or self-building proposer's) XMSS signature.
pub fn envelope_stateful_checks(
    store: &Store,
    envelope: &pq::SignedExecutionPayloadEnvelope,
) -> Outcome {
    let message = &envelope.message;
    let payload = &message.payload;
    let block = match judgeable_block_gloas(store, &message.beacon_block_root) {
        Ok(block) => block,
        Err(outcome) => return outcome,
    };
    let block = match &block {
        SignedBeaconBlock::Pq(block) => &block.message,
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Bellatrix(_)
        | SignedBeaconBlock::Capella(_)
        | SignedBeaconBlock::Deneb(_)
        | SignedBeaconBlock::Electra(_)
        | SignedBeaconBlock::Fulu(_) => return Outcome::Reject(RejectReason::BlockNotGloas),
        // A PQ-shaped envelope for a gloas, heze or EIP-8483 block: around
        // the boundary, the one digest's topic may carry the other's. Not
        // something this envelope's rules can judge.
        SignedBeaconBlock::Gloas(_)
        | SignedBeaconBlock::Heze(_)
        | SignedBeaconBlock::Eip8483(_) => {
            return Outcome::Ignore(IgnoreReason::UnsupportedFork);
        }
        SignedBeaconBlock::Lean(_) => lean_block_unreachable("pq::envelope_stateful_checks"),
    };
    let bid = &block.body.signed_execution_payload_bid.message;
    // [REJECT] The envelope matches its block's slot and bid.
    if block.slot != payload.slot_number {
        return Outcome::Reject(RejectReason::SlotMismatch);
    }
    if message.builder_index != bid.builder_index {
        return Outcome::Reject(RejectReason::BuilderIndexMismatch);
    }
    if payload.block_hash != bid.block_hash {
        return Outcome::Reject(RejectReason::BlockHashMismatch);
    }
    if message.execution_requests.hash_tree_root() != bid.execution_requests_root {
        return Outcome::Reject(RejectReason::ExecutionRequestsRootMismatch);
    }
    let Some(state) = store.cached_state(CacheKey::BlockState(message.beacon_block_root)) else {
        return Outcome::Queue(QueueReason::StateNotCached);
    };
    // [Modified in PQ] [REJECT] The signature is valid.
    if !matches!(
        stf::pq::verify_execution_payload_envelope_signature(&state, envelope),
        Ok(true)
    ) {
        return Outcome::Reject(RejectReason::BadSignature);
    }
    Outcome::Accept
}

// ---------------------------------------------------------------------------
// beacon_block
// ---------------------------------------------------------------------------

/// `verify_block_body_operation_limits` (modified in PQ): the attestation
/// count is `MAX_ATTESTATIONS_PQ`, and exits, BLS changes and payload
/// attestations are no longer in the body.
pub fn body_operations_within_limits(body: &pq::BeaconBlockBody) -> bool {
    body.proposer_slashings.len() <= preset::MAX_PROPOSER_SLASHINGS
        && body.attester_slashings.len() <= preset::MAX_ATTESTER_SLASHINGS_ELECTRA
        && body.attestations.len() as u64 <= preset::MAX_ATTESTATIONS_PQ
        && body.deposits.is_empty()
}

/// The gloas block rules that read only the block, the clock and the store's
/// metadata, with PQ's operation and execution request limits. The proposer's
/// XMSS signature is the precheck's (`crate::beacon::precheck`).
pub fn block_cheap_checks(
    seen: &SeenBlocks,
    store: &Store,
    signed_block: &pq::SignedBeaconBlock,
    now_ms: u64,
) -> Result<(), Outcome> {
    let config = store.config();
    let block = &signed_block.message;
    // [IGNORE] The first block with a valid signature for its slot and
    // proposer.
    if seen.contains(block.slot, block.proposer_index) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    // [IGNORE] Not from a future slot.
    if is_future_slot(&config, block.slot, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::FutureSlot));
    }
    // [IGNORE] From a slot greater than the latest finalized slot.
    if block.slot <= finalized_start_slot(store) {
        return Err(Outcome::Ignore(IgnoreReason::Finalized));
    }
    // [Modified in PQ] [REJECT] The body's operation counts, and the parent
    // execution requests' counts, are within their limits.
    if !body_operations_within_limits(&block.body)
        || !execution_requests_within_limits(&block.body.parent_execution_requests)
    {
        return Err(Outcome::Reject(RejectReason::OperationLimit));
    }
    // [REJECT] The bid's blob KZG commitment count is within the epoch's limit.
    let bid = &block.body.signed_execution_payload_bid.message;
    let max_blobs = config.max_blobs_per_block(compute_epoch_at_slot(block.slot));
    if bid.blob_kzg_commitments.len() as u64 > max_blobs {
        return Err(Outcome::Reject(RejectReason::TooManyBlobs));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ethlambda_crypto::{lean_xmss, stark};

    use super::*;
    use crate::beacon::builder_market::SignedBid;
    use crate::beacon::constants::{
        DOMAIN_BEACON_PROPOSER, DOMAIN_PROPOSER_PREFERENCES, LEAF_OFFSET_BEACON_PROPOSER,
        LEAF_OFFSET_PROPOSER_PREFERENCES,
    };
    use crate::beacon::containers::gloas;
    use crate::beacon::containers::shared::{BeaconBlockHeader, Fork};
    use crate::beacon::gossip::execution_payload_bid::BidRules;
    use crate::beacon::gossip::proposer_preferences::PreferencesRules;
    use crate::beacon::gossip::test_support::{
        seen_aggregates, seen_attestations, slot_start_ms, store_with_config,
    };
    use crate::beacon::helpers::accessors::get_beacon_committee;
    use crate::beacon::helpers::gloas::get_ptc;
    use crate::beacon::helpers::misc::compute_domain;
    use crate::beacon::helpers::pq::initialize_aggregation_committee_window;
    use crate::beacon::helpers::test_state::with_validators_at;
    use crate::beacon::primitives::{BlsPubkey, XmssPubkey, XmssSignature};

    /// The vote block, which is also the head: the anchor root, so the store's
    /// head is it without a fork-choice run.
    const BLOCK: Root = Root::ZERO;

    fn config() -> Config {
        Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_fork_epoch(ForkName::Eip8483, 0)
            .with_fork_epoch(ForkName::Pq, 0)
    }

    /// A key real over `first..=last` alone: a range key, a few hashes to
    /// build. Its public key depends on the range, so a validator signs at the
    /// leaves of one range only.
    fn key(seed: u64, first: u64, last: u64) -> lean_xmss::SecretKey {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&(seed + 1).to_le_bytes());
        lean_xmss::range_key(&bytes, first as u32, last as u32)
    }

    fn sign(secret: &lean_xmss::SecretKey, root: Root, leaf: u64) -> XmssSignature {
        let signature = secret
            .sign(&root.0, leaf as u32)
            .expect("a leaf of the range");
        XmssSignature(
            signature
                .to_bytes()
                .try_into()
                .expect("a leanXMSS signature is XMSS_SIGNATURE_SIZE bytes"),
        )
    }

    fn set_key(state: &mut BeaconState, index: ValidatorIndex, secret: &lean_xmss::SecretKey) {
        let BeaconState::Pq(inner) = state else {
            panic!("a PQ test state")
        };
        inner
            .validators
            .get_mut(index as usize)
            .expect("index is in the registry")
            .record
            .pubkey = XmssPubkey(secret.public_key().to_bytes()).to_request_key();
    }

    /// A PQ state at slot 32 (epoch 1) with 64 validators, every slot's
    /// committee two strong, under the schedule's own versions, its
    /// aggregation committee window filled.
    fn pq_state(config: &Config) -> BeaconState {
        let mut state = with_validators_at(ForkName::Pq, 64);
        *state.fork_mut() = Fork {
            previous_version: config.eip8483_fork_version,
            current_version: config.pq_fork_version,
            epoch: 0,
        };
        let window = initialize_aggregation_committee_window(&state).expect("a full window");
        let BeaconState::Pq(inner) = &mut state else {
            unreachable!("built as a PQ state")
        };
        inner.aggregation_committee_window = window;
        state.apply_pending_mutations();
        state
    }

    fn pq_block(slot: Slot) -> SignedBeaconBlock {
        SignedBeaconBlock::Pq(Box::new(pq::SignedBeaconBlock {
            message: pq::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: COMMON_PARENT,
                state_root: Root::ZERO,
                body: pq::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        }))
    }

    /// A store whose vote block and head is [`BLOCK`], with `state` as its
    /// post-state.
    fn store_with(config: &Config, state: &BeaconState) -> Store {
        let mut store = store_with_config(0, config.clone());
        store
            .insert_pending_block(BLOCK, pq_block(state.slot()))
            .expect("insert the vote block");
        // Cached only: every rule reads states through the cache, and
        // `has_state` asks it first.
        let mut cached = state.clone();
        cached.apply_pending_mutations();
        store.cache_state(CacheKey::BlockState(BLOCK), Arc::new(cached));
        store
    }

    /// A vote at the state's slot for [`BLOCK`], its own target.
    fn data(state: &BeaconState) -> AttestationData {
        AttestationData {
            slot: state.slot(),
            index: 0,
            beacon_block_root: BLOCK,
            source: Checkpoint::default(),
            target: Checkpoint {
                epoch: compute_epoch_at_slot(state.slot()),
                root: BLOCK,
            },
        }
    }

    fn attestation_root(config: &Config, state: &BeaconState, data: &AttestationData) -> Root {
        let domain =
            get_domain_from_schedule(config, state, DOMAIN_BEACON_ATTESTER, data.target.epoch);
        compute_signing_root(data.hash_tree_root(), domain)
    }

    #[test]
    fn a_pq_attestation_takes_one_of_sixteen_subnets() {
        let config = config();
        assert_eq!(config.attestation_subnet_count_pq, 16);
        // Slots within the epoch under either preset.
        assert_eq!(compute_subnet_for_attestation(5, 3, 0, &config), 15);
        assert_eq!(compute_subnet_for_attestation(4, 4, 0, &config), 0);
        assert_eq!(compute_subnet_for_attestation(4, 3, 5, &config), 1);
    }

    /// A vote block far behind the attestation's epoch is not advanced: that
    /// would replay every slot between on any peer's say-so.
    #[test]
    fn a_pq_vote_for_a_block_far_behind_is_ignored_unadvanced() {
        let config = config();
        let state = pq_state(&config);
        let store = store_with(&config, &state);
        let far = compute_epoch_at_slot(state.slot()) + MAX_VOTE_STATE_ADVANCE_EPOCHS + 1;
        let mut data = data(&state);
        data.slot = compute_start_slot_at_epoch(far);
        data.target.epoch = far;
        let attestation = pq::SingleAttestation {
            committee_index: 0,
            attester_index: 0,
            data,
            signature: XmssSignature::default(),
        };
        assert_eq!(
            attestation_stateful_checks(&store, &attestation, 0),
            Outcome::Ignore(IgnoreReason::StateUnavailable)
        );
        assert!(
            store
                .cached_state(CacheKey::CheckpointState {
                    epoch: far,
                    root: BLOCK
                })
                .is_none(),
            "nothing was advanced"
        );
    }

    #[test]
    fn a_pq_attestation_is_checked_at_its_target_epochs_leaf() {
        let config = config();
        let mut state = pq_state(&config);
        let data = data(&state);
        let attester = get_beacon_committee(&state, data.slot, 0).unwrap()[0];
        let leaf = compute_xmss_attestation_leaf_index(data.target.epoch).unwrap();
        let secret = key(attester, leaf, leaf + 1);
        set_key(&mut state, attester, &secret);
        let store = store_with(&config, &state);
        let committees_per_slot = store
            .committee_cache()
            .committees(&state, data.target.epoch)
            .committees_per_slot();
        let subnet = compute_subnet_for_attestation(committees_per_slot, data.slot, 0, &config);
        let root = attestation_root(&config, &state, &data);
        let attestation = |leaf| pq::SingleAttestation {
            committee_index: 0,
            attester_index: attester,
            data,
            signature: sign(&secret, root, leaf),
        };

        assert_eq!(
            attestation_stateful_checks(&store, &attestation(leaf), subnet),
            Outcome::Accept
        );
        assert_eq!(
            attestation_stateful_checks(&store, &attestation(leaf + 1), subnet),
            Outcome::Reject(RejectReason::BadSignature),
            "signed at the next leaf"
        );
        assert_eq!(
            attestation_stateful_checks(&store, &attestation(leaf), (subnet + 1) % 16),
            Outcome::Reject(RejectReason::WrongSubnet)
        );
    }

    /// The node does not follow PQ, so on a live node the vote block's state
    /// is never a PQ one: the message is ignored, not rejected.
    #[test]
    fn a_pq_vote_for_a_block_without_a_pq_state_is_ignored() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let state = with_validators_at(ForkName::Gloas, 64);
        let mut store = store_with_config(0, config);
        store
            .insert_pending_block(BLOCK, pq_block(state.slot()))
            .unwrap();
        store.cache_state(CacheKey::BlockState(BLOCK), Arc::new(state.clone()));
        let attestation = pq::SingleAttestation {
            committee_index: 0,
            attester_index: 0,
            data: data(&state),
            signature: XmssSignature::default(),
        };
        assert_eq!(
            attestation_stateful_checks(&store, &attestation, 0),
            Outcome::Ignore(IgnoreReason::StateUnavailable)
        );
    }

    /// An aggregate of the slot's first committee member's vote, by
    /// `aggregator`, whose proof is `proof` and whose own signature is at
    /// `aggregator_leaf`.
    fn aggregate(
        state: &BeaconState,
        config: &Config,
        aggregator: (ValidatorIndex, &lean_xmss::SecretKey),
        aggregator_leaf: u64,
        proof: Vec<u8>,
    ) -> pq::SignedAggregateAndProof {
        let data = data(state);
        let committee_len = get_beacon_committee(state, data.slot, 0).unwrap().len();
        let mut aggregation_bits = pq::AggregationBits::with_length(committee_len);
        aggregation_bits.set(0, true).unwrap();
        let mut committee_bits = pq::CommitteeBits::new();
        committee_bits.set(0, true).unwrap();
        let message = pq::AggregateAndProof {
            aggregator_index: aggregator.0,
            aggregate: pq::Attestation {
                aggregation_bits,
                data,
                committee_bits,
            },
            proof: proof.try_into().expect("far below MAX_STARK_PROOF_SIZE"),
        };
        let domain =
            get_domain_from_schedule(config, state, DOMAIN_AGGREGATE_AND_PROOF, data.target.epoch);
        let root = compute_signing_root(message.hash_tree_root(), domain);
        pq::SignedAggregateAndProof {
            signature: sign(aggregator.1, root, aggregator_leaf),
            message,
        }
    }

    /// Held by the tests that verify an aggregate's proof: one of them reads
    /// the process-wide count of those verifications before and after its
    /// own, which another's must not land between.
    static VERIFYING: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn a_pq_aggregate_needs_an_aggregator_its_signature_and_its_proof() {
        let _verifying = VERIFYING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let config = config();
        let mut state = pq_state(&config);
        let data = data(&state);
        let committee = get_beacon_committee(&state, data.slot, 0).unwrap();
        let aggregators = get_aggregation_committee(&state, data.slot, 0).unwrap();
        let (attester, aggregator) = (committee[0], committee[1]);
        assert!(aggregators.contains(&aggregator));
        let outsider = (0..64)
            .find(|index| !aggregators.contains(index))
            .expect("a validator outside the aggregation committee");

        let vote_leaf = compute_xmss_attestation_leaf_index(data.target.epoch).unwrap();
        let attester_key = key(attester, vote_leaf, vote_leaf);
        let aggregate_leaf =
            compute_xmss_leaf_index(data.slot, LEAF_OFFSET_AGGREGATE_AND_PROOF).unwrap();
        let aggregator_key = key(aggregator, aggregate_leaf, aggregate_leaf + 1);
        let outsider_key = key(outsider, aggregate_leaf, aggregate_leaf);
        set_key(&mut state, attester, &attester_key);
        set_key(&mut state, aggregator, &aggregator_key);
        set_key(&mut state, outsider, &outsider_key);
        let store = store_with(&config, &state);

        let vote_root = attestation_root(&config, &state, &data);
        let vote = sign(&attester_key, vote_root, vote_leaf);
        let statement = stark::AggregateStatement {
            pubkeys: vec![attester_key.public_key().to_bytes()],
            leaf_index: vote_leaf,
            message: vote_root.0,
        };
        let proof = stark::prove_aggregates(&[statement], &[vec![vote.0.to_vec()]]).unwrap();
        // An aggregate that reaches the proof check has its verification
        // timed: the valid one and the unproven one below, not the two
        // refused before it.
        let verifications = || {
            let series = r#"lean_beacon_pq_proof_verification_seconds_count{kind="aggregate"}"#;
            ethlambda_metrics::series_value(series).unwrap_or(0.0)
        };
        let verified_before = verifications();

        let valid = aggregate(
            &state,
            &config,
            (aggregator, &aggregator_key),
            aggregate_leaf,
            proof.clone(),
        );
        assert_eq!(
            aggregate_stateful_checks(&store, &valid),
            Ok(vec![attester])
        );

        let wrong_leaf = aggregate(
            &state,
            &config,
            (aggregator, &aggregator_key),
            aggregate_leaf + 1,
            proof.clone(),
        );
        assert_eq!(
            aggregate_stateful_checks(&store, &wrong_leaf),
            Err(Outcome::Reject(RejectReason::AggregatorSignature))
        );

        let not_aggregator = aggregate(
            &state,
            &config,
            (outsider, &outsider_key),
            aggregate_leaf,
            proof,
        );
        assert_eq!(
            aggregate_stateful_checks(&store, &not_aggregator),
            Err(Outcome::Reject(RejectReason::NotAggregator))
        );

        let unproven = aggregate(
            &state,
            &config,
            (aggregator, &aggregator_key),
            aggregate_leaf,
            Vec::new(),
        );
        assert_eq!(
            aggregate_stateful_checks(&store, &unproven),
            Err(Outcome::Reject(RejectReason::AggregateProof))
        );
        assert_eq!(verifications() - verified_before, 2.0);
    }

    /// [`aggregate`], as Waggle carries it: signed over the `AggregateHeader`
    /// that commits to the proof's chunks (EIP-8529), not over the
    /// `AggregateAndProof`.
    fn waggle_aggregate(
        state: &BeaconState,
        config: &Config,
        aggregator: (ValidatorIndex, &lean_xmss::SecretKey),
        aggregator_leaf: u64,
        proof: Vec<u8>,
    ) -> pq::SignedPqAggregate {
        let unsigned = aggregate(state, config, aggregator, aggregator_leaf, proof);
        let mut waggle =
            pq::SignedPqAggregate::from_signed_aggregate_and_proof(unsigned).expect("splits");
        let header = &waggle.signed_aggregate_header.message;
        let epoch = header.aggregate.data.target.epoch;
        let domain = get_domain_from_schedule(config, state, DOMAIN_AGGREGATE_AND_PROOF, epoch);
        let root = compute_signing_root(header.hash_tree_root(), domain);
        waggle.signed_aggregate_header.signature = sign(aggregator.1, root, aggregator_leaf);
        waggle
    }

    /// EIP-8529: an aggregate's header is judged when its first chunk
    /// arrives, on the rules a header is enough for, and the rest once the
    /// proof is whole. A header-time `Reject` is the sender's fault; nothing
    /// found afterwards is.
    #[test]
    fn a_waggle_aggregate_is_judged_by_its_header_then_by_its_proof() {
        let _verifying = VERIFYING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let config = config();
        let mut state = pq_state(&config);
        let data = data(&state);
        let committee = get_beacon_committee(&state, data.slot, 0).unwrap();
        let aggregators = get_aggregation_committee(&state, data.slot, 0).unwrap();
        let (attester, aggregator) = (committee[0], committee[1]);
        assert!(aggregators.contains(&aggregator));
        let outsider = (0..64)
            .find(|index| !aggregators.contains(index))
            .expect("a validator outside the aggregation committee");

        let vote_leaf = compute_xmss_attestation_leaf_index(data.target.epoch).unwrap();
        let attester_key = key(attester, vote_leaf, vote_leaf);
        let aggregate_leaf =
            compute_xmss_leaf_index(data.slot, LEAF_OFFSET_AGGREGATE_AND_PROOF).unwrap();
        let aggregator_key = key(aggregator, aggregate_leaf, aggregate_leaf);
        let outsider_key = key(outsider, aggregate_leaf, aggregate_leaf);
        set_key(&mut state, attester, &attester_key);
        set_key(&mut state, aggregator, &aggregator_key);
        set_key(&mut state, outsider, &outsider_key);
        let mut store = store_with(&config, &state);
        let now = slot_start_ms(&store, state.slot());

        let vote_root = attestation_root(&config, &state, &data);
        let vote = sign(&attester_key, vote_root, vote_leaf);
        let statement = stark::AggregateStatement {
            pubkeys: vec![attester_key.public_key().to_bytes()],
            leaf_index: vote_leaf,
            message: vote_root.0,
        };
        let proof = stark::prove_aggregates(&[statement], &[vec![vote.0.to_vec()]]).unwrap();
        let by = (aggregator, &aggregator_key);

        // The header passes without its proof, and the proof it commits to
        // then passes the rest.
        let valid = waggle_aggregate(&state, &config, by, aggregate_leaf, proof.clone());
        let checked = aggregate_header_checks(&store, &valid.signed_aggregate_header, now)
            .expect("the header passes");
        assert_eq!(checked.committee_index, 0);
        assert_eq!(checked.attesting_indices, vec![attester]);
        assert_eq!(
            checked.header_root,
            valid.signed_aggregate_header.message.hash_tree_root()
        );
        assert_eq!(
            aggregate_completion_checks(&store, &checked, &valid.proof),
            Ok(vec![attester])
        );

        // A signature over the `AggregateAndProof`, gossipsub's, is not one
        // over the header.
        let gossiped = aggregate(&state, &config, by, aggregate_leaf, proof.clone());
        let gossiped = pq::SignedPqAggregate::from_signed_aggregate_and_proof(gossiped).unwrap();
        assert_eq!(
            aggregate_header_checks(&store, &gossiped.signed_aggregate_header, now).err(),
            Some(Outcome::Reject(RejectReason::AggregatorSignature))
        );

        // A validator outside the aggregation committee is refused on its
        // header alone.
        let not_aggregator = waggle_aggregate(
            &state,
            &config,
            (outsider, &outsider_key),
            aggregate_leaf,
            proof.clone(),
        );
        assert_eq!(
            aggregate_header_checks(&store, &not_aggregator.signed_aggregate_header, now).err(),
            Some(Outcome::Reject(RejectReason::NotAggregator))
        );

        // Another proof than the one the header commits to.
        let other = pq::AttestationProof::try_from(vec![1, 2, 3]).unwrap();
        assert_eq!(
            aggregate_completion_checks(&store, &checked, &other),
            Err(Outcome::Reject(RejectReason::AggregateProof))
        );

        // A header that commits to a proof which proves nothing passes, as
        // chunks are forwarded before anyone can verify the proof. The
        // aggregate is found invalid once it is whole.
        let unproven = waggle_aggregate(&state, &config, by, aggregate_leaf, Vec::new());
        let unproven_header =
            aggregate_header_checks(&store, &unproven.signed_aggregate_header, now)
                .expect("the header passes");
        assert_eq!(
            aggregate_completion_checks(&store, &unproven_header, &unproven.proof),
            Err(Outcome::Reject(RejectReason::AggregateProof))
        );

        // A vote for a block this node has not imported. The header is still
        // checked, off the head's state, so its chunks can be verified and
        // forwarded; the vote itself is ignored once the proof is whole.
        store
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(BLOCK))
            .expect("the head moves");
        let unknown_block = Root::repeat_byte(0xee);
        let mut unknown = aggregate(&state, &config, by, aggregate_leaf, proof);
        unknown.message.aggregate.data.beacon_block_root = unknown_block;
        let mut unknown =
            pq::SignedPqAggregate::from_signed_aggregate_and_proof(unknown).expect("splits");
        let header = &unknown.signed_aggregate_header.message;
        let domain = get_domain_from_schedule(
            &config,
            &state,
            DOMAIN_AGGREGATE_AND_PROOF,
            data.target.epoch,
        );
        let root = compute_signing_root(header.hash_tree_root(), domain);
        unknown.signed_aggregate_header.signature = sign(&aggregator_key, root, aggregate_leaf);
        let checked = aggregate_header_checks(&store, &unknown.signed_aggregate_header, now)
            .expect("the header passes off the head's state");
        assert_eq!(checked.attesting_indices, vec![attester]);
        assert_eq!(
            aggregate_completion_checks(&store, &checked, &unknown.proof),
            Err(Outcome::Ignore(IgnoreReason::UnknownBlock))
        );
    }

    /// The head of another branch than the vote block's, after a reorg.
    const HEAD: Root = Root::repeat_byte(0xab);

    /// The parent of every [`pq_block`], so the two branches have a block in
    /// common.
    const COMMON_PARENT: Root = Root::repeat_byte(9);

    /// `state` as a branch whose RANDAO named `aggregators` the aggregation
    /// committee of committee 0 at `slot`, the rest of its window the same.
    fn with_aggregators(
        state: &BeaconState,
        slot: Slot,
        aggregators: &[ValidatorIndex],
    ) -> BeaconState {
        let mut state = state.clone();
        let window_start = compute_start_slot_at_epoch(get_current_epoch(&state) - 1);
        let position = usize::try_from(slot - window_start).expect("a slot of the window");
        let BeaconState::Pq(inner) = &mut state else {
            panic!("a PQ test state")
        };
        inner.aggregation_committee_window[position] =
            pq::AggregationCommittees::from(vec![pq::AggregationCommittee::from(
                aggregators.to_vec(),
            )]);
        state.apply_pending_mutations();
        state
    }

    /// [`store_with`] `vote_state`'s block, then a reorg onto [`HEAD`], whose
    /// post-state is `head_state`.
    fn reorged_store(config: &Config, vote_state: &BeaconState, head_state: &BeaconState) -> Store {
        let mut store = store_with(config, vote_state);
        store
            .insert_pending_block(COMMON_PARENT, pq_block(vote_state.slot() - 1))
            .expect("insert the common parent");
        store
            .insert_pending_block(HEAD, pq_block(head_state.slot()))
            .expect("insert the head");
        let mut cached = head_state.clone();
        cached.apply_pending_mutations();
        store.cache_state(CacheKey::BlockState(HEAD), Arc::new(cached));
        store
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(HEAD))
            .expect("the head moves");
        store
    }

    /// The validators a reorg test needs, with real keys at the leaves they
    /// sign at in `state`: an attester of committee 0 at the vote's slot, a
    /// member of its aggregation committee on the vote block's branch, and a
    /// validator outside it, whom the head's branch names instead.
    struct ReorgKeys {
        attester: (ValidatorIndex, lean_xmss::SecretKey),
        of_vote_branch: (ValidatorIndex, lean_xmss::SecretKey),
        of_head_branch: (ValidatorIndex, lean_xmss::SecretKey),
        vote_leaf: u64,
        aggregate_leaf: u64,
    }

    fn reorg_keys(state: &mut BeaconState, data: &AttestationData) -> ReorgKeys {
        let committee = get_beacon_committee(state, data.slot, 0).unwrap();
        let aggregators = get_aggregation_committee(state, data.slot, 0).unwrap();
        let attester = committee[0];
        // Which members aggregate depends on the preset and the committee
        // count, so one is looked for rather than assumed.
        let of_vote_branch = aggregators
            .iter()
            .copied()
            .find(|&index| index != attester)
            .expect("an aggregator besides the attester");
        let of_head_branch = (0..64)
            .find(|index| !aggregators.contains(index) && !committee.contains(index))
            .expect("a validator outside the committee");
        let vote_leaf = compute_xmss_attestation_leaf_index(data.target.epoch).unwrap();
        let aggregate_leaf =
            compute_xmss_leaf_index(data.slot, LEAF_OFFSET_AGGREGATE_AND_PROOF).unwrap();
        let keys = ReorgKeys {
            attester: (attester, key(attester, vote_leaf, vote_leaf)),
            of_vote_branch: (
                of_vote_branch,
                key(of_vote_branch, aggregate_leaf, aggregate_leaf),
            ),
            of_head_branch: (
                of_head_branch,
                key(of_head_branch, aggregate_leaf, aggregate_leaf),
            ),
            vote_leaf,
            aggregate_leaf,
        };
        for (index, secret) in [&keys.attester, &keys.of_vote_branch, &keys.of_head_branch] {
            set_key(state, *index, secret);
        }
        keys
    }

    /// The proof of `keys`' attester's signature over `data`.
    fn attester_proof(
        config: &Config,
        state: &BeaconState,
        data: &AttestationData,
        keys: &ReorgKeys,
    ) -> Vec<u8> {
        let (_, attester_key) = &keys.attester;
        let vote_root = attestation_root(config, state, data);
        let vote = sign(attester_key, vote_root, keys.vote_leaf);
        let statement = stark::AggregateStatement {
            pubkeys: vec![attester_key.public_key().to_bytes()],
            leaf_index: keys.vote_leaf,
            message: vote_root.0,
        };
        stark::prove_aggregates(&[statement], &[vec![vote.0.to_vec()]]).unwrap()
    }

    /// Judges the headers of `keys`' two aggregators on `store`, whose head's
    /// branch names `of_head_branch` alone: its aggregate passes, header and
    /// proof, and that of `of_vote_branch`, which only the vote block's
    /// branch names, is refused at its header.
    fn judged_by_the_heads_branch(
        config: &Config,
        store: &Store,
        state: &BeaconState,
        keys: &ReorgKeys,
        now: u64,
    ) {
        let data = data(state);
        let proof = attester_proof(config, state, &data, keys);
        let (head_aggregator, head_key) = &keys.of_head_branch;
        let by_head = (*head_aggregator, head_key);
        let valid = waggle_aggregate(state, config, by_head, keys.aggregate_leaf, proof.clone());
        let checked = aggregate_header_checks(store, &valid.signed_aggregate_header, now)
            .expect("an aggregator of the head's branch passes");
        assert_eq!(checked.attesting_indices, vec![keys.attester.0]);
        assert_eq!(
            aggregate_completion_checks(store, &checked, &valid.proof),
            Ok(vec![keys.attester.0])
        );
        // The ancestry rules stay about the vote block: a target that is not
        // on its chain is refused, the head though it be.
        let mut off_chain = checked;
        let vote = &mut off_chain.signed_header.message.aggregate.data;
        vote.target.root = HEAD;
        assert_eq!(
            aggregate_completion_checks(store, &off_chain, &valid.proof),
            Err(Outcome::Reject(RejectReason::TargetNotAncestor))
        );

        let (vote_aggregator, vote_key) = &keys.of_vote_branch;
        let by_vote = (*vote_aggregator, vote_key);
        let stale = waggle_aggregate(state, config, by_vote, keys.aggregate_leaf, proof);
        assert_eq!(
            aggregate_header_checks(store, &stale.signed_aggregate_header, now).err(),
            Some(Outcome::Reject(RejectReason::NotAggregator))
        );
    }

    /// After a reorg onto a branch whose RANDAO named other aggregators, a
    /// Waggle header is judged by the head's committees (EIP-8529, as PQ's
    /// `beacon_aggregate_and_proof`), not by the vote block's, while the
    /// vote's own rules, its target and the finalized checkpoint among its
    /// ancestors, are still the vote block's.
    #[test]
    fn a_waggle_header_is_judged_by_the_heads_committees_after_a_reorg() {
        let _verifying = VERIFYING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let config = config();
        let mut state = pq_state(&config);
        let data = data(&state);
        let keys = reorg_keys(&mut state, &data);
        let head_state = with_aggregators(&state, data.slot, &[keys.of_head_branch.0]);
        assert_eq!(
            get_aggregation_committee(&head_state, data.slot, 0)
                .unwrap()
                .to_vec(),
            vec![keys.of_head_branch.0]
        );
        let store = reorged_store(&config, &state, &head_state);
        let now = slot_start_ms(&store, state.slot());
        judged_by_the_heads_branch(&config, &store, &state, &keys, now);
    }

    /// `state` as a branch with another RANDAO history, whose committee 0 at
    /// `slot` has none of the members it has in `state`.
    fn reshuffled(state: &BeaconState, slot: Slot) -> BeaconState {
        let members = get_beacon_committee(state, slot, 0).unwrap();
        (1u8..)
            .map(|branch| {
                let mut state = state.clone();
                // The mix the epoch's seed is drawn from.
                let mixes = preset::epochs_per_historical_vector();
                let seeded_by = get_current_epoch(&state) as usize + mixes
                    - preset::MIN_SEED_LOOKAHEAD as usize
                    - 1;
                state.randao_mixes_mut()[seeded_by % mixes] = Root::repeat_byte(branch);
                // The block the epoch's committees are keyed by, which the two
                // branches do not share.
                state.block_roots_mut()[0] = Root::repeat_byte(branch);
                state.apply_pending_mutations();
                let window = initialize_aggregation_committee_window(&state).unwrap();
                let BeaconState::Pq(inner) = &mut state else {
                    unreachable!("matched above")
                };
                inner.aggregation_committee_window = window;
                state.apply_pending_mutations();
                state
            })
            .find(|state| {
                let reshuffled = get_beacon_committee(state, slot, 0).unwrap();
                reshuffled.iter().all(|index| !members.contains(index))
            })
            .expect("some shuffle moves both members")
    }

    /// After a reorg onto a branch that shuffled the vote's slot otherwise,
    /// one committee bit names one validator by the head's state and another
    /// by the target checkpoint's. The header is judged by the head's, whose
    /// validator's signature the proof proves, while fork choice counts the
    /// vote for the target's (PQ `fork-choice.md`, `on_attestation`), and for
    /// no validator of the head's committee.
    #[test]
    fn fork_choice_counts_a_vote_by_the_targets_committees_after_a_reorg() {
        use crate::beacon::fork_choice::apply_verified_aggregate;

        let _verifying = VERIFYING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let config = config();
        let mut target_state = pq_state(&config);
        let data = data(&target_state);
        let mut head_state = reshuffled(&target_state, data.slot);
        let by_target = get_beacon_committee(&target_state, data.slot, 0).unwrap();
        let by_head = get_beacon_committee(&head_state, data.slot, 0).unwrap();
        assert_eq!(by_target.len(), by_head.len());
        assert_ne!(by_target[0], by_head[0]);

        // The head's committee signs: its first member votes, its second
        // aggregates.
        let (attester, aggregator) = (by_head[0], by_head[1]);
        let vote_leaf = compute_xmss_attestation_leaf_index(data.target.epoch).unwrap();
        let aggregate_leaf =
            compute_xmss_leaf_index(data.slot, LEAF_OFFSET_AGGREGATE_AND_PROOF).unwrap();
        let attester_key = key(attester, vote_leaf, vote_leaf);
        let aggregator_key = key(aggregator, aggregate_leaf, aggregate_leaf);
        for state in [&mut target_state, &mut head_state] {
            set_key(state, attester, &attester_key);
            set_key(state, aggregator, &aggregator_key);
        }
        let mut store = reorged_store(&config, &target_state, &head_state);
        let now = slot_start_ms(&store, data.slot);

        let vote_root = attestation_root(&config, &head_state, &data);
        let vote = sign(&attester_key, vote_root, vote_leaf);
        let statement = stark::AggregateStatement {
            pubkeys: vec![attester_key.public_key().to_bytes()],
            leaf_index: vote_leaf,
            message: vote_root.0,
        };
        let proof = stark::prove_aggregates(&[statement], &[vec![vote.0.to_vec()]]).unwrap();
        let by = (aggregator, &aggregator_key);
        let signed = waggle_aggregate(&head_state, &config, by, aggregate_leaf, proof);

        let checked = aggregate_header_checks(&store, &signed.signed_aggregate_header, now)
            .expect("the header passes by the head's committees");
        assert_eq!(checked.attesting_indices, vec![attester]);
        let voters = aggregate_completion_checks(&store, &checked, &signed.proof)
            .expect("the proof is the head's attester's");
        assert_eq!(voters, vec![by_target[0]]);

        // The vote's block is imported and its slot has passed, so fork choice
        // takes it.
        store
            .insert_signed_block(BLOCK, pq_block(data.slot))
            .expect("import the vote block");
        let next_slot = slot_start_ms(&store, data.slot + 1);
        store.set_time_ms(next_slot).expect("the clock moves");
        let index = store.block_index();
        apply_verified_aggregate(&mut store, data, &voters, &config, &index)
            .expect("a vote fork choice takes");
        let counted = store.latest_message(by_target[0]).expect("it is counted");
        assert_eq!((counted.slot, counted.root), (data.slot, BLOCK));
        for index in by_head {
            assert_eq!(store.latest_message(index), None, "validator {index}");
        }
    }

    /// Without the target's state in the cache, the vote block's answers,
    /// which names the same committees. Bits its committee is longer than name
    /// nobody: `on_attestation` refuses them.
    #[test]
    fn fork_choice_voters_come_from_the_vote_branch_and_fit_its_committee() {
        let config = config();
        let state = pq_state(&config);
        let data = data(&state);
        let committee = get_beacon_committee(&state, data.slot, 0).unwrap();
        let store = store_with(&config, &state);
        let vote_state = Arc::new(state);
        let voters = |length: usize, target: Root| {
            let mut aggregation_bits = pq::AggregationBits::with_length(length);
            aggregation_bits.set(0, true).unwrap();
            let mut committee_bits = pq::CommitteeBits::new();
            committee_bits.set(0, true).unwrap();
            let mut data = data;
            data.target.root = target;
            let signed_header = pq::SignedAggregateHeader {
                message: pq::AggregateHeader {
                    aggregator_index: 0,
                    aggregate: pq::Attestation {
                        aggregation_bits,
                        data,
                        committee_bits,
                    },
                    proof_chunks_root: Root::ZERO,
                },
                signature: Default::default(),
            };
            let header = CheckedHeader::proven(signed_header, 0, Vec::new());
            fork_choice_voters(&store, &header, &vote_state)
        };
        let uncached = Root::repeat_byte(0x77);
        for target in [BLOCK, uncached] {
            assert_eq!(voters(committee.len(), target), vec![committee[0]]);
            assert!(voters(committee.len() - 1, target).is_empty());
        }
    }

    /// The PQ upgrade is final once its epoch is, and from the start on a
    /// network that begins at PQ. Unscheduled, it never is.
    #[test]
    fn the_pq_upgrade_is_final_once_its_epoch_is() {
        for (pq_fork_epoch, finalized_epoch, expected) in [
            (0, 0, true),
            (4, 0, false),
            (4, 3, false),
            (4, 4, true),
            (4, 5, true),
            (crate::beacon::constants::FAR_FUTURE_EPOCH, 5, false),
        ] {
            let config = config().with_fork_epoch(ForkName::Pq, pq_fork_epoch);
            let mut store = store_with_config(0, config);
            let finalized = ethlambda_types::checkpoint::Checkpoint {
                root: BLOCK,
                slot: compute_start_slot_at_epoch(finalized_epoch),
            };
            store
                .update_checkpoints(ethlambda_storage::ForkCheckpoints::new(
                    BLOCK,
                    Some(finalized),
                    Some(finalized),
                ))
                .expect("the checkpoints move");
            assert_eq!(
                is_pq_upgrade_finalized(&store),
                expected,
                "PQ at epoch {pq_fork_epoch}, {finalized_epoch} finalized"
            );
        }
    }

    /// The target block's state, epochs behind the target as after empty ones,
    /// is not advanced to it for the voters, which would run every slot between
    /// for one message. The vote block's state answers, unless the target's own
    /// is already cached.
    #[test]
    fn a_target_epochs_past_its_block_is_not_advanced_for_the_voters() {
        let config = config();
        let target_state = pq_state(&config);
        let gap = MAX_VOTE_STATE_ADVANCE_EPOCHS + 2;
        let mut vote_state = target_state.clone();
        *vote_state.slot_mut() += gap * preset::slots_per_epoch();
        vote_state.apply_pending_mutations();
        let data = AttestationData {
            beacon_block_root: HEAD,
            ..data(&vote_state)
        };
        assert_eq!(data.target.root, BLOCK);
        assert_eq!(
            data.target.epoch,
            get_current_epoch(&target_state) + gap,
            "the target is of the vote's epoch"
        );
        let store = store_with(&config, &target_state);

        let committee = get_beacon_committee(&vote_state, data.slot, 0).unwrap();
        let mut aggregation_bits = pq::AggregationBits::with_length(committee.len());
        aggregation_bits.set(0, true).unwrap();
        let mut committee_bits = pq::CommitteeBits::new();
        committee_bits.set(0, true).unwrap();
        let signed_header = pq::SignedAggregateHeader {
            message: pq::AggregateHeader {
                aggregator_index: 0,
                aggregate: pq::Attestation {
                    aggregation_bits,
                    data,
                    committee_bits,
                },
                proof_chunks_root: Root::ZERO,
            },
            signature: Default::default(),
        };
        let header = CheckedHeader::proven(signed_header, 0, Vec::new());
        let vote_state = Arc::new(vote_state);
        let voters = || fork_choice_voters(&store, &header, &vote_state);
        assert_eq!(voters(), vec![committee[0]]);
        let target = CacheKey::CheckpointState {
            epoch: data.target.epoch,
            root: BLOCK,
        };
        assert!(store.cached_state(target).is_none(), "nothing was advanced");

        // Cached, the target's state is the one that answers.
        let mut reshuffled = reshuffled(&vote_state, data.slot);
        // The block this epoch's committees are keyed by, the other branch's.
        let keyed_by = compute_start_slot_at_epoch(data.target.epoch - 1) - 1;
        reshuffled.block_roots_mut()[keyed_by as usize] = Root::repeat_byte(0xcd);
        reshuffled.apply_pending_mutations();
        let of_target = get_beacon_committee(&reshuffled, data.slot, 0).unwrap();
        assert_ne!(of_target[0], committee[0]);
        store.cache_state(target, Arc::new(reshuffled));
        assert_eq!(voters(), vec![of_target[0]]);
    }

    /// A header is only excused for what another fork's head can have
    /// otherwise: its aggregator, its committee's size, and a committee count
    /// below the most a slot can have. Bits past the preset's ceiling, and a
    /// committee past the configured cap, are valid by no head.
    #[test]
    fn a_header_past_a_limit_every_fork_shares_is_invalid_on_all_of_them() {
        let with = |bits: usize, committee: usize| {
            let mut committee_bits = pq::CommitteeBits::new();
            committee_bits.set(committee, true).unwrap();
            pq::Attestation {
                aggregation_bits: pq::AggregationBits::with_length(bits),
                data: Default::default(),
                committee_bits,
            }
        };
        let last = preset::max_committees_per_slot_pq() - 1;
        for (reason, aggregate, invalid) in [
            (RejectReason::NotAggregator, with(2, 0), false),
            (
                RejectReason::BitsLength,
                with(max_aggregation_bits(), 0),
                false,
            ),
            (
                RejectReason::BitsLength,
                with(max_aggregation_bits() + 1, 0),
                true,
            ),
            // Every committee the bits can name is below the default cap.
            (RejectReason::CommitteeIndex, with(2, last), false),
            (RejectReason::CommitteeBits, with(2, 0), true),
            (RejectReason::EpochMismatch, with(2, 0), true),
        ] {
            let bits = aggregate.aggregation_bits.len();
            for pq_upgrade_finalized in [false, true] {
                assert_eq!(
                    is_invalid_on_every_fork(reason, &aggregate, pq_upgrade_finalized),
                    invalid,
                    "{reason:?}, {bits} bits"
                );
            }
        }
        // The key the signature is checked with is every fork's once the
        // upgrade that gave it is final.
        for pq_upgrade_finalized in [false, true] {
            assert_eq!(
                is_invalid_on_every_fork(
                    RejectReason::AggregatorSignature,
                    &with(2, 0),
                    pq_upgrade_finalized
                ),
                pq_upgrade_finalized
            );
        }
    }

    /// Under an `X_COMMITTEE_COUNTS` schedule, how many committees a slot has
    /// follows from its epoch alone, so a committee past that count is invalid
    /// on every fork, in the stage the header's own epoch is in.
    #[test]
    fn a_committee_past_the_scheduled_count_is_invalid_on_every_fork() {
        use ethlambda_types::beacon::config::{
            PQ_ROTATION_EPOCHS_PER_STAGE, in_own_process_for_test, set_x_committee_counts_for_test,
        };

        // The counts are one list per process.
        let name = "beacon::gossip::pq::tests::\
                    a_committee_past_the_scheduled_count_is_invalid_on_every_fork";
        if !in_own_process_for_test(name) {
            return;
        }
        set_x_committee_counts_for_test(&[1, 2]);

        let second_stage = compute_start_slot_at_epoch(PQ_ROTATION_EPOCHS_PER_STAGE);
        for (slot, committee, invalid) in [
            (second_stage - 1, 0, false),
            (second_stage - 1, 1, true),
            (second_stage, 1, false),
            (second_stage, 2, true),
        ] {
            let mut committee_bits = pq::CommitteeBits::new();
            committee_bits.set(committee, true).unwrap();
            let mut aggregate = pq::Attestation {
                aggregation_bits: pq::AggregationBits::with_length(2),
                data: Default::default(),
                committee_bits,
            };
            aggregate.data.slot = slot;
            assert_eq!(
                is_invalid_on_every_fork(RejectReason::CommitteeIndex, &aggregate, true),
                invalid,
                "slot {slot}, committee {committee}"
            );
            // Another committee size stays another fork's to have.
            assert!(!is_invalid_on_every_fork(
                RejectReason::BitsLength,
                &aggregate,
                true
            ));
        }
    }

    /// A vote of `state`'s slot, its epoch's first, judged after a reorg onto
    /// the next epoch's first block on another branch. The head's window holds
    /// the vote's epoch as its previous one, as that branch computed it: with
    /// other aggregators at the vote's slot.
    fn judged_across_an_epoch_boundary(config: &Config, mut state: BeaconState) {
        let data = data(&state);
        let keys = reorg_keys(&mut state, &data);

        let slots_per_epoch = preset::slots_per_epoch() as usize;
        let mut head_state = state.clone();
        *head_state.slot_mut() += preset::slots_per_epoch();
        let mut window: Vec<pq::AggregationCommittees> =
            initialize_aggregation_committee_window(&head_state)
                .expect("a full window")
                .iter()
                .cloned()
                .collect();
        let BeaconState::Pq(vote_inner) = &state else {
            panic!("a PQ test state")
        };
        // The vote's epoch, the current one of the vote block's state.
        let vote_window = &vote_inner.aggregation_committee_window;
        window[..slots_per_epoch]
            .clone_from_slice(&vote_window[slots_per_epoch..2 * slots_per_epoch]);
        let BeaconState::Pq(head_inner) = &mut head_state else {
            panic!("a PQ test state")
        };
        head_inner.aggregation_committee_window = window.try_into().expect("the window's length");
        let head_state = with_aggregators(&head_state, data.slot, &[keys.of_head_branch.0]);
        assert_eq!(
            get_aggregation_committee(&head_state, data.slot, 0)
                .unwrap()
                .to_vec(),
            vec![keys.of_head_branch.0]
        );
        let store = reorged_store(config, &state, &head_state);
        let now = slot_start_ms(&store, head_state.slot());
        judged_by_the_heads_branch(config, &store, &state, &keys, now);
    }

    /// A vote of the epoch before the head's is judged by the head's window,
    /// not by the one of the vote block's branch.
    #[test]
    fn a_waggle_header_is_judged_by_the_heads_window_across_an_epoch_boundary() {
        let _verifying = VERIFYING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let config = config();
        let state = pq_state(&config);
        judged_across_an_epoch_boundary(&config, state);
    }

    /// The same where `X_COMMITTEE_COUNTS` gives the head's epoch another
    /// number of committees than the vote's: the window is the head's, while
    /// the committee's size is that of the vote's own epoch.
    #[test]
    fn a_waggle_header_is_judged_by_the_heads_window_across_a_committee_count_rotation() {
        use crate::beacon::helpers::accessors::get_committee_count_per_slot;
        use ethlambda_types::beacon::config::{
            PQ_ROTATION_EPOCHS_PER_STAGE, in_own_process_for_test, set_x_committee_counts_for_test,
        };

        // The counts are one list per process, so the other tests must not
        // run beside this one.
        let name = "beacon::gossip::pq::tests::\
                    a_waggle_header_is_judged_by_the_heads_window_across_a_committee_count_rotation";
        if !in_own_process_for_test(name) {
            return;
        }
        set_x_committee_counts_for_test(&[1, 2]);

        let config = config();
        let mut state = pq_state(&config);
        // The last epoch of the first stage: the head's is the next one's.
        let vote_epoch = PQ_ROTATION_EPOCHS_PER_STAGE - 1;
        *state.slot_mut() = compute_start_slot_at_epoch(vote_epoch);
        let window = initialize_aggregation_committee_window(&state).expect("a full window");
        let BeaconState::Pq(inner) = &mut state else {
            panic!("a PQ test state")
        };
        inner.aggregation_committee_window = window;
        state.apply_pending_mutations();
        assert_eq!(get_committee_count_per_slot(&state, vote_epoch), 1);
        assert_eq!(get_committee_count_per_slot(&state, vote_epoch + 1), 2);
        judged_across_an_epoch_boundary(&config, state);
    }

    #[test]
    fn a_pq_aggregate_names_one_committee_and_carries_a_payload_flag() {
        let config = config();
        let state = pq_state(&config);
        let store = store_with(&config, &state);
        let now = slot_start_ms(&store, state.slot());
        let secret = key(1, 0, 0);
        let valid = aggregate(&state, &config, (1, &secret), 0, Vec::new());
        assert_eq!(
            aggregate_cheap_checks(&seen_aggregates(), &store, &valid, now),
            Ok(())
        );

        let mut two_committees = valid.clone();
        two_committees
            .message
            .aggregate
            .committee_bits
            .set(1, true)
            .unwrap();
        assert_eq!(
            aggregate_cheap_checks(&seen_aggregates(), &store, &two_committees, now),
            Err(Outcome::Reject(RejectReason::CommitteeBits))
        );

        let mut flag_two = valid.clone();
        flag_two.message.aggregate.data.index = 2;
        assert_eq!(
            aggregate_cheap_checks(&seen_aggregates(), &store, &flag_two, now),
            Err(Outcome::Reject(RejectReason::DataIndexOutOfRange))
        );

        // Recorded, a second aggregate with the same bits is covered.
        let mut seen = seen_aggregates();
        let key = aggregate_key(&valid).unwrap();
        assert!(seen.record_parts(&key, &aggregation_bits(&valid)));
        assert_eq!(
            aggregate_cheap_checks(&seen, &store, &valid, now),
            Err(Outcome::Ignore(IgnoreReason::CoveredBits))
        );
    }

    #[test]
    fn a_pq_attestation_with_a_payload_flag_past_one_is_rejected() {
        let config = config();
        let state = pq_state(&config);
        let store = store_with(&config, &state);
        let mut data = data(&state);
        data.index = 2;
        let attestation = pq::SingleAttestation {
            committee_index: 0,
            attester_index: 0,
            data,
            signature: XmssSignature::default(),
        };
        let now = slot_start_ms(&store, state.slot());
        assert_eq!(
            attestation_cheap_checks(&seen_attestations(), &store, &attestation, now),
            Err(Outcome::Reject(RejectReason::DataIndexOutOfRange))
        );
    }

    #[test]
    fn a_pq_proposer_slashing_is_signed_at_the_slots_proposer_leaf() {
        let config = config();
        let mut state = pq_state(&config);
        let proposer = 3;
        let slot = state.slot() - 1;
        let leaf = compute_xmss_leaf_index(slot, LEAF_OFFSET_BEACON_PROPOSER).unwrap();
        let secret = key(proposer, leaf, leaf + 1);
        set_key(&mut state, proposer, &secret);
        let store = store_with(&config, &state);
        let header = |state_root: Root| BeaconBlockHeader {
            slot,
            proposer_index: proposer,
            parent_root: Root::ZERO,
            state_root,
            body_root: Root::ZERO,
        };
        let domain = get_domain(
            &state,
            DOMAIN_BEACON_PROPOSER,
            Some(compute_epoch_at_slot(slot)),
        );
        let signed = |header: BeaconBlockHeader, leaf| pq::SignedBeaconBlockHeader {
            signature: sign(
                &secret,
                compute_signing_root(header.hash_tree_root(), domain),
                leaf,
            ),
            message: header,
        };
        let slashing = |second_leaf| pq::ProposerSlashing {
            signed_header_1: signed(header(Root::repeat_byte(1)), leaf),
            signed_header_2: signed(header(Root::repeat_byte(2)), second_leaf),
        };

        let seen = SeenOperations::default();
        assert_eq!(
            proposer_slashing_cheap_checks(&seen, &slashing(leaf)),
            Ok(())
        );
        assert_eq!(
            proposer_slashing_stateful_checks(&store, &slashing(leaf)),
            Outcome::Accept
        );
        assert_eq!(
            proposer_slashing_stateful_checks(&store, &slashing(leaf + 1)),
            Outcome::Reject(RejectReason::BadSignature)
        );
    }

    #[test]
    fn a_pq_attester_slashing_proves_both_votes() {
        let config = config();
        let mut state = pq_state(&config);
        let slashed = 5;
        let epoch = compute_epoch_at_slot(state.slot());
        let leaf = compute_xmss_attestation_leaf_index(epoch).unwrap();
        let secret = key(slashed, leaf, leaf);
        set_key(&mut state, slashed, &secret);
        let store = store_with(&config, &state);
        let vote = |root_byte: u8| {
            let mut data = data(&state);
            data.beacon_block_root = Root::repeat_byte(root_byte);
            data
        };
        let indexed = |data: AttestationData, proven: bool| {
            let domain = get_domain(&state, DOMAIN_BEACON_ATTESTER, Some(epoch));
            let root = compute_signing_root(data.hash_tree_root(), domain);
            let proof = if proven {
                sign(&secret, root, leaf).0.to_vec()
            } else {
                Vec::new()
            };
            pq::IndexedAttestation {
                attesting_indices: vec![slashed].into(),
                data,
                proof: proof.try_into().unwrap(),
            }
        };
        let slashing = |proven| pq::AttesterSlashing {
            attestation_1: indexed(vote(1), true),
            attestation_2: indexed(vote(2), proven),
        };

        let seen = SeenOperations::default();
        assert_eq!(
            attester_slashing_cheap_checks(&seen, &slashing(true)),
            Ok(())
        );
        assert_eq!(
            attester_slashing_stateful_checks(&store, &slashing(true)),
            Outcome::Accept
        );
        assert_eq!(
            attester_slashing_stateful_checks(&store, &slashing(false)),
            Outcome::Reject(RejectReason::InvalidOperation)
        );
    }

    /// Fork choice is told of an accepted slashing's validators only when
    /// the justified state gives the proofs the statement the head state
    /// did, which is when `on_attester_slashing` would accept them there.
    #[test]
    fn a_pq_attester_slashings_equivocators_are_judged_on_the_justified_state() {
        let config = config();
        let mut state = pq_state(&config);
        let slashed = 5;
        let epoch = compute_epoch_at_slot(state.slot());
        let leaf = compute_xmss_attestation_leaf_index(epoch).unwrap();
        let secret = key(slashed, leaf, leaf);
        set_key(&mut state, slashed, &secret);
        state.apply_pending_mutations();
        // The test store's head block is also its justified checkpoint's.
        let store = store_with(&config, &state);
        assert_eq!(store.beacon_justified_checkpoint().root, BLOCK);
        let indexed = |root_byte: u8, proven: bool| {
            let mut data = data(&state);
            data.beacon_block_root = Root::repeat_byte(root_byte);
            let domain = get_domain(&state, DOMAIN_BEACON_ATTESTER, Some(epoch));
            let root = compute_signing_root(data.hash_tree_root(), domain);
            let proof = if proven {
                sign(&secret, root, leaf).0.to_vec()
            } else {
                Vec::new()
            };
            pq::IndexedAttestation {
                attesting_indices: vec![slashed].into(),
                data,
                proof: proof.try_into().unwrap(),
            }
        };
        let slashing = |proven| pq::AttesterSlashing {
            attestation_1: indexed(1, true),
            attestation_2: indexed(2, proven),
        };

        // The justified state knows the validator under the key that signed.
        assert_eq!(
            attester_slashing_verdict(&store, &slashing(true)),
            (Outcome::Accept, vec![slashed])
        );
        // A slashing the head state refuses convicts nobody.
        assert_eq!(
            attester_slashing_verdict(&store, &slashing(false)),
            (Outcome::Reject(RejectReason::InvalidOperation), Vec::new())
        );

        // Accepted on a state where the index is another key's: on the
        // justified state the proofs would not verify, so nobody is marked.
        let mut another_key = state.clone();
        set_key(&mut another_key, slashed, &key(slashed + 1, leaf, leaf));
        another_key.apply_pending_mutations();
        assert!(attester_slashing_equivocators(&store, &another_key, &slashing(true)).is_empty());

        // Accepted on a state that signs the vote under another fork version.
        let mut another_fork = state.clone();
        another_fork.fork_mut().current_version = config.eip8483_fork_version;
        another_fork.apply_pending_mutations();
        assert!(attester_slashing_equivocators(&store, &another_fork, &slashing(true)).is_empty());

        // No justified state to read.
        let stateless = store_with_config(0, config.clone());
        assert!(attester_slashing_equivocators(&stateless, &state, &slashing(true)).is_empty());
    }

    /// A PQ attester slashing with real leanVM proofs, from the gossip rules
    /// to the block: accepted with the validators fork choice stops counting,
    /// packed by block production, and applied by the state transition; with
    /// a proof that is not one, refused. The other slashing tests run on the
    /// reference backend, whose proofs are the signatures themselves.
    ///
    /// Ignored by a plain `cargo test`: it installs leanVM as the process's
    /// proof backend, which the other tests of this binary must not run on,
    /// and takes minutes unoptimized. `make test-consensus` runs it by name,
    /// alone in its process.
    #[test]
    #[ignore = "installs leanVM process-wide: `make test-consensus` runs it by name"]
    fn leanvm_pq_attester_slashing_is_accepted_packed_and_processed() {
        use crate::beacon::helpers::accessors::ActiveBalanceCache;
        use crate::beacon::pq_block_production::{PqSlashings, pack_pq_slashings};

        stark::install_leanvm(stark::leanvm::LeanVmConfig::default())
            .expect("leanVM installs in a process that proved nothing yet");
        assert_eq!(stark::backend_name(), "leanvm");

        let config = config();
        let mut state = pq_state(&config);
        let equivocators: [ValidatorIndex; 2] = [5, 6];
        let epoch = compute_epoch_at_slot(state.slot());
        let leaf = compute_xmss_attestation_leaf_index(epoch).unwrap();
        let secrets = equivocators.map(|index| key(index, leaf, leaf));
        for (index, secret) in equivocators.iter().zip(&secrets) {
            set_key(&mut state, *index, secret);
        }
        state.apply_pending_mutations();
        let store = store_with(&config, &state);
        let domain = get_domain(&state, DOMAIN_BEACON_ATTESTER, Some(epoch));
        let indexed = |root_byte: u8| {
            let mut data = data(&state);
            data.beacon_block_root = Root::repeat_byte(root_byte);
            let root = compute_signing_root(data.hash_tree_root(), domain);
            let statement = stark::AggregateStatement {
                pubkeys: secrets
                    .iter()
                    .map(|secret| secret.public_key().to_bytes())
                    .collect(),
                leaf_index: leaf,
                message: root.0,
            };
            let signatures = secrets
                .iter()
                .map(|secret| sign(secret, root, leaf).0.to_vec())
                .collect();
            let proof = stark::prove_aggregates(&[statement], &[signatures])
                .expect("leanVM proves two signatures");
            pq::IndexedAttestation {
                attesting_indices: equivocators.to_vec().into(),
                data,
                proof: proof
                    .try_into()
                    .expect("a proof within the container's bound"),
            }
        };
        let slashing = pq::AttesterSlashing {
            attestation_1: indexed(1),
            attestation_2: indexed(2),
        };

        // Gossip, and the Beacon API's pool route, which runs the same rules.
        let seen = SeenOperations::default();
        assert_eq!(attester_slashing_cheap_checks(&seen, &slashing), Ok(()));
        assert_eq!(
            attester_slashing_verdict(&store, &slashing),
            (Outcome::Accept, equivocators.to_vec())
        );
        // The second vote's proof standing in for the first's.
        let mut swapped = slashing.clone();
        swapped.attestation_1.proof = slashing.attestation_2.proof.clone();
        assert_eq!(
            attester_slashing_verdict(&store, &swapped),
            (Outcome::Reject(RejectReason::InvalidOperation), Vec::new())
        );

        // Block production packs it, and the state transition applies it.
        let pooled = PqSlashings {
            proposer_slashings: Vec::new(),
            attester_slashings: vec![swapped, slashing.clone()],
        };
        let packed = pack_pq_slashings(&state, pooled, &config);
        assert_eq!(packed.attester_slashings, vec![slashing.clone()]);
        let mut post = state.clone();
        let balances = ActiveBalanceCache::default();
        stf::pq::process_attester_slashing(&mut post, &slashing, &config, &balances)
            .expect("a packed attester slashing is valid");
        post.apply_pending_mutations();
        for index in equivocators {
            assert!(post.validator(index).unwrap().slashed);
        }
        // Slashed, they leave nothing to pack.
        let again = PqSlashings {
            proposer_slashings: Vec::new(),
            attester_slashings: vec![slashing],
        };
        assert_eq!(
            pack_pq_slashings(&post, again, &config),
            PqSlashings::default()
        );
    }

    #[test]
    fn a_pq_payload_attestation_is_signed_at_the_slots_ptc_leaf() {
        let config = config();
        let mut state = pq_state(&config);
        let slot = state.slot();
        let member = get_ptc(&state, slot, &config).unwrap()[0];
        let leaf = compute_xmss_leaf_index(slot, LEAF_OFFSET_PTC_ATTESTER).unwrap();
        let secret = key(member, leaf, leaf + 1);
        set_key(&mut state, member, &secret);
        let store = store_with(&config, &state);
        let data = gloas::PayloadAttestationData {
            beacon_block_root: BLOCK,
            slot,
            payload_present: true,
            blob_data_available: true,
        };
        let domain = get_domain(
            &state,
            DOMAIN_PTC_ATTESTER,
            Some(compute_epoch_at_slot(slot)),
        );
        let root = compute_signing_root(data.hash_tree_root(), domain);
        let message = |leaf| pq::PayloadAttestationMessage {
            validator_index: member,
            data,
            signature: sign(&secret, root, leaf),
        };
        assert_eq!(
            payload_attestation_stateful_checks(&store, &message(leaf)),
            Outcome::Accept
        );
        assert_eq!(
            payload_attestation_stateful_checks(&store, &message(leaf + 1)),
            Outcome::Reject(RejectReason::BadSignature)
        );
    }

    #[test]
    fn pq_preferences_are_signed_at_the_proposal_slots_preferences_leaf() {
        let config = config();
        let mut state = pq_state(&config);
        let proposer = 7;
        let proposal_slot = state.slot() + 1;
        let leaf =
            compute_xmss_leaf_index(proposal_slot, LEAF_OFFSET_PROPOSER_PREFERENCES).unwrap();
        let secret = key(proposer, leaf, leaf + 1);
        set_key(&mut state, proposer, &secret);
        let message = gloas::ProposerPreferences {
            proposal_slot,
            validator_index: proposer,
            ..Default::default()
        };
        let proposal_epoch = compute_epoch_at_slot(proposal_slot);
        let domain = compute_domain(
            DOMAIN_PROPOSER_PREFERENCES,
            config.fork_version(config.fork_at_epoch(proposal_epoch)),
            state.genesis_validators_root(),
        );
        let root = compute_signing_root(message.hash_tree_root(), domain);
        let signed = |leaf| pq::SignedProposerPreferences {
            message: message.clone(),
            signature: sign(&secret, root, leaf),
        };
        assert!(signed(leaf).signature_valid(&state, &config, proposal_epoch));
        assert!(!signed(leaf + 1).signature_valid(&state, &config, proposal_epoch));
        assert!(<pq::SignedProposerPreferences as PreferencesRules>::judged_by(&state));
        assert!(!<gloas::SignedProposerPreferences as PreferencesRules>::judged_by(&state));
    }

    /// `XMSSPubkey(request.pubkey[16:]) == builder.pubkey`: a request naming
    /// the key with anything in its first 16 bytes still names it.
    #[test]
    fn a_pq_builder_exit_names_its_builder_by_the_last_32_bytes() {
        let builder = XmssPubkey([7; 32]).to_request_key();
        let mut request = builder;
        request.0[0] = 1;
        assert!(<pq::SignedExecutionPayloadBid as BidRules>::exit_names(
            &request, &builder
        ));
        assert!(!<gloas::SignedExecutionPayloadBid as BidRules>::exit_names(
            &request, &builder
        ));
        let other = BlsPubkey([9; 48]);
        assert!(!<pq::SignedExecutionPayloadBid as BidRules>::exit_names(
            &other, &builder
        ));
        assert_eq!(pq::SignedExecutionPayloadBid::default().message().slot, 0);
    }

    /// A PQ bid on a PQ head runs gloas's whole rule over the PQ market: the
    /// head view, the preferences and known payload, the builder, and its
    /// XMSS signature, which only a bid leaf may carry.
    #[test]
    fn a_pq_bid_on_a_pq_head_is_accepted_at_a_bid_leaf() {
        use crate::beacon::builder_market::PqBuilderMarket;
        use crate::beacon::builder_market::test_support::envelope_with_gas_limit;
        use crate::beacon::constants::{
            DOMAIN_BEACON_BUILDER, FAR_FUTURE_EPOCH, PAYLOAD_BUILDER_VERSION,
            XMSS_ATTESTATION_LEAVES, XMSS_RESERVED_LEAVES,
        };
        use crate::beacon::fork_choice::PayloadStatus;
        use crate::beacon::gossip::execution_payload_bid as bid_rules;
        use crate::beacon::gossip::proposer_preferences::dependent_root_at;
        use crate::beacon::helpers::accessors::get_randao_mix;
        use crate::beacon::precheck::fixed_proposer;
        use crate::beacon::primitives::{ExecutionAddress, ExecutionBlockHash};

        let config = config();
        let mut state = pq_state(&config);
        let parent_hash = ExecutionBlockHash::repeat_byte(0x44);
        let gas_limit = 30_000_000;
        // The first bid leaf, and the last attestation leaf just before it.
        let bid_leaf = XMSS_RESERVED_LEAVES + XMSS_ATTESTATION_LEAVES;
        let secret = key(1_000, bid_leaf - 1, bid_leaf);
        {
            let BeaconState::Pq(inner) = &mut state else {
                unreachable!("a PQ test state")
            };
            inner.builders.0.push(gloas::Builder {
                pubkey: XmssPubkey(secret.public_key().to_bytes()).to_request_key(),
                version: PAYLOAD_BUILDER_VERSION,
                execution_address: ExecutionAddress::repeat_byte(1),
                balance: 100_000_000_000,
                deposit_epoch: 0,
                withdrawable_epoch: FAR_FUTURE_EPOCH,
            });
            // Active once the finalized epoch passes its deposit epoch.
            inner.finalized_checkpoint.epoch = 1;
            inner.latest_execution_payload_bid.block_hash = parent_hash;
        }
        state.apply_pending_mutations();
        let store = store_with(&config, &state);
        store.set_head_payload_status(BLOCK, PayloadStatus::Full);

        let bid_slot = state.slot() + 2;
        let dependent_root = dependent_root_at(&state, BLOCK, bid_slot).expect("in the window");
        let proposer = fixed_proposer(&state, bid_slot).expect("in the lookahead");
        let fee_recipient = ExecutionAddress::repeat_byte(0x11);
        let market = PqBuilderMarket::default();
        assert!(market.record_preferences(
            pq::SignedProposerPreferences {
                message: gloas::ProposerPreferences {
                    dependent_root,
                    proposal_slot: bid_slot,
                    validator_index: proposer,
                    fee_recipient,
                    target_gas_limit: gas_limit,
                },
                signature: Default::default(),
            },
            bid_slot - 1,
        ));
        market.record_execution_payload(&envelope_with_gas_limit(
            parent_hash,
            gas_limit,
            BLOCK,
            vec![],
        ));

        let message = gloas::ExecutionPayloadBid {
            parent_block_hash: parent_hash,
            parent_block_root: BLOCK,
            block_hash: ExecutionBlockHash::repeat_byte(0x33),
            prev_randao: get_randao_mix(&state, compute_epoch_at_slot(state.slot())),
            fee_recipient,
            gas_limit,
            builder_index: 0,
            slot: bid_slot,
            value: 1,
            ..Default::default()
        };
        let domain = get_domain(&state, DOMAIN_BEACON_BUILDER, None);
        let root = compute_signing_root(message.hash_tree_root(), domain);
        let signed = |leaf| pq::SignedExecutionPayloadBid {
            message: message.clone(),
            signature: sign(&secret, root, leaf),
        };

        let now = slot_start_ms(&store, bid_slot) + 100;
        assert_eq!(
            bid_rules::cheap_checks(&market, &store, &signed(bid_leaf), now),
            Ok(())
        );
        assert_eq!(
            bid_rules::stateful_checks(&store, &market, &signed(bid_leaf)),
            Outcome::Accept
        );
        assert_eq!(
            bid_rules::stateful_checks(&store, &market, &signed(bid_leaf - 1)),
            Outcome::Reject(RejectReason::BadSignature),
            "an attestation leaf"
        );
    }

    /// The gloas envelope rules against a PQ block, with PQ's request
    /// container: a block never seen is queued, and one whose slot or
    /// request root differs is refused before any signature.
    #[test]
    fn a_pq_envelope_is_matched_against_its_pq_block() {
        use crate::beacon::builder_market::test_support::envelope_with_gas_limit;
        use crate::beacon::primitives::ExecutionBlockHash;

        let config = config();
        let state = pq_state(&config);
        let store = store_with(&config, &state);
        let envelope = |block_root: Root, slot: Slot| {
            let gloas = envelope_with_gas_limit(ExecutionBlockHash::ZERO, 0, block_root, vec![]);
            let mut payload = gloas.payload;
            payload.slot_number = slot;
            pq::SignedExecutionPayloadEnvelope {
                message: pq::ExecutionPayloadEnvelope {
                    payload,
                    execution_requests: Default::default(),
                    builder_index: 0,
                    beacon_block_root: block_root,
                    parent_beacon_block_root: Root::ZERO,
                },
                signature: Default::default(),
            }
        };
        assert_eq!(
            envelope_stateful_checks(&store, &envelope(Root::repeat_byte(3), state.slot())),
            Outcome::Queue(QueueReason::BlockUnknown)
        );
        assert_eq!(
            envelope_stateful_checks(&store, &envelope(BLOCK, state.slot() + 1)),
            Outcome::Reject(RejectReason::SlotMismatch)
        );
        assert_eq!(
            envelope_stateful_checks(&store, &envelope(BLOCK, state.slot())),
            Outcome::Reject(RejectReason::ExecutionRequestsRootMismatch),
            "the block's bid commits to no requests root"
        );
    }

    #[test]
    fn pq_operation_and_request_limits_are_enforced() {
        let mut requests = pq::ExecutionRequests::default();
        assert!(execution_requests_within_limits(&requests));
        requests.voluntary_exits =
            vec![Default::default(); preset::MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD as usize + 1]
                .into();
        assert!(!execution_requests_within_limits(&requests));

        let mut body = pq::BeaconBlockBody::empty();
        assert!(body_operations_within_limits(&body));
        let config = config();
        let state = pq_state(&config);
        let attestation = aggregate(&state, &config, (0, &key(0, 0, 0)), 0, Vec::new())
            .message
            .aggregate;
        body.attestations = vec![attestation; preset::MAX_ATTESTATIONS_PQ as usize + 1].into();
        assert!(!body_operations_within_limits(&body));
    }

    /// The head's window, read through the store: empty for a head before PQ,
    /// and nothing at all while the head's state can't be read.
    #[test]
    fn the_head_window_is_read_off_the_head_state() {
        let config = config();
        let state = pq_state(&config);
        let epoch = get_current_epoch(&state);
        let window = aggregators_in_head_window(&store_with(&config, &state), BLOCK, epoch)
            .expect("the head's state");
        assert_eq!(window, aggregators_window(&state).unwrap());
        assert!(window.contains_key(&state.slot()));

        let gloas = with_validators_at(ForkName::Gloas, 64);
        let epoch = get_current_epoch(&gloas);
        let window = aggregators_in_head_window(&store_with(&config, &gloas), BLOCK, epoch)
            .expect("the head's state");
        assert!(window.is_empty());

        assert_eq!(
            aggregators_in_head_window(&store_with_config(0, config), BLOCK, epoch),
            None
        );
    }

    /// An epoch past the head's window is read off the head's state advanced
    /// to the epoch's start (EIP-8529), as a header of that epoch is judged:
    /// the head's own window stays as it was beside it. An epoch further ahead
    /// than a header is judged for, or before the window, adds nothing.
    #[test]
    fn an_epoch_past_the_head_window_is_read_off_the_advanced_head() {
        let config = config();
        let state = pq_state(&config);
        let state_epoch = get_current_epoch(&state);
        let own_window = aggregators_window(&state).unwrap();
        let store = store_with(&config, &state);

        let epoch = state_epoch + MAX_VOTE_STATE_ADVANCE_EPOCHS;
        let start = compute_start_slot_at_epoch(epoch);
        assert!(!own_window.contains_key(&start), "past the lookahead");
        let window = aggregators_in_head_window(&store, BLOCK, epoch).expect("the head's state");
        let judged_by = pq_vote_state(&store, BLOCK, epoch).expect("within the bound");
        assert_eq!(judged_by.slot(), start);
        let slots = start..start + preset::slots_per_epoch();
        for slot in slots.clone() {
            assert_eq!(
                window.get(&slot),
                slot_aggregators(&judged_by, slot).as_ref()
            );
            assert!(window.contains_key(&slot), "slot {slot}");
        }
        for (slot, aggregators) in &own_window {
            assert_eq!(window.get(slot), Some(aggregators), "slot {slot}");
        }
        assert_eq!(window.len(), own_window.len() + slots.count());

        for epoch in [epoch + 1, state_epoch - 1] {
            assert_eq!(
                aggregators_in_head_window(&store, BLOCK, epoch),
                Some(own_window.clone()),
                "epoch {epoch}"
            );
        }
    }

    /// A head whose state can't be advanced to an epoch past its window has
    /// that epoch read as failed, not as out of its reach: its own window is
    /// not answered with alone. Here no validator can propose by then, every
    /// one being slashed, so the epoch processing on the way fails.
    #[test]
    fn a_head_that_cant_be_advanced_fails_the_read() {
        let config = config();
        let mut state = pq_state(&config);
        for index in 0..state.validator_count() as ValidatorIndex {
            state.validator_mut(index).unwrap().slashed = true;
        }
        state.apply_pending_mutations();
        let state_epoch = get_current_epoch(&state);
        let store = store_with(&config, &state);
        let epoch = state_epoch + MAX_VOTE_STATE_ADVANCE_EPOCHS;
        let checkpoint = Checkpoint { epoch, root: BLOCK };
        assert!(checkpoint_state(&store, &checkpoint, &config).is_err());
        assert_eq!(aggregators_in_head_window(&store, BLOCK, epoch), None);
        // The epochs the head's window reaches still read.
        assert_eq!(
            aggregators_in_head_window(&store, BLOCK, state_epoch),
            Some(aggregators_window(&state).unwrap())
        );
    }
}
