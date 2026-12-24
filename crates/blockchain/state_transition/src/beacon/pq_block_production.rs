//! PQ block production (consensus-specs `specs/izar/beacon-chain.md` and
//! `validator.md`): packing a block's attestations and attester slashings
//! within the fork's signature budgets, and assembling the self-built block
//! and the envelope revealing its payload.
//!
//! A PQ block carries one leanXMSS signature per attester (EIP-8558), so what
//! bounds a block is its signatures, not its attestations:
//!
//! - every attestation and attester slashing signature counts toward
//!   `MAX_ATTESTATION_SIGNATURES_PER_BLOCK`,
//! - attester slashings take at most `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`
//!   of them, and
//! - orbit attesters at most `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK`, so
//!   after missed slots the room goes to the core, whose votes count toward
//!   justification.
//!
//! The packer keeps the attestations with the most core signatures first, and
//! the produced block runs through the state transition before anything is
//! signed, so a body the network would refuse fails here.

use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use ethlambda_storage::pools::VerifiedVote;
use ethlambda_types::beacon::{
    constants,
    containers::{self, BeaconState, ProposedBlock, electra, gloas, pq},
    primitives::{
        Bytes32, Epoch, HashTreeRoot as _, KzgCommitment, Root, Slot, ValidatorIndex, XmssSignature,
    },
};

use super::config::Config;
use super::error::{Error, Result};
use super::helpers::accessors::{
    ActiveBalanceCache, CommitteeCache, CommitteeCacheExt as _, PubkeyIndexCache,
    get_beacon_proposer_index, get_current_epoch, get_previous_epoch,
};
use super::helpers::altair::has_flag;
use super::helpers::gloas::get_attestation_participation_flag_indices;
use super::helpers::misc::compute_epoch_at_slot;
use super::helpers::pq::{
    get_attesting_indices, get_attesting_set, participation_flags, validator_xmss_pubkey,
    verify_xmss_signed_root,
};
use super::helpers::predicates::is_slashable_validator;
use super::observation::{Eligibility, PackingObservation};
use super::preset;
use super::stf::{self, BlockCaches, OwnedBlockCaches};

/// What a self-built PQ block carries, besides what the state already says.
#[derive(Debug, Clone)]
pub struct PqBlockInputs {
    /// The proposer's leanVRF reveal for the slot.
    pub randao_reveal: pq::VrfProof,
    pub graffiti: Bytes32,
    /// Candidate attestations; [`pack_pq_attestations`] keeps what fits.
    pub attestations: Vec<pq::Attestation>,
    pub proposer_slashings: Vec<pq::ProposerSlashing>,
    /// Candidate attester slashings; [`pack_pq_attester_slashings`] keeps
    /// what fits.
    pub attester_slashings: Vec<pq::AttesterSlashing>,
    /// The parent envelope's requests when building on its full payload;
    /// empty otherwise.
    pub parent_execution_requests: pq::ExecutionRequests,
    /// The payload the execution client built, which the envelope reveals.
    pub execution_payload: gloas::ExecutionPayload,
    /// The blobs bundle's commitments, which the bid commits to.
    pub blob_kzg_commitments: Vec<KzgCommitment>,
    /// The payload's own requests, which the bid commits to by root and the
    /// envelope carries.
    pub execution_requests: pq::ExecutionRequests,
}

/// A produced PQ block and the unsigned envelope revealing its payload, and
/// the block's post-state.
#[derive(Debug, Clone)]
pub struct PqProduced {
    pub block: ProposedBlock,
    pub envelope: containers::ExecutionPayloadEnvelope,
    pub post: BeaconState,
}

/// The signatures an attester slashing carries, in both of its indexed
/// attestations.
fn slashing_signatures(slashing: &pq::AttesterSlashing) -> u64 {
    (slashing.attestation_1.attesting_indices.len()
        + slashing.attestation_2.attesting_indices.len()) as u64
}

/// The attester slashings of `candidates` a block can carry, in order:
/// at most `MAX_ATTESTER_SLASHINGS_IZAR`, together within
/// `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK` signatures. One that does not
/// fit is skipped, not the rest.
pub fn pack_pq_attester_slashings(
    candidates: Vec<pq::AttesterSlashing>,
) -> Vec<pq::AttesterSlashing> {
    let budget = preset::max_attester_slashing_signatures_per_block();
    let mut used = 0u64;
    let mut packed = Vec::new();
    for slashing in candidates {
        if packed.len() >= preset::max_attester_slashings_izar() {
            break;
        }
        let signatures = slashing_signatures(&slashing);
        if used + signatures > budget {
            continue;
        }
        used += signatures;
        packed.push(slashing);
    }
    packed
}

/// An attestation the packer may take, with its signatures by role.
struct Candidate {
    attestation: pq::Attestation,
    core: u64,
    orbit: u64,
    total: u64,
}

/// The attestations of `candidates` a block on `state` (advanced to the
/// block's slot) can carry: only those `process_attestation` could accept
/// (a target in the previous or current epoch matching the slot's, past the
/// inclusion delay, every committee named), the ones with the most core
/// signatures first, at most `MAX_ATTESTATIONS_IZAR`, within the
/// `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` left after `slashing_signatures`,
/// and within `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK` orbit signatures.
///
/// An attestation that does not fit is skipped, not the rest: a smaller one
/// after it may.
pub fn pack_pq_attestations(
    state: &BeaconState,
    candidates: Vec<pq::Attestation>,
    slashing_signatures: u64,
    committees: &CommitteeCache,
) -> Vec<pq::Attestation> {
    let current_epoch = get_current_epoch(state);
    let previous_epoch = get_previous_epoch(state);
    let mut weighed: Vec<Candidate> = candidates
        .into_iter()
        .filter_map(|attestation| {
            let data = attestation.data;
            let target_epoch = data.target.epoch;
            let includable = (target_epoch == current_epoch || target_epoch == previous_epoch)
                && target_epoch == compute_epoch_at_slot(data.slot)
                && data.slot + preset::MIN_ATTESTATION_INCLUSION_DELAY <= state.slot();
            if !includable {
                return None;
            }
            let set = get_attesting_set(state, target_epoch).ok()?;
            let core: HashSet<ValidatorIndex> = set.core.iter().copied().collect();
            let orbit: HashSet<ValidatorIndex> = set.orbit.iter().copied().collect();
            let indices = get_attesting_indices(state, &attestation, committees).ok()?;
            if indices.is_empty() || indices.len() != attestation.signature.len() {
                return None;
            }
            Some(Candidate {
                core: indices.iter().filter(|index| core.contains(index)).count() as u64,
                orbit: indices.iter().filter(|index| orbit.contains(index)).count() as u64,
                total: indices.len() as u64,
                attestation,
            })
        })
        .collect();
    weighed.sort_by(|a, b| b.core.cmp(&a.core).then(b.total.cmp(&a.total)));

    let signature_budget =
        preset::max_attestation_signatures_per_block().saturating_sub(slashing_signatures);
    let orbit_budget = preset::max_orbit_attestation_signatures_per_block();
    let (mut signatures, mut orbit) = (0u64, 0u64);
    // A pool can hold one vote twice; the second earns nothing and spends
    // signatures of the budget.
    let mut seen = HashSet::new();
    let mut packed = Vec::new();
    for candidate in weighed {
        if packed.len() >= preset::MAX_ATTESTATIONS_IZAR {
            break;
        }
        let key = (
            candidate.attestation.data.hash_tree_root(),
            candidate.attestation.aggregation_bits.hash_tree_root(),
            candidate.attestation.committee_bits.hash_tree_root(),
        );
        if seen.contains(&key) {
            continue;
        }
        if signatures + candidate.total > signature_budget || orbit + candidate.orbit > orbit_budget
        {
            continue;
        }
        signatures += candidate.total;
        orbit += candidate.orbit;
        seen.insert(key);
        packed.push(candidate.attestation);
    }
    packed
}

/// `slashing` as `validator.md` has a proposer include it: only the indices
/// both attestations share, split into slashings of at most half of
/// `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK` indices each. Every index has
/// its own signature, so each part is a slashing of its own. Of the shared
/// indices, only those `slashable` accepts are kept: the others spend
/// signatures of the block's budget and slash nobody.
fn split_attester_slashing(
    slashing: &pq::AttesterSlashing,
    slashable: impl Fn(ValidatorIndex) -> bool,
) -> Vec<pq::AttesterSlashing> {
    fn signed(attestation: &pq::IndexedAttestation) -> BTreeMap<ValidatorIndex, &XmssSignature> {
        attestation
            .attesting_indices
            .iter()
            .copied()
            .zip(attestation.signature.iter())
            .collect()
    }
    let first = signed(&slashing.attestation_1);
    let second = signed(&slashing.attestation_2);
    let shared: Vec<ValidatorIndex> = first
        .keys()
        .copied()
        .filter(|index| second.contains_key(index) && slashable(*index))
        .collect();
    let part = |indices: &[ValidatorIndex],
                data: containers::AttestationData,
                signatures: &BTreeMap<ValidatorIndex, &XmssSignature>| {
        let signature: Vec<XmssSignature> = indices
            .iter()
            .map(|index| signatures[index].clone())
            .collect();
        Some(pq::IndexedAttestation {
            attesting_indices: indices.to_vec().try_into().ok()?,
            data,
            signature: signature.try_into().ok()?,
        })
    };
    let limit = (preset::max_attester_slashing_signatures_per_block() / 2).max(1) as usize;
    shared
        .chunks(limit)
        .filter_map(|indices| {
            Some(pq::AttesterSlashing {
                attestation_1: part(indices, slashing.attestation_1.data, &first)?,
                attestation_2: part(indices, slashing.attestation_2.data, &second)?,
            })
        })
        .collect()
}

/// The slashings of the pool a PQ block on `state` can carry: proposer
/// slashings first, as block processing takes them
/// ([`choose_pq_proposer_slashings`]), then attester slashings within their
/// signature budget ([`choose_pq_attester_slashings`]).
pub fn pack_pq_slashings(
    state: &BeaconState,
    proposer_slashings: Vec<pq::ProposerSlashing>,
    attester_slashings: Vec<pq::AttesterSlashing>,
    config: &Config,
) -> (Vec<pq::ProposerSlashing>, Vec<pq::AttesterSlashing>) {
    let (proposers, slashed) = choose_pq_proposer_slashings(state, proposer_slashings, config);
    let attesters = choose_pq_attester_slashings(slashed, attester_slashings, config);
    (proposers, attesters)
}

/// A block's pre-state with the slashings packed so far applied: what the
/// next one is tried against.
pub struct SlashedState {
    state: BeaconState,
    active_balances: ActiveBalanceCache,
}

/// The proposer slashings of the pool a PQ block on `state` can carry, and
/// `state` with them applied. Each is applied to a scratch copy before the
/// next is tried, so none is packed that an earlier one made pointless.
///
/// `state` is the block's pre-state with the parent payload already applied:
/// block processing applies it first, and it can make a validator
/// unslashable.
pub fn choose_pq_proposer_slashings(
    state: &BeaconState,
    slashings: Vec<pq::ProposerSlashing>,
    config: &Config,
) -> (Vec<pq::ProposerSlashing>, SlashedState) {
    let active_balances = ActiveBalanceCache::default();
    let mut scratch = state.clone();
    let mut packed = Vec::new();
    for slashing in slashings {
        if packed.len() == preset::MAX_PROPOSER_SLASHINGS {
            break;
        }
        let mut trial = scratch.clone();
        if stf::pq::process_proposer_slashing(&mut trial, &slashing, config, &active_balances)
            .is_ok()
        {
            scratch = trial;
            packed.push(slashing);
        }
    }
    let slashed = SlashedState {
        state: scratch,
        active_balances,
    };
    (packed, slashed)
}

/// The attester slashings of the pool a PQ block can carry after the proposer
/// slashings `slashed` has applied: split as [`split_attester_slashing`] says,
/// within `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`, each applied before
/// the next is tried.
pub fn choose_pq_attester_slashings(
    slashed: SlashedState,
    slashings: Vec<pq::AttesterSlashing>,
    config: &Config,
) -> Vec<pq::AttesterSlashing> {
    let SlashedState {
        state: mut scratch,
        active_balances,
    } = slashed;
    let budget = preset::max_attester_slashing_signatures_per_block();
    let mut used = 0u64;
    let mut packed = Vec::new();
    for slashing in slashings {
        let epoch = get_current_epoch(&scratch);
        let parts = split_attester_slashing(&slashing, |index| {
            scratch
                .validator(index)
                .is_ok_and(|validator| is_slashable_validator(validator, epoch))
        });
        for part in parts {
            let signatures = slashing_signatures(&part);
            if packed.len() == preset::max_attester_slashings_izar() || used + signatures > budget {
                continue;
            }
            let mut trial = scratch.clone();
            if stf::pq::process_attester_slashing(&mut trial, &part, config, &active_balances)
                .is_ok()
            {
                scratch = trial;
                used += signatures;
                packed.push(part);
            }
        }
    }
    packed
}

/// A pool vote worth including, and where it ranks: smaller first.
struct Ranked<'a> {
    vote: &'a VerifiedVote,
    data_root: Root,
    is_orbit: bool,
    /// `validator.md`'s order: the previous slot's votes, then those still
    /// timely for the source flag, then those with a target in the previous
    /// epoch, then the rest.
    class: u8,
}

/// `compute_block_attestations` (`validator.md`): the attestations the pool's
/// `votes` make up for a block on `state` (advanced to the block's slot), in
/// order of priority, within the signatures `attester_slashings`, the block's
/// own, leave.
///
/// The limits count single votes: a set of votes on one data larger than
/// what is left of the budget is cut to it, not dropped. They are
/// `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` less the slashings' signatures,
/// `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK` orbit votes, and
/// `MAX_ATTESTATIONS_IZAR` distinct data.
///
/// A vote is left out when it would earn its attester no flag it does not
/// already have, when its attester is in no such committee on this branch, or
/// when its signature does not verify under the attester's key here. The last
/// is checked only if that key is not the one the vote was verified under
/// when it was pooled.
///
/// `parent_slot` is the slot of the block's parent, which the head flag of a
/// vote on it depends on.
pub fn compute_block_attestations(
    state: &BeaconState,
    votes: &[Arc<VerifiedVote>],
    attester_slashings: &[pq::AttesterSlashing],
    parent_slot: Slot,
    committees: &CommitteeCache,
) -> Result<Vec<pq::Attestation>> {
    compute_block_attestations_observed(
        state,
        votes,
        attester_slashings,
        parent_slot,
        committees,
        None,
    )
}

/// [`compute_block_attestations`], what the call did written to `packing`
/// when one is given (see [`PackingObservation`]), whose start is this call's
/// unless the caller already started it. It decides the same either way.
pub fn compute_block_attestations_observed(
    state: &BeaconState,
    votes: &[Arc<VerifiedVote>],
    attester_slashings: &[pq::AttesterSlashing],
    parent_slot: Slot,
    committees: &CommitteeCache,
    mut packing: Option<&mut PackingObservation>,
) -> Result<Vec<pq::Attestation>> {
    if let Some(packing) = packing.as_deref_mut() {
        packing.start();
    }
    let packed = pack_ranked(
        state,
        votes,
        attester_slashings,
        parent_slot,
        committees,
        packing.as_deref_mut(),
    );
    if let Some(packing) = packing {
        packing.finish(packed.is_ok());
    }
    packed
}

fn pack_ranked(
    state: &BeaconState,
    votes: &[Arc<VerifiedVote>],
    attester_slashings: &[pq::AttesterSlashing],
    parent_slot: Slot,
    committees: &CommitteeCache,
    mut packing: Option<&mut PackingObservation>,
) -> Result<Vec<pq::Attestation>> {
    // The chosen slashings, and so the budget they leave, are fixed before
    // any vote is ranked: a ranking that fails leaves them in the block, and
    // what is measured says so.
    let slashing_signatures: u64 = attester_slashings.iter().map(slashing_signatures).sum();
    let signature_budget =
        preset::max_attestation_signatures_per_block().saturating_sub(slashing_signatures);
    if let Some(packing) = packing.as_deref_mut() {
        packing.attester_slashing_signatures = Some(slashing_signatures);
        packing.ordinary_limit = Some(signature_budget);
    }
    let ranked = rank_votes(state, votes, parent_slot, committees)?;

    let orbit_budget = preset::max_orbit_attestation_signatures_per_block();
    let (mut signatures, mut orbit_signatures) = (0u64, 0u64);
    // What a measuring caller reads, counted for one alone.
    let mut eligible = packing.is_some().then(|| Eligibility {
        complete: true,
        ..Eligibility::default()
    });
    let mut groups: Vec<(Root, Vec<&pq::SingleAttestation>)> = Vec::new();
    for candidate in ranked {
        if signatures == signature_budget {
            if let Some(eligible) = &mut eligible {
                eligible.complete = false;
            }
            break;
        }
        if candidate.is_orbit && orbit_signatures == orbit_budget {
            // Passed over before it is known to verify here, so neither
            // eligible nor not.
            if let Some(eligible) = &mut eligible {
                eligible.complete = false;
            }
            continue;
        }
        if !verifies_here(state, candidate.vote) {
            continue;
        }
        if let Some(eligible) = &mut eligible {
            if candidate.is_orbit {
                eligible.orbit += 1;
            } else {
                eligible.core += 1;
            }
        }
        let group = match groups
            .iter()
            .position(|(root, _)| *root == candidate.data_root)
        {
            Some(position) => position,
            None if groups.len() == preset::MAX_ATTESTATIONS_IZAR => continue,
            None => {
                groups.push((candidate.data_root, Vec::new()));
                groups.len() - 1
            }
        };
        groups[group].1.push(&candidate.vote.attestation);
        signatures += 1;
        orbit_signatures += u64::from(candidate.is_orbit);
    }
    if let Some(packing) = packing {
        packing.eligible = eligible;
        packing.selected_core = signatures - orbit_signatures;
        packing.selected_orbit = orbit_signatures;
    }
    groups
        .iter()
        .map(|(_, group)| compute_attestation_from_group(state, group, committees))
        .collect()
}

/// The votes of `votes` a block on `state` could include and that would earn
/// their attester something, best first.
fn rank_votes<'a>(
    state: &BeaconState,
    votes: &'a [Arc<VerifiedVote>],
    parent_slot: Slot,
    committees: &CommitteeCache,
) -> Result<Vec<Ranked<'a>>> {
    let current_epoch = get_current_epoch(state);
    let previous_epoch = get_previous_epoch(state);
    // The flags a vote earns depend on its data alone, so they are worked out
    // once per data. `None`: no block on this state can include it.
    let mut flags_of: HashMap<Root, Option<Vec<usize>>> = HashMap::new();
    let mut orbits: HashMap<Epoch, HashSet<ValidatorIndex>> = HashMap::new();
    let mut ranked = Vec::new();
    for vote in votes {
        let single = &vote.attestation;
        let data = &single.data;
        let target_epoch = data.target.epoch;
        let data_root = data.hash_tree_root();
        let flags = flags_of.entry(data_root).or_insert_with(|| {
            let includable = (target_epoch == current_epoch || target_epoch == previous_epoch)
                && target_epoch == compute_epoch_at_slot(data.slot)
                && data.slot + preset::MIN_ATTESTATION_INCLUSION_DELAY <= state.slot()
                && data.index < 2;
            if !includable {
                return None;
            }
            let delay = state.slot() - data.slot;
            // Also an error for a source this branch did not justify, which
            // no block on it can include.
            get_attestation_participation_flag_indices(state, data, delay, parent_slot).ok()
        });
        let Some(flags) = flags else { continue };
        let held = participation_flags(state, single.attester_index, target_epoch)?;
        if flags.iter().all(|flag| has_flag(held, *flag)) {
            continue;
        }
        let epoch_committees = committees.committees(state, target_epoch);
        let in_committee = epoch_committees
            .committee(data.slot, single.committee_index)
            .is_ok_and(|committee| committee.contains(&single.attester_index));
        if !in_committee {
            continue;
        }
        if let Entry::Vacant(entry) = orbits.entry(target_epoch) {
            let set = get_attesting_set(state, target_epoch)?;
            entry.insert(set.orbit.iter().copied().collect());
        }
        let class = if data.slot + 1 == state.slot() {
            0
        } else if flags.contains(&constants::TIMELY_SOURCE_FLAG_INDEX) {
            1
        } else if target_epoch == previous_epoch && previous_epoch != current_epoch {
            2
        } else {
            3
        };
        ranked.push(Ranked {
            vote,
            data_root,
            is_orbit: orbits[&target_epoch].contains(&single.attester_index),
            class,
        });
    }

    // Within a slot, the data with more attesters comes first; within a data,
    // the core, whose votes are the ones that justify.
    let mut attesters: HashMap<Root, usize> = HashMap::new();
    for candidate in &ranked {
        *attesters.entry(candidate.data_root).or_default() += 1;
    }
    ranked.sort_by_key(|candidate| {
        let single = &candidate.vote.attestation;
        (
            candidate.class,
            Reverse(single.data.slot),
            Reverse(attesters[&candidate.data_root]),
            candidate.data_root,
            candidate.is_orbit,
            single.attester_index,
        )
    });
    Ok(ranked)
}

/// Whether `vote`'s signature holds on `state`: without a check when the key
/// it was verified under is the attester's key here too.
fn verifies_here(state: &BeaconState, vote: &VerifiedVote) -> bool {
    let single = &vote.attestation;
    let Ok(pubkey) = validator_xmss_pubkey(state, single.attester_index) else {
        return false;
    };
    pubkey == vote.pubkey
        || verify_xmss_signed_root(
            state,
            &pubkey,
            single.data.hash_tree_root(),
            constants::DOMAIN_BEACON_ATTESTER,
            Some(single.data.target.epoch),
            &single.signature,
        )
}

/// `compute_attestation_from_group` (`validator.md`): the attestation that
/// votes with the same data from distinct attesters make up, each attester's
/// signature in the order of the attesters' indices.
fn compute_attestation_from_group(
    state: &BeaconState,
    group: &[&pq::SingleAttestation],
    committees: &CommitteeCache,
) -> Result<pq::Attestation> {
    let data = group
        .first()
        .ok_or(Error::SpecAssert("compute_attestation_from_group: group"))?
        .data;
    let committee_indices: BTreeSet<u64> =
        group.iter().map(|single| single.committee_index).collect();
    let signatures: BTreeMap<ValidatorIndex, XmssSignature> = group
        .iter()
        .map(|single| (single.attester_index, single.signature.clone()))
        .collect();
    let epoch_committees = committees.committees(state, data.target.epoch);

    let mut attests = Vec::new();
    let mut committee_bits = electra::CommitteeBits::default();
    for &committee_index in &committee_indices {
        let committee = epoch_committees.committee(data.slot, committee_index)?;
        attests.extend(committee.iter().map(|index| signatures.contains_key(index)));
        committee_bits
            .set(committee_index as usize, true)
            .map_err(|_| Error::SpecAssert("committee_index < MAX_COMMITTEES_PER_SLOT"))?;
    }
    let mut aggregation_bits = gloas::AggregationBits::with_length(attests.len())
        .map_err(|_| Error::SpecAssert("len(aggregation_bits) <= MAX_VALIDATORS_PER_SLOT"))?;
    for (position, _) in attests.iter().enumerate().filter(|(_, attests)| **attests) {
        aggregation_bits
            .set(position, true)
            .map_err(|_| Error::SpecAssert("position < len(aggregation_bits)"))?;
    }
    Ok(pq::Attestation {
        aggregation_bits,
        data,
        signature: signatures
            .into_values()
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| Error::SpecAssert("len(signature) <= MAX_VALIDATORS_PER_SLOT"))?,
        committee_bits,
    })
}

/// What a PQ block body carries when it commits to another builder's bid
/// rather than to a payload this node built.
#[derive(Debug, Clone)]
pub struct PqBidBlockInputs {
    /// As [`PqBlockInputs::randao_reveal`].
    pub randao_reveal: pq::VrfProof,
    pub graffiti: Bytes32,
    pub attestations: Vec<pq::Attestation>,
    pub proposer_slashings: Vec<pq::ProposerSlashing>,
    pub attester_slashings: Vec<pq::AttesterSlashing>,
    pub parent_execution_requests: pq::ExecutionRequests,
    pub signed_bid: pq::SignedExecutionPayloadBid,
}

/// The unsigned PQ block for the slot `state` has been advanced to, its
/// state root computed, and its post-state.
///
/// The attestations and attester slashings are packed within the block's
/// signature budgets, and the block runs through PQ's `process_block` on a
/// copy of `state`, which also rejects a body the network would.
fn assemble_block(
    state: &BeaconState,
    inputs: PqBidBlockInputs,
    config: &Config,
    pubkey_indices: &PubkeyIndexCache,
    options: stf::block::BlockProcessingOptions,
) -> Result<(pq::BeaconBlock, BeaconState)> {
    if !matches!(state, BeaconState::Pq(_)) {
        return Err(Error::UnsupportedForFork {
            function: "PQ block production",
            fork: state.fork_name(),
        });
    }
    let scratch = OwnedBlockCaches::default();
    let attester_slashings = pack_pq_attester_slashings(inputs.attester_slashings);
    let slashing_signatures = attester_slashings.iter().map(slashing_signatures).sum();
    let attestations = pack_pq_attestations(
        state,
        inputs.attestations,
        slashing_signatures,
        &scratch.committees,
    );
    let body = pq::BeaconBlockBody {
        randao_reveal: inputs.randao_reveal,
        graffiti: inputs.graffiti,
        proposer_slashings: inputs
            .proposer_slashings
            .try_into()
            .map_err(|_| Error::SpecAssert("len(proposer_slashings) <= MAX_PROPOSER_SLASHINGS"))?,
        attester_slashings: attester_slashings.try_into().map_err(|_| {
            Error::SpecAssert("len(attester_slashings) <= MAX_ATTESTER_SLASHINGS_IZAR")
        })?,
        attestations: attestations
            .try_into()
            .map_err(|_| Error::SpecAssert("len(attestations) <= MAX_ATTESTATIONS_IZAR"))?,
        signed_execution_payload_bid: inputs.signed_bid,
        parent_execution_requests: inputs.parent_execution_requests,
    };
    let mut block = pq::BeaconBlock {
        slot: state.slot(),
        proposer_index: get_beacon_proposer_index(state)?,
        parent_root: state.latest_block_header().hash_tree_root(),
        state_root: Root::ZERO,
        body,
    };
    let mut post = state.clone();
    let caches = BlockCaches {
        pubkey_indices,
        ..scratch.caches()
    };
    stf::pq::process_block(&mut post, &block, config, caches, options)?;
    post.apply_pending_mutations();
    block.state_root = post.hash_tree_root();
    Ok((block, post))
}

/// The unsigned PQ block for the slot `state` has been advanced to,
/// committing to a builder's signed bid. `process_block` holds the bid to
/// `process_execution_payload_bid`, its leanXMSS signature included. There is
/// no envelope: the builder reveals the payload itself.
pub fn assemble_pq_block_on_bid(
    state: &BeaconState,
    inputs: PqBidBlockInputs,
    config: &Config,
    pubkey_indices: &PubkeyIndexCache,
    options: stf::block::BlockProcessingOptions,
) -> Result<ProposedBlock> {
    assemble_block(state, inputs, config, pubkey_indices, options)
        .map(|(block, _)| ProposedBlock::from(block))
}

/// The unsigned self-built PQ block for the slot `state` has been advanced
/// to, its state root computed, and the unsigned envelope for its payload.
///
/// The block is [`assemble_block`]'s, its bid naming the payload; the envelope
/// is checked against that post-state with every condition
/// `verify_execution_payload_envelope` holds it to but the signature. Only a
/// caller that leaves the RANDAO reveal unchecked passes `options` other than
/// the default.
pub fn assemble_pq_block(
    state: &BeaconState,
    inputs: PqBlockInputs,
    config: &Config,
    pubkey_indices: &PubkeyIndexCache,
    options: stf::block::BlockProcessingOptions,
) -> Result<PqProduced> {
    let payload = &inputs.execution_payload;
    let parent_root = state.latest_block_header().hash_tree_root();
    let bid = gloas::ExecutionPayloadBid {
        parent_block_hash: payload.parent_hash,
        parent_block_root: parent_root,
        block_hash: payload.block_hash,
        prev_randao: payload.prev_randao,
        fee_recipient: payload.fee_recipient,
        gas_limit: payload.gas_limit,
        builder_index: constants::BUILDER_INDEX_SELF_BUILD,
        slot: state.slot(),
        value: 0,
        execution_payment: 0,
        blob_kzg_commitments: inputs.blob_kzg_commitments.try_into().map_err(|_| {
            Error::SpecAssert("len(blob_kzg_commitments) <= MAX_BLOB_COMMITMENTS_PER_BLOCK")
        })?,
        execution_requests_root: inputs.execution_requests.hash_tree_root(),
    };
    let (block, post) = assemble_block(
        state,
        PqBidBlockInputs {
            randao_reveal: inputs.randao_reveal,
            graffiti: inputs.graffiti,
            attestations: inputs.attestations,
            proposer_slashings: inputs.proposer_slashings,
            attester_slashings: inputs.attester_slashings,
            parent_execution_requests: inputs.parent_execution_requests,
            signed_bid: pq::SignedExecutionPayloadBid {
                message: bid,
                signature: Default::default(),
            },
        },
        config,
        pubkey_indices,
        options,
    )?;

    let envelope = containers::ExecutionPayloadEnvelope::Pq(pq::ExecutionPayloadEnvelope {
        payload: inputs.execution_payload,
        execution_requests: inputs.execution_requests,
        builder_index: constants::BUILDER_INDEX_SELF_BUILD,
        beacon_block_root: block.hash_tree_root(),
        parent_beacon_block_root: parent_root,
    });
    super::gloas_block_production::check_envelope(&post, &envelope, config)?;
    Ok(PqProduced {
        block: ProposedBlock::from(block),
        envelope,
        post,
    })
}
