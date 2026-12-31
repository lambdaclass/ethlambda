//! Fork-boundary state upgrades.
//!
//! `process_slots` runs an irregular state change whenever it advances the
//! state across a fork's activation epoch: the state's shape itself changes,
//! which an ordinary block-driven mutation can never do. Each fork that
//! changes the state's shape gets one function here, named and structured
//! after the specification's own `upgrade_to_<fork>`, plus one arm in
//! [`upgrade_state`] so a caller that only knows the target [`ForkName`] does
//! not have to match on it itself.
//!
//! Every upgrade function takes the pre-state by reference and returns a new
//! post-state rather than mutating in place. The two states are different
//! Rust types (`phase0::BeaconState` and `altair::BeaconState` are not the
//! same struct), so an in-place upgrade is not expressible in the type system
//! to begin with, and returning a value keeps the field-by-field mapping laid
//! out once, in one place, checkable against the specification's own
//! constructor line by line.

use std::collections::{HashMap, HashSet};

use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::{
    BeaconState, EpochParticipation, Fork, GloasFamilyMut, InactivityScores, altair, bellatrix,
    capella, deneb, electra, fulu, gloas, heze, phase0, pq,
};
use crate::beacon::error::{Error, Result};
use crate::beacon::fork::ForkName;
use crate::beacon::helpers::accessors::{CommitteeCache, CommitteeCacheExt, get_current_epoch};
use crate::beacon::helpers::attestation::get_attesting_indices;
use crate::beacon::helpers::misc::{
    compute_activation_exit_epoch, compute_epoch_at_slot, compute_start_slot_at_epoch,
};
use crate::beacon::helpers::mutators::{decrease_balance, increase_balance};
use crate::beacon::helpers::pq as pq_helpers;
use crate::beacon::lean_fork_unreachable;
use crate::beacon::preset;
use crate::beacon::primitives::{
    BlsPubkey, BlsSignature, Bytes32, ExecutionAddress, ExecutionBlockHash, Gwei,
    HashTreeRoot as _, Root, Uint256, ValidatorIndex, VrfRoot, XmssPubkey,
};

/// Replays `pending_attestations` into `post`'s `previous_epoch_participation`.
///
/// Phase0 scores an attestation only at the epoch boundary, by replaying
/// whatever accumulated in `previous_epoch_attestations`. Altair scores one
/// the moment it is processed and keeps no backlog, so without this step the
/// upgrade would silently discard the attestations phase0 was still holding
/// for the epoch that was in progress when the fork activated: those flags
/// are exactly what the next epoch boundary's rewards pass reads.
///
/// Takes `post` as the enum rather than the concrete altair struct because
/// [`get_attestation_participation_flag_indices`](crate::beacon::helpers::altair::get_attestation_participation_flag_indices)
/// and [`get_attesting_indices`] both read only fields every fork shares
/// (justified checkpoints, block roots, committees), so they are written
/// against `&BeaconState` like every other state accessor in this module. The
/// match is repeated once per attestation rather than hoisted above the loop
/// so that each iteration's immutable borrow (for those two calls) ends
/// before the mutable borrow (for writing the flags) begins; a single match
/// held across the whole loop would keep the mutable borrow alive throughout
/// and rule out the immutable calls entirely.
fn translate_participation(
    post: &mut BeaconState,
    pending_attestations: &[phase0::PendingAttestation],
) -> Result<()> {
    // The upgrade's own cache, not one threaded in from the caller: these are
    // the pre-state's `previous_epoch_attestations`, so every one of them
    // targets the epoch before the fork and they share that one shuffling
    // between them, and a fork transition runs once per network rather than
    // once per block. Nothing outside this loop needs it afterwards.
    let committees = CommitteeCache::default();

    for attestation in pending_attestations {
        let participation_flag_indices =
            crate::beacon::helpers::altair::get_attestation_participation_flag_indices(
                post,
                &attestation.data,
                attestation.inclusion_delay,
            )?;

        // `get_attesting_indices` is typed for a phase0 `Attestation`, not a
        // `PendingAttestation`. The two carry exactly the fields it reads
        // (`data` and `aggregation_bits`); a signature-less `Attestation`
        // assembled from them stands in rather than adding a second,
        // decomposed entry point for one caller.
        let attestation_for_indices = phase0::Attestation {
            aggregation_bits: attestation.aggregation_bits.clone(),
            data: attestation.data,
            signature: BlsSignature::default(),
        };
        let attesting_indices = get_attesting_indices(post, &attestation_for_indices, &committees)?;

        let altair_state = match post {
            BeaconState::Altair(state) => state,
            other => {
                return Err(Error::UnsupportedForFork {
                    function: "translate_participation",
                    fork: other.fork_name(),
                });
            }
        };
        for index in attesting_indices {
            let entry = altair_state
                .previous_epoch_participation
                .get_mut(index as usize)
                .ok_or(Error::UnknownValidator(index))?;
            for &flag_index in &participation_flag_indices {
                *entry = crate::beacon::helpers::altair::add_flag(*entry, flag_index);
            }
        }
    }

    Ok(())
}

/// Upgrades a phase0 state to altair's shape.
///
/// Transcribed from `specs/altair/fork.md`'s `upgrade_to_altair`. Fields
/// through `slashings` carry over unchanged; `previous_epoch_attestations`
/// and `current_epoch_attestations` have no altair counterpart and are
/// dropped, replaced by freshly zeroed participation flags one entry per
/// validator (never left empty, since every validator needs a flag byte from
/// the moment the fork activates); `inactivity_scores` is likewise zeroed at
/// one entry per validator, since inactivity leak accounting starts fresh
/// here. `fork` is rebuilt rather than carried over: its `previous_version`
/// becomes the pre-state's `current_version`, and `current_version` becomes
/// `config.altair_fork_version`, which is what makes this the fork boundary
/// rather than a same-fork slot advance.
pub fn upgrade_to_altair(
    pre: &phase0::BeaconState,
    config: &Config,
) -> Result<altair::BeaconState> {
    // Equivalent to the spec's `phase0.get_current_epoch(pre)`: computed
    // straight from `pre.slot` rather than through the `get_current_epoch`
    // accessor, which needs `&BeaconState` and so would otherwise force a
    // whole-state clone just to read one field of it.
    let epoch = compute_epoch_at_slot(pre.slot);
    let validator_count = pre.validators.len();

    let fork = Fork {
        previous_version: pre.fork.current_version,
        current_version: config.altair_fork_version,
        epoch,
    };

    // `SyncCommittee` has no `Default` impl (its `SszVector` field does not,
    // unlike `SszList`, since a vector can never be validly empty). This
    // placeholder exists only so the struct literal below type-checks before
    // the real committees, derived a few lines down from `post` itself, are
    // known. It is never observed: `get_next_sync_committee` reads
    // `validators`, `slot`, and `randao_mixes`, none of which are the sync
    // committee fields it is about to overwrite.
    let placeholder_sync_committee = altair::SyncCommittee {
        pubkeys: altair::SyncCommitteePubkeys::try_from(vec![
            BlsPubkey::default();
            preset::sync_committee_size()
        ])?,
        aggregate_pubkey: BlsPubkey::default(),
    };

    let post = altair::BeaconState {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork,
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        eth1_data: pre.eth1_data.clone(),
        eth1_data_votes: pre.eth1_data_votes.clone(),
        eth1_deposit_index: pre.eth1_deposit_index,
        validators: pre.validators.clone(),
        balances: pre.balances.clone(),
        randao_mixes: pre.randao_mixes.clone(),
        slashings: pre.slashings.clone(),
        previous_epoch_participation: EpochParticipation::repeat(0, validator_count)?,
        current_epoch_participation: EpochParticipation::repeat(0, validator_count)?,
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        inactivity_scores: InactivityScores::try_from(vec![0u64; validator_count])?,
        current_sync_committee: placeholder_sync_committee.clone(),
        next_sync_committee: placeholder_sync_committee,
    };
    let mut post = BeaconState::Altair(post);

    // Fill in previous epoch participation from the pre-state's pending
    // attestations, before the sync committees below: matches the spec's own
    // ordering, and neither step depends on the other's result.
    translate_participation(&mut post, &pre.previous_epoch_attestations)?;

    // Fill in sync committees. The specification calls `get_next_sync_committee`
    // twice rather than computing it once and cloning the result, and its own
    // comment says why: at the fork boundary there has been no sync-committee
    // period boundary yet, so the current and next committees are the *same*
    // committee by construction, not merely equal by coincidence. Calling
    // the function twice keeps that guarantee explicit rather than relying on
    // a clone to preserve it.
    let current_sync_committee = crate::beacon::helpers::altair::get_next_sync_committee(&post)?;
    let next_sync_committee = crate::beacon::helpers::altair::get_next_sync_committee(&post)?;

    let BeaconState::Altair(mut post) = post else {
        unreachable!("post was constructed as BeaconState::Altair immediately above")
    };
    post.current_sync_committee = current_sync_committee;
    post.next_sync_committee = next_sync_committee;

    Ok(post)
}

// ---------------------------------------------------------------------------
// Fork-state projections
// ---------------------------------------------------------------------------
//
// `upgrade_to_altair` takes its pre-state as the concrete `phase0::BeaconState`
// because phase0 already has a crate-wide projection to reuse
// (`crate::beacon::stf::phase0_state_ref`). Every upgrade below instead takes
// `pre: &BeaconState`, the enum, and projects down to the concrete struct
// itself: `upgrade_state` calls every one of these through the same
// signature, and threading the enum through uniformly is what lets it
// dispatch on `to: ForkName` alone rather than also matching on `pre`'s own
// shape at each call site. Altair and fulu already have a crate-wide
// projection of their own to reuse (`crate::beacon::helpers::altair::altair_state_ref`,
// `crate::beacon::helpers::fulu::fulu_state_ref`); bellatrix, capella, deneb, and
// electra do not, so those four are projected locally here, on the same
// pattern `crate::beacon::stf::phase0_state`/`phase0_state_ref` set. None of the four
// needs a mutable counterpart: [`upgrade_to_electra`] is the one function
// here that mutates a post-state field-by-field rather than only building
// one, and the fields it reaches for that [`BeaconState`]'s own accessors do
// not cover (`exit_balance_to_consume`, `consolidation_balance_to_consume`,
// `pending_deposits`) already have projections to reuse in
// `crate::beacon::helpers::electra`: the first two through `churn_cursors_mut`
// (returning `ChurnCursorsMut`), and `pending_deposits` indirectly, through
// [`crate::beacon::helpers::electra::queue_excess_active_balance`] and
// [`crate::beacon::helpers::electra::queue_entire_balance_and_reset_validator`]
// (both reaching it through `pending_queue_fields`, returning
// `PendingQueueFields`), so this file does not need a second projection of
// its own.

/// The bellatrix state, or an error naming the function that needs one.
fn bellatrix_state_ref<'a>(
    state: &'a BeaconState,
    function: &'static str,
) -> Result<&'a bellatrix::BeaconState> {
    match state {
        BeaconState::Bellatrix(state) => Ok(state),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

/// The capella state, or an error naming the function that needs one.
fn capella_state_ref<'a>(
    state: &'a BeaconState,
    function: &'static str,
) -> Result<&'a capella::BeaconState> {
    match state {
        BeaconState::Capella(state) => Ok(state),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

/// The deneb state, or an error naming the function that needs one.
fn deneb_state_ref<'a>(
    state: &'a BeaconState,
    function: &'static str,
) -> Result<&'a deneb::BeaconState> {
    match state {
        BeaconState::Deneb(state) => Ok(state),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

/// The electra state, or an error naming the function that needs one.
///
/// [`upgrade_to_fulu`]'s only use: fulu's pre-state is electra's shape.
/// [`upgrade_to_electra`] never needs this projection for its own `pre`
/// (that is [`deneb_state_ref`]'s job) or for reading back its freshly built
/// `post` (every read there goes through [`BeaconState`]'s fork-invariant
/// accessors or `crate::beacon::helpers::electra::electra_state`).
fn electra_state_ref<'a>(
    state: &'a BeaconState,
    function: &'static str,
) -> Result<&'a electra::BeaconState> {
    match state {
        BeaconState::Electra(state) => Ok(state),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Execution payload header helpers
// ---------------------------------------------------------------------------

/// An all-zero bellatrix execution payload header.
///
/// `specs/bellatrix/fork.md`'s `upgrade_to_bellatrix` writes this as the bare
/// constructor call `ExecutionPayloadHeader()`, meaning every field at its
/// type's default. That is not `#[derive(Default)]` here: `logs_bloom` is an
/// [`libssz_types::SszVector`], which libssz gives no `Default` impl (a vector,
/// unlike a list, can never be validly empty, so there is no such thing as *the*
/// default one), so its all-zero value is built explicitly at its exact length
/// instead.
fn empty_bellatrix_execution_payload_header() -> Result<bellatrix::ExecutionPayloadHeader> {
    Ok(bellatrix::ExecutionPayloadHeader {
        parent_hash: ExecutionBlockHash::ZERO,
        fee_recipient: ExecutionAddress::ZERO,
        state_root: Bytes32::ZERO,
        receipts_root: Bytes32::ZERO,
        logs_bloom: bellatrix::LogsBloom::try_from(vec![0u8; preset::BYTES_PER_LOGS_BLOOM])?,
        prev_randao: Bytes32::ZERO,
        block_number: 0,
        gas_limit: 0,
        gas_used: 0,
        timestamp: 0,
        extra_data: bellatrix::ExtraData::default(),
        base_fee_per_gas: Uint256::ZERO,
        block_hash: ExecutionBlockHash::ZERO,
        transactions_root: Root::ZERO,
    })
}

/// Upgrades an altair state to bellatrix's shape.
///
/// Transcribed from `specs/bellatrix/fork.md`'s `upgrade_to_bellatrix`. Every
/// field through `next_sync_committee` carries over unchanged: bellatrix (the
/// Merge) changes no field altair already had. It adds exactly one,
/// `latest_execution_payload_header`, and that one starts as the all-zero
/// [`empty_bellatrix_execution_payload_header`] rather than anything copied
/// from `pre`: proof-of-work blocks were never beacon-chain execution
/// payloads, so there is no earlier payload for this field to summarize until
/// the first post-Merge block supplies one.
pub fn upgrade_to_bellatrix(pre: &BeaconState, config: &Config) -> Result<BeaconState> {
    let pre = crate::beacon::helpers::altair::altair_state_ref(pre, "upgrade_to_bellatrix")?;
    let epoch = compute_epoch_at_slot(pre.slot);

    let fork = Fork {
        previous_version: pre.fork.current_version,
        current_version: config.bellatrix_fork_version,
        epoch,
    };

    let post = bellatrix::BeaconState {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork,
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        eth1_data: pre.eth1_data.clone(),
        eth1_data_votes: pre.eth1_data_votes.clone(),
        eth1_deposit_index: pre.eth1_deposit_index,
        validators: pre.validators.clone(),
        balances: pre.balances.clone(),
        randao_mixes: pre.randao_mixes.clone(),
        slashings: pre.slashings.clone(),
        previous_epoch_participation: pre.previous_epoch_participation.clone(),
        current_epoch_participation: pre.current_epoch_participation.clone(),
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        inactivity_scores: pre.inactivity_scores.clone(),
        current_sync_committee: pre.current_sync_committee.clone(),
        next_sync_committee: pre.next_sync_committee.clone(),
        // [New in Bellatrix]
        latest_execution_payload_header: empty_bellatrix_execution_payload_header()?,
    };

    Ok(BeaconState::Bellatrix(post))
}

/// Upgrades a bellatrix state to capella's shape.
///
/// Transcribed from `specs/capella/fork.md`'s `upgrade_to_capella`. Every
/// field through `next_sync_committee` carries over unchanged, including
/// `historical_roots`: the specification copies it as-is rather than
/// truncating it. Freezing it in place (never appended to again, from this
/// fork on) is capella's actual change to it; `historical_summaries` (added
/// below) is where new history accumulates instead, which is why the two
/// coexist rather than one replacing the other outright.
///
/// `latest_execution_payload_header` keeps its name and position but is
/// rebuilt as capella's own container, carrying every one of bellatrix's
/// header fields across individually and appending an empty
/// `withdrawals_root`: withdrawals are capella's new operation, so there is
/// no earlier payload's withdrawal root for this field to summarize yet, the
/// same reasoning [`upgrade_to_bellatrix`] applies to its own brand new
/// field. `next_withdrawal_index`, `next_withdrawal_validator_index`, and
/// `historical_summaries` are capella's other three additions, all starting
/// at their type's zero: the withdrawal sweep and the history it accumulates
/// both begin only once this fork is active.
pub fn upgrade_to_capella(pre: &BeaconState, config: &Config) -> Result<BeaconState> {
    let pre = bellatrix_state_ref(pre, "upgrade_to_capella")?;
    let epoch = compute_epoch_at_slot(pre.slot);

    let fork = Fork {
        previous_version: pre.fork.current_version,
        current_version: config.capella_fork_version,
        epoch,
    };

    let execution_header = &pre.latest_execution_payload_header;
    let latest_execution_payload_header = capella::ExecutionPayloadHeader {
        parent_hash: execution_header.parent_hash,
        fee_recipient: execution_header.fee_recipient,
        state_root: execution_header.state_root,
        receipts_root: execution_header.receipts_root,
        logs_bloom: execution_header.logs_bloom.clone(),
        prev_randao: execution_header.prev_randao,
        block_number: execution_header.block_number,
        gas_limit: execution_header.gas_limit,
        gas_used: execution_header.gas_used,
        timestamp: execution_header.timestamp,
        extra_data: execution_header.extra_data.clone(),
        base_fee_per_gas: execution_header.base_fee_per_gas,
        block_hash: execution_header.block_hash,
        transactions_root: execution_header.transactions_root,
        // [New in Capella]
        withdrawals_root: Root::ZERO,
    };

    let post = capella::BeaconState {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork,
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        eth1_data: pre.eth1_data.clone(),
        eth1_data_votes: pre.eth1_data_votes.clone(),
        eth1_deposit_index: pre.eth1_deposit_index,
        validators: pre.validators.clone(),
        balances: pre.balances.clone(),
        randao_mixes: pre.randao_mixes.clone(),
        slashings: pre.slashings.clone(),
        previous_epoch_participation: pre.previous_epoch_participation.clone(),
        current_epoch_participation: pre.current_epoch_participation.clone(),
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        inactivity_scores: pre.inactivity_scores.clone(),
        current_sync_committee: pre.current_sync_committee.clone(),
        next_sync_committee: pre.next_sync_committee.clone(),
        latest_execution_payload_header,
        // [New in Capella]
        next_withdrawal_index: 0,
        // [New in Capella]
        next_withdrawal_validator_index: 0,
        // [New in Capella]
        historical_summaries: Default::default(),
    };

    Ok(BeaconState::Capella(post))
}

/// Upgrades a capella state to deneb's shape.
///
/// Transcribed from `specs/deneb/fork.md`'s `upgrade_to_deneb`. The state's
/// field count does not change: every field through `historical_summaries`
/// carries over unchanged, and the only reshaping is
/// `latest_execution_payload_header`, rebuilt as deneb's own container with
/// every one of capella's header fields (now including `withdrawals_root`)
/// carried across individually, plus `blob_gas_used` and `excess_blob_gas`
/// starting at zero: deneb's blob fee market has no history to inherit
/// either, the same reasoning [`upgrade_to_bellatrix`] and
/// [`upgrade_to_capella`] apply to their own brand new fields.
pub fn upgrade_to_deneb(pre: &BeaconState, config: &Config) -> Result<BeaconState> {
    let pre = capella_state_ref(pre, "upgrade_to_deneb")?;
    let epoch = compute_epoch_at_slot(pre.slot);

    let fork = Fork {
        previous_version: pre.fork.current_version,
        current_version: config.deneb_fork_version,
        epoch,
    };

    let execution_header = &pre.latest_execution_payload_header;
    let latest_execution_payload_header = deneb::ExecutionPayloadHeader {
        parent_hash: execution_header.parent_hash,
        fee_recipient: execution_header.fee_recipient,
        state_root: execution_header.state_root,
        receipts_root: execution_header.receipts_root,
        logs_bloom: execution_header.logs_bloom.clone(),
        prev_randao: execution_header.prev_randao,
        block_number: execution_header.block_number,
        gas_limit: execution_header.gas_limit,
        gas_used: execution_header.gas_used,
        timestamp: execution_header.timestamp,
        extra_data: execution_header.extra_data.clone(),
        base_fee_per_gas: execution_header.base_fee_per_gas,
        block_hash: execution_header.block_hash,
        transactions_root: execution_header.transactions_root,
        withdrawals_root: execution_header.withdrawals_root,
        // [New in Deneb:EIP4844]
        blob_gas_used: 0,
        // [New in Deneb:EIP4844]
        excess_blob_gas: 0,
    };

    let post = deneb::BeaconState {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork,
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        eth1_data: pre.eth1_data.clone(),
        eth1_data_votes: pre.eth1_data_votes.clone(),
        eth1_deposit_index: pre.eth1_deposit_index,
        validators: pre.validators.clone(),
        balances: pre.balances.clone(),
        randao_mixes: pre.randao_mixes.clone(),
        slashings: pre.slashings.clone(),
        previous_epoch_participation: pre.previous_epoch_participation.clone(),
        current_epoch_participation: pre.current_epoch_participation.clone(),
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        inactivity_scores: pre.inactivity_scores.clone(),
        current_sync_committee: pre.current_sync_committee.clone(),
        next_sync_committee: pre.next_sync_committee.clone(),
        latest_execution_payload_header,
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
    };

    Ok(BeaconState::Deneb(post))
}

/// Upgrades a deneb state to electra's shape.
///
/// Transcribed from `specs/electra/fork.md`'s `upgrade_to_electra`. Fields
/// through `historical_summaries` carry over unchanged; the nine electra
/// appends need more than a copy, because EIP-7251 changes what "how much
/// stake may enter or leave the validator set this epoch" even means.
///
/// Before electra, activation and exit churn is a *count* of validators:
/// every validator activates at the same effective balance, so bounding how
/// many validators move per epoch bounds how much stake moves too. EIP-7251
/// lets a validator's effective balance grow past that floor (given a
/// compounding withdrawal credential), which breaks the equivalence: one
/// large validator activating could move as much stake as thousands of
/// ordinary ones, so the churn limit has to be denominated in balance
/// instead. Electra cannot apply that retroactively: a validator already
/// active before this fork was admitted under the old count-based
/// accounting, which kept no record of how much of its stake that admitted.
/// Two migrations below are what electra does instead of pretending
/// otherwise:
///
/// - A validator not yet active (`activation_epoch` still
///   [`constants::FAR_FUTURE_EPOCH`]) has its whole balance zeroed and
///   reinstated as a synthetic [`electra::PendingDeposit`], via
///   [`crate::beacon::helpers::electra::queue_entire_balance_and_reset_validator`],
///   so it re-enters through the queue the balance-based churn limit
///   actually governs, instead of activating under rules that no longer
///   exist.
/// - A validator that already upgraded to a compounding withdrawal
///   credential, and so is already sitting above
///   [`preset::MIN_ACTIVATION_BALANCE`], has that excess queued the same way
///   by [`crate::beacon::helpers::electra::queue_excess_active_balance`]: the
///   balance is real and already credited, but the count-based accounting
///   that admitted it never subjected it to any churn limit at all, so it
///   has to pass through the new one now, after the fact, rather than being
///   grandfathered in as if it already had.
///
/// The two churn fields this upgrade sets, `exit_balance_to_consume` and
/// `consolidation_balance_to_consume`, are computed by calling
/// [`crate::beacon::helpers::electra::get_activation_exit_churn_limit`] and
/// [`crate::beacon::helpers::electra::get_consolidation_churn_limit`] on `post`
/// itself, after every fork-invariant field (crucially, `validators` and
/// `balances`) has already been copied across from `pre`, not on `pre`
/// directly. The specification's own pseudocode does this too, for a reason
/// invisible from the field values alone: those two helpers read through
/// `&BeaconState`, matching against the electra variant internally, so they
/// cannot run at all until the state they are reading exists as
/// `BeaconState::Electra` rather than still being `pre`'s
/// `deneb::BeaconState`. Numerically the two states agree at this exact
/// point (the validator-and-balance migrations below have not run yet), but
/// the ordering the specification chose is load-bearing for a different
/// reason than the numbers: it is the earliest point at which a value of the
/// right *type* exists to call them with.
///
/// [`crate::beacon::helpers::electra::switch_to_compounding_validator`] is not
/// called here: the specification calls it from a validator's own
/// credential-switch request, not from this fork boundary.
pub fn upgrade_to_electra(pre: &BeaconState, config: &Config) -> Result<BeaconState> {
    let pre = deneb_state_ref(pre, "upgrade_to_electra")?;
    // Reused for every one of the specification's own repeated
    // `get_current_epoch(pre)` calls below: `pre` is never mutated between
    // them, so recomputing it each time would just recompute this same
    // value.
    let epoch = compute_epoch_at_slot(pre.slot);

    let fork = Fork {
        previous_version: pre.fork.current_version,
        current_version: config.electra_fork_version,
        epoch,
    };

    let mut earliest_exit_epoch = compute_activation_exit_epoch(epoch);
    for validator in pre.validators.iter() {
        if validator.exit_epoch != constants::FAR_FUTURE_EPOCH
            && validator.exit_epoch > earliest_exit_epoch
        {
            earliest_exit_epoch = validator.exit_epoch;
        }
    }
    earliest_exit_epoch = earliest_exit_epoch
        .checked_add(1)
        .ok_or(Error::ArithmeticOverflow("earliest_exit_epoch + 1"))?;

    let post = electra::BeaconState {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork,
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        eth1_data: pre.eth1_data.clone(),
        eth1_data_votes: pre.eth1_data_votes.clone(),
        eth1_deposit_index: pre.eth1_deposit_index,
        validators: pre.validators.clone(),
        balances: pre.balances.clone(),
        randao_mixes: pre.randao_mixes.clone(),
        slashings: pre.slashings.clone(),
        previous_epoch_participation: pre.previous_epoch_participation.clone(),
        current_epoch_participation: pre.current_epoch_participation.clone(),
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        inactivity_scores: pre.inactivity_scores.clone(),
        current_sync_committee: pre.current_sync_committee.clone(),
        next_sync_committee: pre.next_sync_committee.clone(),
        latest_execution_payload_header: pre.latest_execution_payload_header.clone(),
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        // [New in Electra:EIP6110]
        deposit_requests_start_index: constants::UNSET_DEPOSIT_REQUESTS_START_INDEX,
        // [New in Electra:EIP7251] Never overwritten: unlike the two fields
        // below, the specification has no post-construction assignment for
        // this one.
        deposit_balance_to_consume: 0,
        // [New in Electra:EIP7251] Overwritten below, once `post` exists as
        // an electra state; see this function's own doc for why that
        // ordering is load-bearing.
        exit_balance_to_consume: 0,
        // [New in Electra:EIP7251]
        earliest_exit_epoch,
        // [New in Electra:EIP7251] Overwritten below; see
        // `exit_balance_to_consume` above.
        consolidation_balance_to_consume: 0,
        // [New in Electra:EIP7251]
        earliest_consolidation_epoch: compute_activation_exit_epoch(epoch),
        // [New in Electra:EIP7251]
        pending_deposits: Default::default(),
        // [New in Electra:EIP7251]
        pending_partial_withdrawals: Default::default(),
        // [New in Electra:EIP7251]
        pending_consolidations: Default::default(),
    };
    let mut post = BeaconState::Electra(post);

    // Churn is computed from `post`, not `pre`: see this function's own doc
    // for why the ordering is load-bearing even though the two states still
    // agree numerically at this point.
    let exit_balance_to_consume =
        crate::beacon::helpers::electra::get_activation_exit_churn_limit(&post, config)?;
    let consolidation_balance_to_consume =
        crate::beacon::helpers::electra::get_consolidation_churn_limit(&post, config)?;
    {
        let mut fields =
            crate::beacon::helpers::electra::churn_cursors_mut(&mut post, "upgrade_to_electra")?;
        *fields.exit_balance_to_consume_mut() = exit_balance_to_consume;
        *fields.consolidation_balance_to_consume_mut() = consolidation_balance_to_consume;
    }

    // Add validators that are not yet active to the pending deposit queue:
    // see this function's own doc for why a not-yet-active validator cannot
    // simply keep activating under rules the state no longer tracks. Sorted
    // by `(activation_eligibility_epoch, index)`, matching the
    // specification's own tie-break exactly.
    let mut pre_activation: Vec<ValidatorIndex> = post
        .iter_validators()
        .enumerate()
        .filter(|(_, validator)| validator.activation_epoch == constants::FAR_FUTURE_EPOCH)
        .map(|(index, _)| index as ValidatorIndex)
        .collect();
    pre_activation.sort_by_key(|&index| {
        let eligibility_epoch = post
            .validator(index)
            .expect("index was read from post.iter_validators() above")
            .activation_eligibility_epoch;
        (eligibility_epoch, index)
    });
    for index in pre_activation {
        crate::beacon::helpers::electra::queue_entire_balance_and_reset_validator(
            &mut post, index,
        )?;
    }

    // Ensure early adopters of a compounding withdrawal credential go
    // through the same activation churn: a fresh pass over every validator
    // (including the ones the loop above already zeroed, matching the
    // specification's own unconditional second loop) rather than folded into
    // it, since compounding eligibility and pre-activation are independent
    // conditions on the same registry.
    let compounding_indices: Vec<ValidatorIndex> = post
        .iter_validators()
        .enumerate()
        .filter(|(_, validator)| {
            crate::beacon::helpers::electra::has_compounding_withdrawal_credential(validator)
        })
        .map(|(index, _)| index as ValidatorIndex)
        .collect();
    for index in compounding_indices {
        crate::beacon::helpers::electra::queue_excess_active_balance(&mut post, index)?;
    }

    Ok(post)
}

/// Upgrades an electra state to fulu's shape.
///
/// Transcribed from `specs/fulu/fork.md`'s `upgrade_to_fulu`. Every field
/// through `pending_consolidations` carries over unchanged; the one addition
/// is `proposer_lookahead`, filled by
/// [`crate::beacon::helpers::fulu::initialize_proposer_lookahead`] rather than left
/// empty, since [`crate::beacon::helpers::fulu::get_beacon_proposer_index`] reads it
/// as a lookup from the moment this fork activates and has no on-demand
/// fallback to compute it from if it were left blank (see that module's own
/// docs for why the two coexist rather than one calling the other).
///
/// [`initialize_proposer_lookahead`](crate::beacon::helpers::fulu::initialize_proposer_lookahead)
/// is called on `pre` while it is still electra's shape, one statement before
/// a `proposer_lookahead` field exists anywhere in `post` to write into: it
/// reads through fork-invariant accessors only, never a fulu-only field, so
/// there is nothing circular about calling it on a pre-fulu state.
pub fn upgrade_to_fulu(pre: &BeaconState, config: &Config) -> Result<BeaconState> {
    let pre_state = electra_state_ref(pre, "upgrade_to_fulu")?;
    let epoch = compute_epoch_at_slot(pre_state.slot);

    let fork = Fork {
        previous_version: pre_state.fork.current_version,
        current_version: config.fulu_fork_version,
        epoch,
    };

    // Called on the original enum-typed `pre`, not `pre_state`: see this
    // function's own doc for why that is safe one statement before `post`'s
    // `proposer_lookahead` field exists.
    let proposer_lookahead = crate::beacon::helpers::fulu::initialize_proposer_lookahead(pre)?;

    let post = fulu::BeaconState {
        genesis_time: pre_state.genesis_time,
        genesis_validators_root: pre_state.genesis_validators_root,
        slot: pre_state.slot,
        fork,
        latest_block_header: pre_state.latest_block_header.clone(),
        block_roots: pre_state.block_roots.clone(),
        state_roots: pre_state.state_roots.clone(),
        historical_roots: pre_state.historical_roots.clone(),
        eth1_data: pre_state.eth1_data.clone(),
        eth1_data_votes: pre_state.eth1_data_votes.clone(),
        eth1_deposit_index: pre_state.eth1_deposit_index,
        validators: pre_state.validators.clone(),
        balances: pre_state.balances.clone(),
        randao_mixes: pre_state.randao_mixes.clone(),
        slashings: pre_state.slashings.clone(),
        previous_epoch_participation: pre_state.previous_epoch_participation.clone(),
        current_epoch_participation: pre_state.current_epoch_participation.clone(),
        justification_bits: pre_state.justification_bits.clone(),
        previous_justified_checkpoint: pre_state.previous_justified_checkpoint,
        current_justified_checkpoint: pre_state.current_justified_checkpoint,
        finalized_checkpoint: pre_state.finalized_checkpoint,
        inactivity_scores: pre_state.inactivity_scores.clone(),
        current_sync_committee: pre_state.current_sync_committee.clone(),
        next_sync_committee: pre_state.next_sync_committee.clone(),
        latest_execution_payload_header: pre_state.latest_execution_payload_header.clone(),
        next_withdrawal_index: pre_state.next_withdrawal_index,
        next_withdrawal_validator_index: pre_state.next_withdrawal_validator_index,
        historical_summaries: pre_state.historical_summaries.clone(),
        deposit_requests_start_index: pre_state.deposit_requests_start_index,
        deposit_balance_to_consume: pre_state.deposit_balance_to_consume,
        exit_balance_to_consume: pre_state.exit_balance_to_consume,
        earliest_exit_epoch: pre_state.earliest_exit_epoch,
        consolidation_balance_to_consume: pre_state.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre_state.earliest_consolidation_epoch,
        pending_deposits: pre_state.pending_deposits.clone(),
        pending_partial_withdrawals: pre_state.pending_partial_withdrawals.clone(),
        pending_consolidations: pre_state.pending_consolidations.clone(),
        // [New in Fulu:EIP7917]
        proposer_lookahead: proposer_lookahead.try_into()?,
    };

    Ok(BeaconState::Fulu(post))
}

/// An all-zero payload timeliness committee, [`preset::PTC_SIZE`] entries:
/// the placeholder both [`initialize_ptc_window`] (the previous epoch's
/// slice, which has no earlier committee to have cached) and
/// [`upgrade_to_gloas`] (`post.ptc_window` as a whole, before
/// `initialize_ptc_window` can run) need before a real committee exists to
/// fill that slot.
fn empty_ptc() -> gloas::PayloadTimelinessCommittee {
    vec![0 as ValidatorIndex; preset::ptc_size()]
        .try_into()
        .expect("built at exactly PTC_SIZE")
}

/// The cached payload timeliness committee window [`upgrade_to_gloas`] seeds
/// `post.ptc_window` with.
///
/// Transcribed from `specs/gloas/fork.md`'s `initialize_ptc_window`: the
/// previous epoch's slice starts all-zero (there is no earlier payload
/// timeliness committee to have cached at the fork boundary), and the current
/// epoch through [`preset::MIN_SEED_LOOKAHEAD`] epochs ahead are each computed
/// fresh, slot by slot, where the specification calls `compute_ptc` per slot.
/// `state` is the [`BeaconState`] enum, not the bare `gloas::BeaconState`
/// `post` is still being assembled as when this runs: the committee draw reads
/// through fork-invariant accessors (`get_seed`, the epoch's committees), which
/// need the enum to dispatch through.
///
/// Each slot's committee comes from
/// [`compute_ptc_from_balances`](crate::beacon::helpers::gloas::compute_ptc_from_balances),
/// which gives it the committee
/// [`compute_ptc`](crate::beacon::helpers::gloas::compute_ptc) does. An
/// epoch's committees are the same shuffle whichever of its slots is asked
/// about, so each epoch's is looked up once, through one [`CommitteeCache`],
/// and shared by all of its slots; and one table of every validator's
/// effective balance
/// ([`registry_effective_balances`](crate::beacon::helpers::gloas::registry_effective_balances),
/// one in-order walk of the registry) serves every slot of the window, where
/// reading each visited candidate from the registry would be a tree descent
/// apiece.
fn initialize_ptc_window(state: &BeaconState) -> Result<gloas::PayloadTimelinessCommitteeWindow> {
    let mut window = vec![empty_ptc(); preset::slots_per_epoch() as usize];

    let committees = CommitteeCache::default();
    let effective_balances = crate::beacon::helpers::gloas::registry_effective_balances(state);
    let current_epoch = get_current_epoch(state);
    for offset in 0..=preset::MIN_SEED_LOOKAHEAD {
        let epoch = current_epoch
            .checked_add(offset)
            .ok_or(Error::ArithmeticOverflow(
                "initialize_ptc_window: current_epoch + offset",
            ))?;
        let start_slot = compute_start_slot_at_epoch(epoch);
        let epoch_committees = committees.committees(state, epoch);
        for slot_offset in 0..preset::slots_per_epoch() {
            let slot = start_slot
                .checked_add(slot_offset)
                .ok_or(Error::ArithmeticOverflow(
                    "initialize_ptc_window: start_slot + slot_offset",
                ))?;
            let committee = crate::beacon::helpers::gloas::compute_ptc_from_balances(
                state,
                slot,
                &epoch_committees,
                &effective_balances,
            )?;
            window.push(committee.try_into()?);
        }
    }

    Ok(window.try_into()?)
}

/// An incremental index over [`onboard_builders_from_pending_deposits`]'s
/// growing `pending_deposits` list, by pubkey, with each entry's deposit
/// signature verdict memoized the first time it is needed.
///
/// The specification's `is_pending_validator` scans the list and re-verifies
/// a signature per matching entry, and its own text notes that a caller
/// iterating many pubkeys should cache verification results rather than
/// calling it in a loop. This is that cache: the pending deposit queue might
/// be large at the fork, and this index turns that query into a pubkey lookup
/// plus, at most once per entry, one signature check.
#[derive(Default)]
struct PendingValidatorIndex {
    by_pubkey: HashMap<BlsPubkey, Vec<usize>>,
    verdicts: Vec<Option<bool>>,
}

impl PendingValidatorIndex {
    /// Records that `pending_deposits[index]` (just pushed) carries `pubkey`.
    fn push(&mut self, index: usize, pubkey: BlsPubkey) {
        self.by_pubkey.entry(pubkey).or_default().push(index);
        debug_assert_eq!(self.verdicts.len(), index);
        self.verdicts.push(None);
    }

    /// The result the specification's `is_pending_validator` gives
    /// for `pubkey`, reached through the pubkey index instead of
    /// a linear scan, with each candidate's signature verdict computed at
    /// most once no matter how many later deposits ask the same question.
    fn is_pending_validator(
        &mut self,
        pending_deposits: &[electra::PendingDeposit],
        pubkey: BlsPubkey,
        config: &Config,
    ) -> bool {
        let Some(indices) = self.by_pubkey.get(&pubkey) else {
            return false;
        };
        for &index in indices {
            let verdict = *self.verdicts[index].get_or_insert_with(|| {
                let deposit = &pending_deposits[index];
                crate::beacon::stf::electra::is_valid_deposit_signature(
                    deposit.pubkey,
                    deposit.withdrawal_credentials,
                    deposit.amount,
                    &deposit.signature,
                    config,
                )
            });
            if verdict {
                return true;
            }
        }
        false
    }
}

/// Pushes `deposit` back onto the rebuilt `pending_deposits` queue and
/// records it in `pending_index` under its own pubkey, keeping the two in
/// step: every push is one of the specification's own `pending_deposits.append(deposit)`
/// calls, never bypassed.
fn requeue(
    pending_deposits: &mut Vec<electra::PendingDeposit>,
    pending_index: &mut PendingValidatorIndex,
    deposit: electra::PendingDeposit,
) {
    let pubkey = deposit.pubkey;
    pending_deposits.push(deposit);
    pending_index.push(pending_deposits.len() - 1, pubkey);
}

/// Applies every pending deposit the fulu pre-state was still holding,
/// onboarding a builder for any whose withdrawal credential and signature
/// qualify.
///
/// Transcribed from `specs/gloas/fork.md`'s `onboard_builders_from_pending_deposits`:
/// the only path through the validator deposit contract that ever creates a
/// builder. From the fork onward, a builder is created or topped up only
/// through a `BuilderDepositRequest` (EIP-8282).
///
/// Only a deposit with a builder withdrawal credential can fund a builder;
/// every other one stays queued untouched, even when a builder holds its
/// pubkey. A builder-credential deposit for an already-registered builder
/// tops up its balance directly instead of registering a second record. One
/// whose pubkey no builder holds yet registers a new builder if its signature
/// checks out, even when a validator holds the same pubkey (the two
/// registries are separate). One whose signature does not check out stays
/// queued only when it could still top up a validator, registered or pending
/// (the specification's `is_pending_validator`), and is dropped otherwise.
/// That is consensus-specs #5736's rule; before v1.7.0-beta.5, a validator's
/// pubkey kept every deposit for it queued, and the pending-validator check
/// came before the signature.
///
/// The pending deposit queue might be large at the fork, so every
/// membership question this asks per deposit is kept O(1) amortized rather
/// than a rescan: `validator_pubkeys` is a set built from the *deposit*
/// queue's own pubkeys (at most `D` of them), narrowed against the registry
/// in one O(V) pass rather than a `Vec` scanned once per deposit;
/// `builder_indices` is a map kept in step with the registry, updated the
/// moment [`add_builder_to_registry`](crate::beacon::helpers::gloas::add_builder_to_registry)
/// returns the index it used, so a lookup a few iterations later still sees
/// a builder this same pass already onboarded. The specification's own
/// comment says `builder_pubkeys` must be recomputed every iteration for
/// exactly that reason, and a map kept current does the same job without the
/// recomputation. Finally, [`PendingValidatorIndex`] answers
/// `is_pending_validator`'s own question without a rescan or a repeated
/// signature check.
fn onboard_builders_from_pending_deposits(
    state: &mut gloas::BeaconState,
    config: &Config,
) -> Result<()> {
    // Narrowed to the deposit queue's own pubkeys rather than every
    // validator: this only ever answers "is this pubkey already a
    // validator's" for a pubkey a deposit actually names, so it need not
    // hold more than `D` entries even when the registry itself holds `V`.
    let deposit_pubkeys: HashSet<BlsPubkey> = state
        .pending_deposits
        .iter()
        .map(|deposit| deposit.pubkey)
        .collect();
    let validator_pubkeys: HashSet<BlsPubkey> = state
        .validators
        .iter()
        .map(|validator| validator.pubkey)
        .filter(|pubkey| deposit_pubkeys.contains(pubkey))
        .collect();

    let mut builder_indices: HashMap<BlsPubkey, gloas::BuilderIndex> = state
        .builders
        .iter()
        .enumerate()
        .map(|(index, builder)| (builder.pubkey, index as gloas::BuilderIndex))
        .collect();

    let mut pending_deposits: Vec<electra::PendingDeposit> = Vec::new();
    let mut pending_index = PendingValidatorIndex::default();

    // Moved out rather than cloned: nothing below reads the old
    // `state.pending_deposits` (the loop below rebuilds it from scratch),
    // and taking ownership here is what lets the loop body hold `state`
    // mutably (`add_builder_to_registry`, the balance top-up) without a
    // lingering borrow of one of its own fields.
    for deposit in std::mem::take(&mut state.pending_deposits).to_vec() {
        // Only builder-credential deposits can fund builders at the fork.
        if !crate::beacon::helpers::gloas::is_builder_withdrawal_credential(
            deposit.withdrawal_credentials,
        ) {
            requeue(&mut pending_deposits, &mut pending_index, deposit);
            continue;
        }

        match builder_indices.get(&deposit.pubkey).copied() {
            None => {
                if !crate::beacon::stf::electra::is_valid_deposit_signature(
                    deposit.pubkey,
                    deposit.withdrawal_credentials,
                    deposit.amount,
                    &deposit.signature,
                    config,
                ) {
                    // Preserve validator top-ups when no builder can
                    // receive them.
                    if validator_pubkeys.contains(&deposit.pubkey)
                        || pending_index.is_pending_validator(
                            &pending_deposits,
                            deposit.pubkey,
                            config,
                        )
                    {
                        requeue(&mut pending_deposits, &mut pending_index, deposit);
                    }
                    continue;
                }

                let index = crate::beacon::helpers::gloas::add_builder_to_registry(
                    &mut GloasFamilyMut::from(&mut *state),
                    deposit.pubkey,
                    constants::PAYLOAD_BUILDER_VERSION,
                    ExecutionAddress::from_slice(&deposit.withdrawal_credentials.0[12..]),
                    deposit.amount,
                    deposit.slot,
                );
                builder_indices.insert(deposit.pubkey, index);
            }
            Some(builder_index) => {
                let len = state.builders.len();
                let builder = state.builders.get_mut(builder_index as usize).ok_or(
                    Error::IndexOutOfBounds {
                        index: builder_index as usize,
                        len,
                    },
                )?;
                builder.balance = builder.balance.checked_add(deposit.amount).ok_or(
                    Error::ArithmeticOverflow(
                        "onboard_builders_from_pending_deposits: builder.balance + deposit.amount",
                    ),
                )?;
            }
        }
    }

    state.pending_deposits = pending_deposits.into();
    Ok(())
}

/// Upgrades a fulu state to gloas's shape.
///
/// Transcribed from `specs/gloas/fork.md`'s `upgrade_to_gloas`. Fields
/// through `pending_consolidations` are fulu's, field for field, with the
/// eight registry-shaped ones (`validators`, `balances`,
/// `previous_epoch_participation`, `current_epoch_participation`,
/// `inactivity_scores`, `pending_deposits`, `pending_partial_withdrawals`,
/// `pending_consolidations`) rebuilt as their progressive counterparts
/// (EIP-7688): one full rehash at the fork, the same cost every earlier
/// fork's `upgrade_to_*` pays whenever a list's *contents* change, except here
/// it is the list's *kind* that changes while the contents do not.
/// `proposer_lookahead` carries over unchanged (fulu's own shape survives
/// into gloas; see `containers::gloas`'s module doc).
///
/// `latest_execution_payload_header` has no gloas counterpart at all
/// (EIP-7732 moves the payload itself out of the state): only its
/// `block_hash` survives, as the new `latest_block_hash` field, and its other
/// fields seed `latest_execution_payload_bid` instead, a synthetic
/// self-build bid ([`constants::BUILDER_INDEX_SELF_BUILD`]) describing the
/// payload the pre-state had already applied. Its `slot` is
/// `pre.latest_block_header.slot`, the last applied block's own slot, which
/// can be earlier than the fork's own slot when slots were missed right
/// before the fork: the bid describes that already-applied payload, not a
/// claim about the fork slot itself.
///
/// Every field from `builders` onward is new. `execution_payload_availability`
/// starts every bit set (every slot in the window is "available": there is no
/// missing payload to report yet) rather than at its `Default`, whose
/// all-zero value would claim the opposite, except the fork slot's own bit,
/// which is cleared (consensus-specs #5808): gloas's `process_slot` clears
/// the next slot's bit, and the slot before the fork ran under fulu's, so the
/// upgrade does it in its place. `builder_pending_payments` and
/// `ptc_window` are `SszVector`s, so each starts at its own fixed length
/// ([`preset::BUILDER_PENDING_PAYMENTS_LENGTH`]/[`preset::PTC_WINDOW_LENGTH`]
/// entries) built explicitly rather than through `Default`, which a fixed
/// vector has none of; `ptc_window`'s placeholder entries are then
/// overwritten by [`initialize_ptc_window`] once `post` exists as a full
/// [`BeaconState`], the same reason [`upgrade_to_altair`] computes its sync
/// committees only after `post` exists as `BeaconState::Altair`.
/// [`onboard_builders_from_pending_deposits`] runs last, after `ptc_window`,
/// matching the specification's own ordering.
pub fn upgrade_to_gloas(pre: &BeaconState, config: &Config) -> Result<BeaconState> {
    let pre = crate::beacon::helpers::fulu::fulu_state_ref(pre, "upgrade_to_gloas")?;
    let epoch = compute_epoch_at_slot(pre.slot);

    let fork = Fork {
        previous_version: pre.fork.current_version,
        current_version: config.gloas_fork_version,
        epoch,
    };

    // Seeds `latest_execution_payload_bid` from the pre-state's already-
    // applied payload; see this function's own doc for why.
    let execution_header = &pre.latest_execution_payload_header;
    let latest_execution_payload_bid = gloas::ExecutionPayloadBid {
        parent_block_hash: execution_header.parent_hash,
        parent_block_root: pre.latest_block_header.parent_root,
        block_hash: execution_header.block_hash,
        prev_randao: execution_header.prev_randao,
        fee_recipient: ExecutionAddress::ZERO,
        gas_limit: execution_header.gas_limit,
        builder_index: constants::BUILDER_INDEX_SELF_BUILD,
        slot: pre.latest_block_header.slot,
        value: 0,
        execution_payment: 0,
        blob_kzg_commitments: Default::default(),
        execution_requests_root: gloas::ExecutionRequests::default().hash_tree_root(),
    };

    // Every slot starts "available" but the fork slot's own; see this
    // function's own doc.
    let mut execution_payload_availability = gloas::ExecutionPayloadAvailability::new();
    for index in 0..preset::slots_per_historical_root() {
        execution_payload_availability
            .set(index, true)
            .expect("index is in [0, SLOTS_PER_HISTORICAL_ROOT)");
    }
    // [New in Gloas:EIP7732] (consensus-specs #5808) Unset the fork slot's
    // payload availability, which `process_slot` would have done at the
    // previous slot had it been processed with gloas rules.
    let fork_slot_index = (pre.slot % preset::slots_per_historical_root() as u64) as usize;
    execution_payload_availability
        .set(fork_slot_index, false)
        .expect("index is in [0, SLOTS_PER_HISTORICAL_ROOT)");

    // A placeholder, overwritten by `initialize_ptc_window` below once `post`
    // exists as a full `BeaconState`; see this function's own doc for why
    // that has to wait.
    let placeholder_ptc_window: gloas::PayloadTimelinessCommitteeWindow =
        vec![empty_ptc(); preset::ptc_window_length()]
            .try_into()
            .expect("built at exactly PTC_WINDOW_LENGTH");

    let post = gloas::BeaconState {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork,
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        eth1_data: pre.eth1_data.clone(),
        eth1_data_votes: pre.eth1_data_votes.clone(),
        eth1_deposit_index: pre.eth1_deposit_index,
        // [Modified in Gloas:EIP7688]
        validators: pre.validators.to_vec().into(),
        // [Modified in Gloas:EIP7688]
        balances: pre.balances.to_vec().into(),
        randao_mixes: pre.randao_mixes.clone(),
        slashings: pre.slashings.clone(),
        // [Modified in Gloas:EIP7688]
        previous_epoch_participation: pre.previous_epoch_participation.to_vec().into(),
        // [Modified in Gloas:EIP7688]
        current_epoch_participation: pre.current_epoch_participation.to_vec().into(),
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        // [Modified in Gloas:EIP7688]
        inactivity_scores: pre.inactivity_scores.to_vec().into(),
        current_sync_committee: pre.current_sync_committee.clone(),
        next_sync_committee: pre.next_sync_committee.clone(),
        // [New in Gloas:EIP7732] Removed `latest_execution_payload_header`;
        // see this function's own doc.
        latest_block_hash: execution_header.block_hash,
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        deposit_requests_start_index: pre.deposit_requests_start_index,
        deposit_balance_to_consume: pre.deposit_balance_to_consume,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        // [Modified in Gloas:EIP7688]
        pending_deposits: pre.pending_deposits.to_vec().into(),
        // [Modified in Gloas:EIP7688]
        pending_partial_withdrawals: pre.pending_partial_withdrawals.to_vec().into(),
        // [Modified in Gloas:EIP7688]
        pending_consolidations: pre.pending_consolidations.to_vec().into(),
        proposer_lookahead: pre.proposer_lookahead.clone(),
        // [New in Gloas:EIP7732]
        builders: Default::default(),
        // [New in Gloas:EIP7732]
        next_withdrawal_builder_index: 0,
        // [New in Gloas:EIP7732]
        execution_payload_availability,
        // [New in Gloas:EIP7732]
        builder_pending_payments: vec![
            gloas::BuilderPendingPayment::default();
            preset::builder_pending_payments_length()
        ]
        .try_into()
        .expect("built at exactly BUILDER_PENDING_PAYMENTS_LENGTH"),
        // [New in Gloas:EIP7732]
        builder_pending_withdrawals: Default::default(),
        // [New in Gloas:EIP7732]
        latest_execution_payload_bid,
        // [New in Gloas:EIP7732]
        payload_expected_withdrawals: Default::default(),
        // [New in Gloas:EIP7732] Overwritten below; see this function's own
        // doc.
        ptc_window: placeholder_ptc_window,
    };
    let mut post = BeaconState::Gloas(post);

    // [New in Gloas:EIP7732]
    let ptc_window = initialize_ptc_window(&post)?;
    let BeaconState::Gloas(inner) = &mut post else {
        unreachable!("built as a gloas state just above");
    };
    inner.ptc_window = ptc_window;

    // [New in Gloas:EIP7732]
    onboard_builders_from_pending_deposits(inner, config)?;

    Ok(post)
}

/// Upgrades a gloas state to heze (`specs/heze/fork.md`'s `upgrade_to_heze`).
///
/// Every field heze keeps is carried over unchanged, registry and
/// tree-backed lists included (they keep their trees, so the upgrade copies
/// no validator). The four eth1 bridge fields are dropped (EIP-8015):
/// `eth1_data`, `eth1_data_votes`, `eth1_deposit_index` and
/// `deposit_requests_start_index`. The two post-quantum registration lists
/// start empty (EIP-8483).
///
/// `latest_execution_payload_bid` is carried over as it is, commitment
/// included. Its `execution_requests_root` may commit to gloas's
/// `ExecutionRequests`, whose root differs from heze's even for the same
/// requests, and the upgrade cannot recompute it, since the state holds only
/// the root. [`crate::beacon::stf::heze::process_parent_execution_payload`]
/// verifies a full parent from before the fork against the gloas container
/// instead.
pub fn upgrade_to_heze(pre: &BeaconState, config: &Config) -> Result<BeaconState> {
    let pre = match pre {
        BeaconState::Gloas(pre) => pre,
        other => {
            return Err(Error::UnsupportedForFork {
                function: "upgrade_to_heze",
                fork: other.fork_name(),
            });
        }
    };
    let epoch = compute_epoch_at_slot(pre.slot);

    let post = heze::BeaconState {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork: Fork {
            previous_version: pre.fork.current_version,
            // [Modified in Heze]
            current_version: config.fork_version(ForkName::Heze),
            epoch,
        },
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        // [Modified in Heze:EIP8015] Removed `eth1_data`, `eth1_data_votes`
        // and `eth1_deposit_index`.
        validators: pre.validators.clone(),
        balances: pre.balances.clone(),
        randao_mixes: pre.randao_mixes.clone(),
        slashings: pre.slashings.clone(),
        previous_epoch_participation: pre.previous_epoch_participation.clone(),
        current_epoch_participation: pre.current_epoch_participation.clone(),
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        inactivity_scores: pre.inactivity_scores.clone(),
        current_sync_committee: pre.current_sync_committee.clone(),
        next_sync_committee: pre.next_sync_committee.clone(),
        latest_block_hash: pre.latest_block_hash,
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        // [Modified in Heze:EIP8015] Removed `deposit_requests_start_index`.
        deposit_balance_to_consume: pre.deposit_balance_to_consume,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        pending_deposits: pre.pending_deposits.clone(),
        pending_partial_withdrawals: pre.pending_partial_withdrawals.clone(),
        pending_consolidations: pre.pending_consolidations.clone(),
        proposer_lookahead: pre.proposer_lookahead.clone(),
        builders: pre.builders.clone(),
        next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
        execution_payload_availability: pre.execution_payload_availability.clone(),
        builder_pending_payments: pre.builder_pending_payments.clone(),
        builder_pending_withdrawals: pre.builder_pending_withdrawals.clone(),
        latest_execution_payload_bid: pre.latest_execution_payload_bid.clone(),
        payload_expected_withdrawals: pre.payload_expected_withdrawals.clone(),
        ptc_window: pre.ptc_window.clone(),
        // [New in Heze:EIP8483]
        validator_pq_registrations: heze::ValidatorPqRegistrations::default(),
        // [New in Heze:EIP8483]
        builder_pq_registrations: heze::BuilderPqRegistrations::default(),
    };

    Ok(BeaconState::Heze(post))
}

// ---------------------------------------------------------------------------
// Izar's registry (`specs/izar/fork.md`, as consensus-specs #6050 has it): the
// helpers of `upgrade_to_pq`. The heze state (`pre`) is only ever read; every
// step writes the new state (`post`).
// ---------------------------------------------------------------------------

/// The XMSS key a validator registration's material names: its first 40
/// bytes (`XMSSPubkey(pq_data[:40])`).
fn registration_xmss_pubkey(pq_data: &heze::PqData) -> XmssPubkey {
    let mut key = [0u8; heze::PQ_PUBKEY_LENGTH];
    key.copy_from_slice(&pq_data[..heze::PQ_PUBKEY_LENGTH]);
    XmssPubkey(key)
}

/// The VRF root a validator registration's material names: the 40 bytes
/// after the key (`VRFRoot(pq_data[40:])`).
fn registration_vrf_root(pq_data: &heze::PqData) -> VrfRoot {
    let mut root = [0u8; constants::VRF_ROOT_SIZE];
    root.copy_from_slice(&pq_data[heze::PQ_PUBKEY_LENGTH..]);
    VrfRoot(root)
}

/// The validator at `index` of the heze registry.
fn heze_validator(
    pre: &heze::BeaconState,
    index: ValidatorIndex,
) -> Result<&crate::beacon::containers::shared::Validator> {
    pre.validators
        .get(index as usize)
        .ok_or(Error::UnknownValidator(index))
}

/// `get_upgrade_sweep_threshold` (Izar `fork.md`): the sweep threshold the
/// registration names, or the validator's heze maximum effective balance when
/// that is out of `[MIN_ACTIVATION_BALANCE, MAX_EFFECTIVE_BALANCE_IZAR]` (zero
/// included), raised to the validator's effective balance when below it, so
/// that a registration cannot withdraw counted stake without churn.
fn get_upgrade_sweep_threshold(
    pre: &heze::BeaconState,
    registration: &heze::ValidatorPqRegistration,
) -> Result<Gwei> {
    let validator = heze_validator(pre, registration.validator_index)?;
    let requested = u64::from(registration.sweep_threshold) * preset::EFFECTIVE_BALANCE_INCREMENT;
    let sweep_threshold = if (preset::MIN_ACTIVATION_BALANCE..=preset::MAX_EFFECTIVE_BALANCE_IZAR)
        .contains(&requested)
    {
        requested
    } else {
        crate::beacon::helpers::electra::get_max_effective_balance(validator)
    };
    Ok(sweep_threshold.max(validator.effective_balance))
}

/// `upgrade_validators_to_izar` (Izar `fork.md`): every validator in Izar's
/// record, with its execution address (zero without execution credentials,
/// which leaves its balance locked) and keys derived from its BLS key, then,
/// for each registration a validator made for itself whose latest write is
/// finalized, the registered XMSS key, VRF root and sweep threshold instead.
///
/// An exiting validator's registration applies like any other, so an exit
/// alone never changes the key a validator is given. The exits of validators
/// left with derived keys are [`initiate_legacy_validator_exits`]'.
fn upgrade_validators_to_izar(pre: &heze::BeaconState) -> Result<Vec<pq::Validator>> {
    use crate::beacon::helpers::electra::{
        get_max_effective_balance, has_execution_withdrawal_credential,
    };
    let mut validators: Vec<pq::ValidatorRecord> = pre
        .validators
        .iter()
        .map(|validator| {
            let execution_address = if has_execution_withdrawal_credential(validator) {
                ExecutionAddress::from_slice(&validator.withdrawal_credentials.0[12..])
            } else {
                ExecutionAddress::default()
            };
            let version = match validator.withdrawal_credentials.0[0] {
                constants::COMPOUNDING_WITHDRAWAL_PREFIX => {
                    constants::COMPOUNDING_VALIDATOR_VERSION
                }
                constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX => constants::ETH1_VALIDATOR_VERSION,
                _ => constants::BLS_VALIDATOR_VERSION,
            };
            pq::ValidatorRecord {
                version,
                pubkey: pq_helpers::compute_legacy_xmss_pubkey(&validator.pubkey),
                // Never checked: an unregistered validator is exited or
                // slashed, so it does not propose (consensus-specs #6109).
                vrf_root: VrfRoot::default(),
                execution_address,
                max_effective_balance: get_max_effective_balance(validator),
                effective_balance: validator.effective_balance,
                slashed: validator.slashed,
                activation_eligibility_epoch: validator.activation_eligibility_epoch,
                activation_epoch: validator.activation_epoch,
                exit_epoch: validator.exit_epoch,
                withdrawable_epoch: validator.withdrawable_epoch,
            }
        })
        .collect();

    let finalized_slot = compute_start_slot_at_epoch(pre.finalized_checkpoint.epoch);
    for registration in pre.validator_pq_registrations.iter() {
        if registration.slot > finalized_slot {
            continue;
        }
        if registration.validator_index != registration.target_index {
            continue;
        }
        let validator = validators
            .get_mut(registration.validator_index as usize)
            .ok_or(Error::UnknownValidator(registration.validator_index))?;
        validator.version = constants::PQ_VALIDATOR_VERSION;
        validator.pubkey = registration_xmss_pubkey(&registration.pq_data);
        validator.vrf_root = registration_vrf_root(&registration.pq_data);
        validator.max_effective_balance = get_upgrade_sweep_threshold(pre, registration)?;
    }
    Ok(validators.into_iter().map(pq::Validator::from).collect())
}

/// `is_legacy_validator` (Izar `fork.md`): whether the upgrade gave the
/// validator the XMSS key derived from its BLS key, for want of an eligible
/// registration for itself. A registered key is never a derived one: the
/// registration contract checks a proof of possession, and nobody holds a
/// secret for the first 40 bytes of a BLS key.
fn is_legacy_validator(
    pre: &heze::BeaconState,
    post: &BeaconState,
    validator_index: ValidatorIndex,
) -> Result<bool> {
    let bls_pubkey = &heze_validator(pre, validator_index)?.pubkey;
    Ok(post.pq_validator(validator_index)?.pubkey()
        == pq_helpers::compute_legacy_xmss_pubkey(bls_pubkey))
}

/// `is_valid_consolidation` (Izar `fork.md`): whether the upgrade moves
/// `source_index`'s balance into `target_index`. The source must have reached
/// its activation epoch (balance never active cannot skip the activation
/// delay) and not be slashed (its balance stays subject to the penalties); the
/// target must hold a registration for itself and not be exiting (stake
/// cannot become withdrawable through it).
fn is_valid_consolidation(
    pre: &heze::BeaconState,
    post: &BeaconState,
    source_index: ValidatorIndex,
    target_index: ValidatorIndex,
) -> Result<bool> {
    let source = post.validator(source_index)?;
    let target = post.validator(target_index)?;
    if source.activation_epoch > get_current_epoch(post) {
        return Ok(false);
    }
    if source.slashed {
        return Ok(false);
    }
    if target.exit_epoch != constants::FAR_FUTURE_EPOCH {
        return Ok(false);
    }
    Ok(!is_legacy_validator(pre, post, target_index)?)
}

/// `apply_consolidation` (Izar `fork.md`): moves as much of the source's
/// balance as fits below the target's sweep threshold, except the
/// `locked_balance` its pending partial withdrawals had claimed before the
/// upgrade. What does not move stays with the source. The effective balances
/// follow in `process_effective_balance_updates`.
fn apply_consolidation(
    post: &mut BeaconState,
    source_index: ValidatorIndex,
    target_index: ValidatorIndex,
    locked_balance: Gwei,
) -> Result<()> {
    let max_effective_balance = post.pq_validator(target_index)?.max_effective_balance();
    let target_capacity = max_effective_balance.saturating_sub(post.balance(target_index)?);
    let unlocked_balance = post.balance(source_index)?.saturating_sub(locked_balance);
    let amount = target_capacity.min(unlocked_balance);
    decrease_balance(post, source_index, amount)?;
    // Cannot overflow: a non-zero `amount` keeps the target's balance within
    // its maximum effective balance.
    increase_balance(post, target_index, amount)
}

/// `heze.get_pending_balance_to_withdraw(pre, index)` for every validator with
/// a pending partial withdrawal: one pass over the queue, rather than one per
/// consolidation.
fn pending_balances_to_withdraw(pre: &heze::BeaconState) -> Result<HashMap<ValidatorIndex, Gwei>> {
    let mut balances: HashMap<ValidatorIndex, Gwei> = HashMap::new();
    for withdrawal in pre.pending_partial_withdrawals.iter() {
        let balance = balances.entry(withdrawal.validator_index).or_default();
        *balance = balance
            .checked_add(withdrawal.amount)
            .ok_or(Error::ArithmeticOverflow(
                "get_pending_balance_to_withdraw: sum of withdrawal.amount",
            ))?;
    }
    Ok(balances)
}

/// `process_consolidations` (Izar `fork.md`): applies the pending
/// consolidations in queue order, then the ones registered with a finalized
/// write by a source that is not exiting, in the registration list's order,
/// each if valid ([`is_valid_consolidation`]) when its turn comes. None
/// consumes churn, and none stays queued, applied or not.
fn process_consolidations(pre: &heze::BeaconState, post: &mut BeaconState) -> Result<()> {
    let mut consolidations: Vec<(ValidatorIndex, ValidatorIndex)> = pre
        .pending_consolidations
        .iter()
        .map(|pending| (pending.source_index, pending.target_index))
        .collect();

    let finalized_slot = compute_start_slot_at_epoch(pre.finalized_checkpoint.epoch);
    for registration in pre.validator_pq_registrations.iter() {
        if registration.slot > finalized_slot {
            continue;
        }
        if registration.validator_index == registration.target_index {
            continue;
        }
        let source = heze_validator(pre, registration.validator_index)?;
        if source.exit_epoch != constants::FAR_FUTURE_EPOCH {
            continue;
        }
        consolidations.push((registration.validator_index, registration.target_index));
    }

    let locked_balances = pending_balances_to_withdraw(pre)?;
    for (source_index, target_index) in consolidations {
        if is_valid_consolidation(pre, post, source_index, target_index)? {
            let locked_balance = locked_balances.get(&source_index).copied().unwrap_or(0);
            apply_consolidation(post, source_index, target_index, locked_balance)?;
        }
    }
    Ok(())
}

/// `initiate_legacy_validator_exits` (Izar `fork.md`): every validator left
/// with derived keys exits at the upgrade epoch at the latest, and is
/// withdrawable no earlier than `UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY`
/// epochs after it. That delays one already exiting whose withdrawable epoch
/// is sooner; a later one is kept. A slashed validator keeps both epochs, so
/// that `process_slashings` applies its penalty on schedule, and so does one
/// already withdrawable before the upgrade epoch.
fn initiate_legacy_validator_exits(
    pre: &heze::BeaconState,
    post: &mut BeaconState,
    config: &Config,
) -> Result<()> {
    let current_epoch = get_current_epoch(post);
    let withdrawable_epoch = current_epoch
        .checked_add(config.unregistered_validator_withdrawability_delay.0)
        .ok_or(Error::ArithmeticOverflow(
            "initiate_legacy_validator_exits: current_epoch + UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY",
        ))?;
    for (index, pre_validator) in pre.validators.iter().enumerate() {
        let index = index as ValidatorIndex;
        if !is_legacy_validator(pre, post, index)? {
            continue;
        }
        if pre_validator.slashed {
            continue;
        }
        if pre_validator.withdrawable_epoch < current_epoch {
            continue;
        }

        let post_validator = post.validator_mut(index)?;
        if pre_validator.exit_epoch == constants::FAR_FUTURE_EPOCH {
            post_validator.exit_epoch = current_epoch;
            post_validator.withdrawable_epoch = withdrawable_epoch;
        } else {
            if pre_validator.exit_epoch > current_epoch {
                post_validator.exit_epoch = current_epoch;
            }
            if pre_validator.withdrawable_epoch < withdrawable_epoch {
                post_validator.withdrawable_epoch = withdrawable_epoch;
            }
        }
    }
    Ok(())
}

/// `process_legacy_deposits` (Izar `fork.md`): refunds every pending deposit as
/// a builder withdrawal, after the builder payments already there. Heze
/// ignores a top-up's withdrawal credentials, so its refund goes to the
/// validator's execution address when it has one.
fn process_legacy_deposits(pre: &heze::BeaconState, post: &mut BeaconState) -> Result<()> {
    // `bls_pubkey_to_validator`: the last validator holding a key.
    let mut credentials_of: HashMap<BlsPubkey, Bytes32> = HashMap::new();
    if !pre.pending_deposits.is_empty() {
        for validator in pre.validators.iter() {
            credentials_of.insert(validator.pubkey, validator.withdrawal_credentials);
        }
    }
    for deposit in pre.pending_deposits.iter() {
        let credentials = credentials_of
            .get(&deposit.pubkey)
            .filter(|credentials| {
                matches!(
                    credentials.0[0],
                    constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX
                        | constants::COMPOUNDING_WITHDRAWAL_PREFIX
                )
            })
            .unwrap_or(&deposit.withdrawal_credentials);
        crate::beacon::stf::pq::queue_legacy_deposit_refund(post, credentials, deposit.amount)?;
    }
    Ok(())
}

/// `process_legacy_partial_withdrawals` (Izar `fork.md`): the pending partial
/// withdrawals of registered validators; those of validators left with derived
/// keys, all exiting, are discarded.
fn process_legacy_partial_withdrawals(
    pre: &heze::BeaconState,
    post: &mut BeaconState,
) -> Result<()> {
    let mut withdrawals: Vec<electra::PendingPartialWithdrawal> = Vec::new();
    for withdrawal in pre.pending_partial_withdrawals.iter() {
        if !is_legacy_validator(pre, post, withdrawal.validator_index)? {
            withdrawals.push(withdrawal.clone());
        }
    }
    pq_helpers::pq_state_mut(post, "process_legacy_partial_withdrawals")?
        .pending_partial_withdrawals = withdrawals.into();
    Ok(())
}

/// `get_eligible_builder_pq_registrations` (Izar `fork.md`): the
/// registrations whose BLS key belongs to a builder that has not initiated an
/// exit. Unlike a validator's, a builder's latest registration counts even
/// when it is not finalized, and one made before the builder's current registry
/// entry existed is inherited by it.
fn get_eligible_builder_pq_registrations(
    pre: &heze::BeaconState,
) -> Vec<&heze::BuilderPqRegistration> {
    let not_exiting: HashSet<BlsPubkey> = pre
        .builders
        .iter()
        .filter(|builder| builder.withdrawable_epoch == constants::FAR_FUTURE_EPOCH)
        .map(|builder| builder.pubkey)
        .collect();
    pre.builder_pq_registrations
        .iter()
        .filter(|registration| not_exiting.contains(&registration.builder_pubkey))
        .collect()
}

/// `upgrade_builders_to_izar` (Izar `fork.md`): every builder with its
/// registered XMSS key, or, without an eligible registration, the key derived
/// from its BLS key and withdrawable at once.
fn upgrade_builders_to_izar(pre: &heze::BeaconState) -> pq::Builders {
    let epoch = compute_epoch_at_slot(pre.slot);
    // A dictionary in the specification: the last registration of a key wins.
    let registered: HashMap<BlsPubkey, &heze::BuilderPqData> =
        get_eligible_builder_pq_registrations(pre)
            .into_iter()
            .map(|registration| (registration.builder_pubkey, &registration.pq_data))
            .collect();
    let mut builders = pq::Builders::default();
    for builder in pre.builders.iter() {
        let (pubkey, withdrawable_epoch) = match registered.get(&builder.pubkey) {
            Some(pq_data) => (XmssPubkey(**pq_data), builder.withdrawable_epoch),
            None => (
                pq_helpers::compute_legacy_xmss_pubkey(&builder.pubkey),
                builder.withdrawable_epoch.min(epoch),
            ),
        };
        builders.push(pq::BuilderRecord {
            pubkey,
            version: builder.version,
            execution_address: builder.execution_address,
            balance: builder.balance,
            deposit_epoch: builder.deposit_epoch,
            withdrawable_epoch,
        });
    }
    builders
}

/// `compute_builder_pending_withdrawals` (Izar `fork.md`): the pending builder
/// withdrawals, with the pending payments of unregistered builders that
/// reached the quorum appended.
fn compute_builder_pending_withdrawals(
    pre: &heze::BeaconState,
    registered: &HashSet<BlsPubkey>,
    quorum: u64,
) -> Result<gloas::BuilderPendingWithdrawals> {
    let mut withdrawals: Vec<gloas::BuilderPendingWithdrawal> =
        pre.builder_pending_withdrawals.iter().cloned().collect();
    for payment in pre.builder_pending_payments.iter() {
        if payment.withdrawal.amount == 0 {
            continue;
        }
        let builder = builder_of_payment(pre, payment)?;
        if !registered.contains(&builder.pubkey) && payment.weight >= quorum {
            withdrawals.push(payment.withdrawal.clone());
        }
    }
    Ok(withdrawals.into())
}

/// `compute_builder_pending_payments` (Izar `fork.md`): the pending payments,
/// with those of unregistered builders cleared.
fn compute_builder_pending_payments(
    pre: &heze::BeaconState,
    registered: &HashSet<BlsPubkey>,
) -> Result<gloas::BuilderPendingPayments> {
    let payments = pre
        .builder_pending_payments
        .iter()
        .map(|payment| {
            if payment.withdrawal.amount == 0 {
                return Ok(payment.clone());
            }
            let builder = builder_of_payment(pre, payment)?;
            Ok(if registered.contains(&builder.pubkey) {
                payment.clone()
            } else {
                gloas::BuilderPendingPayment::default()
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(payments.try_into()?)
}

/// `process_builder_payments` (Izar `fork.md`): settles the pending builder
/// payments against the registrations and the payment quorum of the heze
/// state, `pre_state`, which wraps `pre`: the consolidations do not move the
/// quorum.
fn process_builder_payments(
    pre_state: &BeaconState,
    pre: &heze::BeaconState,
    post: &mut BeaconState,
) -> Result<()> {
    let registered: HashSet<BlsPubkey> = get_eligible_builder_pq_registrations(pre)
        .into_iter()
        .map(|registration| registration.builder_pubkey)
        .collect();
    let quorum = crate::beacon::helpers::gloas::get_builder_payment_quorum_threshold(pre_state)?;
    let payments = compute_builder_pending_payments(pre, &registered)?;
    let withdrawals = compute_builder_pending_withdrawals(pre, &registered, quorum)?;
    let post = pq_helpers::pq_state_mut(post, "process_builder_payments")?;
    post.builder_pending_payments = payments;
    post.builder_pending_withdrawals = withdrawals;
    Ok(())
}

/// The builder a pending payment pays from.
fn builder_of_payment<'a>(
    pre: &'a heze::BeaconState,
    payment: &gloas::BuilderPendingPayment,
) -> Result<&'a gloas::Builder> {
    let index = payment.withdrawal.builder_index as usize;
    pre.builders.get(index).ok_or(Error::IndexOutOfBounds {
        index,
        len: pre.builders.len(),
    })
}

// ---------------------------------------------------------------------------
// Izar (`specs/izar/fork.md`), `ForkName::Pq` in this process
// ---------------------------------------------------------------------------

/// Upgrades a heze state to Izar (`specs/izar/fork.md`'s `upgrade_to_izar`).
///
/// Each validator moves to the new record, with its registered keys and sweep
/// threshold or keys derived from its BLS key, and each builder likewise. The
/// sync committees and the registrations leave the state. Then, on the new
/// state and in the specification's order: the pending and registered
/// consolidations are applied without churn ([`process_consolidations`]), the
/// pending partial withdrawals are carried over
/// ([`process_legacy_partial_withdrawals`]), the validators left with derived
/// keys exit ([`initiate_legacy_validator_exits`]), the builder payments are
/// settled ([`process_builder_payments`]), the pending deposits are refunded
/// ([`process_legacy_deposits`]), and effective balances take in what the
/// consolidations moved.
///
/// It then adds the attesting sets: those of the upgrade epoch and the next
/// are computed from the upgraded registry, then the proposer lookahead and
/// the payload timeliness committees of those two epochs are redrawn from
/// them; the previous epoch's committees keep their first `PTC_SIZE_IZAR`
/// members.
///
/// The state's fork is `Fork { previous_version: heze's, current_version:
/// IZAR_FORK_VERSION, epoch }`: [`Config::fork_version`] answers
/// `IZAR_FORK_VERSION` for [`ForkName::Pq`].
pub fn upgrade_to_pq(pre: &BeaconState, config: &Config) -> Result<BeaconState> {
    let pre_state = pre;
    let pre = match pre_state {
        BeaconState::Heze(pre) => pre,
        other => {
            return Err(Error::UnsupportedForFork {
                function: "upgrade_to_pq",
                fork: other.fork_name(),
            });
        }
    };
    let epoch = compute_epoch_at_slot(pre.slot);

    // [Modified in Izar:EIP8148:EIP8530]
    let validators = upgrade_validators_to_izar(pre)?;
    // [Modified in Izar:EIP8530]
    let builders = upgrade_builders_to_izar(pre);

    // [Modified in Izar] Each committee of the window keeps its first
    // `PTC_SIZE_IZAR` members; the upgrade epoch's and the next's are redrawn
    // below.
    let ptc_window: Vec<pq::PayloadTimelinessCommittee> = pre
        .ptc_window
        .iter()
        .map(|committee| {
            let kept = committee
                .get(..preset::ptc_size_izar())
                .ok_or(Error::SpecAssert(
                    "upgrade_to_izar: PTC_SIZE_IZAR <= PTC_SIZE",
                ))?;
            Ok(kept.to_vec().try_into()?)
        })
        .collect::<Result<_>>()?;

    let post = pq::BeaconState {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        // [Modified in Izar] `IZAR_FORK_VERSION`, after heze's.
        fork: Fork {
            previous_version: pre.fork.current_version,
            current_version: config.fork_version(ForkName::Pq),
            epoch,
        },
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: pre.historical_roots.clone(),
        // [Modified in Izar:EIP8530]
        validators: validators.into(),
        balances: pre.balances.clone(),
        randao_mixes: pre.randao_mixes.clone(),
        slashings: pre.slashings.clone(),
        previous_epoch_participation: pre.previous_epoch_participation.clone(),
        current_epoch_participation: pre.current_epoch_participation.clone(),
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        inactivity_scores: pre.inactivity_scores.clone(),
        // [Modified in Izar:EIP8390] Removed `current_sync_committee` and
        // `next_sync_committee`.
        latest_block_hash: pre.latest_block_hash,
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        // [Modified in Izar:EIP8394] The new deposit queue starts empty.
        deposit_balance_to_consume: 0,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        // [Modified in Izar:EIP8394] Removed `pending_deposits`.
        // [Modified in Izar:EIP8530] The partial withdrawals are carried over
        // below; no pending consolidation survives.
        pending_partial_withdrawals: Default::default(),
        pending_consolidations: Default::default(),
        // [Modified in PQ:EIP8558] Filled below, from the upgraded state.
        proposer_lookahead: pre.proposer_lookahead.clone(),
        // [Modified in Izar:EIP8530]
        builders,
        next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
        execution_payload_availability: pre.execution_payload_availability.clone(),
        // [Modified in Izar:EIP8530] Both settled below, from these.
        builder_pending_payments: pre.builder_pending_payments.clone(),
        builder_pending_withdrawals: pre.builder_pending_withdrawals.clone(),
        latest_execution_payload_bid: pre.latest_execution_payload_bid.clone(),
        payload_expected_withdrawals: pre.payload_expected_withdrawals.clone(),
        // [Modified in Izar]
        ptc_window: ptc_window.try_into()?,
        // [Modified in Izar:EIP8530] Removed `validator_pq_registrations` and
        // `builder_pq_registrations`.
        // [New in PQ:EIP8558]
        attesting_sets: vec![pq::AttestingSet::default(); preset::ATTESTING_SET_EPOCHS]
            .try_into()
            .expect("built at exactly ATTESTING_SET_EPOCHS"),
        // [New in PQ:EIP8558]
        core_entry_balance: 0,
        // [New in Izar:EIP8394]
        pending_validator_deposits: Default::default(),
    };
    let mut post = BeaconState::Pq(post);

    // [New in Izar:EIP8530:EIP8561]
    process_consolidations(pre, &mut post)?;
    process_legacy_partial_withdrawals(pre, &mut post)?;
    initiate_legacy_validator_exits(pre, &mut post, config)?;
    process_builder_payments(pre_state, pre, &mut post)?;
    // [New in Izar:EIP8394]
    process_legacy_deposits(pre, &mut post)?;
    crate::beacon::stf::epoch::electra::process_effective_balance_updates(&mut post)?;
    // The draws below read the registry many times over; fold the writes
    // above into its tree first.
    post.apply_pending_mutations();

    // [New in PQ:EIP8558]
    pq_helpers::initialize_attesting_sets(&mut post, config)?;
    // [New in PQ:EIP8558]
    set_pq_proposer_lookahead(&mut post, epoch)?;
    // [New in PQ:EIP8558] The upgrade epoch's and the next's committees are
    // redrawn from the upgraded state.
    redraw_pq_ptc_window(&mut post, epoch)?;

    Ok(post)
}

/// The proposer lookahead of `epoch` and the `MIN_SEED_LOOKAHEAD` epochs
/// after it, drawn from each epoch's attesting candidates.
fn set_pq_proposer_lookahead(state: &mut BeaconState, epoch: u64) -> Result<()> {
    let mut lookahead = Vec::with_capacity(preset::proposer_lookahead_length());
    for offset in 0..=preset::MIN_SEED_LOOKAHEAD {
        let epoch = epoch
            .checked_add(offset)
            .ok_or(Error::ArithmeticOverflow("upgrade_to_pq: epoch + i"))?;
        lookahead.extend(pq_helpers::get_beacon_proposer_indices(state, epoch)?);
    }
    pq_helpers::pq_state_mut(state, "upgrade_to_pq")?.proposer_lookahead = lookahead.try_into()?;
    Ok(())
}

/// Recomputes the payload timeliness committees of `epoch` and every epoch of
/// the window after it from `state`, leaving the previous epoch's slice.
fn redraw_pq_ptc_window(state: &mut BeaconState, epoch: u64) -> Result<()> {
    let slots_per_epoch = preset::slots_per_epoch();
    let start = compute_start_slot_at_epoch(epoch);
    let committees = CommitteeCache::default();
    let window_len = preset::ptc_window_length();
    let mut window: Vec<Vec<ValidatorIndex>> = (0..slots_per_epoch as usize)
        .map(|index| {
            state
                .ptc_window_row(index)
                .map(<[ValidatorIndex]>::to_vec)
                .ok_or(Error::IndexOutOfBounds {
                    index,
                    len: window_len,
                })
        })
        .collect::<Result<_>>()?;
    for offset in slots_per_epoch as usize..window_len {
        let slot = start + offset as u64 - slots_per_epoch;
        window.push(crate::beacon::helpers::gloas::compute_ptc(
            state,
            slot,
            &committees,
        )?);
    }
    state
        .set_ptc_window(window)
        .map_err(|_| Error::SpecAssert("upgrade_to_pq: len(ptc_window) == PTC_WINDOW_LENGTH"))
}

/// The fields a PQ state starting at genesis (`IZAR_FORK_EPOCH == 0`) derives
/// from its registry: the attesting sets of the genesis epoch and the next
/// (`initialize_attesting_sets`, which the specification runs at genesis as
/// after the upgrade), the proposer lookahead, and the payload timeliness
/// committee window, whose previous-epoch slice stays all zero as at the gloas
/// upgrade.
pub fn initialize_pq_genesis(state: &mut BeaconState, config: &Config) -> Result<()> {
    let epoch = get_current_epoch(state);
    {
        let inner = pq_helpers::pq_state_mut(state, "initialize_pq_genesis")?;
        inner.attesting_sets = vec![pq::AttestingSet::default(); preset::ATTESTING_SET_EPOCHS]
            .try_into()
            .expect("built at exactly ATTESTING_SET_EPOCHS");
        inner.core_entry_balance = 0;
        inner.ptc_window = vec![
            vec![0 as ValidatorIndex; preset::ptc_size_izar()].try_into()?;
            preset::ptc_window_length()
        ]
        .try_into()?;
    }
    pq_helpers::initialize_attesting_sets(state, config)?;
    set_pq_proposer_lookahead(state, epoch)?;
    redraw_pq_ptc_window(state, epoch)
}

/// Applies the fork upgrade that produces `to`'s state shape from `state`.
///
/// Dispatches over the per-fork upgrade functions by [`ForkName`] so a caller
/// that only knows the target fork as a name, such as `process_slots`
/// crossing a fork boundary mid-loop, does not have to match on it itself.
///
/// Rejects any `to` whose upgrade does not apply to `state`'s current shape,
/// which covers both ways a caller could misuse this: skipping a fork (asking
/// for capella's shape from a still-altair state, say) and going backwards
/// (asking for bellatrix's shape from a state already past it). Neither needs
/// a check here: every `upgrade_to_<fork>` function already requires its
/// specific predecessor's shape (via its own fork-state projection), so a
/// mismatched `to` fails inside whichever function this dispatches to, with
/// the same [`Error::UnsupportedForFork`] any other fork-mismatched call in
/// this module produces.
pub fn upgrade_state(state: &BeaconState, to: ForkName, config: &Config) -> Result<BeaconState> {
    match to {
        ForkName::Phase0 => Err(Error::UnsupportedForFork {
            function: "upgrade_state",
            fork: to,
        }),
        ForkName::Altair => {
            let pre = crate::beacon::stf::phase0_state_ref(state, "upgrade_state")?;
            Ok(BeaconState::Altair(upgrade_to_altair(pre, config)?))
        }
        ForkName::Bellatrix => upgrade_to_bellatrix(state, config),
        ForkName::Capella => upgrade_to_capella(state, config),
        ForkName::Deneb => upgrade_to_deneb(state, config),
        ForkName::Electra => upgrade_to_electra(state, config),
        ForkName::Fulu => upgrade_to_fulu(state, config),
        ForkName::Gloas => upgrade_to_gloas(state, config),
        ForkName::Heze => upgrade_to_heze(state, config),
        ForkName::Pq => upgrade_to_pq(state, config),
        // The `fork:` form, not `state:`: this dispatches on the requested
        // target, so it is the argument that is wrong, not what `state` holds.
        ForkName::Lean => lean_fork_unreachable("upgrade_state"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Extracts the phase0 state `with_validators` builds, for tests that need
    /// the concrete struct `upgrade_to_altair` takes rather than the enum.
    fn phase0_test_state(count: usize) -> phase0::BeaconState {
        match crate::beacon::helpers::test_state::with_validators(count) {
            BeaconState::Phase0(state) => state,
            _ => panic!("with_validators returns a phase0 state"),
        }
    }

    #[test]
    fn previous_version_carries_the_pre_states_current_version() {
        let mut pre = phase0_test_state(4);
        // `with_validators` leaves `fork` at its all-zero default, which would
        // make `previous_version == current_version` trivially true even if
        // the upgrade forgot to read `pre` at all. A distinct sentinel value
        // rules that out.
        pre.fork.current_version = [9, 9, 9, 9];

        let config = Config::mainnet();
        let post = upgrade_to_altair(&pre, &config).expect("upgrade succeeds");

        assert_eq!(post.fork.previous_version, [9, 9, 9, 9]);
        assert_eq!(post.fork.current_version, config.altair_fork_version);
    }

    #[test]
    fn participation_and_inactivity_lists_have_one_entry_per_validator() {
        let pre = phase0_test_state(7);
        let config = Config::mainnet();

        let post = upgrade_to_altair(&pre, &config).expect("upgrade succeeds");

        assert_eq!(
            post.previous_epoch_participation.len(),
            pre.validators.len()
        );
        assert_eq!(post.current_epoch_participation.len(), pre.validators.len());
        assert_eq!(post.inactivity_scores.len(), pre.validators.len());
    }

    /// Advances a fresh phase0 test state through every upgrade up to and
    /// including `to`, via [`upgrade_state`] itself.
    ///
    /// Chaining the real upgrade functions rather than hand-writing a struct
    /// literal for each fork keeps every fixture below a state some upgrade
    /// function in this file actually produced, which is exactly the kind of
    /// input the function under test in each case below is checked against.
    fn advance_to(to: ForkName, count: usize) -> (BeaconState, Config) {
        let config = Config::mainnet();
        let mut state = crate::beacon::helpers::test_state::with_validators(count);
        for fork in ForkName::ALL.into_iter().skip(1) {
            state = upgrade_state(&state, fork, &config).expect("upgrade succeeds");
            if fork == to {
                break;
            }
        }
        (state, config)
    }

    #[test]
    fn bellatrix_carries_altairs_fields_and_starts_an_empty_payload_header() {
        let (altair_state, config) = advance_to(ForkName::Altair, 4);
        let BeaconState::Altair(altair_state) = altair_state else {
            panic!("advance_to(Altair) returns an altair state");
        };

        let post = upgrade_to_bellatrix(&BeaconState::Altair(altair_state.clone()), &config)
            .expect("upgrade succeeds");
        let BeaconState::Bellatrix(post) = post else {
            panic!("upgrade_to_bellatrix returns a bellatrix state");
        };

        assert_eq!(
            post.fork.previous_version,
            altair_state.fork.current_version
        );
        assert_eq!(post.fork.current_version, config.bellatrix_fork_version);
        assert_eq!(post.validators.len(), altair_state.validators.len());
        assert_eq!(post.genesis_time, altair_state.genesis_time);
        assert_eq!(post.latest_execution_payload_header.block_number, 0);
        assert!(post.latest_execution_payload_header.block_hash.is_zero());
    }

    #[test]
    fn bellatrix_rejects_a_state_that_skipped_altair() {
        let phase0_state = crate::beacon::helpers::test_state::with_validators(4);
        let config = Config::mainnet();
        assert!(upgrade_to_bellatrix(&phase0_state, &config).is_err());
    }

    #[test]
    fn capella_carries_the_execution_header_across_and_leaves_historical_roots_alone() {
        let (bellatrix_state, config) = advance_to(ForkName::Bellatrix, 4);
        let BeaconState::Bellatrix(mut bellatrix_state) = bellatrix_state else {
            panic!("advance_to(Bellatrix) returns a bellatrix state");
        };
        // A field genuinely carried across, distinguishable from the header's
        // otherwise all-zero starting value.
        bellatrix_state.latest_execution_payload_header.block_number = 42;
        bellatrix_state
            .historical_roots
            .push(crate::beacon::primitives::Root::repeat_byte(7))
            .expect("well below HISTORICAL_ROOTS_LIMIT");

        let post = upgrade_to_capella(&BeaconState::Bellatrix(bellatrix_state.clone()), &config)
            .expect("upgrade succeeds");
        let BeaconState::Capella(post) = post else {
            panic!("upgrade_to_capella returns a capella state");
        };

        assert_eq!(post.fork.current_version, config.capella_fork_version);
        assert_eq!(post.latest_execution_payload_header.block_number, 42);
        assert!(
            post.latest_execution_payload_header
                .withdrawals_root
                .is_zero()
        );
        // Left alone, not truncated: capella freezes `historical_roots` in
        // place rather than clearing it, since `historical_summaries` is
        // where new history accumulates from here on.
        assert_eq!(
            post.historical_roots.to_vec(),
            bellatrix_state.historical_roots.to_vec()
        );
        assert_eq!(post.next_withdrawal_index, 0);
        assert_eq!(post.next_withdrawal_validator_index, 0);
        assert!(post.historical_summaries.is_empty());
    }

    #[test]
    fn capella_rejects_a_state_that_skipped_bellatrix() {
        let (altair_state, config) = advance_to(ForkName::Altair, 4);
        assert!(upgrade_to_capella(&altair_state, &config).is_err());
    }

    #[test]
    fn deneb_gains_blob_gas_fields_at_zero_and_carries_withdrawals_root() {
        let (capella_state, config) = advance_to(ForkName::Capella, 4);
        let BeaconState::Capella(mut capella_state) = capella_state else {
            panic!("advance_to(Capella) returns a capella state");
        };
        capella_state
            .latest_execution_payload_header
            .withdrawals_root = crate::beacon::primitives::Root::repeat_byte(3);
        capella_state.next_withdrawal_index = 5;

        let post = upgrade_to_deneb(&BeaconState::Capella(capella_state.clone()), &config)
            .expect("upgrade succeeds");
        let BeaconState::Deneb(post) = post else {
            panic!("upgrade_to_deneb returns a deneb state");
        };

        assert_eq!(post.fork.current_version, config.deneb_fork_version);
        assert_eq!(post.latest_execution_payload_header.blob_gas_used, 0);
        assert_eq!(post.latest_execution_payload_header.excess_blob_gas, 0);
        assert_eq!(
            post.latest_execution_payload_header.withdrawals_root,
            capella_state
                .latest_execution_payload_header
                .withdrawals_root
        );
        // The state's own field count does not change at this fork: only
        // `latest_execution_payload_header`'s shape does.
        assert_eq!(
            post.next_withdrawal_index,
            capella_state.next_withdrawal_index
        );
    }

    #[test]
    fn deneb_rejects_a_state_that_skipped_capella() {
        let (bellatrix_state, config) = advance_to(ForkName::Bellatrix, 4);
        assert!(upgrade_to_deneb(&bellatrix_state, &config).is_err());
    }

    #[test]
    fn upgrade_state_rejects_phase0_as_a_target() {
        let phase0_state = crate::beacon::helpers::test_state::with_validators(4);
        let config = Config::mainnet();
        assert!(upgrade_state(&phase0_state, ForkName::Phase0, &config).is_err());
    }

    #[test]
    fn upgrade_state_rejects_going_backwards() {
        let (deneb_state, config) = advance_to(ForkName::Deneb, 4);
        // `deneb_state` is already past bellatrix; asking to upgrade it *to*
        // bellatrix is a backwards move, and must fail the same way skipping
        // a fork does.
        assert!(upgrade_state(&deneb_state, ForkName::Bellatrix, &config).is_err());
    }

    #[test]
    fn electra_sets_the_fork_version_and_deposit_requests_sentinel() {
        let (deneb_state, config) = advance_to(ForkName::Deneb, 4);
        let post = upgrade_to_electra(&deneb_state, &config).expect("upgrade succeeds");
        let BeaconState::Electra(post) = post else {
            panic!("upgrade_to_electra returns an electra state");
        };

        assert_eq!(post.fork.current_version, config.electra_fork_version);
        assert_eq!(
            post.deposit_requests_start_index,
            constants::UNSET_DEPOSIT_REQUESTS_START_INDEX
        );
        // Never overwritten by this upgrade; see its own doc.
        assert_eq!(post.deposit_balance_to_consume, 0);
    }

    #[test]
    fn electra_earliest_exit_epoch_tracks_the_largest_pending_exit() {
        let (deneb_state, config) = advance_to(ForkName::Deneb, 4);
        let BeaconState::Deneb(mut deneb_state) = deneb_state else {
            panic!("advance_to(Deneb) returns a deneb state");
        };
        let epoch = compute_epoch_at_slot(deneb_state.slot);
        let default_earliest_exit_epoch = compute_activation_exit_epoch(epoch);
        // Comfortably past the default, so the scan over `pre.validators`
        // below is what has to produce this value, not the epoch-only
        // fallback every other validator would leave it at.
        let sentinel_exit_epoch = default_earliest_exit_epoch + 100;
        deneb_state.validators[0].exit_epoch = sentinel_exit_epoch;

        let post = upgrade_to_electra(&BeaconState::Deneb(deneb_state), &config)
            .expect("upgrade succeeds");
        let BeaconState::Electra(post) = post else {
            panic!("upgrade_to_electra returns an electra state");
        };

        assert_eq!(post.earliest_exit_epoch, sentinel_exit_epoch + 1);
    }

    #[test]
    fn electra_migrates_a_not_yet_active_validator_into_pending_deposits() {
        let (deneb_state, config) = advance_to(ForkName::Deneb, 4);
        let BeaconState::Deneb(mut deneb_state) = deneb_state else {
            panic!("advance_to(Deneb) returns a deneb state");
        };
        let migrated_pubkey = deneb_state.validators[0].pubkey;
        let migrated_credentials = deneb_state.validators[0].withdrawal_credentials;
        deneb_state.validators[0].activation_epoch = constants::FAR_FUTURE_EPOCH;
        deneb_state.balances[0] = 1_000_000_000;

        let post = upgrade_to_electra(&BeaconState::Deneb(deneb_state), &config)
            .expect("upgrade succeeds");
        let BeaconState::Electra(post) = post else {
            panic!("upgrade_to_electra returns an electra state");
        };

        assert_eq!(post.balances[0], 0);
        assert_eq!(post.validators[0].effective_balance, 0);
        assert_eq!(
            post.validators[0].activation_eligibility_epoch,
            constants::FAR_FUTURE_EPOCH
        );
        assert_eq!(post.pending_deposits.len(), 1);
        let deposit = &post.pending_deposits[0];
        assert_eq!(deposit.amount, 1_000_000_000);
        assert_eq!(deposit.pubkey, migrated_pubkey);
        assert_eq!(deposit.withdrawal_credentials, migrated_credentials);
    }

    #[test]
    fn electra_churn_fields_are_populated_from_the_post_state() {
        let (deneb_state, config) = advance_to(ForkName::Deneb, 4);
        let post = upgrade_to_electra(&deneb_state, &config).expect("upgrade succeeds");
        let BeaconState::Electra(electra_post) = &post else {
            panic!("upgrade_to_electra returns an electra state");
        };

        // None of `advance_to`'s validators are pre-activation or
        // compounding, so both migrations below ran as no-ops and total
        // active balance is unchanged from the moment churn was computed:
        // recomputing the churn limits against the finished state must
        // reproduce exactly what `upgrade_to_electra` already stored, which
        // is what proves the two calls were actually wired in rather than
        // leaving the fields at their zero placeholder.
        let expected_exit_churn =
            crate::beacon::helpers::electra::get_activation_exit_churn_limit(&post, &config)
                .unwrap();
        let expected_consolidation_churn =
            crate::beacon::helpers::electra::get_consolidation_churn_limit(&post, &config).unwrap();

        assert_eq!(electra_post.exit_balance_to_consume, expected_exit_churn);
        assert_eq!(
            electra_post.consolidation_balance_to_consume,
            expected_consolidation_churn
        );
        assert!(expected_exit_churn > 0);
    }

    #[test]
    fn electra_rejects_a_state_that_skipped_deneb() {
        let (capella_state, config) = advance_to(ForkName::Capella, 4);
        assert!(upgrade_to_electra(&capella_state, &config).is_err());
    }

    #[test]
    fn fulu_proposer_lookahead_matches_initialize_proposer_lookahead() {
        let (electra_state, config) = advance_to(ForkName::Electra, 4);
        let post = upgrade_to_fulu(&electra_state, &config).expect("upgrade succeeds");
        let BeaconState::Fulu(post) = post else {
            panic!("upgrade_to_fulu returns a fulu state");
        };

        let expected = crate::beacon::helpers::fulu::initialize_proposer_lookahead(&electra_state)
            .expect("initialize_proposer_lookahead succeeds");
        assert_eq!(post.proposer_lookahead.into_inner(), expected);
        assert_eq!(post.fork.current_version, config.fulu_fork_version);
    }

    #[test]
    fn fulu_rejects_a_state_that_skipped_electra() {
        let (deneb_state, config) = advance_to(ForkName::Deneb, 4);
        assert!(upgrade_to_fulu(&deneb_state, &config).is_err());
    }

    #[test]
    fn upgrade_state_walks_every_fork_boundary_end_to_end() {
        // A cheap integration check on top of the per-function tests above:
        // `advance_to` already exercises every arm of `upgrade_state`, so
        // reaching fulu without an error proves the whole dispatch chain
        // (not just each function in isolation) is wired correctly.
        let (fulu_state, _config) = advance_to(ForkName::Fulu, 4);
        assert_eq!(fulu_state.fork_name(), ForkName::Fulu);
    }

    // -----------------------------------------------------------------------
    // PQ (`specs/izar/fork.md`)
    // -----------------------------------------------------------------------

    use crate::beacon::helpers::test_state::with_signing_validators_at;

    /// The epoch a PQ network upgrades at in these tests, and its finalized
    /// epoch when it does.
    const FORK_EPOCH: u64 = 1;

    /// orb-devnet-1's versions: heze's, the PQ fork's (`IZAR_FORK_VERSION`),
    /// and the older `PQ_FORK_VERSION`, which no fork signs under.
    const HEZE_VERSION: [u8; 4] = [0x90, 0x00, 0x00, 0x38];
    const IZAR_VERSION: [u8; 4] = [0xa0, 0x00, 0x00, 0x38];
    const PQ_VERSION: [u8; 4] = [0xef, 0x00, 0x00, 0x38];

    fn pq_config() -> Config {
        let spe = preset::slots_per_epoch();
        let mut config = Config::active()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_fork_epoch(ForkName::Heze, 0)
            .with_fork_epoch(ForkName::Pq, FORK_EPOCH)
            .with_fork_version(ForkName::Heze, HEZE_VERSION)
            .with_fork_version(ForkName::Pq, IZAR_VERSION);
        config.pq_fork_version = crate::beacon::config::PqForkVersion(PQ_VERSION);
        config.core_size = crate::beacon::config::CoreSize(2 * spe);
        config.orbit_size = crate::beacon::config::OrbitSize(spe);
        config
    }

    /// Registration material for `index`: its key, then a VRF root.
    fn pq_data(index: usize) -> heze::PqData {
        let mut data = [0xd0; heze::PQ_PUBKEY_LENGTH + constants::VRF_ROOT_SIZE];
        data[..8].copy_from_slice(&(index as u64).to_le_bytes());
        data[8] = 0xd1;
        data
    }

    fn registration(index: usize, slot: u64) -> heze::ValidatorPqRegistration {
        heze::ValidatorPqRegistration {
            validator_index: index as u64,
            pq_data: pq_data(index),
            target_index: index as u64,
            sweep_threshold: 0,
            slot,
        }
    }

    /// A heze state at the upgrade slot whose validators all registered but a
    /// few, with builders and pending deposits of every kind the upgrade
    /// tells apart, finality at `finalized_epoch`.
    fn heze_before_the_upgrade(finalized_epoch: u64) -> heze::BeaconState {
        let spe = preset::slots_per_epoch();
        let count = 4 * spe as usize;
        let state = with_signing_validators_at(ForkName::Heze, count);
        let BeaconState::Heze(mut inner) = state else {
            unreachable!("built as heze")
        };
        inner.fork.current_version = HEZE_VERSION;
        inner.finalized_checkpoint.epoch = finalized_epoch;
        let finalized_slot = finalized_epoch * spe;
        // Validators 1 and 3 (unregistered) and 2 (a registration written
        // after finality) get no registered key; validator 5 is slashed and
        // unregistered.
        inner.validator_pq_registrations = (0..count)
            .filter(|index| ![1, 3, 5].contains(index))
            .map(|index| {
                let slot = if index == 2 {
                    finalized_slot + 1
                } else {
                    finalized_slot
                };
                registration(index, slot)
            })
            .collect::<Vec<_>>()
            .into();
        inner.validators.get_mut(5).unwrap().slashed = true;
        inner.validators.get_mut(5).unwrap().exit_epoch = 500;
        inner.validators.get_mut(5).unwrap().withdrawable_epoch = 1_000;

        // Builders: registered, unregistered, registered after finality, and
        // registered but exiting.
        for byte in 0..4u8 {
            inner.builders.push(gloas::Builder {
                pubkey: BlsPubkey([0x80 + byte; 48]),
                version: constants::PAYLOAD_BUILDER_VERSION,
                balance: 7,
                deposit_epoch: 0,
                withdrawable_epoch: if byte == 3 {
                    1_000
                } else {
                    constants::FAR_FUTURE_EPOCH
                },
                ..Default::default()
            });
        }
        inner.builder_pq_registrations = vec![
            heze::BuilderPqRegistration {
                builder_pubkey: BlsPubkey([0x80; 48]),
                pq_data: [0xe0; heze::PQ_PUBKEY_LENGTH],
                slot: finalized_slot,
            },
            heze::BuilderPqRegistration {
                builder_pubkey: BlsPubkey([0x82; 48]),
                pq_data: [0xe2; heze::PQ_PUBKEY_LENGTH],
                slot: finalized_slot + 1,
            },
            heze::BuilderPqRegistration {
                builder_pubkey: BlsPubkey([0x83; 48]),
                pq_data: [0xe3; heze::PQ_PUBKEY_LENGTH],
                slot: 0,
            },
        ]
        .into();
        // Payments: the registered builder's stays, the unregistered one's
        // above the quorum is paid out now, below it dropped.
        let payment = |builder_index: u64, weight: u64| gloas::BuilderPendingPayment {
            weight,
            withdrawal: gloas::BuilderPendingWithdrawal {
                amount: 3,
                builder_index,
                ..Default::default()
            },
            proposer_index: 0,
        };
        inner.builder_pending_payments[0] = payment(0, 0);
        inner.builder_pending_payments[1] = payment(1, u64::MAX / 4);
        inner.builder_pending_payments[2] = payment(1, 0);

        // Pending deposits: for a validator (refunded to its address), for
        // keys nobody holds, with an address and without one.
        let deposit = |pubkey: BlsPubkey, prefix: u8, amount: u64| electra::PendingDeposit {
            pubkey,
            withdrawal_credentials: address_credentials(prefix, 0xdd),
            amount,
            signature: Default::default(),
            slot: 0,
        };
        let sixth = inner.validators.get_mut(6).unwrap();
        sixth.withdrawal_credentials =
            address_credentials(constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX, 0x66);
        let sixth = sixth.pubkey;
        inner.pending_deposits = vec![
            deposit(sixth, constants::BLS_WITHDRAWAL_PREFIX, 1),
            deposit(
                BlsPubkey([0xb7; 48]),
                constants::BUILDER_WITHDRAWAL_PREFIX,
                2,
            ),
            deposit(BlsPubkey([0xb8; 48]), constants::BLS_WITHDRAWAL_PREFIX, 4),
            deposit(XmssPubkey([0x42; 40]).to_request_key(), 1, 8),
        ]
        .into();
        inner.deposit_balance_to_consume = 5;
        for (slot, committee) in inner.ptc_window.iter_mut().enumerate() {
            for (seat, member) in committee.iter_mut().enumerate() {
                *member = ((slot + seat) % count) as u64;
            }
        }
        inner
    }

    /// Withdrawal credentials with `prefix` and an address of `byte`s.
    fn address_credentials(prefix: u8, byte: u8) -> Bytes32 {
        let mut credentials = Bytes32::ZERO;
        credentials.0[0] = prefix;
        credentials.0[12..].fill(byte);
        credentials
    }

    /// The upgrade gives each validator and builder its registered keys, and
    /// keys derived from its BLS key, exited, to each validator whose
    /// registration is missing or written after finality and each builder
    /// whose registration is missing or that is exiting (a builder's needs no
    /// finality); it
    /// settles the payments of builders that lost theirs, refunds the pending
    /// deposits after them, and derives the first attesting
    /// sets, the proposer lookahead and the payload timeliness committees
    /// from the upgraded registry.
    #[test]
    fn the_pq_upgrade_takes_registered_keys_and_exits_the_rest() {
        let config = pq_config();
        let spe = preset::slots_per_epoch();
        let pre = heze_before_the_upgrade(FORK_EPOCH);
        let (pre_fork, pre_window) = (pre.fork, pre.ptc_window.clone());
        let post = upgrade_to_pq(&BeaconState::Heze(pre.clone()), &config).unwrap();
        let BeaconState::Pq(inner) = &post else {
            panic!("a PQ state")
        };
        // One fork, `{heze, IZAR_FORK_VERSION}`: `PQ_FORK_VERSION` is on no
        // state.
        assert_eq!(inner.fork.previous_version, pre_fork.current_version);
        assert_eq!(inner.fork.previous_version, HEZE_VERSION);
        assert_eq!(inner.fork.current_version, IZAR_VERSION);
        assert_ne!(inner.fork.current_version, config.pq_fork_version.0);
        assert_eq!(inner.fork.epoch, FORK_EPOCH);

        let delay = config.unregistered_validator_withdrawability_delay.0;
        for (index, validator) in inner.validators.iter().enumerate() {
            let before = pre.validators.get(index).unwrap();
            let registered = ![1, 2, 3, 5].contains(&index);
            if registered {
                assert_eq!(validator.pubkey().0, pq_data(index)[..40], "{index}");
                assert_eq!(validator.vrf_root().0, pq_data(index)[40..], "{index}");
                assert_eq!(validator.record().exit_epoch, before.exit_epoch);
            } else {
                assert_eq!(
                    validator.pubkey(),
                    pq_helpers::compute_legacy_xmss_pubkey(&before.pubkey),
                    "{index}"
                );
                assert_eq!(validator.vrf_root(), VrfRoot::default(), "{index}");
                // The slashed one keeps both epochs.
                let (exit, withdrawable) = if index == 5 {
                    (500, 1_000)
                } else {
                    (FORK_EPOCH, FORK_EPOCH + delay)
                };
                assert_eq!(validator.record().exit_epoch, exit, "{index}");
                assert_eq!(
                    validator.record().withdrawable_epoch,
                    withdrawable,
                    "{index}"
                );
            }
            assert_eq!(validator.record().slashed, before.slashed);
        }

        let builders = inner.builders.records();
        assert_eq!(builders[0].pubkey.0, [0xe0; 40]);
        assert_eq!(builders[0].withdrawable_epoch, constants::FAR_FUTURE_EPOCH);
        assert_eq!(builders[2].pubkey.0, [0xe2; 40], "unfinalized");
        assert_eq!(builders[2].withdrawable_epoch, constants::FAR_FUTURE_EPOCH);
        for (index, byte) in [(1usize, 0x81u8), (3, 0x83)] {
            assert_eq!(
                builders[index].pubkey,
                pq_helpers::compute_legacy_xmss_pubkey(&BlsPubkey([byte; 48]))
            );
            assert_eq!(builders[index].withdrawable_epoch, FORK_EPOCH);
        }
        // The registered builder's payment stays; the others' are cleared, one
        // paid out as a withdrawal for having reached the quorum.
        assert_eq!(inner.builder_pending_payments[0].withdrawal.amount, 3);
        assert_eq!(inner.builder_pending_payments[1], Default::default());
        assert_eq!(inner.builder_pending_payments[2], Default::default());
        let refund = |address: ExecutionAddress, amount| {
            (constants::BUILDER_INDEX_DEPOSIT_REFUND, address, amount)
        };
        let paid: Vec<(u64, ExecutionAddress, u64)> = inner
            .builder_pending_withdrawals
            .iter()
            .map(|paid| (paid.builder_index, paid.fee_recipient, paid.amount))
            .collect();
        assert_eq!(
            paid,
            [
                (1, ExecutionAddress::ZERO, 3),
                refund(ExecutionAddress::repeat_byte(0x66), 1),
                refund(ExecutionAddress::repeat_byte(0xdd), 2),
                refund(ExecutionAddress::repeat_byte(0xdd), 8),
            ]
        );
        assert_eq!(inner.deposit_balance_to_consume, 0);
        assert!(inner.pending_validator_deposits.is_empty());

        // Epoch 0's attesting set is empty; the upgrade epoch's and the next's
        // share a core of the largest non-exiting candidates, their orbits
        // drawn from the rest. The exited validators are in neither.
        let previous = pq_helpers::get_attesting_set(&post, FORK_EPOCH - 1).unwrap();
        assert!(previous.core.is_empty() && previous.orbit.is_empty());
        let current = pq_helpers::get_attesting_set(&post, FORK_EPOCH)
            .unwrap()
            .clone();
        let next = pq_helpers::get_attesting_set(&post, FORK_EPOCH + 1)
            .unwrap()
            .clone();
        assert_eq!(current.core, next.core);
        assert_eq!(current.core.len() as u64, 2 * spe);
        assert_eq!(current.orbit.len() as u64, spe);
        let exited = [1u64, 2, 3, 5];
        for set in [&current, &next] {
            assert!(
                set.core
                    .iter()
                    .chain(set.orbit.iter())
                    .all(|i| !exited.contains(i))
            );
            assert!(set.orbit.iter().all(|index| !set.core.contains(index)));
        }
        assert_eq!(current.orbit_candidate_count, 4 * spe - 4 - 2 * spe);

        // The previous epoch's committees keep their first `PTC_SIZE_IZAR`
        // members; the next ones are drawn from the upgraded attesting sets.
        let size = preset::ptc_size_izar();
        assert_eq!(inner.ptc_window.len(), preset::ptc_window_length());
        for (index, committee) in inner.ptc_window.iter().enumerate() {
            assert_eq!(committee.len(), size);
            if (index as u64) < spe {
                assert_eq!(committee[..], pre_window[index][..size], "slot {index}");
            } else {
                assert!(committee.iter().all(|member| !exited.contains(member)));
            }
        }
        for proposer in inner.proposer_lookahead.iter() {
            assert!(!exited.contains(proposer));
        }
    }

    // -- Izar's part of the upgrade, case by case ----------------------------

    const ETH: u64 = preset::EFFECTIVE_BALANCE_INCREMENT;

    /// [`heze_before_the_upgrade`]'s state, every validator from 8 on with
    /// compounding credentials whose address is its index repeated, so the
    /// cases below have registered, active, 32 ETH validators to work with.
    fn izar_case() -> heze::BeaconState {
        let mut pre = heze_before_the_upgrade(FORK_EPOCH);
        for index in 8..pre.validators.len() {
            pre.validators
                .get_mut(index)
                .unwrap()
                .withdrawal_credentials =
                credentials(constants::COMPOUNDING_WITHDRAWAL_PREFIX, index);
        }
        pre
    }

    fn credentials(prefix: u8, index: usize) -> Bytes32 {
        let mut credentials = Bytes32::ZERO;
        credentials.0[0] = prefix;
        credentials.0[12..].fill(index as u8);
        credentials
    }

    /// Replaces validator `registration.validator_index`'s registration, as a
    /// later write does, moving it to the end of the list.
    fn register(pre: &mut heze::BeaconState, registration: heze::ValidatorPqRegistration) {
        let kept: Vec<heze::ValidatorPqRegistration> = pre
            .validator_pq_registrations
            .iter()
            .filter(|kept| kept.validator_index != registration.validator_index)
            .cloned()
            .collect();
        pre.validator_pq_registrations = kept.into();
        pre.validator_pq_registrations.push(registration);
    }

    fn with_threshold(index: usize, sweep_threshold: u16) -> heze::ValidatorPqRegistration {
        heze::ValidatorPqRegistration {
            sweep_threshold,
            ..registration(index, 0)
        }
    }

    /// A registered consolidation of `source` into `target`, as heze records
    /// one: zeroed data, no threshold, written at slot 0.
    fn consolidation(source: usize, target: usize) -> heze::ValidatorPqRegistration {
        heze::ValidatorPqRegistration {
            validator_index: source as u64,
            pq_data: [0; heze::PQ_PUBKEY_LENGTH + constants::VRF_ROOT_SIZE],
            target_index: target as u64,
            sweep_threshold: 0,
            slot: 0,
        }
    }

    fn pending_consolidations(pre: &mut heze::BeaconState, queue: &[(u64, u64)]) {
        pre.pending_consolidations = queue
            .iter()
            .map(
                |&(source_index, target_index)| electra::PendingConsolidation {
                    source_index,
                    target_index,
                },
            )
            .collect::<Vec<_>>()
            .into();
    }

    fn partial_withdrawal(index: usize, amount: u64) -> electra::PendingPartialWithdrawal {
        electra::PendingPartialWithdrawal {
            validator_index: index as u64,
            amount,
            withdrawable_epoch: FORK_EPOCH + 1,
        }
    }

    /// Whether validator `index` holds its registered keys after the upgrade.
    fn assert_registered(post: &pq::BeaconState, index: usize) {
        let validator = post.validators.get(index).unwrap();
        assert_eq!(validator.pubkey().0, pq_data(index)[..40], "{index}");
        assert_eq!(validator.vrf_root().0, pq_data(index)[40..], "{index}");
    }

    fn unregister(pre: &mut heze::BeaconState, index: usize) {
        let kept: Vec<heze::ValidatorPqRegistration> = pre
            .validator_pq_registrations
            .iter()
            .filter(|kept| kept.validator_index != index as u64)
            .cloned()
            .collect();
        pre.validator_pq_registrations = kept.into();
    }

    fn set_balance(pre: &mut heze::BeaconState, index: usize, balance: u64) {
        *pre.balances.get_mut(index).unwrap() = balance;
        let validator = pre.validators.get_mut(index).unwrap();
        validator.effective_balance = balance.min(
            crate::beacon::helpers::electra::get_max_effective_balance(validator),
        );
    }

    fn upgraded(pre: &heze::BeaconState) -> pq::BeaconState {
        match upgrade_to_pq(&BeaconState::Heze(pre.clone()), &pq_config()).unwrap() {
            BeaconState::Pq(post) => post,
            _ => panic!("a PQ state"),
        }
    }

    /// Whether validator `index` left the upgrade unregistered: keys derived
    /// from its BLS key, and exited at the upgrade epoch.
    fn assert_exited_unregistered(pre: &heze::BeaconState, post: &pq::BeaconState, index: usize) {
        let validator = post.validators.get(index).unwrap();
        let bls = pre.validators.get(index).unwrap().pubkey;
        assert_eq!(
            validator.pubkey(),
            pq_helpers::compute_legacy_xmss_pubkey(&bls),
            "{index}"
        );
        assert_eq!(validator.record().exit_epoch, FORK_EPOCH, "{index}");
    }

    /// A validator's version follows its heze credentials, or is
    /// `PQ_VALIDATOR_VERSION` once it takes a registered key (consensus-specs
    /// #6141).
    #[test]
    fn versions_follow_the_credentials_and_the_registration() {
        let mut pre = izar_case();
        for (index, prefix) in [(8, 0), (9, 1), (10, 2), (11, 0), (12, 1), (13, 2)] {
            pre.validators
                .get_mut(index)
                .unwrap()
                .withdrawal_credentials = credentials(prefix, index);
        }
        let kept: Vec<_> = pre
            .validator_pq_registrations
            .iter()
            .filter(|registration| !(8..14).contains(&registration.validator_index))
            .cloned()
            .collect();
        pre.validator_pq_registrations = kept.into();
        for index in 11..14 {
            register(&mut pre, with_threshold(index, 0));
        }
        let versions: Vec<u8> = upgrade_validators_to_izar(&pre).unwrap()[8..14]
            .iter()
            .map(|validator| validator.version())
            .collect();
        assert_eq!(versions, [0, 1, 2, 3, 3, 3]);
    }

    /// A registration's sweep threshold, in ETH, becomes the validator's
    /// maximum effective balance; zero or one outside
    /// `[MIN_ACTIVATION_BALANCE, MAX_EFFECTIVE_BALANCE_IZAR]` takes the one
    /// its credentials gave it in heze, and none is below its effective
    /// balance. The execution address comes from the credentials, zero for
    /// BLS ones, which keep no withdrawal credentials of any kind.
    #[test]
    fn a_registered_sweep_threshold_becomes_the_maximum_effective_balance() {
        let mut pre = izar_case();
        register(&mut pre, with_threshold(8, 100));
        register(&mut pre, with_threshold(9, 0));
        pre.validators.get_mut(10).unwrap().withdrawal_credentials =
            credentials(constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX, 10);
        register(&mut pre, with_threshold(10, 0));
        register(&mut pre, with_threshold(11, 9_000));
        register(&mut pre, with_threshold(12, 16));
        register(&mut pre, with_threshold(13, 8_192));
        register(&mut pre, with_threshold(14, 32));
        set_balance(&mut pre, 15, 64 * ETH);
        register(&mut pre, with_threshold(15, 40));
        let post = upgraded(&pre);

        let threshold = |index: usize| post.validators.get(index).unwrap().max_effective_balance();
        assert_eq!(threshold(8), 100 * ETH);
        assert_eq!(threshold(9), preset::MAX_EFFECTIVE_BALANCE_ELECTRA);
        assert_eq!(threshold(10), preset::MIN_ACTIVATION_BALANCE);
        assert_eq!(threshold(11), preset::MAX_EFFECTIVE_BALANCE_ELECTRA);
        assert_eq!(threshold(12), preset::MAX_EFFECTIVE_BALANCE_ELECTRA);
        assert_eq!(threshold(13), preset::MAX_EFFECTIVE_BALANCE_IZAR);
        assert_eq!(threshold(14), preset::MIN_ACTIVATION_BALANCE);
        assert_eq!(threshold(15), 64 * ETH, "raised to the effective balance");
        // Validator 0 registered with BLS credentials.
        assert_eq!(threshold(0), preset::MIN_ACTIVATION_BALANCE);

        for index in [0, 8, 10] {
            let validator = post.validators.get(index).unwrap();
            assert_eq!(validator.version(), constants::PQ_VALIDATOR_VERSION);
            assert_eq!(
                validator.record().withdrawal_credentials,
                pq::NO_WITHDRAWAL_CREDENTIALS
            );
            let expected = if index == 0 {
                ExecutionAddress::ZERO
            } else {
                ExecutionAddress::repeat_byte(index as u8)
            };
            assert_eq!(validator.execution_address(), expected, "{index}");
        }
        for index in 8..=15 {
            assert_eq!(
                post.validators.get(index).unwrap().pubkey().0,
                pq_data(index)[..40]
            );
        }
    }

    /// A registered consolidation into a validator registered for itself
    /// moves as much of the source's balance as fits below the target's sweep
    /// threshold, fixed before any consolidation, with no churn: all of it
    /// into a compounding target, part of it into one that registered a
    /// lower threshold, and none into a `0x01` target already at its 32 ETH.
    /// The target's effective balance counts what it received at once; the
    /// source's falls to what it has left, and the source, holding no
    /// registration for itself, exits as an unregistered validator does.
    #[test]
    fn a_consolidation_moves_balance_up_to_the_targets_threshold_without_churn() {
        let mut pre = izar_case();
        // Into a target with `0x01` credentials, whose threshold is 32 ETH.
        pre.validators.get_mut(17).unwrap().withdrawal_credentials =
            credentials(constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX, 17);
        register(&mut pre, consolidation(16, 17));
        // Into a compounding one.
        register(&mut pre, consolidation(18, 19));
        // Into one that registered a 40 ETH threshold.
        register(&mut pre, with_threshold(21, 40));
        register(&mut pre, consolidation(20, 21));
        let post = upgraded(&pre);

        let balance = |index: usize| *post.balances.get(index).unwrap();
        let record = |index: usize| post.validators.get(index).unwrap().record().clone();
        let threshold = |index: usize| post.validators.get(index).unwrap().max_effective_balance();
        let delay = pq_config().unregistered_validator_withdrawability_delay.0;
        for (source, target, moved, target_threshold) in [
            (16, 17, 0, preset::MIN_ACTIVATION_BALANCE),
            (18, 19, 32 * ETH, preset::MAX_EFFECTIVE_BALANCE_ELECTRA),
            (20, 21, 8 * ETH, 40 * ETH),
        ] {
            assert_eq!(balance(target), 32 * ETH + moved, "{target}");
            assert_eq!(balance(source), 32 * ETH - moved, "{source}");
            assert_eq!(record(target).effective_balance, 32 * ETH + moved);
            assert_eq!(threshold(target), target_threshold, "{target}");
            assert_eq!(
                post.validators.get(target).unwrap().pubkey().0,
                pq_data(target)[..40]
            );
            assert_eq!(record(target).exit_epoch, constants::FAR_FUTURE_EPOCH);

            assert_exited_unregistered(&pre, &post, source);
            assert_eq!(record(source).effective_balance, 32 * ETH - moved);
            assert_eq!(record(source).withdrawable_epoch, FORK_EPOCH + delay);
        }

        // No churn consumed.
        assert_eq!(
            post.consolidation_balance_to_consume,
            pre.consolidation_balance_to_consume
        );
        assert_eq!(
            post.earliest_consolidation_epoch,
            pre.earliest_consolidation_epoch
        );
        assert_eq!(post.exit_balance_to_consume, pre.exit_balance_to_consume);
        assert_eq!(post.earliest_exit_epoch, pre.earliest_exit_epoch);
    }

    /// Registered consolidations into one target apply in the registration
    /// list's order, whatever slots they were written at, each moving what
    /// still fits below the target's threshold: one source moves all, the next
    /// part of its balance, the last nothing. A source that has not activated,
    /// is slashed, or whose latest write is not finalized is skipped, though
    /// it would come first; one that activates at the upgrade epoch is not.
    #[test]
    fn registered_consolidations_fill_a_target_in_registration_order() {
        let mut pre = izar_case();
        let finalized_slot = compute_start_slot_at_epoch(FORK_EPOCH);
        set_balance(&mut pre, 20, 8_000 * ETH);
        register(&mut pre, with_threshold(20, 8_192));
        set_balance(&mut pre, 21, 100 * ETH);
        set_balance(&mut pre, 22, 100 * ETH);
        set_balance(&mut pre, 23, 93 * ETH);
        let at = |slot: u64, source: usize| heze::ValidatorPqRegistration {
            slot,
            ..consolidation(source, 20)
        };
        pre.validators.get_mut(24).unwrap().activation_epoch = FORK_EPOCH + 1;
        register(&mut pre, at(0, 24));
        pre.validators.get_mut(25).unwrap().slashed = true;
        register(&mut pre, at(0, 25));
        register(&mut pre, at(finalized_slot + 1, 26));
        pre.validators.get_mut(21).unwrap().activation_epoch = FORK_EPOCH;
        register(&mut pre, at(finalized_slot, 21));
        register(&mut pre, at(1, 23));
        register(&mut pre, at(0, 22));
        let post = upgraded(&pre);

        let balance = |index: usize| *post.balances.get(index).unwrap();
        // 8,000 + 100 (21) + 92 of 23's 93 = 8,192 ETH, the threshold.
        assert_eq!(balance(20), 8_192 * ETH);
        assert_eq!(
            [21, 22, 23, 24, 25, 26].map(balance),
            [0, 100 * ETH, ETH, 32 * ETH, 32 * ETH, 32 * ETH]
        );
        let target = post.validators.get(20).unwrap();
        assert_eq!(
            target.record().effective_balance,
            preset::MAX_EFFECTIVE_BALANCE_IZAR
        );
        assert_eq!(
            target.max_effective_balance(),
            preset::MAX_EFFECTIVE_BALANCE_IZAR
        );
        for source in [21, 22, 23, 24, 26] {
            assert_exited_unregistered(&pre, &post, source);
        }
        // The slashed source keeps its epochs.
        let slashed = post.validators.get(25).unwrap();
        assert_eq!(slashed.record().exit_epoch, constants::FAR_FUTURE_EPOCH);
    }

    /// Only a consolidation into a validator registered for itself and not
    /// exiting applies: of `A -> B -> C`, `B -> C` does, and `A` exits with its
    /// balance; one into an unregistered validator, or into one that started
    /// exiting after the consolidation was recorded, does not, although the
    /// latter keeps its registration. Nor does one from a source that started
    /// exiting.
    #[test]
    fn a_registered_consolidation_needs_a_registered_target_and_neither_exiting() {
        let mut pre = izar_case();
        register(&mut pre, consolidation(26, 25));
        register(&mut pre, consolidation(25, 24));
        // Into validator 1, which never registered.
        register(&mut pre, consolidation(27, 1));
        // Into validator 28, which then starts exiting.
        register(&mut pre, consolidation(29, 28));
        // From validator 30, which then starts exiting.
        register(&mut pre, consolidation(30, 23));
        let mut state = BeaconState::Heze(pre);
        for exiting in [28, 30] {
            crate::beacon::helpers::electra::initiate_validator_exit(
                &mut state,
                exiting,
                &pq_config(),
                None,
            )
            .unwrap();
        }
        let BeaconState::Heze(pre) = state else {
            unreachable!("still heze")
        };
        let post = upgraded(&pre);

        let balance = |index: usize| *post.balances.get(index).unwrap();
        assert_eq!(balance(24), 64 * ETH);
        assert_eq!(balance(25), 0);
        for kept in [23, 26, 27, 28, 29, 30] {
            assert_eq!(balance(kept), 32 * ETH, "{kept}");
        }
        for exited in [25, 26, 27, 29, 30] {
            assert_exited_unregistered(&pre, &post, exited);
        }
        for registered in [23, 24, 28] {
            assert_registered(&post, registered);
        }
    }

    /// An exit alone does not change the key the upgrade gives a validator: an
    /// exiting one with a finalized registration takes its registered keys and
    /// threshold, and keeps its exit and withdrawable epochs. One whose latest
    /// write is not finalized is a legacy validator, exiting or not.
    #[test]
    fn an_exiting_validator_keeps_its_finalized_registration() {
        let mut pre = izar_case();
        register(&mut pre, with_threshold(8, 100));
        register(
            &mut pre,
            registration(9, compute_start_slot_at_epoch(FORK_EPOCH) + 1),
        );
        for index in [8, 9] {
            let validator = pre.validators.get_mut(index).unwrap();
            validator.exit_epoch = FORK_EPOCH + 3;
            validator.withdrawable_epoch = FORK_EPOCH + 7;
        }
        let post = upgraded(&pre);

        assert_registered(&post, 8);
        let validator = post.validators.get(8).unwrap();
        assert_eq!(validator.max_effective_balance(), 100 * ETH);
        assert_eq!(validator.record().exit_epoch, FORK_EPOCH + 3);
        assert_eq!(validator.record().withdrawable_epoch, FORK_EPOCH + 7);
        assert_exited_unregistered(&pre, &post, 9);
    }

    /// Pending consolidations apply at the upgrade when their target is
    /// registered for itself and not exiting and their source is not slashed,
    /// though their source is exiting. The queue is cleared whatever became of
    /// each: applied, moving nothing or a part, or refused. A source with a
    /// registration for itself keeps its keys and its own exit.
    #[test]
    fn pending_consolidations_apply_at_the_upgrade_and_none_stays_queued() {
        let mut pre = izar_case();
        for source in [8, 10, 11, 14, 16, 18] {
            let validator = pre.validators.get_mut(source).unwrap();
            validator.exit_epoch = FORK_EPOCH + 1;
            validator.withdrawable_epoch = FORK_EPOCH + 5;
        }
        pre.validators.get_mut(11).unwrap().slashed = true;
        // Validator 15's `0x01` credentials make its threshold 32 ETH.
        pre.validators.get_mut(15).unwrap().withdrawal_credentials =
            credentials(constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX, 15);
        register(&mut pre, with_threshold(17, 40));
        pre.validators.get_mut(19).unwrap().exit_epoch = FORK_EPOCH + 1;
        pending_consolidations(
            &mut pre,
            &[(8, 9), (10, 1), (11, 9), (14, 15), (16, 17), (18, 19)],
        );
        let post = upgraded(&pre);

        let balance = |index: usize| *post.balances.get(index).unwrap() / ETH;
        assert_eq!([8, 9].map(balance), [0, 64], "applied");
        assert_eq!([10, 1].map(balance), [32, 32], "a legacy target");
        assert_eq!(balance(11), 32, "a slashed source");
        assert_eq!([14, 15].map(balance), [32, 32], "a full target");
        assert_eq!([16, 17].map(balance), [24, 40], "in part");
        assert_eq!([18, 19].map(balance), [32, 32], "an exiting target");
        assert!(post.pending_consolidations.is_empty());
        let effective = |index: usize| {
            let validator = post.validators.get(index).unwrap();
            validator.record().effective_balance / ETH
        };
        assert_eq!([8, 9, 16, 17].map(effective), [0, 64, 24, 40]);

        for source in [8, 10, 11, 14, 16, 18] {
            assert_registered(&post, source);
            let record = post.validators.get(source).unwrap().record();
            assert_eq!(record.exit_epoch, FORK_EPOCH + 1, "{source}");
            assert_eq!(record.withdrawable_epoch, FORK_EPOCH + 5, "{source}");
        }
    }

    /// Pending consolidations take a target's capacity before registered ones,
    /// and among themselves in queue order.
    #[test]
    fn pending_consolidations_fill_a_target_before_registered_ones() {
        let mut pre = izar_case();
        register(&mut pre, with_threshold(20, 80));
        register(&mut pre, consolidation(21, 20));
        pending_consolidations(&mut pre, &[(23, 20), (22, 20)]);
        let post = upgraded(&pre);

        let balance = |index: usize| *post.balances.get(index).unwrap() / ETH;
        assert_eq!([20, 21, 22, 23].map(balance), [80, 32, 16, 0]);
    }

    /// A consolidation leaves the source what its pending partial withdrawals
    /// had claimed, each of them summed, and moves nothing once they claim it
    /// all. The upgrade then discards the pending partial withdrawals of
    /// legacy validators and keeps registered ones', in order.
    #[test]
    fn pending_partial_withdrawals_are_excluded_from_consolidations() {
        let mut pre = izar_case();
        register(&mut pre, consolidation(8, 9));
        register(&mut pre, consolidation(10, 9));
        // A registered source, through a pending consolidation.
        pending_consolidations(&mut pre, &[(11, 9)]);
        let kept = [
            partial_withdrawal(12, ETH),
            partial_withdrawal(11, 5 * ETH),
            partial_withdrawal(12, 3 * ETH),
        ];
        pre.pending_partial_withdrawals = vec![
            partial_withdrawal(8, 2 * ETH),
            kept[0].clone(),
            partial_withdrawal(8, 4 * ETH),
            kept[1].clone(),
            partial_withdrawal(10, 40 * ETH),
            partial_withdrawal(1, ETH),
            kept[2].clone(),
        ]
        .into();
        let post = upgraded(&pre);

        let balance = |index: usize| *post.balances.get(index).unwrap() / ETH;
        assert_eq!([8, 10, 11].map(balance), [6, 32, 5]);
        assert_eq!(balance(9), 32 + 26 + 27);
        let withdrawals: Vec<electra::PendingPartialWithdrawal> =
            post.pending_partial_withdrawals.iter().cloned().collect();
        assert_eq!(withdrawals, kept);
    }

    /// When a legacy validator exits and becomes withdrawable, for each state
    /// it can be in before the upgrade.
    #[test]
    fn legacy_validators_exit_at_the_upgrade_after_the_full_delay() {
        const FAR: u64 = constants::FAR_FUTURE_EPOCH;
        let delayed = FORK_EPOCH + pq_config().unregistered_validator_withdrawability_delay.0;
        // (exit, withdrawable, slashed) before, (exit, withdrawable) after.
        let cases = [
            ((FAR, FAR, false), (FORK_EPOCH, delayed), "not exiting"),
            (
                (FORK_EPOCH + 3, FORK_EPOCH + 7, false),
                (FORK_EPOCH, delayed),
                "a later exit is brought forward, a sooner withdrawal delayed",
            ),
            (
                (FORK_EPOCH + 3, delayed + 1, false),
                (FORK_EPOCH, delayed + 1),
                "a later withdrawal is kept",
            ),
            (
                (FORK_EPOCH - 1, FORK_EPOCH + 1, false),
                (FORK_EPOCH - 1, delayed),
                "already exited, not yet withdrawable",
            ),
            (
                (0, FORK_EPOCH, false),
                (0, delayed),
                "withdrawable at the upgrade epoch",
            ),
            (
                (0, FORK_EPOCH - 1, false),
                (0, FORK_EPOCH - 1),
                "already withdrawable",
            ),
            (
                (FORK_EPOCH + 3, FORK_EPOCH + 7, true),
                (FORK_EPOCH + 3, FORK_EPOCH + 7),
                "slashed",
            ),
        ];
        let mut pre = izar_case();
        for (offset, ((exit, withdrawable, slashed), _, _)) in cases.iter().enumerate() {
            unregister(&mut pre, 8 + offset);
            let validator = pre.validators.get_mut(8 + offset).unwrap();
            validator.exit_epoch = *exit;
            validator.withdrawable_epoch = *withdrawable;
            validator.slashed = *slashed;
        }
        let post = upgraded(&pre);
        for (offset, (_, expected, case)) in cases.iter().enumerate() {
            let record = post.validators.get(8 + offset).unwrap().record();
            assert_eq!(
                (record.exit_epoch, record.withdrawable_epoch),
                *expected,
                "{case}"
            );
        }
        // The exits consume no churn.
        assert_eq!(post.exit_balance_to_consume, pre.exit_balance_to_consume);
        assert_eq!(post.earliest_exit_epoch, pre.earliest_exit_epoch);
    }

    /// Effective balances follow the moved balances through the hysteresis
    /// band: a target that gained less than it leaves its effective balance
    /// alone, one that gained more is raised, up to its threshold.
    #[test]
    fn effective_balances_follow_consolidations_through_the_hysteresis_band() {
        let mut pre = izar_case();
        for (source, target, unlocked) in [(8, 9, ETH), (10, 11, 2 * ETH)] {
            register(&mut pre, consolidation(source, target));
            // Everything but `unlocked` is claimed by a partial withdrawal.
            pre.pending_partial_withdrawals
                .push(partial_withdrawal(source, 32 * ETH - unlocked));
        }
        let post = upgraded(&pre);
        let of = |index: usize| {
            (
                *post.balances.get(index).unwrap() / ETH,
                post.validators
                    .get(index)
                    .unwrap()
                    .record()
                    .effective_balance
                    / ETH,
            )
        };
        assert_eq!(of(9), (33, 32), "inside the band");
        assert_eq!(of(11), (34, 34), "past it");
    }

    /// A builder entry inherits the registration made under its BLS key before
    /// it existed, and an unregistered builder's payment is paid out from the
    /// quorum of the state before the upgrade up, although the consolidations
    /// and the exits move the total active balance.
    #[test]
    fn builders_inherit_registrations_and_payments_use_the_quorum_before_the_upgrade() {
        let mut pre = izar_case();
        pre.pending_deposits = Default::default();
        pre.builders.get_mut(2).unwrap().deposit_epoch = FORK_EPOCH - 1;
        pre.builder_pq_registrations.get_mut(1).unwrap().slot = 0;
        // Consolidating balance no effective balance counted raises the total.
        register(&mut pre, consolidation(8, 9));
        *pre.balances.get_mut(8).unwrap() = 1_000 * ETH;
        let quorum = crate::beacon::helpers::gloas::get_builder_payment_quorum_threshold(
            &BeaconState::Heze(pre.clone()),
        )
        .unwrap();
        pre.builder_pending_payments[1].weight = quorum;
        pre.builder_pending_payments[2].weight = quorum - 1;
        // An exiting builder counts as unregistered.
        pre.builder_pending_payments[3] = gloas::BuilderPendingPayment {
            weight: quorum,
            withdrawal: gloas::BuilderPendingWithdrawal {
                amount: 5,
                builder_index: 3,
                ..Default::default()
            },
            proposer_index: 0,
        };
        let post = upgraded(&pre);

        assert_eq!(post.builders.records()[2].pubkey.0, [0xe2; 40]);
        let paid: Vec<(u64, u64)> = post
            .builder_pending_withdrawals
            .iter()
            .map(|withdrawal| (withdrawal.builder_index, withdrawal.amount))
            .collect();
        assert_eq!(paid, [(1, 3), (3, 5)]);
        assert_eq!(post.builder_pending_payments[3], Default::default());
        let after = crate::beacon::helpers::gloas::get_builder_payment_quorum_threshold(
            &BeaconState::Pq(post),
        )
        .unwrap();
        assert_ne!(after, quorum, "the upgrade must move the quorum");
    }

    /// An index out of the registry, in a registration or a queue, fails the
    /// upgrade rather than panicking or being skipped.
    #[test]
    fn an_unknown_validator_index_fails_the_upgrade() {
        let unknown = 10_000;
        let cases: [fn(&mut heze::BeaconState, usize); 5] = [
            |pre, unknown| register(pre, registration(unknown, 0)),
            |pre, unknown| register(pre, consolidation(unknown, 9)),
            |pre, unknown| register(pre, consolidation(8, unknown)),
            |pre, unknown| pending_consolidations(pre, &[(8, unknown as u64)]),
            |pre, unknown| {
                pre.pending_partial_withdrawals = vec![partial_withdrawal(unknown, ETH)].into()
            },
        ];
        for (case, corrupt) in cases.iter().enumerate() {
            let mut pre = izar_case();
            corrupt(&mut pre, unknown);
            assert!(
                matches!(
                    upgrade_to_pq(&BeaconState::Heze(pre), &pq_config()),
                    Err(Error::UnknownValidator(index)) if index == unknown as u64
                ),
                "case {case}"
            );
        }
    }

    /// A heze chain state crosses the PQ fork epoch in `process_slots`, and
    /// runs a whole PQ epoch after it, attesting sets of every epoch held.
    #[test]
    fn process_slots_upgrades_a_heze_state_to_pq_at_the_fork_epoch() {
        let spe = preset::slots_per_epoch();
        let config = pq_config().with_fork_epoch(ForkName::Pq, 2);
        let mut state = BeaconState::Heze(heze_before_the_upgrade(0));
        crate::beacon::stf::process_slots(&mut state, 2 * spe - 1, &config).unwrap();
        assert_eq!(state.fork_name(), ForkName::Heze);
        crate::beacon::stf::process_slots(&mut state, 2 * spe, &config).unwrap();
        assert_eq!(state.fork_name(), ForkName::Pq);
        crate::beacon::stf::process_slots(&mut state, 4 * spe, &config).unwrap();
        assert_eq!(state.fork_name(), ForkName::Pq);
        for epoch in 3..=5 {
            let set = pq_helpers::get_attesting_set(&state, epoch).unwrap();
            assert_eq!(set.core.len() as u64, 2 * spe, "epoch {epoch}");
        }
        assert!(pq_helpers::get_attesting_set(&state, 2).is_err());
    }

    /// The first PQ block on a full heze parent verifies the parent's requests
    /// against its bid, which committed to heze's container, and processes none
    /// of the deposits or registrations among them; a deposit of the
    /// post-quantum contract, which heze has no field for, is refused.
    #[test]
    fn the_first_pq_block_takes_a_full_heze_parents_requests() {
        let config = pq_config();
        let mut requests = heze::ExecutionRequests::default();
        requests
            .validator_pq_registrations
            .push(heze::ValidatorPqRegistrationRequest {
                source_address: ExecutionAddress::repeat_byte(1),
                validator_pubkey: BlsPubkey([0x99; 48]),
                pq_data: pq_data(9),
                sweep_threshold: 0,
            })
            .unwrap();
        requests.deposits.push(electra::DepositRequest {
            pubkey: BlsPubkey([0x98; 48]),
            withdrawal_credentials: Default::default(),
            amount: 32_000_000_000,
            signature: Default::default(),
            index: 0,
        });
        requests.builder_deposits.push(Default::default()).unwrap();
        let requests = requests;
        let mut pre = heze_before_the_upgrade(FORK_EPOCH);
        let block_hash = ExecutionBlockHash::repeat_byte(0x5f);
        pre.latest_execution_payload_bid = gloas::ExecutionPayloadBid {
            block_hash,
            slot: FORK_EPOCH * preset::slots_per_epoch() - 1,
            execution_requests_root: requests.hash_tree_root(),
            ..Default::default()
        };
        let post = upgrade_to_pq(&BeaconState::Heze(pre), &config).unwrap();
        let block = |requests: pq::ExecutionRequests| {
            let mut body = pq::BeaconBlockBody::empty();
            body.signed_execution_payload_bid.message.parent_block_hash = block_hash;
            body.parent_execution_requests = requests;
            pq::BeaconBlock {
                body,
                ..Default::default()
            }
        };
        let caches = crate::beacon::stf::OwnedBlockCaches::default();
        let process = |requests: pq::ExecutionRequests| {
            let mut state = post.clone();
            crate::beacon::stf::pq::process_parent_execution_payload(
                &mut state,
                &block(requests),
                &config,
                caches.caches().active_balances,
                caches.caches().pubkey_indices,
            )
            .map(|()| state)
        };

        let applied = process(requests.clone().into()).unwrap();
        let BeaconState::Pq(inner) = &applied else {
            panic!("a PQ state")
        };
        assert_eq!(inner.latest_block_hash, block_hash, "the parent is full");
        let BeaconState::Pq(before) = &post else {
            unreachable!()
        };
        assert_eq!(inner.validators, before.validators);
        assert_eq!(inner.builders, before.builders);
        assert!(inner.pending_validator_deposits.is_empty());

        assert!(matches!(
            process(pq::ExecutionRequests::default()),
            Err(Error::SpecAssert(
                "process_parent_execution_payload: requests_root == parent_bid.execution_requests_root"
            ))
        ));
        let mut with_deposit = pq::ExecutionRequests::from(requests);
        with_deposit
            .validator_deposits
            .push(Default::default())
            .unwrap();
        assert!(matches!(
            process(with_deposit),
            Err(Error::SpecAssert(
                "process_parent_execution_payload: a pre-Izar parent has no post-quantum deposit"
            ))
        ));
    }
}
