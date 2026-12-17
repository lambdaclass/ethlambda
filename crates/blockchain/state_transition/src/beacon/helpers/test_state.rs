//! A minimal state builder shared by the helper tests.
//!
//! Several helpers can only be exercised against a state with a populated
//! validator registry and correctly sized history vectors, and building one by
//! hand in each test would bury the assertion under setup. Test-only: compiled
//! for this crate's tests, and for other crates' tests through the `test-utils`
//! feature (the Beacon API's endpoints need a real registry too); nothing in the
//! crate's public surface depends on it.
//!
//! [`with_validators`] builds a phase0 state; [`with_validators_at`]
//! generalises it to every other fork. Each fork used to grow its own
//! near-duplicate of the same struct literal, one per test module that first
//! needed a state in that fork's shape: `crate::beacon::helpers::altair`,
//! `crate::beacon::stf::bellatrix`, `crate::beacon::stf::capella` and
//! `crate::beacon::stf::epoch::capella` (identical to each other),
//! `crate::beacon::stf::epoch::registry`, `crate::beacon::helpers::electra` (which grew two,
//! electra's and a fulu one) and `crate::beacon::stf::epoch::electra` (identical to
//! `helpers::electra`'s electra one), and `crate::beacon::stf::fulu`,
//! `crate::beacon::helpers::fulu`, and `crate::beacon::stf::epoch::fulu` (the latter two
//! identical to each other). This module is now the one place that shape is
//! built; a caller whose test needs something beyond the default (a
//! caller-supplied execution payload header, real BLS pubkeys, a state
//! positioned many epochs past genesis) builds the default here and then
//! applies its own small, documented override, the same way it would change
//! any other already-built state's field.

use crate::beacon::constants;
use crate::beacon::containers::shared::{
    Balances, EpochParticipation, InactivityScores, Validator,
};
use crate::beacon::containers::{
    BeaconState, BlockRoots, RandaoMixes, Slashings, altair, bellatrix, capella, deneb, electra,
    fulu, gloas, heze, phase0, pq,
};
use crate::beacon::fork::ForkName;
use crate::beacon::preset;
use crate::beacon::primitives::{
    BlsPubkey, BlsSignature, Bytes32, ExecutionAddress, ExecutionBlockHash, Gwei, Root, Uint256,
};
use crate::beacon::{lean_fork_unreachable, lean_state_unreachable};

/// A deterministic but genuinely valid BLS public key for validator `index`.
///
/// A zero pubkey is not a curve point, so anything that aggregates or validates
/// keys rejects it. That makes the all-default validator unusable for the sync
/// committee, which aggregates its members' keys, and it would silently limit
/// every later fork's tests in the same way. Deriving a real key from the index
/// keeps the state reproducible while letting the BLS paths run.
fn pubkey_for(index: usize) -> BlsPubkey {
    BlsPubkey(secret_key_for(index).sk_to_pk().to_bytes())
}

/// Validator `index`'s signature over `message`, under the key every state this
/// module builds registers for it, so a test can produce signatures those
/// states verify.
pub fn sign_for(index: usize, message: Root) -> BlsSignature {
    let signature = secret_key_for(index).sign(message.as_slice(), crate::beacon::bls::DST, &[]);
    BlsSignature(signature.to_bytes())
}

/// The secret key behind [`pubkey_for`]`(index)`, for a test that needs a
/// validator's signature to verify.
pub fn secret_key_for(index: usize) -> blst::min_pk::SecretKey {
    let mut ikm = [0u8; 32];
    ikm[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
    blst::min_pk::SecretKey::key_gen(&ikm, &[])
        .expect("32 bytes of input material is enough for key generation")
}

/// A phase0 state with `count` fully active, full-balance validators, positioned
/// one epoch in so that the previous epoch exists and the block root window has
/// entries behind it.
pub fn with_validators(count: usize) -> BeaconState {
    let validators: Vec<Validator> = (0..count)
        .map(|index| Validator {
            pubkey: pubkey_for(index),
            effective_balance: preset::MAX_EFFECTIVE_BALANCE,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: constants::FAR_FUTURE_EPOCH,
            withdrawable_epoch: constants::FAR_FUTURE_EPOCH,
            ..Default::default()
        })
        .collect();

    BeaconState::Phase0(phase0::BeaconState {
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
        previous_epoch_attestations: Default::default(),
        current_epoch_attestations: Default::default(),
        justification_bits: Default::default(),
        previous_justified_checkpoint: Default::default(),
        current_justified_checkpoint: Default::default(),
        finalized_checkpoint: Default::default(),
    })
}

/// The [`with_validators`] counterpart for every fork phase0 through fulu.
///
/// Builds `count` fully active, full-balance validators, positioned one epoch
/// in exactly like [`with_validators`], with every field a later fork adds
/// (participation flags, inactivity scores, sync committees, an execution
/// payload header, the withdrawal cursor and historical summaries, the
/// electra pending queues, fulu's proposer lookahead) left at its own
/// all-default placeholder. A test that needs one of those fields to hold
/// something other than the placeholder builds this and overrides it
/// afterward; see `crate::beacon::stf::electra::tests::electra_state_with_validators`
/// for an example that overrides several at once.
pub fn with_validators_at(fork: ForkName, count: usize) -> BeaconState {
    match fork {
        ForkName::Phase0 => with_validators(count),
        ForkName::Altair => BeaconState::Altair(altair_state(count)),
        ForkName::Bellatrix => BeaconState::Bellatrix(bellatrix_state(count)),
        ForkName::Capella => BeaconState::Capella(capella_state(count)),
        ForkName::Deneb => BeaconState::Deneb(deneb_state(count)),
        ForkName::Electra => BeaconState::Electra(electra_state(count)),
        ForkName::Fulu => BeaconState::Fulu(fulu_state(count)),
        ForkName::Gloas => BeaconState::Gloas(gloas_state(count)),
        ForkName::Heze => BeaconState::Heze(heze_state(count)),
        ForkName::Pq => BeaconState::Pq(pq_state(count)),
        // A test asking for a lean state from a beacon builder, which no fixture
        // fork name can produce; the `fork:` form, since the argument is the
        // whole input.
        ForkName::Lean => lean_fork_unreachable("with_validators_at"),
    }
}

/// Replaces `state`'s whole balance list, which may leave it shorter or longer
/// than the registry.
///
/// `BeaconState` only reaches balances one element at a time, since gloas's
/// list is a different type from every earlier fork's; a test that needs a
/// mismatched length (to exercise a step's missing-entry error) sets the
/// fork's own field through this instead.
pub fn replace_balances(state: &mut BeaconState, balances: Vec<Gwei>) {
    let bounded = |balances: Vec<Gwei>| -> Balances {
        balances
            .try_into()
            .expect("a test's balance list is far below VALIDATOR_REGISTRY_LIMIT")
    };
    match state {
        BeaconState::Phase0(state) => state.balances = bounded(balances),
        BeaconState::Altair(state) => state.balances = bounded(balances),
        BeaconState::Bellatrix(state) => state.balances = bounded(balances),
        BeaconState::Capella(state) => state.balances = bounded(balances),
        BeaconState::Deneb(state) => state.balances = bounded(balances),
        BeaconState::Electra(state) => state.balances = bounded(balances),
        BeaconState::Fulu(state) => state.balances = bounded(balances),
        BeaconState::Gloas(state) => state.balances = balances.into(),
        BeaconState::Heze(state) => state.balances = balances.into(),
        BeaconState::Pq(state) => state.balances = balances.into(),
        BeaconState::Lean(_) => lean_state_unreachable("replace_balances"),
    }
}

/// [`with_validators_at`], with every validator's public key replaced by the
/// real one [`sign_for`] signs under.
///
/// Every fork but phase0 leaves the keys at the all-zero default, which is
/// cheaper to build and all most tests need; a test that looks validators up
/// by key, or verifies their signatures, needs them distinct and real.
pub fn with_signing_validators_at(fork: ForkName, count: usize) -> BeaconState {
    // A PQ key is an XMSS key, which a BLS key cannot stand in for.
    if fork == ForkName::Pq {
        return with_validators_at(fork, count);
    }
    let mut state = with_validators_at(fork, count);
    for index in 0..count {
        state
            .validator_mut(index as u64)
            .expect("index is within the registry just built")
            .pubkey = pubkey_for(index);
    }
    state
}

// -- Pieces shared by every fork's state literal below -----------------------
//
// None of these are fork-specific on their own; what varies fork to fork is
// which of them a given `BeaconState` variant has a field for, which is why
// `with_validators_at`'s match arms below still need one struct literal per
// fork rather than a single generic constructor.

/// `count` validators, each with `effective_balance` and otherwise eligible,
/// active since genesis, and never exiting.
fn full_validators(
    count: usize,
    effective_balance: Gwei,
) -> crate::beacon::containers::shared::Validators {
    let validators: Vec<Validator> = (0..count)
        .map(|_| Validator {
            effective_balance,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: constants::FAR_FUTURE_EPOCH,
            withdrawable_epoch: constants::FAR_FUTURE_EPOCH,
            ..Default::default()
        })
        .collect();
    validators
        .try_into()
        .expect("count is far below VALIDATOR_REGISTRY_LIMIT")
}

/// `count` balances, each matching [`full_validators`]'s `effective_balance`.
fn full_balances(count: usize, effective_balance: Gwei) -> Balances {
    vec![effective_balance; count]
        .try_into()
        .expect("count is far below VALIDATOR_REGISTRY_LIMIT")
}

/// An all-zero `block_roots`/`state_roots` vector: both fields share this
/// exact type, so one builder serves either.
fn zero_root_vector() -> BlockRoots {
    vec![Root::ZERO; preset::slots_per_historical_root()]
        .try_into()
        .expect("the vector is built at its exact length")
}

fn zero_randao_mixes() -> RandaoMixes {
    vec![Bytes32::ZERO; preset::epochs_per_historical_vector()]
        .try_into()
        .expect("the vector is built at its exact length")
}

fn zero_slashings() -> Slashings {
    vec![0; preset::epochs_per_slashings_vector()]
        .try_into()
        .expect("the vector is built at its exact length")
}

/// An all-zero `previous_epoch_participation`/`current_epoch_participation`
/// vector, one entry per validator.
fn zero_participation(count: usize) -> EpochParticipation {
    vec![0; count]
        .try_into()
        .expect("count is far below VALIDATOR_REGISTRY_LIMIT")
}

fn zero_inactivity_scores(count: usize) -> InactivityScores {
    vec![0; count]
        .try_into()
        .expect("count is far below VALIDATOR_REGISTRY_LIMIT")
}

/// A sync committee with every seat at its all-default (invalid-as-a-curve-
/// point) pubkey. Good enough for tests that only need the field populated at
/// the right length, not for anything that aggregates or verifies against it.
fn empty_sync_committee() -> altair::SyncCommittee {
    altair::SyncCommittee {
        pubkeys: vec![BlsPubkey::default(); preset::sync_committee_size()]
            .try_into()
            .expect("built at exactly SYNC_COMMITTEE_SIZE"),
        aggregate_pubkey: BlsPubkey::default(),
    }
}

/// An all-default execution payload header in bellatrix's shape (no
/// `withdrawals_root`, no blob fields), standing in for the genesis payload.
fn empty_bellatrix_execution_payload_header() -> bellatrix::ExecutionPayloadHeader {
    bellatrix::ExecutionPayloadHeader {
        parent_hash: ExecutionBlockHash::ZERO,
        fee_recipient: ExecutionAddress::ZERO,
        state_root: Bytes32::ZERO,
        receipts_root: Bytes32::ZERO,
        logs_bloom: vec![0u8; preset::BYTES_PER_LOGS_BLOOM]
            .try_into()
            .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
        prev_randao: Bytes32::ZERO,
        block_number: 0,
        gas_limit: 0,
        gas_used: 0,
        timestamp: 0,
        extra_data: Default::default(),
        base_fee_per_gas: Uint256::ZERO,
        block_hash: ExecutionBlockHash::ZERO,
        transactions_root: Root::ZERO,
    }
}

/// The capella-shaped counterpart of
/// [`empty_bellatrix_execution_payload_header`]: adds `withdrawals_root`.
fn empty_capella_execution_payload_header() -> capella::ExecutionPayloadHeader {
    capella::ExecutionPayloadHeader {
        parent_hash: ExecutionBlockHash::ZERO,
        fee_recipient: ExecutionAddress::ZERO,
        state_root: Bytes32::ZERO,
        receipts_root: Bytes32::ZERO,
        logs_bloom: vec![0u8; preset::BYTES_PER_LOGS_BLOOM]
            .try_into()
            .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
        prev_randao: Bytes32::ZERO,
        block_number: 0,
        gas_limit: 0,
        gas_used: 0,
        timestamp: 0,
        extra_data: Default::default(),
        base_fee_per_gas: Uint256::ZERO,
        block_hash: ExecutionBlockHash::ZERO,
        transactions_root: Root::ZERO,
        withdrawals_root: Root::ZERO,
    }
}

/// The deneb-shaped counterpart of [`empty_capella_execution_payload_header`]:
/// adds the blob fields. Electra and fulu keep this same shape unchanged (see
/// `crate::beacon::containers` module docs), so this builds their header too.
fn empty_deneb_execution_payload_header() -> deneb::ExecutionPayloadHeader {
    deneb::ExecutionPayloadHeader {
        parent_hash: ExecutionBlockHash::ZERO,
        fee_recipient: ExecutionAddress::ZERO,
        state_root: Bytes32::ZERO,
        receipts_root: Bytes32::ZERO,
        logs_bloom: vec![0u8; preset::BYTES_PER_LOGS_BLOOM]
            .try_into()
            .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
        prev_randao: Bytes32::ZERO,
        block_number: 0,
        gas_limit: 0,
        gas_used: 0,
        timestamp: 0,
        extra_data: Default::default(),
        base_fee_per_gas: Uint256::ZERO,
        block_hash: ExecutionBlockHash::ZERO,
        transactions_root: Root::ZERO,
        withdrawals_root: Root::ZERO,
        blob_gas_used: 0,
        excess_blob_gas: 0,
    }
}

// -- One struct literal per fork ---------------------------------------------

fn altair_state(count: usize) -> altair::BeaconState {
    altair::BeaconState {
        genesis_time: 0,
        genesis_validators_root: Root::ZERO,
        slot: preset::slots_per_epoch(),
        fork: Default::default(),
        latest_block_header: Default::default(),
        block_roots: zero_root_vector(),
        state_roots: zero_root_vector(),
        historical_roots: Default::default(),
        eth1_data: Default::default(),
        eth1_data_votes: Default::default(),
        eth1_deposit_index: 0,
        validators: full_validators(count, preset::MAX_EFFECTIVE_BALANCE),
        balances: full_balances(count, preset::MAX_EFFECTIVE_BALANCE),
        randao_mixes: zero_randao_mixes(),
        slashings: zero_slashings(),
        previous_epoch_participation: zero_participation(count),
        current_epoch_participation: zero_participation(count),
        justification_bits: Default::default(),
        previous_justified_checkpoint: Default::default(),
        current_justified_checkpoint: Default::default(),
        finalized_checkpoint: Default::default(),
        inactivity_scores: zero_inactivity_scores(count),
        current_sync_committee: empty_sync_committee(),
        next_sync_committee: empty_sync_committee(),
    }
}

fn bellatrix_state(count: usize) -> bellatrix::BeaconState {
    bellatrix::BeaconState {
        genesis_time: 0,
        genesis_validators_root: Root::ZERO,
        slot: preset::slots_per_epoch(),
        fork: Default::default(),
        latest_block_header: Default::default(),
        block_roots: zero_root_vector(),
        state_roots: zero_root_vector(),
        historical_roots: Default::default(),
        eth1_data: Default::default(),
        eth1_data_votes: Default::default(),
        eth1_deposit_index: 0,
        validators: full_validators(count, preset::MAX_EFFECTIVE_BALANCE),
        balances: full_balances(count, preset::MAX_EFFECTIVE_BALANCE),
        randao_mixes: zero_randao_mixes(),
        slashings: zero_slashings(),
        previous_epoch_participation: zero_participation(count),
        current_epoch_participation: zero_participation(count),
        justification_bits: Default::default(),
        previous_justified_checkpoint: Default::default(),
        current_justified_checkpoint: Default::default(),
        finalized_checkpoint: Default::default(),
        inactivity_scores: zero_inactivity_scores(count),
        current_sync_committee: empty_sync_committee(),
        next_sync_committee: empty_sync_committee(),
        // Thrown away by every real caller, which needs a specific payload
        // (or lack of one) under test and overrides this right after; see
        // `crate::beacon::stf::bellatrix::tests::bellatrix_state_with_validators`.
        latest_execution_payload_header: empty_bellatrix_execution_payload_header(),
    }
}

fn capella_state(count: usize) -> capella::BeaconState {
    capella::BeaconState {
        genesis_time: 0,
        genesis_validators_root: Root::ZERO,
        slot: preset::slots_per_epoch(),
        fork: Default::default(),
        latest_block_header: Default::default(),
        block_roots: zero_root_vector(),
        state_roots: zero_root_vector(),
        historical_roots: Default::default(),
        eth1_data: Default::default(),
        eth1_data_votes: Default::default(),
        eth1_deposit_index: 0,
        validators: full_validators(count, preset::MAX_EFFECTIVE_BALANCE),
        balances: full_balances(count, preset::MAX_EFFECTIVE_BALANCE),
        randao_mixes: zero_randao_mixes(),
        slashings: zero_slashings(),
        previous_epoch_participation: zero_participation(count),
        current_epoch_participation: zero_participation(count),
        justification_bits: Default::default(),
        previous_justified_checkpoint: Default::default(),
        current_justified_checkpoint: Default::default(),
        finalized_checkpoint: Default::default(),
        inactivity_scores: zero_inactivity_scores(count),
        current_sync_committee: empty_sync_committee(),
        next_sync_committee: empty_sync_committee(),
        latest_execution_payload_header: empty_capella_execution_payload_header(),
        next_withdrawal_index: 0,
        next_withdrawal_validator_index: 0,
        historical_summaries: Default::default(),
    }
}

fn deneb_state(count: usize) -> deneb::BeaconState {
    deneb::BeaconState {
        genesis_time: 0,
        genesis_validators_root: Root::ZERO,
        slot: preset::slots_per_epoch(),
        fork: Default::default(),
        latest_block_header: Default::default(),
        block_roots: zero_root_vector(),
        state_roots: zero_root_vector(),
        historical_roots: Default::default(),
        eth1_data: Default::default(),
        eth1_data_votes: Default::default(),
        eth1_deposit_index: 0,
        validators: full_validators(count, preset::MAX_EFFECTIVE_BALANCE),
        balances: full_balances(count, preset::MAX_EFFECTIVE_BALANCE),
        randao_mixes: zero_randao_mixes(),
        slashings: zero_slashings(),
        previous_epoch_participation: zero_participation(count),
        current_epoch_participation: zero_participation(count),
        justification_bits: Default::default(),
        previous_justified_checkpoint: Default::default(),
        current_justified_checkpoint: Default::default(),
        finalized_checkpoint: Default::default(),
        inactivity_scores: zero_inactivity_scores(count),
        current_sync_committee: empty_sync_committee(),
        next_sync_committee: empty_sync_committee(),
        latest_execution_payload_header: empty_deneb_execution_payload_header(),
        next_withdrawal_index: 0,
        next_withdrawal_validator_index: 0,
        historical_summaries: Default::default(),
    }
}

fn electra_state(count: usize) -> electra::BeaconState {
    electra::BeaconState {
        genesis_time: 0,
        genesis_validators_root: Root::ZERO,
        slot: preset::slots_per_epoch(),
        fork: Default::default(),
        latest_block_header: Default::default(),
        block_roots: zero_root_vector(),
        state_roots: zero_root_vector(),
        historical_roots: Default::default(),
        eth1_data: Default::default(),
        eth1_data_votes: Default::default(),
        eth1_deposit_index: 0,
        validators: full_validators(count, preset::MIN_ACTIVATION_BALANCE),
        balances: full_balances(count, preset::MIN_ACTIVATION_BALANCE),
        randao_mixes: zero_randao_mixes(),
        slashings: zero_slashings(),
        previous_epoch_participation: zero_participation(count),
        current_epoch_participation: zero_participation(count),
        justification_bits: Default::default(),
        previous_justified_checkpoint: Default::default(),
        current_justified_checkpoint: Default::default(),
        finalized_checkpoint: Default::default(),
        inactivity_scores: zero_inactivity_scores(count),
        current_sync_committee: empty_sync_committee(),
        next_sync_committee: empty_sync_committee(),
        latest_execution_payload_header: empty_deneb_execution_payload_header(),
        next_withdrawal_index: 0,
        next_withdrawal_validator_index: 0,
        historical_summaries: Default::default(),
        deposit_requests_start_index: constants::UNSET_DEPOSIT_REQUESTS_START_INDEX,
        deposit_balance_to_consume: 0,
        exit_balance_to_consume: 0,
        earliest_exit_epoch: 0,
        consolidation_balance_to_consume: 0,
        earliest_consolidation_epoch: 0,
        pending_deposits: Default::default(),
        pending_partial_withdrawals: Default::default(),
        pending_consolidations: Default::default(),
    }
}

fn fulu_state(count: usize) -> fulu::BeaconState {
    fulu::BeaconState {
        genesis_time: 0,
        genesis_validators_root: Root::ZERO,
        slot: preset::slots_per_epoch(),
        fork: Default::default(),
        latest_block_header: Default::default(),
        block_roots: zero_root_vector(),
        state_roots: zero_root_vector(),
        historical_roots: Default::default(),
        eth1_data: Default::default(),
        eth1_data_votes: Default::default(),
        eth1_deposit_index: 0,
        validators: full_validators(count, preset::MAX_EFFECTIVE_BALANCE),
        balances: full_balances(count, preset::MAX_EFFECTIVE_BALANCE),
        randao_mixes: zero_randao_mixes(),
        slashings: zero_slashings(),
        previous_epoch_participation: zero_participation(count),
        current_epoch_participation: zero_participation(count),
        justification_bits: Default::default(),
        previous_justified_checkpoint: Default::default(),
        current_justified_checkpoint: Default::default(),
        finalized_checkpoint: Default::default(),
        inactivity_scores: zero_inactivity_scores(count),
        current_sync_committee: empty_sync_committee(),
        next_sync_committee: empty_sync_committee(),
        latest_execution_payload_header: empty_deneb_execution_payload_header(),
        next_withdrawal_index: 0,
        next_withdrawal_validator_index: 0,
        historical_summaries: Default::default(),
        deposit_requests_start_index: constants::UNSET_DEPOSIT_REQUESTS_START_INDEX,
        deposit_balance_to_consume: 0,
        exit_balance_to_consume: 0,
        earliest_exit_epoch: 0,
        consolidation_balance_to_consume: 0,
        earliest_consolidation_epoch: 0,
        pending_deposits: Default::default(),
        pending_partial_withdrawals: Default::default(),
        pending_consolidations: Default::default(),
        // Left at zero rather than run through `initialize_proposer_lookahead`:
        // that is a derived value a fulu-specific test can compute for itself
        // and override (see `crate::beacon::helpers::fulu::tests::fulu_state_with_validators`),
        // and this builder has no fulu-specific import to spare for it.
        proposer_lookahead: vec![0; preset::proposer_lookahead_length()]
            .try_into()
            .expect("the vector is built at its exact length"),
    }
}

/// The [`with_validators_at`] counterpart for gloas.
///
/// A separate literal rather than a small patch over [`fulu_state`]: gloas's
/// registry ([`crate::beacon::containers::shared::ProgressiveValidators`]/
/// [`crate::beacon::containers::shared::ProgressiveBalances`]) is tree-backed
/// rather than bounded (EIP-7688, see `containers::gloas`'s module doc), so
/// [`full_validators`]/[`full_balances`]'s `SszList`-typed output does not
/// fit gloas's fields; both convert from a plain `Vec` through `.into()`
/// instead of `full_validators`/`full_balances`'s `.try_into()`. Every field
/// from `builders` onward is new in gloas and has no meaningful default
/// beyond an empty registry and an all-zero window, the same placeholder
/// `crate::beacon::containers::gloas`'s own `zero_state` test helper uses.
fn gloas_state(count: usize) -> gloas::BeaconState {
    let validators: Vec<Validator> = (0..count)
        .map(|_| Validator {
            effective_balance: preset::MAX_EFFECTIVE_BALANCE,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: constants::FAR_FUTURE_EPOCH,
            withdrawable_epoch: constants::FAR_FUTURE_EPOCH,
            ..Default::default()
        })
        .collect();
    let empty_ptc: gloas::PayloadTimelinessCommittee = vec![0u64; preset::ptc_size()]
        .try_into()
        .expect("built at exactly PTC_SIZE");

    gloas::BeaconState {
        genesis_time: 0,
        genesis_validators_root: Root::ZERO,
        slot: preset::slots_per_epoch(),
        fork: Default::default(),
        latest_block_header: Default::default(),
        block_roots: zero_root_vector(),
        state_roots: zero_root_vector(),
        historical_roots: Default::default(),
        eth1_data: Default::default(),
        eth1_data_votes: Default::default(),
        eth1_deposit_index: 0,
        validators: validators.into(),
        balances: vec![preset::MAX_EFFECTIVE_BALANCE; count].into(),
        randao_mixes: zero_randao_mixes(),
        slashings: zero_slashings(),
        previous_epoch_participation: vec![0; count].into(),
        current_epoch_participation: vec![0; count].into(),
        justification_bits: Default::default(),
        previous_justified_checkpoint: Default::default(),
        current_justified_checkpoint: Default::default(),
        finalized_checkpoint: Default::default(),
        inactivity_scores: vec![0; count].into(),
        current_sync_committee: empty_sync_committee(),
        next_sync_committee: empty_sync_committee(),
        latest_block_hash: ExecutionBlockHash::ZERO,
        next_withdrawal_index: 0,
        next_withdrawal_validator_index: 0,
        historical_summaries: Default::default(),
        deposit_requests_start_index: constants::UNSET_DEPOSIT_REQUESTS_START_INDEX,
        deposit_balance_to_consume: 0,
        exit_balance_to_consume: 0,
        earliest_exit_epoch: 0,
        consolidation_balance_to_consume: 0,
        earliest_consolidation_epoch: 0,
        pending_deposits: Default::default(),
        pending_partial_withdrawals: Default::default(),
        pending_consolidations: Default::default(),
        proposer_lookahead: vec![0; preset::proposer_lookahead_length()]
            .try_into()
            .expect("the vector is built at its exact length"),
        builders: Default::default(),
        next_withdrawal_builder_index: 0,
        execution_payload_availability: Default::default(),
        builder_pending_payments: vec![
            gloas::BuilderPendingPayment::default();
            preset::builder_pending_payments_length()
        ]
        .try_into()
        .expect("the vector is built at its exact length"),
        builder_pending_withdrawals: Default::default(),
        latest_execution_payload_bid: Default::default(),
        payload_expected_withdrawals: Default::default(),
        ptc_window: vec![empty_ptc; preset::ptc_window_length()]
            .try_into()
            .expect("the vector is built at its exact length"),
    }
}

/// The [`with_validators_at`] counterpart for heze: [`gloas_state`]'s, without
/// the four fields EIP-8015 removes and with no post-quantum registration
/// (EIP-8483).
///
/// Built by taking the gloas literal apart field by field rather than as a
/// literal of its own, so a field gloas gains has to be placed here before
/// this compiles.
fn heze_state(count: usize) -> heze::BeaconState {
    let gloas::BeaconState {
        genesis_time,
        genesis_validators_root,
        slot,
        fork,
        latest_block_header,
        block_roots,
        state_roots,
        historical_roots,
        eth1_data: _,
        eth1_data_votes: _,
        eth1_deposit_index: _,
        validators,
        balances,
        randao_mixes,
        slashings,
        previous_epoch_participation,
        current_epoch_participation,
        justification_bits,
        previous_justified_checkpoint,
        current_justified_checkpoint,
        finalized_checkpoint,
        inactivity_scores,
        current_sync_committee,
        next_sync_committee,
        latest_block_hash,
        next_withdrawal_index,
        next_withdrawal_validator_index,
        historical_summaries,
        deposit_requests_start_index: _,
        deposit_balance_to_consume,
        exit_balance_to_consume,
        earliest_exit_epoch,
        consolidation_balance_to_consume,
        earliest_consolidation_epoch,
        pending_deposits,
        pending_partial_withdrawals,
        pending_consolidations,
        proposer_lookahead,
        builders,
        next_withdrawal_builder_index,
        execution_payload_availability,
        builder_pending_payments,
        builder_pending_withdrawals,
        latest_execution_payload_bid,
        payload_expected_withdrawals,
        ptc_window,
    } = gloas_state(count);

    heze::BeaconState {
        genesis_time,
        genesis_validators_root,
        slot,
        fork,
        latest_block_header,
        block_roots,
        state_roots,
        historical_roots,
        validators,
        balances,
        randao_mixes,
        slashings,
        previous_epoch_participation,
        current_epoch_participation,
        justification_bits,
        previous_justified_checkpoint,
        current_justified_checkpoint,
        finalized_checkpoint,
        inactivity_scores,
        current_sync_committee,
        next_sync_committee,
        latest_block_hash,
        next_withdrawal_index,
        next_withdrawal_validator_index,
        historical_summaries,
        deposit_balance_to_consume,
        exit_balance_to_consume,
        earliest_exit_epoch,
        consolidation_balance_to_consume,
        earliest_consolidation_epoch,
        pending_deposits,
        pending_partial_withdrawals,
        pending_consolidations,
        proposer_lookahead,
        builders,
        next_withdrawal_builder_index,
        execution_payload_availability,
        builder_pending_payments,
        builder_pending_withdrawals,
        latest_execution_payload_bid,
        payload_expected_withdrawals,
        ptc_window,
        validator_pq_registrations: Default::default(),
        builder_pq_registrations: Default::default(),
    }
}

/// The XMSS key [`with_validators_at`] gives validator `index` of a PQ
/// state: distinct per index, and no key anyone holds the secret of.
pub fn xmss_pubkey_for(index: usize) -> crate::beacon::primitives::XmssPubkey {
    let mut key = [0u8; constants::XMSS_PUBLIC_KEY_SIZE];
    key[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
    key[8] = 0xa5;
    crate::beacon::primitives::XmssPubkey(key)
}

/// The Izar record of heze's `validator` under `pubkey` and `vrf_root`, as
/// the upgrade builds a registered validator's whose sweep threshold was out
/// of range: its execution address from its credentials (zero without
/// execution credentials), and its heze maximum effective balance, raised to
/// its effective balance, as its sweep threshold.
pub fn pq_record_from(
    validator: &crate::beacon::containers::shared::Validator,
    pubkey: crate::beacon::primitives::XmssPubkey,
    vrf_root: crate::beacon::primitives::VrfRoot,
) -> pq::Validator {
    use crate::beacon::helpers::electra::{
        get_max_effective_balance, has_execution_withdrawal_credential,
    };
    let execution_address = if has_execution_withdrawal_credential(validator) {
        crate::beacon::primitives::ExecutionAddress::from_slice(
            &validator.withdrawal_credentials.0[12..],
        )
    } else {
        Default::default()
    };
    pq::Validator::from(pq::ValidatorRecord {
        version: constants::VALIDATOR_RECORD_VERSION,
        pubkey,
        vrf_root,
        execution_address,
        max_effective_balance: get_max_effective_balance(validator)
            .max(validator.effective_balance),
        effective_balance: validator.effective_balance,
        slashed: validator.slashed,
        activation_eligibility_epoch: validator.activation_eligibility_epoch,
        activation_epoch: validator.activation_epoch,
        exit_epoch: validator.exit_epoch,
        withdrawable_epoch: validator.withdrawable_epoch,
    })
}

/// A PQ state with `count` fully active, full-balance validators, built from
/// heze's like every fork's is, positioned one epoch in. Every validator is
/// in the core of the previous, current and next epoch's attesting sets and
/// the orbits are empty, so the attesting set is the whole active set, as a
/// test that is not about the core and the orbit expects; one that is builds
/// its own sets. Keys are [`xmss_pubkey_for`], VRF roots all zero.
fn pq_state(count: usize) -> pq::BeaconState {
    let heze = heze_state(count);
    let validators: Vec<pq::Validator> = heze
        .validators
        .iter()
        .enumerate()
        .map(|(index, validator)| {
            pq_record_from(validator, xmss_pubkey_for(index), Default::default())
        })
        .collect();
    let epoch = heze.slot / preset::slots_per_epoch();
    let everyone: Vec<u64> = (0..count as u64).collect();
    let mut attesting_sets = vec![pq::AttestingSet::default(); preset::ATTESTING_SET_EPOCHS];
    for set_epoch in [epoch.saturating_sub(1), epoch, epoch + 1] {
        attesting_sets[(set_epoch % preset::ATTESTING_SET_EPOCHS as u64) as usize] =
            pq::AttestingSet {
                epoch: set_epoch,
                core: everyone
                    .clone()
                    .try_into()
                    .expect("a test registry is below ATTESTING_SET_LIMIT"),
                orbit: Default::default(),
                orbit_candidate_count: 0,
            };
    }
    let ptc: pq::PayloadTimelinessCommittee = vec![0; preset::ptc_size_izar()]
        .try_into()
        .expect("built at exactly PTC_SIZE_IZAR");
    pq::BeaconState {
        genesis_time: heze.genesis_time,
        genesis_validators_root: heze.genesis_validators_root,
        slot: heze.slot,
        fork: heze.fork,
        latest_block_header: heze.latest_block_header,
        block_roots: heze.block_roots,
        state_roots: heze.state_roots,
        historical_roots: heze.historical_roots,
        validators: validators.into(),
        balances: heze.balances,
        randao_mixes: heze.randao_mixes,
        slashings: heze.slashings,
        previous_epoch_participation: heze.previous_epoch_participation,
        current_epoch_participation: heze.current_epoch_participation,
        justification_bits: heze.justification_bits,
        previous_justified_checkpoint: heze.previous_justified_checkpoint,
        current_justified_checkpoint: heze.current_justified_checkpoint,
        finalized_checkpoint: heze.finalized_checkpoint,
        inactivity_scores: heze.inactivity_scores,
        latest_block_hash: heze.latest_block_hash,
        next_withdrawal_index: heze.next_withdrawal_index,
        next_withdrawal_validator_index: heze.next_withdrawal_validator_index,
        historical_summaries: heze.historical_summaries,
        deposit_balance_to_consume: heze.deposit_balance_to_consume,
        exit_balance_to_consume: heze.exit_balance_to_consume,
        earliest_exit_epoch: heze.earliest_exit_epoch,
        consolidation_balance_to_consume: heze.consolidation_balance_to_consume,
        earliest_consolidation_epoch: heze.earliest_consolidation_epoch,
        pending_deposits: heze.pending_deposits,
        pending_partial_withdrawals: heze.pending_partial_withdrawals,
        pending_consolidations: heze.pending_consolidations,
        proposer_lookahead: heze.proposer_lookahead,
        builders: Default::default(),
        next_withdrawal_builder_index: heze.next_withdrawal_builder_index,
        execution_payload_availability: heze.execution_payload_availability,
        builder_pending_payments: heze.builder_pending_payments,
        builder_pending_withdrawals: heze.builder_pending_withdrawals,
        latest_execution_payload_bid: heze.latest_execution_payload_bid,
        payload_expected_withdrawals: heze.payload_expected_withdrawals,
        ptc_window: vec![ptc; preset::ptc_window_length()]
            .try_into()
            .expect("built at exactly PTC_WINDOW_LENGTH"),
        validator_preregistrations: Default::default(),
        builder_preregistrations: Default::default(),
        attesting_sets: attesting_sets
            .try_into()
            .expect("built at exactly ATTESTING_SET_EPOCHS"),
        core_entry_balance: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::containers::BeaconBlockHeader;

    /// [`BeaconState::ssz_append_capacity`] for every fork. The test lives here
    /// rather than beside that method in `ethlambda-types` because this module
    /// is the one place a state of every fork is built.
    ///
    /// A small registry is the hard case. libssz's container encoder writes
    /// each fixed-size field past the end of the buffer before moving it into
    /// place, so a field needs room beyond the encoding's length unless enough
    /// variable-size data still follows it, and a small state has little. A
    /// fork that adds a fixed-size field larger than any the capacity counts
    /// fails here rather than quietly regrowing a buffer the size of the state.
    #[test]
    fn ssz_append_never_regrows_a_buffer_with_its_capacity_to_spare() {
        // A lean genesis with no validators: its fixed-size fields come before
        // all of its variable-size ones, which hold almost nothing here.
        let lean = BeaconState::Lean(ethlambda_types::state::State::from_genesis(7, vec![]));
        let beacon = ForkName::ALL
            .into_iter()
            .map(|fork| with_validators_at(fork, 3));
        for state in beacon.chain([lean]) {
            let fork = state.fork_name();
            let capacity = state.ssz_append_capacity();

            let encoded = state.to_ssz();
            let decoded = BeaconState::from_ssz(fork, &encoded).expect("the encoding decodes");
            assert_eq!(decoded, state, "{fork}");

            // Given the headroom it advertises, the append must not reallocate:
            // the buffer's address and capacity are the same before and after.
            // That holds whatever `reserve_exact` rounds to, which its docs
            // leave open, so the test does not lean on std's exact capacities.
            // With no prefix this is `to_ssz`'s own path; with one, the
            // storage layer's, where the encoding starts past a fork tag.
            for prefix in [&[][..], &[0xAB][..]] {
                let mut buf = prefix.to_vec();
                buf.reserve_exact(capacity);
                let before = (buf.as_ptr(), buf.capacity());
                state.ssz_append(&mut buf);
                let after = (buf.as_ptr(), buf.capacity());
                let len = prefix.len();
                assert_eq!(
                    after, before,
                    "{fork}: ssz_append regrew after {len} prefix bytes"
                );
                assert_eq!(buf[len..], encoded, "{fork}");
            }
        }
    }

    /// [`BeaconState::to_canonical_ssz`] and [`BeaconState::canonical_json`]
    /// for every fork, here for the reason the test above gives; lean's are in
    /// `ethlambda-types`.
    ///
    /// Inside its block's slot, a state carrying the block's state root in its
    /// header (as `fork_choice::on_block` leaves it) encodes exactly as the
    /// state the specification has there, the same with that root zero, and
    /// decodes to a state whose root is the block's. The header's other fields
    /// are distinct and non-zero, so clearing the wrong bytes shows.
    #[test]
    fn canonical_encodings_clear_a_cached_header_root_at_every_fork() {
        let followed = ForkName::ALL.into_iter().filter(|fork| fork.is_followed());
        for mut canonical in followed.map(|fork| with_validators_at(fork, 3)) {
            let fork = canonical.fork_name();
            let slot = canonical.slot();
            *canonical.latest_block_header_mut() = BeaconBlockHeader {
                slot,
                proposer_index: 7,
                parent_root: Root::repeat_byte(0x11),
                state_root: Root::ZERO,
                body_root: Root::repeat_byte(0x22),
            };
            let state_root = canonical.hash_tree_root();
            let mut cached = canonical.clone();
            cached.latest_block_header_mut().state_root = state_root;
            assert!(cached.has_cached_header_state_root(), "{fork}");

            let ssz = cached.to_canonical_ssz();
            assert_eq!(ssz, canonical.to_ssz(), "{fork}");
            let decoded = BeaconState::from_ssz(fork, &ssz).expect("the encoding decodes");
            assert_eq!(
                decoded.latest_block_header().state_root,
                Root::ZERO,
                "{fork}"
            );
            assert_eq!(decoded.hash_tree_root(), state_root, "{fork}");

            let json = serde_json::to_vec(&cached.canonical_json()).unwrap();
            assert_eq!(json, serde_json::to_vec(&canonical).unwrap(), "{fork}");
        }
    }

    /// Past its block's slot the header's root is the state's own content
    /// (`process_slot` wrote it), so both encodings keep it, at every fork.
    #[test]
    fn canonical_encodings_keep_a_header_root_past_its_slot_at_every_fork() {
        let filled = Root::repeat_byte(0x33);
        let followed = ForkName::ALL.into_iter().filter(|fork| fork.is_followed());
        for mut state in followed.map(|fork| with_validators_at(fork, 3)) {
            let fork = state.fork_name();
            let slot = state.slot();
            let header = state.latest_block_header_mut();
            header.slot = slot - 1;
            header.state_root = filled;
            assert!(!state.has_cached_header_state_root(), "{fork}");

            let ssz = state.to_canonical_ssz();
            assert_eq!(ssz, state.to_ssz(), "{fork}");
            let decoded = BeaconState::from_ssz(fork, &ssz).expect("the encoding decodes");
            assert_eq!(decoded.latest_block_header().state_root, filled, "{fork}");

            let json = serde_json::to_vec(&state.canonical_json()).unwrap();
            assert_eq!(json, serde_json::to_vec(&state).unwrap(), "{fork}");
        }
    }
}
