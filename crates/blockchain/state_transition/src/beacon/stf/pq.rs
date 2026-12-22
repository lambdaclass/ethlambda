//! The PQ fork's block processing (consensus-specs `specs/izar/beacon-chain.md`,
//! "Block processing"), built on heze's.
//!
//! What changes from heze:
//!
//! - **Signatures** (EIP-8530) are leanXMSS, each verified on its own: the
//!   proposer's, a bid's, both headers of a proposer slashing, and every
//!   attester's in an attestation or an attester slashing (EIP-8558: one
//!   signature per attester, no aggregation). Nothing goes through the BLS
//!   batch heze's blocks use.
//! - **RANDAO** is a leanVRF proof against the proposer's VRF root; its
//!   secret (the proof's first value) is what is mixed in.
//! - **Operations**: a block's attestation signatures (its attestations' and
//!   its attester slashings') are bounded before any operation runs
//!   ([`has_valid_signature_counts`]), and its orbit attesters after the
//!   attestations; voluntary exits, BLS-to-execution changes and payload
//!   attestations left the body. Exits come from the execution layer
//!   (EIP-8531) and payload timeliness votes reach fork choice from the wire
//!   only.
//! - **The parent payload's requests** name XMSS keys: a request naming a
//!   BLS key is ignored (deposits, withdrawals, consolidations) or creates an
//!   exited record (builder deposits); preregistrations (EIP-8205) and
//!   voluntary exit requests (EIP-8531) are new, and heze's registration
//!   requests are no longer processed, even from a full parent before the
//!   upgrade, whose bid commits to heze's container.
//!
//! An attester slashing is checked cheapest first: the data, the shape of
//! both indexed attestations and a slashable validator in their intersection
//! before any of its up to `2 * MAX_VALIDATORS_PER_SLOT` signatures.

use std::collections::HashSet;

use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::{BeaconState, electra, gloas, pq};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::hash::hash;
use crate::beacon::helpers::accessors::{
    ActiveBalanceCache, CommitteeCache, CommitteeCacheExt as _, PubkeyIndexCache,
    get_beacon_proposer_index, get_current_epoch, get_previous_epoch, get_randao_mix,
};
use crate::beacon::helpers::altair::{add_flag, has_flag};
use crate::beacon::helpers::electra::get_committee_indices;
use crate::beacon::helpers::gloas::{
    add_builder_to_registry, get_attestation_participation_flag_indices,
    get_pending_balance_to_withdraw_for_builder, gloas_state, gloas_state_ref,
    initiate_builder_exit, is_active_builder, is_attestation_same_slot,
    is_builder_withdrawal_credential,
};
use crate::beacon::helpers::misc::compute_epoch_at_slot;
use crate::beacon::helpers::mutators::{increase_balance, slash_validator};
use crate::beacon::helpers::pq::{
    self as pq_helpers, compute_deposit_pubkey, compute_pre_fork_execution_requests_root,
    get_builder_preregistration, get_indexed_attestation, get_orbit_attestation_signature_count,
    get_validator_preregistration, has_valid_signature_counts, indexed_attestation_shape_is_valid,
    indexed_attestation_signatures_are_valid, is_legacy_pubkey, is_pending_validator,
    is_valid_vrf_proof, pq_state, pq_state_mut, remove_builder_preregistration,
    remove_validator_preregistration, verify_xmss_signed_root, vrf_root_of_signature_field,
};
use crate::beacon::helpers::predicates::{
    is_active_validator, is_slashable_attestation_data, is_slashable_validator,
};
use crate::beacon::preset;
use crate::beacon::primitives::{
    HashTreeRoot as _, ParticipationFlags, Slot, ValidatorIndex, XmssPubkey, XmssSignature,
};
use crate::metrics::{StfPhase, timed};

use super::BlockCaches;
use super::block::{BlockProcessingOptions, RandaoVerification};
use super::gloas::{
    GloasRequests, mark_parent_payload_available, parent_payload_context,
    settle_parent_builder_payment, verify_gloas_execution_request_limits,
};

// ---------------------------------------------------------------------------
// Block processing
// ---------------------------------------------------------------------------

/// `process_block` (modified in PQ): heze's without the sync aggregate
/// (EIP-8390). Every signature it reaches is verified where it is read.
///
/// The proposer's own signature is checked by the caller before this runs
/// ([`verify_block_signature`]), as for every fork.
pub fn process_block(
    state: &mut BeaconState,
    block: &pq::BeaconBlock,
    config: &Config,
    caches: BlockCaches<'_>,
    options: BlockProcessingOptions,
) -> Result<()> {
    let parent_slot = state.latest_block_header().slot;

    timed(StfPhase::ExecutionPayload, || {
        process_parent_execution_payload(
            state,
            block,
            config,
            caches.active_balances,
            caches.pubkey_indices,
        )
    })?;
    timed(StfPhase::BlockHeader, || {
        super::block::process_block_header(
            state,
            block.slot,
            block.proposer_index,
            block.parent_root,
            block.body.hash_tree_root(),
        )
    })?;
    timed(StfPhase::ExecutionPayload, || -> Result<()> {
        super::gloas::process_withdrawals(state)?;
        process_execution_payload_bid(state, &block.body.signed_execution_payload_bid, config)
    })?;
    timed(StfPhase::Randao, || {
        process_randao(state, &block.body.randao_reveal, options.randao)
    })?;
    process_operations(state, &block.body, parent_slot, config, caches, options)
}

/// `verify_block_signature` (modified in PQ): the proposer's leanXMSS
/// signature over the block. An index outside the registry fails.
pub fn verify_block_signature(state: &BeaconState, signed_block: &pq::SignedBeaconBlock) -> bool {
    let Ok(proposer) =
        pq_helpers::validator_xmss_pubkey(state, signed_block.message.proposer_index)
    else {
        return false;
    };
    verify_xmss_signed_root(
        state,
        &proposer,
        signed_block.message.hash_tree_root(),
        constants::DOMAIN_BEACON_PROPOSER,
        None,
        &signed_block.signature,
    )
}

/// `process_randao` (modified in PQ): the reveal is a leanVRF proof that the
/// proposer's tree commits to this slot's secret, and the secret is what is
/// mixed in: `sha256(mix + randao_reveal[0] + DOMAIN_RANDAO)`, written over
/// the epoch's mix rather than XORed into it.
///
/// `verification` skips the proof for block production's scratch run alone,
/// as at every other fork.
pub fn process_randao(
    state: &mut BeaconState,
    randao_reveal: &pq::VrfProof,
    verification: RandaoVerification,
) -> Result<()> {
    let epoch = get_current_epoch(state);
    if verification == RandaoVerification::Verify {
        let proposer_index = get_beacon_proposer_index(state)?;
        verify(
            is_valid_vrf_proof(state, proposer_index, state.slot(), randao_reveal)?,
            "process_randao: is_valid_vrf_proof(state, get_beacon_proposer_index(state), state.slot, body.randao_reveal)",
        )?;
    }
    let secret = randao_reveal
        .first()
        .ok_or(Error::SpecAssert("process_randao: len(randao_reveal) > 0"))?;
    state.randao_mixes_mut()[epoch as usize % preset::epochs_per_historical_vector()] =
        compute_randao_mix(get_randao_mix(state, epoch), secret);
    Ok(())
}

/// `sha256(prev_randao + secret + DOMAIN_RANDAO)`: the mix after a PQ block
/// reveals `secret` on top of `prev_randao`.
pub fn compute_randao_mix(
    prev_randao: crate::beacon::primitives::Bytes32,
    secret: &crate::beacon::primitives::Bytes40,
) -> crate::beacon::primitives::Bytes32 {
    let mut input = Vec::with_capacity(32 + 40 + 4);
    input.extend_from_slice(&prev_randao.0);
    input.extend_from_slice(&secret.0);
    input.extend_from_slice(&constants::DOMAIN_RANDAO);
    hash(&input)
}

// ---------------------------------------------------------------------------
// Parent execution payload
// ---------------------------------------------------------------------------

/// `process_parent_execution_payload` (modified in PQ): a full parent from
/// before the upgrade committed to heze's `ExecutionRequests`, so its requests
/// carry no preregistration or voluntary exit and are checked against heze's
/// root.
pub fn process_parent_execution_payload(
    state: &mut BeaconState,
    block: &pq::BeaconBlock,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    let bid = &block.body.signed_execution_payload_bid.message;
    let (parent_bid, _, _) = parent_payload_context(state)?;
    let requests = &block.body.parent_execution_requests;

    if bid.parent_block_hash != parent_bid.block_hash {
        // Parent was EMPTY: no execution requests expected.
        verify(
            *requests == pq::ExecutionRequests::default(),
            "process_parent_execution_payload: requests == ExecutionRequests.empty()",
        )?;
        return Ok(());
    }

    // [Modified in Izar] Izar's epoch, which is PQ's in this build.
    let izar_fork_epoch = config.izar_fork_epoch.0;
    let requests_root = if compute_epoch_at_slot(parent_bid.slot) < izar_fork_epoch {
        // Parent was FULL before the upgrade: its bid commits to heze's type.
        verify(
            requests.validator_preregistrations.is_empty(),
            "process_parent_execution_payload: len(requests.validator_preregistrations) == 0",
        )?;
        verify(
            requests.builder_preregistrations.is_empty(),
            "process_parent_execution_payload: len(requests.builder_preregistrations) == 0",
        )?;
        verify(
            requests.voluntary_exits.is_empty(),
            "process_parent_execution_payload: len(requests.voluntary_exits) == 0",
        )?;
        verify(
            requests.sweep_thresholds.is_empty(),
            "process_parent_execution_payload: len(requests.sweep_thresholds) == 0",
        )?;
        compute_pre_fork_execution_requests_root(requests)?
    } else {
        requests.hash_tree_root()
    };

    // Parent was FULL: verify the bid commitment and apply the payload.
    verify(
        requests_root == parent_bid.execution_requests_root,
        "process_parent_execution_payload: requests_root == parent_bid.execution_requests_root",
    )?;
    apply_parent_execution_payload(state, requests, config, active_balances, pubkey_indices)
}

/// `apply_parent_execution_payload` (modified in PQ): the builder payment
/// settled first, then gloas's five request lists under PQ's rules, the
/// preregistrations and the voluntary exit requests. Heze's registration
/// requests are not processed.
///
/// Called by [`process_parent_execution_payload`] during block processing,
/// and by a proposer before it computes withdrawals.
pub fn apply_parent_execution_payload(
    state: &mut BeaconState,
    requests: &pq::ExecutionRequests,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    let (parent_bid, parent_slot, parent_epoch) = parent_payload_context(state)?;

    verify_gloas_execution_request_limits(&GloasRequests {
        deposits: &requests.deposits,
        withdrawals: &requests.withdrawals,
        consolidations: &requests.consolidations,
        builder_deposits: &requests.builder_deposits,
        builder_exits: &requests.builder_exits,
    })?;
    verify(
        requests.validator_preregistrations.len() as u64
            <= preset::MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.validator_preregistrations) <= MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD",
    )?;
    verify(
        requests.builder_preregistrations.len() as u64
            <= preset::MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.builder_preregistrations) <= MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD",
    )?;
    verify(
        requests.voluntary_exits.len() as u64 <= preset::MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.voluntary_exits) <= MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD",
    )?;
    verify(
        requests.sweep_thresholds.len() as u64
            <= preset::MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.sweep_thresholds) <= MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD",
    )?;

    // Settled before the requests, so a builder exit request is rejected while
    // the payment is pending.
    settle_parent_builder_payment(state, &parent_bid, parent_slot, parent_epoch)?;

    for request in requests.deposits.iter() {
        process_deposit_request(state, request)?;
    }
    for request in requests.withdrawals.iter() {
        process_withdrawal_request(state, request, config, active_balances, pubkey_indices)?;
    }
    for request in requests.consolidations.iter() {
        process_consolidation_request(state, request, config, active_balances, pubkey_indices)?;
    }
    for request in requests.builder_deposits.iter() {
        process_builder_deposit_request(state, request, config)?;
    }
    for request in requests.builder_exits.iter() {
        process_builder_exit_request(state, request, config)?;
    }
    // [Modified in PQ:EIP8530] Heze's registration requests are no longer
    // processed.
    // [New in PQ:EIP8205]
    for request in requests.validator_preregistrations.iter() {
        process_validator_preregistration_request(state, request)?;
    }
    // [New in PQ:EIP8205]
    for request in requests.builder_preregistrations.iter() {
        process_builder_preregistration_request(state, request)?;
    }
    // [New in PQ:EIP8531]
    for request in requests.voluntary_exits.iter() {
        process_voluntary_exit_request(state, request, config, active_balances)?;
    }
    // [New in Izar:EIP8148]
    for request in requests.sweep_thresholds.iter() {
        process_set_sweep_threshold_request(state, request)?;
    }

    mark_parent_payload_available(state, &parent_bid, parent_slot)
}

/// `get_execution_requests_list` (modified in Izar): heze's seven request
/// types, then the validator and builder preregistrations, the voluntary
/// exits and the sweep-threshold requests, each non-empty list as its type
/// byte followed by its SSZ encoding.
pub fn get_execution_requests_list(requests: &pq::ExecutionRequests) -> Vec<Vec<u8>> {
    use libssz::SszEncode as _;

    let typed: [(u8, bool, Vec<u8>); 11] = [
        (
            constants::DEPOSIT_REQUEST_TYPE,
            requests.deposits.is_empty(),
            requests.deposits.to_ssz(),
        ),
        (
            constants::WITHDRAWAL_REQUEST_TYPE,
            requests.withdrawals.is_empty(),
            requests.withdrawals.to_ssz(),
        ),
        (
            constants::CONSOLIDATION_REQUEST_TYPE,
            requests.consolidations.is_empty(),
            requests.consolidations.to_ssz(),
        ),
        (
            constants::BUILDER_DEPOSIT_REQUEST_TYPE,
            requests.builder_deposits.is_empty(),
            requests.builder_deposits.to_ssz(),
        ),
        (
            constants::BUILDER_EXIT_REQUEST_TYPE,
            requests.builder_exits.is_empty(),
            requests.builder_exits.to_ssz(),
        ),
        (
            constants::VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
            requests.validator_pq_registrations.is_empty(),
            requests.validator_pq_registrations.to_ssz(),
        ),
        (
            constants::BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
            requests.builder_pq_registrations.is_empty(),
            requests.builder_pq_registrations.to_ssz(),
        ),
        // [New in PQ:EIP8205]
        (
            constants::VALIDATOR_PREREGISTRATION_REQUEST_TYPE,
            requests.validator_preregistrations.is_empty(),
            requests.validator_preregistrations.to_ssz(),
        ),
        // [New in PQ:EIP8205]
        (
            constants::BUILDER_PREREGISTRATION_REQUEST_TYPE,
            requests.builder_preregistrations.is_empty(),
            requests.builder_preregistrations.to_ssz(),
        ),
        // [New in PQ:EIP8531]
        (
            constants::VOLUNTARY_EXIT_REQUEST_TYPE,
            requests.voluntary_exits.is_empty(),
            requests.voluntary_exits.to_ssz(),
        ),
        // [New in Izar:EIP8148]
        (
            constants::SWEEP_THRESHOLD_REQUEST_TYPE,
            requests.sweep_thresholds.is_empty(),
            requests.sweep_thresholds.to_ssz(),
        ),
    ];

    typed
        .into_iter()
        .filter(|(_, is_empty, _)| !is_empty)
        .map(|(request_type, _, encoded)| {
            let mut element = Vec::with_capacity(1 + encoded.len());
            element.push(request_type);
            element.extend_from_slice(&encoded);
            element
        })
        .collect()
}

/// `verify_execution_payload_envelope_signature` (modified in PQ): the
/// builder's leanXMSS signature over the envelope, or the proposer's for a
/// self-build.
pub fn verify_execution_payload_envelope_signature(
    state: &BeaconState,
    signed_envelope: &pq::SignedExecutionPayloadEnvelope,
) -> Result<bool> {
    let builder_index = signed_envelope.message.builder_index;
    let pubkey = if builder_index == constants::BUILDER_INDEX_SELF_BUILD {
        pq_helpers::validator_xmss_pubkey(state, state.latest_block_header().proposer_index)?
    } else {
        pq_helpers::builder_xmss_pubkey(state, builder_index)?
    };
    Ok(verify_xmss_signed_root(
        state,
        &pubkey,
        signed_envelope.message.hash_tree_root(),
        constants::DOMAIN_BEACON_BUILDER,
        None,
        &signed_envelope.signature,
    ))
}

// ---------------------------------------------------------------------------
// Execution-layer requests
// ---------------------------------------------------------------------------

/// `process_deposit_request` (modified in PQ): a request naming a BLS key is
/// ignored, its amount not credited. One for a preregistered key must match
/// the preregistration's credentials and VRF root (and consumes it), or is
/// ignored. The request is queued as it came.
pub fn process_deposit_request(
    state: &mut BeaconState,
    request: &electra::DepositRequest,
) -> Result<()> {
    // [New in PQ:EIP8530]
    if is_legacy_pubkey(&request.pubkey) {
        return Ok(());
    }
    // [New in PQ:EIP8530]
    let pubkey = compute_deposit_pubkey(&request.pubkey, &request.withdrawal_credentials);
    let slot = state.slot();
    let inner = pq_state_mut(state, "process_deposit_request")?;
    // [New in PQ:EIP8205]
    if let Some(preregistration) = get_validator_preregistration(inner, &pubkey) {
        if request.withdrawal_credentials != preregistration.withdrawal_credentials {
            return Ok(());
        }
        if vrf_root_of_signature_field(&request.signature.0) != preregistration.vrf_root {
            return Ok(());
        }
        remove_validator_preregistration(inner, &pubkey);
    }
    inner.pending_deposits.push(electra::PendingDeposit {
        pubkey: request.pubkey,
        withdrawal_credentials: request.withdrawal_credentials,
        amount: request.amount,
        signature: request.signature,
        slot,
    })?;
    Ok(())
}

/// `process_withdrawal_request` (modified in PQ): a request naming a BLS key
/// is ignored; otherwise electra's rules, against the validator holding the
/// XMSS key the request names. A non-legacy request key is exactly the
/// registry's 48-byte form of that XMSS key, so the shared lookup finds the
/// same validator the specification's `XMSSPubkey(validator_pubkey[8:])` does.
pub fn process_withdrawal_request(
    state: &mut BeaconState,
    request: &electra::WithdrawalRequest,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    // [New in PQ:EIP8530]
    if is_legacy_pubkey(&request.validator_pubkey) {
        return Ok(());
    }
    super::electra::process_withdrawal_request(
        state,
        request,
        config,
        active_balances,
        pubkey_indices,
    )
}

/// `process_consolidation_request` (modified in PQ): a request naming a BLS
/// key as its source or its target is ignored; otherwise electra's rules
/// (with gloas's churn), against the validators holding the XMSS keys it
/// names, by the same equivalence as [`process_withdrawal_request`]'s.
pub fn process_consolidation_request(
    state: &mut BeaconState,
    request: &electra::ConsolidationRequest,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    // [New in PQ:EIP8530]
    if is_legacy_pubkey(&request.source_pubkey) || is_legacy_pubkey(&request.target_pubkey) {
        return Ok(());
    }
    super::electra::process_consolidation_request(
        state,
        request,
        config,
        active_balances,
        pubkey_indices,
    )
}

/// `process_builder_deposit_request` (modified in PQ): the deposit names the
/// XMSS key a builder is known by (derived from a BLS key for a legacy
/// request). One for a preregistered key must match the preregistration's
/// credentials (and consumes it), or is ignored. A new builder created by a
/// legacy request starts its exit at once.
pub fn process_builder_deposit_request(
    state: &mut BeaconState,
    request: &gloas::BuilderDepositRequest,
    config: &Config,
) -> Result<()> {
    if !is_builder_withdrawal_credential(request.withdrawal_credentials) {
        return Ok(());
    }
    // [New in PQ:EIP8530]
    // [Modified in Izar] Bound to the credentials, like a validator's.
    let pubkey = compute_deposit_pubkey(&request.pubkey, &request.withdrawal_credentials);
    // [New in PQ:EIP8205]
    {
        let inner = pq_state_mut(state, "process_builder_deposit_request")?;
        if let Some(preregistration) = get_builder_preregistration(inner, &pubkey) {
            if request.withdrawal_credentials != preregistration.withdrawal_credentials {
                return Ok(());
            }
            remove_builder_preregistration(inner, &pubkey);
        }
    }

    let existing = builder_index_of(state, &pubkey)?;
    let slot = state.slot();
    let mut family = gloas_state(state, "process_builder_deposit_request")?;
    match existing {
        None => {
            let builder_index = add_builder_to_registry(
                &mut family,
                pubkey.to_request_key(),
                constants::PAYLOAD_BUILDER_VERSION,
                crate::beacon::primitives::ExecutionAddress::from_slice(
                    &request.withdrawal_credentials.0[12..],
                ),
                request.amount,
                slot,
            );
            // [New in PQ:EIP8530]
            if is_legacy_pubkey(&request.pubkey) {
                initiate_builder_exit(&mut family, builder_index, config)?;
            }
        }
        Some(builder_index) => {
            let epoch = compute_epoch_at_slot(slot);
            let len = family.builders.len();
            let builder =
                family
                    .builders
                    .get_mut(builder_index as usize)
                    .ok_or(Error::IndexOutOfBounds {
                        index: builder_index as usize,
                        len,
                    })?;
            // [New in Izar:EIP8530] A legacy deposit tops up only a builder
            // with its own address.
            let address = crate::beacon::primitives::ExecutionAddress::from_slice(
                &request.withdrawal_credentials.0[12..],
            );
            if is_legacy_pubkey(&request.pubkey) && builder.execution_address != address {
                return Ok(());
            }
            if builder.withdrawable_epoch != constants::FAR_FUTURE_EPOCH && builder.balance == 0 {
                builder.withdrawable_epoch = epoch
                    .checked_add(config.min_builder_withdrawability_delay)
                    .ok_or(Error::ArithmeticOverflow(
                        "process_builder_deposit_request: epoch + MIN_BUILDER_WITHDRAWABILITY_DELAY",
                    ))?;
            }
            builder.balance =
                builder
                    .balance
                    .checked_add(request.amount)
                    .ok_or(Error::ArithmeticOverflow(
                        "process_builder_deposit_request: builder.balance + amount",
                    ))?;
        }
    }
    Ok(())
}

/// The index of the builder holding `pubkey`, the first one if several do.
fn builder_index_of(state: &BeaconState, pubkey: &XmssPubkey) -> Result<Option<u64>> {
    let inner = pq_state(state, "builder_index_of")?;
    let form = pubkey.to_request_key();
    Ok(inner
        .builders
        .iter()
        .position(|builder| builder.pubkey == form)
        .map(|index| index as u64))
}

/// The index of the validator holding `pubkey`, the first one if several do.
fn validator_index_of(state: &BeaconState, pubkey: &XmssPubkey) -> Option<ValidatorIndex> {
    let form = pubkey.to_request_key();
    state
        .iter_validators()
        .position(|validator| validator.pubkey == form)
        .map(|index| index as ValidatorIndex)
}

/// `process_builder_exit_request` (modified in Izar): a request naming a BLS
/// key is ignored (consensus-specs #6020); otherwise its key is read as
/// `XMSSPubkey(pubkey[8:])`, and the builder holding it exits if it is
/// active, the request comes from its execution address, and it owes no
/// pending withdrawal.
pub fn process_builder_exit_request(
    state: &mut BeaconState,
    request: &gloas::BuilderExitRequest,
    config: &Config,
) -> Result<()> {
    // [New in Izar:EIP8530]
    if pq_helpers::is_legacy_pubkey(&request.pubkey) {
        return Ok(());
    }
    // [New in Izar:EIP8530]
    let pubkey = XmssPubkey::from_request_tail(&request.pubkey);
    let Some(builder_index) = builder_index_of(state, &pubkey)? else {
        return Ok(());
    };
    let family = gloas_state_ref(state, "process_builder_exit_request")?;
    if !is_active_builder(&family, builder_index)? {
        return Ok(());
    }
    let builder = family
        .builders
        .get(builder_index as usize)
        .ok_or(Error::IndexOutOfBounds {
            index: builder_index as usize,
            len: family.builders.len(),
        })?;
    if builder.execution_address != request.source_address {
        return Ok(());
    }
    if get_pending_balance_to_withdraw_for_builder(&family, builder_index)? != 0 {
        return Ok(());
    }
    initiate_builder_exit(
        &mut gloas_state(state, "process_builder_exit_request")?,
        builder_index,
        config,
    )
}

/// `process_validator_preregistration_request` (new in PQ, EIP-8205):
/// preregisters the request's key with its credentials and VRF root, unless
/// the preregistrations are full, or the key is already preregistered, a
/// validator's, or in a pending deposit.
pub fn process_validator_preregistration_request(
    state: &mut BeaconState,
    request: &pq::ValidatorPreregistrationRequest,
) -> Result<()> {
    let expiry_epoch = get_current_epoch(state)
        .checked_add(preset::preregistration_expiry_epochs())
        .ok_or(Error::ArithmeticOverflow(
            "process_validator_preregistration_request: epoch + PREREGISTRATION_EXPIRY_EPOCHS",
        ))?;
    if validator_index_of(state, &request.pubkey).is_some() {
        return Ok(());
    }
    let inner = pq_state_mut(state, "process_validator_preregistration_request")?;
    if inner.validator_preregistrations.len() as u64 >= preset::preregistrations_limit() {
        return Ok(());
    }
    if get_validator_preregistration(inner, &request.pubkey).is_some() {
        return Ok(());
    }
    if is_pending_validator(inner.pending_deposits.iter(), &request.pubkey) {
        return Ok(());
    }
    inner
        .validator_preregistrations
        .push(pq::ValidatorPreregistration {
            pubkey: request.pubkey,
            withdrawal_credentials: request.withdrawal_credentials,
            vrf_root: request.vrf_root,
            expiry_epoch,
        });
    Ok(())
}

/// `process_builder_preregistration_request` (new in PQ, EIP-8205):
/// preregisters the request's key with its credentials, unless the
/// preregistrations are full or the key is already preregistered or a
/// builder's.
pub fn process_builder_preregistration_request(
    state: &mut BeaconState,
    request: &pq::BuilderPreregistrationRequest,
) -> Result<()> {
    let expiry_epoch = get_current_epoch(state)
        .checked_add(preset::preregistration_expiry_epochs())
        .ok_or(Error::ArithmeticOverflow(
            "process_builder_preregistration_request: epoch + PREREGISTRATION_EXPIRY_EPOCHS",
        ))?;
    if builder_index_of(state, &request.pubkey)?.is_some() {
        return Ok(());
    }
    let inner = pq_state_mut(state, "process_builder_preregistration_request")?;
    if inner.builder_preregistrations.len() as u64 >= preset::preregistrations_limit() {
        return Ok(());
    }
    if get_builder_preregistration(inner, &request.pubkey).is_some() {
        return Ok(());
    }
    inner
        .builder_preregistrations
        .push(pq::BuilderPreregistration {
            pubkey: request.pubkey,
            withdrawal_credentials: request.withdrawal_credentials,
            expiry_epoch,
        });
    Ok(())
}

/// `process_voluntary_exit_request` (new in PQ, EIP-8531): starts the exit of
/// the validator holding the request's key, if it is active, not exiting,
/// past `SHARD_COMMITTEE_PERIOD` and owes no pending withdrawal. The system
/// contract checked the request is signed by the key before emitting it.
pub fn process_voluntary_exit_request(
    state: &mut BeaconState,
    request: &pq::VoluntaryExitRequest,
    config: &Config,
    active_balances: &ActiveBalanceCache,
) -> Result<()> {
    let Some(index) = validator_index_of(state, &request.pubkey) else {
        return Ok(());
    };
    let current_epoch = get_current_epoch(state);
    let validator = state.validator(index)?;
    if !is_active_validator(validator, current_epoch) {
        return Ok(());
    }
    if validator.exit_epoch != constants::FAR_FUTURE_EPOCH {
        return Ok(());
    }
    let eligible_epoch = validator
        .activation_epoch
        .checked_add(config.shard_committee_period)
        .ok_or(Error::ArithmeticOverflow(
            "process_voluntary_exit_request: activation_epoch + SHARD_COMMITTEE_PERIOD",
        ))?;
    if current_epoch < eligible_epoch {
        return Ok(());
    }
    if crate::beacon::helpers::electra::get_pending_balance_to_withdraw(state, index)? != 0 {
        return Ok(());
    }
    crate::beacon::helpers::electra::initiate_validator_exit(
        state,
        index,
        config,
        Some(active_balances),
    )
}

/// `process_set_sweep_threshold_request` (new in Izar, EIP-8148): sets the
/// sweep threshold of the validator holding the request's key, when the
/// request comes from its execution address, it is not exiting, and the new
/// threshold differs from its current one, is a whole number of increments
/// in `[MIN_ACTIVATION_BALANCE, MAX_EFFECTIVE_BALANCE_IZAR]`, and is not
/// below its balance. The system contract checks only the fee.
pub fn process_set_sweep_threshold_request(
    state: &mut BeaconState,
    request: &pq::SetSweepThresholdRequest,
) -> Result<()> {
    let Some(index) = validator_index_of(state, &request.validator_pubkey) else {
        return Ok(());
    };
    let validator = state.pq_validator(index)?;
    if validator.execution_address() != request.source_address {
        return Ok(());
    }
    if validator.record().exit_epoch != constants::FAR_FUTURE_EPOCH {
        return Ok(());
    }
    if validator.max_effective_balance() == request.threshold {
        return Ok(());
    }
    if request.threshold < state.balance(index)? {
        return Ok(());
    }
    if !request
        .threshold
        .is_multiple_of(preset::EFFECTIVE_BALANCE_INCREMENT)
    {
        return Ok(());
    }
    if request.threshold < preset::MIN_ACTIVATION_BALANCE {
        return Ok(());
    }
    if request.threshold > preset::MAX_EFFECTIVE_BALANCE_IZAR {
        return Ok(());
    }
    state
        .pq_validator_mut(index)?
        .set_max_effective_balance(request.threshold);
    Ok(())
}

// ---------------------------------------------------------------------------
// Execution payload bid
// ---------------------------------------------------------------------------

/// `verify_execution_payload_bid_signature` (modified in PQ): the builder's
/// leanXMSS signature over the bid.
pub fn verify_execution_payload_bid_signature(
    state: &BeaconState,
    signed_bid: &pq::SignedExecutionPayloadBid,
) -> Result<bool> {
    let pubkey = pq_helpers::builder_xmss_pubkey(state, signed_bid.message.builder_index)?;
    Ok(verify_xmss_signed_root(
        state,
        &pubkey,
        signed_bid.message.hash_tree_root(),
        constants::DOMAIN_BEACON_BUILDER,
        None,
        &signed_bid.signature,
    ))
}

/// `process_execution_payload_bid` (modified in PQ): gloas's, with a
/// self-build's signature the all-zero `XMSSSignature()` and a builder's a
/// leanXMSS signature, verified at the specification's point.
pub fn process_execution_payload_bid(
    state: &mut BeaconState,
    signed_bid: &pq::SignedExecutionPayloadBid,
    config: &Config,
) -> Result<()> {
    super::gloas::apply_execution_payload_bid(
        state,
        &signed_bid.message,
        super::gloas::BidSignature {
            self_build_signature_is_empty: signed_bid.signature == XmssSignature::default(),
            self_build_check: "process_execution_payload_bid: signed_bid.signature == XMSSSignature()",
        },
        config,
        |state| {
            verify(
                verify_execution_payload_bid_signature(state, signed_bid)?,
                "process_execution_payload_bid: verify_execution_payload_bid_signature(state, signed_bid)",
            )
        },
    )
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// `process_operations` (modified in PQ): the block's signature counts first,
/// then the proposer slashings, the attester slashings and the attestations,
/// then the bound on the attestations' orbit signatures.
pub fn process_operations(
    state: &mut BeaconState,
    body: &pq::BeaconBlockBody,
    parent_slot: Slot,
    config: &Config,
    caches: BlockCaches<'_>,
    options: BlockProcessingOptions,
) -> Result<()> {
    // [New in PQ:EIP8558]
    verify(
        has_valid_signature_counts(body),
        "process_operations: has_valid_signature_counts(body)",
    )?;

    timed(StfPhase::ProposerSlashings, || -> Result<()> {
        for slashing in body.proposer_slashings.iter() {
            process_proposer_slashing(state, slashing, config, caches.active_balances)?;
        }
        Ok(())
    })?;
    timed(StfPhase::AttesterSlashings, || -> Result<()> {
        for slashing in body.attester_slashings.iter() {
            process_attester_slashing(state, slashing, config, caches.active_balances)?;
        }
        Ok(())
    })?;
    timed(StfPhase::Attestations, || -> Result<()> {
        let observer = options.attestation_signatures;
        if let Some(observer) = observer {
            observer.step_started(body.attestations.len());
        }
        for attestation in body.attestations.iter() {
            if let Some(observer) = observer {
                observer.attestation_visited(attestation.signature.len());
            }
            process_attestation_observed(
                state,
                attestation,
                parent_slot,
                caches.committees,
                options.target_delta,
                observer,
            )?;
        }
        Ok(())
    })?;
    // [New in PQ:EIP8558]
    let orbit_signature_count =
        get_orbit_attestation_signature_count(state, body, caches.committees)?;
    verify(
        orbit_signature_count <= preset::max_orbit_attestation_signatures_per_block(),
        "process_operations: orbit_signature_count <= MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK",
    )
}

/// `process_proposer_slashing` (modified in PQ): both headers carry the
/// proposer's leanXMSS signature, each under the domain of its own slot's
/// epoch.
pub fn process_proposer_slashing(
    state: &mut BeaconState,
    proposer_slashing: &pq::ProposerSlashing,
    config: &Config,
    active_balances: &ActiveBalanceCache,
) -> Result<()> {
    let header_1 = &proposer_slashing.signed_header_1.message;
    let header_2 = &proposer_slashing.signed_header_2.message;

    verify(
        header_1.slot == header_2.slot,
        "process_proposer_slashing: header_1.slot == header_2.slot",
    )?;
    verify(
        header_1.proposer_index == header_2.proposer_index,
        "process_proposer_slashing: header_1.proposer_index == header_2.proposer_index",
    )?;
    verify(
        header_1 != header_2,
        "process_proposer_slashing: header_1 != header_2",
    )?;
    let proposer_index = header_1.proposer_index;
    verify(
        is_slashable_validator(state.validator(proposer_index)?, get_current_epoch(state)),
        "process_proposer_slashing: is_slashable_validator(proposer, get_current_epoch(state))",
    )?;
    let pubkey = pq_helpers::validator_xmss_pubkey(state, proposer_index)?;
    for signed_header in [
        &proposer_slashing.signed_header_1,
        &proposer_slashing.signed_header_2,
    ] {
        verify(
            verify_xmss_signed_root(
                state,
                &pubkey,
                signed_header.message.hash_tree_root(),
                constants::DOMAIN_BEACON_PROPOSER,
                Some(compute_epoch_at_slot(signed_header.message.slot)),
                &signed_header.signature,
            ),
            "process_proposer_slashing: xmss_verify(proposer.pubkey, signing_root, signed_header.signature)",
        )?;
    }

    slash_validator(state, proposer_index, None, config, Some(active_balances)).map(drop)
}

/// `process_attester_slashing` at PQ: the specification's rule over PQ's
/// indexed attestations, its checks run cheapest first. The data must be
/// slashable, both indexed attestations well formed, and some validator in
/// their intersection slashable, before any signature is verified; the
/// outcome is the specification's, only a failing slashing costs less.
pub fn process_attester_slashing(
    state: &mut BeaconState,
    attester_slashing: &pq::AttesterSlashing,
    config: &Config,
    active_balances: &ActiveBalanceCache,
) -> Result<()> {
    let attestation_1 = &attester_slashing.attestation_1;
    let attestation_2 = &attester_slashing.attestation_2;

    verify(
        is_slashable_attestation_data(&attestation_1.data, &attestation_2.data),
        "process_attester_slashing: is_slashable_attestation_data(attestation_1.data, attestation_2.data)",
    )?;
    verify(
        indexed_attestation_shape_is_valid(attestation_1),
        "process_attester_slashing: is_valid_indexed_attestation(state, attestation_1)",
    )?;
    verify(
        indexed_attestation_shape_is_valid(attestation_2),
        "process_attester_slashing: is_valid_indexed_attestation(state, attestation_2)",
    )?;
    let current_epoch = get_current_epoch(state);
    let second: HashSet<ValidatorIndex> = attestation_2.attesting_indices.iter().copied().collect();
    let mut slashable = Vec::new();
    for index in attestation_1.attesting_indices.iter() {
        if second.contains(index) && is_slashable_validator(state.validator(*index)?, current_epoch)
        {
            slashable.push(*index);
        }
    }
    verify(
        !slashable.is_empty(),
        "process_attester_slashing: slashed_any",
    )?;
    verify(
        indexed_attestation_signatures_are_valid(state, attestation_1)?,
        "process_attester_slashing: is_valid_indexed_attestation(state, attestation_1)",
    )?;
    verify(
        indexed_attestation_signatures_are_valid(state, attestation_2)?,
        "process_attester_slashing: is_valid_indexed_attestation(state, attestation_2)",
    )?;

    // Slashing one validator cannot make another of the intersection
    // unslashable (its `slashed` flag and epochs are its own), so the list
    // taken above is the one the specification's loop slashes.
    for index in slashable {
        slash_validator(state, index, None, config, Some(active_balances))?;
    }
    Ok(())
}

/// `process_attestation` (modified in PQ): gloas's, with PQ's flag weights,
/// each attester's own signature, and the proposer rewarded by each
/// attester's `get_attester_base_reward` (an orbit attester's scaled as its
/// flag rewards are).
pub fn process_attestation(
    state: &mut BeaconState,
    attestation: &pq::Attestation,
    parent_slot: Slot,
    committees: &CommitteeCache,
    target_delta: Option<&crate::beacon::helpers::target_balances::TargetBalanceDelta>,
) -> Result<()> {
    process_attestation_observed(
        state,
        attestation,
        parent_slot,
        committees,
        target_delta,
        None,
    )
}

/// [`process_attestation`], its attesters' signature checks reported to
/// `observer` when one is given.
pub fn process_attestation_observed(
    state: &mut BeaconState,
    attestation: &pq::Attestation,
    parent_slot: Slot,
    committees: &CommitteeCache,
    target_delta: Option<&crate::beacon::helpers::target_balances::TargetBalanceDelta>,
    observer: Option<&crate::beacon::observation::AttestationSignatureObserver>,
) -> Result<()> {
    let data = attestation.data;
    let current_epoch = get_current_epoch(state);
    let previous_epoch = get_previous_epoch(state);

    verify(
        data.target.epoch == previous_epoch || data.target.epoch == current_epoch,
        "process_attestation: data.target.epoch in (get_previous_epoch(state), get_current_epoch(state))",
    )?;
    verify(
        data.target.epoch == compute_epoch_at_slot(data.slot),
        "process_attestation: data.target.epoch == compute_epoch_at_slot(data.slot)",
    )?;
    let min_slot = data
        .slot
        .checked_add(preset::MIN_ATTESTATION_INCLUSION_DELAY)
        .ok_or(Error::ArithmeticOverflow(
            "process_attestation: data.slot + MIN_ATTESTATION_INCLUSION_DELAY",
        ))?;
    verify(
        min_slot <= state.slot(),
        "process_attestation: data.slot + MIN_ATTESTATION_INCLUSION_DELAY <= state.slot",
    )?;

    verify(data.index < 2, "process_attestation: data.index < 2")?;
    let committee_indices = get_committee_indices(&attestation.committee_bits);
    let epoch_committees = committees.committees(state, data.target.epoch);
    let mut committee_offset = 0usize;
    for committee_index in committee_indices {
        verify(
            committee_index < epoch_committees.committees_per_slot(),
            "process_attestation: committee_index < get_committee_count_per_slot(state, data.target.epoch)",
        )?;
        let committee = epoch_committees.committee(data.slot, committee_index)?;
        let committee_has_an_attester = (0..committee.len()).any(|position| {
            attestation
                .aggregation_bits
                .get(committee_offset + position)
                .unwrap_or(false)
        });
        verify(
            committee_has_an_attester,
            "process_attestation: len(committee_attesters) > 0",
        )?;
        committee_offset += committee.len();
    }
    verify(
        attestation.aggregation_bits.len() == committee_offset,
        "process_attestation: len(attestation.aggregation_bits) == committee_offset",
    )?;

    let inclusion_delay = state.slot() - data.slot;
    let participation_flag_indices =
        get_attestation_participation_flag_indices(state, &data, inclusion_delay, parent_slot)?;

    // Verify signature.
    let indexed_attestation = get_indexed_attestation(state, attestation, committees)?;
    verify(
        pq_helpers::is_valid_indexed_attestation_observed(state, &indexed_attestation, observer)?,
        "process_attestation: is_valid_indexed_attestation(state, get_indexed_attestation(state, attestation))",
    )?;

    let current_epoch_target = data.target.epoch == current_epoch;
    let payment_index = if current_epoch_target {
        preset::slots_per_epoch() + data.slot % preset::slots_per_epoch()
    } else {
        data.slot % preset::slots_per_epoch()
    } as usize;
    let mut payment = {
        let family = gloas_state_ref(state, "process_attestation")?;
        let len = family.builder_pending_payments.len();
        family
            .builder_pending_payments
            .get(payment_index)
            .cloned()
            .ok_or(Error::IndexOutOfBounds {
                index: payment_index,
                len,
            })?
    };
    let is_same_slot = is_attestation_same_slot(state, &data)?;
    // `get_attester_base_reward(state, index, data.target.epoch)` reads the
    // whole active stake through `get_base_reward_per_increment`, which no
    // step of this read phase changes: read once, as is the target epoch's
    // attesting set.
    let per_increment = pq_helpers::get_base_reward_per_increment(state);
    let attesting_set = pq_helpers::get_attesting_set(state, data.target.epoch)?.clone();

    // Read phase: the flags each attester newly earns, the proposer's reward
    // for them, and the builder payment's weight. Nothing here writes.
    let mut proposer_reward_numerator: u128 = 0;
    let mut flag_updates: Vec<(ValidatorIndex, ParticipationFlags)> = Vec::new();
    for index in indexed_attestation.attesting_indices.iter().copied() {
        let current_flags = pq_helpers::participation_flags(state, index, data.target.epoch)?;
        let had_no_participation = current_flags == 0;
        let validator = state.validator(index)?;
        let attester_base_reward = pq_helpers::attester_base_reward_with(
            &attesting_set,
            index,
            validator.effective_balance,
            per_increment,
        )?;
        let mut new_flags: ParticipationFlags = 0;
        for (flag_index, weight) in constants::PARTICIPATION_FLAG_WEIGHTS_IZAR
            .iter()
            .enumerate()
        {
            if participation_flag_indices.contains(&flag_index)
                && !has_flag(current_flags, flag_index)
            {
                new_flags = add_flag(new_flags, flag_index);
                proposer_reward_numerator += attester_base_reward as u128 * *weight as u128;
            }
        }
        if let Some(delta) = target_delta
            && has_flag(new_flags, constants::TIMELY_TARGET_FLAG_INDEX)
        {
            delta.record_new_target(
                current_epoch_target,
                validator.effective_balance,
                validator.slashed,
            );
        }
        let will_set_new_flag = new_flags != 0;
        if will_set_new_flag
            && had_no_participation
            && is_same_slot
            && payment.withdrawal.amount > 0
        {
            payment.weight = payment
                .weight
                .checked_add(validator.effective_balance)
                .ok_or(Error::ArithmeticOverflow(
                    "process_attestation: payment.weight + validator.effective_balance",
                ))?;
        }
        if will_set_new_flag {
            flag_updates.push((index, current_flags | new_flags));
        }
    }

    // Write phase.
    {
        let mut participation = state.epoch_participation_mut(current_epoch_target)?;
        let len = participation.len();
        for (index, flags) in flag_updates {
            if !participation.set(index as usize, flags) {
                return Err(Error::IndexOutOfBounds {
                    index: index as usize,
                    len,
                });
            }
        }
    }

    const NON_PROPOSER_WEIGHT: u64 = constants::WEIGHT_DENOMINATOR - constants::PROPOSER_WEIGHT;
    const PROPOSER_REWARD_DENOMINATOR: u64 =
        NON_PROPOSER_WEIGHT * constants::WEIGHT_DENOMINATOR / constants::PROPOSER_WEIGHT;
    let proposer_reward =
        u64::try_from(proposer_reward_numerator / PROPOSER_REWARD_DENOMINATOR as u128)
            .map_err(|_| Error::ArithmeticOverflow("process_attestation: proposer_reward"))?;
    let proposer_index = get_beacon_proposer_index(state)?;
    increase_balance(state, proposer_index, proposer_reward)?;

    let family = gloas_state(state, "process_attestation")?;
    let len = family.builder_pending_payments.len();
    *family
        .builder_pending_payments
        .get_mut(payment_index)
        .ok_or(Error::IndexOutOfBounds {
            index: payment_index,
            len,
        })? = payment;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::containers::{AttestationData, BeaconBlockHeader, Checkpoint};
    use crate::beacon::fork::ForkName;
    use crate::beacon::helpers::pq::{compute_legacy_vrf_root, get_attesting_set};
    use crate::beacon::helpers::test_state::{with_validators_at, xmss_pubkey_for};
    use crate::beacon::pq_test_chain::{self, Contents, Signers};
    use crate::beacon::primitives::{
        BlsPubkey, BlsSignature, Bytes32, ExecutionAddress, Gwei, Root,
    };
    use crate::beacon::stf::epoch::pq as epoch_pq;

    /// The check an operation failed with.
    fn check<T: core::fmt::Debug>(result: Result<T>) -> &'static str {
        match result {
            Err(Error::SpecAssert(check)) => check,
            other => panic!("expected a failed check, got {other:?}"),
        }
    }

    fn attestation_with_bits(bits: usize) -> pq::Attestation {
        let mut aggregation_bits = gloas::AggregationBits::with_length(bits);
        for bit in 0..bits {
            aggregation_bits.set(bit, true).unwrap();
        }
        pq::Attestation {
            aggregation_bits,
            data: AttestationData::default(),
            signature: Default::default(),
            committee_bits: Default::default(),
        }
    }

    fn slashing_with_signatures(signatures: usize) -> pq::AttesterSlashing {
        let half = |count: usize| pq::IndexedAttestation {
            attesting_indices: (0..count as u64).collect::<Vec<_>>().try_into().unwrap(),
            data: AttestationData::default(),
            signature: Default::default(),
        };
        pq::AttesterSlashing {
            attestation_1: half(signatures / 2),
            attestation_2: half(signatures - signatures / 2),
        }
    }

    /// A block's attestation signatures, its attester slashings' included, and
    /// its attester slashings' alone are bounded before any operation runs: a
    /// body one signature over either bound fails on that check; one at the
    /// bound passes it and fails on the operation itself.
    #[test]
    fn the_signature_counts_bound_a_body_before_any_operation() {
        let total = preset::max_attestation_signatures_per_block() as usize;
        let slashing = preset::max_attester_slashing_signatures_per_block() as usize;
        let body = |attestations: Vec<pq::Attestation>, slashings: Vec<pq::AttesterSlashing>| {
            let mut body = pq::BeaconBlockBody::empty();
            body.attestations = attestations.try_into().unwrap();
            body.attester_slashings = slashings.try_into().unwrap();
            body
        };
        const COUNTS: &str = "process_operations: has_valid_signature_counts(body)";
        let process = |body: &pq::BeaconBlockBody| {
            let mut state =
                with_validators_at(ForkName::Pq, 4 * preset::slots_per_epoch() as usize);
            let caches = crate::beacon::stf::OwnedBlockCaches::default();
            check(process_operations(
                &mut state,
                body,
                0,
                &Config::active(),
                caches.caches(),
                BlockProcessingOptions::default(),
            ))
        };

        let at_total = body(
            vec![
                attestation_with_bits(total - slashing),
                attestation_with_bits(slashing - 1),
            ],
            vec![slashing_with_signatures(1)],
        );
        assert!(has_valid_signature_counts(&at_total));
        assert_ne!(process(&at_total), COUNTS);
        let over_total = body(
            vec![
                attestation_with_bits(total - slashing),
                attestation_with_bits(slashing),
            ],
            vec![slashing_with_signatures(1)],
        );
        assert!(!has_valid_signature_counts(&over_total));
        assert_eq!(process(&over_total), COUNTS);

        let at_slashing = body(vec![], vec![slashing_with_signatures(slashing)]);
        assert!(has_valid_signature_counts(&at_slashing));
        assert_ne!(process(&at_slashing), COUNTS);
        let over_slashing = body(
            vec![],
            vec![
                slashing_with_signatures(slashing - 1),
                slashing_with_signatures(2),
            ],
        );
        assert!(!has_valid_signature_counts(&over_slashing));
        assert_eq!(process(&over_slashing), COUNTS);
    }

    fn header(slot: Slot, proposer_index: ValidatorIndex, byte: u8) -> BeaconBlockHeader {
        BeaconBlockHeader {
            slot,
            proposer_index,
            parent_root: Root::repeat_byte(byte),
            ..Default::default()
        }
    }

    /// A PQ test chain's genesis, signers and config, for operations signed
    /// with real leanXMSS keys.
    fn signed_fixture() -> (Config, Signers, BeaconState) {
        let spe = preset::slots_per_epoch();
        let config = pq_test_chain::config(2 * spe, spe);
        let signers = Signers::new(4 * spe as usize, 64, 2 * spe);
        let state = pq_test_chain::genesis(&signers, &config, &[]).post;
        (config, signers, state)
    }

    fn proposer_slashing(
        state: &BeaconState,
        signers: &Signers,
        index: ValidatorIndex,
        signer: ValidatorIndex,
    ) -> pq::ProposerSlashing {
        let domain = crate::beacon::helpers::accessors::get_domain(
            state,
            constants::DOMAIN_BEACON_PROPOSER,
            Some(0),
        );
        let sign = |header: BeaconBlockHeader| pq::SignedBeaconBlockHeader {
            signature: signers.sign(signer, header.hash_tree_root(), domain),
            message: header,
        };
        pq::ProposerSlashing {
            signed_header_1: sign(header(1, index, 1)),
            signed_header_2: sign(header(1, index, 2)),
        }
    }

    /// A proposer slashing's two headers carry the proposer's own leanXMSS
    /// signatures: it slashes the proposer, once; a header signed by another
    /// validator slashes nobody.
    #[test]
    fn a_proposer_slashing_needs_the_proposers_own_signatures() {
        let (config, signers, mut state) = signed_fixture();
        let caches = crate::beacon::stf::OwnedBlockCaches::default();
        let balances = caches.caches().active_balances;
        let forged = proposer_slashing(&state, &signers, 3, 4);
        assert_eq!(
            check(process_proposer_slashing(
                &mut state, &forged, &config, balances
            )),
            "process_proposer_slashing: xmss_verify(proposer.pubkey, signing_root, signed_header.signature)"
        );
        let slashing = proposer_slashing(&state, &signers, 3, 3);
        process_proposer_slashing(&mut state, &slashing, &config, balances).unwrap();
        assert!(state.validator(3).unwrap().slashed);
        assert_eq!(
            check(process_proposer_slashing(
                &mut state, &slashing, &config, balances
            )),
            "process_proposer_slashing: is_slashable_validator(proposer, get_current_epoch(state))"
        );
    }

    fn indexed(
        state: &BeaconState,
        signers: &Signers,
        indices: &[ValidatorIndex],
        head: u8,
    ) -> pq::IndexedAttestation {
        let data = AttestationData {
            beacon_block_root: Root::repeat_byte(head),
            target: Checkpoint {
                epoch: 0,
                root: Root::repeat_byte(head),
            },
            ..Default::default()
        };
        let domain = crate::beacon::helpers::accessors::get_domain(
            state,
            constants::DOMAIN_BEACON_ATTESTER,
            Some(0),
        );
        let root = data.hash_tree_root();
        let signatures: Vec<XmssSignature> = indices
            .iter()
            .map(|index| signers.sign(*index, root, domain))
            .collect();
        pq::IndexedAttestation {
            attesting_indices: indices.to_vec().try_into().unwrap(),
            data,
            signature: signatures.try_into().unwrap(),
        }
    }

    /// An attester slashing slashes the overlap of two conflicting votes, each
    /// signature checked; its checks run cheapest first, so one that fails on
    /// its data or its intersection never reaches its (here worthless)
    /// signatures.
    #[test]
    fn an_attester_slashing_checks_cheapest_first_and_slashes_the_overlap() {
        let (config, signers, mut state) = signed_fixture();
        let caches = crate::beacon::stf::OwnedBlockCaches::default();
        let balances = caches.caches().active_balances;
        let process = |state: &mut BeaconState, slashing: &pq::AttesterSlashing| {
            process_attester_slashing(state, slashing, &config, balances)
        };

        let mut same_data = pq::AttesterSlashing {
            attestation_1: indexed(&state, &signers, &[1, 2], 1),
            attestation_2: indexed(&state, &signers, &[1, 2], 1),
        };
        assert_eq!(
            check(process(&mut state, &same_data)),
            "process_attester_slashing: is_slashable_attestation_data(attestation_1.data, attestation_2.data)"
        );
        // Signatures in the wrong order are the wrong signatures, but nobody
        // in the intersection is slashable, which is found first.
        same_data.attestation_2 = indexed(&state, &signers, &[5, 6], 2);
        same_data.attestation_2.signature = Default::default();
        same_data.attestation_2.signature = vec![XmssSignature::default(); 2].try_into().unwrap();
        assert_eq!(
            check(process(&mut state, &same_data)),
            "process_attester_slashing: slashed_any"
        );

        let mut swapped = pq::AttesterSlashing {
            attestation_1: indexed(&state, &signers, &[1, 2, 7], 1),
            attestation_2: indexed(&state, &signers, &[2, 7, 8], 2),
        };
        let signatures: Vec<XmssSignature> = swapped
            .attestation_2
            .signature
            .iter()
            .cloned()
            .rev()
            .collect();
        let valid = swapped.attestation_2.signature.clone();
        swapped.attestation_2.signature = signatures.try_into().unwrap();
        assert_eq!(
            check(process(&mut state, &swapped)),
            "process_attester_slashing: is_valid_indexed_attestation(state, attestation_2)"
        );
        swapped.attestation_2.signature = valid;
        process(&mut state, &swapped).unwrap();
        for index in 0..10 {
            assert_eq!(
                state.validator(index).unwrap().slashed,
                index == 2 || index == 7,
                "validator {index}"
            );
        }
    }

    fn deposit_request(
        key: &XmssPubkey,
        credentials: Bytes32,
        vrf_root: crate::beacon::primitives::VrfRoot,
    ) -> electra::DepositRequest {
        let mut signature = [0u8; 96];
        signature[..40].copy_from_slice(&vrf_root.0);
        electra::DepositRequest {
            pubkey: key.to_request_key(),
            withdrawal_credentials: credentials,
            amount: 32_000_000_000,
            signature: BlsSignature(signature),
            index: 0,
        }
    }

    fn compounding(byte: u8) -> Bytes32 {
        let mut credentials = Bytes32::repeat_byte(byte);
        credentials.0[0] = constants::COMPOUNDING_WITHDRAWAL_PREFIX;
        credentials
    }

    /// A preregistration binds a key to its credentials and VRF root until its
    /// deposit: one that matches is queued and consumes it, one that does not
    /// is ignored, as is a key already a validator or already pending; a
    /// deposit naming a BLS key is ignored outright.
    #[test]
    fn a_preregistration_gates_its_keys_deposit() {
        let mut state = with_validators_at(ForkName::Pq, 8);
        let key = XmssPubkey([0x77; 40]);
        let vrf_root = crate::beacon::primitives::VrfRoot([0x33; 40]);
        let request = pq::ValidatorPreregistrationRequest {
            pubkey: key,
            withdrawal_credentials: compounding(1),
            vrf_root,
        };
        process_validator_preregistration_request(&mut state, &request).unwrap();
        // A second one for the key, and one for a validator's, do nothing.
        process_validator_preregistration_request(&mut state, &request).unwrap();
        process_validator_preregistration_request(
            &mut state,
            &pq::ValidatorPreregistrationRequest {
                pubkey: xmss_pubkey_for(2),
                ..request.clone()
            },
        )
        .unwrap();
        let epoch = get_current_epoch(&state);
        let preregistrations = |state: &BeaconState| {
            pq_state(state, "test")
                .unwrap()
                .validator_preregistrations
                .len()
        };
        assert_eq!(preregistrations(&state), 1);
        assert_eq!(
            pq_state(&state, "test").unwrap().validator_preregistrations[0].expiry_epoch,
            epoch + preset::preregistration_expiry_epochs()
        );

        let pending = |state: &BeaconState| pq_state(state, "test").unwrap().pending_deposits.len();
        let before = pending(&state);
        // Another VRF root, other credentials, a BLS key: all ignored.
        let other_vrf = deposit_request(
            &key,
            compounding(1),
            crate::beacon::primitives::VrfRoot([0x34; 40]),
        );
        process_deposit_request(&mut state, &other_vrf).unwrap();
        process_deposit_request(&mut state, &deposit_request(&key, compounding(2), vrf_root))
            .unwrap();
        let mut legacy = deposit_request(&key, compounding(1), vrf_root);
        legacy.pubkey = BlsPubkey([0xa0; 48]);
        process_deposit_request(&mut state, &legacy).unwrap();
        assert_eq!(pending(&state), before);
        assert_eq!(preregistrations(&state), 1);
        // The one the preregistration names is queued, and consumes it.
        process_deposit_request(&mut state, &deposit_request(&key, compounding(1), vrf_root))
            .unwrap();
        assert_eq!(pending(&state), before + 1);
        assert_eq!(preregistrations(&state), 0);
        // Now pending, the key cannot be preregistered again.
        process_validator_preregistration_request(&mut state, &request).unwrap();
        assert_eq!(preregistrations(&state), 0);
    }

    fn builder_deposit(key: BlsPubkey, byte: u8) -> gloas::BuilderDepositRequest {
        let mut credentials = Bytes32::repeat_byte(byte);
        credentials.0[0] = constants::BUILDER_WITHDRAWAL_PREFIX;
        gloas::BuilderDepositRequest {
            pubkey: key,
            withdrawal_credentials: credentials,
            amount: 5_000_000_000,
            signature: Default::default(),
        }
    }

    /// A builder deposit names an XMSS key (derived from a BLS key and its
    /// credentials for a legacy one, whose builder starts exiting at once); a preregistration
    /// for its key must match its credentials and is consumed by it. A builder
    /// exit reads its key as the tail of the 48-byte form, and is ignored when
    /// the form's prefix is not zero, the key a BLS one (consensus-specs
    /// #6020).
    #[test]
    fn builder_deposits_and_exits_name_xmss_keys() {
        let config = Config::active();
        let mut state = with_validators_at(ForkName::Pq, 8);
        let key = XmssPubkey([0x55; 40]);
        let mut credentials = Bytes32::repeat_byte(9);
        credentials.0[0] = constants::BUILDER_WITHDRAWAL_PREFIX;
        process_builder_preregistration_request(
            &mut state,
            &pq::BuilderPreregistrationRequest {
                pubkey: key,
                withdrawal_credentials: credentials,
            },
        )
        .unwrap();
        // Other credentials: ignored, and the preregistration stays.
        process_builder_deposit_request(
            &mut state,
            &builder_deposit(key.to_request_key(), 8),
            &config,
        )
        .unwrap();
        let builders = |state: &BeaconState| pq_state(state, "test").unwrap().builders.len();
        assert_eq!(builders(&state), 0);
        process_builder_deposit_request(
            &mut state,
            &builder_deposit(key.to_request_key(), 9),
            &config,
        )
        .unwrap();
        assert_eq!(builders(&state), 1);
        assert!(
            pq_state(&state, "test")
                .unwrap()
                .builder_preregistrations
                .is_empty()
        );
        assert_eq!(pq_helpers::builder_xmss_pubkey(&state, 0).unwrap(), key);

        // A legacy deposit's builder holds the key derived from its BLS key
        // and credentials, and exits at once.
        let bls = BlsPubkey([0x90; 48]);
        let legacy = builder_deposit(bls, 1);
        process_builder_deposit_request(&mut state, &legacy, &config).unwrap();
        assert_eq!(
            pq_helpers::builder_xmss_pubkey(&state, 1).unwrap(),
            pq_helpers::compute_deposit_pubkey(&bls, &legacy.withdrawal_credentials)
        );
        let epoch = get_current_epoch(&state);
        let builder = |state: &BeaconState, index: usize| {
            pq_state(state, "test").unwrap().builders[index].clone()
        };
        assert_eq!(
            builder(&state, 1).withdrawable_epoch,
            epoch + config.min_builder_withdrawability_delay
        );

        // The first builder, made active, exits on its own address's request.
        {
            let family = gloas_state(&mut state, "test").unwrap();
            family.builders[0].deposit_epoch = 0;
            family.finalized_checkpoint.epoch = 1;
        }
        let mut request = gloas::BuilderExitRequest {
            source_address: ExecutionAddress::repeat_byte(7),
            pubkey: key.to_request_key(),
        };
        process_builder_exit_request(&mut state, &request, &config).unwrap();
        assert_eq!(
            builder(&state, 0).withdrawable_epoch,
            constants::FAR_FUTURE_EPOCH,
            "another address's request"
        );
        // The builder's own address, but its key behind a non-zero prefix:
        // a legacy key, which names no builder.
        request.source_address = ExecutionAddress::repeat_byte(9);
        request.pubkey.0[0] = 0x01;
        process_builder_exit_request(&mut state, &request, &config).unwrap();
        assert_eq!(
            builder(&state, 0).withdrawable_epoch,
            constants::FAR_FUTURE_EPOCH,
            "a legacy key's request"
        );
        request.pubkey = key.to_request_key();
        process_builder_exit_request(&mut state, &request, &config).unwrap();
        assert_eq!(
            builder(&state, 0).withdrawable_epoch,
            epoch + config.min_builder_withdrawability_delay
        );
    }

    /// Preregistrations of both kinds expire once the latest payload's epoch
    /// reaches their expiry epoch, whichever list they are in and in whatever
    /// order, and no earlier.
    #[test]
    fn mixed_preregistrations_expire_with_the_latest_payload() {
        let mut state = with_validators_at(ForkName::Pq, 4);
        let payload_epoch = 5;
        {
            let inner = pq_state_mut(&mut state, "test").unwrap();
            inner.latest_execution_payload_bid.slot = payload_epoch * preset::slots_per_epoch() + 1;
            for (byte, expiry_epoch) in [(1, 5), (2, 6), (3, 4), (4, 9)] {
                inner
                    .validator_preregistrations
                    .push(pq::ValidatorPreregistration {
                        pubkey: XmssPubkey([byte; 40]),
                        expiry_epoch,
                        ..Default::default()
                    });
                inner
                    .builder_preregistrations
                    .push(pq::BuilderPreregistration {
                        pubkey: XmssPubkey([byte + 0x10; 40]),
                        expiry_epoch: expiry_epoch + 1,
                        ..Default::default()
                    });
            }
        }
        epoch_pq::process_preregistration_expiry(&mut state).unwrap();
        let inner = pq_state(&state, "test").unwrap();
        let kept: Vec<u8> = inner
            .validator_preregistrations
            .iter()
            .map(|preregistration| preregistration.pubkey.0[0])
            .collect();
        assert_eq!(kept, [2, 4]);
        let kept: Vec<u8> = inner
            .builder_preregistrations
            .iter()
            .map(|preregistration| preregistration.pubkey.0[0])
            .collect();
        assert_eq!(kept, [0x11, 0x12, 0x14]);
    }

    fn pending(pubkey: BlsPubkey, credentials: Bytes32, amount: Gwei) -> electra::PendingDeposit {
        electra::PendingDeposit {
            pubkey,
            withdrawal_credentials: credentials,
            amount,
            signature: Default::default(),
            slot: 0,
        }
    }

    /// The deposit queue creates validators by the XMSS key each deposit is
    /// for, without a signature check: an XMSS deposit's takes its VRF root
    /// from the deposit, a legacy one's keys are derived and it is exited at
    /// once outside the exit churn; no validator gets BLS credentials; a
    /// deposit for an exiting validator waits, and one for a withdrawn
    /// validator is credited past the churn, which otherwise stops the queue.
    #[test]
    fn the_deposit_queue_creates_exits_and_churns_by_xmss_key() {
        let mut config = Config::active();
        // Three activations' worth of churn a round: the deposit with BLS
        // credentials spends it too, though it creates nobody.
        config.min_per_epoch_churn_limit_electra = 96_000_000_000;
        config.churn_limit_quotient_gloas = u64::MAX;
        let mut state = with_validators_at(ForkName::Pq, 8);
        let epoch = get_current_epoch(&state);
        state.validator_mut(6).unwrap().exit_epoch = epoch + 3;
        state.validator_mut(6).unwrap().withdrawable_epoch = epoch + 20;
        state.validator_mut(7).unwrap().exit_epoch = 0;
        state.validator_mut(7).unwrap().withdrawable_epoch = 0;
        let eth = 1_000_000_000;
        let xmss = XmssPubkey([0x61; 40]);
        let legacy = BlsPubkey([0xb0; 48]);
        let mut xmss_deposit = pending(xmss.to_request_key(), compounding(3), 32 * eth);
        xmss_deposit.signature.0[..40].fill(0x62);
        let queue = vec![
            xmss_deposit,
            pending(legacy, compounding(4), 32 * eth),
            // No validator with BLS credentials.
            pending(BlsPubkey([0xb1; 48]), Bytes32::ZERO, 32 * eth),
            pending(xmss_pubkey_for(6).to_request_key(), compounding(5), eth),
            pending(xmss_pubkey_for(7).to_request_key(), compounding(5), eth),
            pending(xmss_pubkey_for(0).to_request_key(), compounding(5), eth),
        ];
        {
            let inner = pq_state_mut(&mut state, "test").unwrap();
            inner.pending_deposits = queue.into();
            inner.finalized_checkpoint.epoch = epoch;
        }
        let (exit_before, balance_7) = {
            let inner = pq_state(&state, "test").unwrap();
            (inner.earliest_exit_epoch, state.balance(7).unwrap())
        };

        epoch_pq::process_pending_deposits(&mut state, &config).unwrap();

        // 96 ETH are this round's churn: the next deposit for an active
        // validator waits.
        assert_eq!(state.validator_count(), 10);
        assert_eq!(pq_helpers::validator_xmss_pubkey(&state, 8).unwrap(), xmss);
        assert_eq!(
            pq_helpers::validator_vrf_root(&state, 8).unwrap().0,
            [0x62; 40]
        );
        assert_eq!(
            state.validator(8).unwrap().exit_epoch,
            constants::FAR_FUTURE_EPOCH
        );
        let legacy_key = compute_deposit_pubkey(&legacy, &compounding(4));
        assert_eq!(
            pq_helpers::validator_xmss_pubkey(&state, 9).unwrap(),
            legacy_key
        );
        assert_eq!(
            pq_helpers::validator_vrf_root(&state, 9).unwrap(),
            compute_legacy_vrf_root(&legacy)
        );
        let exited = state.validator(9).unwrap();
        assert_eq!(exited.exit_epoch, epoch);
        assert_eq!(
            exited.withdrawable_epoch,
            epoch + config.min_validator_withdrawability_delay
        );
        let inner = pq_state(&state, "test").unwrap();
        assert_eq!(inner.earliest_exit_epoch, exit_before, "no exit churn");
        // The withdrawn validator's deposit is credited past the churn; the
        // exiting one's waits behind the rest of the queue.
        assert_eq!(state.balance(7).unwrap(), balance_7 + eth);
        let left: Vec<BlsPubkey> = inner
            .pending_deposits
            .iter()
            .map(|deposit| deposit.pubkey)
            .collect();
        assert_eq!(
            left,
            vec![
                xmss_pubkey_for(0).to_request_key(),
                xmss_pubkey_for(6).to_request_key(),
            ]
        );
        assert_eq!(inner.deposit_balance_to_consume, 0);
    }

    /// Epoch rewards pay the attesting set's signers only: a core member that
    /// signed its votes is rewarded, one that did not is penalized, an orbit
    /// signer's reward is scaled by its orbit's candidates over its size, and
    /// a validator outside the attesting set is neither rewarded nor
    /// penalized.
    #[test]
    fn flag_deltas_pay_signers_and_scale_the_orbit() {
        let mut state = with_validators_at(ForkName::Pq, 20);
        let previous = get_previous_epoch(&state);
        // Core 0..8, orbit 8..12 drawn from the 12 candidates outside it.
        {
            let inner = pq_state_mut(&mut state, "test").unwrap();
            let position = (previous % preset::ATTESTING_SET_EPOCHS as u64) as usize;
            inner.attesting_sets[position] = pq::AttestingSet {
                epoch: previous,
                core: (0..8).collect::<Vec<u64>>().try_into().unwrap(),
                orbit: (8..12).collect::<Vec<u64>>().try_into().unwrap(),
                orbit_candidate_count: 12,
            };
            // Everyone outside the attesting set "participated" too: those
            // flags count for nothing.
            for index in 0..20usize {
                let signed = index != 1 && index != 9;
                inner.previous_epoch_participation[index] = if signed { 0b111 } else { 0 };
            }
        }
        for flag in 0..3 {
            let (rewards, penalties) = epoch_pq::get_flag_index_deltas(&state, flag).unwrap();
            let core_reward = rewards[0];
            assert!(core_reward > 0);
            assert_eq!(
                rewards[8],
                core_reward * 12 / 4,
                "flag {flag}: an orbit signer"
            );
            assert_eq!(
                (rewards[1], rewards[9]),
                (0, 0),
                "flag {flag}: no signature"
            );
            assert_eq!(&rewards[12..], &[0; 8], "flag {flag}: outside the set");
            assert_eq!(&penalties[12..], &[0; 8], "flag {flag}: outside the set");
            if flag == constants::TIMELY_HEAD_FLAG_INDEX {
                assert_eq!(penalties[1], 0, "a missed head vote costs nothing");
            } else {
                assert!(penalties[1] > 0);
                assert_eq!(penalties[9], penalties[1] * 12 / 4, "flag {flag}");
            }
        }
        assert_eq!(get_attesting_set(&state, previous).unwrap().core.len(), 8);
    }

    /// A slashed validator pays the flag penalty every epoch, in the orbit or
    /// not: drawing it into the orbit does not multiply that penalty, while an
    /// unslashed orbit validator's is multiplied by the orbit's scale, 8/2
    /// here. The specification's
    /// `test_slashed_orbit_validator_flag_penalty_not_multiplied`.
    #[test]
    fn slashed_orbit_validator_flag_penalty_not_multiplied() {
        let config = Config::mainnet();
        let mut state = with_validators_at(ForkName::Pq, 20);
        let previous = get_previous_epoch(&state);
        let core: Vec<u64> = (0..12).collect();
        let (drawn, undrawn, unslashed) = (12usize, 13usize, 14usize);
        for index in [drawn, undrawn] {
            state.validator_mut(index as u64).unwrap().slashed = true;
        }
        {
            let inner = pq_state_mut(&mut state, "test").unwrap();
            let position = (previous % preset::ATTESTING_SET_EPOCHS as u64) as usize;
            inner.attesting_sets[position] = pq::AttestingSet {
                epoch: previous,
                core: core.clone().try_into().unwrap(),
                orbit: vec![drawn as u64, unslashed as u64].try_into().unwrap(),
                orbit_candidate_count: 8,
            };
            for index in 0..20usize {
                inner.previous_epoch_participation[index] =
                    if index < core.len() { 0b111 } else { 0 };
            }
        }
        assert!(!crate::beacon::helpers::finality::is_in_inactivity_leak(&state).unwrap());
        let base = pq_helpers::get_base_reward(&state, undrawn as u64).unwrap();
        // The head flag's penalty is zero.
        let penalty = |scale: fn(u64) -> u64| -> u64 {
            constants::PARTICIPATION_FLAG_WEIGHTS_IZAR[..2]
                .iter()
                .map(|weight| scale(base * weight / constants::WEIGHT_DENOMINATOR))
                .sum()
        };
        let unscaled = penalty(|amount| amount);
        assert!(unscaled > 0);

        let before: Vec<u64> = state.iter_balances().collect();
        epoch_pq::process_rewards_and_penalties(&mut state, &config).unwrap();
        let lost = |index: usize| before[index] - state.balance(index as u64).unwrap();
        assert_eq!(lost(undrawn), unscaled);
        assert_eq!(lost(drawn), unscaled, "slashed: not multiplied");
        assert_eq!(lost(unslashed), penalty(|amount| amount * 8 / 2));
    }

    /// A block's own attestation processing pays the proposer and sets flags
    /// only for the attesters that signed: one committee member left out of an
    /// otherwise full attestation keeps its empty flags.
    #[test]
    fn an_attestation_credits_only_its_signers() {
        let spe = preset::slots_per_epoch();
        let config = pq_test_chain::config(2 * spe, spe);
        let signers = Signers::new(4 * spe as usize, 64, 2 * spe);
        let anchor = pq_test_chain::genesis(&signers, &config, &[]);
        let first =
            pq_test_chain::build_block(&anchor.post, 1, &signers, &Contents::default(), &config);
        let data = pq_test_chain::attestation_data(&first.post, 1, first.root);
        let everyone = pq_test_chain::attestations(&first.post, data, &signers, |_| true);
        let absent = pq_helpers::get_attesting_indices(
            &first.post,
            &everyone[0],
            &CommitteeCache::default(),
        )
        .unwrap()[0];
        let votes =
            pq_test_chain::attestations(&first.post, data, &signers, |index| index != absent);
        let second = pq_test_chain::build_block(
            &first.post,
            2,
            &signers,
            &Contents {
                attestations: votes.clone(),
                ..Default::default()
            },
            &config,
        );
        for attestation in &votes {
            let indices = pq_helpers::get_attesting_indices(
                &second.post,
                attestation,
                &CommitteeCache::default(),
            )
            .unwrap();
            for index in indices {
                assert_eq!(
                    pq_helpers::participation_flags(&second.post, index, 0).unwrap(),
                    0b111
                );
            }
        }
        assert_eq!(
            pq_helpers::participation_flags(&second.post, absent, 0).unwrap(),
            0
        );
    }

    /// The randomness a PQ block adds is its VRF secret, hashed with the mix
    /// before it, not the whole proof, and not XORed in.
    #[test]
    fn the_randao_mix_hashes_the_vrf_secret_over_the_previous_mix() {
        let (config, signers, anchor) = signed_fixture();
        let state = crate::beacon::block_production::advance_to_slot(&anchor, 1, &config).unwrap();
        let proposer = get_beacon_proposer_index(&state).unwrap();
        let proof = signers.vrf_proof(proposer, 1);
        let before = get_randao_mix(&state, 0);
        let mut after = state.clone();
        process_randao(&mut after, &proof, RandaoVerification::Verify).unwrap();
        let mut preimage = before.0.to_vec();
        preimage.extend_from_slice(&proof[0].0);
        preimage.extend_from_slice(&constants::DOMAIN_RANDAO);
        assert_eq!(get_randao_mix(&after, 0), hash(&preimage));

        // Another validator's proof, or the proof of another slot, is refused.
        let another = signers.vrf_proof((proposer + 1) % signers.len() as u64, 1);
        let mut refused = state.clone();
        assert!(process_randao(&mut refused, &another, RandaoVerification::Verify).is_err());
        assert!(
            process_randao(
                &mut refused,
                &signers.vrf_proof(proposer, 2),
                RandaoVerification::Verify
            )
            .is_err()
        );
    }

    // -- Izar's execution-layer requests at PQ --------------------------------

    const ETH: Gwei = 1_000_000_000;

    /// The execution address validator `index` withdraws to in
    /// [`izar_request_state`].
    fn izar_address(index: ValidatorIndex) -> ExecutionAddress {
        let mut bytes = [0xaa; 20];
        bytes[19] = index as u8;
        ExecutionAddress::from_slice(&bytes)
    }

    /// A PQ state of `count` validators, each withdrawing to
    /// [`izar_address`] with the threshold the upgrade gives a `0x01`
    /// validator (32 ETH), and a config whose validators are eligible for
    /// requests at once.
    fn izar_request_state(count: usize) -> (BeaconState, Config) {
        let mut state = with_validators_at(ForkName::Pq, count);
        for index in 0..count as ValidatorIndex {
            let mut shared = state.validator(index).unwrap().clone();
            let mut credentials = [0u8; 32];
            credentials[0] = constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX;
            credentials[12..].copy_from_slice(&izar_address(index).0);
            shared.withdrawal_credentials = Bytes32::from(credentials);
            *state.pq_validator_mut(index).unwrap() =
                crate::beacon::helpers::test_state::pq_record_from(
                    &shared,
                    xmss_pubkey_for(index as usize),
                    Default::default(),
                );
        }
        let mut config = Config::minimal();
        config.shard_committee_period = 0;
        (state, config)
    }

    fn sweep_request(index: ValidatorIndex, threshold: Gwei) -> pq::SetSweepThresholdRequest {
        pq::SetSweepThresholdRequest {
            source_address: izar_address(index),
            validator_pubkey: xmss_pubkey_for(index as usize),
            threshold,
        }
    }

    #[test]
    fn a_sweep_threshold_request_from_the_validators_address_sets_it() {
        let (mut state, _) = izar_request_state(4);
        assert_eq!(
            state.pq_validator(1).unwrap().max_effective_balance(),
            32 * ETH
        );
        process_set_sweep_threshold_request(&mut state, &sweep_request(1, 2048 * ETH)).unwrap();
        assert_eq!(
            state.pq_validator(1).unwrap().max_effective_balance(),
            2048 * ETH
        );
        let maximum = preset::MAX_EFFECTIVE_BALANCE_IZAR;
        process_set_sweep_threshold_request(&mut state, &sweep_request(1, maximum)).unwrap();
        assert_eq!(
            state.pq_validator(1).unwrap().max_effective_balance(),
            maximum
        );
        // Back down, to the balance itself.
        process_set_sweep_threshold_request(&mut state, &sweep_request(1, 32 * ETH)).unwrap();
        assert_eq!(
            state.pq_validator(1).unwrap().max_effective_balance(),
            32 * ETH
        );
    }

    #[test]
    fn a_sweep_threshold_request_the_specification_refuses_changes_nothing() {
        type Setup = fn(&mut BeaconState, &mut pq::SetSweepThresholdRequest);
        let cases: [(&str, Setup); 7] = [
            ("another address", |_, request| {
                request.source_address = izar_address(2)
            }),
            ("an unknown key", |_, request| {
                request.validator_pubkey = xmss_pubkey_for(99)
            }),
            ("an exiting validator", |state, _| {
                state.pq_validator_mut(1).unwrap().record_mut().exit_epoch = 9;
            }),
            ("below the balance", |state, _| {
                *state.balance_mut(1).unwrap() = 100 * ETH;
            }),
            ("not a whole increment", |_, request| {
                request.threshold = 64 * ETH + 1
            }),
            ("below the activation balance", |state, request| {
                *state.balance_mut(1).unwrap() = 16 * ETH;
                request.threshold = 31 * ETH;
            }),
            ("above the Izar maximum", |_, request| {
                request.threshold = preset::MAX_EFFECTIVE_BALANCE_IZAR + ETH
            }),
        ];
        for (case, setup) in cases {
            let (mut state, _) = izar_request_state(4);
            let mut request = sweep_request(1, 64 * ETH);
            setup(&mut state, &mut request);
            let before = state.clone();
            process_set_sweep_threshold_request(&mut state, &request).unwrap();
            assert_eq!(state, before, "{case}");
        }
    }

    #[test]
    fn any_validator_withdraws_partially_from_its_execution_address() {
        use crate::beacon::stf::electra::process_withdrawal_request;
        let (mut state, config) = izar_request_state(4);
        *state.balance_mut(1).unwrap() = 40 * ETH;
        let request = |source: ValidatorIndex| electra::WithdrawalRequest {
            source_address: izar_address(source),
            validator_pubkey: xmss_pubkey_for(1).to_request_key(),
            amount: 5 * ETH,
        };
        let caches = (
            crate::beacon::helpers::accessors::ActiveBalanceCache::default(),
            crate::beacon::helpers::accessors::PubkeyIndexCache::default(),
        );

        let before = state.clone();
        process_withdrawal_request(&mut state, &request(2), &config, &caches.0, &caches.1).unwrap();
        assert_eq!(state, before, "another address is ignored");

        process_withdrawal_request(&mut state, &request(1), &config, &caches.0, &caches.1).unwrap();
        let BeaconState::Pq(pq_state) = &state else {
            panic!("a PQ state")
        };
        let queued: Vec<(ValidatorIndex, Gwei)> = pq_state
            .pending_partial_withdrawals
            .iter()
            .map(|withdrawal| (withdrawal.validator_index, withdrawal.amount))
            .collect();
        assert_eq!(queued, [(1, 5 * ETH)]);
    }

    #[test]
    fn a_consolidation_request_needs_a_target_threshold_that_takes_both_balances() {
        use crate::beacon::stf::electra::process_consolidation_request;
        let (mut state, config) = izar_request_state(200);
        let request = electra::ConsolidationRequest {
            source_address: izar_address(0),
            source_pubkey: xmss_pubkey_for(0).to_request_key(),
            target_pubkey: xmss_pubkey_for(1).to_request_key(),
        };
        let caches = (
            crate::beacon::helpers::accessors::ActiveBalanceCache::default(),
            crate::beacon::helpers::accessors::PubkeyIndexCache::default(),
        );

        // 32 + 32 ETH is more than the target's 32 ETH threshold and an
        // increment.
        let before = state.clone();
        process_consolidation_request(&mut state, &request, &config, &caches.0, &caches.1).unwrap();
        assert_eq!(state, before);

        state
            .pq_validator_mut(1)
            .unwrap()
            .set_max_effective_balance(63 * ETH);
        process_consolidation_request(&mut state, &request, &config, &caches.0, &caches.1).unwrap();
        assert_ne!(
            state.validator(0).unwrap().exit_epoch,
            constants::FAR_FUTURE_EPOCH,
            "within an increment of the target's threshold, the source exits"
        );
        let BeaconState::Pq(pq_state) = &state else {
            panic!("a PQ state")
        };
        let queued: Vec<(ValidatorIndex, ValidatorIndex)> = pq_state
            .pending_consolidations
            .iter()
            .map(|pending| (pending.source_index, pending.target_index))
            .collect();
        assert_eq!(queued, [(0, 1)]);
    }
}
