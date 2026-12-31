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
//! - **Operations**: a block's attestation signatures are bounded before any operation runs
//!   ([`has_valid_signature_counts`]), and its orbit attesters after the
//!   attestations; voluntary exits, BLS-to-execution changes and payload
//!   attestations left the body. A validator exits with a withdrawal request,
//!   and payload timeliness votes reach fork choice from the wire
//!   only.
//! - **The parent payload's requests** name XMSS keys: a withdrawal,
//!   consolidation or builder exit naming a BLS key is ignored. Deposits come
//!   from the post-quantum deposit contract (EIP-8394); heze's deposits,
//!   builder deposits and registration requests are no longer processed, even
//!   from a full parent before the upgrade.
//!
//! An attester slashing is checked cheapest first: the data, the shape of
//! both indexed attestations and a slashable validator in their intersection
//! before any of its up to `2 * MAX_VALIDATORS_PER_SLOT` signatures.

use std::collections::HashSet;

use libssz::SszEncode as _;

use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::{BeaconState, electra, gloas, pq};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::fork::ForkName;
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
};
use crate::beacon::helpers::misc::compute_epoch_at_slot;
use crate::beacon::helpers::mutators::{increase_balance, slash_validator};
use crate::beacon::helpers::pq::{
    self as pq_helpers, get_indexed_attestation, get_orbit_attestation_signature_count,
    has_valid_signature_counts, indexed_attestation_shape_is_valid,
    indexed_attestation_signatures_are_valid, is_legacy_pubkey, is_valid_vrf_proof, pq_state,
    pq_state_mut, verify_xmss_signed_root,
};
use crate::beacon::helpers::predicates::{is_slashable_attestation_data, is_slashable_validator};
use crate::beacon::preset;
use crate::beacon::primitives::{
    Bytes32, ExecutionAddress, Gwei, HashTreeRoot as _, ParticipationFlags, Slot, ValidatorIndex,
    XmssPubkey, XmssSignature,
};
use crate::metrics::{StfPhase, timed};

use super::BlockCaches;
use super::block::{BlockProcessingOptions, RandaoVerification};
use super::gloas::{
    mark_parent_payload_available, parent_payload_context, settle_parent_builder_payment,
};
use super::heze::encode_requests;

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

/// `process_parent_execution_payload` (modified in Izar): a full parent from
/// before the upgrade committed to heze's `ExecutionRequests`, so its requests
/// are checked against that container's root and carry no deposit of the
/// post-quantum contract (EIP-8394).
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

    // Parent was FULL: verify the bid commitment and apply the payload.
    let requests_root = if compute_epoch_at_slot(parent_bid.slot) < config.fork_epoch(ForkName::Pq)
    {
        requests
            .to_heze()
            .ok_or(Error::SpecAssert(
                "process_parent_execution_payload: a pre-Izar parent has no post-quantum deposit",
            ))?
            .hash_tree_root()
    } else {
        requests.hash_tree_root()
    };
    verify(
        requests_root == parent_bid.execution_requests_root,
        "process_parent_execution_payload: requests_root == parent_bid.execution_requests_root",
    )?;
    apply_parent_execution_payload(state, requests, config, active_balances, pubkey_indices)
}

/// `apply_parent_execution_payload` (modified in PQ): the builder payment
/// settled first, then the withdrawal, consolidation and builder exit
/// requests under PQ's rules, then the post-quantum deposit contract's
/// deposits (EIP-8394). Heze's deposits, builder deposits and registrations
/// are not processed.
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

    // Settled before the requests, so a builder exit request is rejected while
    // the payment is pending.
    settle_parent_builder_payment(state, &parent_bid, parent_slot, parent_epoch)?;

    // [Modified in Izar:EIP8394] The deposits of the contracts from before the
    // fork are refunded.
    for deposit in requests.deposits.iter() {
        queue_legacy_deposit_refund(state, &deposit.withdrawal_credentials, deposit.amount)?;
    }
    for request in requests.withdrawals.iter() {
        process_withdrawal_request(state, request, config, active_balances, pubkey_indices)?;
    }
    for request in requests.consolidations.iter() {
        process_consolidation_request(state, request, config, active_balances, pubkey_indices)?;
    }
    for deposit in requests.legacy_builder_deposits.iter() {
        queue_legacy_deposit_refund(state, &deposit.withdrawal_credentials, deposit.amount)?;
    }
    for request in requests.builder_exits.iter() {
        process_builder_exit_request(state, request, config)?;
    }
    // [Modified in PQ:EIP8530] Heze's registration requests are no longer
    // processed.
    // [New in Izar:EIP8394]
    for request in requests.validator_deposits.iter() {
        process_validator_deposit_request(state, request)?;
    }
    for request in requests.builder_deposits.iter() {
        process_builder_deposit_request(state, request, config)?;
    }

    mark_parent_payload_available(state, &parent_bid, parent_slot)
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
        // The block's epoch: a checkpoint anchor's state may be past its block.
        Some(compute_epoch_at_slot(state.latest_block_header().slot)),
        &signed_envelope.signature,
    ))
}

// ---------------------------------------------------------------------------
// Execution-layer requests
// ---------------------------------------------------------------------------

/// `get_execution_requests_list` (modified in Izar, EIP-8394): the EIP-7685
/// encoding of the payload's requests. An empty list contributes no element,
/// and the elements come out in ascending type order.
pub fn get_execution_requests_list(requests: &pq::ExecutionRequests) -> Vec<Vec<u8>> {
    macro_rules! typed {
        ($($request_type:ident => $list:ident),+ $(,)?) => {
            [$((
                constants::$request_type,
                requests.$list.is_empty(),
                requests.$list.to_ssz(),
            )),+]
        };
    }
    encode_requests(typed! {
        DEPOSIT_REQUEST_TYPE => deposits,
        WITHDRAWAL_REQUEST_TYPE => withdrawals,
        CONSOLIDATION_REQUEST_TYPE => consolidations,
        LEGACY_BUILDER_DEPOSIT_REQUEST_TYPE => legacy_builder_deposits,
        BUILDER_EXIT_REQUEST_TYPE => builder_exits,
        VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE => validator_pq_registrations,
        BUILDER_PQ_REGISTRATION_REQUEST_TYPE => builder_pq_registrations,
        VALIDATOR_DEPOSIT_REQUEST_TYPE => validator_deposits,
        BUILDER_DEPOSIT_REQUEST_TYPE_IZAR => builder_deposits,
    })
}

/// `queue_legacy_deposit_refund` (new in Izar, EIP-8394): queues a deposit made
/// through a contract from before the fork as a builder withdrawal to the
/// address in its withdrawal credentials. Credentials with no address get no
/// refund.
pub fn queue_legacy_deposit_refund(
    state: &mut BeaconState,
    credentials: &Bytes32,
    amount: Gwei,
) -> Result<()> {
    if !matches!(
        credentials.0[0],
        constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX
            | constants::COMPOUNDING_WITHDRAWAL_PREFIX
            | constants::BUILDER_WITHDRAWAL_PREFIX
    ) {
        return Ok(());
    }
    gloas_state(state, "queue_legacy_deposit_refund")?
        .builder_pending_withdrawals
        .push(gloas::BuilderPendingWithdrawal {
            fee_recipient: ExecutionAddress::from_slice(&credentials.0[12..]),
            amount,
            builder_index: constants::BUILDER_INDEX_DEPOSIT_REFUND,
        });
    Ok(())
}

/// `process_validator_deposit_request` (new in Izar, EIP-8394): the deposit is
/// queued for epoch processing.
pub fn process_validator_deposit_request(
    state: &mut BeaconState,
    request: &pq::ValidatorDepositRequest,
) -> Result<()> {
    let slot = state.slot();
    pq_state_mut(state, "process_validator_deposit_request")?
        .pending_validator_deposits
        .push(pq::PendingValidatorDeposit {
            pubkey: request.pubkey,
            vrf_root: request.vrf_root,
            execution_address: request.execution_address,
            max_effective_balance: request.max_effective_balance,
            amount: request.amount,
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

/// `process_builder_deposit_request` (modified in Izar, EIP-8394): a builder
/// for the request's key and address, or a top-up of the builder holding that
/// key, whatever address the request names.
pub fn process_builder_deposit_request(
    state: &mut BeaconState,
    request: &pq::BuilderDepositRequest,
    config: &Config,
) -> Result<()> {
    let existing = builder_index_of(state, &request.pubkey)?;
    let slot = state.slot();
    let mut family = gloas_state(state, "process_builder_deposit_request")?;
    let Some(builder_index) = existing else {
        add_builder_to_registry(
            &mut family,
            request.pubkey.to_request_key(),
            constants::PAYLOAD_BUILDER_VERSION,
            request.execution_address,
            request.amount,
            slot,
        );
        return Ok(());
    };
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
    use crate::beacon::helpers::pq::get_attesting_set;
    use crate::beacon::helpers::test_state::{with_validators_at, xmss_pubkey_for};
    use crate::beacon::pq_test_chain::{self, Contents, Signers};
    use crate::beacon::primitives::{BlsPubkey, Bytes32, ExecutionAddress, Gwei, Root, VrfRoot};
    use crate::beacon::stf::epoch::pq as epoch_pq;

    /// The check an operation failed with.
    fn check<T: core::fmt::Debug>(result: Result<T>) -> &'static str {
        match result {
            Err(Error::SpecAssert(check)) => check,
            other => panic!("expected a failed check, got {other:?}"),
        }
    }

    fn attestation_with_bits(bits: usize) -> pq::Attestation {
        let mut aggregation_bits = gloas::AggregationBits::with_length(bits).unwrap();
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

    /// A block's attestation signatures are bounded before any operation runs:
    /// a body one signature over the bound fails on that check; one at the
    /// bound passes it and fails on the operation itself.
    #[test]
    fn the_signature_counts_bound_a_body_before_any_operation() {
        let total = preset::max_attestation_signatures_per_block() as usize;
        const COUNTS: &str = "process_operations: has_valid_signature_counts(body)";
        let process = |last: usize| {
            let mut body = pq::BeaconBlockBody::empty();
            body.attestations = vec![
                attestation_with_bits(total - 5),
                attestation_with_bits(last),
            ]
            .try_into()
            .unwrap();
            let mut state =
                with_validators_at(ForkName::Pq, 4 * preset::slots_per_epoch() as usize);
            let caches = crate::beacon::stf::OwnedBlockCaches::default();
            check(process_operations(
                &mut state,
                &body,
                0,
                &Config::active(),
                caches.caches(),
                BlockProcessingOptions::default(),
            ))
        };
        assert_ne!(process(5), COUNTS);
        assert_eq!(process(6), COUNTS);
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

    fn validator_deposit(pubkey: XmssPubkey, amount: Gwei) -> pq::ValidatorDepositRequest {
        pq::ValidatorDepositRequest {
            pubkey,
            vrf_root: VrfRoot([0x33; 40]),
            execution_address: ExecutionAddress::repeat_byte(3),
            max_effective_balance: 64_000_000_000,
            amount,
        }
    }

    /// Every validator deposit request is queued as it came with the slot it
    /// was processed at, whether or not its key is known or pending.
    #[test]
    fn a_validator_deposit_request_is_queued_at_the_states_slot() {
        let mut state = with_validators_at(ForkName::Pq, 8);
        let requests = [
            validator_deposit(XmssPubkey([0x77; 40]), 32 * ETH),
            validator_deposit(XmssPubkey([0x77; 40]), 1),
            validator_deposit(xmss_pubkey_for(2), ETH),
        ];
        for request in &requests {
            process_validator_deposit_request(&mut state, request).unwrap();
        }
        let queued: Vec<_> = pq_state(&state, "test")
            .unwrap()
            .pending_validator_deposits
            .iter()
            .cloned()
            .collect();
        let expected = requests.map(|request| pq::PendingValidatorDeposit {
            pubkey: request.pubkey,
            vrf_root: request.vrf_root,
            execution_address: request.execution_address,
            max_effective_balance: request.max_effective_balance,
            amount: request.amount,
            slot: state.slot(),
        });
        assert_eq!(queued, expected);
    }

    /// The parent payload's deposits: those of the old contracts are refunded
    /// to the address in their credentials, when there is one, and those of
    /// the new one are queued or credited.
    #[test]
    fn a_parents_legacy_deposits_are_refunded_and_new_ones_processed() {
        let config = Config::active();
        let mut state = with_validators_at(ForkName::Pq, 8);
        let credentials = |prefix: u8, byte: u8| {
            let mut credentials = Bytes32::repeat_byte(byte);
            credentials.0[0] = prefix;
            credentials
        };
        let deposit = |prefix, amount| electra::DepositRequest {
            pubkey: BlsPubkey([0x98; 48]),
            withdrawal_credentials: credentials(prefix, 0xd1),
            amount,
            signature: Default::default(),
            index: 0,
        };
        let requests = pq::ExecutionRequests {
            deposits: vec![
                deposit(constants::BLS_WITHDRAWAL_PREFIX, 1),
                deposit(constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX, 2),
                deposit(constants::COMPOUNDING_WITHDRAWAL_PREFIX, 3),
                deposit(0x03, 4),
            ]
            .into(),
            legacy_builder_deposits: vec![gloas::BuilderDepositRequest {
                withdrawal_credentials: credentials(constants::BUILDER_WITHDRAWAL_PREFIX, 0xd2),
                amount: 5,
                ..Default::default()
            }]
            .try_into()
            .unwrap(),
            validator_deposits: vec![validator_deposit(XmssPubkey([0x72; 40]), ETH)]
                .try_into()
                .unwrap(),
            builder_deposits: vec![builder_deposit(XmssPubkey([0x73; 40]), 9)]
                .try_into()
                .unwrap(),
            ..Default::default()
        };
        apply_parent_execution_payload(
            &mut state,
            &requests,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        let inner = pq_state(&state, "test").unwrap();
        let refunds: Vec<_> = inner
            .builder_pending_withdrawals
            .iter()
            .map(|refund| (refund.builder_index, refund.fee_recipient, refund.amount))
            .collect();
        let refund = |byte, amount| {
            let address = ExecutionAddress::repeat_byte(byte);
            (constants::BUILDER_INDEX_DEPOSIT_REFUND, address, amount)
        };
        assert_eq!(refunds, [refund(0xd1, 2), refund(0xd1, 3), refund(0xd2, 5)]);
        assert_eq!(inner.pending_validator_deposits.len(), 1);
        assert_eq!(inner.builders.len(), 1);
        assert_eq!(
            pq_helpers::builder_xmss_pubkey(&state, 0).unwrap(),
            XmssPubkey([0x73; 40])
        );
    }

    /// Refunds take at most half of a payload's withdrawals and come out of no
    /// balance, and the sweep of an exited builder keeps back all it still
    /// owes, what does not fit in this payload included.
    #[test]
    fn refunds_leave_room_and_an_exited_builder_keeps_what_it_owes() {
        let mut state = with_validators_at(ForkName::Pq, 8);
        let half = preset::max_withdrawals_per_payload() / 2;
        let config = Config::active();
        process_builder_deposit_request(
            &mut state,
            &builder_deposit(XmssPubkey([0x73; 40]), 9),
            &config,
        )
        .unwrap();
        for _ in 0..half {
            let mut credentials = Bytes32::repeat_byte(0xd1);
            credentials.0[0] = constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX;
            queue_legacy_deposit_refund(&mut state, &credentials, ETH).unwrap();
        }
        {
            let inner = gloas_state(&mut state, "test").unwrap();
            inner.builders[0].withdrawable_epoch = 0;
            inner
                .builder_pending_withdrawals
                .push(gloas::BuilderPendingWithdrawal {
                    builder_index: 0,
                    amount: 2 * ETH,
                    ..Default::default()
                });
        }
        let balances = state.iter_balances().sum::<u64>();
        let expected = crate::beacon::stf::gloas::get_expected_withdrawals(&state).unwrap();
        assert_eq!(expected.processed_builder_withdrawals_count, half as u64);
        let refund_index = constants::BUILDER_INDEX_FLAG | constants::BUILDER_INDEX_DEPOSIT_REFUND;
        for withdrawal in &expected.withdrawals[..half] {
            assert_eq!(withdrawal.validator_index, refund_index);
            assert_eq!(withdrawal.address, ExecutionAddress::repeat_byte(0xd1));
            assert_eq!(withdrawal.amount, ETH);
        }
        let swept = &expected.withdrawals[half];
        assert_eq!(swept.validator_index, constants::BUILDER_INDEX_FLAG);
        assert_eq!(swept.amount, 3 * ETH, "5 ETH less the 2 it owes");

        crate::beacon::stf::gloas::apply_withdrawals(&mut state, &expected.withdrawals).unwrap();
        assert_eq!(
            gloas_state(&mut state, "test").unwrap().builders[0].balance,
            2 * ETH
        );
        assert_eq!(state.iter_balances().sum::<u64>(), balances);
    }

    fn builder_deposit(pubkey: XmssPubkey, address: u8) -> pq::BuilderDepositRequest {
        pq::BuilderDepositRequest {
            pubkey,
            execution_address: ExecutionAddress::repeat_byte(address),
            amount: 5 * ETH,
        }
    }

    /// A builder deposit creates the builder of its key and address, or tops
    /// that builder up whatever address it names. One reaching a builder
    /// exited and swept restarts its withdrawability delay. A
    /// builder exit reads its key as the tail of the 48-byte form, and is
    /// ignored when the form's prefix is not zero, the key a BLS one
    /// (consensus-specs #6020).
    #[test]
    fn builder_deposits_and_exits_name_xmss_keys() {
        let config = Config::active();
        let mut state = with_validators_at(ForkName::Pq, 8);
        let key = XmssPubkey([0x55; 40]);
        let builders = |state: &BeaconState| pq_state(state, "test").unwrap().builders.len();
        assert_eq!(builders(&state), 0);
        // The second deposit names the first one's builder, with another
        // address: it tops it up, and its address stays the first one's.
        for byte in [9, 8] {
            process_builder_deposit_request(&mut state, &builder_deposit(key, byte), &config)
                .unwrap();
        }
        assert_eq!(builders(&state), 1);
        assert_eq!(pq_helpers::builder_xmss_pubkey(&state, 0).unwrap(), key);
        {
            let builder = &pq_state(&state, "test").unwrap().builders[0];
            assert_eq!(builder.balance, 2 * 5 * ETH);
            assert_eq!(builder.execution_address, ExecutionAddress::repeat_byte(9));
        }

        let epoch = get_current_epoch(&state);
        let builder = |state: &BeaconState, index: usize| {
            pq_state(state, "test").unwrap().builders[index].clone()
        };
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

        // Exited: a deposit adds to its balance, and once the balance was
        // swept also starts the delay again.
        for (balance, withdrawable_epoch) in [
            (1, 0),
            (0, epoch + config.min_builder_withdrawability_delay),
        ] {
            {
                let family = gloas_state(&mut state, "test").unwrap();
                family.builders[0].balance = balance;
                family.builders[0].withdrawable_epoch = 0;
            }
            process_builder_deposit_request(&mut state, &builder_deposit(key, 1), &config).unwrap();
            let builder = builder(&state, 0);
            assert_eq!(builder.balance, balance + 5 * ETH);
            assert_eq!(builder.withdrawable_epoch, withdrawable_epoch);
        }
    }

    /// A state whose churn is `churn` a round, finalized to its own epoch, with
    /// validator 6 exiting and 7 withdrawn.
    fn deposit_state(churn: Gwei) -> (BeaconState, Config) {
        let mut config = Config::active();
        config.min_per_epoch_churn_limit_electra = churn;
        config.activation_churn_limit_quotient_izar.0 = u64::MAX;
        let mut state = with_validators_at(ForkName::Pq, 8);
        let epoch = get_current_epoch(&state);
        state.validator_mut(6).unwrap().exit_epoch = epoch + 3;
        state.validator_mut(6).unwrap().withdrawable_epoch = epoch + 20;
        state.validator_mut(7).unwrap().exit_epoch = 0;
        state.validator_mut(7).unwrap().withdrawable_epoch = 0;
        pq_state_mut(&mut state, "test")
            .unwrap()
            .finalized_checkpoint
            .epoch = epoch;
        (state, config)
    }

    /// The post-quantum contract's deposits: a new key's validator is the one
    /// the deposit describes and waits to be activated, a second deposit for
    /// it tops it up in the same pass, one for an exiting validator goes to
    /// the end of the queue, and the churn left when it runs out carries over.
    #[test]
    fn the_validator_deposit_queue_creates_tops_up_and_churns() {
        let (mut state, config) = deposit_state(40 * ETH);
        let key = XmssPubkey([0x61; 40]);
        let queue = [
            (xmss_pubkey_for(6), ETH),
            (key, 32 * ETH),
            (key, 2 * ETH),
            (xmss_pubkey_for(7), 100 * ETH),
            (xmss_pubkey_for(0), 7 * ETH),
        ];
        for (pubkey, amount) in queue {
            process_validator_deposit_request(&mut state, &validator_deposit(pubkey, amount))
                .unwrap();
        }
        // Queued at a slot that is not finalized: nothing is due yet.
        let slot = state.slot();
        assert!(slot > 0);
        let mut waiting = state.clone();
        pq_state_mut(&mut waiting, "test")
            .unwrap()
            .finalized_checkpoint
            .epoch = 0;
        let before = waiting.clone();
        epoch_pq::process_pending_deposits(&mut waiting, &config).unwrap();
        assert_eq!(waiting, before);

        let pq_mut = pq_state_mut(&mut state, "test").unwrap();
        pq_mut.finalized_checkpoint.epoch = compute_epoch_at_slot(slot) + 1;
        let balance_7 = state.balance(7).unwrap();
        epoch_pq::process_pending_deposits(&mut state, &config).unwrap();

        assert_eq!(state.validator_count(), 9);
        assert_eq!(state.balance(8).unwrap(), 34 * ETH);
        assert_eq!(state.balance(7).unwrap(), balance_7 + 100 * ETH);
        assert_eq!(pq_helpers::validator_xmss_pubkey(&state, 8).unwrap(), key);
        assert_eq!(
            pq_helpers::validator_vrf_root(&state, 8).unwrap(),
            VrfRoot([0x33; 40])
        );
        let validator = state.pq_validator(8).unwrap();
        assert_eq!(
            validator.execution_address(),
            ExecutionAddress::repeat_byte(3)
        );
        assert_eq!(validator.max_effective_balance(), 64 * ETH);
        let record = state.validator(8).unwrap();
        assert_eq!(record.effective_balance, 32 * ETH);
        assert_eq!(record.exit_epoch, constants::FAR_FUTURE_EPOCH);
        let inner = pq_state(&state, "test").unwrap();
        let left: Vec<XmssPubkey> = inner
            .pending_validator_deposits
            .iter()
            .map(|deposit| deposit.pubkey)
            .collect();
        assert_eq!(left, [xmss_pubkey_for(0), xmss_pubkey_for(6)]);
        assert_eq!(inner.deposit_balance_to_consume, 6 * ETH);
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

    /// A consolidation request needs the source's execution address, and
    /// nothing of the target's threshold (consensus-specs #6131).
    #[test]
    fn a_consolidation_request_needs_the_sources_address_and_no_threshold() {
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

        let mut from_elsewhere = request.clone();
        from_elsewhere.source_address = izar_address(1);
        let before = state.clone();
        process_consolidation_request(&mut state, &from_elsewhere, &config, &caches.0, &caches.1)
            .unwrap();
        assert_eq!(state, before);

        // 32 + 32 ETH, over the target's 32 ETH threshold.
        process_consolidation_request(&mut state, &request, &config, &caches.0, &caches.1).unwrap();
        assert_ne!(
            state.validator(0).unwrap().exit_epoch,
            constants::FAR_FUTURE_EPOCH,
            "the source exits"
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
