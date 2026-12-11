//! Heze's block processing (consensus-specs `specs/heze/beacon-chain.md`).
//!
//! Heze is gloas with four EIPs, and this module holds what they change in a
//! block. Everything else is gloas's own code, reached through the
//! gloas-family view (`containers::GloasFamily`), which is why there is no
//! heze copy of the withdrawals, the bid, the attestations or the builder
//! requests.
//!
//! - **EIP-8015** removes the eth1 bridge: [`process_block`] has no
//!   `process_eth1_data` step, and `process_operations` no `deposits` to
//!   check (see `super::gloas::Operations`).
//! - **EIP-8483** adds the two post-quantum registration requests to the
//!   parent payload: [`apply_parent_execution_payload`] bounds and processes
//!   them ([`process_validator_pq_registration_request`],
//!   [`process_builder_pq_registration_request`]), and
//!   [`process_parent_execution_payload`] checks a parent from before the
//!   fork against the container its bid committed to.
//! - **EIP-8148** adds the set sweep threshold request to the parent payload
//!   ([`process_set_sweep_threshold_request`]), with which a compounding
//!   validator chooses the balance the withdrawal sweep leaves it. The
//!   threshold's other rules are in the code heze shares with earlier forks,
//!   gated by `helpers::heze::has_custom_sweep_thresholds`: the effective
//!   balance cap (epoch processing), the sweep itself
//!   (`get_validators_sweep_withdrawals`), a new validator
//!   ([`get_validator_from_deposit`]), the switch to compounding credentials
//!   and the fork upgrade.
//! - **EIP-8365** is an epoch-processing rule (`super::epoch::gloas`).
//!
//! A registration is removed when its validator or builder starts leaving
//! (`helpers::mutators::remove_{validator,builder}_pq_registration`, called
//! where the shared code initiates an exit or a consolidation), after which
//! it cannot register again.
//!
//! # Which specification text
//!
//! The containers follow consensus-specs `5b3e787519`, the commit
//! hegota-devnet-0 names. The rules here follow `master` two commits later
//! (`bfc0d92d6f`), which is what the next pre-release is cut from:
//! consensus-specs #5975 lets a validator with `0x01` credentials register
//! (`5b3e787519` required `0x02`), and #5642 moved the request lists' bounds
//! from assertions in `apply_parent_execution_payload` into the list types.
//! The lists here are progressive lists that enforce no bound, so the
//! assertions stay, which rejects exactly the blocks the bounded types would.
//!
//! EIP-8148's rules follow the consensus-specs change that moves it out of
//! `specs/_features/eip8148` into heze, and its list's gossip bound follows
//! consensus-specs #5931.

use libssz::SszEncode as _;

use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::shared::Validator;
use crate::beacon::containers::{BeaconState, heze};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::helpers::accessors::{
    ActiveBalanceCache, PubkeyIndexCache, PubkeyIndexCacheExt,
};
use crate::beacon::helpers::capella::withdrawal_address;
use crate::beacon::helpers::electra::{
    has_compounding_withdrawal_credential, has_execution_withdrawal_credential,
};
use crate::beacon::helpers::heze::{get_sweep_threshold, set_sweep_threshold};
use crate::beacon::helpers::misc::compute_epoch_at_slot;
use crate::beacon::preset;
use crate::beacon::primitives::{BlsPubkey, Bytes32, Gwei, HashTreeRoot as _};
use crate::beacon::stf::signatures::SignatureBatch;
use crate::metrics::{StfPhase, timed};

use super::BlockCaches;
use super::gloas::{
    GloasRequests, mark_parent_payload_available, parent_payload_context,
    process_gloas_execution_requests, settle_parent_builder_payment,
    verify_gloas_execution_request_limits,
};

// ---------------------------------------------------------------------------
// Block processing
// ---------------------------------------------------------------------------

/// `process_block` (modified in heze): gloas's, without `process_eth1_data`.
///
/// `parent_slot` is read before anything else runs, for the reason
/// [`super::gloas::process_block`] gives.
pub fn process_block(
    state: &mut BeaconState,
    block: &heze::BeaconBlock,
    config: &Config,
    caches: BlockCaches<'_>,
    options: super::block::BlockProcessingOptions,
    signatures: &mut SignatureBatch,
) -> Result<()> {
    let parent_slot = state.latest_block_header().slot;

    // Observed as `execution_payload` twice per block, as in gloas.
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
        super::gloas::process_execution_payload_bid(
            state,
            &block.body.signed_execution_payload_bid,
            config,
            signatures,
        )
    })?;
    super::block::process_randao(state, &block.body.randao_reveal, options.randao, signatures)?;
    // [Modified in Heze:EIP8015] Removed `process_eth1_data`.
    super::gloas::process_operations(
        state,
        &block.body,
        parent_slot,
        config,
        caches.committees,
        caches.active_balances,
        options.target_delta,
        signatures,
    )?;
    super::altair::process_sync_aggregate(
        state,
        &block.body.sync_aggregate,
        caches.active_balances,
        caches.pubkey_indices,
        signatures,
    )?;
    Ok(())
}

/// [`process_block`] followed by the check of every signature it deferred:
/// the whole of what the specification's `process_block` means. See
/// [`super::gloas::process_block_and_verify`].
pub fn process_block_and_verify(
    state: &mut BeaconState,
    block: &heze::BeaconBlock,
    config: &Config,
    caches: BlockCaches<'_>,
    options: super::block::BlockProcessingOptions,
) -> Result<()> {
    SignatureBatch::deferred(|signatures| {
        process_block(state, block, config, caches, options, signatures)
    })
}

// ---------------------------------------------------------------------------
// Parent execution payload
// ---------------------------------------------------------------------------

/// `process_parent_execution_payload` (modified in heze).
///
/// The first block after the fork may build on a full parent from before it,
/// whose bid commits to gloas's `ExecutionRequests`: a container with another
/// root even for the same requests, and the upgrade cannot recompute the
/// commitment, since the state holds only the root. Such a parent's requests
/// are verified against the gloas container and carry no PQ registration or
/// set sweep threshold request.
pub fn process_parent_execution_payload(
    state: &mut BeaconState,
    block: &heze::BeaconBlock,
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
            *requests == heze::ExecutionRequests::default(),
            "process_parent_execution_payload: requests == ExecutionRequests.empty()",
        )?;
        return Ok(());
    }

    // [New in Heze:EIP8483]
    let heze_fork_epoch = config.fork_epoch(crate::beacon::fork::ForkName::Heze);
    let requests_root = if compute_epoch_at_slot(parent_bid.slot) < heze_fork_epoch {
        // Parent was FULL before the fork: its bid commits to the gloas type.
        verify(
            requests.validator_pq_registrations.is_empty(),
            "process_parent_execution_payload: len(requests.validator_pq_registrations) == 0",
        )?;
        verify(
            requests.builder_pq_registrations.is_empty(),
            "process_parent_execution_payload: len(requests.builder_pq_registrations) == 0",
        )?;
        // [New in Heze:EIP8148]
        verify(
            requests.sweep_thresholds.is_empty(),
            "process_parent_execution_payload: len(requests.sweep_thresholds) == 0",
        )?;
        requests
            .to_gloas()
            .ok_or(Error::SpecAssert(
                "process_parent_execution_payload: a pre-fork parent's requests carry no PQ \
                 registration or set sweep threshold",
            ))?
            .hash_tree_root()
    } else {
        requests.hash_tree_root()
    };

    // [Modified in Heze:EIP8483]
    // Parent was FULL: verify the bid commitment and apply the payload.
    verify(
        requests_root == parent_bid.execution_requests_root,
        "process_parent_execution_payload: requests_root == parent_bid.execution_requests_root",
    )?;
    apply_parent_execution_payload(state, requests, config, active_balances, pubkey_indices)
}

/// `apply_parent_execution_payload` (modified in heze): gloas's, with the
/// three new request lists bounded and processed after gloas's five.
///
/// Called by [`process_parent_execution_payload`] during block processing,
/// and by a proposer before it computes withdrawals.
pub fn apply_parent_execution_payload(
    state: &mut BeaconState,
    requests: &heze::ExecutionRequests,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    let (parent_bid, parent_slot, parent_epoch) = parent_payload_context(state)?;

    verify_gloas_execution_request_limits(&requests.into())?;
    // [New in Heze:EIP8483]
    verify(
        requests.validator_pq_registrations.len() as u64
            <= preset::MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.validator_pq_registrations) <= MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD",
    )?;
    // [New in Heze:EIP8483]
    verify(
        requests.builder_pq_registrations.len() as u64
            <= preset::MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.builder_pq_registrations) <= MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD",
    )?;
    // [New in Heze:EIP8148]
    verify(
        requests.sweep_thresholds.len() as u64
            <= preset::MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.sweep_thresholds) <= MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD",
    )?;

    // Settled before the requests, so a builder exit request is rejected while
    // the payment is pending.
    settle_parent_builder_payment(state, &parent_bid, parent_slot, parent_epoch)?;

    process_gloas_execution_requests(
        state,
        GloasRequests::from(requests),
        config,
        active_balances,
        pubkey_indices,
    )?;
    // [New in Heze:EIP8483]
    for request in requests.validator_pq_registrations.iter() {
        process_validator_pq_registration_request(state, request, pubkey_indices)?;
    }
    // [New in Heze:EIP8483]
    for request in requests.builder_pq_registrations.iter() {
        process_builder_pq_registration_request(state, request)?;
    }
    // [New in Heze:EIP8148]
    for request in requests.sweep_thresholds.iter() {
        process_set_sweep_threshold_request(state, request, pubkey_indices)?;
    }

    mark_parent_payload_available(state, &parent_bid, parent_slot)
}

// ---------------------------------------------------------------------------
// Post-quantum registration requests (EIP-8483)
// ---------------------------------------------------------------------------

/// The heze state, mutably, or an error naming the function that needs one:
/// the registrations are heze's own fields, outside the gloas-family view.
fn heze_state<'a>(
    state: &'a mut BeaconState,
    function: &'static str,
) -> Result<&'a mut heze::BeaconState> {
    match state {
        BeaconState::Heze(inner) => Ok(inner),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

/// `process_validator_pq_registration_request` (new in heze).
///
/// Invalid requests are ignored. A pending or active validator can register,
/// as long as it has execution (`0x01` or `0x02`) withdrawal credentials, the
/// request comes from its withdrawal address, and the public key (the first
/// [`heze::PQ_PUBKEY_LENGTH`] bytes of the PQ data) is not registered by
/// another validator. A validator that has initiated an exit cannot.
///
/// The uniqueness check skips the validator's own entry, so it can replace the
/// rest of its material under the same key (consensus-specs #5956): the
/// predeploy contract checks a proof of possession over the key alone, so the
/// same proof stands for the new request.
pub fn process_validator_pq_registration_request(
    state: &mut BeaconState,
    request: &heze::ValidatorPqRegistrationRequest,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    let Some(validator_index) = pubkey_indices.validator_index(state, &request.validator_pubkey)
    else {
        return Ok(());
    };
    let validator = state.validator(validator_index)?;

    // Verify the validator has not initiated an exit.
    if validator.exit_epoch != constants::FAR_FUTURE_EPOCH {
        return Ok(());
    }
    // Verify the validator has execution withdrawal credentials.
    if !has_execution_withdrawal_credential(validator) {
        return Ok(());
    }
    // Verify the request comes from the validator's withdrawal address.
    if withdrawal_address(validator) != request.source_address {
        return Ok(());
    }

    let inner = heze_state(state, "process_validator_pq_registration_request")?;
    let key = &request.pq_data[..heze::PQ_PUBKEY_LENGTH];
    // Verify the first 36 bytes of the PQ data are not already registered.
    let taken = inner.validator_pq_registrations.iter().any(|registration| {
        registration.validator_index != validator_index
            && registration.pq_data[..heze::PQ_PUBKEY_LENGTH] == *key
    });
    if taken {
        return Ok(());
    }

    // Overwrite an existing registration for this validator.
    if let Some(registration) = inner
        .validator_pq_registrations
        .iter_mut()
        .find(|registration| registration.validator_index == validator_index)
    {
        registration.pq_data = request.pq_data;
        return Ok(());
    }

    inner
        .validator_pq_registrations
        .push(heze::ValidatorPqRegistration {
            validator_index,
            pq_data: request.pq_data,
        });
    Ok(())
}

/// `process_builder_pq_registration_request` (new in heze).
///
/// Invalid requests are ignored. A pending or active builder can register, as
/// long as the request comes from its execution address and its PQ data is not
/// registered already, by any builder. A builder that has initiated an exit
/// cannot.
///
/// Unlike the validator rule, the uniqueness check does not skip the builder's
/// own entry: a builder's PQ data is the key alone, so re-sending it changes
/// nothing, and either way the request has no effect.
pub fn process_builder_pq_registration_request(
    state: &mut BeaconState,
    request: &heze::BuilderPqRegistrationRequest,
) -> Result<()> {
    let inner = heze_state(state, "process_builder_pq_registration_request")?;
    // The first builder with the key, as the specification's `index` gives it.
    let Some(builder) = inner
        .builders
        .iter()
        .find(|builder| builder.pubkey == request.builder_pubkey)
    else {
        return Ok(());
    };

    // Verify the builder has not initiated an exit.
    if builder.withdrawable_epoch != constants::FAR_FUTURE_EPOCH {
        return Ok(());
    }
    // Verify the request comes from the builder's execution address.
    if builder.execution_address != request.source_address {
        return Ok(());
    }

    // Verify the PQ data is not already registered.
    let taken = inner
        .builder_pq_registrations
        .iter()
        .any(|registration| registration.pq_data == request.pq_data);
    if taken {
        return Ok(());
    }

    // Overwrite an existing registration for this builder.
    if let Some(registration) = inner
        .builder_pq_registrations
        .iter_mut()
        .find(|registration| registration.builder_pubkey == request.builder_pubkey)
    {
        registration.pq_data = request.pq_data;
        return Ok(());
    }

    inner
        .builder_pq_registrations
        .push(heze::BuilderPqRegistration {
            builder_pubkey: request.builder_pubkey,
            pq_data: request.pq_data,
        });
    Ok(())
}

// ---------------------------------------------------------------------------
// Sweep thresholds (EIP-8148)
// ---------------------------------------------------------------------------

/// `process_set_sweep_threshold_request` (new in heze).
///
/// Invalid requests are ignored. A compounding validator that has not
/// initiated an exit sets its threshold from its withdrawal address, to a
/// whole number of increments from `MIN_ACTIVATION_BALANCE` to
/// `MAX_EFFECTIVE_BALANCE_ELECTRA`, and no lower than its current balance:
/// otherwise a validator could lower its threshold to have the sweep pay out
/// at once what the partial withdrawal queue would make it wait for. To
/// lower it below its balance, a validator first withdraws, then sets it.
pub fn process_set_sweep_threshold_request(
    state: &mut BeaconState,
    request: &heze::SetSweepThresholdRequest,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    let Some(index) = pubkey_indices.validator_index(state, &request.validator_pubkey) else {
        return Ok(());
    };
    let validator = state.validator(index)?;

    // Verify the validator has compounding withdrawal credentials.
    if !has_compounding_withdrawal_credential(validator) {
        return Ok(());
    }
    // Verify the request comes from the validator's withdrawal address.
    if withdrawal_address(validator) != request.source_address {
        return Ok(());
    }
    // Verify the validator has not initiated an exit.
    if validator.exit_epoch != constants::FAR_FUTURE_EPOCH {
        return Ok(());
    }
    // Verify the threshold changes.
    if get_sweep_threshold(validator) == request.threshold {
        return Ok(());
    }
    // Verify the threshold is not below the current balance.
    if request.threshold < state.balance(index)? {
        return Ok(());
    }
    // Verify the threshold is a whole number of increments, within range.
    if !request
        .threshold
        .is_multiple_of(preset::EFFECTIVE_BALANCE_INCREMENT)
    {
        return Ok(());
    }
    if request.threshold < preset::MIN_ACTIVATION_BALANCE {
        return Ok(());
    }
    if request.threshold > preset::MAX_EFFECTIVE_BALANCE_ELECTRA {
        return Ok(());
    }

    set_sweep_threshold(state.validator_mut(index)?, request.threshold)
}

// ---------------------------------------------------------------------------
// Deposits
// ---------------------------------------------------------------------------

/// `get_validator_from_deposit` (modified in heze, EIP-8148): electra's, with
/// a new compounding validator's out-of-range sweep threshold replaced by the
/// default, and its first effective balance capped at its sweep threshold
/// rather than its max effective balance.
///
/// Heze has no block deposits (EIP-8015), so its only caller is the pending
/// deposit queue's (`super::epoch::electra::apply_pending_deposit`).
pub fn get_validator_from_deposit(
    pubkey: BlsPubkey,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
) -> Result<Validator> {
    let mut validator = Validator {
        pubkey,
        withdrawal_credentials,
        effective_balance: 0,
        slashed: false,
        activation_eligibility_epoch: constants::FAR_FUTURE_EPOCH,
        activation_epoch: constants::FAR_FUTURE_EPOCH,
        exit_epoch: constants::FAR_FUTURE_EPOCH,
        withdrawable_epoch: constants::FAR_FUTURE_EPOCH,
    };

    // [New in Heze:EIP8148] A threshold out of range is read as the default;
    // this stores what is read, so the credentials always hold a valid one.
    if has_compounding_withdrawal_credential(&validator) {
        let threshold = get_sweep_threshold(&validator);
        set_sweep_threshold(&mut validator, threshold)?;
    }

    // [Modified in Heze:EIP8148] Subtracting the remainder cannot underflow:
    // a modulus is at most the value it divides.
    let sweep_threshold = get_sweep_threshold(&validator);
    validator.effective_balance =
        (amount - amount % preset::EFFECTIVE_BALANCE_INCREMENT).min(sweep_threshold);
    Ok(validator)
}

// ---------------------------------------------------------------------------
// Execution requests
// ---------------------------------------------------------------------------

/// `get_execution_requests_list` (modified in heze): the EIP-7685 encoding of
/// the payload's requests, the two registration lists and the sweep
/// threshold list included. An empty list contributes no element, and the
/// elements come out in ascending type order.
pub fn get_execution_requests_list(requests: &heze::ExecutionRequests) -> Vec<Vec<u8>> {
    let typed: [(u8, bool, Vec<u8>); 8] = [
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
        // [New in Heze:EIP8483]
        (
            constants::VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
            requests.validator_pq_registrations.is_empty(),
            requests.validator_pq_registrations.to_ssz(),
        ),
        // [New in Heze:EIP8483]
        (
            constants::BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
            requests.builder_pq_registrations.is_empty(),
            requests.builder_pq_registrations.to_ssz(),
        ),
        // [New in Heze:EIP8148]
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::constants::{
        BLS_WITHDRAWAL_PREFIX, COMPOUNDING_WITHDRAWAL_PREFIX, ETH1_ADDRESS_WITHDRAWAL_PREFIX,
        FAR_FUTURE_EPOCH,
    };
    use crate::beacon::containers::shared::DepositMessage;
    use crate::beacon::containers::{electra, gloas};
    use crate::beacon::fork::ForkName;
    use crate::beacon::helpers::accessors::{
        get_beacon_proposer_index, get_block_root_at_slot, get_current_epoch, get_randao_mix,
    };
    use crate::beacon::helpers::electra::{g2_point_at_infinity, initiate_validator_exit};
    use crate::beacon::helpers::misc::{compute_deposit_domain, compute_signing_root};
    use crate::beacon::helpers::test_state::{secret_key_for, sign_for, with_validators_at};
    use crate::beacon::primitives::{
        BlsPubkey, BlsSignature, Bytes32, ExecutionAddress, ExecutionBlockHash, Gwei, Root,
    };
    use crate::beacon::stf::block::{BlockProcessingOptions, RandaoVerification};
    use crate::beacon::stf::electra::process_consolidation_request;
    use crate::beacon::stf::epoch::electra::apply_pending_deposit;
    use crate::beacon::stf::gloas::process_builder_exit_request;
    use crate::beacon::stf::{OwnedBlockCaches, process_slots};
    use crate::beacon::upgrade::{upgrade_state, upgrade_to_heze};

    fn inner(state: &mut BeaconState) -> &mut heze::BeaconState {
        match state {
            BeaconState::Heze(inner) => inner,
            _ => unreachable!("a heze state"),
        }
    }

    /// Gives validator `index` its own key and credentials of `prefix` paying
    /// an address of its own, and returns both.
    fn credentialed(
        state: &mut BeaconState,
        index: u64,
        prefix: u8,
    ) -> (BlsPubkey, ExecutionAddress) {
        let address = ExecutionAddress::repeat_byte(index as u8 + 1);
        let pubkey = BlsPubkey([index as u8 + 1; 48]);
        let validator = state.validator_mut(index).unwrap();
        validator.pubkey = pubkey;
        validator.withdrawal_credentials = Bytes32::ZERO;
        validator.withdrawal_credentials.0[0] = prefix;
        validator.withdrawal_credentials.0[12..].copy_from_slice(&address.0);
        (pubkey, address)
    }

    /// PQ data whose key half is `key` and whose other half is `rest`.
    fn pq_data(key: u8, rest: u8) -> heze::PqData {
        let mut data = [rest; 72];
        data[..heze::PQ_PUBKEY_LENGTH].fill(key);
        data
    }

    fn request_for(
        state: &mut BeaconState,
        index: u64,
        prefix: u8,
        data: heze::PqData,
    ) -> heze::ValidatorPqRegistrationRequest {
        let (validator_pubkey, source_address) = credentialed(state, index, prefix);
        heze::ValidatorPqRegistrationRequest {
            source_address,
            validator_pubkey,
            pq_data: data,
        }
    }

    fn register(state: &mut BeaconState, index: u64, prefix: u8, data: heze::PqData) {
        let request = request_for(state, index, prefix, data);
        process_validator_pq_registration_request(state, &request, &PubkeyIndexCache::default())
            .unwrap();
    }

    fn registered(state: &mut BeaconState) -> Vec<(u64, heze::PqData)> {
        inner(state)
            .validator_pq_registrations
            .iter()
            .map(|registration| (registration.validator_index, registration.pq_data))
            .collect()
    }

    // -----------------------------------------------------------------------
    // Validator registrations
    // -----------------------------------------------------------------------

    #[test]
    fn a_validator_with_execution_credentials_that_has_not_exited_registers() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        // BLS credentials have no withdrawal address to send the request from.
        register(&mut state, 0, BLS_WITHDRAWAL_PREFIX, pq_data(0xa0, 1));
        assert!(registered(&mut state).is_empty());
        // An exiting validator cannot register.
        state.validator_mut(1).unwrap().exit_epoch = 5;
        register(
            &mut state,
            1,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa1, 1),
        );
        assert!(registered(&mut state).is_empty());

        // `0x01` and `0x02` credentials both register (consensus-specs #5975).
        register(
            &mut state,
            2,
            ETH1_ADDRESS_WITHDRAWAL_PREFIX,
            pq_data(0xa2, 1),
        );
        register(
            &mut state,
            3,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa3, 1),
        );
        assert_eq!(
            registered(&mut state),
            [(2, pq_data(0xa2, 1)), (3, pq_data(0xa3, 1))]
        );
    }

    #[test]
    fn a_request_from_another_address_or_for_an_unknown_key_is_ignored() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        let mut request = request_for(
            &mut state,
            0,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa0, 1),
        );
        let caches = PubkeyIndexCache::default();

        let mut from_elsewhere = request.clone();
        from_elsewhere.source_address = ExecutionAddress::repeat_byte(0xee);
        process_validator_pq_registration_request(&mut state, &from_elsewhere, &caches).unwrap();
        assert!(registered(&mut state).is_empty());

        request.validator_pubkey = BlsPubkey([0x77; 48]);
        process_validator_pq_registration_request(&mut state, &request, &caches).unwrap();
        assert!(registered(&mut state).is_empty());
    }

    /// The key is the first 36 bytes (consensus-specs #5980), not 32: two keys
    /// that share their first 32 bytes and differ in the next four are two
    /// keys, and a third that matches one of them in all 36 is refused.
    #[test]
    fn the_key_is_the_first_36_bytes() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        let compounding = COMPOUNDING_WITHDRAWAL_PREFIX;
        let with_key_tail = |tail: u8, rest: u8| {
            let mut data = pq_data(0xa0, rest);
            data[32..heze::PQ_PUBKEY_LENGTH].fill(tail);
            data
        };
        register(&mut state, 0, compounding, with_key_tail(1, 7));
        register(&mut state, 1, compounding, with_key_tail(2, 7));
        assert_eq!(
            registered(&mut state),
            [(0, with_key_tail(1, 7)), (1, with_key_tail(2, 7))]
        );
        // Bytes past the key do not tell two keys apart.
        register(&mut state, 2, compounding, with_key_tail(1, 8));
        assert_eq!(registered(&mut state).len(), 2);
    }

    /// The key (the first 36 bytes) must be new among the *other* validators;
    /// the rest of the material may repeat, and a validator may replace its
    /// own under the key it already holds (consensus-specs #5956).
    #[test]
    fn a_key_is_unique_across_validators_and_its_owner_may_update_the_rest() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        let compounding = COMPOUNDING_WITHDRAWAL_PREFIX;
        register(&mut state, 0, compounding, pq_data(0xa0, 7));
        // Another validator cannot take a key already registered.
        register(&mut state, 1, compounding, pq_data(0xa0, 8));
        assert_eq!(registered(&mut state), [(0, pq_data(0xa0, 7))]);

        // Its owner keeps the key and replaces the second half.
        register(&mut state, 0, compounding, pq_data(0xa0, 9));
        assert_eq!(registered(&mut state), [(0, pq_data(0xa0, 9))]);

        // The second half may repeat across validators, and a validator may
        // move to a new key; either way it keeps its one entry, in place.
        register(&mut state, 1, compounding, pq_data(0xa1, 9));
        register(&mut state, 0, compounding, pq_data(0xa2, 9));
        assert_eq!(
            registered(&mut state),
            [(0, pq_data(0xa2, 9)), (1, pq_data(0xa1, 9))]
        );
        // The key validator 0 gave up is free again, and the one validator 1
        // holds is still taken.
        register(&mut state, 2, compounding, pq_data(0xa1, 1));
        register(&mut state, 2, compounding, pq_data(0xa0, 1));
        assert_eq!(registered(&mut state).len(), 3);
        assert_eq!(registered(&mut state)[2], (2, pq_data(0xa0, 1)));
    }

    #[test]
    fn an_exit_removes_the_validators_registration_for_good() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        let config = Config::active();
        for index in 0..3 {
            register(
                &mut state,
                index,
                COMPOUNDING_WITHDRAWAL_PREFIX,
                pq_data(0xa0 + index as u8, 1),
            );
        }
        initiate_validator_exit(&mut state, 1, &config, None).unwrap();
        assert_ne!(state.validator(1).unwrap().exit_epoch, FAR_FUTURE_EPOCH);
        // The others keep theirs, in order.
        assert_eq!(
            registered(&mut state),
            [(0, pq_data(0xa0, 1)), (2, pq_data(0xa2, 1))]
        );
        // A second call, for a validator already exiting, removes nothing.
        initiate_validator_exit(&mut state, 1, &config, None).unwrap();
        assert_eq!(registered(&mut state).len(), 2);
        // And the exited validator cannot register again.
        register(
            &mut state,
            1,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xb1, 1),
        );
        assert_eq!(registered(&mut state).len(), 2);
    }

    /// The same exit on a gloas state changes nothing but the validator: the
    /// shared code path has no registration to touch there.
    #[test]
    fn an_exit_before_heze_has_no_registration_to_remove() {
        let mut state = with_validators_at(ForkName::Gloas, 8);
        initiate_validator_exit(&mut state, 1, &Config::active(), None).unwrap();
        assert_ne!(state.validator(1).unwrap().exit_epoch, FAR_FUTURE_EPOCH);
    }

    #[test]
    fn a_consolidation_removes_the_sources_registration() {
        // 200 validators: the minimal config's churn then leaves balance for
        // consolidations (see electra's own consolidation test).
        let mut state = with_validators_at(ForkName::Heze, 200);
        let mut config = Config::minimal();
        config.shard_committee_period = 0;
        register(
            &mut state,
            0,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa0, 1),
        );
        register(
            &mut state,
            1,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa1, 1),
        );
        let (source_pubkey, source_address) =
            credentialed(&mut state, 0, COMPOUNDING_WITHDRAWAL_PREFIX);
        let target_pubkey = state.validator(1).unwrap().pubkey;

        let request = electra::ConsolidationRequest {
            source_address,
            source_pubkey,
            target_pubkey,
        };
        process_consolidation_request(
            &mut state,
            &request,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        assert_ne!(
            state.validator(0).unwrap().exit_epoch,
            FAR_FUTURE_EPOCH,
            "the consolidation must have been initiated"
        );
        assert_eq!(registered(&mut state), [(1, pq_data(0xa1, 1))]);
    }

    // -----------------------------------------------------------------------
    // Builder registrations
    // -----------------------------------------------------------------------

    fn builder(seed: u8) -> gloas::Builder {
        gloas::Builder {
            pubkey: BlsPubkey([seed; 48]),
            version: constants::PAYLOAD_BUILDER_VERSION,
            execution_address: ExecutionAddress::repeat_byte(seed),
            balance: 1_000_000_000,
            deposit_epoch: 0,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
        }
    }

    fn builder_request(seed: u8) -> heze::BuilderPqRegistrationRequest {
        heze::BuilderPqRegistrationRequest {
            source_address: ExecutionAddress::repeat_byte(seed),
            builder_pubkey: BlsPubkey([seed; 48]),
            pq_data: [0xc0 + seed; 36],
        }
    }

    fn registered_builders(state: &mut BeaconState) -> Vec<(BlsPubkey, heze::BuilderPqData)> {
        inner(state)
            .builder_pq_registrations
            .iter()
            .map(|registration| (registration.builder_pubkey, registration.pq_data))
            .collect()
    }

    #[test]
    fn a_builder_registers_from_its_own_address_with_data_no_builder_holds() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        inner(&mut state).builders = vec![builder(1), builder(2)].into();

        // An unknown key, and a request from another address, are ignored.
        process_builder_pq_registration_request(&mut state, &builder_request(9)).unwrap();
        let from_elsewhere = heze::BuilderPqRegistrationRequest {
            source_address: ExecutionAddress::repeat_byte(0xee),
            ..builder_request(1)
        };
        process_builder_pq_registration_request(&mut state, &from_elsewhere).unwrap();
        assert!(registered_builders(&mut state).is_empty());

        process_builder_pq_registration_request(&mut state, &builder_request(1)).unwrap();
        // Data another builder registered is refused.
        let taken = heze::BuilderPqRegistrationRequest {
            pq_data: builder_request(1).pq_data,
            ..builder_request(2)
        };
        process_builder_pq_registration_request(&mut state, &taken).unwrap();
        assert_eq!(
            registered_builders(&mut state),
            [(BlsPubkey([1; 48]), [0xc1; 36])]
        );

        // A builder replaces its own data, keeping its one entry.
        let replaced = heze::BuilderPqRegistrationRequest {
            pq_data: [0xdd; 36],
            ..builder_request(1)
        };
        process_builder_pq_registration_request(&mut state, &replaced).unwrap();
        assert_eq!(
            registered_builders(&mut state),
            [(BlsPubkey([1; 48]), [0xdd; 36])]
        );
    }

    #[test]
    fn a_builder_exit_removes_its_registration_for_good() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        let config = Config::active();
        let state_inner = inner(&mut state);
        state_inner.builders = vec![builder(1), builder(2)].into();
        // Both builders' placement is finalized, so both are active.
        state_inner.finalized_checkpoint.epoch = 1;
        process_builder_pq_registration_request(&mut state, &builder_request(1)).unwrap();
        process_builder_pq_registration_request(&mut state, &builder_request(2)).unwrap();
        assert_eq!(registered_builders(&mut state).len(), 2);

        let exit = gloas::BuilderExitRequest {
            source_address: ExecutionAddress::repeat_byte(1),
            pubkey: BlsPubkey([1; 48]),
        };
        process_builder_exit_request(&mut state, &exit, &config).unwrap();
        assert_ne!(
            inner(&mut state).builders[0].withdrawable_epoch,
            FAR_FUTURE_EPOCH
        );
        assert_eq!(
            registered_builders(&mut state),
            [(BlsPubkey([2; 48]), [0xc2; 36])]
        );

        // The exited builder cannot register again, with new data either.
        let again = heze::BuilderPqRegistrationRequest {
            pq_data: [0xee; 36],
            ..builder_request(1)
        };
        process_builder_pq_registration_request(&mut state, &again).unwrap();
        assert_eq!(registered_builders(&mut state).len(), 1);
    }

    // -----------------------------------------------------------------------
    // Parent execution payload
    // -----------------------------------------------------------------------

    /// A full parent from before the fork committed to gloas's requests type;
    /// one from after it, to heze's.
    #[test]
    fn a_pre_fork_parents_requests_are_checked_against_the_gloas_type() {
        let slots_per_epoch = preset::slots_per_epoch();
        let fork_epoch = 4;
        let config = Config::active().with_fork_epoch(ForkName::Heze, fork_epoch);

        let requests = heze::ExecutionRequests::default();
        let heze_root = requests.hash_tree_root();
        let gloas_root = gloas::ExecutionRequests::default().hash_tree_root();
        assert_ne!(heze_root, gloas_root, "the two types commit differently");

        let parent_hash = ExecutionBlockHash::repeat_byte(0x42);
        let run = |parent_slot: u64, committed, requests: &heze::ExecutionRequests| {
            let mut state = with_validators_at(ForkName::Heze, 8);
            let state_inner = inner(&mut state);
            state_inner.slot = fork_epoch * slots_per_epoch + 1;
            state_inner.latest_execution_payload_bid.slot = parent_slot;
            state_inner.latest_execution_payload_bid.block_hash = parent_hash;
            state_inner
                .latest_execution_payload_bid
                .execution_requests_root = committed;
            let mut block = heze::BeaconBlock::default();
            // The bid builds on the parent's payload: the parent was FULL.
            block
                .body
                .signed_execution_payload_bid
                .message
                .parent_block_hash = parent_hash;
            block.body.parent_execution_requests = requests.clone();
            process_parent_execution_payload(
                &mut state,
                &block,
                &config,
                &ActiveBalanceCache::default(),
                &PubkeyIndexCache::default(),
            )
        };

        let pre_fork = fork_epoch * slots_per_epoch - 1;
        let post_fork = fork_epoch * slots_per_epoch;
        run(pre_fork, gloas_root, &requests).unwrap();
        assert!(run(pre_fork, heze_root, &requests).is_err());
        run(post_fork, heze_root, &requests).unwrap();
        assert!(run(post_fork, gloas_root, &requests).is_err());

        // A pre-fork payload cannot have carried a PQ registration.
        let mut with_registration = requests.clone();
        with_registration.validator_pq_registrations = vec![heze::ValidatorPqRegistrationRequest {
            source_address: Default::default(),
            validator_pubkey: BlsPubkey([9; 48]),
            pq_data: pq_data(1, 1),
        }]
        .into();
        assert!(run(pre_fork, gloas_root, &with_registration).is_err());
        let mut with_registration = requests.clone();
        with_registration.builder_pq_registrations = vec![heze::BuilderPqRegistrationRequest {
            source_address: Default::default(),
            builder_pubkey: BlsPubkey([9; 48]),
            pq_data: [1; 36],
        }]
        .into();
        assert!(run(pre_fork, gloas_root, &with_registration).is_err());
        // Nor a set sweep threshold request (EIP-8148).
        let mut with_sweep_threshold = requests.clone();
        with_sweep_threshold.sweep_thresholds = vec![sweep_threshold_request(9, 64)].into();
        assert!(run(pre_fork, gloas_root, &with_sweep_threshold).is_err());
        // One from after the fork may, against heze's container.
        run(
            post_fork,
            with_sweep_threshold.hash_tree_root(),
            &with_sweep_threshold,
        )
        .unwrap();
    }

    #[test]
    fn an_empty_parent_carries_no_requests() {
        let config = Config::active();
        let mut state = with_validators_at(ForkName::Heze, 8);
        inner(&mut state).latest_execution_payload_bid.block_hash =
            ExecutionBlockHash::repeat_byte(0x42);
        // The bid's parent hash is not the parent bid's block hash: EMPTY.
        let mut block = heze::BeaconBlock::default();
        let caches = (ActiveBalanceCache::default(), PubkeyIndexCache::default());
        process_parent_execution_payload(&mut state, &block, &config, &caches.0, &caches.1)
            .unwrap();

        block
            .body
            .parent_execution_requests
            .builder_pq_registrations
            .push(builder_request(1));
        let err =
            process_parent_execution_payload(&mut state, &block, &config, &caches.0, &caches.1);
        assert!(err.is_err());
    }

    /// The two registration lists are progressive, so nothing but this
    /// function bounds them.
    #[test]
    fn a_payload_past_either_registration_limit_is_rejected() {
        let config = Config::active();
        let caches = (ActiveBalanceCache::default(), PubkeyIndexCache::default());
        let validator_request = heze::ValidatorPqRegistrationRequest {
            source_address: Default::default(),
            validator_pubkey: BlsPubkey([0x77; 48]),
            pq_data: pq_data(1, 1),
        };
        let apply = |requests: &heze::ExecutionRequests| {
            let mut state = with_validators_at(ForkName::Heze, 8);
            apply_parent_execution_payload(&mut state, requests, &config, &caches.0, &caches.1)
        };

        let limit = preset::MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD as usize;
        let mut requests = heze::ExecutionRequests {
            validator_pq_registrations: vec![validator_request.clone(); limit].into(),
            ..Default::default()
        };
        apply(&requests).unwrap();
        requests.validator_pq_registrations.push(validator_request);
        assert!(apply(&requests).is_err());

        let limit = preset::MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD as usize;
        let mut requests = heze::ExecutionRequests {
            builder_pq_registrations: vec![builder_request(1); limit].into(),
            ..Default::default()
        };
        apply(&requests).unwrap();
        requests.builder_pq_registrations.push(builder_request(1));
        assert!(apply(&requests).is_err());

        // EIP-8148: 16 set sweep threshold requests, and not 17.
        let limit = preset::MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD as usize;
        assert_eq!(limit, 16);
        let mut requests = heze::ExecutionRequests {
            sweep_thresholds: vec![sweep_threshold_request(0x77, 64); limit].into(),
            ..Default::default()
        };
        apply(&requests).unwrap();
        requests
            .sweep_thresholds
            .push(sweep_threshold_request(0x77, 64));
        assert!(apply(&requests).is_err());
    }

    #[test]
    fn the_requests_list_carries_the_two_registration_types_last() {
        let mut requests = heze::ExecutionRequests::default();
        assert!(get_execution_requests_list(&requests).is_empty());

        requests.builder_pq_registrations.push(builder_request(1));
        requests
            .validator_pq_registrations
            .push(heze::ValidatorPqRegistrationRequest {
                source_address: Default::default(),
                validator_pubkey: BlsPubkey([7; 48]),
                pq_data: pq_data(1, 2),
            });
        requests.builder_exits.push(gloas::BuilderExitRequest {
            source_address: Default::default(),
            pubkey: BlsPubkey([1; 48]),
        });
        let list = get_execution_requests_list(&requests);
        let types: Vec<u8> = list.iter().map(|element| element[0]).collect();
        assert_eq!(
            types,
            [
                constants::BUILDER_EXIT_REQUEST_TYPE,
                constants::VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
                constants::BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
            ]
        );
        assert_eq!((types[1], types[2]), (0x05, 0x06));
        // One 140-byte validator record and one 104-byte builder record, as
        // the predeploy contracts return them.
        assert_eq!(list[1].len(), 1 + 140);
        assert_eq!(list[2].len(), 1 + 104);
        assert_eq!(list[1][1..], requests.validator_pq_registrations.to_ssz());

        // EIP-8148's kind comes after both, as two 76-byte records.
        requests
            .sweep_thresholds
            .push(sweep_threshold_request(1, 64));
        requests
            .sweep_thresholds
            .push(sweep_threshold_request(2, 128));
        let list = get_execution_requests_list(&requests);
        let types: Vec<u8> = list.iter().map(|element| element[0]).collect();
        assert_eq!(
            types,
            [
                constants::BUILDER_EXIT_REQUEST_TYPE,
                constants::VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
                constants::BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
                constants::SWEEP_THRESHOLD_REQUEST_TYPE,
            ]
        );
        assert_eq!(types[3], 0x07);
        assert_eq!(list[3].len(), 1 + 2 * 76);
        assert_eq!(list[3][1..], requests.sweep_thresholds.to_ssz());

        // Alone, it is the only element.
        let only = heze::ExecutionRequests {
            sweep_thresholds: vec![sweep_threshold_request(1, 64)].into(),
            ..Default::default()
        };
        let list = get_execution_requests_list(&only);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0][0], constants::SWEEP_THRESHOLD_REQUEST_TYPE);
    }

    // -----------------------------------------------------------------------
    // EIP-8148: sweep thresholds
    // -----------------------------------------------------------------------

    const ETH: Gwei = 1_000_000_000;

    /// A set sweep threshold request naming the key `[key; 48]` from the
    /// address of `key`s, which is what [`credentialed`] gives validator
    /// `key - 1`.
    fn sweep_threshold_request(key: u8, threshold_eth: u64) -> heze::SetSweepThresholdRequest {
        heze::SetSweepThresholdRequest {
            source_address: ExecutionAddress::repeat_byte(key),
            validator_pubkey: BlsPubkey([key; 48]),
            threshold: threshold_eth * ETH,
        }
    }

    /// Gives validator `index` credentials of `prefix` (bytes 1 and 2 zero)
    /// and returns its request to set `threshold`.
    fn sweep_request_for(
        state: &mut BeaconState,
        index: u64,
        prefix: u8,
        threshold: Gwei,
    ) -> heze::SetSweepThresholdRequest {
        let (validator_pubkey, source_address) = credentialed(state, index, prefix);
        heze::SetSweepThresholdRequest {
            source_address,
            validator_pubkey,
            threshold,
        }
    }

    fn set_threshold(state: &mut BeaconState, request: &heze::SetSweepThresholdRequest) {
        process_set_sweep_threshold_request(state, request, &PubkeyIndexCache::default()).unwrap();
    }

    fn threshold_of(state: &BeaconState, index: u64) -> Gwei {
        get_sweep_threshold(state.validator(index).unwrap())
    }

    /// Credentials of `prefix` with `increments` in bytes 1 and 2, a marker
    /// in the reserved bytes and an address of `0xab`s.
    fn credentials_with(prefix: u8, increments: u16) -> Bytes32 {
        let mut credentials = Bytes32::ZERO;
        credentials.0[0] = prefix;
        credentials.0[1..3].copy_from_slice(&increments.to_le_bytes());
        credentials.0[3..12].fill(0x5c);
        credentials.0[12..].fill(0xab);
        credentials
    }

    /// Gives validator `index` `credentials`, `effective` and `balance`.
    fn set_validator(
        state: &mut BeaconState,
        index: u64,
        credentials: Bytes32,
        effective: Gwei,
        balance: Gwei,
    ) {
        let validator = state.validator_mut(index).unwrap();
        validator.withdrawal_credentials = credentials;
        validator.effective_balance = effective;
        *state.balance_mut(index).unwrap() = balance;
    }

    #[test]
    fn a_compounding_validator_sets_its_threshold_up_and_down() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        *state.balance_mut(0).unwrap() = 64 * ETH;
        let request = sweep_request_for(&mut state, 0, COMPOUNDING_WITHDRAWAL_PREFIX, 64 * ETH);
        // Bytes 1 and 2 are zero, which reads as the default.
        assert_eq!(
            threshold_of(&state, 0),
            preset::MAX_EFFECTIVE_BALANCE_ELECTRA
        );
        let before = state.validator(0).unwrap().withdrawal_credentials;

        // Down to the balance itself.
        set_threshold(&mut state, &request);
        assert_eq!(threshold_of(&state, 0), 64 * ETH);
        // Up.
        let raise = heze::SetSweepThresholdRequest {
            threshold: 128 * ETH,
            ..request.clone()
        };
        set_threshold(&mut state, &raise);
        assert_eq!(threshold_of(&state, 0), 128 * ETH);
        // Down again, still no lower than the balance.
        set_threshold(&mut state, &request);
        assert_eq!(threshold_of(&state, 0), 64 * ETH);
        // Back to the default, now stored explicitly.
        let default = heze::SetSweepThresholdRequest {
            threshold: preset::MAX_EFFECTIVE_BALANCE_ELECTRA,
            ..request
        };
        set_threshold(&mut state, &default);
        let after = state.validator(0).unwrap().withdrawal_credentials;
        assert_eq!(after.0[1..3], [0x00, 0x08]);
        assert_eq!(after.0[0], before.0[0]);
        assert_eq!(
            after.0[3..],
            before.0[3..],
            "reserved bytes and address kept"
        );
    }

    #[test]
    fn an_invalid_sweep_threshold_request_is_ignored() {
        // Validator 0: compounding, holding 64 ETH, at the default threshold;
        // the request sets 128 ETH and, as built, is valid.
        let setup = || {
            let mut state = with_validators_at(ForkName::Heze, 8);
            *state.balance_mut(0).unwrap() = 64 * ETH;
            let request =
                sweep_request_for(&mut state, 0, COMPOUNDING_WITHDRAWAL_PREFIX, 128 * ETH);
            (state, request)
        };
        let ignored = |mut state: BeaconState, request: heze::SetSweepThresholdRequest| {
            let before = state.validator(0).unwrap().clone();
            set_threshold(&mut state, &request);
            assert_eq!(state.validator(0).unwrap(), &before, "{request:?}");
        };
        let (mut state, request) = setup();
        set_threshold(&mut state, &request);
        assert_eq!(
            threshold_of(&state, 0),
            128 * ETH,
            "the base request is valid"
        );

        // An unknown key.
        let (state, request) = setup();
        ignored(
            state,
            heze::SetSweepThresholdRequest {
                validator_pubkey: BlsPubkey([0x77; 48]),
                ..request
            },
        );
        // Credentials that are not compounding.
        for prefix in [BLS_WITHDRAWAL_PREFIX, ETH1_ADDRESS_WITHDRAWAL_PREFIX] {
            let (mut state, request) = setup();
            credentialed(&mut state, 0, prefix);
            ignored(state, request);
        }
        // From another address.
        let (state, request) = setup();
        ignored(
            state,
            heze::SetSweepThresholdRequest {
                source_address: ExecutionAddress::repeat_byte(0xee),
                ..request
            },
        );
        // An exiting validator.
        let (mut state, request) = setup();
        state.validator_mut(0).unwrap().exit_epoch = 5;
        ignored(state, request);
        // The threshold it already has. Bytes 1 and 2 are zero, read as the
        // default, so asking for the default writes nothing.
        let (state, request) = setup();
        ignored(
            state,
            heze::SetSweepThresholdRequest {
                threshold: preset::MAX_EFFECTIVE_BALANCE_ELECTRA,
                ..request
            },
        );
        // Below the balance.
        let (mut state, request) = setup();
        *state.balance_mut(0).unwrap() = 128 * ETH + 1;
        ignored(state, request);
        // Not a whole number of increments.
        let (state, request) = setup();
        ignored(
            state,
            heze::SetSweepThresholdRequest {
                threshold: 128 * ETH + 1,
                ..request
            },
        );
        // Below `MIN_ACTIVATION_BALANCE`, though above the balance; the
        // minimum itself is accepted.
        let (mut state, request) = setup();
        *state.balance_mut(0).unwrap() = 10 * ETH;
        let minimum = heze::SetSweepThresholdRequest {
            threshold: preset::MIN_ACTIVATION_BALANCE,
            ..request.clone()
        };
        let below = heze::SetSweepThresholdRequest {
            threshold: preset::MIN_ACTIVATION_BALANCE - ETH,
            ..request
        };
        ignored(state.clone(), below);
        set_threshold(&mut state, &minimum);
        assert_eq!(threshold_of(&state, 0), preset::MIN_ACTIVATION_BALANCE);
        // Above `MAX_EFFECTIVE_BALANCE_ELECTRA`.
        let (state, request) = setup();
        ignored(
            state,
            heze::SetSweepThresholdRequest {
                threshold: preset::MAX_EFFECTIVE_BALANCE_ELECTRA + ETH,
                ..request
            },
        );
    }

    /// A pending deposit creating a compounding validator keeps the valid
    /// threshold its credentials carry, and its first effective balance is
    /// capped at it.
    #[test]
    fn a_new_compounding_validator_is_capped_at_the_threshold_it_deposited_with() {
        let config = Config::active();
        let mut state = with_validators_at(ForkName::Heze, 8);
        let credentials = credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, 128);
        let deposit = signed_deposit_with_credentials(40, credentials, 200 * ETH, &config);

        apply_pending_deposit(&mut state, &deposit, &config).unwrap();

        let validator = state.validator(8).unwrap();
        assert_eq!(validator.withdrawal_credentials, credentials);
        assert_eq!(validator.effective_balance, 128 * ETH);
        assert_eq!(state.balance(8).unwrap(), 200 * ETH);
    }

    /// One whose credentials carry an out-of-range threshold (zero
    /// included) has it replaced by the default.
    #[test]
    fn a_new_compounding_validators_out_of_range_threshold_becomes_the_default() {
        let config = Config::active();
        for (key, increments) in [(41, 0), (42, 31), (43, 2049), (44, u16::MAX)] {
            let mut state = with_validators_at(ForkName::Heze, 8);
            let credentials = credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, increments);
            let deposit = signed_deposit_with_credentials(key, credentials, 3000 * ETH, &config);

            apply_pending_deposit(&mut state, &deposit, &config).unwrap();

            let validator = state.validator(8).unwrap();
            let stored = validator.withdrawal_credentials;
            assert_eq!(stored.0[1..3], [0x00, 0x08], "{increments}");
            assert_eq!(stored.0[0], credentials.0[0]);
            assert_eq!(stored.0[3..], credentials.0[3..]);
            assert_eq!(
                validator.effective_balance,
                preset::MAX_EFFECTIVE_BALANCE_ELECTRA
            );
        }
    }

    /// A `0x01` validator's bytes 1 and 2 are not a threshold: they are kept,
    /// and it is capped at `MIN_ACTIVATION_BALANCE` as before. And before heze
    /// a compounding validator's are not one either.
    #[test]
    fn only_a_heze_compounding_deposit_reads_a_threshold() {
        let config = Config::active();
        let eth1 = credentials_with(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 128);
        let mut state = with_validators_at(ForkName::Heze, 8);
        let deposit = signed_deposit_with_credentials(45, eth1, 200 * ETH, &config);
        apply_pending_deposit(&mut state, &deposit, &config).unwrap();
        let validator = state.validator(8).unwrap();
        assert_eq!(validator.withdrawal_credentials, eth1);
        assert_eq!(validator.effective_balance, preset::MIN_ACTIVATION_BALANCE);

        let compounding = credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, 128);
        let mut state = with_validators_at(ForkName::Gloas, 8);
        let deposit = signed_deposit_with_credentials(46, compounding, 200 * ETH, &config);
        apply_pending_deposit(&mut state, &deposit, &config).unwrap();
        let validator = state.validator(8).unwrap();
        assert_eq!(validator.withdrawal_credentials, compounding);
        assert_eq!(validator.effective_balance, 200 * ETH);
    }

    /// Heze's `get_validator_from_deposit` on its own: the rest of the new
    /// validator is electra's.
    #[test]
    fn heze_builds_a_new_validator_as_electra_does_but_for_the_threshold() {
        let pubkey = BlsPubkey([3; 48]);
        let eth1 = credentials_with(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 128);
        let built = get_validator_from_deposit(pubkey, eth1, 40 * ETH + 7).unwrap();
        let electra_built =
            crate::beacon::stf::electra::get_validator_from_deposit(pubkey, eth1, 40 * ETH + 7);
        assert_eq!(built, electra_built);

        let compounding = credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, 64);
        let built = get_validator_from_deposit(pubkey, compounding, 100 * ETH + 7).unwrap();
        assert_eq!(built.effective_balance, 64 * ETH);
        assert_eq!(built.withdrawal_credentials, compounding);
        assert_eq!(built.activation_eligibility_epoch, FAR_FUTURE_EPOCH);
        assert!(!built.slashed);
        // A deposit below the threshold is rounded down to an increment.
        let built = get_validator_from_deposit(pubkey, compounding, 40 * ETH + 7).unwrap();
        assert_eq!(built.effective_balance, 40 * ETH);
    }

    /// Effective balances follow balances up to the sweep threshold, with the
    /// usual hysteresis: a validator inside the band keeps its effective
    /// balance even above a threshold it has just lowered.
    #[test]
    fn the_effective_balance_is_capped_at_the_sweep_threshold() {
        let compounding = |increments| credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, increments);
        let run = |fork| {
            let mut state = with_validators_at(fork, 8);
            // (index, credentials, effective, balance)
            let cases = [
                // Up past the threshold: capped at it.
                (0, compounding(128), 32 * ETH, 200 * ETH),
                // At the threshold, the balance inside the band.
                (1, compounding(128), 128 * ETH, 129 * ETH),
                // Down, below the threshold.
                (2, compounding(128), 128 * ETH, 100 * ETH),
                // A threshold lowered below the effective balance, the balance
                // inside the band: nothing moves.
                (3, compounding(64), 128 * ETH, 128 * ETH),
                // The same, the balance outside the band: down to the threshold.
                (4, compounding(64), 128 * ETH, 126 * ETH),
                // `0x01`: `MIN_ACTIVATION_BALANCE`, whatever bytes 1 and 2 hold.
                (
                    5,
                    credentials_with(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 128),
                    32 * ETH,
                    200 * ETH,
                ),
            ];
            for (index, credentials, effective, balance) in cases {
                set_validator(&mut state, index, credentials, effective, balance);
            }
            crate::beacon::stf::epoch::electra::process_effective_balance_updates(&mut state)
                .unwrap();
            (0..6)
                .map(|index| state.validator(index).unwrap().effective_balance / ETH)
                .collect::<Vec<_>>()
        };

        assert_eq!(run(ForkName::Heze), [128, 128, 100, 128, 64, 32]);
        // Before heze the bytes are no threshold: `MAX_EFFECTIVE_BALANCE_ELECTRA`.
        assert_eq!(run(ForkName::Gloas), [200, 128, 100, 128, 126, 32]);
    }

    /// The same cap through heze's epoch driver (gloas's), at an epoch
    /// boundary.
    #[test]
    fn heze_epoch_processing_caps_effective_balances_at_the_sweep_threshold() {
        let config = Config::mainnet();
        let run = |fork| {
            let mut state = with_validators_at(fork, 64);
            let credentials = credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, 128);
            set_validator(&mut state, 0, credentials, 32 * ETH, 200 * ETH);
            state.apply_pending_mutations();
            let target = state.slot() + preset::slots_per_epoch();
            process_slots(&mut state, target, &config).unwrap();
            state.validator(0).unwrap().effective_balance
        };
        assert_eq!(run(ForkName::Heze), 128 * ETH);
        assert!(run(ForkName::Gloas) > 128 * ETH);
    }

    /// The sweep leaves a validator its threshold, and takes from one whose
    /// effective balance is above it (the predicate's `>=`).
    #[test]
    fn the_sweep_leaves_the_sweep_threshold() {
        let compounding = credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, 128);
        let sweep = |fork| {
            let mut state = with_validators_at(fork, 8);
            // (index, credentials, effective, balance)
            let cases = [
                (0, compounding, 128 * ETH, 150 * ETH),
                (1, compounding, 200 * ETH, 150 * ETH),
                // No excess.
                (2, compounding, 128 * ETH, 128 * ETH),
                // The effective balance below the threshold.
                (3, compounding, 127 * ETH, 150 * ETH),
                // `0x01`: swept down to `MIN_ACTIVATION_BALANCE`.
                (
                    4,
                    credentials_with(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 128),
                    32 * ETH,
                    33 * ETH,
                ),
            ];
            for (index, credentials, effective, balance) in cases {
                set_validator(&mut state, index, credentials, effective, balance);
            }
            let (withdrawals, _, _) =
                crate::beacon::stf::electra::get_validators_sweep_withdrawals(&state, 0, &[])
                    .unwrap();
            withdrawals
                .iter()
                .map(|withdrawal| {
                    assert_eq!(withdrawal.address, ExecutionAddress::repeat_byte(0xab));
                    (withdrawal.validator_index, withdrawal.amount / ETH)
                })
                .collect::<Vec<_>>()
        };

        assert_eq!(sweep(ForkName::Heze), [(0, 22), (1, 22), (4, 1)]);
        // Before heze a compounding validator is swept only down from
        // `MAX_EFFECTIVE_BALANCE_ELECTRA`, at it.
        assert_eq!(sweep(ForkName::Gloas), [(4, 1)]);
    }

    /// The upgrade writes the default threshold into every compounding
    /// validator's credentials, whatever bytes 1 and 2 held, and touches no
    /// other validator.
    #[test]
    fn the_upgrade_stores_the_default_threshold_of_every_compounding_validator() {
        let config = Config::active();
        let mut gloas_state = with_validators_at(ForkName::Gloas, 8);
        let credentials = [
            credentials_with(BLS_WITHDRAWAL_PREFIX, 128),
            credentials_with(ETH1_ADDRESS_WITHDRAWAL_PREFIX, 128),
            credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, 128),
            credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, 0),
            credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, 2048),
            credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, u16::MAX),
        ];
        for (index, credentials) in credentials.iter().enumerate() {
            gloas_state
                .validator_mut(index as u64)
                .unwrap()
                .withdrawal_credentials = *credentials;
        }
        gloas_state.apply_pending_mutations();

        let heze_state = upgrade_to_heze(&gloas_state, &config).unwrap();

        for (index, before) in credentials.iter().enumerate() {
            let after = heze_state
                .validator(index as u64)
                .unwrap()
                .withdrawal_credentials;
            if before.0[0] == COMPOUNDING_WITHDRAWAL_PREFIX {
                assert_eq!(after.0[1..3], [0x00, 0x08], "validator {index}");
                assert_eq!(after.0[0], before.0[0]);
                assert_eq!(after.0[3..], before.0[3..]);
            } else {
                assert_eq!(after, *before, "validator {index}");
            }
        }
        // Validators 6 and 7 kept the test state's all-zero credentials.
        for index in 6..8 {
            assert_eq!(
                heze_state.validator(index).unwrap(),
                gloas_state.validator(index).unwrap()
            );
        }

        // A registry whose compounding validators already hold the default
        // comes through unchanged.
        let mut gloas_state = with_validators_at(ForkName::Gloas, 8);
        gloas_state.validator_mut(2).unwrap().withdrawal_credentials =
            credentials_with(COMPOUNDING_WITHDRAWAL_PREFIX, 2048);
        gloas_state.apply_pending_mutations();
        let heze_state = upgrade_to_heze(&gloas_state, &config).unwrap();
        assert_eq!(heze_state.validators_root(), gloas_state.validators_root());
    }

    /// A whole heze block whose parent's payload carries a set sweep
    /// threshold request.
    #[test]
    fn a_block_applies_the_sweep_threshold_its_parents_payload_carried() {
        let config = Config::mainnet();
        let mut state = state_with_a_full_parent(
            &config,
            0,
            heze::ExecutionRequests::default().hash_tree_root(),
        );
        let request = sweep_request_for(&mut state, 4, COMPOUNDING_WITHDRAWAL_PREFIX, 64 * ETH);
        let requests = heze::ExecutionRequests {
            sweep_thresholds: vec![request].into(),
            ..Default::default()
        };
        let parent_slot = state.slot() - 1;
        {
            let state_inner = inner(&mut state);
            state_inner.latest_execution_payload_bid.slot = parent_slot;
            state_inner
                .latest_execution_payload_bid
                .execution_requests_root = requests.hash_tree_root();
        }
        state.apply_pending_mutations();
        let config = config.with_fork_epoch(ForkName::Heze, 0);
        assert_eq!(
            threshold_of(&state, 4),
            preset::MAX_EFFECTIVE_BALANCE_ELECTRA
        );
        let block = block_on_the_parents_payload(&state, requests);

        process(&mut state, &block, &config).unwrap();

        assert_eq!(threshold_of(&state, 4), 64 * ETH);
    }

    // -----------------------------------------------------------------------
    // EIP-8365
    // -----------------------------------------------------------------------

    /// A pending deposit for `key_index`'s key, validly signed.
    fn signed_pending_deposit(
        key_index: usize,
        prefix: u8,
        amount: Gwei,
        config: &Config,
    ) -> electra::PendingDeposit {
        let mut withdrawal_credentials = Bytes32::ZERO;
        withdrawal_credentials.0[0] = prefix;
        signed_deposit_with_credentials(key_index, withdrawal_credentials, amount, config)
    }

    /// A pending deposit for `key_index`'s key with `withdrawal_credentials`,
    /// validly signed.
    fn signed_deposit_with_credentials(
        key_index: usize,
        withdrawal_credentials: Bytes32,
        amount: Gwei,
        config: &Config,
    ) -> electra::PendingDeposit {
        let pubkey = BlsPubkey(secret_key_for(key_index).sk_to_pk().to_bytes());
        let message = DepositMessage {
            pubkey,
            withdrawal_credentials,
            amount,
        };
        let domain = compute_deposit_domain(config.genesis_fork_version);
        let signing_root = compute_signing_root(message.hash_tree_root(), domain);
        electra::PendingDeposit {
            pubkey,
            withdrawal_credentials,
            amount,
            signature: sign_for(key_index, signing_root),
            slot: 0,
        }
    }

    #[test]
    fn a_deposit_creates_no_validator_with_bls_credentials_at_heze() {
        let config = Config::active();
        let amount = preset::MIN_ACTIVATION_BALANCE;
        // Key 40 is no validator's: the test states hold default keys.
        let bls = signed_pending_deposit(40, BLS_WITHDRAWAL_PREFIX, amount, &config);
        let eth1 = signed_pending_deposit(41, ETH1_ADDRESS_WITHDRAWAL_PREFIX, amount, &config);

        let mut heze_state = with_validators_at(ForkName::Heze, 8);
        apply_pending_deposit(&mut heze_state, &bls, &config).unwrap();
        assert_eq!(heze_state.validator_count(), 8, "skipped, with no refund");
        apply_pending_deposit(&mut heze_state, &eth1, &config).unwrap();
        assert_eq!(heze_state.validator_count(), 9);
        assert_eq!(heze_state.validator(8).unwrap().pubkey, eth1.pubkey);

        // Gloas, which the rule does not reach, still creates it.
        let mut gloas_state = with_validators_at(ForkName::Gloas, 8);
        apply_pending_deposit(&mut gloas_state, &bls, &config).unwrap();
        assert_eq!(gloas_state.validator_count(), 9);
    }

    #[test]
    fn a_top_up_with_bls_credentials_still_reaches_an_existing_validator_at_heze() {
        let config = Config::active();
        let mut state = with_validators_at(ForkName::Heze, 8);
        let mut deposit = signed_pending_deposit(40, BLS_WITHDRAWAL_PREFIX, 7, &config);
        deposit.pubkey = BlsPubkey([3; 48]);
        deposit.signature = BlsSignature::default();
        state.validator_mut(2).unwrap().pubkey = deposit.pubkey;
        let before = state.balance(2).unwrap();

        apply_pending_deposit(&mut state, &deposit, &config).unwrap();

        assert_eq!(state.validator_count(), 8);
        assert_eq!(state.balance(2).unwrap(), before + 7);
    }

    // -----------------------------------------------------------------------
    // The fork upgrade
    // -----------------------------------------------------------------------

    /// The roots of the fields a gloas and a heze state share and that a
    /// transition with no block in it leaves equal on both: everything but
    /// the header and the two root buffers, which commit to the state's own
    /// root and so to its container.
    fn shared_field_roots(state: &BeaconState) -> Vec<(&'static str, Root)> {
        let family = state.gloas_family().expect("in the gloas family");
        let balances: Vec<Gwei> = state.iter_balances().collect();
        vec![
            ("validators", state.validators_root()),
            ("balances", Root::from_slice(&hash_of(&balances))),
            ("randao_mixes", family.randao_mixes.hash_tree_root()),
            ("slashings", family.slashings.hash_tree_root()),
            (
                "previous_epoch_participation",
                family.previous_epoch_participation.hash_tree_root(),
            ),
            (
                "current_epoch_participation",
                family.current_epoch_participation.hash_tree_root(),
            ),
            (
                "justification_bits",
                family.justification_bits.hash_tree_root(),
            ),
            (
                "previous_justified_checkpoint",
                family.previous_justified_checkpoint.hash_tree_root(),
            ),
            (
                "current_justified_checkpoint",
                family.current_justified_checkpoint.hash_tree_root(),
            ),
            (
                "finalized_checkpoint",
                family.finalized_checkpoint.hash_tree_root(),
            ),
            (
                "inactivity_scores",
                family.inactivity_scores.hash_tree_root(),
            ),
            (
                "current_sync_committee",
                family.current_sync_committee.hash_tree_root(),
            ),
            (
                "next_sync_committee",
                family.next_sync_committee.hash_tree_root(),
            ),
            ("latest_block_hash", *family.latest_block_hash),
            ("pending_deposits", family.pending_deposits.hash_tree_root()),
            (
                "pending_partial_withdrawals",
                family.pending_partial_withdrawals.hash_tree_root(),
            ),
            (
                "pending_consolidations",
                family.pending_consolidations.hash_tree_root(),
            ),
            (
                "proposer_lookahead",
                family.proposer_lookahead.hash_tree_root(),
            ),
            ("builders", family.builders.hash_tree_root()),
            (
                "execution_payload_availability",
                family.execution_payload_availability.hash_tree_root(),
            ),
            (
                "builder_pending_payments",
                family.builder_pending_payments.hash_tree_root(),
            ),
            (
                "builder_pending_withdrawals",
                family.builder_pending_withdrawals.hash_tree_root(),
            ),
            (
                "latest_execution_payload_bid",
                family.latest_execution_payload_bid.hash_tree_root(),
            ),
            (
                "payload_expected_withdrawals",
                family.payload_expected_withdrawals.hash_tree_root(),
            ),
            ("ptc_window", family.ptc_window.hash_tree_root()),
            (
                "cursors",
                Root::from_slice(&hash_of(&[
                    *family.slot,
                    *family.next_withdrawal_index,
                    *family.next_withdrawal_validator_index,
                    *family.next_withdrawal_builder_index,
                    *family.deposit_balance_to_consume,
                    *family.exit_balance_to_consume,
                    *family.earliest_exit_epoch,
                    *family.consolidation_balance_to_consume,
                    *family.earliest_consolidation_epoch,
                ])),
            ),
        ]
    }

    fn hash_of(values: &[u64]) -> [u8; 32] {
        let bytes: Vec<u8> = values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        crate::beacon::hash::hash(&bytes).0
    }

    #[test]
    fn the_upgrade_keeps_every_shared_field_and_drops_the_eth1_bridge() {
        let config = Config::active().with_fork_version(ForkName::Heze, [8, 0, 0, 9]);
        let mut gloas_state = with_validators_at(ForkName::Gloas, 16);
        // Something other than a default in fields of each kind.
        *gloas_state.balance_mut(3).unwrap() += 5;
        {
            let family = gloas_state.gloas_family_mut().unwrap();
            *family.latest_block_hash = ExecutionBlockHash::repeat_byte(4);
            *family.next_withdrawal_builder_index = 2;
            family.builders.push(builder(1));
            family.latest_execution_payload_bid.execution_requests_root = Root::repeat_byte(9);
        }
        gloas_state.apply_pending_mutations();
        let gloas_version = gloas_state.fork().current_version;

        let heze_state = upgrade_to_heze(&gloas_state, &config).unwrap();

        assert_eq!(heze_state.fork_name(), ForkName::Heze);
        let fork = heze_state.fork();
        assert_eq!(fork.previous_version, gloas_version);
        assert_eq!(fork.current_version, [8, 0, 0, 9]);
        assert_eq!(fork.epoch, get_current_epoch(&gloas_state));
        assert_eq!(
            shared_field_roots(&heze_state),
            shared_field_roots(&gloas_state)
        );
        assert_eq!(
            heze_state.latest_block_header(),
            gloas_state.latest_block_header()
        );
        // The bid keeps the commitment it had, which may be to gloas's type.
        assert_eq!(
            heze_state
                .gloas_family()
                .unwrap()
                .latest_execution_payload_bid
                .execution_requests_root,
            Root::repeat_byte(9)
        );
        assert!(heze_state.eth1_data().is_err());
        assert!(heze_state.eth1_deposit_index().is_err());
        let BeaconState::Heze(heze_inner) = &heze_state else {
            unreachable!("checked just above");
        };
        assert!(heze_inner.validator_pq_registrations.is_empty());
        assert!(heze_inner.builder_pq_registrations.is_empty());

        // Only a gloas state upgrades to heze.
        let fulu = with_validators_at(ForkName::Fulu, 16);
        assert!(upgrade_to_heze(&fulu, &config).is_err());
        assert!(upgrade_to_heze(&heze_state, &config).is_err());
        assert_eq!(
            upgrade_state(&gloas_state, ForkName::Heze, &config).unwrap(),
            heze_state
        );
    }

    #[test]
    fn a_gloas_chain_becomes_heze_at_the_fork_epoch() {
        let mut state = with_validators_at(ForkName::Gloas, 64);
        let next_epoch = get_current_epoch(&state) + 1;
        let config = Config::mainnet().with_fork_epoch(ForkName::Heze, next_epoch);
        let boundary = next_epoch * preset::slots_per_epoch();

        process_slots(&mut state, boundary - 1, &config).unwrap();
        assert_eq!(state.fork_name(), ForkName::Gloas);
        process_slots(&mut state, boundary, &config).unwrap();

        assert_eq!(state.fork_name(), ForkName::Heze);
        assert_eq!(state.slot(), boundary);
        assert_eq!(state.fork().epoch, next_epoch);
        assert_eq!(
            state.fork().current_version,
            config.fork_version(ForkName::Heze)
        );
        // And it keeps going as heze.
        process_slots(&mut state, boundary + 1, &config).unwrap();
        assert_eq!(state.fork_name(), ForkName::Heze);
    }

    /// Epoch processing with no block in the epoch reaches the same shared
    /// fields on a heze state as on the gloas state it was upgraded from:
    /// heze's driver is gloas's less the eth1 reset, and every step it shares
    /// has to run on a heze state rather than refuse it or skip it.
    #[test]
    fn an_epoch_with_no_block_changes_a_heze_state_as_it_changes_a_gloas_one() {
        let config = Config::mainnet();
        let mut gloas_state = with_validators_at(ForkName::Gloas, 64);
        // Work for the epoch boundary: a validator to eject, one to slash, an
        // inactivity leak's worth of non-participation, and a pending deposit
        // topping a validator up.
        gloas_state.validator_mut(5).unwrap().effective_balance = config.ejection_balance;
        gloas_state.validator_mut(6).unwrap().slashed = true;
        {
            let family = gloas_state.gloas_family_mut().unwrap();
            family.current_epoch_participation[0] = 7;
            family.current_epoch_participation[1] = 3;
            family.previous_epoch_participation[2] = 7;
            family.builder_pending_payments[0] = gloas::BuilderPendingPayment {
                weight: u64::MAX,
                withdrawal: gloas::BuilderPendingWithdrawal {
                    fee_recipient: ExecutionAddress::repeat_byte(1),
                    amount: 5,
                    builder_index: 0,
                },
                proposer_index: 0,
            };
        }
        let top_up_key = gloas_state.validator(7).unwrap().pubkey;
        crate::beacon::helpers::electra::pending_queue_fields(&mut gloas_state, "test")
            .unwrap()
            .push_pending_deposit(electra::PendingDeposit {
                pubkey: top_up_key,
                withdrawal_credentials: Bytes32::ZERO,
                amount: 11,
                signature: BlsSignature::default(),
                slot: 0,
            })
            .unwrap();
        gloas_state.apply_pending_mutations();
        let mut heze_state = upgrade_to_heze(&gloas_state, &config).unwrap();
        let target = gloas_state.slot() + preset::slots_per_epoch();

        process_slots(&mut gloas_state, target, &config).unwrap();
        process_slots(&mut heze_state, target, &config).unwrap();

        assert_eq!(heze_state.fork_name(), ForkName::Heze);
        let (gloas_roots, heze_roots) = (
            shared_field_roots(&gloas_state),
            shared_field_roots(&heze_state),
        );
        for (gloas_field, heze_field) in gloas_roots.iter().zip(&heze_roots) {
            assert_eq!(gloas_field, heze_field, "{}", gloas_field.0);
        }
        // The epoch did do the work the comparison is about.
        assert_ne!(
            heze_state.validator(5).unwrap().exit_epoch,
            FAR_FUTURE_EPOCH,
            "the ejection ran"
        );
        assert!(
            !heze_state
                .gloas_family()
                .unwrap()
                .builder_pending_withdrawals
                .is_empty(),
            "the builder payment was settled"
        );
    }

    // -----------------------------------------------------------------------
    // A whole block
    // -----------------------------------------------------------------------

    const PARENT_HASH: ExecutionBlockHash = ExecutionBlockHash::repeat_byte(0xaa);

    /// A heze state one slot past [`with_validators_at`]'s, whose parent block
    /// had a payload with hash [`PARENT_HASH`], bid for at `parent_bid_slot`
    /// with `committed` as its requests commitment.
    fn state_with_a_full_parent(
        config: &Config,
        parent_bid_slot: u64,
        committed: Root,
    ) -> BeaconState {
        let mut state = with_validators_at(ForkName::Heze, 16);
        {
            let state_inner = inner(&mut state);
            state_inner.latest_execution_payload_bid.block_hash = PARENT_HASH;
            state_inner.latest_execution_payload_bid.slot = parent_bid_slot;
            state_inner
                .latest_execution_payload_bid
                .execution_requests_root = committed;
        }
        let slot = state.slot() + 1;
        process_slots(&mut state, slot, config).unwrap();
        state
    }

    /// An otherwise empty self-built block for `state`'s slot, on its parent's
    /// payload, carrying `requests` as that payload's.
    fn block_on_the_parents_payload(
        state: &BeaconState,
        requests: heze::ExecutionRequests,
    ) -> heze::BeaconBlock {
        let mut body = heze::BeaconBlockBody::empty();
        body.sync_aggregate.sync_committee_signature = g2_point_at_infinity();
        body.parent_execution_requests = requests;
        body.signed_execution_payload_bid = gloas::SignedExecutionPayloadBid {
            message: gloas::ExecutionPayloadBid {
                builder_index: constants::BUILDER_INDEX_SELF_BUILD,
                slot: state.slot(),
                value: 0,
                parent_block_hash: PARENT_HASH,
                parent_block_root: get_block_root_at_slot(state, state.slot() - 1).unwrap(),
                prev_randao: get_randao_mix(state, get_current_epoch(state)),
                block_hash: ExecutionBlockHash::repeat_byte(0xbb),
                ..Default::default()
            },
            signature: g2_point_at_infinity(),
        };
        heze::BeaconBlock {
            slot: state.slot(),
            proposer_index: get_beacon_proposer_index(state).unwrap(),
            parent_root: state.latest_block_header().hash_tree_root(),
            state_root: Root::ZERO,
            body,
        }
    }

    fn process(state: &mut BeaconState, block: &heze::BeaconBlock, config: &Config) -> Result<()> {
        let caches = OwnedBlockCaches::default();
        let options = BlockProcessingOptions {
            randao: RandaoVerification::Skip,
            target_delta: None,
        };
        process_block_and_verify(state, block, config, caches.caches(), options)
    }

    /// A whole heze block, through every step of `process_block`: its parent's
    /// payload carries a validator's registration request, and the block's
    /// post-state holds the registration.
    #[test]
    fn a_block_applies_the_registration_its_parents_payload_carried() {
        let config = Config::mainnet();
        let mut requests = heze::ExecutionRequests::default();
        let mut state = state_with_a_full_parent(
            &config,
            0,
            heze::ExecutionRequests::default().hash_tree_root(),
        );
        requests.validator_pq_registrations.push(request_for(
            &mut state,
            4,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa4, 2),
        ));
        // The parent's bid committed to these requests, at a heze slot.
        let parent_slot = state.slot() - 1;
        {
            let state_inner = inner(&mut state);
            state_inner.latest_execution_payload_bid.slot = parent_slot;
            state_inner
                .latest_execution_payload_bid
                .execution_requests_root = requests.hash_tree_root();
        }
        state.apply_pending_mutations();
        let config = config.with_fork_epoch(ForkName::Heze, 0);
        let block = block_on_the_parents_payload(&state, requests);

        process(&mut state, &block, &config).unwrap();

        assert_eq!(registered(&mut state), [(4, pq_data(0xa4, 2))]);
        let family = state.gloas_family().unwrap();
        assert_eq!(*family.latest_block_hash, PARENT_HASH);
        assert_eq!(
            family.latest_execution_payload_bid.block_hash,
            ExecutionBlockHash::repeat_byte(0xbb)
        );
        assert_eq!(state.latest_block_header().slot, block.slot);
        assert_eq!(
            state.latest_block_header().body_root,
            block.body.hash_tree_root()
        );
    }

    /// The first heze block on a full gloas parent: the parent's bid committed
    /// to gloas's requests container, and the block is valid against that
    /// commitment and no other.
    #[test]
    fn the_first_block_after_the_fork_builds_on_a_full_gloas_parent() {
        let fork_epoch = 1;
        let config = Config::mainnet().with_fork_epoch(ForkName::Heze, fork_epoch);
        let fork_slot = fork_epoch * preset::slots_per_epoch();
        let gloas_root = gloas::ExecutionRequests::default().hash_tree_root();
        let heze_root = heze::ExecutionRequests::default().hash_tree_root();

        // The parent's bid was for the slot before the fork.
        let mut state = state_with_a_full_parent(&config, fork_slot - 1, gloas_root);
        let block = block_on_the_parents_payload(&state, heze::ExecutionRequests::default());
        process(&mut state, &block, &config).unwrap();
        assert_eq!(
            *state.gloas_family().unwrap().latest_block_hash,
            PARENT_HASH
        );

        // The same parent, had it committed to heze's container, is refused.
        let mut state = state_with_a_full_parent(&config, fork_slot - 1, heze_root);
        let block = block_on_the_parents_payload(&state, heze::ExecutionRequests::default());
        assert!(process(&mut state, &block, &config).is_err());

        // And a pre-fork parent's payload cannot carry a registration request.
        let mut state = state_with_a_full_parent(&config, fork_slot - 1, gloas_root);
        let mut requests = heze::ExecutionRequests::default();
        requests.builder_pq_registrations.push(builder_request(1));
        let block = block_on_the_parents_payload(&state, requests);
        assert!(process(&mut state, &block, &config).is_err());
    }

    /// Heze's block has no eth1 vote and no deposits to refuse, and
    /// processing one leaves a state that still has neither field.
    #[test]
    fn a_block_runs_no_eth1_step() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Heze, 0);
        let mut state = state_with_a_full_parent(
            &config,
            preset::slots_per_epoch(),
            heze::ExecutionRequests::default().hash_tree_root(),
        );
        let block = block_on_the_parents_payload(&state, heze::ExecutionRequests::default());
        process(&mut state, &block, &config).unwrap();
        assert!(state.eth1_data().is_err());
        assert!(state.eth1_data_votes().is_err());

        // The dispatcher every importer goes through reaches the same driver.
        let mut state = state_with_a_full_parent(
            &config,
            preset::slots_per_epoch(),
            heze::ExecutionRequests::default().hash_tree_root(),
        );
        let block = block_on_the_parents_payload(&state, heze::ExecutionRequests::default());
        let signed = crate::beacon::containers::SignedBeaconBlock::Heze(heze::SignedBeaconBlock {
            message: block,
            signature: BlsSignature::default(),
        });
        let caches = OwnedBlockCaches::default();
        let options = BlockProcessingOptions {
            randao: RandaoVerification::Skip,
            target_delta: None,
        };
        crate::beacon::stf::block::process_block(
            &mut state,
            &signed,
            &config,
            &crate::beacon::stf::ExecutionEngine::valid(),
            caches.caches(),
            options,
        )
        .unwrap();
        assert_eq!(state.fork_name(), ForkName::Heze);
    }
}
