//! EIP-8483's block processing (consensus-specs
//! `specs/_features/eip8483/beacon-chain.md`, on the `pq` branch at
//! `66f143ec87da07452e3059b0954584014043125e`).
//!
//! Gloas's block processing, with two more execution-layer request lists in
//! the parent payload: validators and builders register post-quantum material
//! the PQ fork adopts. Everything but the parent payload's two functions and
//! the two request processors is gloas's own code, reached through the
//! gloas-family view (`containers::GloasFamily`).
//!
//! A registration is removed when its validator or builder initiates an exit
//! (`helpers::mutators::remove_{validator,builder}_pq_registration`, called
//! where gloas's code initiates one), after which it cannot register again.
//!
//! # A newer gloas underneath
//!
//! The `pq` branch builds on a newer gloas than this crate's pin. Its
//! `apply_parent_execution_payload` settles the parent's builder payment
//! *before* processing the parent's requests (so a builder exit request is
//! rejected while the payment is pending), its builders sweep pays a balance
//! net of the sweep's earlier withdrawals, and its `slash_validator` clears the
//! slashed validator's pending builder payments. All three apply from EIP-8483
//! on and are recorded in `docs/spec_deviations.md`; gloas itself keeps its
//! pinned rules until its own fixtures move.

use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::{BeaconState, eip8483, gloas};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::helpers::accessors::{ActiveBalanceCache, PubkeyIndexCache};
use crate::beacon::helpers::electra::has_compounding_withdrawal_credential;
use crate::beacon::helpers::misc::compute_epoch_at_slot;
use crate::beacon::preset;
use crate::beacon::primitives::{HashTreeRoot as _, ValidatorIndex};
use crate::beacon::stf::signatures::SignatureBatch;
use crate::metrics::{StfPhase, timed};

use super::BlockCaches;
use super::gloas::{
    GloasRequests, mark_parent_payload_available, parent_payload_context,
    process_gloas_execution_requests, settle_parent_builder_payment,
};

/// `process_block`: gloas's, over EIP-8483's block.
pub fn process_block(
    state: &mut BeaconState,
    block: &eip8483::BeaconBlock,
    config: &Config,
    caches: BlockCaches<'_>,
    options: super::block::BlockProcessingOptions,
    signatures: &mut SignatureBatch,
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
        super::gloas::process_execution_payload_bid(
            state,
            &block.body.signed_execution_payload_bid,
            config,
            signatures,
        )
    })?;
    super::block::process_randao(state, &block.body.randao_reveal, options.randao, signatures)?;
    super::block::process_eth1_data(state, &block.body.eth1_data)?;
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

/// `process_parent_execution_payload` (modified in EIP-8483): gloas's, over
/// EIP-8483's requests.
///
/// The first block after the fork may build on a full parent from before it,
/// whose bid commits to gloas's `ExecutionRequests`: a type with another
/// root even for the same content, and the upgrade cannot recompute the
/// commitment, since the state holds only the root. Such a parent's requests
/// are verified against the gloas type and carry no PQ registration.
pub fn process_parent_execution_payload(
    state: &mut BeaconState,
    block: &eip8483::BeaconBlock,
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
            *requests == eip8483::ExecutionRequests::default(),
            "process_parent_execution_payload: requests == ExecutionRequests.empty()",
        )?;
        return Ok(());
    }

    // [New in EIP8483]
    let requests_root = if compute_epoch_at_slot(parent_bid.slot) < config.eip8483_fork_epoch {
        // Parent was FULL before the fork: its bid commits to the gloas type.
        verify(
            requests.validator_pq_registrations.is_empty(),
            "process_parent_execution_payload: len(requests.validator_pq_registrations) == 0",
        )?;
        verify(
            requests.builder_pq_registrations.is_empty(),
            "process_parent_execution_payload: len(requests.builder_pq_registrations) == 0",
        )?;
        gloas::ExecutionRequests {
            deposits: requests.deposits.clone(),
            withdrawals: requests.withdrawals.clone(),
            consolidations: requests.consolidations.clone(),
            builder_deposits: requests.builder_deposits.clone(),
            builder_exits: requests.builder_exits.clone(),
        }
        .hash_tree_root()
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

/// `apply_parent_execution_payload` (modified in EIP-8483): the two new
/// request lists' bounds and processing, on the newer gloas's settle-first
/// order (see the module doc).
pub fn apply_parent_execution_payload(
    state: &mut BeaconState,
    requests: &eip8483::ExecutionRequests,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    let (parent_bid, parent_slot, parent_epoch) = parent_payload_context(state)?;

    verify(
        requests.withdrawals.len() <= preset::MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.withdrawals) <= MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD",
    )?;
    verify(
        requests.consolidations.len() <= preset::MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.consolidations) <= MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD",
    )?;
    verify(
        requests.builder_deposits.len() as u64 <= preset::MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.builder_deposits) <= MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD",
    )?;
    verify(
        requests.builder_exits.len() as u64 <= preset::MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.builder_exits) <= MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD",
    )?;
    // [New in EIP8483]
    verify(
        requests.validator_pq_registrations.len() as u64
            <= preset::MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.validator_pq_registrations) <= MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD",
    )?;
    // [New in EIP8483]
    verify(
        requests.builder_pq_registrations.len() as u64
            <= preset::MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
        "apply_parent_execution_payload: len(requests.builder_pq_registrations) <= MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD",
    )?;

    // Settled before the requests, so a builder exit request is rejected while
    // the payment is pending.
    settle_parent_builder_payment(state, &parent_bid, parent_slot, parent_epoch)?;

    let gloas_requests = GloasRequests {
        deposits: &requests.deposits,
        withdrawals: &requests.withdrawals,
        consolidations: &requests.consolidations,
        builder_deposits: &requests.builder_deposits,
        builder_exits: &requests.builder_exits,
    };
    process_gloas_execution_requests(
        state,
        gloas_requests,
        config,
        active_balances,
        pubkey_indices,
    )?;
    // [New in EIP8483]
    for request in requests.validator_pq_registrations.iter() {
        process_validator_pq_registration_request(state, request)?;
    }
    // [New in EIP8483]
    for request in requests.builder_pq_registrations.iter() {
        process_builder_pq_registration_request(state, request)?;
    }

    mark_parent_payload_available(state, &parent_bid, parent_slot)
}

fn eip8483_state<'a>(
    state: &'a mut BeaconState,
    function: &'static str,
) -> Result<&'a mut eip8483::BeaconState> {
    match state {
        BeaconState::Eip8483(inner) => Ok(inner),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

/// `process_validator_pq_registration_request`. Invalid requests are ignored.
/// A pending or active validator with compounding (`0x02`) credentials can
/// register, as long as the request comes from its withdrawal address and the
/// first 32 bytes of its PQ data, the public key, are not registered by
/// another validator. A validator that has initiated an exit cannot.
pub fn process_validator_pq_registration_request(
    state: &mut BeaconState,
    request: &eip8483::ValidatorPqRegistrationRequest,
) -> Result<()> {
    let Some(validator_index) = state
        .iter_validators()
        .position(|validator| validator.pubkey == request.validator_pubkey)
    else {
        return Ok(());
    };
    let validator_index = validator_index as ValidatorIndex;
    let validator = state.validator(validator_index)?;

    // Verify the validator has not initiated an exit.
    if validator.exit_epoch != constants::FAR_FUTURE_EPOCH {
        return Ok(());
    }
    // Verify the validator has compounding withdrawal credentials.
    if !has_compounding_withdrawal_credential(validator) {
        return Ok(());
    }
    // Verify the request comes from the validator's withdrawal address.
    if validator.withdrawal_credentials.0[12..] != request.source_address.0 {
        return Ok(());
    }

    let inner = eip8483_state(state, "process_validator_pq_registration_request")?;
    // Verify the first 32 bytes of the PQ data are not registered by another validator.
    if inner.validator_pq_registrations.iter().any(|registration| {
        registration.validator_index != validator_index
            && registration.pq_data[..32] == request.pq_data[..32]
    }) {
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
        .push(eip8483::ValidatorPqRegistration {
            validator_index,
            pq_data: request.pq_data,
        });
    Ok(())
}

/// `process_builder_pq_registration_request`. Invalid requests are ignored.
/// A pending or active builder can register, as long as the request comes
/// from its execution address and its PQ data is not registered already. A
/// builder that has initiated an exit cannot.
pub fn process_builder_pq_registration_request(
    state: &mut BeaconState,
    request: &eip8483::BuilderPqRegistrationRequest,
) -> Result<()> {
    let inner = eip8483_state(state, "process_builder_pq_registration_request")?;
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
    if inner
        .builder_pq_registrations
        .iter()
        .any(|registration| registration.pq_data == request.pq_data)
    {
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
        .push(eip8483::BuilderPqRegistration {
            builder_pubkey: request.builder_pubkey,
            pq_data: request.pq_data,
        });
    Ok(())
}

/// `get_execution_requests_list` (modified in EIP-8483): the EIP-7685
/// encoding of the payload's requests, the two registration lists included.
pub fn get_execution_requests_list(requests: &eip8483::ExecutionRequests) -> Vec<Vec<u8>> {
    use libssz::SszEncode as _;
    let typed: [(u8, Vec<u8>, bool); 7] = [
        (
            constants::DEPOSIT_REQUEST_TYPE,
            requests.deposits.to_ssz(),
            requests.deposits.is_empty(),
        ),
        (
            constants::WITHDRAWAL_REQUEST_TYPE,
            requests.withdrawals.to_ssz(),
            requests.withdrawals.is_empty(),
        ),
        (
            constants::CONSOLIDATION_REQUEST_TYPE,
            requests.consolidations.to_ssz(),
            requests.consolidations.is_empty(),
        ),
        (
            constants::BUILDER_DEPOSIT_REQUEST_TYPE,
            requests.builder_deposits.to_ssz(),
            requests.builder_deposits.is_empty(),
        ),
        (
            constants::BUILDER_EXIT_REQUEST_TYPE,
            requests.builder_exits.to_ssz(),
            requests.builder_exits.is_empty(),
        ),
        (
            constants::VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
            requests.validator_pq_registrations.to_ssz(),
            requests.validator_pq_registrations.is_empty(),
        ),
        (
            constants::BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
            requests.builder_pq_registrations.to_ssz(),
            requests.builder_pq_registrations.is_empty(),
        ),
    ];
    typed
        .into_iter()
        .filter(|(_, _, empty)| !empty)
        .map(|(request_type, data, _)| {
            let mut entry = Vec::with_capacity(1 + data.len());
            entry.push(request_type);
            entry.extend(data);
            entry
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::constants::{
        COMPOUNDING_WITHDRAWAL_PREFIX, ETH1_ADDRESS_WITHDRAWAL_PREFIX, FAR_FUTURE_EPOCH,
    };
    use crate::beacon::fork::ForkName;
    use crate::beacon::helpers::electra::initiate_validator_exit;
    use crate::beacon::helpers::test_state::with_validators_at;
    use crate::beacon::primitives::{BlsPubkey, Bytes32, ExecutionAddress, ExecutionBlockHash};
    use crate::beacon::stf::electra::process_consolidation_request;
    use crate::beacon::stf::gloas::process_builder_exit_request;

    fn inner(state: &mut BeaconState) -> &mut eip8483::BeaconState {
        match state {
            BeaconState::Eip8483(inner) => inner,
            _ => unreachable!("an EIP-8483 state"),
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
    fn pq_data(key: u8, rest: u8) -> eip8483::PqData {
        let mut data = [rest; 64];
        data[..32].fill(key);
        data
    }

    fn register(state: &mut BeaconState, index: u64, prefix: u8, data: eip8483::PqData) {
        let (validator_pubkey, source_address) = credentialed(state, index, prefix);
        let request = eip8483::ValidatorPqRegistrationRequest {
            source_address,
            validator_pubkey,
            pq_data: data,
        };
        process_validator_pq_registration_request(state, &request).unwrap();
    }

    fn registered(state: &mut BeaconState) -> Vec<(u64, eip8483::PqData)> {
        inner(state)
            .validator_pq_registrations
            .iter()
            .map(|registration| (registration.validator_index, registration.pq_data))
            .collect()
    }

    #[test]
    fn only_a_compounding_validator_that_has_not_exited_registers() {
        let mut state = with_validators_at(ForkName::Eip8483, 8);
        // `0x01` credentials are execution credentials, but not compounding.
        register(
            &mut state,
            0,
            ETH1_ADDRESS_WITHDRAWAL_PREFIX,
            pq_data(0xa0, 1),
        );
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

        register(
            &mut state,
            2,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa2, 1),
        );
        assert_eq!(registered(&mut state), [(2, pq_data(0xa2, 1))]);
    }

    #[test]
    fn only_the_first_half_of_the_pq_data_must_be_new() {
        let mut state = with_validators_at(ForkName::Eip8483, 8);
        register(
            &mut state,
            0,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa0, 7),
        );
        // A key registered by another validator is refused.
        register(
            &mut state,
            1,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa0, 8),
        );
        assert_eq!(registered(&mut state), [(0, pq_data(0xa0, 7))]);
        // The second half may repeat: another validator's, and its own when
        // it registers a new key over its old one.
        register(
            &mut state,
            1,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa1, 7),
        );
        register(
            &mut state,
            0,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa2, 7),
        );
        assert_eq!(
            registered(&mut state),
            [(0, pq_data(0xa2, 7)), (1, pq_data(0xa1, 7))]
        );
    }

    #[test]
    fn a_validator_updates_the_second_half_of_its_pq_data() {
        let mut state = with_validators_at(ForkName::Eip8483, 8);
        register(
            &mut state,
            0,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa0, 7),
        );
        // Same key, new second half: the validator's own key does not block it.
        register(
            &mut state,
            0,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa0, 9),
        );
        assert_eq!(registered(&mut state), [(0, pq_data(0xa0, 9))]);
    }

    #[test]
    fn an_exit_removes_the_validators_registration_for_good() {
        let mut state = with_validators_at(ForkName::Eip8483, 8);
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

    #[test]
    fn a_consolidation_removes_the_sources_registration() {
        // 200 validators: the minimal config's churn then leaves balance for
        // consolidations (see electra's own consolidation test).
        let mut state = with_validators_at(ForkName::Eip8483, 200);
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

        let request = crate::beacon::containers::electra::ConsolidationRequest {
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

    #[test]
    fn a_builder_exit_removes_its_registration_for_good() {
        let mut state = with_validators_at(ForkName::Eip8483, 8);
        let config = Config::active();
        let builder = |seed: u8| gloas::Builder {
            pubkey: BlsPubkey([seed; 48]),
            version: constants::PAYLOAD_BUILDER_VERSION,
            execution_address: ExecutionAddress::repeat_byte(seed),
            balance: 1_000_000_000,
            deposit_epoch: 0,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
        };
        let state_inner = inner(&mut state);
        state_inner.builders = vec![builder(1), builder(2)].into();
        // Both builders' placement is finalized, so both are active.
        state_inner.finalized_checkpoint.epoch = 1;
        let registration = |seed: u8| eip8483::BuilderPqRegistrationRequest {
            source_address: ExecutionAddress::repeat_byte(seed),
            builder_pubkey: BlsPubkey([seed; 48]),
            pq_data: Bytes32::repeat_byte(0xc0 + seed),
        };
        process_builder_pq_registration_request(&mut state, &registration(1)).unwrap();
        process_builder_pq_registration_request(&mut state, &registration(2)).unwrap();
        assert_eq!(inner(&mut state).builder_pq_registrations.len(), 2);

        let exit = gloas::BuilderExitRequest {
            source_address: ExecutionAddress::repeat_byte(1),
            pubkey: BlsPubkey([1; 48]),
        };
        process_builder_exit_request(&mut state, &exit, &config).unwrap();
        let state_inner = inner(&mut state);
        assert_ne!(state_inner.builders[0].withdrawable_epoch, FAR_FUTURE_EPOCH);
        let left: Vec<BlsPubkey> = state_inner
            .builder_pq_registrations
            .iter()
            .map(|registration| registration.builder_pubkey)
            .collect();
        assert_eq!(left, [BlsPubkey([2; 48])]);

        // The exited builder cannot register again, with new data either.
        let again = eip8483::BuilderPqRegistrationRequest {
            pq_data: Bytes32::repeat_byte(0xee),
            ..registration(1)
        };
        process_builder_pq_registration_request(&mut state, &again).unwrap();
        assert_eq!(inner(&mut state).builder_pq_registrations.len(), 1);
    }

    /// A full parent from before the fork committed to gloas's requests type;
    /// one from after it, to EIP-8483's.
    #[test]
    fn a_pre_fork_parents_requests_are_checked_against_the_gloas_type() {
        let slots_per_epoch = preset::slots_per_epoch();
        let fork_epoch = 4;
        let mut config = Config::active();
        config.eip8483_fork_epoch = fork_epoch;

        let requests = eip8483::ExecutionRequests::default();
        let extended_root = requests.hash_tree_root();
        let gloas_root = gloas::ExecutionRequests::default().hash_tree_root();
        assert_ne!(
            extended_root, gloas_root,
            "the two types commit differently"
        );

        let parent_hash = ExecutionBlockHash::repeat_byte(0x42);
        let run = |parent_slot: u64, committed, requests: &eip8483::ExecutionRequests| {
            let mut state = with_validators_at(ForkName::Eip8483, 8);
            let state_inner = inner(&mut state);
            state_inner.slot = fork_epoch * slots_per_epoch + 1;
            state_inner.latest_execution_payload_bid.slot = parent_slot;
            state_inner.latest_execution_payload_bid.block_hash = parent_hash;
            state_inner
                .latest_execution_payload_bid
                .execution_requests_root = committed;
            let mut block = eip8483::BeaconBlock::default();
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
        assert!(run(pre_fork, extended_root, &requests).is_err());
        run(post_fork, extended_root, &requests).unwrap();
        assert!(run(post_fork, gloas_root, &requests).is_err());

        // A pre-fork payload cannot have carried a PQ registration.
        let mut with_registration = requests.clone();
        with_registration.validator_pq_registrations =
            vec![eip8483::ValidatorPqRegistrationRequest {
                source_address: Default::default(),
                validator_pubkey: BlsPubkey([9; 48]),
                pq_data: pq_data(1, 1),
            }]
            .into();
        assert!(run(pre_fork, gloas_root, &with_registration).is_err());
        let mut with_registration = requests.clone();
        with_registration.builder_pq_registrations = vec![eip8483::BuilderPqRegistrationRequest {
            source_address: Default::default(),
            builder_pubkey: BlsPubkey([9; 48]),
            pq_data: Bytes32::repeat_byte(1),
        }]
        .into();
        assert!(run(pre_fork, gloas_root, &with_registration).is_err());
    }
}
