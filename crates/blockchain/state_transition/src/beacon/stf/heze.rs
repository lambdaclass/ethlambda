//! Heze's block processing (consensus-specs `specs/heze/beacon-chain.md`).
//!
//! Heze is gloas with three EIPs, and this module holds what they change in a
//! block. Everything else is gloas's own code, reached through the
//! gloas-family view (`containers::GloasFamily`), which is why there is no
//! heze copy of the withdrawals, the bid, the attestations or the builder
//! requests.
//!
//! - **EIP-8015** removes the eth1 bridge: [`process_block`] has no
//!   `process_eth1_data` step, and `process_operations` no `deposits` to
//!   check (see `super::gloas::Operations`).
//! - **EIP-8483** adds the two post-quantum registration requests to the
//!   parent payload: [`apply_parent_execution_payload`] processes
//!   them ([`process_validator_pq_registration_request`],
//!   [`process_builder_pq_registration_request`]), and
//!   [`process_parent_execution_payload`] checks a parent from before the
//!   fork against the container its bid committed to.
//! - **EIP-8365** is an epoch-processing rule (`super::epoch::gloas`).
//!
//! A registration outlives its validator's or builder's exit (consensus-specs
//! #6050): nothing removes one, and its key stays taken. A validator or
//! builder that has initiated an exit can no longer change its own.
//!
//! # Which specification text
//!
//! The containers and the rules are consensus-specs `v1.7.5`'s, the pinned
//! fixture release: #5987's 80- and 40-byte PQ material, sweep threshold and
//! consolidation registrations, #5990's slot of the latest write, #5975
//! (registration for a validator with `0x01` credentials), #5956 (replacement
//! of the rest of a validator's material under its own key) and
//! #6050 (registrations kept across exits, and no consolidation into an
//! exiting target). #5642 moved the request lists'
//! bounds from assertions in `apply_parent_execution_payload` into the list
//! types, which decoding enforces (`beacon::preset_sized`).

use std::collections::{HashMap, HashSet};

use libssz::SszEncode as _;

use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::{BeaconState, heze};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::helpers::accessors::{
    ActiveBalanceCache, PubkeyIndexCache, PubkeyIndexCacheExt, get_current_epoch,
};
use crate::beacon::helpers::capella::withdrawal_address;
use crate::beacon::helpers::electra::has_execution_withdrawal_credential;
use crate::beacon::helpers::misc::compute_epoch_at_slot;
use crate::beacon::helpers::predicates::is_active_validator;
use crate::beacon::primitives::{BlsPubkey, HashTreeRoot as _, ValidatorIndex};
use crate::beacon::rewards::{NoopRewardCollector, RewardCollector};
use crate::beacon::stf::signatures::SignatureBatch;
use crate::metrics::{StfPhase, timed};

use super::BlockCaches;
use super::gloas::{
    GloasRequests, mark_parent_payload_available, parent_payload_context,
    process_gloas_execution_requests, settle_parent_builder_payment,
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
    rewards: &mut impl RewardCollector,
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
        rewards,
    )?;
    rewards.sync_aggregate(super::altair::process_sync_aggregate(
        state,
        &block.body.sync_aggregate,
        caches.active_balances,
        caches.pubkey_indices,
        signatures,
    )?)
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
        process_block(
            state,
            block,
            config,
            caches,
            options,
            signatures,
            &mut NoopRewardCollector,
        )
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
/// are verified against the gloas container and carry no PQ registration
/// request.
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
        requests
            .to_gloas()
            .ok_or(Error::SpecAssert(
                "process_parent_execution_payload: a pre-fork parent's requests carry no PQ \
                 registration",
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

/// `apply_parent_execution_payload` (modified in heze): gloas's, with the two
/// new request lists processed after gloas's five. Their limit of 1,024 is held
/// by the list type, wherever the requests are read.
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
    let registrations: Vec<_> = requests.validator_pq_registrations.iter().collect();
    process_validator_pq_registration_requests(state, &registrations, pubkey_indices)?;
    // [New in Heze:EIP8483]
    for request in requests.builder_pq_registrations.iter() {
        process_builder_pq_registration_request(state, request)?;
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

/// What a payload's validator registration requests ask of the state, read
/// once per payload: a request on its own would search the registry for its
/// keys, and the registration list twice.
///
/// It holds only what the requests name, so a payload with few of them stays
/// cheap however long the list is. Both keys are unique in the list:
/// [`register_validator`], its only writer, overwrites a validator's entry
/// rather than adding a second one, and refuses a public key another validator
/// holds.
struct NamedRegistrations {
    /// The index of each validator the requests name, targets included. A key
    /// no validator holds is absent.
    validators: HashMap<BlsPubkey, ValidatorIndex>,
    /// The position in the list of each of those validators' entries.
    positions: HashMap<ValidatorIndex, usize>,
    /// The validator holding each post-quantum public key the requests carry.
    holders: HashMap<[u8; heze::PQ_PUBKEY_LENGTH], ValidatorIndex>,
}

impl NamedRegistrations {
    fn read(
        state: &mut BeaconState,
        requests: &[&heze::ValidatorPqRegistrationRequest],
        pubkey_indices: &PubkeyIndexCache,
    ) -> Result<Self> {
        let mut named: Vec<BlsPubkey> = Vec::with_capacity(requests.len());
        let mut pq_pubkeys = HashSet::new();
        for request in requests {
            named.push(request.validator_pubkey);
            match request.consolidation_target() {
                Some(target_pubkey) => named.push(target_pubkey),
                None => {
                    pq_pubkeys.insert(pq_pubkey(&request.pq_data));
                }
            }
        }
        let pubkeys: Vec<&BlsPubkey> = named.iter().collect();
        let validators: HashMap<BlsPubkey, ValidatorIndex> = named
            .iter()
            .zip(pubkey_indices.validator_indices(state, &pubkeys))
            .filter_map(|(pubkey, index)| Some((*pubkey, index?)))
            .collect();

        let mut positions = HashMap::new();
        let mut holders = HashMap::new();
        if !validators.is_empty() {
            let indices: HashSet<ValidatorIndex> = validators.values().copied().collect();
            let list = &heze_state(state, "NamedRegistrations::read")?.validator_pq_registrations;
            for (position, registration) in list.iter().enumerate() {
                let index = registration.validator_index;
                if indices.contains(&index) {
                    positions.insert(index, position);
                }
                if registration.is_for_itself() {
                    let pq_pubkey = pq_pubkey(&registration.pq_data);
                    if pq_pubkeys.contains(&pq_pubkey) {
                        holders.insert(pq_pubkey, index);
                    }
                }
            }
        }
        Ok(Self {
            validators,
            positions,
            holders,
        })
    }
}

/// The public key PQ data starts with.
fn pq_pubkey(pq_data: &heze::PqData) -> [u8; heze::PQ_PUBKEY_LENGTH] {
    core::array::from_fn(|i| pq_data[i])
}

/// `process_validator_pq_registration_request` on its own: see
/// [`register_validator`].
pub fn process_validator_pq_registration_request(
    state: &mut BeaconState,
    request: &heze::ValidatorPqRegistrationRequest,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    process_validator_pq_registration_requests(state, &[request], pubkey_indices)
}

/// `process_validator_pq_registration_request` for each of a payload's
/// `requests`, in order.
fn process_validator_pq_registration_requests(
    state: &mut BeaconState,
    requests: &[&heze::ValidatorPqRegistrationRequest],
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    if requests.is_empty() {
        return Ok(());
    }
    let mut registered = NamedRegistrations::read(state, requests, pubkey_indices)?;
    for request in requests {
        register_validator(state, request, &mut registered)?;
    }
    Ok(())
}

/// `process_validator_pq_registration_request` (new in heze, consolidations
/// from consensus-specs #5987, the slot from #5990).
///
/// Invalid requests are ignored. A pending or active validator can register,
/// as long as it has execution (`0x01` or `0x02`) withdrawal credentials and
/// the request comes from its withdrawal address. A validator that has
/// initiated an exit cannot.
///
/// A request is one of two kinds, told apart by its PQ data
/// ([`heze::ValidatorPqRegistrationRequest::consolidation_target`]):
///
/// - **Material.** The public key (the first [`heze::PQ_PUBKEY_LENGTH`]
///   bytes) must not be registered by another validator. The check skips the
///   validator's own entry, so it can replace the rest of its material under
///   the same key (#5956): the predeploy contract checks a proof of
///   possession over the key alone, so the same proof stands for the new
///   request.
/// - **Consolidation** into the validator whose BLS key follows a zero
///   prefix. The target must be another validator, active, not exiting, and
///   registered for itself, and the request must ask for a zero sweep
///   threshold. The exit is checked on its own, since an exiting validator
///   keeps its registration and stays active until it leaves (#6050). It is
///   recorded with zeroed material, for the fork that moves to post-quantum
///   signatures to apply. Since a target must be registered for itself,
///   consolidations cannot form a loop; one whose target later stops being
///   registered for itself, or starts exiting, is kept, and that fork skips
///   it.
///
/// Either kind replaces the validator's entry if it has one, kind included,
/// and records the current slot in it.
///
/// `registered` was read for a payload that has `request`, and is kept up to
/// date with the state's list.
fn register_validator(
    state: &mut BeaconState,
    request: &heze::ValidatorPqRegistrationRequest,
    registered: &mut NamedRegistrations,
) -> Result<()> {
    let Some(&validator_index) = registered.validators.get(&request.validator_pubkey) else {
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

    let (target_index, pq_data) = match request.consolidation_target() {
        None => {
            // Verify the public key is not already registered.
            let holder = registered.holders.get(&pq_pubkey(&request.pq_data));
            if holder.is_some_and(|holder| *holder != validator_index) {
                return Ok(());
            }
            (validator_index, request.pq_data)
        }
        Some(target_pubkey) => {
            let Some(&target_index) = registered.validators.get(&target_pubkey) else {
                return Ok(());
            };
            // Verify the target is another validator.
            if target_index == validator_index {
                return Ok(());
            }
            // Verify the sweep threshold is zero.
            if request.sweep_threshold != 0 {
                return Ok(());
            }
            // Verify the target is active and has not initiated an exit.
            let current_epoch = get_current_epoch(state);
            let target_validator = state.validator(target_index)?;
            if !is_active_validator(target_validator, current_epoch) {
                return Ok(());
            }
            if target_validator.exit_epoch != constants::FAR_FUTURE_EPOCH {
                return Ok(());
            }
            // Verify the target has registered for itself.
            let list = &heze_state(state, "process_validator_pq_registration_request")?
                .validator_pq_registrations;
            let target_registered = registered
                .positions
                .get(&target_index)
                .and_then(|position| list.get(*position))
                .is_some_and(heze::ValidatorPqRegistration::is_for_itself);
            if !target_registered {
                return Ok(());
            }
            (target_index, [0; 80])
        }
    };

    let slot = state.slot();
    let inner = heze_state(state, "process_validator_pq_registration_request")?;
    let list = &mut inner.validator_pq_registrations;
    let registration = heze::ValidatorPqRegistration {
        validator_index,
        pq_data,
        target_index,
        sweep_threshold: request.sweep_threshold,
        slot,
    };
    if registration.is_for_itself() {
        registered
            .holders
            .insert(pq_pubkey(&pq_data), validator_index);
    }
    // Overwrite an existing registration for the validator.
    if let Some(position) = registered.positions.get(&validator_index) {
        let len = list.len();
        let entry = list.get_mut(*position).ok_or(Error::IndexOutOfBounds {
            index: *position,
            len,
        })?;
        let replaced = core::mem::replace(entry, registration);
        // The key it no longer holds is free again.
        if replaced.is_for_itself()
            && replaced.pq_data[..heze::PQ_PUBKEY_LENGTH] != pq_data[..heze::PQ_PUBKEY_LENGTH]
        {
            registered.holders.remove(&pq_pubkey(&replaced.pq_data));
        }
        return Ok(());
    }

    registered.positions.insert(validator_index, list.len());
    list.push(registration)
        .map_err(|_| Error::SpecAssert("validator_pq_registrations has no limit"))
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
/// nothing, and either way the request has no effect (its slot included).
pub fn process_builder_pq_registration_request(
    state: &mut BeaconState,
    request: &heze::BuilderPqRegistrationRequest,
) -> Result<()> {
    let slot = state.slot();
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
        registration.slot = slot;
        return Ok(());
    }

    inner
        .builder_pq_registrations
        .push(heze::BuilderPqRegistration {
            builder_pubkey: request.builder_pubkey,
            pq_data: request.pq_data,
            slot,
        });
    Ok(())
}

// ---------------------------------------------------------------------------
// Execution requests
// ---------------------------------------------------------------------------

/// `get_execution_requests_list` (modified in heze): the EIP-7685 encoding of
/// the payload's requests, the two registration lists included. An empty list
/// contributes no element, and the elements come out in ascending type order.
pub fn get_execution_requests_list(requests: &heze::ExecutionRequests) -> Vec<Vec<u8>> {
    let typed: [(u8, bool, Vec<u8>); 7] = [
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
    use crate::beacon::preset;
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
        let mut data = [rest; 80];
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
            sweep_threshold: 0,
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

    /// heze-devnet-0's registration backlog: a payload of 1,024 registrations
    /// on a state of 48,000 validators, 45,000 of them registered.
    #[test]
    #[ignore = "benchmark: prints timings"]
    fn a_full_registration_payload_on_a_nearly_full_list() {
        use crate::beacon::helpers::accessors::PubkeyIndexCacheExt as _;
        use std::time::Instant;

        const REGISTERED: u64 = 45_000;
        let mut state = with_validators_at(ForkName::Heze, 48_000);
        let address = ExecutionAddress::repeat_byte(0x42);
        let numbered = |index: u64| {
            let mut key = [0x11; 48];
            key[..8].copy_from_slice(&index.to_le_bytes());
            BlsPubkey(key)
        };
        let material = |index: u64| {
            let mut data = [0x22; 80];
            // Contract keys share a prefix, the worst case for a comparison.
            data[32..40].copy_from_slice(&index.to_le_bytes());
            data
        };
        for index in 0..48_000 {
            let validator = state.validator_mut(index).unwrap();
            validator.pubkey = numbered(index);
            validator.withdrawal_credentials = Bytes32::ZERO;
            validator.withdrawal_credentials.0[0] = COMPOUNDING_WITHDRAWAL_PREFIX;
            validator.withdrawal_credentials.0[12..].copy_from_slice(&address.0);
        }
        let entries: Vec<_> = (0..REGISTERED)
            .map(|index| heze::ValidatorPqRegistration {
                validator_index: index,
                pq_data: material(index),
                target_index: index,
                sweep_threshold: 0,
                slot: 1,
            })
            .collect();
        inner(&mut state).validator_pq_registrations = entries.into();
        state.apply_pending_mutations();
        state.hash_tree_root();
        let cache = PubkeyIndexCache::default();
        cache.validator_index(&state, &numbered(0)).unwrap();

        let timed = |name: &str, run: &mut dyn FnMut()| {
            let best = (0..5)
                .map(|_| {
                    let start = Instant::now();
                    run();
                    start.elapsed()
                })
                .min()
                .unwrap();
            println!("time of {name}: {best:?}");
        };
        timed("state root, nothing changed", &mut || {
            std::hint::black_box(state.hash_tree_root());
        });
        timed("state copy", &mut || {
            std::hint::black_box(state.clone());
        });
        let requests: Vec<_> = (REGISTERED..REGISTERED + 1_024)
            .map(|index| heze::ValidatorPqRegistrationRequest {
                source_address: address,
                validator_pubkey: numbered(index),
                pq_data: material(index),
                sweep_threshold: 0,
            })
            .collect();
        let few = [&requests[0]];
        timed("1 registration (and a state copy)", &mut || {
            process_validator_pq_registration_requests(&mut state.clone(), &few, &cache).unwrap();
        });
        let strangers: Vec<_> = (0..1_024)
            .map(|index| heze::ValidatorPqRegistrationRequest {
                validator_pubkey: numbered(1_000_000 + index),
                ..requests[0].clone()
            })
            .collect();
        let strangers: Vec<_> = strangers.iter().collect();
        timed(
            "1,024 for unknown validators (and a state copy)",
            &mut || {
                process_validator_pq_registration_requests(&mut state.clone(), &strangers, &cache)
                    .unwrap();
            },
        );
        let register_all = || {
            let mut post = state.clone();
            let requests: Vec<_> = requests.iter().collect();
            process_validator_pq_registration_requests(&mut post, &requests, &cache).unwrap();
            post
        };
        timed("1,024 registrations (and a state copy)", &mut || {
            std::hint::black_box(register_all());
        });
        // Registered afresh each time: the list keeps its hashes, so a second
        // root of the same state would only read them.
        timed("the same, and the state root after them", &mut || {
            let mut post = register_all();
            post.apply_pending_mutations();
            std::hint::black_box(post.hash_tree_root());
        });
        let mut post = register_all();
        assert_eq!(inner(&mut post).validator_pq_registrations.len(), 46_024);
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

    /// The key is the first 40 bytes (consensus-specs #5987, leanVM 0.24), not
    /// 36: two keys that share their first 36 bytes and differ in the next four
    /// are two keys, and a third that matches one of them in all 40 is refused.
    #[test]
    fn the_key_is_the_first_40_bytes() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        let compounding = COMPOUNDING_WITHDRAWAL_PREFIX;
        let with_key_tail = |tail: u8, rest: u8| {
            let mut data = pq_data(0xa0, rest);
            data[36..heze::PQ_PUBKEY_LENGTH].fill(tail);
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

    /// The key (the first 40 bytes) must be new among the *other* validators;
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

    /// An exit leaves every registration, the exiting validator's included, in
    /// place and in order (the list's order is part of the state root); its
    /// key stays taken, and it cannot change its own any more.
    #[test]
    fn an_exit_keeps_the_validators_registration_and_freezes_it() {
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
        let kept = [
            (0, pq_data(0xa0, 1)),
            (1, pq_data(0xa1, 1)),
            (2, pq_data(0xa2, 1)),
        ];
        assert_eq!(registered(&mut state), kept);
        // The exiting validator cannot replace its own.
        register(
            &mut state,
            1,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xb1, 1),
        );
        assert_eq!(registered(&mut state), kept);
        // Nor can another validator take its key.
        register(
            &mut state,
            3,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa1, 1),
        );
        assert_eq!(registered(&mut state), kept);
    }

    #[test]
    fn a_consolidation_keeps_the_sources_registration() {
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
        assert_eq!(
            registered(&mut state),
            [(0, pq_data(0xa0, 1)), (1, pq_data(0xa1, 1))]
        );
    }

    // -----------------------------------------------------------------------
    // Consolidation registrations (consensus-specs #5987) and the slot of the
    // latest write (#5990)
    // -----------------------------------------------------------------------

    /// A request from validator `index`, given compounding credentials, to
    /// consolidate into the validator whose key is `target`.
    fn consolidation_for(
        state: &mut BeaconState,
        index: u64,
        target: BlsPubkey,
        sweep_threshold: u16,
    ) -> heze::ValidatorPqRegistrationRequest {
        let mut data = [0; 80];
        data[heze::CONSOLIDATION_PREFIX_LENGTH..].copy_from_slice(&target.0);
        heze::ValidatorPqRegistrationRequest {
            sweep_threshold,
            ..request_for(state, index, COMPOUNDING_WITHDRAWAL_PREFIX, data)
        }
    }

    fn submit(state: &mut BeaconState, request: &heze::ValidatorPqRegistrationRequest) {
        process_validator_pq_registration_request(state, request, &PubkeyIndexCache::default())
            .unwrap();
    }

    fn entries(state: &mut BeaconState) -> Vec<heze::ValidatorPqRegistration> {
        inner(state)
            .validator_pq_registrations
            .iter()
            .cloned()
            .collect()
    }

    /// Payloads of registrations, re-registrations, key swaps and
    /// consolidations over a few validators and keys, against the
    /// specification's own scans of a plain list: same entries, in the same
    /// order, and the same root as the flat list of the specification's type.
    #[test]
    fn a_payloads_registrations_match_the_specifications_scans() {
        const VALIDATORS: u64 = 12;
        const KEYS: u64 = 16;

        /// The specification's loop body, for requests that already pass the
        /// checks on the validator and on the target's activity.
        fn scan(
            list: &mut Vec<heze::ValidatorPqRegistration>,
            index: u64,
            target: Option<u64>,
            data: heze::PqData,
        ) {
            let key = |data: &heze::PqData| data[..heze::PQ_PUBKEY_LENGTH].to_vec();
            let (target_index, pq_data) = match target {
                None => {
                    if list
                        .iter()
                        .any(|r| r.validator_index != index && key(&r.pq_data) == key(&data))
                    {
                        return;
                    }
                    (index, data)
                }
                Some(target) => {
                    let registered = |r: &heze::ValidatorPqRegistration| {
                        r.validator_index == target && r.target_index == target
                    };
                    if target == index || !list.iter().any(registered) {
                        return;
                    }
                    (target, [0; 80])
                }
            };
            let entry = heze::ValidatorPqRegistration {
                validator_index: index,
                pq_data,
                target_index,
                sweep_threshold: 0,
                slot: 0,
            };
            match list.iter_mut().find(|r| r.validator_index == index) {
                Some(existing) => *existing = entry,
                None => list.push(entry),
            }
        }

        let mut state = with_validators_at(ForkName::Heze, VALIDATORS as usize);
        let sources: Vec<_> = (0..VALIDATORS)
            .map(|index| credentialed(&mut state, index, COMPOUNDING_WITHDRAWAL_PREFIX))
            .collect();
        let slot = state.slot();
        let mut expected = Vec::new();
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut draw = |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % bound
        };
        for _payload in 0..60 {
            let mut requests = Vec::new();
            for _request in 0..20 {
                let index = draw(VALIDATORS);
                let target = (draw(4) == 0).then(|| draw(VALIDATORS));
                let mut data = pq_data(0xa0 + draw(KEYS) as u8, draw(3) as u8);
                if let Some(target) = target {
                    data[..heze::CONSOLIDATION_PREFIX_LENGTH].fill(0);
                    data[heze::CONSOLIDATION_PREFIX_LENGTH..]
                        .copy_from_slice(&sources[target as usize].0.0);
                }
                // Now and then a key no validator holds: ignored.
                let known = draw(8) != 0;
                if known {
                    scan(&mut expected, index, target, data);
                }
                let unknown = BlsPubkey([0x70 + draw(3) as u8; 48]);
                requests.push(heze::ValidatorPqRegistrationRequest {
                    source_address: sources[index as usize].1,
                    validator_pubkey: if known {
                        sources[index as usize].0
                    } else {
                        unknown
                    },
                    pq_data: data,
                    sweep_threshold: 0,
                });
            }
            let requests: Vec<_> = requests.iter().collect();
            process_validator_pq_registration_requests(
                &mut state,
                &requests,
                &PubkeyIndexCache::default(),
            )
            .unwrap();
            for entry in &mut expected {
                entry.slot = slot;
            }
            assert_eq!(entries(&mut state), expected);
            state.apply_pending_mutations();
            let flat = libssz_types::ProgressiveList::from(expected.clone());
            let list = &inner(&mut state).validator_pq_registrations;
            assert_eq!(list.hash_tree_root(), flat.hash_tree_root());
            assert_eq!(list.to_ssz(), flat.to_ssz());
        }
        assert!(
            expected
                .iter()
                .any(|entry| entry.target_index != entry.validator_index),
            "a consolidation was recorded"
        );
    }

    /// Registers validator `index` for itself, and returns its BLS key, the
    /// one [`credentialed`] gives it.
    fn register_for_itself(state: &mut BeaconState, index: u64) -> BlsPubkey {
        register(
            state,
            index,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa0 + index as u8, 1),
        );
        state.validator(index).unwrap().pubkey
    }

    #[test]
    fn a_consolidation_into_a_validator_registered_for_itself_is_recorded_with_zeroed_data() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        let target = register_for_itself(&mut state, 1);
        let request = consolidation_for(&mut state, 0, target, 0);
        submit(&mut state, &request);

        let consolidation = &entries(&mut state)[1];
        assert_eq!(consolidation.validator_index, 0);
        assert_eq!(consolidation.target_index, 1);
        assert_eq!(consolidation.pq_data, [0; 80]);
        assert_eq!(consolidation.sweep_threshold, 0);
        assert!(!consolidation.is_for_itself());
        assert!(entries(&mut state)[0].is_for_itself());
    }

    #[test]
    fn a_consolidation_is_ignored_unless_its_target_qualifies() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        let registered_target = register_for_itself(&mut state, 1);
        let refused = |state: &mut BeaconState, request: heze::ValidatorPqRegistrationRequest| {
            submit(state, &request);
            assert_eq!(entries(state).len(), 1, "{request:?} must be ignored");
        };

        // An unknown key.
        let request = consolidation_for(&mut state, 0, BlsPubkey([0x77; 48]), 0);
        refused(&mut state, request);
        // The validator itself.
        let own = credentialed(&mut state, 0, COMPOUNDING_WITHDRAWAL_PREFIX).0;
        let request = consolidation_for(&mut state, 0, own, 0);
        refused(&mut state, request);
        // A non-zero sweep threshold.
        let request = consolidation_for(&mut state, 0, registered_target, 1);
        refused(&mut state, request);
        // A target that has not registered at all.
        let unregistered = credentialed(&mut state, 2, COMPOUNDING_WITHDRAWAL_PREFIX).0;
        let request = consolidation_for(&mut state, 0, unregistered, 0);
        refused(&mut state, request);
        // A registered target that is not active yet.
        state.validator_mut(1).unwrap().activation_epoch = 3;
        let request = consolidation_for(&mut state, 0, registered_target, 0);
        refused(&mut state, request);
        state.validator_mut(1).unwrap().activation_epoch = 0;
        // A registered target that is still active but has initiated an exit.
        let current_epoch = get_current_epoch(&state);
        state.validator_mut(1).unwrap().exit_epoch = current_epoch + 5;
        assert!(is_active_validator(
            state.validator(1).unwrap(),
            current_epoch
        ));
        let request = consolidation_for(&mut state, 0, registered_target, 0);
        refused(&mut state, request);
        state.validator_mut(1).unwrap().exit_epoch = FAR_FUTURE_EPOCH;

        // With every check passing, the same request is recorded.
        let request = consolidation_for(&mut state, 0, registered_target, 0);
        submit(&mut state, &request);
        assert_eq!(entries(&mut state).len(), 2);
    }

    /// A target must be registered *for itself*: a validator whose own entry
    /// is a consolidation cannot be consolidated into, so no chain (and no
    /// loop) is ever recorded. One recorded before its target moved on stays.
    #[test]
    fn a_validator_that_consolidated_is_no_target_and_earlier_consolidations_into_it_stay() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        let first = register_for_itself(&mut state, 1);
        let second = register_for_itself(&mut state, 2);
        // 0 consolidates into 1, then 1 into 2.
        let request = consolidation_for(&mut state, 0, first, 0);
        submit(&mut state, &request);
        let request = consolidation_for(&mut state, 1, second, 0);
        submit(&mut state, &request);

        let targets: Vec<_> = entries(&mut state)
            .iter()
            .map(|registration| (registration.validator_index, registration.target_index))
            .collect();
        assert_eq!(targets, [(1, 2), (2, 2), (0, 1)]);

        // 3 cannot consolidate into 1 any more, nor 2 into 1 (a loop).
        register_for_itself(&mut state, 3);
        let request = consolidation_for(&mut state, 3, first, 0);
        submit(&mut state, &request);
        let request = consolidation_for(&mut state, 2, first, 0);
        submit(&mut state, &request);
        let targets: Vec<_> = entries(&mut state)
            .iter()
            .map(|registration| (registration.validator_index, registration.target_index))
            .collect();
        assert_eq!(targets, [(1, 2), (2, 2), (0, 1), (3, 3)]);
    }

    /// Every write records the state's slot and the requested threshold, and
    /// a validator's later request replaces its entry whatever either kind.
    #[test]
    fn a_write_records_its_slot_and_threshold_and_replaces_the_entry_of_either_kind() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        let target = register_for_itself(&mut state, 1);
        inner(&mut state).slot = 5;
        let request = heze::ValidatorPqRegistrationRequest {
            sweep_threshold: 2_048,
            ..request_for(
                &mut state,
                0,
                COMPOUNDING_WITHDRAWAL_PREFIX,
                pq_data(0xa0, 1),
            )
        };
        submit(&mut state, &request);
        let own = entries(&mut state)[1].clone();
        assert_eq!(
            (own.slot, own.sweep_threshold, own.target_index),
            (5, 2_048, 0)
        );

        // Turned into a consolidation, in place, at a later slot.
        inner(&mut state).slot = 9;
        let request = consolidation_for(&mut state, 0, target, 0);
        submit(&mut state, &request);
        let consolidation = entries(&mut state)[1].clone();
        assert_eq!(consolidation.validator_index, 0);
        assert_eq!(
            (
                consolidation.slot,
                consolidation.sweep_threshold,
                consolidation.target_index
            ),
            (9, 0, 1)
        );
        assert_eq!(consolidation.pq_data, [0; 80]);

        // And back to its own material.
        inner(&mut state).slot = 12;
        register(
            &mut state,
            0,
            COMPOUNDING_WITHDRAWAL_PREFIX,
            pq_data(0xa0, 2),
        );
        let own = entries(&mut state)[1].clone();
        assert_eq!((own.slot, own.target_index), (12, 0));
        assert_eq!(own.pq_data, pq_data(0xa0, 2));
        assert_eq!(entries(&mut state).len(), 2);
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
            pq_data: [0xc0 + seed; 40],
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
            [(BlsPubkey([1; 48]), [0xc1; 40])]
        );

        // A builder replaces its own data, keeping its one entry.
        let replaced = heze::BuilderPqRegistrationRequest {
            pq_data: [0xdd; 40],
            ..builder_request(1)
        };
        process_builder_pq_registration_request(&mut state, &replaced).unwrap();
        assert_eq!(
            registered_builders(&mut state),
            [(BlsPubkey([1; 48]), [0xdd; 40])]
        );
    }

    /// A builder's entry records the slot of its latest write; a request with
    /// the data it already holds is no write.
    #[test]
    fn a_builder_registration_records_the_slot_of_its_latest_write() {
        let mut state = with_validators_at(ForkName::Heze, 8);
        inner(&mut state).builders = vec![builder(1)].into();
        let slots = |state: &mut BeaconState| -> Vec<u64> {
            inner(state)
                .builder_pq_registrations
                .iter()
                .map(|registration| registration.slot)
                .collect()
        };

        inner(&mut state).slot = 4;
        process_builder_pq_registration_request(&mut state, &builder_request(1)).unwrap();
        assert_eq!(slots(&mut state), [4]);

        inner(&mut state).slot = 6;
        process_builder_pq_registration_request(&mut state, &builder_request(1)).unwrap();
        assert_eq!(slots(&mut state), [4]);

        let replaced = heze::BuilderPqRegistrationRequest {
            pq_data: [0xdd; 40],
            ..builder_request(1)
        };
        process_builder_pq_registration_request(&mut state, &replaced).unwrap();
        assert_eq!(slots(&mut state), [6]);
    }

    /// A builder's exit keeps its registration: its data stays reserved, and
    /// it cannot change it any more.
    #[test]
    fn a_builder_exit_keeps_its_registration_and_freezes_it() {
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
        let kept = [
            (BlsPubkey([1; 48]), [0xc1; 40]),
            (BlsPubkey([2; 48]), [0xc2; 40]),
        ];
        assert_eq!(registered_builders(&mut state), kept);

        // The exiting builder cannot replace its data.
        let again = heze::BuilderPqRegistrationRequest {
            pq_data: [0xee; 40],
            ..builder_request(1)
        };
        process_builder_pq_registration_request(&mut state, &again).unwrap();
        assert_eq!(registered_builders(&mut state), kept);
        // Nor can another builder take it.
        let taken = heze::BuilderPqRegistrationRequest {
            pq_data: builder_request(1).pq_data,
            ..builder_request(2)
        };
        process_builder_pq_registration_request(&mut state, &taken).unwrap();
        assert_eq!(registered_builders(&mut state), kept);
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
            sweep_threshold: 0,
        }]
        .try_into()
        .unwrap();
        assert!(run(pre_fork, gloas_root, &with_registration).is_err());
        let mut with_registration = requests.clone();
        with_registration.builder_pq_registrations = vec![heze::BuilderPqRegistrationRequest {
            source_address: Default::default(),
            builder_pubkey: BlsPubkey([9; 48]),
            pq_data: [1; 40],
        }]
        .try_into()
        .unwrap();
        assert!(run(pre_fork, gloas_root, &with_registration).is_err());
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
            .push(builder_request(1))
            .unwrap();
        let err =
            process_parent_execution_payload(&mut state, &block, &config, &caches.0, &caches.1);
        assert!(err.is_err());
    }

    #[test]
    fn the_requests_list_carries_the_two_registration_types_last() {
        let mut requests = heze::ExecutionRequests::default();
        assert!(get_execution_requests_list(&requests).is_empty());

        requests
            .builder_pq_registrations
            .push(builder_request(1))
            .unwrap();
        requests
            .validator_pq_registrations
            .push(heze::ValidatorPqRegistrationRequest {
                source_address: Default::default(),
                validator_pubkey: BlsPubkey([7; 48]),
                pq_data: pq_data(1, 2),
                sweep_threshold: 0,
            })
            .unwrap();
        requests
            .builder_exits
            .push(gloas::BuilderExitRequest {
                source_address: Default::default(),
                pubkey: BlsPubkey([1; 48]),
            })
            .unwrap();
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
        // One 150-byte validator record and one 108-byte builder record, as
        // the predeploy contracts return them.
        assert_eq!(list[1].len(), 1 + 150);
        assert_eq!(list[2].len(), 1 + 108);
        assert_eq!(list[1][1..], requests.validator_pq_registrations.to_ssz());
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
        let pubkey = BlsPubkey(secret_key_for(key_index).sk_to_pk().to_bytes());
        let mut withdrawal_credentials = Bytes32::ZERO;
        withdrawal_credentials.0[0] = prefix;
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
        let config = Config::active().with_fork_epoch(ForkName::Heze, 1);
        let fork_slot = preset::slots_per_epoch();
        let amount = preset::MIN_ACTIVATION_BALANCE;
        // Key 40 is no validator's: the test states hold default keys.
        let mut bls = signed_pending_deposit(40, BLS_WITHDRAWAL_PREFIX, amount, &config);
        bls.slot = fork_slot;
        let mut eth1 = signed_pending_deposit(41, ETH1_ADDRESS_WITHDRAWAL_PREFIX, amount, &config);
        eth1.slot = fork_slot;

        let mut heze_state = with_validators_at(ForkName::Heze, 8);
        apply_pending_deposit(&mut heze_state, &bls, &config).unwrap();
        assert_eq!(heze_state.validator_count(), 8, "skipped, with no refund");
        apply_pending_deposit(&mut heze_state, &eth1, &config).unwrap();
        assert_eq!(heze_state.validator_count(), 9);
        assert_eq!(heze_state.validator(8).unwrap().pubkey, eth1.pubkey);

        // Deposited in the last slot before the fork: exempt.
        bls.slot = fork_slot - 1;
        let mut exempt_state = with_validators_at(ForkName::Heze, 8);
        apply_pending_deposit(&mut exempt_state, &bls, &config).unwrap();
        assert_eq!(exempt_state.validator_count(), 9);
        bls.slot = fork_slot;

        // Gloas, which the rule does not reach, still creates it.
        let mut gloas_state = with_validators_at(ForkName::Gloas, 8);
        apply_pending_deposit(&mut gloas_state, &bls, &config).unwrap();
        assert_eq!(gloas_state.validator_count(), 9);
    }

    #[test]
    fn a_top_up_with_bls_credentials_still_reaches_an_existing_validator_at_heze() {
        let config = Config::active().with_fork_epoch(ForkName::Heze, 0);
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
        requests
            .validator_pq_registrations
            .push(request_for(
                &mut state,
                4,
                COMPOUNDING_WITHDRAWAL_PREFIX,
                pq_data(0xa4, 2),
            ))
            .unwrap();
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
        requests
            .builder_pq_registrations
            .push(builder_request(1))
            .unwrap();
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
