//! The beacon state transition on fuzzer-built blocks.
//!
//! Each input starts from a small, well-formed minimal-preset electra or fulu
//! state, advances it up to 32 slots (crossing epoch boundaries, and for
//! electra possibly the fulu upgrade), and has the node's own block producer
//! (`block_production::assemble_block`) build a valid empty block for that
//! slot. The rest of the input then edits the block: header fields, the RANDAO
//! reveal, the eth1 vote, the execution payload and its withdrawals, the
//! execution requests, the sync aggregate, and operations, some honestly
//! signed (attestations, proposer and attester slashings) so that the success
//! paths run too, some garbage.
//!
//! The block goes through `state_transition` with `validate_result = false`.
//! Any outcome but a panic is acceptable. Then it goes through again with
//! `validate_result = true`, sealed with the unvalidated post-state's root
//! when there is one, and signed by its proposer or forged (zeros, the point
//! at infinity, the input's bytes) as the input picks. Validation adds checks
//! and never changes the state, so: an honestly sealed block that applied
//! applies validated to the same root, a forged one is refused, and a block
//! refused unvalidated is refused validated too.
//!
//! Gloas is left out: its block carries a builder's bid rather than a
//! payload, and the producer here does not build one.

use std::sync::LazyLock;

use ethlambda_state_transition::beacon::block_production::{
    BlockInputs, Operations, advance_to_slot, assemble_block, empty_sync_aggregate, payload_inputs,
};
use ethlambda_state_transition::beacon::bls;
use ethlambda_state_transition::beacon::helpers::accessors::{
    PubkeyIndexCache, get_beacon_committee, get_beacon_proposer_index, get_block_root,
    get_block_root_at_slot, get_current_epoch, get_domain,
};
use ethlambda_state_transition::beacon::helpers::altair::get_next_sync_committee;
use ethlambda_state_transition::beacon::helpers::fulu::initialize_proposer_lookahead;
use ethlambda_state_transition::beacon::helpers::misc::compute_signing_root;
use ethlambda_state_transition::beacon::helpers::test_state::{
    sign_for, with_signing_validators_at,
};
use ethlambda_state_transition::beacon::stf::block::BlockProcessingOptions;
use ethlambda_state_transition::beacon::stf::{
    ExecutionEngine, OwnedBlockCaches, state_transition,
};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::constants;
use ethlambda_types::beacon::containers::{
    BeaconState, SignedBeaconBlock, capella, deneb, electra, shared,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{
    BlsPubkey, BlsSignature, Bytes32, DomainType, Epoch, ExecutionAddress, H160, HASH_SIZE,
    HashTreeRoot as _, KzgCommitment, Root, Slot, ValidatorIndex,
};
use ethlambda_types::beacon::signing::compute_epoch_at_slot;

use crate::Outcome;
use crate::input::Input;

/// Registry size of the starting states: enough for every committee and the
/// sync committee to have members, small enough to clone per input.
pub const VALIDATORS: usize = 16;

/// The furthest a block may sit past its pre-state, so that an input cannot
/// ask for an unbounded run of empty slots.
pub const MAX_SLOT_ADVANCE: u64 = 32;

/// The most edits one input applies.
const MAX_EDITS: usize = 16;

static ELECTRA: LazyLock<BeaconState> = LazyLock::new(|| prepared(ForkName::Electra));
static FULU: LazyLock<BeaconState> = LazyLock::new(|| prepared(ForkName::Fulu));

pub fn fuzz_stf_block_fuzz(data: &[u8]) -> Outcome {
    crate::select_preset();
    let mut input = Input::new(data);
    let fork = if input.bool() {
        ForkName::Fulu
    } else {
        ForkName::Electra
    };
    let config = config_for(fork);
    let base: &BeaconState = match fork {
        ForkName::Fulu => &FULU,
        _ => &ELECTRA,
    };
    let target_slot = base.slot() + 1 + input.below(MAX_SLOT_ADVANCE);
    let advanced = advance_to_slot(base, target_slot, &config)
        .expect("empty slots on a well-formed state process");

    let mut block = empty_block(&advanced, &config, Bytes32::from(input.array::<32>()));
    let edits = input.below(MAX_EDITS as u64 + 1) as usize;
    for _ in 0..edits {
        edit(&mut input, &advanced, &config, base.slot(), &mut block);
    }

    let engine = ExecutionEngine {
        execution_valid: input.u8() != 0xff,
    };
    let seal = Seal::from(&mut input);

    let unsigned = wrap(&advanced, block.clone(), BlsSignature::default());
    let caches = OwnedBlockCaches::default();
    let mut post = base.clone();
    let applied = state_transition(
        &mut post,
        &unsigned,
        false,
        &config,
        &engine,
        caches.caches(),
    )
    .is_ok();

    // Validated, on every input. A block that applied is sealed with its
    // post-state's root; the signature is the proposer's or the input's.
    let signing_state = if applied {
        block.state_root = post.hash_tree_root();
        &post
    } else {
        &advanced
    };
    let honest = sign_at(
        signing_state,
        block.proposer_index,
        constants::DOMAIN_BEACON_PROPOSER,
        compute_epoch_at_slot(block.slot),
        block.hash_tree_root(),
    );
    let signature = match seal {
        Seal::Honest => honest,
        Seal::Forged(forged) => forged_apart_from(forged, &honest),
    };
    let sealed = wrap(&advanced, block, signature);
    let mut validated = base.clone();
    let caches = OwnedBlockCaches::default();
    let validated_result = state_transition(
        &mut validated,
        &sealed,
        true,
        &config,
        &engine,
        caches.caches(),
    );
    match (applied, seal) {
        (true, Seal::Honest) => {
            validated_result.unwrap_or_else(|err| {
                panic!("a sealed block that applied unvalidated fails: {err}")
            });
            assert_eq!(
                validated.hash_tree_root(),
                post.hash_tree_root(),
                "validation changed the post-state"
            );
        }
        (true, Seal::Forged(_)) => assert!(
            validated_result.is_err(),
            "a block its proposer never signed applied validated"
        ),
        (false, _) => assert!(
            validated_result.is_err(),
            "validation accepted a block the unvalidated transition refused"
        ),
    }
    Outcome::from_deep(applied)
}

/// The proposer signature a block is validated with.
#[derive(Clone, Copy)]
enum Seal {
    /// The proposer's own, over the block as edited.
    Honest,
    /// Anything else: zeros, the point at infinity, or the input's bytes.
    Forged(BlsSignature),
}

impl Seal {
    fn from(input: &mut Input) -> Self {
        match input.below(4) {
            0 => Seal::Honest,
            1 => Seal::Forged(BlsSignature::default()),
            2 => Seal::Forged(BlsSignature(bls::G2_POINT_AT_INFINITY)),
            _ => Seal::Forged(BlsSignature(input.array())),
        }
    }
}

/// `forged`, changed if it happens to be the honest signature, so that a
/// `Seal::Forged` block is never one its proposer signed: input bytes can
/// spell the honest signature out. A signature is one compressed G2 point
/// and decoding refuses a non-canonical encoding, so any other 96 bytes are
/// another point, or none, and fail verification.
fn forged_apart_from(mut forged: BlsSignature, honest: &BlsSignature) -> BlsSignature {
    if forged == *honest {
        forged.0[0] ^= 0x01;
    }
    forged
}

/// Minimal, every fork through electra active from genesis. Fulu from genesis
/// for a fulu state; three epochs in for an electra one, so that a long slot
/// advance runs the fulu upgrade.
pub fn config_for(fork: ForkName) -> Config {
    let config = [
        ForkName::Altair,
        ForkName::Bellatrix,
        ForkName::Capella,
        ForkName::Deneb,
        ForkName::Electra,
    ]
    .into_iter()
    .fold(Config::minimal(), |config, fork| {
        config.with_fork_epoch(fork, 0)
    });
    let fulu_epoch = if fork == ForkName::Fulu { 0 } else { 3 };
    config.with_fork_epoch(ForkName::Fulu, fulu_epoch)
}

/// A state the producer can build on: the test builder's registry with real
/// keys, its sync committee (and fulu's proposer lookahead) computed from it
/// rather than left as placeholders.
pub fn prepared(fork: ForkName) -> BeaconState {
    crate::select_preset();
    let mut state = with_signing_validators_at(fork, VALIDATORS);
    let sync_committee = get_next_sync_committee(&state).expect("a populated registry");
    match &mut state {
        BeaconState::Electra(inner) => {
            inner.current_sync_committee = sync_committee.clone();
            inner.next_sync_committee = sync_committee;
        }
        BeaconState::Fulu(inner) => {
            let lookahead = initialize_proposer_lookahead(&BeaconState::Fulu(inner.clone()))
                .expect("a populated registry");
            inner.proposer_lookahead = lookahead.try_into().expect("one entry per lookahead slot");
            inner.current_sync_committee = sync_committee.clone();
            inner.next_sync_committee = sync_committee;
        }
        _ => unreachable!("only electra and fulu are prepared"),
    }
    state
}

/// The producer's empty block for `advanced`'s slot: proposer, parent, RANDAO
/// reveal, payload and state root all valid.
pub fn empty_block(
    advanced: &BeaconState,
    config: &Config,
    graffiti: Bytes32,
) -> electra::BeaconBlock {
    let payload = payload_inputs(advanced, config).expect("electra or fulu");
    let execution_payload = deneb::ExecutionPayload {
        parent_hash: payload.parent_hash,
        prev_randao: payload.prev_randao,
        timestamp: payload.timestamp,
        withdrawals: payload
            .withdrawals
            .try_into()
            .expect("the expected withdrawals fit a payload"),
        ..electra::BeaconBlockBody::empty().execution_payload
    };
    let epoch = get_current_epoch(advanced);
    let proposer = get_beacon_proposer_index(advanced).expect("a populated registry");
    let inputs = BlockInputs {
        randao_reveal: sign_at(
            advanced,
            proposer,
            constants::DOMAIN_RANDAO,
            epoch,
            epoch.hash_tree_root(),
        ),
        graffiti,
        attestations: Vec::new(),
        operations: Operations::default(),
        execution_payload,
        blob_kzg_commitments: Vec::new(),
        execution_requests: electra::ExecutionRequests::default(),
        sync_aggregate: empty_sync_aggregate(),
    };
    assemble_block(
        advanced,
        inputs,
        config,
        &PubkeyIndexCache::default(),
        BlockProcessingOptions::default(),
    )
    .expect("an empty block on a well-formed state assembles")
}

/// `block` in the signed shape of `state`'s fork.
fn wrap(
    state: &BeaconState,
    block: electra::BeaconBlock,
    signature: BlsSignature,
) -> SignedBeaconBlock {
    let signed = electra::SignedBeaconBlock {
        message: block,
        signature,
    };
    match state.fork_name() {
        ForkName::Fulu => SignedBeaconBlock::Fulu(signed),
        _ => SignedBeaconBlock::Electra(signed),
    }
}

/// `validator`'s signature over `root` under `state`'s domain for `domain_type`
/// at `epoch`.
fn sign_at(
    state: &BeaconState,
    validator: ValidatorIndex,
    domain_type: DomainType,
    epoch: Epoch,
    root: Root,
) -> BlsSignature {
    let domain = get_domain(state, domain_type, Some(epoch));
    sign_for(validator as usize, compute_signing_root(root, domain))
}

/// A validator index, mostly inside the registry and sometimes just past it.
fn validator_index(input: &mut Input) -> ValidatorIndex {
    input.below(VALIDATORS as u64 + 2)
}

fn pubkey_of(state: &BeaconState, index: ValidatorIndex) -> BlsPubkey {
    state
        .validator(index)
        .map(|validator| validator.pubkey)
        .unwrap_or(BlsPubkey([0x11; 48]))
}

fn signature(input: &mut Input) -> BlsSignature {
    match input.below(3) {
        0 => BlsSignature(bls::G2_POINT_AT_INFINITY),
        1 => BlsSignature::default(),
        _ => BlsSignature(input.array()),
    }
}

/// A slot whose block root `advanced` still holds, at most an epoch back.
fn recent_slot(input: &mut Input, advanced: &BeaconState) -> Slot {
    let back = 1 + input.below(preset::slots_per_epoch());
    advanced.slot().saturating_sub(back)
}

/// What an honest attester at `slot` would vote, or `None` when `advanced`
/// cannot answer for that slot.
fn honest_data(advanced: &BeaconState, slot: Slot) -> Option<shared::AttestationData> {
    let epoch = compute_epoch_at_slot(slot);
    let source = if epoch == get_current_epoch(advanced) {
        advanced.current_justified_checkpoint()
    } else {
        advanced.previous_justified_checkpoint()
    };
    Some(shared::AttestationData {
        slot,
        index: 0,
        beacon_block_root: get_block_root_at_slot(advanced, slot).ok()?,
        source,
        target: shared::Checkpoint {
            epoch,
            root: get_block_root(advanced, epoch).ok()?,
        },
    })
}

/// The aggregate signature of `signers` over `data`.
fn attest(
    advanced: &BeaconState,
    signers: &[ValidatorIndex],
    data: &shared::AttestationData,
) -> BlsSignature {
    let signatures: Vec<BlsSignature> = signers
        .iter()
        .map(|&signer| {
            sign_at(
                advanced,
                signer,
                constants::DOMAIN_BEACON_ATTESTER,
                data.target.epoch,
                data.hash_tree_root(),
            )
        })
        .collect();
    if signatures.is_empty() {
        return BlsSignature(bls::G2_POINT_AT_INFINITY);
    }
    bls::aggregate(&signatures).expect("signatures this harness made aggregate")
}

/// Applies one fuzzer-chosen edit to `block`.
fn edit(
    input: &mut Input,
    advanced: &BeaconState,
    config: &Config,
    base_slot: Slot,
    block: &mut electra::BeaconBlock,
) {
    let body = &mut block.body;
    // A failed push means the list is at its preset bound: the edit is
    // dropped, as a producer would drop it.
    match input.u8() % 20 {
        0 => body.graffiti = Bytes32::from(input.array::<32>()),
        1 => block.proposer_index = validator_index(input),
        2 => block.parent_root = Root::from(input.array::<HASH_SIZE>()),
        3 => body.randao_reveal = signature(input),
        4 => {
            body.eth1_data = shared::Eth1Data {
                deposit_root: Root::from(input.array::<HASH_SIZE>()),
                deposit_count: input.below(64),
                block_hash: Root::from(input.array::<HASH_SIZE>()),
            };
        }
        5 => {
            let _ = body.attestations.push(honest_attestation(input, advanced));
        }
        6 => {
            if let Some(last) = body.attestations.iter_mut().last() {
                let bit = input.below(last.aggregation_bits.len().max(1) as u64) as usize;
                let _ = last.aggregation_bits.set(bit, input.bool());
                let _ = last
                    .committee_bits
                    .set(input.below(4) as usize, input.bool());
                if input.chance(30) {
                    last.data.target.epoch = input.below(8);
                }
            }
        }
        7 => {
            let _ = body
                .proposer_slashings
                .push(proposer_slashing(input, advanced));
        }
        8 => {
            let _ = body
                .attester_slashings
                .push(attester_slashing(input, advanced));
        }
        9 => {
            let exit = shared::SignedVoluntaryExit {
                message: shared::VoluntaryExit {
                    epoch: input.below(8),
                    validator_index: validator_index(input),
                },
                signature: signature(input),
            };
            let _ = body.voluntary_exits.push(exit);
        }
        10 => {
            let deposit = shared::Deposit {
                proof: vec![
                    Bytes32::from(input.array::<32>());
                    constants::DEPOSIT_CONTRACT_TREE_DEPTH + 1
                ]
                .try_into()
                .expect("built at the proof's exact length"),
                data: shared::DepositData {
                    pubkey: pubkey_of(advanced, validator_index(input)),
                    withdrawal_credentials: Bytes32::from(input.array::<32>()),
                    amount: input.u64() % (2 * preset::MAX_EFFECTIVE_BALANCE_ELECTRA),
                    signature: signature(input),
                },
            };
            let _ = body.deposits.push(deposit);
        }
        11 => {
            let index = validator_index(input);
            let change = capella::SignedBLSToExecutionChange {
                message: capella::BLSToExecutionChange {
                    validator_index: index,
                    from_bls_pubkey: pubkey_of(advanced, index),
                    to_execution_address: H160(input.array()),
                },
                signature: signature(input),
            };
            let _ = body.bls_to_execution_changes.push(change);
        }
        12 => {
            let bits = &mut body.sync_aggregate.sync_committee_bits;
            let _ = bits.set(
                input.below(preset::sync_committee_size() as u64) as usize,
                true,
            );
            body.sync_aggregate.sync_committee_signature = signature(input);
        }
        13 => edit_payload(input, advanced, config, &mut body.execution_payload),
        14 => {
            let request = electra::DepositRequest {
                pubkey: pubkey_of(advanced, validator_index(input)),
                withdrawal_credentials: Bytes32::from(input.array::<32>()),
                amount: input.u64() % (2 * preset::MAX_EFFECTIVE_BALANCE_ELECTRA),
                signature: signature(input),
                index: input.below(64),
            };
            let _ = body.execution_requests.deposits.push(request);
        }
        15 => {
            let request = electra::WithdrawalRequest {
                source_address: ExecutionAddress::default(),
                validator_pubkey: pubkey_of(advanced, validator_index(input)),
                amount: match input.below(3) {
                    0 => 0,
                    1 => input.below(preset::MAX_EFFECTIVE_BALANCE_ELECTRA),
                    _ => input.u64(),
                },
            };
            let _ = body.execution_requests.withdrawals.push(request);
        }
        16 => {
            let request = electra::ConsolidationRequest {
                source_address: ExecutionAddress::default(),
                source_pubkey: pubkey_of(advanced, validator_index(input)),
                target_pubkey: pubkey_of(advanced, validator_index(input)),
            };
            let _ = body.execution_requests.consolidations.push(request);
        }
        17 => {
            let _ = body.blob_kzg_commitments.push(KzgCommitment(input.array()));
        }
        18 => block.slot = base_slot + input.below(MAX_SLOT_ADVANCE + 1),
        _ => block.state_root = Root::from(input.array::<HASH_SIZE>()),
    }
}

/// Edits one field of the payload `process_execution_payload` and
/// `process_withdrawals` check.
fn edit_payload(
    input: &mut Input,
    advanced: &BeaconState,
    config: &Config,
    payload: &mut deneb::ExecutionPayload,
) {
    match input.below(7) {
        0 => {
            payload.timestamp = payload
                .timestamp
                .wrapping_add(input.below(3))
                .wrapping_sub(1)
        }
        1 => payload.prev_randao = Bytes32::from(input.array::<32>()),
        2 => payload.parent_hash = Bytes32::from(input.array::<32>()),
        3 => {
            let withdrawal = capella::Withdrawal {
                index: input.below(4),
                validator_index: validator_index(input),
                address: H160(input.array()),
                amount: input.below(preset::MAX_EFFECTIVE_BALANCE_ELECTRA),
            };
            let _ = payload.withdrawals.push(withdrawal);
        }
        4 => {
            let length = input.below(64) as usize;
            let transaction = (0..length).map(|_| input.u8()).collect::<Vec<_>>();
            if let Ok(transaction) = transaction.try_into() {
                let _ = payload.transactions.push(transaction);
            }
        }
        5 => {
            payload.block_number = input.u64();
            payload.gas_used = input.u64();
            payload.gas_limit = input.u64();
        }
        _ => {
            // Back to the valid payload, so a later edit starts clean.
            let inputs = payload_inputs(advanced, config).expect("electra or fulu");
            payload.timestamp = inputs.timestamp;
            payload.prev_randao = inputs.prev_randao;
            payload.parent_hash = inputs.parent_hash;
        }
    }
}

/// An attestation for committee 0 of a recent slot, signed by the members
/// the input picks.
fn honest_attestation(input: &mut Input, advanced: &BeaconState) -> electra::Attestation {
    let slot = recent_slot(input, advanced);
    let committee = get_beacon_committee(advanced, slot, 0).unwrap_or_default();
    let data = honest_data(advanced, slot).unwrap_or_default();
    let mut aggregation_bits =
        electra::AggregationBits::with_length(committee.len()).unwrap_or_default();
    let mut signers = Vec::new();
    for (position, &member) in committee.iter().enumerate() {
        if input.chance(80) {
            let _ = aggregation_bits.set(position, true);
            signers.push(member);
        }
    }
    let mut committee_bits = electra::CommitteeBits::default();
    let _ = committee_bits.set(0, true);
    electra::Attestation {
        aggregation_bits,
        signature: attest(advanced, &signers, &data),
        data,
        committee_bits,
    }
}

/// Two headers by one proposer at one slot, each signed by that proposer:
/// slashable unless the input makes them equal or picks a bad slot.
fn proposer_slashing(input: &mut Input, advanced: &BeaconState) -> shared::ProposerSlashing {
    let proposer = validator_index(input);
    let slot = recent_slot(input, advanced);
    let mut header = || {
        let message = shared::BeaconBlockHeader {
            slot,
            proposer_index: proposer,
            parent_root: Root::from(input.array::<HASH_SIZE>()),
            state_root: Root::ZERO,
            body_root: Root::from([input.u8() & 1; HASH_SIZE]),
        };
        let signature = sign_at(
            advanced,
            proposer,
            constants::DOMAIN_BEACON_PROPOSER,
            compute_epoch_at_slot(slot),
            message.hash_tree_root(),
        );
        shared::SignedBeaconBlockHeader { message, signature }
    };
    shared::ProposerSlashing {
        signed_header_1: header(),
        signed_header_2: header(),
    }
}

/// Two votes by the same validators, both signed: a double vote when the
/// input gives them different block roots, else not slashable.
fn attester_slashing(input: &mut Input, advanced: &BeaconState) -> electra::AttesterSlashing {
    let mut indices: Vec<ValidatorIndex> = (0..1 + input.below(4))
        .map(|_| validator_index(input))
        .collect();
    indices.sort_unstable();
    if input.chance(90) {
        indices.dedup();
    }
    let slot = recent_slot(input, advanced);
    let data = honest_data(advanced, slot).unwrap_or_default();
    let indexed = |data: shared::AttestationData| electra::IndexedAttestation {
        attesting_indices: indices.clone().try_into().unwrap_or_default(),
        signature: attest(advanced, &indices, &data),
        data,
    };
    let first = indexed(data);
    let second_data = shared::AttestationData {
        beacon_block_root: Root::from([input.u8(); HASH_SIZE]),
        ..data
    };
    let second = indexed(second_data);
    electra::AttesterSlashing {
        attestation_1: first,
        attestation_2: second,
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_state_transition::beacon::helpers::test_state::secret_key_for;

    use super::*;

    #[test]
    fn a_forged_seal_spelling_the_honest_signature_is_changed_and_fails_verification() {
        let message = Root::from([7; HASH_SIZE]);
        let pubkey = BlsPubkey(secret_key_for(0).sk_to_pk().to_bytes());
        let honest = sign_for(0, message);
        assert!(bls::verify(&pubkey, message, &honest));

        let forged = forged_apart_from(honest, &honest);
        assert_ne!(forged, honest);
        assert!(!bls::verify(&pubkey, message, &forged));
    }

    #[test]
    fn a_forged_seal_other_than_the_honest_signature_is_kept() {
        let honest = sign_for(0, Root::from([7; 32]));
        for forged in [
            BlsSignature::default(),
            BlsSignature(bls::G2_POINT_AT_INFINITY),
            sign_for(1, Root::from([7; 32])),
        ] {
            assert_eq!(forged_apart_from(forged, &honest), forged);
        }
    }
}
