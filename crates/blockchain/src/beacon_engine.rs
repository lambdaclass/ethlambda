//! Turning a beacon block into an Engine API question, and an answer into a
//! fork choice verdict.
//!
//! This module is the seam between two crates that must not depend on each
//! other. `ethlambda-engine` is pure wire and must not pull in `blst` and
//! `c-kzg` through the state transition; `ethlambda-state-transition` must not
//! pull in `reqwest`. This crate already depends on both, so the assembly that
//! needs a helper from each lives here.
//!
//! # Everything a pre-gloas request needs comes from the block alone
//!
//! `NewPayloadRequest` in the specification reads `parent_beacon_block_root`
//! off `state.latest_block_header.parent_root`, which after
//! `process_block_header` is the block's own `parent_root`. The other three
//! fields are body fields. So the whole question is answerable before the state
//! transition runs, which is what lets the engine round trip happen outside the
//! state transition and the state transition stay synchronous.
//!
//! Gloas is the exception: its payload is revealed in an envelope, so its
//! request ([`gloas_new_payload_request`]) needs the block and the envelope.

use std::time::Instant;

use ethlambda_engine::types::PayloadStatusValue;
use ethlambda_engine::{EngineClient, EngineError, PayloadStatusV1};
use ethlambda_state_transition::beacon::containers::{self, SignedBeaconBlock};
use ethlambda_state_transition::beacon::fork_choice::PayloadValidity;
use ethlambda_state_transition::beacon::primitives::{Bytes32, Root};
use ethlambda_state_transition::beacon::stf::deneb::kzg_commitment_to_versioned_hash;
use ethlambda_state_transition::beacon::stf::electra::get_execution_requests_list;
use ethlambda_state_transition::beacon::stf::gloas;

/// Everything `engine_newPayloadV4` takes, derived from one block.
pub struct NewPayloadRequest<'a> {
    pub execution_payload: &'a containers::deneb::ExecutionPayload,
    pub versioned_hashes: Vec<Bytes32>,
    pub parent_beacon_block_root: Root,
    pub execution_requests: Vec<Vec<u8>>,
}

/// Everything `engine_newPayloadV5` takes, derived from a gloas block and the
/// envelope that reveals its payload.
pub struct GloasNewPayloadRequest<'a> {
    pub execution_payload: &'a containers::gloas::ExecutionPayload,
    pub versioned_hashes: Vec<Bytes32>,
    pub parent_beacon_block_root: Root,
    pub execution_requests: Vec<Vec<u8>>,
}

/// The question to ask about `block`'s revealed payload.
///
/// `Err(EnvelopeMismatch)` when `block` is not a gloas block, when the
/// envelope's `beacon_block_root` is not `block`'s root, or when the bid's
/// `block_hash` is not the payload's. Unlike [`new_payload_request`]'s `None`,
/// which means "nothing to ask, import it", none of these has an importable
/// reading, so a caller cannot mistake one for a pass. The checks are cheap
/// and stop an envelope being validated against a block it does not belong to.
///
/// `NewPayloadRequest` as `verify_execution_payload_envelope` builds it
/// (gloas `beacon-chain.md`): the payload and the requests come from the
/// envelope, the parent root is the envelope's own `parent_beacon_block_root`,
/// and the versioned hashes come from the BLOCK, off its bid's
/// `blob_kzg_commitments`, since the envelope does not carry commitments.
/// Requests go through gloas's own list builder, which also encodes the
/// builder deposit and exit request types.
///
/// A heze block is asked about the same way, with the same method: its
/// payload is gloas's, and what heze adds is three request types
/// (`0x05`, `0x06`, `0x07`) in the list
/// [`gloas::envelope_execution_requests_list`] encodes from the envelope's own
/// fork's requests. A fork before gloas
/// carries its payload in the block and is asked about with
/// [`new_payload_request`] and `engine_newPayloadV4`.
pub fn gloas_new_payload_request<'a>(
    block: &SignedBeaconBlock,
    envelope: &'a containers::SignedExecutionPayloadEnvelope,
) -> Result<GloasNewPayloadRequest<'a>, EngineError> {
    let mismatch = |reason: &str| Err(EngineError::EnvelopeMismatch(reason.to_string()));
    // `None` for every fork before gloas, and for a lean block.
    let Some(bid) = block.execution_payload_bid() else {
        return mismatch("the block is not a gloas block");
    };
    // The requests are encoded from the envelope's container, so it has to
    // be the one the block's fork defines.
    if envelope.fork() != block.fork_name() {
        return mismatch("the envelope is not the block's fork's container");
    }

    if envelope.beacon_block_root() != block.message_hash_tree_root() {
        return mismatch("the envelope's beacon_block_root is not the block's root");
    }
    let payload = envelope.payload();
    if bid.block_hash != payload.block_hash {
        return mismatch("the bid's block_hash is not the payload's block_hash");
    }

    let versioned_hashes = bid
        .blob_kzg_commitments
        .iter()
        .map(kzg_commitment_to_versioned_hash)
        .collect();

    Ok(GloasNewPayloadRequest {
        execution_payload: payload,
        versioned_hashes,
        parent_beacon_block_root: envelope.parent_beacon_block_root(),
        execution_requests: gloas::envelope_execution_requests_list(envelope),
    })
}

/// The question to ask about `block`, or `None` if there is nothing to ask.
///
/// `None` for phase0 and altair, which predate the merge and carry no payload,
/// and for a lean block, which is not a Beacon Chain shape at all. Bellatrix
/// through deneb are also `None` here for a different reason: this node
/// checkpoint-syncs onto a mainnet far past those forks and never imports one,
/// and `engine_newPayloadV4` would reject their payloads as an unsupported fork
/// anyway. Supporting them would mean the V1 through V3 methods too, for chains
/// this follower cannot reach.
///
/// Gloas is `None` too, genuinely rather than temporarily: ePBS (EIP-7732)
/// moves the payload out of the block into a separately gossiped envelope
/// (see `containers::gloas::SignedExecutionPayloadEnvelope`), so a gloas
/// block carries nothing this function could ask about at all. The engine
/// question gloas does ask, whether a payload is valid, belongs to that
/// envelope rather than to the block: see [`gloas_new_payload_request`].
pub fn new_payload_request(block: &SignedBeaconBlock) -> Option<NewPayloadRequest<'_>> {
    let inner = match block {
        SignedBeaconBlock::Electra(inner) | SignedBeaconBlock::Fulu(inner) => inner,
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Bellatrix(_)
        | SignedBeaconBlock::Capella(_)
        | SignedBeaconBlock::Deneb(_)
        | SignedBeaconBlock::Gloas(_)
        | SignedBeaconBlock::Heze(_)
        | SignedBeaconBlock::Lean(_) => return None,
    };

    let versioned_hashes = inner
        .message
        .body
        .blob_kzg_commitments
        .iter()
        .map(kzg_commitment_to_versioned_hash)
        .collect();

    Some(NewPayloadRequest {
        execution_payload: &inner.message.body.execution_payload,
        versioned_hashes,
        parent_beacon_block_root: inner.message.parent_root,
        execution_requests: get_execution_requests_list(&inner.message.body.execution_requests),
    })
}

/// Reads an execution client's status as the verdict `fork_choice::on_block`
/// takes.
///
/// A thin wrapper over the state transition's own `payload_validity`,
/// converting between the wire crate's status enum and the consensus crate's.
/// The two are separate types on purpose: the wire one is a JSON shape that
/// changes when the Engine API changes, and the consensus one is what
/// `optimistic-sync.md` defines.
pub fn verdict(status: &PayloadStatusV1) -> PayloadValidity {
    use ethlambda_state_transition::beacon::fork_choice::{
        PayloadStatusEnum, PayloadStatusV1 as ConsensusStatus, payload_validity,
    };

    let consensus_status = match status.status {
        PayloadStatusValue::Valid => PayloadStatusEnum::Valid,
        PayloadStatusValue::Invalid => PayloadStatusEnum::Invalid,
        PayloadStatusValue::Syncing => PayloadStatusEnum::Syncing,
        PayloadStatusValue::Accepted => PayloadStatusEnum::Accepted,
        PayloadStatusValue::InvalidBlockHash => PayloadStatusEnum::InvalidBlockHash,
    };
    payload_validity(&ConsensusStatus {
        status: consensus_status,
        latest_valid_hash: status.latest_valid_hash,
        validation_error: status.validation_error.clone(),
    })
}

/// [`NewPayloadRequest`] with its own copy of the payload, so it can move into
/// a spawned task.
///
/// The chain actor sends the question from a task of its own and runs the
/// block's state transition meanwhile (see `process_block`), and a task cannot
/// borrow the block the actor goes on using. Only the payload is copied: the
/// rest of the request is already owned, and the block itself, which also
/// carries the attestations and the other operations, is never cloned.
pub struct OwnedNewPayloadRequest {
    execution_payload: containers::deneb::ExecutionPayload,
    versioned_hashes: Vec<Bytes32>,
    parent_beacon_block_root: Root,
    execution_requests: Vec<Vec<u8>>,
}

impl NewPayloadRequest<'_> {
    /// Copies the borrowed payload so the request outlives the block.
    pub fn into_owned(self) -> OwnedNewPayloadRequest {
        OwnedNewPayloadRequest {
            execution_payload: self.execution_payload.clone(),
            versioned_hashes: self.versioned_hashes,
            parent_beacon_block_root: self.parent_beacon_block_root,
            execution_requests: self.execution_requests,
        }
    }
}

/// Asks the execution client about a block's payload, with a request already
/// built by [`new_payload_request`], which is how the actor sends it from a
/// task while it computes the transition.
///
/// `Err` means no verdict: no answer after the client's whole retry ladder, or
/// a JSON-RPC error answer ([`EngineError::Rpc`]), which is not retried.
/// `optimistic-sync.md` then requires the caller not to import the block and
/// not to touch fork choice. There is no "nothing to ask" reading: a request
/// existing means there was something to ask, and a block with none (pre-merge,
/// gloas) is [`PayloadValidity::NotRequired`] without a call.
pub async fn ask_request(
    client: &EngineClient,
    request: OwnedNewPayloadRequest,
) -> Result<PayloadValidity, EngineError> {
    let call = client.new_payload(
        &request.execution_payload,
        &request.versioned_hashes,
        request.parent_beacon_block_root,
        &request.execution_requests,
    );
    let status = timed_new_payload(call).await?;
    Ok(verdict(&status))
}

/// Awaits `call`, one `engine_newPayload*` request, and observes the time from
/// sending it to its answer as `lean_engine_new_payload_seconds`, under the
/// [`outcome_label`] of the verdict the answer reads as.
///
/// Every request this module sends goes through here, a block's payload and an
/// envelope's alike, so the metric is the execution client's time for every
/// payload it was asked about. A request refused before it is sent (an
/// envelope that does not match its block) never reaches it.
async fn timed_new_payload(
    call: impl Future<Output = Result<PayloadStatusV1, EngineError>>,
) -> Result<PayloadStatusV1, EngineError> {
    let sent = Instant::now();
    let status = call.await;
    let validity = status.as_ref().ok().map(verdict);
    let outcome = outcome_label(validity.as_ref());
    crate::metrics::observe_engine_new_payload(outcome, sent.elapsed());
    status
}

/// The `outcome` an answer is counted under: its verdict, or `no_verdict`
/// when there is none. That is either the retry ladder running out without an
/// answer, or a JSON-RPC error answer ([`EngineError::Rpc`]), which ends the
/// call at its first attempt since asking again would get the same refusal.
///
/// `not_required` is listed for completeness: a status from the execution
/// client always reads as one of the other three verdicts.
pub fn outcome_label(verdict: Option<&PayloadValidity>) -> &'static str {
    match verdict {
        Some(PayloadValidity::Validated) => "valid",
        Some(PayloadValidity::Optimistic) => "optimistic",
        Some(PayloadValidity::Invalidated { .. }) => "invalidated",
        Some(PayloadValidity::NotRequired) => "not_required",
        None => "no_verdict",
    }
}

/// Asks the execution client about the payload `envelope` reveals for `block`,
/// with `engine_newPayloadV5`, and hands back its raw answer.
///
/// Raw rather than read through [`verdict`], since the caller must tell
/// `INVALID_BLOCK_HASH` (the envelope's contents do not hash to its claimed
/// block hash, so only that envelope is bad) from `INVALID` (the payload the
/// hash names is bad). Never "nothing to ask": a block/envelope pair that does
/// not match is an [`EngineError::EnvelopeMismatch`], which the caller must
/// treat as a refusal to import.
pub async fn ask_envelope_status(
    client: &EngineClient,
    block: &SignedBeaconBlock,
    envelope: &containers::SignedExecutionPayloadEnvelope,
) -> Result<PayloadStatusV1, EngineError> {
    let request = gloas_new_payload_request(block, envelope)?;
    let call = client.new_payload_v5(
        request.execution_payload,
        &request.versioned_hashes,
        request.parent_beacon_block_root,
        &request.execution_requests,
    );
    timed_new_payload(call).await
}

#[cfg(test)]
mod tests {
    use ethlambda_state_transition::beacon::preset;
    use ethlambda_state_transition::beacon::primitives::{
        BlsSignature, ExecutionAddress, ExecutionBlockHash, HashTreeRoot as _, KzgCommitment,
        Uint256,
    };

    use super::*;

    /// An otherwise-zero electra signed block with `parent_root` set.
    ///
    /// Hand-built because the consensus containers deliberately do not derive
    /// `Default`, and `logs_bloom` is a fixed-length vector that has none even
    /// among its `SszList` neighbours. Matches the idiom in `stf/fulu.rs` and
    /// `containers/bellatrix.rs`.
    fn electra_block(parent_root: Root) -> containers::electra::SignedBeaconBlock {
        let execution_payload = containers::deneb::ExecutionPayload {
            parent_hash: ExecutionBlockHash::ZERO,
            fee_recipient: ExecutionAddress::ZERO,
            state_root: Bytes32::ZERO,
            receipts_root: Bytes32::ZERO,
            logs_bloom: containers::bellatrix::LogsBloom::try_from(vec![
                0u8;
                preset::BYTES_PER_LOGS_BLOOM
            ])
            .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
            prev_randao: Bytes32::ZERO,
            block_number: 0,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Uint256::ZERO,
            block_hash: ExecutionBlockHash::ZERO,
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
        };

        containers::electra::SignedBeaconBlock {
            message: containers::electra::BeaconBlock {
                slot: 0,
                proposer_index: 0,
                parent_root,
                state_root: Root::ZERO,
                body: containers::electra::BeaconBlockBody {
                    randao_reveal: BlsSignature::default(),
                    eth1_data: Default::default(),
                    graffiti: Bytes32::ZERO,
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                    sync_aggregate: Default::default(),
                    execution_payload,
                    bls_to_execution_changes: Default::default(),
                    blob_kzg_commitments: Default::default(),
                    execution_requests: containers::electra::ExecutionRequests {
                        deposits: Default::default(),
                        withdrawals: Default::default(),
                        consolidations: Default::default(),
                    },
                },
            },
            signature: BlsSignature::default(),
        }
    }

    #[test]
    fn a_pre_bellatrix_block_has_nothing_to_ask_about() {
        let block = SignedBeaconBlock::Phase0(containers::phase0::SignedBeaconBlock {
            message: containers::phase0::BeaconBlock {
                slot: 0,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: containers::phase0::BeaconBlockBody {
                    randao_reveal: BlsSignature::default(),
                    eth1_data: Default::default(),
                    graffiti: Bytes32::ZERO,
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                },
            },
            signature: BlsSignature::default(),
        });

        assert!(new_payload_request(&block).is_none());
    }

    #[test]
    fn a_request_takes_its_parent_beacon_block_root_from_the_blocks_parent() {
        let block = SignedBeaconBlock::Fulu(electra_block(Root::repeat_byte(9)));

        let request = new_payload_request(&block).expect("a fulu block carries a payload");

        assert_eq!(request.parent_beacon_block_root, Root::repeat_byte(9));
    }

    #[test]
    fn versioned_hashes_are_one_per_blob_commitment_and_versioned() {
        let mut inner = electra_block(Root::ZERO);
        inner
            .message
            .body
            .blob_kzg_commitments
            .push(KzgCommitment::default())
            .expect("one commitment fits");
        let block = SignedBeaconBlock::Fulu(inner);

        let request = new_payload_request(&block).expect("a fulu block carries a payload");

        assert_eq!(request.versioned_hashes.len(), 1);
        // EIP-4844 stamps the version byte over the first byte of the hash.
        assert_eq!(
            request.versioned_hashes[0].0[0],
            ethlambda_state_transition::beacon::constants::VERSIONED_HASH_VERSION_KZG
        );
    }

    /// A gloas envelope whose payload is otherwise zero.
    fn gloas_envelope(
        beacon_block_root: Root,
        parent_beacon_block_root: Root,
    ) -> containers::gloas::SignedExecutionPayloadEnvelope {
        let payload = containers::gloas::ExecutionPayload {
            parent_hash: ExecutionBlockHash::ZERO,
            fee_recipient: ExecutionAddress::ZERO,
            state_root: Bytes32::ZERO,
            receipts_root: Bytes32::ZERO,
            logs_bloom: containers::bellatrix::LogsBloom::try_from(vec![
                0u8;
                preset::BYTES_PER_LOGS_BLOOM
            ])
            .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
            prev_randao: Bytes32::ZERO,
            block_number: 0,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Uint256::ZERO,
            block_hash: ExecutionBlockHash::ZERO,
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: 5,
        };
        containers::gloas::SignedExecutionPayloadEnvelope {
            message: containers::gloas::ExecutionPayloadEnvelope {
                payload,
                execution_requests: Default::default(),
                builder_index: 0,
                beacon_block_root,
                parent_beacon_block_root,
            },
            signature: BlsSignature::default(),
        }
    }

    #[test]
    fn a_gloas_request_reads_each_input_from_the_place_the_spec_names() {
        let mut block = containers::gloas::SignedBeaconBlock::default();
        // The block's own parent root must NOT be what the request carries.
        block.message.parent_root = Root::repeat_byte(4);
        block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments
            .push(KzgCommitment::default());
        let block_root = block.message.hash_tree_root();
        let block = SignedBeaconBlock::Gloas(block);

        let mut envelope = gloas_envelope(block_root, Root::repeat_byte(9));
        envelope
            .message
            .execution_requests
            .builder_exits
            .push(Default::default());

        let envelope = containers::SignedExecutionPayloadEnvelope::from(envelope);
        let request = gloas_new_payload_request(&block, &envelope)
            .unwrap_or_else(|err| panic!("a matching pair has a request: {err}"));

        assert_eq!(request.parent_beacon_block_root, Root::repeat_byte(9));
        assert_eq!(request.execution_payload.slot_number, 5);
        assert_eq!(request.versioned_hashes.len(), 1);
        assert_eq!(
            request.versioned_hashes[0].0[0],
            ethlambda_state_transition::beacon::constants::VERSIONED_HASH_VERSION_KZG
        );
        // The builder exit type is only in gloas's list builder.
        assert_eq!(request.execution_requests.len(), 1);
        assert_eq!(
            request.execution_requests[0][0],
            ethlambda_state_transition::beacon::constants::BUILDER_EXIT_REQUEST_TYPE
        );
    }

    /// A heze payload is asked about like a gloas one, with heze's request
    /// types in the list; and only as heze's envelope.
    #[test]
    fn a_heze_request_carries_the_registration_request_type() {
        use ethlambda_state_transition::beacon::heze_test_chain::{self as chain, Parent};

        let anchor = chain::anchor();
        let mut requests = containers::heze::ExecutionRequests::default();
        requests
            .validator_pq_registrations
            .push(chain::registration_request(&anchor.state, 0xa4));
        let link = chain::build_on(&anchor.state, Parent::Empty, requests);

        let request = gloas_new_payload_request(&link.block, &link.envelope)
            .unwrap_or_else(|err| panic!("a matching pair has a request: {err}"));
        assert_eq!(request.execution_payload.slot_number, link.block.slot());
        assert_eq!(request.execution_requests.len(), 1);
        assert_eq!(
            request.execution_requests[0][0],
            ethlambda_state_transition::beacon::constants::VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE
        );

        // The same block with a gloas envelope has no request to send.
        let gloas = gloas_envelope(link.root, Root::ZERO);
        assert!(matches!(
            gloas_new_payload_request(&link.block, &gloas.into()),
            Err(EngineError::EnvelopeMismatch(_))
        ));
    }

    /// EIP-8148's request type goes to the execution client last, after the
    /// registration types, as the payload's 76-byte records.
    #[test]
    fn a_heze_request_carries_the_sweep_threshold_request_type() {
        use ethlambda_state_transition::beacon::constants;
        use ethlambda_state_transition::beacon::heze_test_chain::{self as chain, Parent};

        let anchor = chain::anchor();
        let mut requests = containers::heze::ExecutionRequests::default();
        requests
            .validator_pq_registrations
            .push(chain::registration_request(&anchor.state, 0xa4));
        requests
            .sweep_thresholds
            .push(chain::sweep_threshold_request(
                &anchor.state,
                64_000_000_000,
            ));
        let link = chain::build_on(&anchor.state, Parent::Empty, requests.clone());

        let request = gloas_new_payload_request(&link.block, &link.envelope)
            .unwrap_or_else(|err| panic!("a matching pair has a request: {err}"));
        let types: Vec<u8> = request
            .execution_requests
            .iter()
            .map(|element| element[0])
            .collect();
        assert_eq!(
            types,
            [
                constants::VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
                constants::SWEEP_THRESHOLD_REQUEST_TYPE,
            ]
        );
        let sweep = &request.execution_requests[1];
        assert_eq!(sweep.len(), 1 + 76);
        assert_eq!(
            sweep[1..],
            libssz::SszEncode::to_ssz(&requests.sweep_thresholds)
        );
    }

    #[test]
    fn a_pre_gloas_block_has_no_envelope_question() {
        let block = SignedBeaconBlock::Fulu(electra_block(Root::ZERO));
        let envelope = gloas_envelope(Root::ZERO, Root::ZERO);

        assert!(matches!(
            gloas_new_payload_request(&block, &envelope.clone().into()),
            Err(EngineError::EnvelopeMismatch(_))
        ));
    }

    #[test]
    fn an_envelope_for_another_block_is_refused() {
        let block = SignedBeaconBlock::Gloas(containers::gloas::SignedBeaconBlock::default());
        let envelope = gloas_envelope(Root::repeat_byte(0xee), Root::ZERO);

        assert!(matches!(
            gloas_new_payload_request(&block, &envelope.clone().into()),
            Err(EngineError::EnvelopeMismatch(_))
        ));
    }

    #[test]
    fn a_payload_other_than_the_bids_is_refused() {
        let inner = containers::gloas::SignedBeaconBlock::default();
        let block_root = inner.message.hash_tree_root();
        let block = SignedBeaconBlock::Gloas(inner);
        let mut envelope = gloas_envelope(block_root, Root::ZERO);
        envelope.message.payload.block_hash = ExecutionBlockHash::repeat_byte(0xab);

        assert!(matches!(
            gloas_new_payload_request(&block, &envelope.clone().into()),
            Err(EngineError::EnvelopeMismatch(_))
        ));
    }

    #[test]
    fn an_execution_status_becomes_the_matching_consensus_verdict() {
        let syncing = PayloadStatusV1 {
            status: PayloadStatusValue::Syncing,
            latest_valid_hash: None,
            validation_error: None,
        };
        assert_eq!(verdict(&syncing), PayloadValidity::Optimistic);

        let invalid = PayloadStatusV1 {
            status: PayloadStatusValue::Invalid,
            latest_valid_hash: Some(ExecutionBlockHash::repeat_byte(3)),
            validation_error: Some("bad".to_string()),
        };
        assert_eq!(
            verdict(&invalid),
            PayloadValidity::Invalidated {
                latest_valid_hash: Some(ExecutionBlockHash::repeat_byte(3)),
            }
        );
    }
}
