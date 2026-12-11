//! Assembling a self-built gloas block and the payload envelope that fulfills
//! it, per gloas `validator.md` ("Constructing the `BeaconBlockBody`") and
//! `builder.md` ("Constructing the `SignedExecutionPayloadBid`" and
//! "Constructing the `SignedExecutionPayloadEnvelope`").
//!
//! Gloas splits what fulu's [`super::block_production`] assembles in one piece:
//! the block commits to a bid, and the payload travels afterward in an
//! envelope. This node only ever builds for itself (`BUILDER_INDEX_SELF_BUILD`),
//! so the bid is its own: zero value, the G2 point at infinity for a
//! signature, and every field read off the payload its execution client built.
//! The proposer then owes the network the envelope (signed with its own key,
//! see `process_execution_payload_bid`'s self-build branch) and the data
//! columns of the blobs the bid commits to; [`assemble_gloas_block`] returns
//! the unsigned envelope next to the block.
//!
//! Everything the execution client supplies arrives already built. What this
//! module decides is what the consensus layer decides: which parent payload
//! the build extends ([`gloas_payload_inputs`]), which attestations and
//! payload attestations ride in the body, and the state root, which comes from
//! running the block through the fork's `process_block` on a copy of the state.
//!
//! # Heze
//!
//! A heze block is built by the same code. Heze keeps gloas's bid-centred
//! block and changes three things this module touches: the body has no
//! `eth1_data` or `deposits` (EIP-8015), and the execution requests, in the
//! body's `parent_execution_requests` and in the envelope, carry three more
//! lists (EIP-8483's two, EIP-8148's one). So the requests travel as [`ProposalRequests`], the wider
//! of the two forks' containers, and the fork of the state a block is built on
//! decides which fork's block, body and envelope come out, as
//! [`ProposedBlock`] and the fork-tagged
//! [`ExecutionPayloadEnvelope`](containers::ExecutionPayloadEnvelope).

use std::collections::BTreeMap;

use super::block_production::{Operations, pack_attestations};
use super::bls;
use super::config::Config;
use super::error::{Error, Result, verify};
use super::gossip::{execution_requests_within_limits, heze_requests_within_limits};
use super::helpers::accessors::{
    ActiveBalanceCache, PubkeyIndexCache, get_beacon_proposer_index, get_current_epoch,
    get_randao_mix,
};
use super::helpers::gloas::{
    can_builder_cover_bid, get_indexed_payload_attestation, get_ptc, gloas_state_ref,
    is_active_builder, is_attestation_same_slot, is_valid_indexed_payload_attestation,
};
use super::stf::{self, BlockCaches, OwnedBlockCaches};
use ethlambda_types::beacon::{
    constants,
    containers::{
        self, BeaconState, ProposedBlock,
        altair::SyncAggregate,
        capella::Withdrawal,
        electra,
        gloas::{
            self, BeaconBlock, BeaconBlockBody, ExecutionPayload, ExecutionPayloadBid,
            ExecutionPayloadEnvelope, ExecutionRequests, PayloadAttestation,
            PayloadAttestationData, PayloadAttestationMessage, SignedExecutionPayloadBid,
        },
        heze,
    },
    fork::ForkName,
    preset,
    primitives::{
        BlsSignature, Bytes32, ExecutionBlockHash, HashTreeRoot as _, KzgCommitment, Root, Slot,
        ValidatorIndex,
    },
};

/// A payload's execution requests as block production carries them: heze's
/// container, the wider of the two forks'. A gloas payload's requests convert
/// into it losslessly ([`From`]), and come back out with
/// [`gloas_requests`], which fails only for a value carrying a registration
/// or set sweep threshold request, which no gloas payload has.
pub type ProposalRequests = heze::ExecutionRequests;

/// `requests` as gloas's container, for a gloas block or envelope.
fn gloas_requests(requests: &ProposalRequests) -> Result<ExecutionRequests> {
    requests.to_gloas().ok_or(Error::SpecAssert(
        "a gloas payload carries no post-quantum registration or set sweep threshold request",
    ))
}

/// `apply_parent_execution_payload` of `state`'s own fork, on `requests`.
pub fn apply_parent_execution_payload(
    state: &mut BeaconState,
    requests: &ProposalRequests,
    config: &Config,
    active_balances: &ActiveBalanceCache,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<()> {
    match state.fork_name() {
        ForkName::Heze => stf::heze::apply_parent_execution_payload(
            state,
            requests,
            config,
            active_balances,
            pubkey_indices,
        ),
        // Gloas, and any other fork for the error gloas's own function gives.
        _ => stf::gloas::apply_parent_execution_payload(
            state,
            &gloas_requests(requests)?,
            config,
            active_balances,
            pubkey_indices,
        ),
    }
}

/// What the execution client needs to build the payload for the slot `state`
/// has been advanced to: `PayloadAttributesV4`, less the fee recipient, plus
/// the execution block the build extends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GloasPayloadInputs {
    pub timestamp: u64,
    pub prev_randao: Bytes32,
    pub withdrawals: Vec<Withdrawal>,
    /// The execution block the payload must extend: the head of the
    /// `forkchoiceUpdated` that starts the build.
    pub head_block_hash: ExecutionBlockHash,
    /// `hash_tree_root(state.latest_block_header)`.
    pub parent_beacon_block_root: Root,
    pub slot_number: u64,
    pub target_gas_limit: u64,
}

/// The payload inputs for the block at `state`'s slot, from `prepare_execution_payload`
/// (gloas `validator.md`).
///
/// `build_on_full` is `should_build_on_full(store, head, current_slot)`: the
/// proposer builds on the parent's revealed payload, so the parent's requests
/// (`parent_requests`, empty when the parent is pre-gloas) are applied to a
/// copy of the state first, and the withdrawals are those of that copy. Else
/// the parent's payload is skipped and the withdrawals are the ones the state
/// already expects. The target gas limit is the parent bid's own (contract
/// decision: this node expresses no preference of its own).
///
/// `pubkey_indices` resolves the parent's withdrawal and consolidation
/// requests; pass the `Store`'s shared table, as for [`assemble_gloas_block`].
pub fn gloas_payload_inputs(
    state: &BeaconState,
    build_on_full: bool,
    parent_requests: &ProposalRequests,
    config: &Config,
    pubkey_indices: &PubkeyIndexCache,
) -> Result<GloasPayloadInputs> {
    let inner = gloas_state_ref(state, "gloas_payload_inputs")?;
    let parent_bid = &inner.latest_execution_payload_bid;
    let (withdrawals, head_block_hash) = if build_on_full {
        let mut applied = state.clone();
        // A scratch copy used once: a fresh total-active-balance table, but
        // the caller's pubkey table, which a withdrawal or consolidation
        // request resolves through (a fresh one would ingest the registry).
        apply_parent_execution_payload(
            &mut applied,
            parent_requests,
            config,
            &ActiveBalanceCache::default(),
            pubkey_indices,
        )?;
        (
            stf::gloas::get_expected_withdrawals(&applied)?.withdrawals,
            parent_bid.block_hash,
        )
    } else {
        (
            inner.payload_expected_withdrawals.iter().cloned().collect(),
            parent_bid.parent_block_hash,
        )
    };
    Ok(GloasPayloadInputs {
        timestamp: stf::bellatrix::compute_timestamp_at_slot(state, state.slot(), config),
        prev_randao: get_randao_mix(state, get_current_epoch(state)),
        withdrawals,
        head_block_hash,
        parent_beacon_block_root: state.latest_block_header().hash_tree_root(),
        slot_number: state.slot(),
        target_gas_limit: parent_bid.gas_limit,
    })
}

/// `get_execution_requests` (gloas `validator.md`, and heze's): the execution
/// client's EIP-7685 request list into `fork`'s `ExecutionRequests`, as
/// [`ProposalRequests`]. Gloas has five kinds; heze adds the two post-quantum
/// registration kinds and the set sweep threshold kind, which a gloas
/// payload's list must not carry.
///
/// The types must be strictly ascending, no element empty, and every list
/// within its per-payload limit (`verify_execution_requests_limits`, the
/// lists being progressive and so unbounded by their type), which is checked
/// rather than trusted, since a list this node accepted would go into a bid
/// its peers then reject.
pub fn parse_gloas_execution_requests(
    fork: ForkName,
    list: &[Vec<u8>],
) -> Result<ProposalRequests> {
    let mut requests = ProposalRequests::default();
    let mut previous_type: Option<u8> = None;
    for element in list {
        let (&request_type, data) = element
            .split_first()
            .ok_or(Error::SpecAssert("an execution request carries its type"))?;
        verify(!data.is_empty(), "an execution request is not empty")?;
        verify(
            previous_type.is_none_or(|previous| request_type > previous),
            "execution request types are strictly ascending",
        )?;
        previous_type = Some(request_type);
        let malformed = |_| Error::SpecAssert("an execution request list decodes as SSZ");
        match request_type {
            constants::DEPOSIT_REQUEST_TYPE => {
                requests.deposits = libssz::SszDecode::from_ssz_bytes(data).map_err(malformed)?;
            }
            constants::WITHDRAWAL_REQUEST_TYPE => {
                requests.withdrawals =
                    libssz::SszDecode::from_ssz_bytes(data).map_err(malformed)?;
            }
            constants::CONSOLIDATION_REQUEST_TYPE => {
                requests.consolidations =
                    libssz::SszDecode::from_ssz_bytes(data).map_err(malformed)?;
            }
            constants::BUILDER_DEPOSIT_REQUEST_TYPE => {
                requests.builder_deposits =
                    libssz::SszDecode::from_ssz_bytes(data).map_err(malformed)?;
            }
            constants::BUILDER_EXIT_REQUEST_TYPE => {
                requests.builder_exits =
                    libssz::SszDecode::from_ssz_bytes(data).map_err(malformed)?;
            }
            constants::VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE if fork == ForkName::Heze => {
                requests.validator_pq_registrations =
                    libssz::SszDecode::from_ssz_bytes(data).map_err(malformed)?;
            }
            constants::BUILDER_PQ_REGISTRATION_REQUEST_TYPE if fork == ForkName::Heze => {
                requests.builder_pq_registrations =
                    libssz::SszDecode::from_ssz_bytes(data).map_err(malformed)?;
            }
            constants::SWEEP_THRESHOLD_REQUEST_TYPE if fork == ForkName::Heze => {
                requests.sweep_thresholds =
                    libssz::SszDecode::from_ssz_bytes(data).map_err(malformed)?;
            }
            _ => return Err(Error::SpecAssert("a known execution request type")),
        }
    }
    // Heze's three lists are empty for a gloas list, which refuses their
    // types above, so both bounds apply at either fork.
    verify(
        execution_requests_within_limits(&(&requests).into())
            && heze_requests_within_limits(&requests),
        "the execution requests are within their per-payload limits",
    )?;
    Ok(requests)
}

/// Pick the attestations for a gloas block at `state`'s slot from the
/// electra-shaped pool `candidates`.
///
/// Everything [`pack_attestations`] enforces, plus gloas `process_attestation`'s
/// payload-availability rule: `data.index` is `0` or `1`, and `0` when the
/// vote is for the block of its own slot (`is_attestation_same_slot`), which
/// `get_attestation_participation_flag_indices` asserts. A vote failing that
/// would fail the whole block, so it is left out here.
pub fn pack_gloas_attestations(
    state: &BeaconState,
    candidates: Vec<electra::Attestation>,
) -> Vec<gloas::Attestation> {
    let includable = |attestation: &electra::Attestation| {
        let data = &attestation.data;
        data.index < 2
            && is_attestation_same_slot(state, data)
                .is_ok_and(|same_slot| !same_slot || data.index == 0)
    };
    pack_attestations(state, candidates.into_iter().filter(includable).collect())
        .iter()
        .map(gloas::Attestation::from)
        .collect()
}

/// The payload attestations for a block at `state`'s slot, aggregated from the
/// pool's `messages` (gloas `validator.md`, "Payload attestations").
///
/// Only the parent block's own slot is attested to: the votes must be for
/// `parent_root`, and the parent must sit exactly one slot before this block.
/// Votes sharing one `PayloadAttestationData` become one aggregate. Its bit
/// `i` is set for every position `i` of `get_ptc(state, parent_slot)` whose
/// validator has a vote on that data, and that vote's signature is aggregated
/// once per such position: a validator holding two seats sets two bits and
/// contributes twice, which is what `get_indexed_payload_attestation` followed
/// by `FastAggregateVerify` over the repeated key expects.
///
/// An aggregate that does not verify against `state` is dropped, since one bad
/// operation fails the whole block. At most `MAX_PAYLOAD_ATTESTATIONS` are
/// returned, the ones covering the most seats first.
pub fn pack_payload_attestations(
    state: &BeaconState,
    parent_root: Root,
    parent_slot: Slot,
    messages: Vec<PayloadAttestationMessage>,
    config: &Config,
) -> Vec<PayloadAttestation> {
    if parent_slot.checked_add(1) != Some(state.slot()) {
        return Vec::new();
    }
    let messages = messages.into_iter().filter(|message| {
        message.data.beacon_block_root == parent_root && message.data.slot == parent_slot
    });
    let mut packed = aggregate_payload_attestations(state, parent_slot, messages, config);
    packed.sort_by_key(|(seats, _)| std::cmp::Reverse(*seats));
    packed
        .into_iter()
        .map(|(_, attestation)| attestation)
        .take(preset::MAX_PAYLOAD_ATTESTATIONS as usize)
        .collect()
}

/// Aggregate the votes of `messages` cast at `slot` into one
/// [`PayloadAttestation`] per distinct `PayloadAttestationData`, each paired
/// with the number of committee seats it covers.
///
/// The committee is `get_ptc(state, slot)`, so `state` must be within the
/// window that function reads (the slot's epoch, the one after it, or one
/// past `state`'s). Votes for another slot are skipped, and an aggregate that
/// does not verify against `state` is dropped. The order is the data roots',
/// not a ranking: callers that must cap the count sort by seats themselves.
pub fn aggregate_payload_attestations(
    state: &BeaconState,
    slot: Slot,
    messages: impl IntoIterator<Item = PayloadAttestationMessage>,
    config: &Config,
) -> Vec<(usize, PayloadAttestation)> {
    let Ok(ptc) = get_ptc(state, slot, config) else {
        return Vec::new();
    };

    // One entry per distinct data: the first signature each validator sent.
    let mut groups: BTreeMap<
        Root,
        (
            PayloadAttestationData,
            BTreeMap<ValidatorIndex, BlsSignature>,
        ),
    > = BTreeMap::new();
    for message in messages {
        if message.data.slot != slot {
            continue;
        }
        groups
            .entry(message.data.hash_tree_root())
            .or_insert_with(|| (message.data, BTreeMap::new()))
            .1
            .entry(message.validator_index)
            .or_insert(message.signature);
    }

    groups
        .into_values()
        .filter_map(|(data, votes)| {
            let mut aggregation_bits = gloas::PayloadTimelinessCommitteeBits::default();
            let mut signatures = Vec::new();
            for (position, validator) in ptc.iter().enumerate() {
                if let Some(signature) = votes.get(validator) {
                    aggregation_bits.set(position, true).ok()?;
                    signatures.push(*signature);
                }
            }
            let seats = signatures.len();
            let attestation = PayloadAttestation {
                aggregation_bits,
                data,
                signature: bls::aggregate(&signatures).ok()?,
            };
            let indexed = get_indexed_payload_attestation(state, &attestation, config).ok()?;
            is_valid_indexed_payload_attestation(state, &indexed).then_some((seats, attestation))
        })
        .collect()
}

/// `get_data_column_sidecars` (gloas `builder.md`): the `NUMBER_OF_COLUMNS`
/// column sidecars of the blobs a payload carries, named by the block they
/// belong to rather than by a signed header and an inclusion proof.
///
/// `blobs` are the raw blobs and `cell_proofs` the execution client's
/// flattened cell proofs, `CELLS_PER_EXT_BLOB` per blob in blob order
/// (`BlobsBundleV2`). The cells are recomputed from the blobs, since the
/// bundle carries only proofs. Fails when the proof count does not match, or
/// a blob is not valid. A payload without blobs has no sidecars at all
/// (consensus-specs #5767), not `NUMBER_OF_COLUMNS` empty ones.
pub fn gloas_data_column_sidecars(
    beacon_block_root: Root,
    slot: Slot,
    blobs: &[Vec<u8>],
    cell_proofs: &[ethlambda_types::beacon::primitives::KzgProof],
) -> Result<Vec<gloas::DataColumnSidecar>> {
    verify(
        cell_proofs.len() == blobs.len() * preset::CELLS_PER_EXT_BLOB,
        "a blob carries CELLS_PER_EXT_BLOB cell proofs",
    )?;
    if blobs.is_empty() {
        return Ok(Vec::new());
    }
    let per_blob_cells = blobs
        .iter()
        .map(|blob| super::kzg::compute_cells(blob))
        .collect::<Result<Vec<_>>>()?;

    (0..preset::NUMBER_OF_COLUMNS)
        .map(|column_index| {
            let mut column = Vec::with_capacity(blobs.len());
            let mut kzg_proofs = Vec::with_capacity(blobs.len());
            for (blob, cells) in per_blob_cells.iter().enumerate() {
                let cell = ethlambda_types::beacon::containers::fulu::Cell::try_from(
                    cells[column_index].to_bytes().to_vec(),
                )
                .map_err(|_| Error::SpecAssert("len(cell) == BYTES_PER_CELL"))?;
                column.push(cell);
                kzg_proofs.push(cell_proofs[blob * preset::CELLS_PER_EXT_BLOB + column_index]);
            }
            Ok(gloas::DataColumnSidecar {
                index: column_index as u64,
                column: column.into(),
                kzg_proofs: kzg_proofs.into(),
                slot,
                beacon_block_root,
            })
        })
        .collect()
}

/// What a gloas block body carries beyond what this module derives from the
/// state.
#[derive(Debug, Clone)]
pub struct GloasBlockInputs {
    pub randao_reveal: BlsSignature,
    pub graffiti: Bytes32,
    pub attestations: Vec<gloas::Attestation>,
    /// Slashings, exits and credential changes, as
    /// [`super::block_production::pack_operations`] returns them for a gloas
    /// state (electra's shapes, converted into the body here).
    pub operations: Operations,
    pub payload_attestations: Vec<PayloadAttestation>,
    /// The parent envelope's requests when building on its full payload and
    /// the parent is gloas or later; empty otherwise.
    pub parent_execution_requests: ProposalRequests,
    /// The payload `engine_getPayloadV6` built, which the envelope reveals.
    pub execution_payload: ExecutionPayload,
    /// The blobs bundle's commitments, which the bid commits to.
    pub blob_kzg_commitments: Vec<KzgCommitment>,
    /// The payload's own requests, which the bid commits to by root (of the
    /// block's fork's container) and the envelope carries.
    pub execution_requests: ProposalRequests,
    /// The block's sync aggregate: `empty_sync_aggregate`, or what
    /// `verified_sync_aggregate` vouched for.
    pub sync_aggregate: SyncAggregate,
}

/// What a gloas block body carries when it commits to another builder's bid
/// rather than to a payload this node built.
#[derive(Debug, Clone)]
pub struct GloasBidBlockInputs {
    pub randao_reveal: BlsSignature,
    pub graffiti: Bytes32,
    pub attestations: Vec<gloas::Attestation>,
    /// As [`GloasBlockInputs::operations`].
    pub operations: Operations,
    pub payload_attestations: Vec<PayloadAttestation>,
    pub parent_execution_requests: ProposalRequests,
    pub signed_bid: SignedExecutionPayloadBid,
    /// As [`GloasBlockInputs::sync_aggregate`].
    pub sync_aggregate: SyncAggregate,
}

impl Operations {
    /// The four lists in a gloas body's progressive containers, attester
    /// slashings converted to gloas's `AttesterSlashing`.
    fn into_gloas_lists(
        self,
    ) -> (
        gloas::ProposerSlashings,
        gloas::AttesterSlashings,
        gloas::VoluntaryExits,
        gloas::BlsToExecutionChanges,
    ) {
        let attester_slashings: Vec<gloas::AttesterSlashing> = self
            .attester_slashings
            .iter()
            .map(gloas::AttesterSlashing::from)
            .collect();
        (
            self.proposer_slashings.into(),
            attester_slashings.into(),
            self.voluntary_exits.into(),
            self.bls_to_execution_changes.into(),
        )
    }
}

/// What goes into a block body besides what the state supplies, whichever
/// fork's body it becomes.
struct BodyParts {
    randao_reveal: BlsSignature,
    graffiti: Bytes32,
    attestations: Vec<gloas::Attestation>,
    operations: Operations,
    payload_attestations: Vec<PayloadAttestation>,
    parent_execution_requests: ProposalRequests,
    signed_bid: SignedExecutionPayloadBid,
    sync_aggregate: SyncAggregate,
}

/// The unsigned block for `state.slot()` with `parts` in its body, as
/// `state`'s fork's block, and the state after it.
///
/// The block is run through the fork's `process_block` on a copy of `state`,
/// which fills `state_root` and is also what rejects a body the network
/// would, before anything is signed. A gloas body votes the state's own
/// `eth1_data`; a heze body has no such field, nor `deposits` (EIP-8015), and
/// carries the parent's requests in heze's container.
fn assemble_block(
    state: &BeaconState,
    parts: BodyParts,
    config: &Config,
    pubkey_indices: &PubkeyIndexCache,
    options: stf::block::BlockProcessingOptions,
) -> Result<(ProposedBlock, BeaconState)> {
    let (proposer_slashings, attester_slashings, voluntary_exits, bls_to_execution_changes) =
        parts.operations.into_gloas_lists();
    let slot = state.slot();
    let proposer_index = get_beacon_proposer_index(state)?;
    // `process_slots` filled the header's state root on the way out of the
    // parent's slot, so this is the parent block's root.
    let parent_root = state.latest_block_header().hash_tree_root();
    let mut post = state.clone();
    let scratch = OwnedBlockCaches::default();
    let caches = BlockCaches {
        pubkey_indices,
        ..scratch.caches()
    };
    let block = match state {
        BeaconState::Gloas(_) => {
            let body = BeaconBlockBody {
                randao_reveal: parts.randao_reveal,
                eth1_data: state.eth1_data()?.clone(),
                graffiti: parts.graffiti,
                proposer_slashings,
                attester_slashings,
                attestations: parts.attestations.into(),
                voluntary_exits,
                sync_aggregate: parts.sync_aggregate,
                bls_to_execution_changes,
                signed_execution_payload_bid: parts.signed_bid,
                payload_attestations: parts.payload_attestations.into(),
                parent_execution_requests: gloas_requests(&parts.parent_execution_requests)?,
                ..BeaconBlockBody::empty()
            };
            let mut block = BeaconBlock {
                slot,
                proposer_index,
                parent_root,
                state_root: Root::ZERO,
                body,
            };
            stf::gloas::process_block_and_verify(&mut post, &block, config, caches, options)?;
            block.state_root = post.hash_tree_root();
            ProposedBlock::Gloas(block)
        }
        BeaconState::Heze(_) => {
            let body = heze::BeaconBlockBody {
                randao_reveal: parts.randao_reveal,
                graffiti: parts.graffiti,
                proposer_slashings,
                attester_slashings,
                attestations: parts.attestations.into(),
                voluntary_exits,
                sync_aggregate: parts.sync_aggregate,
                bls_to_execution_changes,
                signed_execution_payload_bid: parts.signed_bid,
                payload_attestations: parts.payload_attestations.into(),
                parent_execution_requests: parts.parent_execution_requests,
            };
            let mut block = heze::BeaconBlock {
                slot,
                proposer_index,
                parent_root,
                state_root: Root::ZERO,
                body,
            };
            stf::heze::process_block_and_verify(&mut post, &block, config, caches, options)?;
            block.state_root = post.hash_tree_root();
            ProposedBlock::Heze(block)
        }
        other => {
            return Err(Error::UnsupportedForFork {
                function: "gloas block production",
                fork: other.fork_name(),
            });
        }
    };
    Ok((block, post))
}

/// The unsigned block for `state.slot()` committing to `inputs.signed_bid`, a
/// builder's bid rather than a payload this node built.
///
/// The body is [`assemble_gloas_block`]'s (the packed operations and the given
/// sync aggregate, and at gloas the state's own `eth1_data`), with the bid in
/// place of the self-build one. `process_block` on
/// a copy fills `state_root` and enforces `process_execution_payload_bid`:
/// the builder is active, covers the bid and signed it, and the bid's slot,
/// parent hash and root and randao are the state's. There is no envelope: the
/// builder reveals the payload itself. `options` and `pubkey_indices` are as
/// in [`assemble_gloas_block`].
pub fn assemble_gloas_block_on_bid(
    state: &BeaconState,
    inputs: GloasBidBlockInputs,
    config: &Config,
    pubkey_indices: &PubkeyIndexCache,
    options: stf::block::BlockProcessingOptions,
) -> Result<ProposedBlock> {
    let parts = BodyParts {
        randao_reveal: inputs.randao_reveal,
        graffiti: inputs.graffiti,
        attestations: inputs.attestations,
        operations: inputs.operations,
        payload_attestations: inputs.payload_attestations,
        parent_execution_requests: inputs.parent_execution_requests,
        signed_bid: inputs.signed_bid,
        sync_aggregate: inputs.sync_aggregate,
    };
    assemble_block(state, parts, config, pubkey_indices, options).map(|(block, _)| block)
}

/// Cheap pre-filter on the state advanced to the slot: whether the bid could
/// be packed into a block on `state`, so the producer skips a bid whose block
/// would fail rather than learning it from a full `process_block`.
///
/// Checks the bid is for `state`'s slot, parent root, previous randao and
/// parent payload (full: the parent bid's block hash; empty: the state's
/// `latest_block_hash`), that the builder exists, is a payload builder, is
/// active and covers the value, that the commitment count is within the preset
/// bound, and that the parent payload does not exit the builder when the bid
/// builds on it (`process_parent_execution_payload` runs before the bid, so a
/// builder that exits there is no longer active). The signature is not checked
/// here; `process_block` does.
pub fn bid_is_includable(
    state: &BeaconState,
    signed_bid: &SignedExecutionPayloadBid,
    parent_requests: &ProposalRequests,
) -> bool {
    // Gloas or heze: heze changes none of what this reads.
    let Some(inner) = state.gloas_family() else {
        return false;
    };
    let bid = &signed_bid.message;
    let parent_is_full = bid.parent_block_hash == inner.latest_execution_payload_bid.block_hash;
    let builds_on_known_parent =
        parent_is_full || bid.parent_block_hash == *inner.latest_block_hash;
    let Some(builder) = inner.builders.get(bid.builder_index as usize) else {
        return false;
    };
    let exited_by_parent = parent_is_full
        && parent_requests.builder_exits.iter().any(|exit| {
            exit.pubkey == builder.pubkey && exit.source_address == builder.execution_address
        });
    bid.slot == state.slot()
        && bid.parent_block_root == state.latest_block_header().hash_tree_root()
        && bid.prev_randao == get_randao_mix(state, get_current_epoch(state))
        && builds_on_known_parent
        && bid.block_hash != bid.parent_block_hash
        && builder.version == constants::PAYLOAD_BUILDER_VERSION
        && bid.blob_kzg_commitments.len() <= preset::MAX_BLOB_COMMITMENTS_PER_BLOCK
        && !exited_by_parent
        && is_active_builder(&inner, bid.builder_index).unwrap_or(false)
        && can_builder_cover_bid(&inner, bid.builder_index, bid.value).unwrap_or(false)
}

/// A produced block and the unsigned envelope that reveals its payload, both
/// as the fork's own containers.
#[derive(Debug, Clone)]
pub struct GloasProduced {
    pub block: ProposedBlock,
    pub envelope: containers::ExecutionPayloadEnvelope,
}

impl GloasProduced {
    /// Both halves as gloas's own containers; `None` for a heze production.
    pub fn into_gloas(self) -> Option<(BeaconBlock, ExecutionPayloadEnvelope)> {
        match (self.block, self.envelope) {
            (
                ProposedBlock::Gloas(block),
                containers::ExecutionPayloadEnvelope::Gloas(envelope),
            ) => Some((block, envelope)),
            _ => None,
        }
    }
}

/// The unsigned self-built block for the slot `state` has been advanced to, with
/// its state root computed, and the unsigned envelope for its payload.
///
/// A gloas body votes the state's own `eth1_data`; either fork's carries the
/// slashings, exits and credential changes in `inputs.operations` (converted to
/// gloas's containers, which heze keeps) and the sync aggregate it is given. The
/// block is run through the fork's `process_block` on a copy of `state`, which
/// is also what rejects a body the network would, before anything is signed.
/// The envelope is then checked against that post-state with every condition
/// `verify_execution_payload_envelope` holds it to except the signature, so a
/// malformed build fails here and not on the network. `options` is what the
/// `process_block` run may leave unchecked: only a caller that set
/// `skip_randao_verification` passes anything but the default.
///
/// `pubkey_indices` is the pubkey table that run resolves the parent's
/// execution requests and the sync committee through. A node passes its
/// `Store`'s shared one: a fresh table would first ingest the whole registry,
/// which at mainnet's size costs more than the registry scans it replaces. The
/// run's committee and total-active-balance tables are fresh.
pub fn assemble_gloas_block(
    state: &BeaconState,
    inputs: GloasBlockInputs,
    config: &Config,
    pubkey_indices: &PubkeyIndexCache,
    options: stf::block::BlockProcessingOptions,
) -> Result<GloasProduced> {
    let payload = &inputs.execution_payload;
    // The bid commits to the requests as the block's fork's container: the
    // two forks' containers have different roots even when empty.
    let execution_requests_root = match state.fork_name() {
        ForkName::Heze => inputs.execution_requests.hash_tree_root(),
        _ => gloas_requests(&inputs.execution_requests)?.hash_tree_root(),
    };
    let bid = ExecutionPayloadBid {
        parent_block_hash: payload.parent_hash,
        parent_block_root: state.latest_block_header().hash_tree_root(),
        block_hash: payload.block_hash,
        prev_randao: payload.prev_randao,
        fee_recipient: payload.fee_recipient,
        gas_limit: payload.gas_limit,
        builder_index: constants::BUILDER_INDEX_SELF_BUILD,
        slot: state.slot(),
        value: 0,
        execution_payment: 0,
        blob_kzg_commitments: inputs.blob_kzg_commitments.into(),
        execution_requests_root,
    };
    let parts = BodyParts {
        randao_reveal: inputs.randao_reveal,
        graffiti: inputs.graffiti,
        attestations: inputs.attestations,
        operations: inputs.operations,
        payload_attestations: inputs.payload_attestations,
        parent_execution_requests: inputs.parent_execution_requests,
        signed_bid: SignedExecutionPayloadBid {
            message: bid,
            signature: BlsSignature(bls::G2_POINT_AT_INFINITY),
        },
        sync_aggregate: inputs.sync_aggregate,
    };
    let (block, post) = assemble_block(state, parts, config, pubkey_indices, options)?;

    let (beacon_block_root, parent_beacon_block_root) = (block.block_root(), block.parent_root());
    let envelope = match &block {
        ProposedBlock::Gloas(_) => {
            containers::ExecutionPayloadEnvelope::Gloas(ExecutionPayloadEnvelope {
                payload: inputs.execution_payload,
                execution_requests: gloas_requests(&inputs.execution_requests)?,
                builder_index: constants::BUILDER_INDEX_SELF_BUILD,
                beacon_block_root,
                parent_beacon_block_root,
            })
        }
        ProposedBlock::Heze(_) => {
            containers::ExecutionPayloadEnvelope::Heze(heze::ExecutionPayloadEnvelope {
                payload: inputs.execution_payload,
                execution_requests: inputs.execution_requests,
                builder_index: constants::BUILDER_INDEX_SELF_BUILD,
                beacon_block_root,
                parent_beacon_block_root,
            })
        }
    };
    check_envelope(&post, &envelope, config)?;
    Ok(GloasProduced { block, envelope })
}

/// `verify_execution_payload_envelope` (gloas `fork-choice.md`) without its
/// signature check and its engine call, against `post`, the state after the
/// block the envelope belongs to.
///
/// Mirrors [`stf::gloas::verify_execution_payload_envelope`] condition for
/// condition rather than calling it, because that function verifies the
/// signature first and the producer has none to give yet: the proposer signs
/// the envelope after this node hands it over.
///
/// It also bounds the request lists, which that function does not: gossip
/// rejects an envelope past a per-payload limit
/// (`verify_execution_requests_limits`), and so does the child block's
/// `apply_parent_execution_payload`.
fn check_envelope(
    post: &BeaconState,
    envelope: &containers::ExecutionPayloadEnvelope,
    config: &Config,
) -> Result<()> {
    let payload = envelope.payload();
    verify(
        envelope.fork() == post.fork_name(),
        "the envelope is the state's fork's container",
    )?;
    let mut header = post.latest_block_header().clone();
    header.state_root = post.compute_state_root();
    verify(
        envelope.beacon_block_root() == header.hash_tree_root(),
        "envelope.beacon_block_root == hash_tree_root(header)",
    )?;
    verify(
        envelope.parent_beacon_block_root() == post.latest_block_header().parent_root,
        "envelope.parent_beacon_block_root == state.latest_block_header.parent_root",
    )?;
    let inner = gloas_state_ref(post, "check_envelope")?;
    let bid = &inner.latest_execution_payload_bid;
    verify(
        envelope.builder_index() == bid.builder_index,
        "envelope.builder_index == bid.builder_index",
    )?;
    verify(
        payload.prev_randao == bid.prev_randao,
        "payload.prev_randao == bid.prev_randao",
    )?;
    verify(
        payload.gas_limit == bid.gas_limit,
        "payload.gas_limit == bid.gas_limit",
    )?;
    verify(
        payload.block_hash == bid.block_hash,
        "payload.block_hash == bid.block_hash",
    )?;
    verify(
        envelope.execution_requests_root() == bid.execution_requests_root,
        "hash_tree_root(envelope.execution_requests) == bid.execution_requests_root",
    )?;
    let requests_within_limits = match envelope {
        containers::ExecutionPayloadEnvelope::Gloas(envelope) => {
            execution_requests_within_limits(&(&envelope.execution_requests).into())
        }
        containers::ExecutionPayloadEnvelope::Heze(envelope) => {
            let requests = &envelope.execution_requests;
            execution_requests_within_limits(&requests.into())
                && heze_requests_within_limits(requests)
        }
    };
    verify(
        requests_within_limits,
        "verify_execution_requests_limits(envelope.execution_requests)",
    )?;
    verify(
        payload.slot_number == post.slot(),
        "payload.slot_number == state.slot",
    )?;
    verify(
        payload.parent_hash == *inner.latest_block_hash,
        "payload.parent_hash == state.latest_block_hash",
    )?;
    verify(
        payload.timestamp == stf::bellatrix::compute_timestamp_at_slot(post, post.slot(), config),
        "payload.timestamp == compute_time_at_slot(state, state.slot)",
    )?;
    verify(
        payload.withdrawals.hash_tree_root() == inner.payload_expected_withdrawals.hash_tree_root(),
        "hash_tree_root(payload.withdrawals) == hash_tree_root(state.payload_expected_withdrawals)",
    )?;
    Ok(())
}

/// Gloas test fixtures shared by this module's tests and by the Beacon API's
/// (`test-utils` feature): a gloas state a block can be built on, and the pieces
/// an execution client would hand over.
#[cfg(any(test, feature = "test-utils"))]
pub mod test_support {
    use super::*;
    use crate::beacon::ForkName;
    use crate::beacon::block_production::{advance_to_slot, empty_sync_aggregate};
    use crate::beacon::helpers::accessors::{CommitteeCache, get_domain};
    use crate::beacon::helpers::fulu::initialize_proposer_lookahead;
    use crate::beacon::helpers::gloas::compute_ptc;
    use crate::beacon::helpers::misc::compute_signing_root;
    use crate::beacon::helpers::test_state::{sign_for, with_signing_validators_at};
    use crate::beacon::stf::block::BlockProcessingOptions;
    use ethlambda_types::beacon::containers::bellatrix::{ExtraData, LogsBloom};
    use ethlambda_types::beacon::primitives::Uint256;

    pub const PARENT_BLOCK_HASH: u8 = 0x11;
    pub const GRANDPARENT_BLOCK_HASH: u8 = 0x10;

    /// The schedule these fixtures assume: gloas from epoch 0.
    pub fn config() -> Config {
        Config::mainnet().with_fork_epoch(ForkName::Gloas, 0)
    }

    /// A gloas state at slot 32, the post-state of a parent block whose
    /// payload was revealed, its PTC for slot 32 filled from the real registry,
    /// with the lookahead and sync committee a real registry would give it.
    pub fn parent_state() -> BeaconState {
        let mut state = with_signing_validators_at(ForkName::Gloas, 64);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let sync_committee =
            crate::beacon::helpers::altair::get_next_sync_committee(&state).unwrap();
        let ptc = compute_ptc(&state, state.slot(), &CommitteeCache::default()).unwrap();
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("built as gloas")
        };
        inner.proposer_lookahead = lookahead.try_into().unwrap();
        inner.current_sync_committee = sync_committee.clone();
        inner.next_sync_committee = sync_committee;
        inner.latest_block_header.slot = inner.slot;
        inner.latest_block_hash = ExecutionBlockHash::repeat_byte(GRANDPARENT_BLOCK_HASH);
        inner.latest_execution_payload_bid = ExecutionPayloadBid {
            parent_block_hash: ExecutionBlockHash::repeat_byte(GRANDPARENT_BLOCK_HASH),
            block_hash: ExecutionBlockHash::repeat_byte(PARENT_BLOCK_HASH),
            gas_limit: 30_000_000,
            slot: inner.slot,
            builder_index: constants::BUILDER_INDEX_SELF_BUILD,
            execution_requests_root: ExecutionRequests::default().hash_tree_root(),
            ..Default::default()
        };
        // The window entry `get_ptc` reads for a slot of the state's own epoch.
        let window_index =
            (preset::slots_per_epoch() + inner.slot % preset::slots_per_epoch()) as usize;
        inner.ptc_window[window_index] = ptc;
        state
    }

    /// [`parent_state`] advanced to slot 33, the state a block is built on.
    pub fn state_to_build_on() -> BeaconState {
        let state = parent_state();
        let slot = state.slot() + 1;
        advance_to_slot(&state, slot, &config()).unwrap()
    }

    /// The payload an execution client would build for `inputs`.
    pub fn payload_for(inputs: &GloasPayloadInputs) -> ExecutionPayload {
        ExecutionPayload {
            parent_hash: inputs.head_block_hash,
            fee_recipient: Default::default(),
            state_root: Bytes32::repeat_byte(1),
            receipts_root: Bytes32::repeat_byte(2),
            logs_bloom: LogsBloom::try_from(vec![0u8; preset::BYTES_PER_LOGS_BLOOM]).unwrap(),
            prev_randao: inputs.prev_randao,
            block_number: 7,
            gas_limit: inputs.target_gas_limit,
            gas_used: 0,
            timestamp: inputs.timestamp,
            extra_data: ExtraData::default(),
            base_fee_per_gas: Uint256::from_u128(7),
            block_hash: ExecutionBlockHash::repeat_byte(0x22),
            transactions: Default::default(),
            withdrawals: inputs.withdrawals.clone().into(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: inputs.slot_number,
        }
    }

    /// The proposer's real RANDAO reveal for `state`'s slot.
    pub fn randao_reveal(state: &BeaconState) -> BlsSignature {
        let proposer = get_beacon_proposer_index(state).unwrap();
        let epoch = get_current_epoch(state);
        let domain = get_domain(state, constants::DOMAIN_RANDAO, Some(epoch));
        sign_for(
            proposer as usize,
            compute_signing_root(epoch.hash_tree_root(), domain),
        )
    }

    /// What [`produce`] built: these fixtures' states are gloas, so both
    /// halves are gloas's own containers.
    #[derive(Debug, Clone)]
    pub struct Produced {
        pub block: BeaconBlock,
        pub envelope: ExecutionPayloadEnvelope,
    }

    /// A block and envelope for `state` carrying one blob commitment.
    pub fn produce(
        state: &BeaconState,
        build_on_full: bool,
        payload_attestations: Vec<PayloadAttestation>,
    ) -> Result<Produced> {
        let requests = ProposalRequests::default();
        let inputs = gloas_payload_inputs(
            state,
            build_on_full,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )?;
        assemble_gloas_block(
            state,
            GloasBlockInputs {
                sync_aggregate: empty_sync_aggregate(),
                randao_reveal: randao_reveal(state),
                graffiti: Bytes32::repeat_byte(7),
                attestations: Vec::new(),
                operations: Default::default(),
                payload_attestations,
                parent_execution_requests: requests,
                execution_payload: payload_for(&inputs),
                blob_kzg_commitments: vec![KzgCommitment([5; 48])],
                execution_requests: ProposalRequests::default(),
            },
            &config(),
            &PubkeyIndexCache::default(),
            BlockProcessingOptions::default(),
        )
        .map(|produced| {
            let (block, envelope) = produced.into_gloas().expect("a gloas state");
            Produced { block, envelope }
        })
    }

    /// The state after `block` is applied to `state`, as the chain stores it.
    pub fn post_state(state: &BeaconState, block: &BeaconBlock) -> BeaconState {
        let mut post = state.clone();
        stf::gloas::process_block_and_verify(
            &mut post,
            block,
            &config(),
            OwnedBlockCaches::default().caches(),
            BlockProcessingOptions::default(),
        )
        .unwrap();
        post
    }

    /// The proposer's signature over `block`, as a validator client gives it.
    pub fn sign_block(state: &BeaconState, block: &BeaconBlock) -> BlsSignature {
        let domain = get_domain(state, constants::DOMAIN_BEACON_PROPOSER, None);
        sign_for(
            block.proposer_index as usize,
            compute_signing_root(block.hash_tree_root(), domain),
        )
    }

    /// The proposer's signature over `envelope` under `DOMAIN_BEACON_BUILDER`,
    /// against the block's post-state.
    pub fn sign_envelope(
        post: &BeaconState,
        proposer: ValidatorIndex,
        envelope: &ExecutionPayloadEnvelope,
    ) -> BlsSignature {
        let domain = get_domain(post, constants::DOMAIN_BEACON_BUILDER, None);
        sign_for(
            proposer as usize,
            compute_signing_root(envelope.hash_tree_root(), domain),
        )
    }
}

#[cfg(test)]
mod gloas_block_production_tests {
    use super::super::stf::ExecutionEngine;
    use super::test_support::*;
    use super::*;
    use crate::beacon::block_production::empty_sync_aggregate;
    use crate::beacon::helpers::accessors::{get_block_root_at_slot, get_domain};
    use crate::beacon::helpers::misc::compute_signing_root;
    use crate::beacon::helpers::test_state::sign_for;
    use crate::beacon::stf::block::{BlockProcessingOptions, RandaoVerification};

    /// A vote on the parent block (slot 32) signed by `validator`.
    fn ptc_message(
        state: &BeaconState,
        validator: ValidatorIndex,
        data: PayloadAttestationData,
    ) -> PayloadAttestationMessage {
        let domain = get_domain(
            state,
            constants::DOMAIN_PTC_ATTESTER,
            Some(ethlambda_types::beacon::signing::compute_epoch_at_slot(
                data.slot,
            )),
        );
        PayloadAttestationMessage {
            validator_index: validator,
            data,
            signature: sign_for(
                validator as usize,
                compute_signing_root(data.hash_tree_root(), domain),
            ),
        }
    }

    fn parent_vote(state: &BeaconState, present: bool) -> PayloadAttestationData {
        PayloadAttestationData {
            beacon_block_root: state.latest_block_header().hash_tree_root(),
            slot: state.slot() - 1,
            payload_present: present,
            blob_data_available: true,
        }
    }

    /// A sync aggregate of committee `positions` signing `root` under the
    /// state's own domain for slot `state.slot - 1`.
    fn sync_aggregate_over(state: &BeaconState, root: Root, positions: &[usize]) -> SyncAggregate {
        let previous_slot = state.slot() - 1;
        let domain = get_domain(
            state,
            constants::DOMAIN_SYNC_COMMITTEE,
            Some(previous_slot / preset::slots_per_epoch()),
        );
        let signing_root = compute_signing_root(root, domain);
        let (committee, _) = state.sync_committees().unwrap();
        let mut aggregate = empty_sync_aggregate();
        let mut signatures = Vec::new();
        for &position in positions {
            let pubkey = committee.pubkeys[position];
            let index = (0..64)
                .find(|&index| state.validator(index).unwrap().pubkey == pubkey)
                .expect("the committee is drawn from the registry");
            signatures.push(sign_for(index as usize, signing_root));
            aggregate.sync_committee_bits.set(position, true).unwrap();
        }
        aggregate.sync_committee_signature = bls::aggregate(&signatures).unwrap();
        aggregate
    }

    #[test]
    fn a_verified_sync_aggregate_is_packed_and_a_wrong_one_is_replaced() {
        use crate::beacon::block_production::verified_sync_aggregate;

        let state = state_to_build_on();
        let parent_root = get_block_root_at_slot(&state, state.slot() - 1).unwrap();
        let good = sync_aggregate_over(&state, parent_root, &[0, 1, 2]);
        assert_eq!(verified_sync_aggregate(&state, good.clone()), good);
        let wrong = sync_aggregate_over(&state, Root::repeat_byte(1), &[0, 1, 2]);
        assert_eq!(
            verified_sync_aggregate(&state, wrong),
            empty_sync_aggregate()
        );

        let requests = ProposalRequests::default();
        let inputs = gloas_payload_inputs(
            &state,
            true,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        let produced = assemble_gloas_block(
            &state,
            GloasBlockInputs {
                operations: Default::default(),
                sync_aggregate: good.clone(),
                randao_reveal: randao_reveal(&state),
                graffiti: Bytes32::repeat_byte(7),
                attestations: Vec::new(),
                payload_attestations: Vec::new(),
                parent_execution_requests: requests,
                execution_payload: payload_for(&inputs),
                blob_kzg_commitments: Vec::new(),
                execution_requests: ProposalRequests::default(),
            },
            &config(),
            &PubkeyIndexCache::default(),
            BlockProcessingOptions::default(),
        )
        .unwrap();
        let (block, _) = produced.into_gloas().expect("a gloas state");
        assert_eq!(block.body.sync_aggregate, good);
    }

    #[test]
    fn a_self_built_block_passes_the_stf_with_a_real_signature_and_its_envelope_verifies() {
        let state = state_to_build_on();
        let produced = produce(&state, true, Vec::new()).unwrap();
        let Produced { block, envelope } = &produced;

        // Signed by the proposer, as a validator client would.
        let signed = gloas::SignedBeaconBlock {
            message: block.clone(),
            signature: {
                let domain = get_domain(&state, constants::DOMAIN_BEACON_PROPOSER, None);
                sign_for(
                    block.proposer_index as usize,
                    compute_signing_root(block.hash_tree_root(), domain),
                )
            },
        };
        let wrapped = ethlambda_types::beacon::containers::SignedBeaconBlock::Gloas(signed);
        assert!(stf::verify_block_signature(&state, &wrapped));

        // Applying it again, the way a peer importing it would, lands on the
        // state root it claims.
        let mut post = state.clone();
        stf::block::process_block(
            &mut post,
            &wrapped,
            &config(),
            &ExecutionEngine::valid(),
            OwnedBlockCaches::default().caches(),
            BlockProcessingOptions::default(),
        )
        .unwrap();
        assert_eq!(block.state_root, post.hash_tree_root());

        // The envelope, signed by the same proposer under DOMAIN_BEACON_BUILDER,
        // passes the full import-side check.
        let domain = get_domain(&post, constants::DOMAIN_BEACON_BUILDER, None);
        let signed_envelope = gloas::SignedExecutionPayloadEnvelope {
            message: envelope.clone(),
            signature: sign_for(
                block.proposer_index as usize,
                compute_signing_root(envelope.hash_tree_root(), domain),
            ),
        };
        stf::gloas::verify_execution_payload_envelope(
            &post,
            &signed_envelope.into(),
            &config(),
            &ExecutionEngine::valid(),
        )
        .unwrap();
        assert_eq!(envelope.beacon_block_root, block.hash_tree_root());
        assert_eq!(envelope.parent_beacon_block_root, block.parent_root);
    }

    #[test]
    fn the_bid_is_a_zero_value_self_build_over_the_payload() {
        let state = state_to_build_on();
        let produced = produce(&state, true, Vec::new()).unwrap();
        let signed_bid = &produced.block.body.signed_execution_payload_bid;
        let bid = &signed_bid.message;
        let payload = &produced.envelope.payload;
        assert_eq!(bid.builder_index, constants::BUILDER_INDEX_SELF_BUILD);
        assert_eq!((bid.value, bid.execution_payment), (0, 0));
        assert_eq!(
            signed_bid.signature,
            BlsSignature(bls::G2_POINT_AT_INFINITY)
        );
        assert_eq!(bid.slot, state.slot());
        assert_eq!(bid.parent_block_hash, payload.parent_hash);
        assert_eq!(bid.block_hash, payload.block_hash);
        assert_eq!(bid.prev_randao, payload.prev_randao);
        assert_eq!(bid.gas_limit, payload.gas_limit);
        assert_eq!(
            bid.parent_block_root,
            state.latest_block_header().hash_tree_root()
        );
        assert_eq!(bid.blob_kzg_commitments.len(), 1);
        assert_eq!(
            bid.execution_requests_root,
            produced.envelope.execution_requests.hash_tree_root()
        );
    }

    #[test]
    fn building_on_full_extends_the_parent_payload_and_on_empty_skips_it() {
        let state = state_to_build_on();
        let requests = ProposalRequests::default();
        let full = gloas_payload_inputs(
            &state,
            true,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        let empty = gloas_payload_inputs(
            &state,
            false,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        assert_eq!(
            full.head_block_hash,
            ExecutionBlockHash::repeat_byte(PARENT_BLOCK_HASH)
        );
        assert_eq!(
            empty.head_block_hash,
            ExecutionBlockHash::repeat_byte(GRANDPARENT_BLOCK_HASH)
        );
        assert_eq!(full.slot_number, state.slot());
        assert_eq!(full.target_gas_limit, 30_000_000);
        assert_eq!(
            full.parent_beacon_block_root,
            state.latest_block_header().hash_tree_root()
        );

        // Both are valid blocks, and the empty one's bid names the older hash.
        let on_full = produce(&state, true, Vec::new()).unwrap();
        let on_empty = produce(&state, false, Vec::new()).unwrap();
        let parent_hash = |produced: &Produced| {
            produced
                .block
                .body
                .signed_execution_payload_bid
                .message
                .parent_block_hash
        };
        assert_eq!(parent_hash(&on_full), full.head_block_hash);
        assert_eq!(parent_hash(&on_empty), empty.head_block_hash);
    }

    #[test]
    fn a_gloas_block_with_the_infinity_reveal_is_produced_only_when_randao_is_skipped() {
        let state = state_to_build_on();
        let skip = BlockProcessingOptions {
            randao: RandaoVerification::Skip,
            ..Default::default()
        };
        let produce_with = |options| {
            let requests = ProposalRequests::default();
            let inputs = gloas_payload_inputs(
                &state,
                true,
                &requests,
                &config(),
                &PubkeyIndexCache::default(),
            )
            .unwrap();
            assemble_gloas_block(
                &state,
                GloasBlockInputs {
                    operations: Default::default(),
                    sync_aggregate: empty_sync_aggregate(),
                    randao_reveal: BlsSignature(bls::G2_POINT_AT_INFINITY),
                    graffiti: Bytes32::ZERO,
                    attestations: Vec::new(),
                    payload_attestations: Vec::new(),
                    parent_execution_requests: requests,
                    execution_payload: payload_for(&inputs),
                    blob_kzg_commitments: Vec::new(),
                    execution_requests: ProposalRequests::default(),
                },
                &config(),
                &PubkeyIndexCache::default(),
                options,
            )
        };
        assert!(produce_with(BlockProcessingOptions::default()).is_err());

        let (block, _) = produce_with(skip)
            .unwrap()
            .into_gloas()
            .expect("a gloas state");
        assert_eq!(
            block.body.randao_reveal,
            BlsSignature(bls::G2_POINT_AT_INFINITY)
        );

        // Importing it with the same option lands on the state root it names.
        let mut post = state.clone();
        stf::gloas::process_block_and_verify(
            &mut post,
            &block,
            &config(),
            OwnedBlockCaches::default().caches(),
            skip,
        )
        .unwrap();
        assert_eq!(block.state_root, post.hash_tree_root());
    }

    #[test]
    fn a_payload_on_the_wrong_parent_is_refused_before_signing() {
        let state = state_to_build_on();
        let requests = ProposalRequests::default();
        let inputs = gloas_payload_inputs(
            &state,
            true,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        let mut payload = payload_for(&inputs);
        payload.parent_hash = ExecutionBlockHash::repeat_byte(9);
        let result = assemble_gloas_block(
            &state,
            GloasBlockInputs {
                operations: Default::default(),
                sync_aggregate: empty_sync_aggregate(),
                randao_reveal: randao_reveal(&state),
                graffiti: Bytes32::ZERO,
                attestations: Vec::new(),
                payload_attestations: Vec::new(),
                parent_execution_requests: requests,
                execution_payload: payload,
                blob_kzg_commitments: Vec::new(),
                execution_requests: ProposalRequests::default(),
            },
            &config(),
            &PubkeyIndexCache::default(),
            BlockProcessingOptions::default(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn a_withdrawal_set_the_state_does_not_expect_is_refused() {
        let state = state_to_build_on();
        let requests = ProposalRequests::default();
        let inputs = gloas_payload_inputs(
            &state,
            true,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        let mut payload = payload_for(&inputs);
        payload.withdrawals = vec![Withdrawal {
            index: 99,
            validator_index: 1,
            address: Default::default(),
            amount: 1,
        }]
        .into();
        let produced = assemble_gloas_block(
            &state,
            GloasBlockInputs {
                operations: Default::default(),
                sync_aggregate: empty_sync_aggregate(),
                randao_reveal: randao_reveal(&state),
                graffiti: Bytes32::ZERO,
                attestations: Vec::new(),
                payload_attestations: Vec::new(),
                parent_execution_requests: requests,
                execution_payload: payload,
                blob_kzg_commitments: Vec::new(),
                execution_requests: ProposalRequests::default(),
            },
            &config(),
            &PubkeyIndexCache::default(),
            BlockProcessingOptions::default(),
        );
        assert!(produced.is_err());
    }

    #[test]
    fn payload_attestations_set_every_seat_and_aggregate_every_signature() {
        let state = state_to_build_on();
        let ptc = get_ptc(&state, state.slot() - 1, &config()).unwrap();
        let first = ptc[0];
        let second = *ptc.iter().find(|validator| **validator != first).unwrap();
        let data = parent_vote(&state, true);
        let messages = vec![
            ptc_message(&state, first, data),
            ptc_message(&state, second, data),
            // Another view of the payload: its own aggregate.
            ptc_message(&state, first, parent_vote(&state, false)),
        ];
        let parent_root = state.latest_block_header().hash_tree_root();
        let packed =
            pack_payload_attestations(&state, parent_root, state.slot() - 1, messages, &config());

        assert_eq!(packed.len(), 2);
        let aggregate = &packed[0];
        assert_eq!(aggregate.data, data);
        let seats = |validator: ValidatorIndex| ptc.iter().filter(|v| **v == validator).count();
        let expected_bits: Vec<usize> = ptc
            .iter()
            .enumerate()
            .filter(|(_, validator)| **validator == first || **validator == second)
            .map(|(position, _)| position)
            .collect();
        let set: Vec<usize> = (0..preset::ptc_size())
            .filter(|&position| aggregate.aggregation_bits.get(position).unwrap_or(false))
            .collect();
        assert_eq!(set, expected_bits);
        assert_eq!(set.len(), seats(first) + seats(second));

        // It rides in a block that passes the full STF.
        let produced = produce(&state, true, packed).unwrap();
        assert_eq!(produced.block.body.payload_attestations.len(), 2);
    }

    #[test]
    fn payload_attestations_for_another_parent_or_a_distant_slot_are_left_out() {
        let state = state_to_build_on();
        let ptc = get_ptc(&state, state.slot() - 1, &config()).unwrap();
        let data = parent_vote(&state, true);
        let message = ptc_message(&state, ptc[0], data);
        let parent_root = state.latest_block_header().hash_tree_root();

        // Not the parent block.
        assert!(
            pack_payload_attestations(
                &state,
                Root::repeat_byte(9),
                state.slot() - 1,
                vec![message.clone()],
                &config()
            )
            .is_empty()
        );
        // The parent is two slots back: nothing to attest to.
        assert!(
            pack_payload_attestations(
                &state,
                parent_root,
                state.slot() - 2,
                vec![message],
                &config()
            )
            .is_empty()
        );
        // A forged signature does not verify, so the aggregate is dropped.
        let mut forged = ptc_message(&state, ptc[0], data);
        forged.signature = ptc_message(&state, ptc[0], parent_vote(&state, false)).signature;
        assert!(
            pack_payload_attestations(
                &state,
                parent_root,
                state.slot() - 1,
                vec![forged],
                &config()
            )
            .is_empty()
        );
    }

    /// A single-committee vote at slot 32 signed by committee 0's first member.
    fn vote(state: &BeaconState, beacon_block_root: Root, index: u64) -> electra::Attestation {
        use crate::beacon::helpers::accessors::{get_beacon_committee, get_block_root};
        let epoch = get_current_epoch(state);
        let data = ethlambda_types::beacon::containers::shared::AttestationData {
            slot: state.slot() - 1,
            index,
            beacon_block_root,
            source: state.current_justified_checkpoint(),
            target: ethlambda_types::beacon::containers::shared::Checkpoint {
                epoch,
                root: get_block_root(state, epoch).unwrap(),
            },
        };
        let members = get_beacon_committee(state, data.slot, 0).unwrap();
        let domain = get_domain(state, constants::DOMAIN_BEACON_ATTESTER, Some(epoch));
        let mut aggregation_bits = electra::AggregationBits::with_length(members.len()).unwrap();
        aggregation_bits.set(0, true).unwrap();
        let mut committee_bits = electra::CommitteeBits::default();
        committee_bits.set(0, true).unwrap();
        electra::Attestation {
            aggregation_bits,
            data,
            signature: sign_for(
                members[0] as usize,
                compute_signing_root(data.hash_tree_root(), domain),
            ),
            committee_bits,
        }
    }

    #[test]
    fn attestations_honor_the_gloas_payload_index_rules() {
        let state = state_to_build_on();
        let parent_root = state.latest_block_header().hash_tree_root();
        // A vote for an older block may name either payload status.
        let elsewhere = Root::repeat_byte(1);
        assert_eq!(
            pack_gloas_attestations(&state, vec![vote(&state, elsewhere, 1)]).len(),
            1
        );
        // A vote for the block of its own slot must say 0, and none says 2.
        assert!(pack_gloas_attestations(&state, vec![vote(&state, parent_root, 1)]).is_empty());
        assert_eq!(
            pack_gloas_attestations(&state, vec![vote(&state, parent_root, 0)]).len(),
            1
        );
        assert!(pack_gloas_attestations(&state, vec![vote(&state, elsewhere, 2)]).is_empty());

        // The packed vote rides in a block that passes the full STF.
        let packed = pack_gloas_attestations(&state, vec![vote(&state, parent_root, 0)]);
        let requests = ProposalRequests::default();
        let inputs = gloas_payload_inputs(
            &state,
            true,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        assemble_gloas_block(
            &state,
            GloasBlockInputs {
                operations: Default::default(),
                sync_aggregate: empty_sync_aggregate(),
                randao_reveal: randao_reveal(&state),
                graffiti: Bytes32::ZERO,
                attestations: packed,
                payload_attestations: Vec::new(),
                parent_execution_requests: requests,
                execution_payload: payload_for(&inputs),
                blob_kzg_commitments: Vec::new(),
                execution_requests: ProposalRequests::default(),
            },
            &config(),
            &PubkeyIndexCache::default(),
            BlockProcessingOptions::default(),
        )
        .unwrap();
    }

    #[test]
    fn column_sidecars_carry_every_cell_and_verify_against_the_commitments() {
        // A blob of small field elements, valid and cheap to commit to.
        let mut blob = vec![0u8; preset::BYTES_PER_BLOB];
        for (i, element) in blob.chunks_mut(32).enumerate() {
            element[31] = (i % 200) as u8;
        }
        let commitment = crate::beacon::kzg::blob_to_kzg_commitment(&blob).unwrap();
        let (_, proofs) = crate::beacon::kzg::compute_cells_and_kzg_proofs(&blob).unwrap();
        let root = Root::repeat_byte(3);
        let sidecars = gloas_data_column_sidecars(root, 33, &[blob], &proofs[..]).unwrap();

        assert_eq!(sidecars.len(), preset::NUMBER_OF_COLUMNS);
        for (index, sidecar) in sidecars.iter().enumerate() {
            assert_eq!((sidecar.index, sidecar.slot), (index as u64, 33));
            assert_eq!(sidecar.beacon_block_root, root);
            assert!(
                crate::beacon::fork_choice::gloas_verify_data_column_sidecar(
                    sidecar,
                    &[commitment]
                )
            );
        }
        for index in [0, 77, preset::NUMBER_OF_COLUMNS - 1] {
            assert!(
                crate::beacon::fork_choice::gloas_verify_data_column_sidecar_kzg_proofs(
                    &sidecars[index],
                    &[commitment]
                )
                .unwrap()
            );
        }
        // A proof count that does not fit the blobs is refused.
        assert!(
            gloas_data_column_sidecars(root, 33, &[vec![0; preset::BYTES_PER_BLOB]], &[]).is_err()
        );
        // No blobs, no sidecars (consensus-specs #5767).
        assert!(
            gloas_data_column_sidecars(root, 33, &[], &[])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_gloas_request_list_round_trips_and_a_malformed_one_is_refused() {
        let requests = ExecutionRequests {
            builder_exits: vec![gloas::BuilderExitRequest::default()].into(),
            ..Default::default()
        };
        let list = stf::gloas::get_execution_requests_list(&requests);
        let parse = |list: &[Vec<u8>]| parse_gloas_execution_requests(ForkName::Gloas, list);
        assert_eq!(parse(&list).unwrap(), requests.clone().into());
        assert_eq!(parse(&[]).unwrap(), ProposalRequests::default());
        let exit = vec![constants::BUILDER_EXIT_REQUEST_TYPE, 1];
        let deposit = vec![constants::DEPOSIT_REQUEST_TYPE, 1];
        assert!(parse(&[exit, deposit]).is_err());
        assert!(parse(&[vec![constants::BUILDER_DEPOSIT_REQUEST_TYPE]]).is_err());
        assert!(parse(&[vec![0x7f, 0]]).is_err());
    }

    /// Heze's list carries the two registration kinds and the sweep
    /// threshold kind after gloas's five; a gloas payload's list must not.
    #[test]
    fn a_heze_request_list_round_trips_and_gloas_refuses_its_kinds() {
        let sweep_threshold = heze::SetSweepThresholdRequest {
            source_address: Default::default(),
            validator_pubkey: Default::default(),
            threshold: 128_000_000_000,
        };
        let requests = ProposalRequests {
            builder_exits: vec![gloas::BuilderExitRequest::default()].into(),
            validator_pq_registrations: vec![heze::ValidatorPqRegistrationRequest {
                source_address: Default::default(),
                validator_pubkey: Default::default(),
                pq_data: [7; 72],
            }]
            .into(),
            builder_pq_registrations: vec![heze::BuilderPqRegistrationRequest::default()].into(),
            sweep_thresholds: vec![sweep_threshold.clone(), sweep_threshold].into(),
            ..Default::default()
        };
        let list = stf::heze::get_execution_requests_list(&requests);
        assert_eq!(list.len(), 4);
        assert_eq!(list[3][0], constants::SWEEP_THRESHOLD_REQUEST_TYPE);
        assert_eq!(
            parse_gloas_execution_requests(ForkName::Heze, &list).unwrap(),
            requests
        );
        assert!(parse_gloas_execution_requests(ForkName::Gloas, &list).is_err());

        // The sweep threshold kind alone is refused at gloas too.
        let sweep_only = vec![list[3].clone()];
        assert!(parse_gloas_execution_requests(ForkName::Gloas, &sweep_only).is_err());
        // It must come after every other kind, carry data, and decode as
        // whole 76-byte records.
        let out_of_order = vec![list[3].clone(), list[2].clone()];
        assert!(parse_gloas_execution_requests(ForkName::Heze, &out_of_order).is_err());
        let empty = vec![vec![constants::SWEEP_THRESHOLD_REQUEST_TYPE]];
        assert!(parse_gloas_execution_requests(ForkName::Heze, &empty).is_err());
        let truncated = vec![list[3][..list[3].len() - 1].to_vec()];
        assert!(parse_gloas_execution_requests(ForkName::Heze, &truncated).is_err());
    }

    fn is_refused_for_limits<T: std::fmt::Debug>(result: Result<T>, message: &str) -> bool {
        matches!(result, Err(Error::SpecAssert(refused)) if refused == message)
    }

    /// A list past a per-payload limit is refused when parsed: peers reject
    /// a block or envelope carrying it on gossip, and a child built on it
    /// fails `apply_parent_execution_payload`.
    #[test]
    fn a_request_list_past_a_per_payload_limit_is_refused() {
        let limits = "the execution requests are within their per-payload limits";

        let sweep_limit = preset::MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD as usize;
        let sweep_thresholds = |count: usize| ProposalRequests {
            sweep_thresholds: vec![heze::SetSweepThresholdRequest::default(); count].into(),
            ..Default::default()
        };
        let at_limit = sweep_thresholds(sweep_limit);
        let list = stf::heze::get_execution_requests_list(&at_limit);
        assert_eq!(
            parse_gloas_execution_requests(ForkName::Heze, &list).unwrap(),
            at_limit
        );
        let list = stf::heze::get_execution_requests_list(&sweep_thresholds(sweep_limit + 1));
        assert!(is_refused_for_limits(
            parse_gloas_execution_requests(ForkName::Heze, &list),
            limits
        ));

        // Gloas's own bounds apply at either fork.
        let exit_limit = preset::MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD as usize;
        let builder_exits = |count: usize| ExecutionRequests {
            builder_exits: vec![gloas::BuilderExitRequest::default(); count].into(),
            ..Default::default()
        };
        let at_limit = builder_exits(exit_limit);
        let list = stf::gloas::get_execution_requests_list(&at_limit);
        for fork in [ForkName::Gloas, ForkName::Heze] {
            assert_eq!(
                parse_gloas_execution_requests(fork, &list).unwrap(),
                at_limit.clone().into()
            );
        }
        let list = stf::gloas::get_execution_requests_list(&builder_exits(exit_limit + 1));
        for fork in [ForkName::Gloas, ForkName::Heze] {
            assert!(is_refused_for_limits(
                parse_gloas_execution_requests(fork, &list),
                limits
            ));
        }
    }

    /// A gloas block whose own payload carries more requests than a payload
    /// may is not produced: its envelope would be rejected on gossip.
    #[test]
    fn a_gloas_envelope_past_a_per_payload_limit_is_refused() {
        let state = state_to_build_on();
        let parent_requests = ProposalRequests::default();
        let inputs = gloas_payload_inputs(
            &state,
            true,
            &parent_requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        let build = |count: usize| {
            let execution_requests = ProposalRequests {
                builder_exits: vec![gloas::BuilderExitRequest::default(); count].into(),
                ..Default::default()
            };
            assemble_gloas_block(
                &state,
                GloasBlockInputs {
                    operations: Default::default(),
                    sync_aggregate: empty_sync_aggregate(),
                    randao_reveal: randao_reveal(&state),
                    graffiti: Bytes32::ZERO,
                    attestations: Vec::new(),
                    payload_attestations: Vec::new(),
                    parent_execution_requests: parent_requests.clone(),
                    execution_payload: payload_for(&inputs),
                    blob_kzg_commitments: Vec::new(),
                    execution_requests,
                },
                &config(),
                &PubkeyIndexCache::default(),
                BlockProcessingOptions::default(),
            )
        };
        let limit = preset::MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD as usize;
        build(limit).unwrap();
        assert!(is_refused_for_limits(
            build(limit + 1),
            "verify_execution_requests_limits(envelope.execution_requests)"
        ));
    }

    /// A heze envelope carrying more set sweep threshold requests than a
    /// payload may fails the producer's own check, which the import-side
    /// `verify_execution_payload_envelope` does not bound.
    #[test]
    fn a_heze_envelope_past_the_sweep_threshold_limit_is_refused() {
        use crate::beacon::heze_test_chain::{self, Parent};

        let anchor = heze_test_chain::anchor();
        let check = |count: usize| {
            let request = heze_test_chain::sweep_threshold_request(&anchor.state, 128_000_000_000);
            let requests = heze::ExecutionRequests {
                sweep_thresholds: vec![request; count].into(),
                ..Default::default()
            };
            let link = heze_test_chain::build_on(&anchor.state, Parent::Empty, requests);
            let message = link
                .envelope
                .as_heze()
                .expect("built as heze")
                .message
                .clone();
            check_envelope(
                &link.post,
                &containers::ExecutionPayloadEnvelope::Heze(message),
                &heze_test_chain::config(),
            )
        };
        let limit = preset::MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD as usize;
        check(limit).unwrap();
        assert!(is_refused_for_limits(
            check(limit + 1),
            "verify_execution_requests_limits(envelope.execution_requests)"
        ));
    }
}

#[cfg(test)]
mod bid_assembly_tests {
    use super::test_support::*;
    use super::*;
    use crate::beacon::ForkName;
    use crate::beacon::block_production::advance_to_slot;
    use crate::beacon::builder_market::test_support::{
        builder_secret, gloas_state_with_builder, sign_bid,
    };
    use crate::beacon::stf::block::BlockProcessingOptions;
    use ethlambda_types::beacon::primitives::{BlsPubkey, ExecutionAddress};

    /// A state at slot 33 with a funded, active builder 0, and a bid on its
    /// full parent that a block can carry.
    fn scene() -> (BeaconState, SignedExecutionPayloadBid) {
        let parent = gloas_state_with_builder(0, 100_000_000_000, 0);
        let state = advance_to_slot(&parent, parent.slot() + 1, &config()).unwrap();
        let bid = bid_for(&state, |_| {});
        (state, bid)
    }

    /// A bid on `state`'s full parent payload, signed by builder 0 after `edit`.
    fn bid_for(
        state: &BeaconState,
        edit: impl FnOnce(&mut ExecutionPayloadBid),
    ) -> SignedExecutionPayloadBid {
        let mut bid = ExecutionPayloadBid {
            parent_block_hash: ExecutionBlockHash::repeat_byte(PARENT_BLOCK_HASH),
            parent_block_root: state.latest_block_header().hash_tree_root(),
            block_hash: ExecutionBlockHash::repeat_byte(0x33),
            prev_randao: get_randao_mix(state, get_current_epoch(state)),
            gas_limit: 30_000_000,
            builder_index: 0,
            slot: state.slot(),
            value: 7,
            ..Default::default()
        };
        edit(&mut bid);
        sign_bid(state, bid, 0)
    }

    fn inputs(state: &BeaconState, signed_bid: SignedExecutionPayloadBid) -> GloasBidBlockInputs {
        GloasBidBlockInputs {
            randao_reveal: randao_reveal(state),
            graffiti: Bytes32::repeat_byte(7),
            attestations: Vec::new(),
            operations: Default::default(),
            payload_attestations: Vec::new(),
            parent_execution_requests: ProposalRequests::default(),
            signed_bid,
            sync_aggregate: crate::beacon::block_production::empty_sync_aggregate(),
        }
    }

    #[test]
    fn a_funded_signed_bid_becomes_a_block_that_carries_it() {
        let (state, bid) = scene();
        assert!(bid_is_includable(
            &state,
            &bid,
            &ProposalRequests::default()
        ));
        let block = assemble_gloas_block_on_bid(
            &state,
            inputs(&state, bid.clone()),
            &config(),
            &PubkeyIndexCache::default(),
            BlockProcessingOptions::default(),
        )
        .unwrap();
        let block = block.as_gloas().expect("a gloas state").clone();
        assert_eq!(block.body.signed_execution_payload_bid, bid);
        assert_eq!(block.slot, state.slot());
        assert_ne!(block.state_root, Root::ZERO);
        // The block goes through the state transition as the network would run it.
        let post = post_state(&state, &block);
        let BeaconState::Gloas(inner) = &post else {
            unreachable!("gloas")
        };
        assert_eq!(inner.latest_execution_payload_bid, bid.message);
        assert_eq!(block.state_root, post.hash_tree_root());
    }

    #[test]
    fn an_inactive_builder_cannot_have_a_block_built() {
        // Deposited at the finalized epoch itself: not yet active.
        let parent = gloas_state_with_builder(0, 100_000_000_000, 0);
        let mut state = advance_to_slot(&parent, parent.slot() + 1, &config()).unwrap();
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("gloas")
        };
        inner.builders[0].deposit_epoch = inner.finalized_checkpoint.epoch;
        let bid = bid_for(&state, |_| {});
        assert!(!bid_is_includable(
            &state,
            &bid,
            &ProposalRequests::default()
        ));
        assert!(
            assemble_gloas_block_on_bid(
                &state,
                inputs(&state, bid),
                &config(),
                &PubkeyIndexCache::default(),
                BlockProcessingOptions::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn a_bid_on_the_wrong_parent_hash_is_refused() {
        let (state, _) = scene();
        let bid = bid_for(&state, |bid| {
            bid.parent_block_hash = ExecutionBlockHash::repeat_byte(0x77)
        });
        assert!(!bid_is_includable(
            &state,
            &bid,
            &ProposalRequests::default()
        ));
        assert!(
            assemble_gloas_block_on_bid(
                &state,
                inputs(&state, bid),
                &config(),
                &PubkeyIndexCache::default(),
                BlockProcessingOptions::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn a_bid_with_the_wrong_randao_is_refused() {
        let (state, _) = scene();
        let bid = bid_for(&state, |bid| bid.prev_randao = Bytes32::repeat_byte(9));
        assert!(!bid_is_includable(
            &state,
            &bid,
            &ProposalRequests::default()
        ));
        assert!(
            assemble_gloas_block_on_bid(
                &state,
                inputs(&state, bid),
                &config(),
                &PubkeyIndexCache::default(),
                BlockProcessingOptions::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn a_bid_with_a_bad_signature_is_built_into_nothing() {
        let (state, mut bid) = scene();
        bid.signature.0[3] ^= 1;
        // The cheap filter does not verify signatures, `process_block` does.
        assert!(bid_is_includable(
            &state,
            &bid,
            &ProposalRequests::default()
        ));
        assert!(
            assemble_gloas_block_on_bid(
                &state,
                inputs(&state, bid),
                &config(),
                &PubkeyIndexCache::default(),
                BlockProcessingOptions::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn a_bid_for_another_slot_or_parent_root_is_not_includable() {
        let (state, _) = scene();
        let requests = ProposalRequests::default();
        let later = bid_for(&state, |bid| bid.slot += 1);
        assert!(!bid_is_includable(&state, &later, &requests));
        let other_root = bid_for(&state, |bid| bid.parent_block_root = Root::repeat_byte(5));
        assert!(!bid_is_includable(&state, &other_root, &requests));
        let same_hash = bid_for(&state, |bid| bid.block_hash = bid.parent_block_hash);
        assert!(!bid_is_includable(&state, &same_hash, &requests));
    }

    #[test]
    fn an_unknown_or_overdrawn_builder_is_not_includable() {
        let (state, _) = scene();
        let requests = ProposalRequests::default();
        let unknown = bid_for(&state, |bid| bid.builder_index = 4);
        assert!(!bid_is_includable(&state, &unknown, &requests));
        let overdrawn = bid_for(&state, |bid| bid.value = 200_000_000_000);
        assert!(!bid_is_includable(&state, &overdrawn, &requests));
    }

    #[test]
    fn a_builder_exited_by_the_parents_requests_is_not_includable() {
        let (state, bid) = scene();
        let pubkey = BlsPubkey(builder_secret(0).sk_to_pk().to_bytes());
        let exit = |source_address| ProposalRequests {
            builder_exits: vec![gloas::BuilderExitRequest {
                source_address,
                pubkey,
            }]
            .into(),
            ..Default::default()
        };
        // The builder's execution address is `index + 1` repeated.
        assert!(!bid_is_includable(
            &state,
            &bid,
            &exit(ExecutionAddress::repeat_byte(1))
        ));
        // A request from another address does not exit it.
        assert!(bid_is_includable(
            &state,
            &bid,
            &exit(ExecutionAddress::repeat_byte(9))
        ));
    }

    #[test]
    fn a_non_gloas_state_has_no_includable_bid() {
        let (_, bid) = scene();
        let fulu = crate::beacon::helpers::test_state::with_validators_at(ForkName::Fulu, 8);
        assert!(!bid_is_includable(
            &fulu,
            &bid,
            &ProposalRequests::default()
        ));
    }
}
