//! The Beacon API's JSON representations, and their conversions to the SSZ
//! containers the rest of the crate uses.
//!
//! These types exist here rather than as serde derives on the containers in
//! `ethlambda-types` for two reasons. A `Deserialize` on a consensus container
//! is a footgun in a crate whose whole job is to be the authority on what a
//! block means. And the conventions below, integers quoted as strings, byte
//! vectors as `0x` hex, are properties of one transport, not of the types.
//!
//! # Only the fields this client reads
//!
//! These types declare only what is actually used, not every field the schema
//! marks required, relying on serde ignoring unknown fields. That is deliberate:
//! the client must tolerate any conformant node, so a node that carries an extra
//! field, or a fork that adds one, must not stop it attesting. Do not "complete"
//! these against the schema. Checked against `ethereum/beacon-APIs`:
//!
//! | Schema | Spec requires | Declared here |
//! |---|---|---|
//! | `AttesterDuty` | pubkey, validator_index, committee_index, committee_length, committees_at_slot, validator_committee_index, slot | all seven, all used |
//! | Genesis | genesis_time, genesis_validators_root, genesis_fork_version | the first two; the fork version comes from `/config/spec` |
//! | Syncing | head_slot, sync_distance, is_syncing, is_optimistic, el_offline | all five: is_syncing and is_optimistic gate signing; el_offline and sync_distance rank the node, stopping nothing; head_slot is recorded; head_slot and sync_distance are read leniently |
//! | `ValidatorResponse` | index, balance, status, validator | index, status, validator.pubkey, validator.slashed and validator.withdrawal_credentials (read leniently); the single-validator form also reads the activation, exit and withdrawable epochs |
//! | `ProposerDuty` | pubkey, validator_index, slot | all three, all used |
//! | `ProposerPreparation` | validator_index, fee_recipient | both, sent not read |
//!
//! The API is JSON throughout on this path. The specification permits SSZ on
//! two of the endpoints used here, but no implementation exercises it: see the
//! design document's "Wire format" section for the evidence.

use ethlambda_types::beacon::config::{
    BlobScheduleEntry, Config, GasLimitSchedule, MAX_BLOB_SCHEDULE_ENTRIES,
};
use ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH;
use ethlambda_types::beacon::containers::electra::{
    AggregationBits, Attestation, CommitteeBits, SignedAggregateAndProof,
};
use ethlambda_types::beacon::containers::shared::{AttestationData, Checkpoint};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset::Preset;
use ethlambda_types::beacon::primitives::{
    BLS_PUBKEY_SIZE, BLS_SIGNATURE_SIZE, BlsPubkey, BlsSignature, CommitteeIndex, Epoch, HASH_SIZE,
    Root, Slot, ValidatorIndex, Version,
};
use libssz::SszDecode as _;
use libssz_types::SszList;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{debug, warn};

use crate::beacon_node::{BeaconCommitteeSelection, SyncCommitteeSelection};
use crate::error::{Error, Result};

/// The Beacon API quotes every 64-bit integer as a JSON string, so that a
/// consumer with 53-bit numbers cannot silently round one.
pub mod quoted_u64 {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// A list of 64-bit integers, each quoted, as `validator_sync_committee_indices`
/// and `sync_committee_indices` carry them.
pub mod quoted_u64_vec {
    use serde::ser::SerializeSeq as _;
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(values: &[u64], serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(values.len()))?;
        for value in values {
            seq.serialize_element(&value.to_string())?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u64>, D::Error> {
        let texts = Vec::<String>::deserialize(deserializer)?;
        texts
            .iter()
            .map(|text| text.parse().map_err(serde::de::Error::custom))
            .collect()
    }
}

/// The envelope almost every Beacon API response uses.
#[derive(Debug, Deserialize)]
pub struct DataResponse<T> {
    pub data: T,
}

/// The envelope the fork-dependent endpoints use: `data`, plus the fork that
/// decides which shape `data` is.
#[derive(Debug, Deserialize)]
pub struct VersionedResponse<T> {
    pub version: String,
    pub data: T,
}

/// `produceBlockV3`'s JSON answer, as far as this client reads it.
///
/// `version` and `execution_payload_blinded` are required by the
/// specification but optional here: each has a header saying the same thing
/// (`Eth-Consensus-Version`, `Eth-Execution-Payload-Blinded`), which stands in
/// when the body leaves it out. `execution_payload_value` and
/// `consensus_block_value` are not read, as their headers are not on an SSZ
/// answer: the node, not this client, weighs one payload against another.
/// `data` stays untyped until the fork and blindedness say which container it
/// is (see `ProducedBlock::from_json`).
#[derive(Debug, Deserialize)]
pub struct ProduceBlockV3Response {
    pub version: Option<String>,
    pub execution_payload_blinded: Option<bool>,
    pub data: serde_json::Value,
}

/// A duties response additionally pins the block its schedule depends on.
#[derive(Debug, Deserialize)]
pub struct DutiesResponse<T> {
    pub dependent_root: String,
    pub data: T,
}

/// The beacon-APIs `ErrorMessage` schema, the body of a failed request.
///
/// Read only where a success status may carry it: behind a proxy that drops
/// the node's status (see `HttpBeaconNode::relayed_error`).
#[derive(Debug, Clone, Deserialize)]
pub struct ErrorMessageDto {
    pub code: u16,
    pub message: String,
}

/// The beacon-APIs `IndexedErrorMessage` schema: a batch endpoint answers 400
/// with this when some, but not necessarily all, of what was submitted was
/// rejected. `POST /eth/v2/beacon/pool/attestations` still stores and
/// gossips whichever entries were valid, so this is not "the request
/// failed", it is "here is exactly which entries did".
#[derive(Debug, Clone, Deserialize)]
pub struct IndexedErrorResponse {
    pub code: u16,
    pub message: String,
    #[serde(default)]
    pub failures: Vec<IndexedFailure>,
}

/// One rejected entry from an [`IndexedErrorResponse`].
///
/// `index` is the entry's position in the array this client submitted, not a
/// validator index; unlike the `u64`s elsewhere in this module it is not
/// quoted, since the schema types it as a plain integer, not one of the
/// wire's uint64 fields large enough to need string encoding.
#[derive(Debug, Clone, Deserialize)]
pub struct IndexedFailure {
    pub index: u64,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GenesisDto {
    #[serde(with = "quoted_u64")]
    pub genesis_time: u64,
    pub genesis_validators_root: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SyncingDto {
    /// The node's consensus head is behind the network's.
    pub is_syncing: bool,
    /// The node is tracking a head its execution client has not validated.
    ///
    /// `Option` because a node that predates optimistic sync, or one that is
    /// simply not conformant, may omit it. Absent is read as `false`: the
    /// specification marks the field required, so a missing one says nothing,
    /// and reading it as `true` would refuse every duty against such a node.
    pub is_optimistic: Option<bool>,
    /// The node's execution client is unreachable.
    ///
    /// Not a gate on signing, unlike the two above, and modelled only so it can
    /// be reported. A node whose execution client has just gone offline still
    /// has the head it validated before that, which is a head worth attesting
    /// to; what it cannot do is validate new payloads, and it reports that
    /// through `is_optimistic` when it starts to matter.
    pub el_offline: Option<bool>,
    /// The node's head slot. Kept in the per-slot probe's record (see
    /// [`crate::beacon_node::health`]), never read to decide anything.
    ///
    /// `None` when absent or not an integer, rather than a failed decode. A
    /// failed decode reads as a node that did not answer, which does not count
    /// as syncing, so a node answering `is_syncing: true` beside a malformed
    /// `head_slot` would open the gate it should hold shut.
    #[serde(default, deserialize_with = "lenient_u64")]
    pub head_slot: Option<Slot>,
    /// How many slots the node's head is behind its own wall clock. Kept and
    /// read leniently, as `head_slot` is.
    #[serde(default, deserialize_with = "lenient_u64")]
    pub sync_distance: Option<u64>,
}

impl From<SyncingDto> for crate::beacon_node::health::SyncStatus {
    /// An absent `is_optimistic` or `el_offline` reads as `false`, for the
    /// reasons given on the two fields.
    fn from(dto: SyncingDto) -> Self {
        Self {
            head_slot: dto.head_slot,
            sync_distance: dto.sync_distance,
            is_syncing: dto.is_syncing,
            is_optimistic: dto.is_optimistic.unwrap_or(false),
            el_offline: dto.el_offline.unwrap_or(false),
        }
    }
}

/// A 64-bit integer, quoted as the Beacon API sends it or bare, and `None` for
/// anything else: null, a negative or fractional number, text that is not an
/// integer. For fields kept for the record, where a malformed value must not
/// fail the answer around it.
fn lenient_u64<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error> {
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::String(text)) => text.parse().ok(),
        Some(serde_json::Value::Number(number)) => number.as_u64(),
        _ => None,
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct CheckpointDto {
    #[serde(with = "quoted_u64")]
    pub epoch: Epoch,
    pub root: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AttestationDataDto {
    #[serde(with = "quoted_u64")]
    pub slot: Slot,
    #[serde(with = "quoted_u64")]
    pub index: CommitteeIndex,
    pub beacon_block_root: String,
    pub source: CheckpointDto,
    pub target: CheckpointDto,
}

/// An electra-shaped `Attestation`, as `/eth/v2/validator/aggregate_attestation`
/// returns it in JSON.
///
/// # Why an aggregate goes through JSON
///
/// Because the node sends JSON whatever this client asks for. Lighthouse v8.2.2
/// answers this endpoint with `200 application/json` to a request whose
/// `Accept` names only SSZ, where the specification says it should answer SSZ
/// or `406`. It is the most widely run consensus client, so a client that only
/// takes SSZ here aggregates for nobody against it. (A produced block is taken
/// as JSON too, but only when SSZ was not given; see
/// [`super::block_contents`].)
///
/// It is also cheap to get right here. An `Attestation` is four fields, and
/// the two bitfields arrive as hex of their exact SSZ encoding, so they decode
/// through SSZ rather than through anything hand-written. The root this client
/// later signs over is therefore computed from the same bytes the node would
/// have sent as SSZ.
#[derive(Debug, Clone, Deserialize)]
pub struct AttestationDto {
    pub aggregation_bits: String,
    pub data: AttestationDataDto,
    pub signature: String,
    pub committee_bits: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AttesterDutyDto {
    pub pubkey: String,
    #[serde(with = "quoted_u64")]
    pub validator_index: ValidatorIndex,
    #[serde(with = "quoted_u64")]
    pub committee_index: CommitteeIndex,
    #[serde(with = "quoted_u64")]
    pub committee_length: u64,
    #[serde(with = "quoted_u64")]
    pub committees_at_slot: u64,
    #[serde(with = "quoted_u64")]
    pub validator_committee_index: u64,
    #[serde(with = "quoted_u64")]
    pub slot: Slot,
}

/// One proposer duty, from `GET /eth/v1/validator/duties/proposer/{epoch}`.
///
/// Three fields where an attester duty has seven, because a proposer has no
/// committee: a block is proposed by one validator on its own behalf, so there
/// is nothing to say about position or membership.
#[derive(Debug, Clone, Deserialize)]
pub struct ProposerDutyDto {
    pub pubkey: String,
    #[serde(with = "quoted_u64")]
    pub validator_index: ValidatorIndex,
    #[serde(with = "quoted_u64")]
    pub slot: Slot,
}

/// One entry of `POST /eth/v1/validator/duties/ptc/{epoch}`: the same three
/// fields a proposer duty has, since a committee member too is named by key,
/// index and the one slot it votes in.
#[derive(Debug, Clone, Deserialize)]
pub struct PtcDutyDto {
    pub pubkey: String,
    #[serde(with = "quoted_u64")]
    pub validator_index: ValidatorIndex,
    #[serde(with = "quoted_u64")]
    pub slot: Slot,
}

/// `GET /eth/v1/beacon/blocks/head/root`: the root, and whether the head is
/// one the execution client has not validated.
#[derive(Debug, Clone, Deserialize)]
pub struct BlockRootResponse {
    /// `Option` and read as `false` when absent, for the reason
    /// [`SyncingDto::is_optimistic`] is.
    pub execution_optimistic: Option<bool>,
    pub data: BlockRootDto,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlockRootDto {
    pub root: String,
}

/// `GET /eth/v1/beacon/headers/{block_id}`: the block's root, and the slot its
/// header names, which is what the proposal check reads.
#[derive(Debug, Clone, Deserialize)]
pub struct BlockHeaderResponse {
    pub data: BlockHeaderDto,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlockHeaderDto {
    pub root: String,
    pub header: SignedBlockHeaderDto,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SignedBlockHeaderDto {
    pub message: BlockHeaderMessageDto,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlockHeaderMessageDto {
    #[serde(with = "quoted_u64")]
    pub slot: Slot,
}

/// One entry of `POST /eth/v1/validator/duties/sync/{epoch}`: the validator and
/// every seat it holds in the period's sync committee. Seats are positions in
/// the whole committee, and a validator can hold several.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SyncDutyDto {
    pub pubkey: String,
    #[serde(with = "quoted_u64")]
    pub validator_index: ValidatorIndex,
    #[serde(with = "quoted_u64_vec")]
    pub validator_sync_committee_indices: Vec<u64>,
}

/// One entry of `POST /eth/v1/validator/sync_committee_subscriptions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyncCommitteeSubscriptionDto {
    #[serde(with = "quoted_u64")]
    pub validator_index: ValidatorIndex,
    #[serde(with = "quoted_u64_vec")]
    pub sync_committee_indices: Vec<u64>,
    /// Exclusive.
    #[serde(with = "quoted_u64")]
    pub until_epoch: Epoch,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValidatorEntryDto {
    #[serde(with = "quoted_u64")]
    pub index: ValidatorIndex,
    pub status: String,
    pub validator: ValidatorInnerDto,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValidatorInnerDto {
    pub pubkey: String,
    /// Whether the validator has been slashed. The flag, not `status`, is
    /// what says so: `status` names it only until the validator reaches
    /// `withdrawal_possible`. Read as `false` from a node that leaves it out,
    /// since refusing the whole answer over it would cost every key its
    /// duties. See [`crate::slashed`].
    #[serde(default)]
    pub slashed: bool,
    /// The validator's withdrawal credentials, read only for their prefix:
    /// [`BLS_WITHDRAWAL_PREFIX`] ones are warned about (see
    /// [`crate::bls_credentials`]). Optional, and read leniently by
    /// [`withdrawal_prefix`], for the same reason as `slashed`: the warning is
    /// advice, and must never cost a key its duties. A value that is not a
    /// string reads as absent ([`lenient_string`]), rather than failing the
    /// answer.
    ///
    /// [`BLS_WITHDRAWAL_PREFIX`]: ethlambda_types::beacon::constants::BLS_WITHDRAWAL_PREFIX
    #[serde(default, deserialize_with = "lenient_string")]
    pub withdrawal_credentials: Option<String>,
}

/// The first byte of a validator's withdrawal credentials, its prefix, or
/// `None` when the node left them out or sent something other than 32 bytes
/// of hex. Never an error: the prefix only decides whether a warning is
/// logged, and refusing the whole answer over it would cost every key its
/// duties.
pub fn withdrawal_prefix(credentials: Option<&str>) -> Option<u8> {
    let credentials = parse_root(credentials?)
        .inspect_err(|err| debug!(%err, "Ignoring malformed withdrawal credentials"))
        .ok()?;
    Some(credentials.0[0])
}

/// A string, and `None` for any other JSON value: null, a number, a list, an
/// object. For fields read only as advice, where a malformed value must not
/// fail the answer around it.
fn lenient_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::String(text)) => Some(text),
        _ => None,
    })
}

/// One entry of `POST /eth/v1/validator/liveness/{epoch}`'s answer.
#[derive(Debug, Clone, Deserialize)]
pub struct LivenessDto {
    #[serde(with = "quoted_u64")]
    pub index: ValidatorIndex,
    pub is_live: bool,
}

/// `GET /eth/v1/beacon/states/{state_id}/validators/{validator_id}`: one
/// `ValidatorResponse`, with the epochs a voluntary exit is checked against.
#[derive(Debug, Clone, Deserialize)]
pub struct ValidatorDetailsDto {
    #[serde(with = "quoted_u64")]
    pub index: ValidatorIndex,
    pub status: String,
    pub validator: ValidatorDetailsInnerDto,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValidatorDetailsInnerDto {
    pub pubkey: String,
    #[serde(with = "quoted_u64")]
    pub activation_epoch: Epoch,
    #[serde(with = "quoted_u64")]
    pub exit_epoch: Epoch,
    #[serde(with = "quoted_u64")]
    pub withdrawable_epoch: Epoch,
}

/// What a validator client submits for one attester duty, from Electra on.
#[derive(Debug, Clone, Serialize)]
pub struct SingleAttestationDto {
    #[serde(with = "quoted_u64")]
    pub committee_index: CommitteeIndex,
    #[serde(with = "quoted_u64")]
    pub attester_index: ValidatorIndex,
    pub data: AttestationDataOutDto,
    pub signature: String,
}

/// `index` is whatever the beacon node answered, never rewritten: it is part of
/// the signed message. It is zero from electra, and from gloas it carries the
/// payload signal (1 when the attested block's payload was seen as full), which
/// is why it must not be normalised on the way out.
#[derive(Debug, Clone, Serialize)]
pub struct AttestationDataOutDto {
    #[serde(with = "quoted_u64")]
    pub slot: Slot,
    #[serde(with = "quoted_u64")]
    pub index: CommitteeIndex,
    pub beacon_block_root: String,
    pub source: CheckpointOutDto,
    pub target: CheckpointOutDto,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckpointOutDto {
    #[serde(with = "quoted_u64")]
    pub epoch: Epoch,
    pub root: String,
}

/// One entry of `POST /eth/v1/validator/prepare_beacon_proposer`.
///
/// The body is a bare array of these, with no `{"data": ...}` envelope, unlike
/// almost everything else on this API.
#[derive(Debug, Clone, Serialize)]
pub struct ProposerPreparationDto {
    #[serde(with = "quoted_u64")]
    pub validator_index: ValidatorIndex,
    /// The execution address this validator's block rewards should be paid to,
    /// `0x`-prefixed.
    pub fee_recipient: String,
}

/// An electra-shaped `Attestation`, for sending back.
///
/// The bitfields are hex of their SSZ encoding, the same form the node sends
/// them in, so they round-trip through SSZ exactly rather than through anything
/// hand-written.
#[derive(Debug, Clone, Serialize)]
pub struct AttestationOutDto {
    pub aggregation_bits: String,
    pub data: AttestationDataOutDto,
    pub signature: String,
    pub committee_bits: String,
}

impl From<&Attestation> for AttestationOutDto {
    fn from(attestation: &Attestation) -> Self {
        use libssz::SszEncode as _;
        Self {
            aggregation_bits: encode_hex(&attestation.aggregation_bits.to_ssz()),
            data: AttestationDataOutDto::from(&attestation.data),
            signature: encode_hex(&attestation.signature.0),
            committee_bits: encode_hex(&attestation.committee_bits.to_ssz()),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AggregateAndProofOutDto {
    #[serde(with = "quoted_u64")]
    pub aggregator_index: ValidatorIndex,
    pub aggregate: AttestationOutDto,
    pub selection_proof: String,
}

/// One entry of `POST /eth/v2/validator/aggregate_and_proofs`, whose body is a
/// bare array of these even for a single aggregate.
#[derive(Debug, Clone, Serialize)]
pub struct SignedAggregateAndProofOutDto {
    pub message: AggregateAndProofOutDto,
    pub signature: String,
}

impl From<&SignedAggregateAndProof> for SignedAggregateAndProofOutDto {
    fn from(signed: &SignedAggregateAndProof) -> Self {
        Self {
            message: AggregateAndProofOutDto {
                aggregator_index: signed.message.aggregator_index,
                aggregate: AttestationOutDto::from(&signed.message.aggregate),
                selection_proof: encode_hex(&signed.message.selection_proof.0),
            },
            signature: encode_hex(&signed.signature.0),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CommitteeSubscriptionDto {
    #[serde(with = "quoted_u64")]
    pub validator_index: ValidatorIndex,
    #[serde(with = "quoted_u64")]
    pub committee_index: CommitteeIndex,
    #[serde(with = "quoted_u64")]
    pub committees_at_slot: u64,
    #[serde(with = "quoted_u64")]
    pub slot: Slot,
    pub is_aggregator: bool,
}

/// One entry of `POST /eth/v1/validator/beacon_committee_selections`, in the
/// request and in its answer alike.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeaconCommitteeSelectionDto {
    #[serde(with = "quoted_u64")]
    pub validator_index: ValidatorIndex,
    #[serde(with = "quoted_u64")]
    pub slot: Slot,
    pub selection_proof: String,
}

impl From<&BeaconCommitteeSelection> for BeaconCommitteeSelectionDto {
    fn from(selection: &BeaconCommitteeSelection) -> Self {
        Self {
            validator_index: selection.validator_index,
            slot: selection.slot,
            selection_proof: encode_hex(&selection.selection_proof.0),
        }
    }
}

impl TryFrom<BeaconCommitteeSelectionDto> for BeaconCommitteeSelection {
    type Error = Error;

    fn try_from(dto: BeaconCommitteeSelectionDto) -> Result<Self> {
        Ok(Self {
            validator_index: dto.validator_index,
            slot: dto.slot,
            selection_proof: parse_signature(&dto.selection_proof)?,
        })
    }
}

/// One entry of `POST /eth/v1/validator/sync_committee_selections`, in the
/// request and in its answer alike.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncCommitteeSelectionDto {
    #[serde(with = "quoted_u64")]
    pub validator_index: ValidatorIndex,
    #[serde(with = "quoted_u64")]
    pub slot: Slot,
    #[serde(with = "quoted_u64")]
    pub subcommittee_index: u64,
    pub selection_proof: String,
}

impl From<&SyncCommitteeSelection> for SyncCommitteeSelectionDto {
    fn from(selection: &SyncCommitteeSelection) -> Self {
        Self {
            validator_index: selection.validator_index,
            slot: selection.slot,
            subcommittee_index: selection.subcommittee_index,
            selection_proof: encode_hex(&selection.selection_proof.0),
        }
    }
}

impl TryFrom<SyncCommitteeSelectionDto> for SyncCommitteeSelection {
    type Error = Error;

    fn try_from(dto: SyncCommitteeSelectionDto) -> Result<Self> {
        Ok(Self {
            validator_index: dto.validator_index,
            slot: dto.slot,
            subcommittee_index: dto.subcommittee_index,
            selection_proof: parse_signature(&dto.selection_proof)?,
        })
    }
}

// -- Conversions -------------------------------------------------------------

/// Parses explicitly rather than declaring `Root` (which has its own
/// `Deserialize`) directly on the DTOs. A malformed root then fails at this
/// conversion boundary with this crate's own [`Error::Decode`], naming what
/// was wrong, instead of as a serde error part-way through decoding a
/// response.
pub fn parse_root(text: &str) -> Result<Root> {
    let bytes = hex::decode(text.strip_prefix("0x").unwrap_or(text))
        .map_err(|err| Error::Decode(format!("bad root hex: {err}")))?;
    Root::try_from_slice(&bytes).ok_or_else(|| {
        Error::Decode(format!(
            "root is {} bytes, expected {HASH_SIZE}",
            bytes.len()
        ))
    })
}

/// Decode one `0x`-prefixed hex field, naming it in the error.
fn parse_hex(text: &str, what: &str) -> Result<Vec<u8>> {
    hex::decode(text.strip_prefix("0x").unwrap_or(text))
        .map_err(|err| Error::Decode(format!("bad {what} hex: {err}")))
}

pub fn parse_signature(text: &str) -> Result<BlsSignature> {
    let bytes = parse_hex(text, "signature")?;
    let array: [u8; BLS_SIGNATURE_SIZE] = bytes.try_into().map_err(|got: Vec<u8>| {
        Error::Decode(format!(
            "signature is {} bytes, expected {BLS_SIGNATURE_SIZE}",
            got.len()
        ))
    })?;
    Ok(BlsSignature(array))
}

pub fn parse_pubkey(text: &str) -> Result<BlsPubkey> {
    let bytes = hex::decode(text.strip_prefix("0x").unwrap_or(text))
        .map_err(|err| Error::Decode(format!("bad pubkey hex: {err}")))?;
    let array: [u8; BLS_PUBKEY_SIZE] = bytes.try_into().map_err(|got: Vec<u8>| {
        Error::Decode(format!(
            "pubkey is {} bytes, expected {BLS_PUBKEY_SIZE}",
            got.len()
        ))
    })?;
    Ok(BlsPubkey(array))
}

/// `0x`-prefixed hex, through the same adapter the beacon node writes its own
/// responses with.
pub fn encode_hex(bytes: &[u8]) -> String {
    ethlambda_types::beacon::serde_helpers::HexPrefixed(bytes).to_string()
}

/// Reads one `0x`-prefixed, 4-byte fork version out of a `GET
/// /eth/v1/config/spec` response. `None` when `key` is absent (the fork is
/// simply not named), `Err` when it is present but malformed.
fn spec_version(value: &serde_json::Value, key: &str) -> Result<Option<Version>> {
    let Some(field) = value.get(key) else {
        return Ok(None);
    };
    let text = field
        .as_str()
        .ok_or_else(|| Error::Decode(format!("config/spec: {key} is not a string")))?;
    let bytes = hex::decode(text.strip_prefix("0x").unwrap_or(text))
        .map_err(|err| Error::Decode(format!("config/spec: bad hex for {key}: {err}")))?;
    let version: Version = bytes.try_into().map_err(|got: Vec<u8>| {
        Error::Decode(format!(
            "config/spec: {key} is {} bytes, expected 4",
            got.len()
        ))
    })?;
    Ok(Some(version))
}

/// Reads one quoted `u64` out of a `GET /eth/v1/config/spec` response. `None`
/// when `key` is absent, `Err` when it is present but malformed.
fn spec_u64(value: &serde_json::Value, key: &str) -> Result<Option<u64>> {
    let Some(field) = value.get(key) else {
        return Ok(None);
    };
    field
        .as_str()
        .ok_or_else(|| Error::Decode(format!("config/spec: {key} is not a string")))?
        .parse()
        .map(Some)
        .map_err(|err| Error::Decode(format!("config/spec: bad integer for {key}: {err}")))
}

/// The key a spec response names a fork's activation epoch under
/// (`IZAR_FORK_EPOCH` for [`ForkName::Pq`], whose name is `izar`).
pub(crate) fn fork_epoch_key(fork: ForkName) -> String {
    format!("{}_FORK_EPOCH", fork.as_str().to_uppercase())
}

/// The key a spec response names a fork's version under. Phase0's is
/// `GENESIS_FORK_VERSION`, since it has no fork to be named after.
pub(crate) fn fork_version_key(fork: ForkName) -> String {
    match fork {
        ForkName::Phase0 => "GENESIS_FORK_VERSION".to_string(),
        other => format!("{}_FORK_VERSION", other.as_str().to_uppercase()),
    }
}

/// The epoch of the separate PQ fork the specification had until
/// consensus-specs #6044 merged it into Izar, read when a node from before
/// that serves no `IZAR_FORK_EPOCH`, key by key as Lodestar reads it.
const PQ_FORK_EPOCH_KEY: &str = "PQ_FORK_EPOCH";

/// [`PQ_FORK_EPOCH_KEY`]'s version, read when a node serves no
/// `IZAR_FORK_VERSION`. Where both are served, Izar's is the one the fork
/// signs under.
const PQ_FORK_VERSION_KEY: &str = "PQ_FORK_VERSION";

/// `key`, or an error naming it: for the values a client cannot guess.
fn required<T>(value: Option<T>, key: &str) -> Result<T> {
    value.ok_or_else(|| Error::Decode(format!("config/spec: {key} is absent")))
}

/// The preset a response names: `PRESET_BASE`, mainnet when absent, as every
/// client treated an unnamed preset before minimal networks were followed.
fn preset_of(value: &serde_json::Value) -> Result<Preset> {
    let Some(field) = value.get("PRESET_BASE") else {
        return Ok(Preset::Mainnet);
    };
    let name = field
        .as_str()
        .ok_or_else(|| Error::Decode("config/spec: PRESET_BASE is not a string".into()))?;
    name.parse().map_err(|_| {
        Error::Preset(format!(
            "the node reports PRESET_BASE: {name}, which this client has no values for"
        ))
    })
}

/// Refuse a response whose preset keys contradict the preset it names.
///
/// The preset a node runs is adopted from `PRESET_BASE` (see
/// [`crate::adopt_preset`]), and the values this crate computes with come from
/// that preset's own table. A node that names `mainnet` and reports
/// `SLOTS_PER_EPOCH: 8` is one whose values this client would silently ignore,
/// so it is refused. The values are read from the named preset's literals, not
/// from the active preset: the parser runs before the preset is adopted, and
/// reading the active one would freeze the default.
///
/// Kept to this one small function, apart from the rest of the parser.
fn check_preset(value: &serde_json::Value, preset: Preset) -> Result<()> {
    use ethlambda_types::beacon::{constants, preset as table};

    let values: [(&str, u64); 6] = match preset {
        Preset::Mainnet => [
            ("SLOTS_PER_EPOCH", table::mainnet::SLOTS_PER_EPOCH),
            (
                "EPOCHS_PER_SYNC_COMMITTEE_PERIOD",
                table::mainnet::EPOCHS_PER_SYNC_COMMITTEE_PERIOD,
            ),
            (
                "SYNC_COMMITTEE_SIZE",
                table::mainnet::SYNC_COMMITTEE_SIZE as u64,
            ),
            (
                "MAX_COMMITTEES_PER_SLOT",
                table::mainnet::MAX_COMMITTEES_PER_SLOT as u64,
            ),
            (
                "TARGET_COMMITTEE_SIZE",
                table::mainnet::TARGET_COMMITTEE_SIZE,
            ),
            (
                "SYNC_COMMITTEE_SUBNET_COUNT",
                constants::SYNC_COMMITTEE_SUBNET_COUNT as u64,
            ),
        ],
        Preset::Minimal => [
            ("SLOTS_PER_EPOCH", table::minimal::SLOTS_PER_EPOCH),
            (
                "EPOCHS_PER_SYNC_COMMITTEE_PERIOD",
                table::minimal::EPOCHS_PER_SYNC_COMMITTEE_PERIOD,
            ),
            (
                "SYNC_COMMITTEE_SIZE",
                table::minimal::SYNC_COMMITTEE_SIZE as u64,
            ),
            (
                "MAX_COMMITTEES_PER_SLOT",
                table::minimal::MAX_COMMITTEES_PER_SLOT as u64,
            ),
            (
                "TARGET_COMMITTEE_SIZE",
                table::minimal::TARGET_COMMITTEE_SIZE,
            ),
            (
                "SYNC_COMMITTEE_SUBNET_COUNT",
                constants::SYNC_COMMITTEE_SUBNET_COUNT as u64,
            ),
        ],
    };
    for (key, expected) in values {
        if let Some(node) = spec_u64(value, key)?
            && node != expected
        {
            return Err(Error::Preset(format!(
                "the node reports {key}: {node}, but PRESET_BASE: {} has {expected}",
                preset
            )));
        }
    }
    Ok(())
}

/// Build a [`Config`] from a `GET /eth/v1/config/spec` response.
///
/// Starts from the configuration of the preset the node reports
/// (`PRESET_BASE`, mainnet when absent) and overrides what the response
/// names, because a validator client has to work against a network whose fork
/// schedule differs from its preset's defaults. The preset itself is adopted
/// separately, by [`crate::adopt_preset`].
///
/// What a client cannot guess is required, and an absent key is an error that
/// names it rather than a quiet mainnet value: the slot duration
/// (`SLOT_DURATION_MS`, or `SECONDS_PER_SLOT` from a node that has not moved
/// on), `GENESIS_FORK_VERSION`, and the epoch and version of every fork from
/// altair through fulu. A response without `FULU_FORK_EPOCH` would otherwise
/// put fulu at mainnet's epoch on a chain that scheduled it elsewhere, and the
/// client would sign every duty under the wrong fork version.
///
/// Gloas is the one fork allowed to be absent, for a node that does not know
/// it yet: an absent `GLOAS_FORK_EPOCH` is a fork that is not scheduled, set
/// to `FAR_FUTURE_EPOCH` explicitly rather than inherited. A gloas epoch
/// without its version is an error.
///
/// The `*_DUE_BPS` offsets and `SHARD_COMMITTEE_PERIOD` keep their defaults
/// when absent: a node that predates the basis-point form is right with
/// them, and they do not identify the chain. So does `GAS_LIMIT_SCHEDULE`
/// (an empty schedule), which a node that does not serve it leaves to
/// `DEFAULT_GAS_LIMIT`; unlike the others, an unusable one is ignored rather
/// than an error (see [`gas_limit_schedule_of`]). Every other `Config` field is
/// its preset's default whatever the node reports, so code in this crate that starts
/// reading one has to read its key here first.
///
/// A key that is present but unparseable is an error, because silently falling
/// back to a mainnet default would leave the client signing under the wrong
/// fork version, which the network rejects without telling us why. A response
/// from a node whose preset keys contradict its own `PRESET_BASE` is
/// [`Error::Preset`]; see [`check_preset`].
///
/// Phase0 is handled outside the `ForkName::ALL` loop: its version is named
/// `GENESIS_FORK_VERSION` rather than `PHASE0_FORK_VERSION`, and it has no
/// `PHASE0_FORK_EPOCH` at all, since phase0's activation is always epoch 0.
pub fn config_from_spec_response(value: &serde_json::Value) -> Result<Config> {
    let preset = preset_of(value)?;
    check_preset(value, preset)?;
    let mut config = Config::for_preset(preset);

    // `SLOT_DURATION_MS` first, `SECONDS_PER_SLOT` only as a fallback.
    //
    // The specification deleted `SECONDS_PER_SLOT` outright; it appears nowhere
    // in the configs, presets or specs, and a spec-current node no longer emits
    // it. Reading only that key, as this did, meant a node that had moved on
    // left the slot length at its compiled-in mainnet default. On mainnet that
    // default is right and the bug is invisible. On anything else the client
    // would run a 12-second clock against a chain with a different slot and
    // miss every duty, while the startup log printed the wrong number
    // confidently.
    //
    // The fallback stays because the key's removal is recent and deployed nodes
    // still send it. A node that sends both is asked to agree with itself.
    let duration_ms = spec_u64(value, "SLOT_DURATION_MS")?;
    let seconds = spec_u64(value, "SECONDS_PER_SLOT")?;
    if let (Some(duration_ms), Some(seconds)) = (duration_ms, seconds)
        && duration_ms != seconds * 1_000
    {
        return Err(Error::Decode(format!(
            "config/spec: SLOT_DURATION_MS is {duration_ms} but SECONDS_PER_SLOT is {seconds}; \
             they describe the same slot and disagree"
        )));
    }
    let slot_duration_ms = required(
        duration_ms.or_else(|| seconds.map(|s| s * 1_000)),
        "SLOT_DURATION_MS (or SECONDS_PER_SLOT)",
    )?;
    // Compared with the network an ERC-8519 keystore records. A node that does
    // not serve it leaves 0, no network's: the preset's own default would pass a
    // mainnet key on whatever network the node is on.
    config.deposit_chain_id = spec_u64(value, "DEPOSIT_CHAIN_ID")?.unwrap_or(0);
    if slot_duration_ms == 0 {
        return Err(Error::Decode(
            "config/spec: the slot duration is 0".to_string(),
        ));
    }
    config.slot_duration_ms = slot_duration_ms;
    // Kept in step because other code still reads it. Truncating is
    // correct for every network that reports a whole number of seconds,
    // and the millisecond field is what the clock actually uses.
    config.seconds_per_slot = slot_duration_ms / 1_000;

    // The duty offsets. Absent means the node has not moved to the
    // basis-point form yet, in which case the mainnet defaults already in
    // `Config` are the right answer for every network that predates it.
    if let Some(bps) = spec_u64(value, "ATTESTATION_DUE_BPS")? {
        config.attestation_due_bps = bps;
    }
    if let Some(bps) = spec_u64(value, "AGGREGATE_DUE_BPS")? {
        config.aggregate_due_bps = bps;
    }
    // The gloas offsets and the payload deadlines. Absent keeps the
    // specification's defaults already in `Config` (2500, 5000, 5000, 7500).
    for (key, field) in [
        (
            "ATTESTATION_DUE_BPS_GLOAS",
            &mut config.attestation_due_bps_gloas,
        ),
        (
            "AGGREGATE_DUE_BPS_GLOAS",
            &mut config.aggregate_due_bps_gloas,
        ),
        ("SYNC_MESSAGE_DUE_BPS", &mut config.sync_message_due_bps),
        ("CONTRIBUTION_DUE_BPS", &mut config.contribution_due_bps),
        (
            "SYNC_MESSAGE_DUE_BPS_GLOAS",
            &mut config.sync_message_due_bps_gloas,
        ),
        (
            "CONTRIBUTION_DUE_BPS_GLOAS",
            &mut config.contribution_due_bps_gloas,
        ),
        ("PAYLOAD_DUE_BPS", &mut config.payload_due_bps),
        (
            "PAYLOAD_ATTESTATION_DUE_BPS",
            &mut config.payload_attestation_due_bps,
        ),
    ] {
        if let Some(bps) = spec_u64(value, key)? {
            *field = bps;
        }
    }
    // What `ethlambda voluntary-exit` measures a validator's eligibility
    // against. A devnet shortens it so an exit can be tried without waiting
    // out mainnet's 256 epochs, and the command would refuse every validator
    // there if this stayed at the default.
    if let Some(epochs) = spec_u64(value, "SHARD_COMMITTEE_PERIOD")? {
        config.shard_committee_period = epochs;
    }
    let genesis_version = required(
        spec_version(value, &fork_version_key(ForkName::Phase0))?,
        "GENESIS_FORK_VERSION",
    )?;
    config = config.with_fork_version(ForkName::Phase0, genesis_version);

    for fork in ForkName::ALL {
        if fork == ForkName::Phase0 {
            continue;
        }
        let (mut epoch_key, version_key) = (fork_epoch_key(fork), fork_version_key(fork));
        let mut epoch = spec_u64(value, &epoch_key)?;
        let mut version = spec_version(value, &version_key)?;
        if fork == ForkName::Pq {
            // `IZAR_FORK_*` first, each absent one taken from its `PQ_FORK_*`
            // twin.
            if epoch.is_none() {
                epoch = spec_u64(value, PQ_FORK_EPOCH_KEY)?;
                epoch_key = PQ_FORK_EPOCH_KEY.to_string();
            }
            if version.is_none() {
                version = spec_version(value, PQ_FORK_VERSION_KEY)?;
            }
        }
        if matches!(fork, ForkName::Gloas | ForkName::Heze | ForkName::Pq) {
            // The forks a node may not know yet. Unscheduled is stated, not
            // inherited from the defaults, so a default that changes cannot
            // schedule a fork the node never named.
            config = config.with_fork_epoch(fork, epoch.unwrap_or(FAR_FUTURE_EPOCH));
            if epoch.is_some() && version.is_none() {
                return Err(Error::Decode(format!(
                    "config/spec: {epoch_key} is present but {version_key} is absent"
                )));
            }
            if let Some(version) = version {
                config = config.with_fork_version(fork, version);
            }
            continue;
        }
        config = config.with_fork_epoch(fork, required(epoch, &epoch_key)?);
        config = config.with_fork_version(fork, required(version, &version_key)?);
    }
    // After the loop: the schedule's rules read the gloas epoch.
    config.gas_limit_schedule = gas_limit_schedule_of(value, config.gloas_fork_epoch);

    Ok(config)
}

/// The blob limits a chain's fork digests are computed from, from fulu on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobLimits {
    /// `BLOB_SCHEDULE`, in epoch order.
    schedule: SszList<BlobScheduleEntry, MAX_BLOB_SCHEDULE_ENTRIES>,
    /// `MAX_BLOBS_PER_BLOCK_ELECTRA`, the limit before the schedule's first
    /// entry.
    max_blobs_per_block_electra: u64,
}

impl BlobLimits {
    /// The limits a `/eth/v1/config/spec` answer serves. `None` when either
    /// key is absent or not in its shape: a digest computed without it would
    /// be another chain's.
    pub fn from_spec_response(value: &serde_json::Value) -> Option<Self> {
        let max_blobs_per_block_electra = spec_u64(value, "MAX_BLOBS_PER_BLOCK_ELECTRA").ok()??;
        let served = value.get("BLOB_SCHEDULE")?;
        let mut schedule = Vec::<BlobScheduleEntry>::deserialize(served).ok()?;
        schedule.sort_by_key(|entry| entry.epoch);
        Some(Self {
            schedule: schedule.try_into().ok()?,
            max_blobs_per_block_electra,
        })
    }

    /// `config` with these limits in place of its own.
    pub fn applied_to(&self, mut config: Config) -> Config {
        config.blob_schedule = self.schedule.clone();
        config.max_blobs_per_block_electra = self.max_blobs_per_block_electra;
        config
    }
}

/// `GAS_LIMIT_SCHEDULE`: the default gas limit, per epoch, when `--gas-limit`
/// names none.
///
/// Empty when the node does not serve it, or serves `null` (how Go's JSON
/// encoder writes a nil slice), which falls back to `DEFAULT_GAS_LIMIT`. Also
/// empty, with a warning, when the node serves one this client cannot decode
/// or that breaks [`GasLimitSchedule::check_rules`]: the schedule only names
/// a default and identifies no chain, so it is no reason to stop using the
/// node, and an empty schedule has no say when the nodes' schedules are
/// merged (see `chain_check::merge_schedule`).
///
/// The spec is read every slot from every node, so the warning is given
/// once per process and later ones are at `debug`.
fn gas_limit_schedule_of(value: &serde_json::Value, gloas_fork_epoch: Epoch) -> GasLimitSchedule {
    static WARNED: AtomicBool = AtomicBool::new(false);
    let Some(field) = value
        .get("GAS_LIMIT_SCHEDULE")
        .filter(|field| !field.is_null())
    else {
        return GasLimitSchedule::default();
    };
    // serde's message can quote the node's own text, so it is written out
    // and bounded like every other JSON decode error from a node.
    let schedule = serde_json::from_value::<GasLimitSchedule>(field.clone())
        .map_err(|err| super::http::decode_text(&err))
        .and_then(|schedule| {
            let checked = schedule.check_rules(gloas_fork_epoch);
            checked.map(|()| schedule).map_err(|err| err.to_string())
        });
    schedule.unwrap_or_else(|detail| {
        if WARNED.swap(true, Ordering::Relaxed) {
            debug!(%detail, "Ignoring a GAS_LIMIT_SCHEDULE a beacon node serves");
        } else {
            warn!(
                %detail,
                "A beacon node serves a GAS_LIMIT_SCHEDULE this client cannot use; ignoring it, \
                 so the default gas limit comes from another node or DEFAULT_GAS_LIMIT"
            );
        }
        GasLimitSchedule::default()
    })
}

impl TryFrom<&AttestationDto> for Attestation {
    type Error = Error;

    /// The bitfields decode through SSZ, not by hand: the hex *is* their SSZ
    /// encoding, sentinel bit included for the bitlist, so decoding it this way
    /// cannot disagree with what the node would have sent as SSZ.
    fn try_from(dto: &AttestationDto) -> Result<Self> {
        let aggregation_bits =
            AggregationBits::from_ssz_bytes(&parse_hex(&dto.aggregation_bits, "aggregation_bits")?)
                .map_err(|err| Error::Decode(format!("aggregation_bits: {err:?}")))?;
        let committee_bits =
            CommitteeBits::from_ssz_bytes(&parse_hex(&dto.committee_bits, "committee_bits")?)
                .map_err(|err| Error::Decode(format!("committee_bits: {err:?}")))?;
        Ok(Attestation {
            aggregation_bits,
            data: AttestationData::try_from(&dto.data)?,
            signature: parse_signature(&dto.signature)?,
            committee_bits,
        })
    }
}

impl TryFrom<&AttestationDataDto> for AttestationData {
    type Error = Error;

    fn try_from(dto: &AttestationDataDto) -> Result<Self> {
        Ok(AttestationData {
            slot: dto.slot,
            index: dto.index,
            beacon_block_root: parse_root(&dto.beacon_block_root)?,
            source: Checkpoint {
                epoch: dto.source.epoch,
                root: parse_root(&dto.source.root)?,
            },
            target: Checkpoint {
                epoch: dto.target.epoch,
                root: parse_root(&dto.target.root)?,
            },
        })
    }
}

impl From<&AttestationData> for AttestationDataOutDto {
    fn from(data: &AttestationData) -> Self {
        Self {
            slot: data.slot,
            index: data.index,
            beacon_block_root: encode_hex(&data.beacon_block_root.0),
            source: CheckpointOutDto {
                epoch: data.source.epoch,
                root: encode_hex(&data.source.root.0),
            },
            target: CheckpointOutDto {
                epoch: data.target.epoch,
                root: encode_hex(&data.target.root.0),
            },
        }
    }
}

/// The `/eth/v1/config/spec` body a node on `config`'s chain serves: every key
/// [`config_from_spec_response`] requires, plus the preset keys it checks. The
/// gloas pair is left out while gloas is unscheduled, as a node that does not
/// know the fork leaves it out.
#[cfg(test)]
pub(crate) fn spec_json_of(config: &Config) -> serde_json::Value {
    let mut spec = serde_json::Map::new();
    let mut put = |key: String, value: String| {
        spec.insert(key, serde_json::Value::String(value));
    };
    put("PRESET_BASE".to_string(), config.preset_base.to_string());
    put(
        "SLOT_DURATION_MS".to_string(),
        config.slot_duration_ms.to_string(),
    );
    let slots_per_epoch = match config.preset_base.as_str().parse() {
        Ok(Preset::Minimal) => ethlambda_types::beacon::preset::minimal::SLOTS_PER_EPOCH,
        _ => ethlambda_types::beacon::preset::mainnet::SLOTS_PER_EPOCH,
    };
    put("SLOTS_PER_EPOCH".to_string(), slots_per_epoch.to_string());
    put(
        fork_version_key(ForkName::Phase0),
        encode_hex(&config.fork_version(ForkName::Phase0)),
    );
    for fork in ForkName::ALL {
        if fork == ForkName::Phase0 {
            continue;
        }
        let epoch = config.fork_epoch(fork);
        if matches!(fork, ForkName::Gloas | ForkName::Heze | ForkName::Pq)
            && epoch == FAR_FUTURE_EPOCH
        {
            continue;
        }
        put(fork_epoch_key(fork), epoch.to_string());
        put(
            fork_version_key(fork),
            encode_hex(&config.fork_version(fork)),
        );
    }
    serde_json::Value::Object(spec)
}

/// A complete mainnet spec response with `overrides` applied, for a test that
/// changes one key of an otherwise valid response.
#[cfg(test)]
pub(crate) fn complete_spec(overrides: &[(&str, &str)]) -> serde_json::Value {
    let mut spec = spec_json_of(&Config::mainnet());
    for (key, value) in overrides {
        spec[*key] = serde_json::Value::String((*value).to_string());
    }
    spec
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::constants::{DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_PROPOSER};
    use ethlambda_types::beacon::signing::compute_domain;

    /// A real `GET /eth/v1/validator/attestation_data` body.
    const ATTESTATION_DATA: &str = r#"{
        "data": {
            "slot": "12345678",
            "index": "0",
            "beacon_block_root": "0x2f6ef3b4f5a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6",
            "source": { "epoch": "385801", "root": "0x1111111111111111111111111111111111111111111111111111111111111111" },
            "target": { "epoch": "385802", "root": "0x2222222222222222222222222222222222222222222222222222222222222222" }
        }
    }"#;

    /// A real `POST /eth/v1/validator/duties/attester/{epoch}` body.
    const DUTIES: &str = r#"{
        "dependent_root": "0x3333333333333333333333333333333333333333333333333333333333333333",
        "execution_optimistic": false,
        "data": [{
            "pubkey": "0x9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
            "validator_index": "1337",
            "committee_index": "3",
            "committee_length": "128",
            "committees_at_slot": "64",
            "validator_committee_index": "17",
            "slot": "12345678"
        }]
    }"#;

    #[test]
    fn parses_attestation_data_and_converts_to_the_container() {
        let response: DataResponse<AttestationDataDto> =
            serde_json::from_str(ATTESTATION_DATA).expect("parses");
        assert_eq!(response.data.slot, 12_345_678);
        assert_eq!(response.data.index, 0);

        let data = AttestationData::try_from(&response.data).expect("converts");
        assert_eq!(data.slot, 12_345_678);
        assert_eq!(data.target.epoch, 385_802);
        assert_eq!(data.source.epoch, 385_801);
        assert_eq!(data.target.root.0[0], 0x22);
    }

    #[test]
    fn parses_the_duties_envelope_and_its_dependent_root() {
        let response: DutiesResponse<Vec<AttesterDutyDto>> =
            serde_json::from_str(DUTIES).expect("parses");
        assert_eq!(
            response.dependent_root,
            "0x3333333333333333333333333333333333333333333333333333333333333333"
        );
        assert_eq!(response.data.len(), 1);
        let duty = &response.data[0];
        assert_eq!(duty.validator_index, 1337);
        assert_eq!(duty.committee_index, 3);
        assert_eq!(duty.committees_at_slot, 64);
        assert_eq!(duty.slot, 12_345_678);
        parse_pubkey(&duty.pubkey).expect("pubkey parses");
    }

    #[test]
    fn a_submitted_attestation_quotes_its_integers() {
        let data = AttestationData {
            slot: 12_345_678,
            index: 0,
            beacon_block_root: Root::ZERO,
            source: Checkpoint {
                epoch: 1,
                root: Root::ZERO,
            },
            target: Checkpoint {
                epoch: 2,
                root: Root::ZERO,
            },
        };
        let dto = SingleAttestationDto {
            committee_index: 3,
            attester_index: 1337,
            data: AttestationDataOutDto::from(&data),
            signature: encode_hex(&[0u8; 96]),
        };
        let json = serde_json::to_string(&dto).expect("serialises");

        assert!(json.contains(r#""committee_index":"3""#), "got {json}");
        assert!(json.contains(r#""attester_index":"1337""#), "got {json}");
        assert!(json.contains(r#""slot":"12345678""#), "got {json}");
        assert!(json.contains(r#""signature":"0x0000"#), "got {json}");
    }

    /// A real `/eth/v2/validator/aggregate_attestation` body, captured from
    /// Lighthouse v8.2.2 on a kurtosis devnet. It came back as JSON to a
    /// request whose `Accept` named only SSZ, which is why this client decodes
    /// aggregates from JSON at all.
    const LIGHTHOUSE_AGGREGATE: &str = r#"{
        "version": "fulu",
        "data": {
            "aggregation_bits": "0x3f",
            "data": {
                "slot": "5",
                "index": "0",
                "beacon_block_root": "0x7080aca835d465ab7ffad4f2405cc8f2cb7d5e0f511d131f2263344f2be95b55",
                "source": { "epoch": "0", "root": "0x0000000000000000000000000000000000000000000000000000000000000000" },
                "target": { "epoch": "0", "root": "0x96e2147b3fe25eb01b4b310790bfc89ffe9db275f95f05433c1384847ea9e5f5" }
            },
            "signature": "0xae80eb73a6b1716689185b991ce5cd0f9b5b12d699d2beaf32a89704a5335a3c85a91d5c2808639f3d777115fc9fadda00e34157d9abc92944f51f0abcc025426ca5bf9f3dd645d3fda8cbb9d1c88abdd7661c3a23160f10137be5c9bb16f04e",
            "committee_bits": "0x0100000000000000"
        }
    }"#;

    #[test]
    fn a_lighthouse_aggregate_decodes_into_the_electra_container() {
        let response: VersionedResponse<AttestationDto> =
            serde_json::from_str(LIGHTHOUSE_AGGREGATE).expect("parses");
        assert_eq!(response.version, "fulu");

        let attestation = Attestation::try_from(&response.data).expect("converts");
        assert_eq!(attestation.data.slot, 5);
        assert_eq!(attestation.data.index, 0, "electra requires index 0");

        // 0x3f is a five-member committee, all voting, plus the bitlist's
        // sentinel bit. Decoding it through SSZ is what keeps the sentinel
        // from being read as a sixth voter.
        assert_eq!(attestation.aggregation_bits.len(), 5);
        assert!((0..5).all(|i| attestation.aggregation_bits.get(i).unwrap_or(false)));

        // One committee named, committee 0, as electra's gossip rules require.
        assert!(attestation.committee_bits.get(0).unwrap_or(false));
        assert!((1..64).all(|i| !attestation.committee_bits.get(i).unwrap_or(false)));
    }

    /// The bitfields decode through SSZ, so re-encoding must give back the
    /// exact bytes the node sent. That is what makes the root this client signs
    /// over the one the node would have produced from SSZ.
    #[test]
    fn an_aggregates_bitfields_round_trip_byte_for_byte() {
        use libssz::SszEncode as _;
        let response: VersionedResponse<AttestationDto> =
            serde_json::from_str(LIGHTHOUSE_AGGREGATE).expect("parses");
        let attestation = Attestation::try_from(&response.data).expect("converts");

        assert_eq!(encode_hex(&attestation.aggregation_bits.to_ssz()), "0x3f");
        assert_eq!(
            encode_hex(&attestation.committee_bits.to_ssz()),
            "0x0100000000000000"
        );
        assert_eq!(
            encode_hex(&attestation.signature.0),
            response.data.signature
        );
    }

    /// What gets sent back: the aggregate that came in, wrapped and signed,
    /// with the index quoted and the bitfields in the same hex form they
    /// arrived in. Lighthouse refuses an SSZ body on this endpoint, so this
    /// JSON is the only form that reaches it.
    #[test]
    fn a_signed_aggregate_serialises_the_way_it_arrived() {
        use ethlambda_types::beacon::containers::electra::AggregateAndProof;

        let response: VersionedResponse<AttestationDto> =
            serde_json::from_str(LIGHTHOUSE_AGGREGATE).expect("parses");
        let aggregate = Attestation::try_from(&response.data).expect("converts");
        let signed = SignedAggregateAndProof {
            message: AggregateAndProof {
                aggregator_index: 131,
                aggregate,
                selection_proof: BlsSignature([7; 96]),
            },
            signature: BlsSignature([9; 96]),
        };

        let json = serde_json::to_value([SignedAggregateAndProofOutDto::from(&signed)])
            .expect("serialises");
        assert!(json.is_array(), "the endpoint takes a bare array");
        let message = &json[0]["message"];
        assert_eq!(message["aggregator_index"], "131");
        assert_eq!(message["aggregate"]["aggregation_bits"], "0x3f");
        assert_eq!(message["aggregate"]["committee_bits"], "0x0100000000000000");
        assert_eq!(message["aggregate"]["data"]["slot"], "5");
        assert_eq!(message["aggregate"]["signature"], response.data.signature);
    }

    #[test]
    fn a_signature_of_the_wrong_length_is_rejected() {
        let err = parse_signature("0x1234").expect_err("must reject");
        assert!(matches!(err, Error::Decode(_)), "got {err:?}");
    }

    #[test]
    fn a_root_of_the_wrong_length_is_rejected() {
        let err = parse_root("0x1234").expect_err("must reject");
        assert!(matches!(err, Error::Decode(_)), "got {err:?}");
    }

    /// A real `GET /eth/v1/beacon/genesis` body (mainnet's values), including
    /// `genesis_fork_version`, which the DTO deliberately does not declare.
    const GENESIS: &str = r#"{
        "data": {
            "genesis_time": "1606824023",
            "genesis_validators_root": "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe9",
            "genesis_fork_version": "0x00000000"
        }
    }"#;

    #[test]
    fn parses_genesis_ignoring_the_fork_version_it_does_not_declare() {
        let response: DataResponse<GenesisDto> = serde_json::from_str(GENESIS).expect("parses");
        assert_eq!(response.data.genesis_time, 1_606_824_023);
        assert_eq!(
            response.data.genesis_validators_root,
            "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe9"
        );
    }

    /// A real `GET /eth/v1/node/syncing` body, carrying all five spec fields.
    const SYNCING: &str = r#"{
        "data": {
            "head_slot": "12345678",
            "sync_distance": "3",
            "is_syncing": false,
            "is_optimistic": true,
            "el_offline": false
        }
    }"#;

    #[test]
    fn parses_every_syncing_field() {
        let response: DataResponse<SyncingDto> = serde_json::from_str(SYNCING).expect("parses");
        assert!(!response.data.is_syncing);
        assert_eq!(response.data.is_optimistic, Some(true));
        assert_eq!(response.data.el_offline, Some(false));
        assert_eq!(response.data.head_slot, Some(12_345_678));
        assert_eq!(response.data.sync_distance, Some(3));
    }

    /// The head slot and sync distance are kept for the record only, so one
    /// that is missing or malformed is `None` rather than a failed answer:
    /// the flags beside it still count.
    #[test]
    fn a_missing_or_malformed_head_slot_does_not_fail_the_answer() {
        for data in [
            r#"{ "is_syncing": true }"#,
            r#"{ "is_syncing": true, "head_slot": null, "sync_distance": "-1" }"#,
            r#"{ "is_syncing": true, "head_slot": "soon", "sync_distance": 1.5 }"#,
        ] {
            let body = format!(r#"{{ "data": {data} }}"#);
            let response: DataResponse<SyncingDto> = serde_json::from_str(&body).expect(data);
            assert!(response.data.is_syncing, "{data}");
            assert_eq!(response.data.head_slot, None, "{data}");
            assert_eq!(response.data.sync_distance, None, "{data}");
        }

        let bare = r#"{ "data": { "is_syncing": false, "head_slot": 7, "sync_distance": 0 } }"#;
        let response: DataResponse<SyncingDto> = serde_json::from_str(bare).expect("parses");
        assert_eq!(response.data.head_slot, Some(7));
        assert_eq!(response.data.sync_distance, Some(0));
    }

    /// A real `POST /eth/v1/beacon/states/head/validators` body, including
    /// `balance`, which the DTO deliberately does not declare.
    const VALIDATORS: &str = r#"{
        "data": [{
            "index": "1337",
            "balance": "32000000000",
            "status": "active_ongoing",
            "validator": {
                "pubkey": "0x9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
                "withdrawal_credentials": "0x010000000000000000000000f97e180c050e5ab072211ad2c213eb5aee4df134",
                "effective_balance": "32000000000",
                "slashed": false,
                "activation_eligibility_epoch": "0",
                "activation_epoch": "0",
                "exit_epoch": "18446744073709551615",
                "withdrawable_epoch": "18446744073709551615"
            }
        }]
    }"#;

    #[test]
    fn parses_a_validator_entry_ignoring_the_balance_it_does_not_declare() {
        let response: DataResponse<Vec<ValidatorEntryDto>> =
            serde_json::from_str(VALIDATORS).expect("parses");
        let entry = &response.data[0];
        assert_eq!(entry.index, 1337);
        assert_eq!(entry.status, "active_ongoing");
        parse_pubkey(&entry.validator.pubkey).expect("pubkey parses");
        assert!(!entry.validator.slashed);
    }

    /// `validator.slashed` is read, since a status of `withdrawal_*` no longer
    /// says a validator was slashed; a node that leaves the flag out is read
    /// as reporting it unslashed rather than refused.
    #[test]
    fn a_validator_entry_carries_its_slashed_flag() {
        let slashed = VALIDATORS
            .replace("active_ongoing", "withdrawal_done")
            .replace(r#""slashed": false"#, r#""slashed": true"#);
        let response: DataResponse<Vec<ValidatorEntryDto>> =
            serde_json::from_str(&slashed).expect("parses");
        assert_eq!(response.data[0].status, "withdrawal_done");
        assert!(response.data[0].validator.slashed);

        let without = VALIDATORS.replace(r#""slashed": false,"#, "");
        assert!(!without.contains("slashed"), "the flag is gone");
        let response: DataResponse<Vec<ValidatorEntryDto>> =
            serde_json::from_str(&without).expect("parses without the flag");
        assert!(!response.data[0].validator.slashed);
    }

    /// The withdrawal credentials are read for their prefix alone, and a node
    /// that leaves them out, or sends something other than 32 bytes of hex,
    /// or something other than a string, still has its answer read: the
    /// prefix is then unknown.
    #[test]
    fn a_validator_entry_carries_its_withdrawal_prefix_leniently() {
        let prefix_of = |body: &str| {
            let response: DataResponse<Vec<ValidatorEntryDto>> =
                serde_json::from_str(body).expect("parses");
            withdrawal_prefix(response.data[0].validator.withdrawal_credentials.as_deref())
        };
        assert_eq!(prefix_of(VALIDATORS), Some(0x01));

        let bls = VALIDATORS.replace(
            "0x010000000000000000000000f97e180c050e5ab072211ad2c213eb5aee4df134",
            "0x00f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f",
        );
        assert_eq!(prefix_of(&bls), Some(0x00));

        for credentials in [
            r#""0x0100""#,
            r#""0xzz0000000000000000000000f97e180c050e5ab072211ad2c213eb5aee4df134""#,
            "null",
            "0",
            "[]",
            "{}",
            "true",
        ] {
            let body = VALIDATORS.replace(
                r#""0x010000000000000000000000f97e180c050e5ab072211ad2c213eb5aee4df134""#,
                credentials,
            );
            assert_eq!(prefix_of(&body), None, "{credentials}");
        }

        let without = VALIDATORS.replace(
            r#""withdrawal_credentials": "0x010000000000000000000000f97e180c050e5ab072211ad2c213eb5aee4df134","#,
            "",
        );
        assert!(
            !without.contains("withdrawal_credentials"),
            "the field is gone"
        );
        assert_eq!(prefix_of(&without), None);
    }

    #[test]
    fn a_committee_subscription_quotes_its_integers_but_not_the_flag() {
        let dto = CommitteeSubscriptionDto {
            validator_index: 1337,
            committee_index: 3,
            committees_at_slot: 64,
            slot: 12_345_678,
            is_aggregator: true,
        };
        let json = serde_json::to_string(&dto).expect("serialises");

        assert!(json.contains(r#""validator_index":"1337""#), "got {json}");
        assert!(json.contains(r#""committee_index":"3""#), "got {json}");
        assert!(json.contains(r#""committees_at_slot":"64""#), "got {json}");
        assert!(json.contains(r#""slot":"12345678""#), "got {json}");
        assert!(
            json.contains(r#""is_aggregator":true"#),
            "is_aggregator must be a bare boolean, got {json}"
        );
    }

    #[test]
    fn a_spec_response_overrides_only_what_it_names() {
        let response =
            complete_spec(&[("SECONDS_PER_SLOT", "12"), ("ELECTRA_FORK_EPOCH", "364032")]);
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.seconds_per_slot, 12);
        assert_eq!(config.fork_epoch(ForkName::Electra), 364_032);
        // Untouched by the response, so still the mainnet default.
        assert_eq!(config.min_genesis_time, Config::mainnet().min_genesis_time);
    }

    /// A keystore's network is compared with this one, so an absent key must
    /// not read as mainnet's.
    #[test]
    fn an_unserved_deposit_chain_id_is_no_networks() {
        let mut response = complete_spec(&[("DEPOSIT_CHAIN_ID", "3151908")]);
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.deposit_chain_id, 3_151_908);
        response.as_object_mut().unwrap().remove("DEPOSIT_CHAIN_ID");
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.deposit_chain_id, 0);
    }

    /// The key the specification actually ships now. Reading only the old one
    /// left the slot length at a compiled-in mainnet default, which is right on
    /// mainnet and wrong everywhere else.
    #[test]
    fn the_slot_duration_is_read_from_the_millisecond_key() {
        let response = complete_spec(&[("SLOT_DURATION_MS", "6000")]);
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.slot_duration_ms, 6_000);
        assert_eq!(config.seconds_per_slot, 6, "the older field tracks it");
    }

    /// Deployed nodes still send the removed key, so it stays as a fallback.
    #[test]
    fn a_node_still_sending_only_seconds_per_slot_is_understood() {
        let mut response = complete_spec(&[("SECONDS_PER_SLOT", "6")]);
        response.as_object_mut().unwrap().remove("SLOT_DURATION_MS");
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.slot_duration_ms, 6_000);
        assert_eq!(config.seconds_per_slot, 6);
    }

    /// A node sending both is asked to agree with itself. They describe one
    /// slot, so a disagreement means one of them is wrong and there is no way
    /// to tell which.
    #[test]
    fn a_node_contradicting_itself_about_the_slot_length_is_rejected() {
        let response = complete_spec(&[("SLOT_DURATION_MS", "12000"), ("SECONDS_PER_SLOT", "6")]);
        let err = config_from_spec_response(&response).expect_err("must reject");
        assert!(matches!(err, Error::Decode(_)), "got {err:?}");
    }

    #[test]
    fn a_node_agreeing_with_itself_about_the_slot_length_is_accepted() {
        let response = complete_spec(&[("SLOT_DURATION_MS", "6000"), ("SECONDS_PER_SLOT", "6")]);
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.slot_duration_ms, 6_000);
    }

    /// The duty offsets follow the network rather than being divided out of the
    /// slot, which is what makes a fork that moves them work at all.
    #[test]
    fn the_duty_offsets_are_read_from_the_response() {
        let response = complete_spec(&[
            ("ATTESTATION_DUE_BPS", "2500"),
            ("AGGREGATE_DUE_BPS", "5000"),
        ]);
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.attestation_due_bps, 2_500);
        assert_eq!(config.aggregate_due_bps, 5_000);
    }

    #[test]
    fn the_gloas_offsets_are_read_and_default_to_the_specification() {
        let response = complete_spec(&[
            ("ATTESTATION_DUE_BPS_GLOAS", "2000"),
            ("AGGREGATE_DUE_BPS_GLOAS", "4000"),
            ("PAYLOAD_DUE_BPS", "5500"),
            ("PAYLOAD_ATTESTATION_DUE_BPS", "8000"),
        ]);
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.attestation_due_bps_gloas, 2_000);
        assert_eq!(config.aggregate_due_bps_gloas, 4_000);
        assert_eq!(config.payload_due_bps, 5_500);
        assert_eq!(config.payload_attestation_due_bps, 8_000);

        let config = config_from_spec_response(&complete_spec(&[])).expect("builds");
        assert_eq!(config.attestation_due_bps_gloas, 2_500);
        assert_eq!(config.aggregate_due_bps_gloas, 5_000);
        assert_eq!(config.payload_due_bps, 5_000);
        assert_eq!(config.payload_attestation_due_bps, 7_500);
    }

    /// A node that has not moved to the basis-point form keeps the defaults,
    /// which are the right answer for every network that predates it.
    #[test]
    fn absent_duty_offsets_keep_the_defaults() {
        let config = config_from_spec_response(&complete_spec(&[])).expect("builds");
        assert_eq!(config.attestation_due_bps, 3_333);
        assert_eq!(config.aggregate_due_bps, 6_667);
    }

    #[test]
    fn the_genesis_fork_version_is_read_under_its_own_name() {
        // No node ever sends PHASE0_FORK_VERSION; the spec calls it
        // GENESIS_FORK_VERSION. This is the regression the review caught: the
        // naive per-fork loop could never reach this field.
        let response = complete_spec(&[("GENESIS_FORK_VERSION", "0x01020304")]);
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(
            config.fork_version(ForkName::Phase0),
            [0x01, 0x02, 0x03, 0x04]
        );
    }

    #[test]
    fn a_present_but_malformed_value_is_an_error_not_a_silent_default() {
        let response = complete_spec(&[("GENESIS_FORK_VERSION", "0xzz")]);
        let err = config_from_spec_response(&response).expect_err("must reject");
        assert!(matches!(err, Error::Decode(_)), "got {err:?}");
    }

    #[test]
    fn a_zero_slot_duration_is_rejected_rather_than_handed_to_the_clock() {
        // A slot clock divides by this value; a beacon node reporting 0 is
        // not a network we cannot support, it is a response that cannot be
        // true.
        let mut response = complete_spec(&[("SECONDS_PER_SLOT", "0")]);
        response.as_object_mut().unwrap().remove("SLOT_DURATION_MS");
        let err = config_from_spec_response(&response).expect_err("must reject");
        assert!(matches!(err, Error::Decode(_)), "got {err:?}");
    }

    /// A response without a slot duration is an error naming both keys, not a
    /// 12-second clock inherited from mainnet.
    #[test]
    fn a_response_without_a_slot_duration_is_an_error() {
        let mut response = complete_spec(&[]);
        response.as_object_mut().unwrap().remove("SLOT_DURATION_MS");
        let err = config_from_spec_response(&response).expect_err("must reject");
        assert!(matches!(err, Error::Decode(_)), "got {err:?}");
        let text = err.to_string();
        assert!(
            text.contains("SLOT_DURATION_MS") && text.contains("SECONDS_PER_SLOT"),
            "got {text}"
        );
    }

    /// The issue's example: a node that never names fulu's epoch must not get
    /// mainnet's.
    #[test]
    fn a_response_without_fulu_fork_epoch_is_an_error() {
        let mut response = complete_spec(&[]);
        response.as_object_mut().unwrap().remove("FULU_FORK_EPOCH");
        let err = config_from_spec_response(&response).expect_err("must reject");
        assert!(matches!(err, Error::Decode(_)), "got {err:?}");
        assert!(err.to_string().contains("FULU_FORK_EPOCH"), "got {err}");
    }

    #[test]
    fn every_required_key_is_named_when_absent() {
        let mut required = vec!["GENESIS_FORK_VERSION".to_string()];
        // Gloas, heze and PQ are the forks a node may not know yet: their
        // keys are optional (see the tests below).
        for fork in ForkName::ALL {
            if !matches!(
                fork,
                ForkName::Phase0 | ForkName::Gloas | ForkName::Heze | ForkName::Pq
            ) {
                required.push(fork_epoch_key(fork));
                required.push(fork_version_key(fork));
            }
        }
        for key in required {
            let mut response = complete_spec(&[]);
            response.as_object_mut().unwrap().remove(&key);
            let err = config_from_spec_response(&response).expect_err("must reject");
            assert!(matches!(err, Error::Decode(_)), "{key}: got {err:?}");
            assert!(err.to_string().contains(&key), "{key}: got {err}");
        }
    }

    /// An unscheduled gloas is stated, not inherited, and a node that names
    /// the epoch must name the version.
    #[test]
    fn gloas_is_optional_but_its_epoch_needs_its_version() {
        // A node that does not know gloas yet, though mainnet schedules it.
        let mut unscheduled = complete_spec(&[]);
        let keys = unscheduled.as_object_mut().unwrap();
        keys.remove("GLOAS_FORK_EPOCH");
        keys.remove("GLOAS_FORK_VERSION");
        let config = config_from_spec_response(&unscheduled).expect("builds");
        assert_eq!(config.fork_epoch(ForkName::Gloas), FAR_FUTURE_EPOCH);

        let config = config_from_spec_response(&complete_spec(&[])).expect("builds");
        assert_eq!(config.fork_epoch(ForkName::Gloas), 505_600);
        assert_eq!(config.fork_version(ForkName::Gloas), [7, 0, 0, 0]);

        let scheduled = complete_spec(&[
            ("GLOAS_FORK_EPOCH", "500000"),
            ("GLOAS_FORK_VERSION", "0x08000000"),
        ]);
        let config = config_from_spec_response(&scheduled).expect("builds");
        assert_eq!(config.fork_epoch(ForkName::Gloas), 500_000);
        assert_eq!(config.fork_version(ForkName::Gloas), [8, 0, 0, 0]);

        let mut no_version = unscheduled.clone();
        no_version["GLOAS_FORK_EPOCH"] = serde_json::Value::String("500000".into());
        let err = config_from_spec_response(&no_version).expect_err("must reject");
        assert!(err.to_string().contains("GLOAS_FORK_VERSION"), "got {err}");
    }

    /// Heze is optional the same way: a node that does not know the fork
    /// (another client, or one that predates it) leaves its keys out, and this
    /// client must still be able to use it.
    #[test]
    fn heze_is_optional_but_its_epoch_needs_its_version() {
        let config = config_from_spec_response(&complete_spec(&[])).expect("builds");
        assert_eq!(config.fork_epoch(ForkName::Heze), FAR_FUTURE_EPOCH);

        let scheduled = complete_spec(&[
            ("GLOAS_FORK_EPOCH", "0"),
            ("GLOAS_FORK_VERSION", "0x07000000"),
            ("HEZE_FORK_EPOCH", "1"),
            ("HEZE_FORK_VERSION", "0x08000000"),
        ]);
        let config = config_from_spec_response(&scheduled).expect("builds");
        assert_eq!(config.fork_epoch(ForkName::Heze), 1);
        assert_eq!(config.fork_version(ForkName::Heze), [8, 0, 0, 0]);
        assert_eq!(config.fork_at_epoch(1), ForkName::Heze);
        // And it round-trips through the encoding a node serves.
        let served = spec_json_of(&config);
        assert_eq!(served["HEZE_FORK_EPOCH"], "1");
        assert_eq!(config_from_spec_response(&served).expect("builds"), config);

        let no_version = complete_spec(&[("HEZE_FORK_EPOCH", "1")]);
        let err = config_from_spec_response(&no_version).expect_err("must reject");
        assert!(err.to_string().contains("HEZE_FORK_VERSION"), "got {err}");
    }

    /// PQ is optional the same way: a node that does not know the fork must
    /// still be usable.
    #[test]
    fn pq_is_optional_but_its_epoch_needs_its_version() {
        let mut without_pq = complete_spec(&[]);
        for key in ["IZAR_FORK_EPOCH", "IZAR_FORK_VERSION"] {
            without_pq.as_object_mut().unwrap().remove(key);
        }
        let config = config_from_spec_response(&without_pq).expect("builds");
        assert_eq!(config.fork_epoch(ForkName::Pq), FAR_FUTURE_EPOCH);

        let no_version = complete_spec(&[("IZAR_FORK_EPOCH", "2")]);
        let err = config_from_spec_response(&no_version).expect_err("must reject");
        assert!(err.to_string().contains("IZAR_FORK_VERSION"), "got {err}");
        let legacy_no_version = complete_spec(&[("PQ_FORK_EPOCH", "2")]);
        let err = config_from_spec_response(&legacy_no_version).expect_err("must reject");
        assert!(err.to_string().contains("PQ_FORK_EPOCH"), "got {err}");
    }

    /// The PQ fork as each client's node serves it on orb-devnet-1: Prysm and
    /// Lodestar under `IZAR_FORK_*` alone, a node naming both pairs (the
    /// network's `config.yaml` has both, with two versions), and one naming
    /// the older `PQ_FORK_*` alone. The fork's version is Izar's
    /// wherever it is served, and every domain from the fork on is computed
    /// under it.
    #[test]
    fn the_pq_fork_is_read_off_izars_keys_first() {
        let heze = [0x90, 0x00, 0x00, 0x38];
        let izar = [0xa0, 0x00, 0x00, 0x38];
        let before = [
            ("GLOAS_FORK_EPOCH", "0"),
            ("GLOAS_FORK_VERSION", "0x80000038"),
            ("HEZE_FORK_EPOCH", "1"),
            ("HEZE_FORK_VERSION", "0x90000038"),
        ];
        let izar_keys = [
            ("IZAR_FORK_EPOCH", "5"),
            ("IZAR_FORK_VERSION", "0xa0000038"),
        ];
        let pq_keys = [("PQ_FORK_EPOCH", "5"), ("PQ_FORK_VERSION", "0xef000038")];
        let izar_only: Vec<_> = before.iter().chain(&izar_keys).copied().collect();
        let both: Vec<_> = izar_only.iter().chain(&pq_keys).copied().collect();
        let legacy: Vec<_> = before
            .iter()
            .chain(&[("PQ_FORK_EPOCH", "5"), ("PQ_FORK_VERSION", "0xa0000038")])
            .copied()
            .collect();
        let gvr = Root::repeat_byte(0x66);
        for (name, overrides) in [
            ("izar only", izar_only),
            ("both", both),
            ("pq only", legacy),
        ] {
            let config = config_from_spec_response(&complete_spec(&overrides)).expect(name);
            assert_eq!(config.fork_epoch(ForkName::Pq), 5, "{name}");
            assert_eq!(config.fork_version(ForkName::Pq), izar, "{name}");
            assert_eq!(config.fork_at_epoch(4), ForkName::Heze, "{name}");
            assert_eq!(config.fork_at_epoch(5), ForkName::Pq, "{name}");
            // The domains both validator clients sign under (the PQ one's
            // leanXMSS duties go through the same `SigningContext::domain`):
            // heze's before the fork, Izar's from it, never
            // `PQ_FORK_VERSION`'s.
            let context = crate::signing::SigningContext::new(config.clone(), gvr);
            for (epoch, version) in [(4, heze), (5, izar), (6, izar)] {
                for domain_type in [DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_PROPOSER] {
                    let expected = compute_domain(domain_type, version, gvr);
                    assert_eq!(
                        context.domain(domain_type, epoch),
                        expected,
                        "{name} at {epoch}"
                    );
                }
            }
            // A node reports the fork back under Izar's keys.
            let served = spec_json_of(&config);
            assert_eq!(served["IZAR_FORK_EPOCH"], "5", "{name}");
            assert_eq!(served["IZAR_FORK_VERSION"], "0xa0000038", "{name}");
            assert!(served.get("PQ_FORK_VERSION").is_none(), "{name}");
            assert_eq!(config_from_spec_response(&served).expect(name), config);
        }
    }

    /// A node on the minimal preset parses on its own terms: the base is that
    /// preset's configuration, and the preset it names is what gets adopted.
    #[test]
    fn a_minimal_preset_response_is_read_as_minimal() {
        let response = spec_json_of(&Config::minimal());
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.preset_base.as_str(), "minimal");
    }

    #[test]
    fn an_unknown_preset_is_an_error() {
        let response = complete_spec(&[("PRESET_BASE", "gnosis")]);
        let err = config_from_spec_response(&response).expect_err("must reject");
        assert!(matches!(err, Error::Preset(_)), "got {err:?}");
        assert!(err.to_string().contains("gnosis"), "got {err}");
    }

    /// A response whose preset keys contradict the preset it names is refused,
    /// whichever key it is.
    #[test]
    fn preset_keys_contradicting_the_named_preset_are_an_error() {
        for (key, value) in [
            ("SLOTS_PER_EPOCH", "8"),
            ("EPOCHS_PER_SYNC_COMMITTEE_PERIOD", "8"),
            ("SYNC_COMMITTEE_SIZE", "32"),
            ("MAX_COMMITTEES_PER_SLOT", "4"),
            ("TARGET_COMMITTEE_SIZE", "4"),
            ("SYNC_COMMITTEE_SUBNET_COUNT", "2"),
        ] {
            let response = complete_spec(&[(key, value)]);
            let err = config_from_spec_response(&response).expect_err("must reject");
            assert!(matches!(err, Error::Preset(_)), "{key}: got {err:?}");
            assert!(err.to_string().contains(key), "{key}: got {err}");
        }
        // The same keys on a response that names minimal are the minimal ones.
        let mut response = spec_json_of(&Config::minimal());
        response["SLOTS_PER_EPOCH"] = serde_json::Value::String("32".into());
        let err = config_from_spec_response(&response).expect_err("must reject");
        assert!(matches!(err, Error::Preset(_)), "got {err:?}");
    }

    #[test]
    fn the_preset_keys_of_the_named_preset_are_accepted() {
        let response = complete_spec(&[
            ("SLOTS_PER_EPOCH", "32"),
            ("EPOCHS_PER_SYNC_COMMITTEE_PERIOD", "256"),
            ("SYNC_COMMITTEE_SIZE", "512"),
            ("MAX_COMMITTEES_PER_SLOT", "64"),
            ("TARGET_COMMITTEE_SIZE", "128"),
            ("SYNC_COMMITTEE_SUBNET_COUNT", "4"),
        ]);
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.preset_base.as_str(), "mainnet");
    }

    #[test]
    fn a_double_prefixed_version_is_rejected_rather_than_silently_stripped() {
        // Only one "0x" is ever stripped, matching `parse_root`'s convention;
        // a second one must fail to decode as hex rather than be swallowed.
        let response = complete_spec(&[("GENESIS_FORK_VERSION", "0x0x000102")]);
        let err = config_from_spec_response(&response).expect_err("must reject");
        assert!(matches!(err, Error::Decode(_)), "got {err:?}");
    }

    #[test]
    fn the_sync_offsets_are_read_and_default_to_the_specification() {
        let response = complete_spec(&[
            ("SYNC_MESSAGE_DUE_BPS", "3000"),
            ("CONTRIBUTION_DUE_BPS", "6000"),
            ("SYNC_MESSAGE_DUE_BPS_GLOAS", "2000"),
            ("CONTRIBUTION_DUE_BPS_GLOAS", "4000"),
        ]);
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.sync_message_due_bps, 3_000);
        assert_eq!(config.contribution_due_bps, 6_000);
        assert_eq!(config.sync_message_due_bps_gloas, 2_000);
        assert_eq!(config.contribution_due_bps_gloas, 4_000);

        let config = config_from_spec_response(&complete_spec(&[])).expect("builds");
        assert_eq!(config.sync_message_due_bps, 3_333);
        assert_eq!(config.contribution_due_bps, 6_667);
        assert_eq!(config.sync_message_due_bps_gloas, 2_500);
        assert_eq!(config.contribution_due_bps_gloas, 5_000);
    }

    /// A network that shortens the period is followed, not held to mainnet's
    /// 256 epochs: the exit command checks eligibility against this field.
    #[test]
    fn the_shard_committee_period_is_read_and_defaults_to_mainnets() {
        let response = complete_spec(&[("SHARD_COMMITTEE_PERIOD", "4")]);
        let config = config_from_spec_response(&response).expect("builds");
        assert_eq!(config.shard_committee_period, 4);

        let config = config_from_spec_response(&complete_spec(&[])).expect("builds");
        assert_eq!(config.shard_committee_period, 256);

        let response = complete_spec(&[("SHARD_COMMITTEE_PERIOD", "soon")]);
        let err = config_from_spec_response(&response).expect_err("must reject");
        assert!(matches!(err, Error::Decode(_)), "got {err:?}");
    }

    /// The schedule in the shape a beacon node serves it (this one's and
    /// lighthouse's), looked up at the proposal's epoch; a node that does not
    /// serve the key, or serves it empty, schedules nothing.
    #[test]
    fn the_gas_limit_schedule_is_read_and_defaults_to_empty() {
        // A complete response with `GAS_LIMIT_SCHEDULE` set to `schedule`,
        // gloas at Sepolia's epoch so the entries are not before it.
        let serving = |schedule: serde_json::Value| {
            let mut response = complete_spec(&[
                ("GLOAS_FORK_EPOCH", "353024"),
                ("GLOAS_FORK_VERSION", "0x90000075"),
            ]);
            response["GAS_LIMIT_SCHEDULE"] = schedule;
            response
        };

        let response = serving(serde_json::json!([
            {"EPOCH": "353024", "GAS_LIMIT": "200000000"},
            {"EPOCH": "400000", "GAS_LIMIT": "300000000"},
        ]));
        let config = config_from_spec_response(&response).expect("builds");
        let schedule = &config.gas_limit_schedule;
        assert_eq!(schedule.entries().len(), 2);
        assert_eq!(schedule.gas_limit_at(353_023), None);
        assert_eq!(schedule.gas_limit_at(353_024), Some(200_000_000));
        assert_eq!(schedule.gas_limit_at(400_000), Some(300_000_000));

        let config = config_from_spec_response(&complete_spec(&[])).expect("builds");
        assert!(config.gas_limit_schedule.is_empty());
        let response = serving(serde_json::json!([]));
        let config = config_from_spec_response(&response).expect("builds");
        assert!(config.gas_limit_schedule.is_empty());
        // Go's encoder writes a nil slice as `null`.
        let response = serving(serde_json::Value::Null);
        let config = config_from_spec_response(&response).expect("builds");
        assert!(config.gas_limit_schedule.is_empty());
    }

    /// A schedule the client cannot use is ignored, not an error: it only
    /// names a default gas limit, so it must not cost the client the node.
    /// That covers one that does not decode and one that breaks the rules a
    /// beacon node holds its own to (gloas at epoch 100 here).
    #[test]
    fn an_unusable_gas_limit_schedule_is_ignored() {
        let serving = |schedule: serde_json::Value| {
            let mut response = complete_spec(&[]);
            response["GLOAS_FORK_EPOCH"] = serde_json::json!("100");
            response["GLOAS_FORK_VERSION"] = serde_json::json!("0x07000000");
            response["GAS_LIMIT_SCHEDULE"] = schedule;
            response
        };
        let unusable = [
            serde_json::json!("200000000"),
            serde_json::json!([{"EPOCH": "100", "LIMIT": "200000000"}]),
            serde_json::json!([
                {"EPOCH": "100", "GAS_LIMIT": "100000000"},
                {"EPOCH": "100", "GAS_LIMIT": "200000000"},
            ]),
            serde_json::json!([{"EPOCH": "99", "GAS_LIMIT": "200000000"}]),
            serde_json::json!([{"EPOCH": "100", "GAS_LIMIT": "0"}]),
        ];
        for schedule in unusable {
            let config = config_from_spec_response(&serving(schedule.clone()))
                .unwrap_or_else(|err| panic!("{schedule}: {err:?}"));
            assert!(config.gas_limit_schedule.is_empty(), "{schedule}");
        }

        let usable = serving(serde_json::json!([{"EPOCH": "100", "GAS_LIMIT": "200000000"}]));
        let config = config_from_spec_response(&usable).expect("builds");
        assert_eq!(
            config.gas_limit_schedule.gas_limit_at(100),
            Some(200_000_000)
        );
    }

    #[test]
    fn a_sync_duty_parses_its_quoted_indices() {
        let duty: SyncDutyDto = serde_json::from_value(serde_json::json!({
            "pubkey": "0xaa",
            "validator_index": "7",
            "validator_sync_committee_indices": ["3", "130"],
        }))
        .expect("parses");
        assert_eq!(duty.validator_index, 7);
        assert_eq!(duty.validator_sync_committee_indices, vec![3, 130]);
    }

    #[test]
    fn an_unquoted_sync_index_is_rejected() {
        let result = serde_json::from_value::<SyncDutyDto>(serde_json::json!({
            "pubkey": "0xaa",
            "validator_index": "7",
            "validator_sync_committee_indices": [3],
        }));
        assert!(result.is_err());
    }

    #[test]
    fn a_sync_subscription_quotes_every_integer() {
        let dto = SyncCommitteeSubscriptionDto {
            validator_index: 7,
            sync_committee_indices: vec![3, 130],
            until_epoch: 256,
        };
        assert_eq!(
            serde_json::to_value(&dto).expect("serialises"),
            serde_json::json!({
                "validator_index": "7",
                "sync_committee_indices": ["3", "130"],
                "until_epoch": "256",
            })
        );
    }

    /// A gloas aggregate parses straight into the gloas container, bitfields
    /// included, and serialises back to the JSON the electra DTO produces for
    /// the same vote, which is what the endpoint takes.
    #[test]
    fn a_gloas_aggregate_round_trips_through_its_json() {
        use ethlambda_types::beacon::containers::gloas;

        let electra_attestation = Attestation {
            aggregation_bits: AggregationBits::from_ssz_bytes(&[0x3f]).expect("bits"),
            data: AttestationData {
                slot: 5,
                index: 1,
                beacon_block_root: Root::repeat_byte(3),
                source: Checkpoint {
                    epoch: 0,
                    root: Root::ZERO,
                },
                target: Checkpoint {
                    epoch: 0,
                    root: Root::repeat_byte(4),
                },
            },
            signature: BlsSignature([9; 96]),
            committee_bits: CommitteeBits::from_ssz_bytes(&[0x01, 0, 0, 0, 0, 0, 0, 0])
                .expect("bits"),
        };
        let json = serde_json::to_value(AttestationOutDto::from(&electra_attestation))
            .expect("serialises");

        let parsed: gloas::Attestation = serde_json::from_value(json.clone()).expect("parses");
        assert_eq!(parsed, gloas::Attestation::from(&electra_attestation));
        assert_eq!(parsed.data.index, 1, "the payload signal survives parsing");
        assert_eq!(serde_json::to_value(&parsed).expect("serialises"), json);
    }
}
