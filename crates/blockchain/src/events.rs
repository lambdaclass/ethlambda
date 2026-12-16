//! Chain-event pub-sub bus.
//!
//! The [`crate::BlockChainServer`] actor is the **main publisher**: it emits a
//! [`ChainEvent`] whenever consensus state changes (block import, head move,
//! justification, finalization, an envelope imported). Consumers subscribe
//! read-only receivers and never write back into the actor, keeping the write
//! flow one-directional.
//!
//! Two other places publish the topics that name an object *accepted*, not
//! one that changed consensus state, since those objects never reach the
//! actor. The Beacon API handlers publish what a validator client or builder
//! submits (they hold the [`EventBus`] directly), and `ethlambda-p2p`
//! publishes gloas bids, proposer preferences, payload attestation messages
//! and accepted envelopes off gossip, through the [`GossipEventSink`] that
//! [`EventBus`] implements: p2p does not depend on this crate, so the sink
//! trait lives in `ethlambda-network-api`.
//!
//! The bus is intentionally best-effort: emission never blocks the actor, and
//! a slow subscriber loses events (the bounded broadcast channel overwrites
//! its backlog) rather than back-pressuring consensus.
//!
//! One bus carries both chains' events, but a node runs one chain and so only
//! ever emits one family: lean's variants (bare integers, `slot` standing in
//! for `epoch`) behind `/lean/v0/events`, and the Beacon API's (quoted
//! integers, the eventstream's own field names) behind `/eth/v1/events`. Each
//! surface accepts its own set of [`Topic`] names ([`Topic::LEAN`],
//! [`Topic::BEACON`]).

use ethlambda_engine::building::{PayloadAttributesV3, PayloadAttributesV4};
use ethlambda_network_api::{BlockAnnouncement, GossipEvent, GossipEventSink};
use ethlambda_state_transition::beacon::helpers::accessors::get_block_root_at_slot;
use ethlambda_storage::{Chain, Store};
use ethlambda_types::ShortRoot;
use ethlambda_types::attestation::{AttestationData, SignedAttestation};
use ethlambda_types::beacon::containers::{
    BeaconState, DataColumnSidecar, PayloadAttestationMessage, SignedAggregateAndProof,
    SignedBeaconBlock, SignedExecutionPayloadBid, SignedProposerPreferences,
    capella::{self, Withdrawal},
    electra, gloas, phase0, pq, shared,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::fork_choice::{PayloadStatus, PayloadStatusEnum};
use ethlambda_types::beacon::operation::BeaconOperation;
use ethlambda_types::beacon::primitives::ExecutionAddress;
use ethlambda_types::beacon::serde_helpers::quoted_or_bare;
use ethlambda_types::beacon::signing::{compute_epoch_at_slot, compute_start_slot_at_epoch};
use ethlambda_types::checkpoint::Checkpoint;
use ethlambda_types::primitives::H256;
use serde::Serialize;
use std::str::FromStr;
use tokio::sync::broadcast;
use tracing::warn;

/// Wire-visible topic names for chain events.
///
/// These are the names consumers address events by (the SSE `event:` line and
/// `?topics=` filtering), kept separate from [`ChainEvent`] so the payload
/// stays flat with the topic travelling out-of-band.
///
/// One enum for both surfaces, so a name means the same thing on each: every
/// Beacon API eventstream topic, plus the two ethlambda extensions lean serves
/// (`justified_checkpoint`, `aggregate`). [`FromStr`] parses all of them; which
/// ones a surface *accepts* is [`Topic::LEAN`] or [`Topic::BEACON`]. Some beacon
/// names are accepted and never emitted: the node has no producer for them
/// (no light-client server, for one), and the specification lists them all as
/// valid subscriptions. `docs/rpc.md` has the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Topic {
    Head,
    Block,
    /// ethlambda extension, lean only: the justified checkpoint advanced.
    JustifiedCheckpoint,
    FinalizedCheckpoint,
    /// A block that passed gossip validation, before import.
    BlockGossip,
    /// Lean: a single validator vote seen on gossip. Beacon: an accepted
    /// aggregate's `Attestation`, since after electra the subnet topics carry
    /// `SingleAttestation` and aggregates are the only `Attestation` left.
    Attestation,
    /// ethlambda extension, lean only: a committee-signature aggregate
    /// (produced locally or seen on gossip).
    Aggregate,
    /// The new head does not descend from the previous one. On both surfaces.
    ChainReorg,
    DataColumnSidecar,
    /// The next slot's payload attributes, for external block builders.
    PayloadAttributes,
    /// Beacon: a subnet attestation that passed the
    /// `beacon_attestation_{subnet_id}` rules.
    SingleAttestation,
    // The rest are accepted on the beacon surface; `docs/rpc.md` lists which are emitted.
    VoluntaryExit,
    BlsToExecutionChange,
    ProposerSlashing,
    AttesterSlashing,
    ContributionAndProof,
    LightClientFinalityUpdate,
    LightClientOptimisticUpdate,
    /// Removed from the specification's `master` by beacon-APIs#577 but still
    /// in its last release, so a client built against that release may ask.
    BlobSidecar,
    HeadV2,
    ExecutionPayload,
    ExecutionPayloadGossip,
    ExecutionPayloadAvailable,
    ExecutionPayloadBid,
    PayloadAttestationMessage,
    /// Beacon only, and one of the few on this side of the line that is
    /// emitted: once per run of the Fast Confirmation Rule.
    FastConfirmation,
    ProposerPreferences,
}

impl Topic {
    /// Every topic, in declaration order. [`FromStr`] searches this, which is
    /// what makes it the exact inverse of [`Topic::as_str`].
    pub const ALL: &[Topic] = &[
        Topic::Head,
        Topic::Block,
        Topic::JustifiedCheckpoint,
        Topic::FinalizedCheckpoint,
        Topic::BlockGossip,
        Topic::Attestation,
        Topic::Aggregate,
        Topic::ChainReorg,
        Topic::DataColumnSidecar,
        Topic::SingleAttestation,
        Topic::VoluntaryExit,
        Topic::BlsToExecutionChange,
        Topic::ProposerSlashing,
        Topic::AttesterSlashing,
        Topic::ContributionAndProof,
        Topic::LightClientFinalityUpdate,
        Topic::LightClientOptimisticUpdate,
        Topic::PayloadAttributes,
        Topic::BlobSidecar,
        Topic::HeadV2,
        Topic::ExecutionPayload,
        Topic::ExecutionPayloadGossip,
        Topic::ExecutionPayloadAvailable,
        Topic::ExecutionPayloadBid,
        Topic::PayloadAttestationMessage,
        Topic::FastConfirmation,
        Topic::ProposerPreferences,
    ];

    /// The names `/lean/v0/events` accepts.
    pub const LEAN: &[Topic] = &[
        Topic::Head,
        Topic::Block,
        Topic::JustifiedCheckpoint,
        Topic::FinalizedCheckpoint,
        Topic::BlockGossip,
        Topic::Attestation,
        Topic::Aggregate,
        Topic::ChainReorg,
    ];

    /// The names `/eth/v1/events` accepts: every topic in the Beacon API's
    /// eventstream specification, plus [`Topic::BlobSidecar`].
    pub const BEACON: &[Topic] = &[
        Topic::Head,
        Topic::Block,
        Topic::FinalizedCheckpoint,
        Topic::BlockGossip,
        Topic::Attestation,
        Topic::ChainReorg,
        Topic::DataColumnSidecar,
        Topic::SingleAttestation,
        Topic::VoluntaryExit,
        Topic::BlsToExecutionChange,
        Topic::ProposerSlashing,
        Topic::AttesterSlashing,
        Topic::ContributionAndProof,
        Topic::LightClientFinalityUpdate,
        Topic::LightClientOptimisticUpdate,
        Topic::PayloadAttributes,
        Topic::BlobSidecar,
        Topic::HeadV2,
        Topic::ExecutionPayload,
        Topic::ExecutionPayloadGossip,
        Topic::ExecutionPayloadAvailable,
        Topic::ExecutionPayloadBid,
        Topic::PayloadAttestationMessage,
        Topic::FastConfirmation,
        Topic::ProposerPreferences,
    ];

    /// Parse `name` as one of `accepted` (a surface's set, [`Topic::LEAN`] or
    /// [`Topic::BEACON`]).
    ///
    /// A name outside the set is the same [`UnknownTopic`] as one matching no
    /// topic at all: to a surface, a topic it does not serve is not a topic.
    pub fn parse_accepted(name: &str, accepted: &[Topic]) -> Result<Topic, UnknownTopic> {
        name.parse::<Topic>()
            .ok()
            .filter(|topic| accepted.contains(topic))
            .ok_or_else(|| UnknownTopic(name.to_string()))
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Topic::Head => "head",
            Topic::Block => "block",
            Topic::JustifiedCheckpoint => "justified_checkpoint",
            Topic::FinalizedCheckpoint => "finalized_checkpoint",
            Topic::BlockGossip => "block_gossip",
            Topic::Attestation => "attestation",
            Topic::Aggregate => "aggregate",
            Topic::ChainReorg => "chain_reorg",
            Topic::DataColumnSidecar => "data_column_sidecar",
            Topic::SingleAttestation => "single_attestation",
            Topic::VoluntaryExit => "voluntary_exit",
            Topic::BlsToExecutionChange => "bls_to_execution_change",
            Topic::ProposerSlashing => "proposer_slashing",
            Topic::AttesterSlashing => "attester_slashing",
            Topic::ContributionAndProof => "contribution_and_proof",
            Topic::LightClientFinalityUpdate => "light_client_finality_update",
            Topic::LightClientOptimisticUpdate => "light_client_optimistic_update",
            Topic::PayloadAttributes => "payload_attributes",
            Topic::BlobSidecar => "blob_sidecar",
            Topic::HeadV2 => "head_v2",
            Topic::ExecutionPayload => "execution_payload",
            Topic::ExecutionPayloadGossip => "execution_payload_gossip",
            Topic::ExecutionPayloadAvailable => "execution_payload_available",
            Topic::ExecutionPayloadBid => "execution_payload_bid",
            Topic::PayloadAttestationMessage => "payload_attestation_message",
            Topic::FastConfirmation => "fast_confirmation",
            Topic::ProposerPreferences => "proposer_preferences",
        }
    }
}

/// Error returned by [`Topic::from_str`] for a name matching no topic, and by
/// [`Topic::parse_accepted`] for one outside the accepted set.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown topic: '{0}'")]
pub struct UnknownTopic(String);

impl UnknownTopic {
    /// The name that was refused, for a surface that words its own error.
    pub fn name(&self) -> &str {
        &self.0
    }
}

impl FromStr for Topic {
    type Err = UnknownTopic;

    /// Exact inverse of [`Topic::as_str`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Topic::ALL
            .iter()
            .copied()
            .find(|topic| topic.as_str() == s)
            .ok_or_else(|| UnknownTopic(s.to_string()))
    }
}

/// A consensus event published by the blockchain actor.
///
/// The lean variants mirror the Beacon API eventstream payloads loosely, as
/// the lean surface always has: `block` is the block root, `state` the state
/// root, and `slot` stands in for the beacon `epoch`, all integers bare.
/// [`ChainEvent::JustifiedCheckpoint`] has no beacon analog; it mirrors
/// [`ChainEvent::FinalizedCheckpoint`]'s shape as an ethlambda extension.
///
/// The `Beacon*` variants and [`ChainEvent::DataColumnSidecar`] are the Beacon
/// API's own payloads, field for field, with every integer a quoted decimal. Each wraps a struct, so the
/// shape a variant serializes to is stated once, on that struct.
///
/// `#[serde(untagged)]` serializes only the active variant's fields, so the SSE
/// `data:` body stays flat (`0x`-hex roots) while the topic name travels
/// out-of-band on the `event:` line via [`ChainEvent::topic`]. Only
/// `Serialize` is derived, never `Deserialize`: an untagged shape would
/// deserialize ambiguously since the `{slot, block, state}` variants are
/// structurally identical, but serialization always knows its variant.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum ChainEvent {
    /// Fork choice selected a new head.
    Head { slot: u64, block: H256, state: H256 },
    /// A block was imported into the store.
    Block { slot: u64, block: H256 },
    /// The justified checkpoint advanced.
    JustifiedCheckpoint { slot: u64, block: H256, state: H256 },
    /// The finalized checkpoint advanced.
    FinalizedCheckpoint { slot: u64, block: H256, state: H256 },
    /// A block seen on gossip, before import. Analog of beacon `block_gossip`;
    /// `block` is imported later once its parent chain is available.
    BlockGossip { slot: u64, block: H256 },
    /// A single validator vote seen on gossip. Carries the vote's
    /// [`AttestationData`] and the attester's validator id; the ~3 KB XMSS
    /// signature is deliberately omitted (too heavy for a high-rate stream).
    Attestation {
        validator_id: u64,
        data: AttestationData,
    },
    /// A committee-signature aggregate: its [`AttestationData`] and the
    /// participating validator ids. The SNARK proof bytes are omitted.
    Aggregate {
        participants: Vec<u64>,
        data: AttestationData,
    },
    /// The new head does not descend from the previous one. Beacon
    /// `chain_reorg`'s fields less `epoch` and `execution_optimistic`: `slot`
    /// is the new head's, and `depth` is how many slots the previous head sat
    /// above the two heads' common ancestor.
    ChainReorg {
        slot: u64,
        depth: u64,
        old_head_block: H256,
        new_head_block: H256,
        old_head_state: H256,
        new_head_state: H256,
    },
    /// Beacon `head`.
    BeaconHead(BeaconHeadEvent),
    /// Beacon `block`: a block was imported.
    BeaconBlock(BeaconBlockEvent),
    /// Beacon `block_gossip`: a block passed gossip validation.
    BeaconBlockGossip(BeaconBlockGossipEvent),
    /// Beacon `finalized_checkpoint`.
    BeaconFinalizedCheckpoint(BeaconFinalizedCheckpointEvent),
    /// Beacon `chain_reorg`: the new head does not descend from the previous
    /// one.
    BeaconChainReorg(BeaconChainReorgEvent),
    /// Beacon `attestation`: an accepted aggregate's attestation. Boxed, since
    /// it is the one payload much larger than the rest and every slot of the
    /// broadcast ring is sized for the largest variant.
    BeaconAttestation(Box<BeaconAttestationEvent>),
    /// Beacon `data_column_sidecar`: a column this node custodies was stored.
    DataColumnSidecar(DataColumnSidecarEvent),
    /// Beacon `payload_attributes`: what a block at the next slot would ask
    /// the execution client to build. Boxed for the reason
    /// [`ChainEvent::BeaconAttestation`] is.
    BeaconPayloadAttributes(Box<PayloadAttributesEvent>),
    /// Beacon `fast_confirmation`: the Fast Confirmation Rule ran.
    BeaconFastConfirmation(BeaconFastConfirmationEvent),
    /// Beacon `head_v2`: `head` with the head's payload status, version-wrapped.
    BeaconHeadV2(Versioned<BeaconHeadV2Event>),
    /// Beacon `execution_payload`: an envelope was imported.
    ExecutionPayload(ExecutionPayloadEvent),
    /// Beacon `execution_payload_gossip`: an envelope passed gossip validation
    /// or was accepted through the API.
    ExecutionPayloadGossip(ExecutionPayloadGossipEvent),
    /// Beacon `execution_payload_available`: the payload and its blobs are
    /// verified available.
    ExecutionPayloadAvailable(ExecutionPayloadAvailableEvent),
    /// Beacon `execution_payload_bid`. Boxed with the other payloads that
    /// carry KZG commitments, for the reason [`ChainEvent::BeaconAttestation`]
    /// is.
    ExecutionPayloadBid(Box<Versioned<SignedExecutionPayloadBid>>),
    /// Beacon `payload_attestation_message`.
    PayloadAttestationMessage(Versioned<PayloadAttestationMessage>),
    /// Beacon `proposer_preferences`.
    ProposerPreferences(Box<Versioned<SignedProposerPreferences>>),
    /// Beacon `single_attestation`: a subnet attestation passed the
    /// `beacon_attestation_{subnet_id}` rules. Boxed for the reason
    /// [`ChainEvent::BeaconAttestation`] is. It is also the highest-rate
    /// topic, so the clone is only made while a client is subscribed, though
    /// to any topic: the bus does not track which ones (see
    /// [`EventBus::has_subscribers`]).
    SingleAttestation(Box<electra::SingleAttestation>),
    /// Beacon `single_attestation` at PQ, whose container carries a leanXMSS
    /// signature.
    PqSingleAttestation(Box<pq::SingleAttestation>),
    /// Beacon `voluntary_exit`: an exit passed the `voluntary_exit` rules,
    /// from gossip or `POST /eth/v1/beacon/pool/voluntary_exits`. The four
    /// operation events are boxed for the reason
    /// [`ChainEvent::BeaconAttestation`] is.
    VoluntaryExit(Box<shared::SignedVoluntaryExit>),
    /// Beacon `proposer_slashing`.
    ProposerSlashing(Box<shared::ProposerSlashing>),
    /// Beacon `attester_slashing`. Electra's container: its JSON is gloas's
    /// too, field for field.
    AttesterSlashing(Box<electra::AttesterSlashing>),
    /// Beacon `bls_to_execution_change`.
    BlsToExecutionChange(Box<capella::SignedBLSToExecutionChange>),
    /// Beacon `proposer_slashing` at PQ.
    PqProposerSlashing(Box<pq::ProposerSlashing>),
    /// Beacon `attester_slashing` at PQ, one signature per attester.
    PqAttesterSlashing(Box<pq::AttesterSlashing>),
}

impl ChainEvent {
    pub fn topic(&self) -> Topic {
        match self {
            ChainEvent::Head { .. } | ChainEvent::BeaconHead(_) => Topic::Head,
            ChainEvent::Block { .. } | ChainEvent::BeaconBlock(_) => Topic::Block,
            ChainEvent::JustifiedCheckpoint { .. } => Topic::JustifiedCheckpoint,
            ChainEvent::FinalizedCheckpoint { .. } | ChainEvent::BeaconFinalizedCheckpoint(_) => {
                Topic::FinalizedCheckpoint
            }
            ChainEvent::BlockGossip { .. } | ChainEvent::BeaconBlockGossip(_) => Topic::BlockGossip,
            ChainEvent::Attestation { .. } | ChainEvent::BeaconAttestation(_) => Topic::Attestation,
            ChainEvent::Aggregate { .. } => Topic::Aggregate,
            ChainEvent::ChainReorg { .. } | ChainEvent::BeaconChainReorg(_) => Topic::ChainReorg,
            ChainEvent::DataColumnSidecar(_) => Topic::DataColumnSidecar,
            ChainEvent::BeaconPayloadAttributes(_) => Topic::PayloadAttributes,
            ChainEvent::BeaconFastConfirmation(_) => Topic::FastConfirmation,
            ChainEvent::BeaconHeadV2(_) => Topic::HeadV2,
            ChainEvent::ExecutionPayload(_) => Topic::ExecutionPayload,
            ChainEvent::ExecutionPayloadGossip(_) => Topic::ExecutionPayloadGossip,
            ChainEvent::ExecutionPayloadAvailable(_) => Topic::ExecutionPayloadAvailable,
            ChainEvent::ExecutionPayloadBid(_) => Topic::ExecutionPayloadBid,
            ChainEvent::PayloadAttestationMessage(_) => Topic::PayloadAttestationMessage,
            ChainEvent::ProposerPreferences(_) => Topic::ProposerPreferences,
            ChainEvent::SingleAttestation(_) | ChainEvent::PqSingleAttestation(_) => {
                Topic::SingleAttestation
            }
            ChainEvent::VoluntaryExit(_) => Topic::VoluntaryExit,
            ChainEvent::ProposerSlashing(_) | ChainEvent::PqProposerSlashing(_) => {
                Topic::ProposerSlashing
            }
            ChainEvent::AttesterSlashing(_) | ChainEvent::PqAttesterSlashing(_) => {
                Topic::AttesterSlashing
            }
            ChainEvent::BlsToExecutionChange(_) => Topic::BlsToExecutionChange,
        }
    }
}

/// A payload in the `{"version", "data"}` wrapper the Beacon API gives the
/// event topics whose shape depends on the fork.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Versioned<T> {
    /// The lowercase fork name, [`ForkName::as_str`].
    pub version: &'static str,
    pub data: T,
}

impl<T> Versioned<T> {
    /// `data` tagged with `fork`.
    pub fn new(fork: ForkName, data: T) -> Self {
        Self {
            version: fork.as_str(),
            data,
        }
    }

    /// `data` tagged gloas, for the containers that exist from that fork on.
    pub fn gloas(data: T) -> Self {
        Self::new(ForkName::Gloas, data)
    }

    /// `data` tagged pq when it is PQ's container, gloas otherwise.
    fn signed_message(is_pq: bool, data: T) -> Self {
        Self::new(if is_pq { ForkName::Pq } else { ForkName::Gloas }, data)
    }
}

/// The Beacon API `head` payload (deprecated by the specification in favour of
/// [`BeaconHeadV2Event`], and still emitted).
///
/// The two dependent roots are `get_block_root_at_slot(state,
/// compute_start_slot_at_epoch(epoch) - 1)` (current) and the same one epoch
/// earlier (previous), `epoch` being the head's own; a validator client
/// refetches its duties when one changes. Both fall back to the genesis block
/// root on underflow, as the specification's `head_v2` wording states for the
/// same computation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BeaconHeadEvent {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub slot: u64,
    pub block: H256,
    pub state: H256,
    /// Whether the head's epoch is later than the previous head's.
    pub epoch_transition: bool,
    pub previous_duty_dependent_root: H256,
    pub current_duty_dependent_root: H256,
    pub execution_optimistic: bool,
}

/// The Beacon API `head_v2` payload, inside [`Versioned`] by the head
/// state's fork.
///
/// `head`'s two dependent roots under the specification's new names:
/// `current_epoch_dependent_root` is the root at
/// `compute_start_slot_at_epoch(epoch - 1) - 1` and `next_epoch_dependent_root`
/// the root at `compute_start_slot_at_epoch(epoch) - 1`, `epoch` being the
/// head's own, so they are `head`'s previous and current duty dependent roots
/// respectively. Both are the genesis block root on underflow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BeaconHeadV2Event {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub slot: u64,
    pub block: H256,
    pub state: H256,
    /// `"full"` or `"empty"`; always `"full"` before gloas.
    pub payload_status: &'static str,
    /// Whether the head's epoch is later than the previous head's. False on
    /// the second event a block gets when its payload arrives.
    pub epoch_transition: bool,
    pub current_epoch_dependent_root: H256,
    pub next_epoch_dependent_root: H256,
    pub execution_optimistic: bool,
}

/// The Beacon API `block` payload.
///
/// From gloas on it also names the block's bid's builder and payload hash;
/// both are left out of an earlier block's JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BeaconBlockEvent {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub slot: u64,
    pub block: H256,
    pub execution_optimistic: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_quoted_option"
    )]
    pub builder_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<H256>,
}

/// `value` as a quoted decimal, for the field that [`skip_serializing_if`]
/// has already kept `None` out of.
///
/// [`skip_serializing_if`]: https://serde.rs/field-attrs.html#skip_serializing_if
fn serialize_quoted_option<S: serde::Serializer>(
    value: &Option<u64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => quoted_or_bare::serialize(value, serializer),
        None => serializer.serialize_none(),
    }
}

/// The Beacon API `execution_payload` payload: an envelope was imported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExecutionPayloadEvent {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub slot: u64,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub builder_index: u64,
    pub block_hash: H256,
    pub block_root: H256,
    pub execution_optimistic: bool,
}

/// The Beacon API `execution_payload_gossip` payload: `execution_payload`'s
/// fields less `execution_optimistic`, since the envelope is not imported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExecutionPayloadGossipEvent {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub slot: u64,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub builder_index: u64,
    pub block_hash: H256,
    pub block_root: H256,
}

/// The Beacon API `execution_payload_available` payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExecutionPayloadAvailableEvent {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub slot: u64,
    pub block_root: H256,
}

/// The Beacon API `block_gossip` payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BeaconBlockGossipEvent {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub slot: u64,
    pub block: H256,
}

/// The Beacon API `finalized_checkpoint` payload. `state` is the finalized
/// block's post-state root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BeaconFinalizedCheckpointEvent {
    pub block: H256,
    pub state: H256,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub epoch: u64,
    pub execution_optimistic: bool,
}

/// The Beacon API `chain_reorg` payload.
///
/// `slot` and `epoch` are the new head's; `depth` is how many slots the
/// previous head sat above the two heads' common ancestor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BeaconChainReorgEvent {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub slot: u64,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub depth: u64,
    pub old_head_block: H256,
    pub new_head_block: H256,
    pub old_head_state: H256,
    pub new_head_state: H256,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub epoch: u64,
    pub execution_optimistic: bool,
}

/// The Beacon API `attestation` payload: the `Attestation` an accepted
/// `SignedAggregateAndProof` carries, in its own fork's shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum BeaconAttestationEvent {
    Phase0(phase0::Attestation),
    Electra(electra::Attestation),
    Gloas(gloas::Attestation),
}

impl From<&SignedAggregateAndProof> for BeaconAttestationEvent {
    fn from(aggregate: &SignedAggregateAndProof) -> Self {
        match aggregate {
            SignedAggregateAndProof::Phase0(signed) => {
                Self::Phase0(signed.message.aggregate.clone())
            }
            SignedAggregateAndProof::Electra(signed) => {
                Self::Electra(signed.message.aggregate.clone())
            }
            SignedAggregateAndProof::Gloas(signed) => Self::Gloas(signed.message.aggregate.clone()),
        }
    }
}

/// The Beacon API `fast_confirmation` payload.
///
/// Emitted every time the rule runs, whether or not the confirmed block
/// changed: `block` and `slot` are the most recent confirmed block's, and
/// `current_slot` is the wall-clock slot of the run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BeaconFastConfirmationEvent {
    pub block: H256,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub slot: u64,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub current_slot: u64,
}

/// The Beacon API `data_column_sidecar` payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DataColumnSidecarEvent {
    pub block_root: H256,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub index: u64,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub slot: u64,
}

/// The Beacon API `payload_attributes` payload: `version` is the fork at
/// `proposal_slot`, which selects the shape of `data`.
pub type PayloadAttributesEvent = Versioned<PayloadAttributesEventData>;

/// `payload_attributes`'s `data`, by the `PayloadAttributesV<N>` it carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum PayloadAttributesEventData {
    /// Deneb through fulu.
    V3(PayloadAttributesEventV3),
    /// Gloas, which drops `parent_block_number` and adds the forkchoice
    /// state's safe and finalized hashes.
    V4(PayloadAttributesEventV4),
}

/// `payload_attributes`'s `data` before gloas.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PayloadAttributesEventV3 {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub proposer_index: u64,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub proposal_slot: u64,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub parent_block_number: u64,
    pub parent_block_root: H256,
    pub parent_block_hash: H256,
    pub payload_attributes: BeaconPayloadAttributesV3,
}

/// `payload_attributes`'s `data` from gloas.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PayloadAttributesEventV4 {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub proposer_index: u64,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub proposal_slot: u64,
    pub parent_block_root: H256,
    pub parent_block_hash: H256,
    pub safe_block_hash: H256,
    pub finalized_block_hash: H256,
    pub payload_attributes: BeaconPayloadAttributesV4,
}

/// `PayloadAttributesV3` in the Beacon API's encoding: the execution API's
/// fields in `snake_case`, integers as quoted decimals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BeaconPayloadAttributesV3 {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub timestamp: u64,
    pub prev_randao: H256,
    pub suggested_fee_recipient: ExecutionAddress,
    pub withdrawals: Vec<Withdrawal>,
    pub parent_beacon_block_root: H256,
}

impl From<&PayloadAttributesV3> for BeaconPayloadAttributesV3 {
    fn from(attributes: &PayloadAttributesV3) -> Self {
        Self {
            timestamp: attributes.timestamp,
            prev_randao: attributes.prev_randao,
            suggested_fee_recipient: attributes.suggested_fee_recipient,
            withdrawals: attributes.withdrawals.clone(),
            parent_beacon_block_root: attributes.parent_beacon_block_root,
        }
    }
}

/// `PayloadAttributesV4` in the Beacon API's encoding: V3's fields, then the
/// slot and the target gas limit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BeaconPayloadAttributesV4 {
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub timestamp: u64,
    pub prev_randao: H256,
    pub suggested_fee_recipient: ExecutionAddress,
    pub withdrawals: Vec<Withdrawal>,
    pub parent_beacon_block_root: H256,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub slot_number: u64,
    #[serde(serialize_with = "quoted_or_bare::serialize")]
    pub target_gas_limit: u64,
}

impl From<&PayloadAttributesV4> for BeaconPayloadAttributesV4 {
    fn from(attributes: &PayloadAttributesV4) -> Self {
        let BeaconPayloadAttributesV3 {
            timestamp,
            prev_randao,
            suggested_fee_recipient,
            withdrawals,
            parent_beacon_block_root,
        } = (&attributes.v3).into();
        Self {
            timestamp,
            prev_randao,
            suggested_fee_recipient,
            withdrawals,
            parent_beacon_block_root,
            slot_number: attributes.slot_number,
            target_gas_limit: attributes.target_gas_limit,
        }
    }
}

/// Capacity of the chain-event broadcast channel.
///
/// Chosen so a briefly-stalled subscriber is skipped past (lagged) rather than
/// back-pressuring the actor. Lagged subscribers re-sync via the blocks
/// endpoints.
///
/// All topics share this one ring buffer, so the high-rate `attestation` and
/// `aggregate` events (roughly one per validator per slot) dominate its
/// occupancy: the window a slow subscriber can tolerate is
/// `capacity / total_event_rate`, not per-topic. Sized for a few minutes of
/// history at devnet validator counts; a per-topic split behind the
/// [`EventBus`] facade is the escape hatch if the shared window bites.
const CHAIN_EVENT_CHANNEL_CAPACITY: usize = 8192;

/// Cloneable handle to the chain-event broadcast channel.
///
/// What `main` builds and hands out: the HTTP server subscribes through a
/// clone, and [`crate::BlockChainServer`] publishes through the one it wraps
/// in its [`ChainEvents`] (never `Option`, never threaded into `store.rs`).
/// Call sites that must stay eventless (spec tests, `test_driver.rs`) simply
/// never construct a live bus.
#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<ChainEvent>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity);
        Self { tx }
    }

    /// Publish an event to all current subscribers.
    ///
    /// Never blocks, never fails: without subscribers this is a no-op, and a
    /// send error (every subscriber dropped since the guard) is ignored.
    pub fn emit(&self, event: ChainEvent) {
        if self.tx.receiver_count() == 0 {
            return;
        }
        let _ = self.tx.send(event);
    }

    /// Subscribe a new receiver observing every event emitted from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<ChainEvent> {
        self.tx.subscribe()
    }

    /// Whether any receiver is attached, the same test [`EventBus::emit`]
    /// runs.
    ///
    /// For emission sites whose payload costs something to build (a state
    /// read, a clone of an aggregate): asking first lets a node with no
    /// subscriber skip that work, where `emit` alone would build the payload
    /// only to drop it. Any subscriber counts, whatever topics it filters on,
    /// since filtering happens after the event is received.
    pub fn has_subscribers(&self) -> bool {
        self.tx.receiver_count() > 0
    }
}

impl GossipEventSink for EventBus {
    fn has_subscribers(&self) -> bool {
        EventBus::has_subscribers(self)
    }

    fn emit(&self, event: GossipEvent) {
        let event = match event {
            GossipEvent::ExecutionPayloadGossip {
                slot,
                builder_index,
                block_hash,
                block_root,
            } => ChainEvent::ExecutionPayloadGossip(ExecutionPayloadGossipEvent {
                slot,
                builder_index,
                block_hash,
                block_root,
            }),
            GossipEvent::ExecutionPayloadBid(bid) => ChainEvent::ExecutionPayloadBid(Box::new(
                Versioned::signed_message(bid.is_pq(), *bid),
            )),
            GossipEvent::PayloadAttestationMessage(message) => {
                ChainEvent::PayloadAttestationMessage(Versioned::signed_message(
                    message.is_pq(),
                    message,
                ))
            }
            GossipEvent::ProposerPreferences(preferences) => ChainEvent::ProposerPreferences(
                Box::new(Versioned::signed_message(preferences.is_pq(), *preferences)),
            ),
            GossipEvent::SingleAttestation(attestation) => {
                ChainEvent::SingleAttestation(attestation)
            }
            GossipEvent::PqSingleAttestation(attestation) => {
                ChainEvent::PqSingleAttestation(attestation)
            }
            GossipEvent::Operation(operation) => match *operation {
                BeaconOperation::VoluntaryExit(exit) => ChainEvent::VoluntaryExit(Box::new(exit)),
                BeaconOperation::ProposerSlashing(slashing) => {
                    ChainEvent::ProposerSlashing(Box::new(slashing))
                }
                BeaconOperation::AttesterSlashing(slashing) => {
                    ChainEvent::AttesterSlashing(Box::new(slashing))
                }
                BeaconOperation::BlsToExecutionChange(change) => {
                    ChainEvent::BlsToExecutionChange(Box::new(change))
                }
                BeaconOperation::PqProposerSlashing(slashing) => {
                    ChainEvent::PqProposerSlashing(slashing)
                }
                BeaconOperation::PqAttesterSlashing(slashing) => {
                    ChainEvent::PqAttesterSlashing(slashing)
                }
            },
        };
        EventBus::emit(self, event);
    }
}

impl Default for EventBus {
    /// A live bus with the default channel capacity
    /// ([`CHAIN_EVENT_CHANNEL_CAPACITY`]).
    fn default() -> Self {
        Self::new(CHAIN_EVENT_CHANNEL_CAPACITY)
    }
}

/// The chain actor's side of the event bus: the [`EventBus`] it publishes on,
/// and everything that decides what goes out on it.
///
/// One field on [`crate::BlockChainServer`], so the rules for publishing live
/// together rather than beside the actor's other state: the subscriber guard,
/// which chain's payload shape an event takes, and the [`EventView`] the head
/// and checkpoint events diff against. The actor only says what happened;
/// it never builds a [`ChainEvent`] itself.
///
/// The [`EventBus`] inside stays the cloneable handle the HTTP server
/// subscribes through; this wrapper is the actor's alone, so nothing outside
/// it can move the view or publish.
pub(crate) struct ChainEvents {
    bus: EventBus,
    view: EventView,
}

impl ChainEvents {
    /// Wrap `bus`, with the view starting at `store`'s current head and
    /// checkpoints, so the first diff reports only what moves after the actor
    /// starts.
    pub(crate) fn new(bus: EventBus, store: &Store) -> Self {
        Self {
            bus,
            view: EventView::capture(store),
        }
    }

    #[cfg(test)]
    pub(crate) fn subscribe(&self) -> broadcast::Receiver<ChainEvent> {
        self.bus.subscribe()
    }

    /// Lean: `chain_reorg`, `head`, `justified_checkpoint` and
    /// `finalized_checkpoint`, in that order, for whatever moved since the
    /// last diff.
    ///
    /// Called after each store call that can move them (`store::on_tick`,
    /// `store::on_block`, and the proposer's pre-build catch-up), so a move
    /// surfaces right after the call that made it, and several moves inside
    /// one call coalesce into one event each. Only `head` is gated, against
    /// [`HEAD_EVENT_RECENCY_SLOTS`] of `wall_clock_slot`.
    pub(crate) fn publish_lean_changes(&mut self, store: &Store, wall_clock_slot: u64) {
        let Some(previous) = self.advance_view(store) else {
            return;
        };
        let current = &self.view;
        if current.head != previous.head {
            publish_lean_head_change(store, &self.bus, &previous, current.head, wall_clock_slot);
        }
        if current.justified != previous.justified {
            publish_lean_checkpoint(
                store,
                &self.bus,
                current.justified,
                LeanCheckpoint::Justified,
            );
        }
        if current.finalized != previous.finalized {
            publish_lean_checkpoint(
                store,
                &self.bus,
                current.finalized,
                LeanCheckpoint::Finalized,
            );
        }
    }

    /// Beacon: `chain_reorg`, `head`, `head_v2` and `finalized_checkpoint`, in
    /// that order, for whatever moved since the last diff, and `head_v2` alone
    /// again when the head's payload status went from empty to full.
    ///
    /// Called at the end of `recompute_beacon_head`, where every beacon head
    /// and finality move ends. Only `head` and both `head_v2` emissions are
    /// gated, against [`HEAD_EVENT_RECENCY_SLOTS`] of `wall_clock_slot`;
    /// beacon has no justified-checkpoint topic.
    pub(crate) fn publish_beacon_changes(&mut self, store: &Store, wall_clock_slot: u64) {
        let Some(previous) = self.advance_view(store) else {
            return;
        };
        if self.view.head != previous.head {
            publish_beacon_head_change(
                store,
                &self.bus,
                &previous,
                self.view.head,
                self.view.payload_status,
                wall_clock_slot,
            );
        } else if previous.payload_status == Some(PayloadStatus::Empty)
            && self.view.payload_status == Some(PayloadStatus::Full)
        {
            // The same head, now with its payload: `head_v2` says so again.
            // `None` is not an announced `empty`: only the view taken at
            // startup holds it, before any `head_v2` went out (see
            // `EventView::payload_status`).
            publish_beacon_payload_arrived(store, &self.bus, self.view.head, wall_clock_slot);
        }
        if self.view.finalized != previous.finalized {
            publish_beacon_finalized_checkpoint(store, &self.bus, self.view.finalized);
        }
    }

    /// Move the view to `store`'s current values, whether or not anything is
    /// emitted, and hand back the previous one when there is a subscriber to
    /// report the difference to.
    fn advance_view(&mut self, store: &Store) -> Option<EventView> {
        let previous = std::mem::replace(&mut self.view, EventView::capture(store));
        self.bus.has_subscribers().then_some(previous)
    }

    /// Beacon `fast_confirmation` for one run of the Fast Confirmation Rule.
    pub(crate) fn publish_fast_confirmation(&self, block: H256, slot: u64, current_slot: u64) {
        self.bus.emit(ChainEvent::BeaconFastConfirmation(
            BeaconFastConfirmationEvent {
                block,
                slot,
                current_slot,
            },
        ));
    }

    /// `block`: `block` was imported at `slot`, in the store's chain's shape.
    ///
    /// `bid` is a gloas block's bid's `(builder_index, block_hash)`, `None`
    /// for any other block.
    pub(crate) fn publish_block(
        &self,
        store: &Store,
        slot: u64,
        block: H256,
        bid: Option<(u64, H256)>,
    ) {
        let event = match store.chain() {
            Chain::Lean => ChainEvent::Block { slot, block },
            Chain::Beacon => ChainEvent::BeaconBlock(BeaconBlockEvent {
                slot,
                block,
                execution_optimistic: store.is_beacon_block_optimistic(block),
                builder_index: bid.map(|(builder_index, _)| builder_index),
                block_hash: bid.map(|(_, block_hash)| block_hash),
            }),
        };
        self.bus.emit(event);
    }

    /// Beacon `execution_payload` and `execution_payload_available` for an
    /// envelope the actor just imported on the execution client's `verdict`.
    ///
    /// Both here, in that order: the actor imports an envelope only once its
    /// payload verified and every sampled column of its blobs is stored (see
    /// `apply_or_hold_envelope`), which is what `execution_payload_available`
    /// reports, so the two moments are one.
    ///
    /// `execution_optimistic` is whether `verdict` falls short of `VALID`
    /// (`SYNCING` and `ACCEPTED` import too). Not the store's optimistic set,
    /// which holds pre-gloas blocks only: a gloas block carries no payload of
    /// its own to ask about, so its root never enters it.
    pub(crate) fn publish_envelope_imported(
        &self,
        slot: u64,
        builder_index: u64,
        block_hash: H256,
        block_root: H256,
        verdict: PayloadStatusEnum,
    ) {
        if !self.bus.has_subscribers() {
            return;
        }
        self.bus
            .emit(ChainEvent::ExecutionPayload(ExecutionPayloadEvent {
                slot,
                builder_index,
                block_hash,
                block_root,
                execution_optimistic: verdict != PayloadStatusEnum::Valid,
            }));
        self.bus.emit(ChainEvent::ExecutionPayloadAvailable(
            ExecutionPayloadAvailableEvent { slot, block_root },
        ));
    }

    /// `block_gossip` for an arriving block, if its sender asked for it.
    ///
    /// The sender decides: see [`BlockAnnouncement`]. Behind the subscriber
    /// check, since a beacon block root is a merkleization of the whole block,
    /// payload included, and the import computes it again anyway.
    pub(crate) fn publish_block_gossip(
        &self,
        store: &Store,
        block: &SignedBeaconBlock,
        announcement: BlockAnnouncement,
    ) {
        if announcement == BlockAnnouncement::Silent || !self.bus.has_subscribers() {
            return;
        }
        let slot = block.slot();
        let root = block.message_hash_tree_root();
        let event = match store.chain() {
            Chain::Lean => ChainEvent::BlockGossip { slot, block: root },
            Chain::Beacon => {
                ChainEvent::BeaconBlockGossip(BeaconBlockGossipEvent { slot, block: root })
            }
        };
        self.bus.emit(event);
    }

    /// Lean `attestation`: a single vote that passed validation and signature
    /// verification. The ~3 KB XMSS signature is not carried.
    pub(crate) fn publish_lean_attestation(&self, attestation: &SignedAttestation) {
        if !self.bus.has_subscribers() {
            return;
        }
        self.bus.emit(ChainEvent::Attestation {
            validator_id: attestation.validator_id,
            data: attestation.data.clone(),
        });
    }

    /// Lean `aggregate`: one produced here or accepted from gossip. The proof
    /// bytes are not carried.
    ///
    /// Owned inputs, since the gossip path has to take them out of an
    /// aggregate the store is about to consume.
    pub(crate) fn publish_lean_aggregate(&self, participants: Vec<u64>, data: AttestationData) {
        self.bus.emit(ChainEvent::Aggregate { participants, data });
    }

    /// Beacon `attestation` for an aggregate that passed the gossip
    /// conditions. Behind the subscriber check, since building the payload
    /// clones the attestation.
    pub(crate) fn publish_beacon_aggregate(&self, aggregate: &SignedAggregateAndProof) {
        if !self.bus.has_subscribers() {
            return;
        }
        let attestation = BeaconAttestationEvent::from(aggregate);
        self.bus
            .emit(ChainEvent::BeaconAttestation(Box::new(attestation)));
    }

    /// Whether anyone is listening: see [`EventBus::has_subscribers`].
    pub(crate) fn has_subscribers(&self) -> bool {
        self.bus.has_subscribers()
    }

    /// Beacon `payload_attributes`.
    pub(crate) fn publish_payload_attributes(&self, event: PayloadAttributesEvent) {
        self.bus
            .emit(ChainEvent::BeaconPayloadAttributes(Box::new(event)));
    }

    /// Beacon `data_column_sidecar`: `sidecar`, of the block under
    /// `block_root`, was stored.
    pub(crate) fn publish_data_column(&self, block_root: H256, sidecar: &DataColumnSidecar) {
        self.bus
            .emit(ChainEvent::DataColumnSidecar(DataColumnSidecarEvent {
                block_root,
                index: sidecar.index(),
                slot: sidecar.slot(),
            }));
    }
}

/// Suppresses `head` events whose slot has fallen too far behind the wall
/// clock: during startup catch-up or backfill, fork choice can walk through
/// many historical heads on its way to the tip, and none of those are
/// interesting to a live subscriber. Consumers that need to track sync
/// progress should watch `block` events instead, which are never gated on
/// recency. Mirrors Lighthouse's recency filter on its head SSE event
/// (`EARLY_ATTESTER_CACHE_HISTORIC_SLOTS`), but with a wider window since a
/// lagging head is far more common here during multi-slot catch-up ticks.
pub(crate) const HEAD_EVENT_RECENCY_SLOTS: u64 = 32;

/// The head and checkpoints the chain events last reported on, kept by
/// [`ChainEvents`] between diffs.
///
/// Why a persistent view rather than a snapshot taken before each store call
/// and diffed after it: a window can be missed and a view cannot. A beacon
/// head moves in `recompute_beacon_head`, after the import cascade and after
/// the tick's clock advance, so a window around either call misses it, and
/// the next window starts from the head it already moved to. Whatever moved
/// the head since the last diff, the next diff against a view sees it. Lean's
/// head moves only inside the store calls the actor diffs after, so a window
/// was enough there, but the view makes that a property nobody has to keep
/// true.
///
/// Roots only (checkpoints are roots with their slots). The previous head's
/// slot and state root are read back from the store when a diff has a
/// subscriber to report to, so a node nobody listens to pays three metadata
/// reads per diff and nothing more. Its block stays readable: neither chain
/// prunes `Table::BlockHeaders`, and an invalidated beacon branch loses only
/// its `LiveChain` rows.
struct EventView {
    head: H256,
    /// The head node's payload status as recorded for `head` (beacon only).
    ///
    /// `None` on lean, and on beacon only in the view taken when the actor
    /// starts, before fork choice first runs. `fork_choice::get_head`, the one
    /// runtime writer of the beacon head, records the status with its root
    /// before it moves the head row, so a view taken after any head move
    /// holds that head's status.
    payload_status: Option<PayloadStatus>,
    /// Lean only: beacon has no justified-checkpoint topic.
    justified: Checkpoint,
    finalized: Checkpoint,
}

impl EventView {
    fn capture(store: &Store) -> Self {
        Self {
            head: store.head().expect("head block exists"),
            payload_status: store.head_payload_status(),
            justified: store
                .latest_justified()
                .expect("latest justified checkpoint exists"),
            finalized: store
                .latest_finalized()
                .expect("latest finalized checkpoint exists"),
        }
    }
}

/// Lean `chain_reorg` (if the new head does not descend from the previous
/// one) and `head` (if the new head is within [`HEAD_EVENT_RECENCY_SLOTS`] of
/// the wall clock) for a head move from `previous.head` to `head`.
fn publish_lean_head_change(
    store: &Store,
    events: &EventBus,
    previous: &EventView,
    head: H256,
    wall_clock_slot: u64,
) {
    // Read the block once and reuse it for slot and state root so they stay
    // consistent. Through `block_slot_and_state_root`, the chain-generic
    // accessor the beacon diff reads too, rather than the lean-only
    // `Store::get_block_header`.
    let Some((slot, state_root)) = store.block_slot_and_state_root(&head) else {
        warn!(
            head_root = %ShortRoot(&head.0),
            "Head header missing while emitting head event; skipping"
        );
        return;
    };
    if let Some(reorg) = lean_reorg(store, previous, head, slot, state_root) {
        events.emit(reorg);
    }
    // Skip stale heads (catch-up/backfill): see HEAD_EVENT_RECENCY_SLOTS.
    if slot + HEAD_EVENT_RECENCY_SLOTS < wall_clock_slot {
        return;
    }
    events.emit(ChainEvent::Head {
        slot,
        block: head,
        state: state_root,
    });
}

/// The lean `chain_reorg` for a head move from `previous.head` to `head`, or
/// `None` when the new head descends from the previous one.
///
/// Not gated on recency, as beacon's is not. Missing the previous head's
/// block reports nothing rather than a guess: headers are never pruned, so
/// that is a store inconsistency, not a reorg.
fn lean_reorg(
    store: &Store,
    previous: &EventView,
    head: H256,
    new_slot: u64,
    new_state: H256,
) -> Option<ChainEvent> {
    let (old_slot, old_state) = store.block_slot_and_state_root(&previous.head)?;
    let floor = previous.finalized.slot;
    let ancestor_slot = match common_ancestor(store, previous.head, head, floor) {
        Some((root, _)) if root == previous.head => return None,
        Some((_, slot)) => slot,
        None => {
            warn!(
                old_head = %ShortRoot(&previous.head.0),
                new_head = %ShortRoot(&head.0),
                "No common ancestor above the finalized checkpoint; reporting reorg depth from it"
            );
            floor
        }
    };
    Some(ChainEvent::ChainReorg {
        slot: new_slot,
        depth: old_slot.saturating_sub(ancestor_slot),
        old_head_block: previous.head,
        new_head_block: head,
        old_head_state: old_state,
        new_head_state: new_state,
    })
}

/// The latest block both `a` and `b` are or descend from, as `(root, slot)`.
///
/// Walks parent links with one header read per step, always stepping the side
/// at the higher slot (`a` on a tie), so the two walks meet at the common
/// ancestor. For a head that simply moved forward that is the old head itself,
/// a step or two away. `None` when a walk would step below `floor_slot`
/// without the two meeting, or reaches a block the store lacks.
///
/// A header read is cheap on lean. Beacon finds its own ancestor through the
/// new head's post-state instead (see [`NewChain`]), since a beacon read
/// decodes the whole block.
fn common_ancestor(store: &Store, a: H256, b: H256, floor_slot: u64) -> Option<(H256, u64)> {
    let mut a = (a, store.block_entry(&a)?);
    let mut b = (b, store.block_entry(&b)?);
    while a.0 != b.0 {
        let side = if a.1.0 >= b.1.0 { &mut a } else { &mut b };
        let (slot, parent) = side.1;
        if slot < floor_slot {
            return None;
        }
        *side = (parent, store.block_entry(&parent)?);
    }
    Some((a.0, a.1.0))
}

/// Which lean checkpoint event [`publish_lean_checkpoint`] emits.
#[derive(Clone, Copy)]
enum LeanCheckpoint {
    Justified,
    Finalized,
}

/// Lean `justified_checkpoint` or `finalized_checkpoint` for `checkpoint`.
fn publish_lean_checkpoint(
    store: &Store,
    events: &EventBus,
    checkpoint: Checkpoint,
    kind: LeanCheckpoint,
) {
    let Some(state) = checkpoint_state_root(store, checkpoint.root) else {
        let root = ShortRoot(&checkpoint.root.0);
        match kind {
            LeanCheckpoint::Justified => warn!(
                justified_root = %root,
                "Justified block header missing while emitting event; skipping"
            ),
            LeanCheckpoint::Finalized => warn!(
                finalized_root = %root,
                "Finalized block header missing while emitting event; skipping"
            ),
        }
        return;
    };
    let (slot, block) = (checkpoint.slot, checkpoint.root);
    let event = match kind {
        LeanCheckpoint::Justified => ChainEvent::JustifiedCheckpoint { slot, block, state },
        LeanCheckpoint::Finalized => ChainEvent::FinalizedCheckpoint { slot, block, state },
    };
    events.emit(event);
}

/// Look up the state root of a checkpoint's block for the `{block, state}`
/// event shape. Returns `None` if the block is absent so the caller can skip
/// emission; finalized/justified blocks are never pruned from
/// `Table::BlockHeaders`, so this only fails on genuine store inconsistency.
///
/// Chain-generic, for the reason [`publish_lean_head`] gives where it reads
/// the head's own pair.
fn checkpoint_state_root(store: &Store, root: H256) -> Option<H256> {
    store
        .block_slot_and_state_root(&root)
        .map(|(_, state_root)| state_root)
}

/// Beacon `chain_reorg` (if the new head does not descend from the previous
/// one), then `head` and `head_v2` (if recent enough) for a head move from
/// `previous.head` to `head`, whose recorded status is `payload_status`.
fn publish_beacon_head_change(
    store: &Store,
    events: &EventBus,
    previous: &EventView,
    head: H256,
    payload_status: Option<PayloadStatus>,
    wall_clock_slot: u64,
) {
    let (Some((old_slot, old_state)), Some((new_slot, new_state))) = (
        store.block_slot_and_state_root(&previous.head),
        store.block_slot_and_state_root(&head),
    ) else {
        warn!(
            old_head = %ShortRoot(&previous.head.0),
            new_head = %ShortRoot(&head.0),
            "Head block missing while emitting head events; skipping"
        );
        return;
    };
    let head_state = match store.get_state(&head) {
        Ok(Some(state)) => state,
        Ok(None) | Err(_) => {
            warn!(
                head_root = %ShortRoot(&head.0),
                "Head state missing while emitting head events; skipping"
            );
            return;
        }
    };
    let new_chain = NewChain {
        state: &head_state,
        root: head,
        slot: new_slot,
    };
    // Not the optimistic set `is_beacon_optimistic` reads, which a gloas block
    // never enters: see `head_node_is_optimistic`.
    let execution_optimistic =
        head_node_is_optimistic(store, head, head_state.fork_name(), payload_status);

    if !new_chain.contains(previous.head, old_slot) {
        let ancestor_slot = common_ancestor_slot(store, &new_chain, previous);
        events.emit(ChainEvent::BeaconChainReorg(BeaconChainReorgEvent {
            slot: new_slot,
            depth: old_slot.saturating_sub(ancestor_slot),
            old_head_block: previous.head,
            new_head_block: head,
            old_head_state: old_state,
            new_head_state: new_state,
            epoch: compute_epoch_at_slot(new_slot),
            execution_optimistic,
        }));
    }

    // Skip stale heads (catch-up/backfill): see HEAD_EVENT_RECENCY_SLOTS.
    if new_slot + HEAD_EVENT_RECENCY_SLOTS < wall_clock_slot {
        return;
    }
    let epoch = compute_epoch_at_slot(new_slot);
    let epoch_transition = epoch > compute_epoch_at_slot(old_slot);
    let current_dependent = new_chain.dependent_root(Some(epoch));
    let previous_dependent = new_chain.dependent_root(epoch.checked_sub(1));
    events.emit(ChainEvent::BeaconHead(BeaconHeadEvent {
        slot: new_slot,
        block: head,
        state: new_state,
        epoch_transition,
        previous_duty_dependent_root: previous_dependent,
        current_duty_dependent_root: current_dependent,
        execution_optimistic,
    }));
    // `head` is deprecated in the specification's favour of `head_v2`, and
    // clients on either keep working: both go out for every head move.
    events.emit(head_v2_event(
        &head_state,
        &new_chain,
        new_state,
        payload_status,
        epoch_transition,
        execution_optimistic,
    ));
}

/// `head_v2` for the head it already announced, now that its payload is in:
/// the second event the specification asks for when the payload status goes
/// from empty to full. Gated on recency like the first.
fn publish_beacon_payload_arrived(
    store: &Store,
    events: &EventBus,
    head: H256,
    wall_clock_slot: u64,
) {
    let Some((slot, state_root)) = store.block_slot_and_state_root(&head) else {
        warn!(
            head_root = %ShortRoot(&head.0),
            "Head block missing while emitting head_v2; skipping"
        );
        return;
    };
    if slot + HEAD_EVENT_RECENCY_SLOTS < wall_clock_slot {
        return;
    }
    let head_state = match store.get_state(&head) {
        Ok(Some(state)) => state,
        Ok(None) | Err(_) => {
            warn!(
                head_root = %ShortRoot(&head.0),
                "Head state missing while emitting head_v2; skipping"
            );
            return;
        }
    };
    let new_chain = NewChain {
        state: &head_state,
        root: head,
        slot,
    };
    // Same block, same epoch: never a transition. Only ever called for a
    // head the view now holds as FULL.
    let full = Some(PayloadStatus::Full);
    let execution_optimistic = head_node_is_optimistic(store, head, head_state.fork_name(), full);
    events.emit(head_v2_event(
        &head_state,
        &new_chain,
        state_root,
        full,
        false,
        execution_optimistic,
    ));
}

/// Whether the head node, the block `head` of `fork` with the payload status
/// fork choice picked it with, rests on a payload that is not `VALID`: the
/// `execution_optimistic` its `head`, `head_v2` and `chain_reorg` events
/// carry.
///
/// From gloas on a head is a node, not a block (gloas `optimistic-sync.md`,
/// "Modified `is_optimistic`"). Its FULL node references the block's own
/// payload alone ([`Store::is_beacon_payload_optimistic`]), which can still be
/// `SYNCING` on a `VALID` parent's, and once that payload is `VALID` the
/// execution layer has validated the chain through it, whatever verdict on
/// the parent's has yet to arrive. Its EMPTY node references the payload the
/// block builds on ([`Store::is_beacon_block_optimistic`]). Before gloas a
/// block's payload is its own, which the block's flag already reads. A
/// `payload_status` of `None` is not FULL, as [`payload_status_label`] reads
/// it. The Beacon API's node endpoints judge the head the same way, in the
/// API crate this one cannot depend on.
fn head_node_is_optimistic(
    store: &Store,
    head: H256,
    fork: ForkName,
    payload_status: Option<PayloadStatus>,
) -> bool {
    if fork >= ForkName::Gloas && payload_status == Some(PayloadStatus::Full) {
        store.is_beacon_payload_optimistic(head)
    } else {
        store.is_beacon_block_optimistic(head)
    }
}

/// The `head_v2` event for `new_chain`'s head, versioned by its state's fork.
///
/// `payload_status` is the status the caller's [`EventView`] holds for that
/// head, so the label and the diff that decided to emit read one value.
fn head_v2_event(
    head_state: &BeaconState,
    new_chain: &NewChain<'_>,
    state_root: H256,
    payload_status: Option<PayloadStatus>,
    epoch_transition: bool,
    execution_optimistic: bool,
) -> ChainEvent {
    let fork = head_state.fork_name();
    let epoch = compute_epoch_at_slot(new_chain.slot);
    ChainEvent::BeaconHeadV2(Versioned::new(
        fork,
        BeaconHeadV2Event {
            slot: new_chain.slot,
            block: new_chain.root,
            state: state_root,
            payload_status: payload_status_label(fork, payload_status),
            epoch_transition,
            current_epoch_dependent_root: new_chain.dependent_root(epoch.checked_sub(1)),
            next_epoch_dependent_root: new_chain.dependent_root(Some(epoch)),
            execution_optimistic,
        },
    ))
}

/// The `payload_status` a `head_v2` event names for a head of `fork` whose
/// recorded status is `recorded`.
///
/// Every head before gloas is `full`: its block carries its payload, so there
/// is nothing to wait for. From gloas on, only a head node fork choice picked
/// as FULL is, and anything else is `empty`, the state the block is in until
/// its envelope arrives. That includes `None`, which no head move passes (see
/// `EventView::payload_status`); it is read the cautious way rather than
/// trusted to stay unreachable.
fn payload_status_label(fork: ForkName, recorded: Option<PayloadStatus>) -> &'static str {
    if fork < ForkName::Gloas || recorded == Some(PayloadStatus::Full) {
        "full"
    } else {
        "empty"
    }
}

fn publish_beacon_finalized_checkpoint(store: &Store, events: &EventBus, finalized: Checkpoint) {
    let Some(state) = checkpoint_state_root(store, finalized.root) else {
        warn!(
            finalized_root = %ShortRoot(&finalized.root.0),
            "Finalized block missing while emitting event; skipping"
        );
        return;
    };
    events.emit(ChainEvent::BeaconFinalizedCheckpoint(
        BeaconFinalizedCheckpointEvent {
            block: finalized.root,
            state,
            // A beacon checkpoint is stored as its epoch's start slot.
            epoch: compute_epoch_at_slot(finalized.slot),
            execution_optimistic: store.is_beacon_block_optimistic(finalized.root),
        },
    ));
}

/// The chain ending at the new head, read through the head's post-state.
///
/// A post-state's `block_roots` names the latest block at or before each of
/// the `SLOTS_PER_HISTORICAL_ROOT` slots below its own, so "is this block on
/// the new chain" is one lookup rather than a walk down it, and the state is
/// already loaded for the dependent roots. That window spans more than a day
/// of slots, far more than a head moves between two diffs.
struct NewChain<'a> {
    state: &'a BeaconState,
    root: H256,
    slot: u64,
}

impl NewChain<'_> {
    /// Whether the block `root`, at `slot`, is the new head or one of its
    /// ancestors.
    fn contains(&self, root: H256, slot: u64) -> bool {
        root == self.root
            || (slot < self.slot
                && get_block_root_at_slot(self.state, slot).is_ok_and(|on_chain| on_chain == root))
    }

    /// `get_block_root_at_slot(state, compute_start_slot_at_epoch(epoch) - 1)`,
    /// or the genesis block root when `epoch` is `None` (the caller's own
    /// `epoch - 1` underflowed) or the start slot is zero.
    ///
    /// The lookup cannot fail for the two epochs asked about: both slots sit
    /// below the head's own and within two epochs of it. The head's root
    /// stands in if it ever did, rather than a panic on the actor.
    fn dependent_root(&self, epoch: Option<u64>) -> H256 {
        let slot = epoch.and_then(|epoch| compute_start_slot_at_epoch(epoch).checked_sub(1));
        match slot {
            Some(slot) => get_block_root_at_slot(self.state, slot).unwrap_or(self.root),
            None => self.genesis_root(),
        }
    }

    /// The genesis block's root: the head itself at slot zero, otherwise the
    /// root the state recorded for slot zero. Only asked for while the head is
    /// in epoch 0 or 1, which keeps slot zero inside the state's window.
    fn genesis_root(&self) -> H256 {
        if self.slot == 0 {
            return self.root;
        }
        get_block_root_at_slot(self.state, 0).unwrap_or(self.root)
    }
}

/// The slot of the latest block on both the previous head's chain and the
/// new one.
///
/// Walks the previous head's parent links (one block decode per step) until a
/// block is on the new chain, which a reorg keeps to a few steps. Every head
/// descends from the finalized checkpoint the previous diff saw, so the walk
/// meets the new chain by then; it stops once it has checked a block below
/// that checkpoint's slot and answers with that slot, which only a store
/// missing blocks reaches.
fn common_ancestor_slot(store: &Store, new_chain: &NewChain<'_>, previous: &EventView) -> u64 {
    let floor = previous.finalized.slot;
    let mut root = previous.head;
    while let Some((slot, parent)) = store.block_entry(&root) {
        if new_chain.contains(root, slot) {
            return slot;
        }
        if slot < floor {
            break;
        }
        root = parent;
    }
    warn!(
        old_head = %ShortRoot(&previous.head.0),
        new_head = %ShortRoot(&new_chain.root.0),
        "No common ancestor above the finalized checkpoint; reporting reorg depth from it"
    );
    floor
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_state_transition::beacon::helpers::test_state;
    use ethlambda_storage::{ForkCheckpoints, backend::InMemoryBackend};
    use ethlambda_types::constants::DEFAULT_MILLISECONDS_PER_SLOT;
    use ethlambda_types::{
        beacon::containers::SignedBeaconBlock,
        block::{Block, BlockBody, MultiMessageAggregate, SignedBlock},
        state::State,
    };
    use std::sync::Arc;
    use tokio::sync::broadcast::error::TryRecvError;

    fn head_event(slot: u64) -> ChainEvent {
        ChainEvent::Head {
            slot,
            block: H256([1u8; 32]),
            state: H256([2u8; 32]),
        }
    }

    fn test_attestation_data(slot: u64) -> AttestationData {
        AttestationData {
            slot,
            head: Checkpoint::default(),
            target: Checkpoint::default(),
            source: Checkpoint::default(),
        }
    }

    #[tokio::test]
    async fn subscriber_receives_emitted_event() {
        let bus = EventBus::default();
        let mut rx = bus.subscribe();

        bus.emit(head_event(7));

        match rx.recv().await.unwrap() {
            ChainEvent::Head { slot, .. } => assert_eq!(slot, 7),
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn topic_from_str_inverts_as_str() {
        for &topic in Topic::ALL {
            assert_eq!(topic.as_str().parse::<Topic>().unwrap(), topic);
        }
        let err = "bogus".parse::<Topic>().unwrap_err();
        assert_eq!(err.to_string(), "unknown topic: 'bogus'");
    }

    #[test]
    fn every_topic_is_listed_once_and_named_uniquely() {
        let names: std::collections::HashSet<&str> =
            Topic::ALL.iter().map(|topic| topic.as_str()).collect();
        assert_eq!(names.len(), Topic::ALL.len());
    }

    /// The lean surface's accepted set: the seven it has always served, plus
    /// `chain_reorg`. The other beacon names stay beacon-only.
    #[test]
    fn the_lean_set_is_the_original_seven_and_chain_reorg() {
        let names: Vec<&str> = Topic::LEAN.iter().map(|topic| topic.as_str()).collect();
        assert_eq!(
            names,
            [
                "head",
                "block",
                "justified_checkpoint",
                "finalized_checkpoint",
                "block_gossip",
                "attestation",
                "aggregate",
                "chain_reorg",
            ]
        );
    }

    /// beacon-APIs `apis/eventstream/index.yaml`'s `topics` enum, plus
    /// `blob_sidecar` from its last release.
    #[test]
    fn the_beacon_set_is_the_specifications() {
        let mut names: Vec<&str> = Topic::BEACON.iter().map(|topic| topic.as_str()).collect();
        names.sort_unstable();
        let mut specification = vec![
            "head",
            "head_v2",
            "block",
            "block_gossip",
            "attestation",
            "single_attestation",
            "voluntary_exit",
            "bls_to_execution_change",
            "proposer_slashing",
            "attester_slashing",
            "finalized_checkpoint",
            "chain_reorg",
            "contribution_and_proof",
            "light_client_finality_update",
            "light_client_optimistic_update",
            "payload_attributes",
            "data_column_sidecar",
            "execution_payload",
            "execution_payload_gossip",
            "execution_payload_available",
            "execution_payload_bid",
            "payload_attestation_message",
            "fast_confirmation",
            "proposer_preferences",
            "blob_sidecar",
        ];
        specification.sort_unstable();
        assert_eq!(names, specification);
    }

    #[test]
    fn a_topic_outside_the_accepted_set_is_unknown() {
        assert_eq!(Topic::parse_accepted("head", Topic::LEAN), Ok(Topic::Head));
        let err = Topic::parse_accepted("data_column_sidecar", Topic::LEAN).unwrap_err();
        assert_eq!(err.name(), "data_column_sidecar");
        assert!(Topic::parse_accepted("aggregate", Topic::BEACON).is_err());
        assert!(Topic::parse_accepted("justified_checkpoint", Topic::BEACON).is_err());
        assert!(Topic::parse_accepted("weather_forecast", Topic::BEACON).is_err());
    }

    #[test]
    fn has_subscribers_follows_the_receivers() {
        let bus = EventBus::default();
        assert!(!bus.has_subscribers());
        let rx = bus.subscribe();
        assert!(bus.has_subscribers());
        drop(rx);
        assert!(!bus.has_subscribers());
    }

    #[test]
    fn emit_without_subscribers_is_a_noop() {
        let bus = EventBus::default();
        // No subscriber attached: must neither error nor panic.
        bus.emit(head_event(1));
    }

    #[test]
    fn topic_maps_every_variant() {
        let block = H256::ZERO;
        let state = H256::ZERO;
        let cases = [
            (head_event(1), Topic::Head),
            (ChainEvent::Block { slot: 1, block }, Topic::Block),
            (
                ChainEvent::JustifiedCheckpoint {
                    slot: 1,
                    block,
                    state,
                },
                Topic::JustifiedCheckpoint,
            ),
            (
                ChainEvent::FinalizedCheckpoint {
                    slot: 1,
                    block,
                    state,
                },
                Topic::FinalizedCheckpoint,
            ),
            (
                ChainEvent::BlockGossip { slot: 1, block },
                Topic::BlockGossip,
            ),
            (
                ChainEvent::Attestation {
                    validator_id: 0,
                    data: test_attestation_data(1),
                },
                Topic::Attestation,
            ),
            (
                ChainEvent::Aggregate {
                    participants: vec![0, 1],
                    data: test_attestation_data(1),
                },
                Topic::Aggregate,
            ),
        ];
        for (event, topic) in cases {
            assert_eq!(event.topic(), topic);
            assert_eq!(event.topic().as_str(), topic.as_str());
        }
    }

    fn test_store() -> Store {
        let genesis_state = State::from_genesis(1000, vec![]);
        Store::from_anchor_state(
            Arc::new(InMemoryBackend::new()),
            genesis_state,
            DEFAULT_MILLISECONDS_PER_SLOT,
        )
    }

    /// Insert a header-only block at `root` so header reads (block root, slot,
    /// state root) resolve for the event payloads.
    fn insert_test_block(
        store: &mut Store,
        root: H256,
        slot: u64,
        parent_root: H256,
        state_root: H256,
    ) {
        let signed_block = SignedBlock {
            message: Block {
                slot,
                proposer_index: 0,
                parent_root,
                state_root,
                body: BlockBody::default(),
            },
            proof: MultiMessageAggregate::default(),
        };
        store
            .insert_signed_block(root, SignedBeaconBlock::Lean(signed_block))
            .expect("insert test block should succeed");
    }

    #[test]
    fn chain_event_diff_emits_nothing_when_unchanged() {
        let store = test_store();
        let mut events = ChainEvents::new(EventBus::new(8), &store);
        let mut rx = events.subscribe();

        events.publish_lean_changes(&store, 0);

        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    /// A head far below the wall-clock slot (catch-up/backfill) emits no
    /// `head` event, but `justified_checkpoint`/`finalized_checkpoint` still
    /// fire since only `head` is gated.
    #[test]
    fn chain_event_diff_gates_stale_head() {
        let mut store = test_store();
        let genesis = store.head().expect("store head exists");
        let mut events = ChainEvents::new(EventBus::new(8), &store);
        let mut rx = events.subscribe();

        let new_root = H256([9u8; 32]);
        let new_state = H256([99u8; 32]);
        insert_test_block(&mut store, new_root, 1, genesis, new_state);
        let checkpoint = Checkpoint {
            root: new_root,
            slot: 1,
        };
        store
            .update_checkpoints(ForkCheckpoints::new(
                new_root,
                Some(checkpoint),
                Some(checkpoint),
            ))
            .expect("update_checkpoints should succeed");

        // Wall clock far ahead of the new head's slot (1): well past
        // HEAD_EVENT_RECENCY_SLOTS, so the head event must be suppressed.
        let wall_clock_slot = 1 + HEAD_EVENT_RECENCY_SLOTS + 100;
        events.publish_lean_changes(&store, wall_clock_slot);

        match rx.try_recv().unwrap() {
            ChainEvent::JustifiedCheckpoint { slot, block, state } => {
                assert_eq!((slot, block, state), (1, new_root, new_state));
            }
            other => panic!("expected justified_checkpoint first, got: {other:?}"),
        }
        match rx.try_recv().unwrap() {
            ChainEvent::FinalizedCheckpoint { slot, block, state } => {
                assert_eq!((slot, block, state), (1, new_root, new_state));
            }
            other => panic!("expected finalized_checkpoint second (head gated), got: {other:?}"),
        }
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    /// A head within the recency window emits normally, stated explicitly
    /// against the gate for clarity.
    #[test]
    fn chain_event_diff_emits_recent_head() {
        let mut store = test_store();
        let genesis = store.head().expect("store head exists");
        let mut events = ChainEvents::new(EventBus::new(8), &store);
        let mut rx = events.subscribe();

        let new_root = H256([9u8; 32]);
        let new_state = H256([99u8; 32]);
        insert_test_block(&mut store, new_root, 1, genesis, new_state);
        store
            .update_checkpoints(ForkCheckpoints::head_only(new_root))
            .expect("update_checkpoints should succeed");

        // Wall clock equal to the head's own slot: as recent as it gets.
        events.publish_lean_changes(&store, 1);

        match rx.try_recv().unwrap() {
            ChainEvent::Head { slot, block, state } => {
                assert_eq!((slot, block, state), (1, new_root, new_state));
            }
            other => panic!("expected head event, got: {other:?}"),
        }
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    /// The view persists between diffs: a move is reported by the first diff
    /// after it, once, whatever happened in between, and a later diff with no
    /// new move reports nothing.
    #[test]
    fn a_lean_move_is_reported_once_by_the_next_diff() {
        let mut store = test_store();
        let genesis = store.head().expect("store head exists");
        let mut events = ChainEvents::new(EventBus::new(8), &store);
        let mut rx = events.subscribe();

        let new_root = H256([9u8; 32]);
        insert_test_block(&mut store, new_root, 1, genesis, H256([99u8; 32]));
        store
            .update_checkpoints(ForkCheckpoints::head_only(new_root))
            .expect("update_checkpoints should succeed");

        events.publish_lean_changes(&store, 1);
        events.publish_lean_changes(&store, 1);

        assert!(matches!(
            rx.try_recv(),
            Ok(ChainEvent::Head { slot: 1, .. })
        ));
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn a_lean_aggregate_carries_its_participants_and_data() {
        let store = test_store();
        let events = ChainEvents::new(EventBus::new(8), &store);
        let mut rx = events.subscribe();

        events.publish_lean_aggregate(vec![0, 3], test_attestation_data(5));

        match rx.try_recv().unwrap() {
            ChainEvent::Aggregate { participants, data } => {
                assert_eq!(participants, vec![0, 3]);
                assert_eq!(data.slot, 5);
            }
            other => panic!("expected aggregate event, got: {other:?}"),
        }
    }

    /// genesis <- A(1) <- B(2), and C(3) a second child of A. Moving the head
    /// from B to C is a reorg one slot deep (B at 2, the common ancestor A at
    /// 1), announced ahead of the head it moved to.
    #[test]
    fn a_lean_head_moving_to_another_branch_emits_chain_reorg_then_head() {
        let mut store = test_store();
        let genesis = store.head().expect("store head exists");
        let (a, b, c) = (H256([0xa; 32]), H256([0xb; 32]), H256([0xc; 32]));
        let state_of = |root: H256| H256([root.0[0] ^ 0xff; 32]);
        insert_test_block(&mut store, a, 1, genesis, state_of(a));
        insert_test_block(&mut store, b, 2, a, state_of(b));
        insert_test_block(&mut store, c, 3, a, state_of(c));
        store
            .update_checkpoints(ForkCheckpoints::head_only(b))
            .expect("update_checkpoints should succeed");
        let mut events = ChainEvents::new(EventBus::new(8), &store);
        let mut rx = events.subscribe();

        store
            .update_checkpoints(ForkCheckpoints::head_only(c))
            .expect("update_checkpoints should succeed");
        events.publish_lean_changes(&store, 3);

        match rx.try_recv().unwrap() {
            ChainEvent::ChainReorg {
                slot,
                depth,
                old_head_block,
                new_head_block,
                old_head_state,
                new_head_state,
            } => {
                assert_eq!((slot, depth), (3, 1));
                assert_eq!((old_head_block, new_head_block), (b, c));
                assert_eq!((old_head_state, new_head_state), (state_of(b), state_of(c)));
            }
            other => panic!("expected chain_reorg first, got: {other:?}"),
        }
        assert!(matches!(
            rx.try_recv(),
            Ok(ChainEvent::Head { slot: 3, .. })
        ));
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn a_lean_chain_reorg_serializes_with_bare_integers() {
        let event = ChainEvent::ChainReorg {
            slot: 3,
            depth: 1,
            old_head_block: H256::ZERO,
            new_head_block: H256::ZERO,
            old_head_state: H256::ZERO,
            new_head_state: H256::ZERO,
        };
        assert_eq!(event.topic(), Topic::ChainReorg);
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["slot"], 3);
        assert_eq!(json["depth"], 1);
        assert!(json.get("epoch").is_none());
        assert!(json.get("execution_optimistic").is_none());
    }

    // -----------------------------------------------------------------
    // Beacon payloads against the specification's own examples
    // (beacon-APIs `apis/eventstream/index.yaml`)
    // -----------------------------------------------------------------

    fn root(hex: &str) -> H256 {
        serde_json::from_value(serde_json::Value::String(hex.to_string())).unwrap()
    }

    /// Serialize `event` and compare it with the specification's example,
    /// field for field (so quoting, names and booleans all count).
    fn assert_matches_example(event: ChainEvent, topic: Topic, example: &str) {
        assert_eq!(event.topic(), topic);
        let expected: serde_json::Value = serde_json::from_str(example).unwrap();
        assert_eq!(serde_json::to_value(&event).unwrap(), expected);
    }

    const BLOCK: &str = "0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf";
    const STATE: &str = "0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9";

    #[test]
    fn beacon_head_matches_the_specification_example() {
        let dependent = root("0x5e0043f107cb57913498fbf2f99ff55e730bf1e151f02f221e977c91a90a0e91");
        let event = ChainEvent::BeaconHead(BeaconHeadEvent {
            slot: 10,
            block: root(BLOCK),
            state: root(STATE),
            epoch_transition: false,
            previous_duty_dependent_root: dependent,
            current_duty_dependent_root: dependent,
            execution_optimistic: false,
        });
        assert_matches_example(
            event,
            Topic::Head,
            r#"{"slot":"10", "block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "state":"0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9", "epoch_transition":false, "previous_duty_dependent_root":"0x5e0043f107cb57913498fbf2f99ff55e730bf1e151f02f221e977c91a90a0e91", "current_duty_dependent_root":"0x5e0043f107cb57913498fbf2f99ff55e730bf1e151f02f221e977c91a90a0e91", "execution_optimistic": false}"#,
        );
    }

    #[test]
    fn beacon_block_matches_the_specification_example() {
        let event = ChainEvent::BeaconBlock(BeaconBlockEvent {
            slot: 10,
            block: root(BLOCK),
            execution_optimistic: false,
            builder_index: None,
            block_hash: None,
        });
        assert_matches_example(
            event,
            Topic::Block,
            r#"{"slot":"10", "block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "execution_optimistic": false}"#,
        );
    }

    /// The same example with the two fields a gloas block adds, quoted and
    /// hex as the specification writes them. Before gloas they are absent
    /// rather than null (the test above).
    #[test]
    fn a_gloas_block_event_carries_its_bids_builder_and_payload_hash() {
        let event = ChainEvent::BeaconBlock(BeaconBlockEvent {
            slot: 10,
            block: root(BLOCK),
            execution_optimistic: false,
            builder_index: Some(42),
            block_hash: Some(root(PAYLOAD_HASH)),
        });
        assert_matches_example(
            event,
            Topic::Block,
            r#"{"slot":"10", "block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "execution_optimistic": false, "builder_index":"42", "block_hash":"0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"}"#,
        );
    }

    const PAYLOAD_HASH: &str = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

    #[test]
    fn beacon_head_v2_matches_the_specification_example() {
        let dependent = root("0x5e0043f107cb57913498fbf2f99ff55e730bf1e151f02f221e977c91a90a0e91");
        let event = ChainEvent::BeaconHeadV2(Versioned::new(
            ForkName::Gloas,
            BeaconHeadV2Event {
                slot: 10,
                block: root(BLOCK),
                state: root(STATE),
                payload_status: "empty",
                epoch_transition: false,
                current_epoch_dependent_root: dependent,
                next_epoch_dependent_root: dependent,
                execution_optimistic: false,
            },
        ));
        assert_matches_example(
            event,
            Topic::HeadV2,
            r#"{"version": "gloas", "data":{"slot":"10", "block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "state":"0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9", "payload_status": "empty", "epoch_transition":false, "current_epoch_dependent_root":"0x5e0043f107cb57913498fbf2f99ff55e730bf1e151f02f221e977c91a90a0e91", "next_epoch_dependent_root":"0x5e0043f107cb57913498fbf2f99ff55e730bf1e151f02f221e977c91a90a0e91", "execution_optimistic": false}}"#,
        );
    }

    #[test]
    fn execution_payload_matches_the_specification_example() {
        let event = ChainEvent::ExecutionPayload(ExecutionPayloadEvent {
            slot: 10,
            builder_index: 42,
            block_hash: root(PAYLOAD_HASH),
            block_root: root(BLOCK),
            execution_optimistic: false,
        });
        assert_matches_example(
            event,
            Topic::ExecutionPayload,
            r#"{"slot":"10", "builder_index":"42", "block_hash":"0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef", "block_root":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "execution_optimistic": false}"#,
        );
    }

    #[test]
    fn execution_payload_gossip_matches_the_specification_example() {
        let event = ChainEvent::ExecutionPayloadGossip(ExecutionPayloadGossipEvent {
            slot: 10,
            builder_index: 42,
            block_hash: root(PAYLOAD_HASH),
            block_root: root(BLOCK),
        });
        assert_matches_example(
            event,
            Topic::ExecutionPayloadGossip,
            r#"{"slot":"10", "builder_index":"42", "block_hash":"0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef", "block_root":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf"}"#,
        );
    }

    #[test]
    fn execution_payload_available_matches_the_specification_example() {
        let event = ChainEvent::ExecutionPayloadAvailable(ExecutionPayloadAvailableEvent {
            slot: 10,
            block_root: root(BLOCK),
        });
        assert_matches_example(
            event,
            Topic::ExecutionPayloadAvailable,
            r#"{"slot": "10", "block_root": "0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf"}"#,
        );
    }

    const SIGNATURE: &str = "0x1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505";

    /// The containers carry their own serde, so an event for each is the
    /// specification's example decoded and wrapped, and it must come back out
    /// as written: the quoting is theirs, the wrapper is this module's.
    #[test]
    fn the_wrapped_gloas_containers_match_the_specification_examples() {
        let zero_address = "0x0000000000000000000000000000000000000000";
        let commitment = format!("0x{}", "ab".repeat(48));
        let bid = format!(
            r#"{{"message": {{"parent_block_hash": "{BLOCK}", "parent_block_root": "{BLOCK}", "block_hash": "{PAYLOAD_HASH}", "prev_randao": "{BLOCK}", "fee_recipient": "{zero_address}", "gas_limit": "30000000", "builder_index": "42", "slot": "10", "value": "1000000000", "execution_payment": "0", "blob_kzg_commitments": ["{commitment}"], "execution_requests_root": "{BLOCK}"}}, "signature": "{SIGNATURE}"}}"#
        );
        let message = format!(
            r#"{{"validator_index": "123", "data": {{"beacon_block_root": "{BLOCK}", "slot": "10", "payload_present": true, "blob_data_available": true}}, "signature": "{SIGNATURE}"}}"#
        );
        let preferences = format!(
            r#"{{"message": {{"dependent_root": "{BLOCK}", "proposal_slot": "32", "validator_index": "123", "fee_recipient": "{zero_address}", "target_gas_limit": "60000000"}}, "signature": "{SIGNATURE}"}}"#
        );
        let wrap = |data: &str| format!(r#"{{"version": "gloas", "data": {data}}}"#);

        let event = ChainEvent::ExecutionPayloadBid(Box::new(Versioned::gloas(
            serde_json::from_str::<gloas::SignedExecutionPayloadBid>(&bid)
                .unwrap()
                .into(),
        )));
        assert_matches_example(event, Topic::ExecutionPayloadBid, &wrap(&bid));
        let event = ChainEvent::PayloadAttestationMessage(Versioned::gloas(
            serde_json::from_str::<gloas::PayloadAttestationMessage>(&message)
                .unwrap()
                .into(),
        ));
        assert_matches_example(event, Topic::PayloadAttestationMessage, &wrap(&message));
        let event = ChainEvent::ProposerPreferences(Box::new(Versioned::gloas(
            serde_json::from_str::<gloas::SignedProposerPreferences>(&preferences)
                .unwrap()
                .into(),
        )));
        assert_matches_example(event, Topic::ProposerPreferences, &wrap(&preferences));
    }

    /// The four operation events carry the container as is, with no version
    /// wrapper, as the specification's examples show.
    #[test]
    fn the_operation_events_match_the_specification_examples() {
        let zero = "0x0000000000000000000000000000000000000000000000000000000000000000";
        let zero_signature = format!("0x{}", "00".repeat(96));
        let exit = format!(
            r#"{{"message":{{"epoch":"1", "validator_index":"1"}}, "signature":"{SIGNATURE}"}}"#
        );
        let header = format!(
            r#"{{"message":{{"slot":"0","proposer_index":"0","parent_root":"{zero}","state_root":"{zero}","body_root":"{zero}"}},"signature":"{zero_signature}"}}"#
        );
        let proposer_slashing =
            format!(r#"{{"signed_header_1":{header},"signed_header_2":{header}}}"#);
        let indexed = format!(
            r#"{{"attesting_indices":["0", "1"],"data":{{"slot":"0","index":"0","beacon_block_root":"{zero}","source":{{"epoch":"0","root":"{zero}"}},"target":{{"epoch":"0","root":"{zero}"}}}},"signature":"{zero_signature}"}}"#
        );
        let attester_slashing =
            format!(r#"{{"attestation_1":{indexed},"attestation_2":{indexed}}}"#);
        // The specification's example spells the address in mixed case;
        // ours is lowercase hex, which a JSON reader takes alike.
        let change = format!(
            r#"{{"message":{{"validator_index":"1", "from_bls_pubkey":"0x933ad9491b62059dd065b560d256d8957a8c402cc6e8d8ee7290ae11e8f7329267a8811c397529dac52ae1342ba58c95", "to_execution_address":"0x9be8d619c56699667c1fedcd15f6b14d8b067f72"}}, "signature":"{SIGNATURE}"}}"#
        );

        let event = ChainEvent::VoluntaryExit(Box::new(serde_json::from_str(&exit).unwrap()));
        assert_matches_example(event, Topic::VoluntaryExit, &exit);
        let event = ChainEvent::ProposerSlashing(Box::new(
            serde_json::from_str(&proposer_slashing).unwrap(),
        ));
        assert_matches_example(event, Topic::ProposerSlashing, &proposer_slashing);
        let event = ChainEvent::AttesterSlashing(Box::new(
            serde_json::from_str(&attester_slashing).unwrap(),
        ));
        assert_matches_example(event, Topic::AttesterSlashing, &attester_slashing);
        let event =
            ChainEvent::BlsToExecutionChange(Box::new(serde_json::from_str(&change).unwrap()));
        assert_matches_example(event, Topic::BlsToExecutionChange, &change);
    }

    /// What p2p reports through the sink becomes the matching topic's event.
    #[tokio::test]
    async fn the_bus_turns_gossip_events_into_their_topics() {
        let bus = EventBus::new(8);
        let mut rx = bus.subscribe();
        let sink: &dyn GossipEventSink = &bus;
        assert!(sink.has_subscribers());

        sink.emit(GossipEvent::ExecutionPayloadGossip {
            slot: 10,
            builder_index: 42,
            block_hash: root(PAYLOAD_HASH),
            block_root: root(BLOCK),
        });
        sink.emit(GossipEvent::ExecutionPayloadBid(Box::new(
            gloas::SignedExecutionPayloadBid::default().into(),
        )));
        sink.emit(GossipEvent::ProposerPreferences(Box::new(
            gloas::SignedProposerPreferences::default().into(),
        )));
        sink.emit(GossipEvent::PayloadAttestationMessage(
            gloas::PayloadAttestationMessage {
                validator_index: 1,
                data: Default::default(),
                signature: Default::default(),
            }
            .into(),
        ));
        sink.emit(GossipEvent::Operation(Box::new(
            BeaconOperation::VoluntaryExit(Default::default()),
        )));
        sink.emit(GossipEvent::Operation(Box::new(
            BeaconOperation::AttesterSlashing(electra::AttesterSlashing {
                attestation_1: electra::IndexedAttestation {
                    attesting_indices: Default::default(),
                    data: Default::default(),
                    signature: Default::default(),
                },
                attestation_2: electra::IndexedAttestation {
                    attesting_indices: Default::default(),
                    data: Default::default(),
                    signature: Default::default(),
                },
            }),
        )));

        let topics: Vec<Topic> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|event| event.topic())
            .collect();
        assert_eq!(
            topics,
            [
                Topic::ExecutionPayloadGossip,
                Topic::ExecutionPayloadBid,
                Topic::ProposerPreferences,
                Topic::PayloadAttestationMessage,
                Topic::VoluntaryExit,
                Topic::AttesterSlashing,
            ]
        );
    }

    /// PQ's containers go out under the same topics, tagged with their own
    /// fork where the topic names one.
    #[tokio::test]
    async fn pq_gossip_events_are_tagged_pq() {
        let bus = EventBus::new(8);
        let mut rx = bus.subscribe();
        let sink: &dyn GossipEventSink = &bus;
        let vote = pq::SingleAttestation {
            committee_index: 0,
            attester_index: 7,
            data: Default::default(),
            signature: Default::default(),
        };
        sink.emit(GossipEvent::PqSingleAttestation(Box::new(vote)));
        sink.emit(GossipEvent::Operation(Box::new(
            BeaconOperation::PqProposerSlashing(Default::default()),
        )));
        sink.emit(GossipEvent::PayloadAttestationMessage(
            pq::PayloadAttestationMessage {
                validator_index: 1,
                data: Default::default(),
                signature: Default::default(),
            }
            .into(),
        ));
        let events: Vec<ChainEvent> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        let topics: Vec<Topic> = events.iter().map(ChainEvent::topic).collect();
        assert_eq!(
            topics,
            [
                Topic::SingleAttestation,
                Topic::ProposerSlashing,
                Topic::PayloadAttestationMessage
            ]
        );
        let json = serde_json::to_value(&events[0]).unwrap();
        assert_eq!(json["attester_index"], "7");
        let ChainEvent::PayloadAttestationMessage(message) = &events[2] else {
            panic!("the third event is the payload vote")
        };
        assert_eq!(message.version, "pq");
    }

    #[test]
    fn every_head_before_gloas_is_full_and_a_gloas_head_follows_its_node() {
        for fork in [ForkName::Phase0, ForkName::Fulu] {
            for recorded in [None, Some(PayloadStatus::Empty), Some(PayloadStatus::Full)] {
                assert_eq!(payload_status_label(fork, recorded), "full");
            }
        }
        assert_eq!(
            payload_status_label(ForkName::Gloas, Some(PayloadStatus::Full)),
            "full"
        );
        assert_eq!(
            payload_status_label(ForkName::Gloas, Some(PayloadStatus::Empty)),
            "empty"
        );
        assert_eq!(payload_status_label(ForkName::Gloas, None), "empty");
    }

    #[test]
    fn beacon_fast_confirmation_matches_the_specification_example() {
        let event = ChainEvent::BeaconFastConfirmation(BeaconFastConfirmationEvent {
            block: root("0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2"),
            slot: 1,
            current_slot: 2,
        });
        assert_matches_example(
            event,
            Topic::FastConfirmation,
            r#"{"block": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2", "slot": "1", "current_slot": "2"}"#,
        );
    }

    #[test]
    fn a_fast_confirmation_run_is_published_even_when_nothing_changed() {
        let store = crate::tests::beacon_store(0, 0);
        let events = ChainEvents::new(EventBus::default(), &store);
        let mut receiver = events.subscribe();
        let block = H256::repeat_byte(5);
        events.publish_fast_confirmation(block, 7, 9);
        events.publish_fast_confirmation(block, 7, 10);
        for current_slot in [9, 10] {
            match receiver.try_recv().expect("an event per run") {
                ChainEvent::BeaconFastConfirmation(event) => {
                    assert_eq!(
                        event,
                        BeaconFastConfirmationEvent {
                            block,
                            slot: 7,
                            current_slot
                        }
                    );
                }
                other => panic!("unexpected event {other:?}"),
            }
        }
    }

    #[test]
    fn beacon_block_gossip_matches_the_specification_example() {
        let event = ChainEvent::BeaconBlockGossip(BeaconBlockGossipEvent {
            slot: 10,
            block: root(BLOCK),
        });
        assert_matches_example(
            event,
            Topic::BlockGossip,
            r#"{"slot":"10", "block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf"}"#,
        );
    }

    #[test]
    fn beacon_finalized_checkpoint_matches_the_specification_example() {
        let event = ChainEvent::BeaconFinalizedCheckpoint(BeaconFinalizedCheckpointEvent {
            block: root(BLOCK),
            state: root(STATE),
            epoch: 2,
            execution_optimistic: false,
        });
        assert_matches_example(
            event,
            Topic::FinalizedCheckpoint,
            r#"{"block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "state":"0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9", "epoch":"2", "execution_optimistic": false }"#,
        );
    }

    #[test]
    fn chain_reorg_matches_the_specification_example() {
        let event = ChainEvent::BeaconChainReorg(BeaconChainReorgEvent {
            slot: 200,
            depth: 50,
            old_head_block: root(BLOCK),
            new_head_block: root(
                "0x76262e91970d375a19bfe8a867288d7b9cde43c8635f598d93d39d041706fc76",
            ),
            old_head_state: root(BLOCK),
            new_head_state: root(STATE),
            epoch: 2,
            execution_optimistic: false,
        });
        assert_matches_example(
            event,
            Topic::ChainReorg,
            r#"{"slot":"200", "depth":"50", "old_head_block":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "new_head_block":"0x76262e91970d375a19bfe8a867288d7b9cde43c8635f598d93d39d041706fc76", "old_head_state":"0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf", "new_head_state":"0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9", "epoch":"2", "execution_optimistic": false}"#,
        );
    }

    #[test]
    fn data_column_sidecar_matches_the_specification_example() {
        let event = ChainEvent::DataColumnSidecar(DataColumnSidecarEvent {
            block_root: root("0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2"),
            index: 1,
            slot: 1,
        });
        assert_matches_example(
            event,
            Topic::DataColumnSidecar,
            r#"{"block_root": "0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2", "index": "1", "slot": "1"}"#,
        );
    }

    /// The example is an electra `Attestation`, which this node's own
    /// container decodes; carried through the event it must come back out
    /// unchanged.
    #[test]
    fn beacon_attestation_matches_the_specification_example() {
        let example = r#"{"aggregation_bits":"0x01", "data":{"slot":"1", "index":"1", "beacon_block_root":"0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2", "source":{"epoch":"1", "root":"0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2"}, "target":{"epoch":"1", "root":"0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2"}}, "signature":"0x1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505", "committee_bits":"0x0000000000000001"}"#;
        let attestation: electra::Attestation = serde_json::from_str(example).unwrap();
        let signed = SignedAggregateAndProof::Electra(electra::SignedAggregateAndProof {
            message: electra::AggregateAndProof {
                aggregator_index: 0,
                aggregate: attestation,
                selection_proof: Default::default(),
            },
            signature: Default::default(),
        });
        let event = ChainEvent::BeaconAttestation(Box::new(BeaconAttestationEvent::from(&signed)));
        assert_matches_example(event, Topic::Attestation, example);
    }

    /// The specification's `single_attestation` example, carried through the
    /// event unchanged: quoted integers, `0x` hex, electra's field names.
    #[test]
    fn single_attestation_matches_the_specification_example() {
        let example = r#"{"committee_index":"1", "attester_index":"1", "data":{"slot":"1", "index":"1", "beacon_block_root":"0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2", "source":{"epoch":"1", "root":"0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2"}, "target":{"epoch":"1", "root":"0xcf8e0d4e9587369b2301d0790347320302cc0943d5a1884560367e8208d920f2"}}, "signature":"0x1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"}"#;
        let attestation: electra::SingleAttestation = serde_json::from_str(example).unwrap();
        let event = ChainEvent::SingleAttestation(Box::new(attestation));
        assert_matches_example(event, Topic::SingleAttestation, example);
    }

    #[tokio::test]
    async fn the_bus_turns_a_gossip_single_attestation_into_its_topic() {
        let bus = EventBus::new(8);
        let mut rx = bus.subscribe();
        let sink: &dyn GossipEventSink = &bus;

        let attestation = electra::SingleAttestation {
            committee_index: 1,
            attester_index: 2,
            data: Default::default(),
            signature: Default::default(),
        };
        sink.emit(GossipEvent::SingleAttestation(Box::new(
            attestation.clone(),
        )));

        let ChainEvent::SingleAttestation(received) = rx.try_recv().unwrap() else {
            panic!("expected a single_attestation event");
        };
        assert_eq!(*received, attestation);
    }

    // -- the head's optimism under gloas ---------------------------------

    const ANCHOR: H256 = H256([0xa0; 32]);
    const P: H256 = H256([0xb1; 32]);
    const Q: H256 = H256([0xc1; 32]);
    const HEAD: H256 = H256([0xb2; 32]);

    /// A gloas block whose bid names `parent_block_hash` and `block_hash`.
    fn gloas_block(
        slot: u64,
        parent_root: H256,
        parent_block_hash: H256,
        block_hash: H256,
    ) -> SignedBeaconBlock {
        let mut body = gloas::BeaconBlockBody::default();
        let bid = &mut body.signed_execution_payload_bid.message;
        bid.parent_block_hash = parent_block_hash;
        bid.block_hash = block_hash;
        SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body,
            },
            signature: Default::default(),
        })
    }

    /// A gloas store:
    ///
    /// ```text
    /// ANCHOR(0) - P(1) - HEAD(2)
    ///           \ Q(1)
    /// ```
    ///
    /// `HEAD` builds on `P`'s FULL payload. Each block has a gloas post-state
    /// whose `block_roots` name its chain. `P`'s payload has the verdict
    /// `parent_verdict`, and `HEAD`'s own `head_verdict`. The head row is
    /// `head`.
    fn gloas_heads(
        parent_verdict: PayloadStatusEnum,
        head_verdict: PayloadStatusEnum,
        head: H256,
    ) -> Store {
        let hash = |n: u8| H256::repeat_byte(n);
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            ethlambda_types::beacon::config::Config::mainnet(),
            ANCHOR,
            Checkpoint {
                root: ANCHOR,
                slot: 0,
            },
            0,
        );
        for (root, block, chain) in [
            (ANCHOR, gloas_block(0, H256::ZERO, hash(0), hash(1)), vec![]),
            (P, gloas_block(1, ANCHOR, hash(1), hash(2)), vec![ANCHOR]),
            (Q, gloas_block(1, ANCHOR, hash(1), hash(5)), vec![ANCHOR]),
            (HEAD, gloas_block(2, P, hash(2), hash(3)), vec![ANCHOR, P]),
        ] {
            let mut state = test_state::with_validators_at(ForkName::Gloas, 1);
            *state.slot_mut() = block.slot();
            for (slot, ancestor) in chain.into_iter().enumerate() {
                state.block_roots_mut()[slot] = ancestor;
            }
            store
                .insert_signed_block(root, block)
                .expect("insert block");
            store.insert_state(root, state).expect("insert state");
        }
        store.insert_beacon_block_payload_status(P, 1, parent_verdict);
        store.insert_beacon_block_payload_status(HEAD, 2, head_verdict);
        store
            .update_checkpoints(ForkCheckpoints::head_only(head))
            .expect("set head");
        store
    }

    /// Each event on `rx` as its topic and `execution_optimistic`, with the
    /// `payload_status` a `head_v2` names.
    fn optimism_flags(
        rx: &mut broadcast::Receiver<ChainEvent>,
    ) -> Vec<(Topic, bool, Option<&'static str>)> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .map(|event| match &event {
                ChainEvent::BeaconChainReorg(reorg) => {
                    (event.topic(), reorg.execution_optimistic, None)
                }
                ChainEvent::BeaconHead(head) => (event.topic(), head.execution_optimistic, None),
                ChainEvent::BeaconHeadV2(head) => (
                    event.topic(),
                    head.data.execution_optimistic,
                    Some(head.data.payload_status),
                ),
                other => panic!("unexpected event {other:?}"),
            })
            .collect()
    }

    /// A FULL gloas head reads its own payload alone, an EMPTY one the payload
    /// its block builds on. On a `VALID` parent payload, a head whose own is
    /// not yet `VALID` is optimistic as a FULL node, not as an EMPTY one. On a
    /// parent payload whose verdict lags behind the head's own `VALID` one,
    /// the other way round. Every event of the move carries the same flag,
    /// `chain_reorg` included.
    #[test]
    fn a_head_moves_events_read_a_full_heads_own_payload() {
        use PayloadStatusEnum::{Accepted, Syncing, Valid};
        for (status, parent_verdict, verdict, optimistic) in [
            (PayloadStatus::Empty, Valid, Syncing, false),
            (PayloadStatus::Full, Valid, Syncing, true),
            (PayloadStatus::Full, Valid, Accepted, true),
            (PayloadStatus::Full, Valid, Valid, false),
            (PayloadStatus::Full, Syncing, Valid, false),
            (PayloadStatus::Empty, Syncing, Valid, true),
        ] {
            let mut store = gloas_heads(parent_verdict, verdict, Q);
            let mut events = ChainEvents::new(EventBus::new(16), &store);
            let mut rx = events.subscribe();

            store.set_head_payload_status(HEAD, status);
            store
                .update_checkpoints(ForkCheckpoints::head_only(HEAD))
                .expect("move the head");
            events.publish_beacon_changes(&store, 2);

            let label = match status {
                PayloadStatus::Full => "full",
                _ => "empty",
            };
            assert_eq!(
                optimism_flags(&mut rx),
                [
                    (Topic::ChainReorg, optimistic, None),
                    (Topic::Head, optimistic, None),
                    (Topic::HeadV2, optimistic, Some(label)),
                ],
                "{status:?} on {verdict:?}, parent {parent_verdict:?}"
            );
        }
    }

    /// The second `head_v2`, for a head whose payload arrived, is a FULL
    /// node's: optimistic until that payload is `VALID`, and not once it is,
    /// even while the verdict on the payload it builds on lags behind.
    #[test]
    fn a_payload_arrival_reads_the_heads_own_payload() {
        use PayloadStatusEnum::{Syncing, Valid};
        for (parent_verdict, verdict, optimistic) in [
            (Valid, Syncing, true),
            (Valid, Valid, false),
            (Syncing, Valid, false),
        ] {
            let store = gloas_heads(parent_verdict, verdict, HEAD);
            store.set_head_payload_status(HEAD, PayloadStatus::Empty);
            let mut events = ChainEvents::new(EventBus::new(16), &store);
            let mut rx = events.subscribe();

            store.set_head_payload_status(HEAD, PayloadStatus::Full);
            events.publish_beacon_changes(&store, 2);

            assert_eq!(
                optimism_flags(&mut rx),
                [(Topic::HeadV2, optimistic, Some("full"))],
                "{verdict:?}, parent {parent_verdict:?}"
            );
        }
    }
}
