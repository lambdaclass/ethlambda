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
//! publishes gloas bids, proposer preferences, payload attestation messages,
//! accepted envelopes and sync committee contributions off gossip, through
//! the [`GossipEventSink`] that
//! [`EventBus`] implements: p2p does not depend on this crate, so the sink
//! trait lives in `ethlambda-network-api`.
//!
//! The bus is intentionally best-effort: emission never blocks the actor, and
//! a slow subscriber loses events (its topic's bounded broadcast channel
//! overwrites its backlog) rather than back-pressuring consensus.
//!
//! One bus carries both chains' events, but a node runs one chain and so only
//! ever emits one family: lean's variants (bare integers, `slot` standing in
//! for `epoch`) behind `/lean/v0/events`, and the Beacon API's (quoted
//! integers, the eventstream's own field names) behind `/eth/v1/events`. Each
//! surface accepts its own set of [`Topic`] names ([`Topic::LEAN`],
//! [`Topic::BEACON`]).

use std::collections::HashMap;
use std::sync::{
    Arc, Mutex, OnceLock, PoisonError,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll};

use bytes::Bytes;
use ethlambda_engine::building::{PayloadAttributesV3, PayloadAttributesV4};
use ethlambda_logging::observe::ReorgDepth;
use ethlambda_network_api::{BlockAnnouncement, GossipEvent, GossipEventKind, GossipEventSink};
use ethlambda_state_transition::beacon::helpers::accessors::get_block_root_at_slot;
use ethlambda_storage::{Chain, Store};
use ethlambda_types::ShortRoot;
use ethlambda_types::attestation::{AttestationData, SignedAttestation};
use ethlambda_types::beacon::containers::{
    BeaconState, DataColumnSidecar, SignedAggregateAndProof, SignedBeaconBlock, altair,
    capella::{self, Withdrawal},
    electra, gloas, phase0, shared,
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
use tokio::sync::broadcast::{self, error::RecvError};
use tokio_util::sync::ReusableBoxFuture;
use tracing::{info, warn};

/// Wire-visible topic names for chain events.
///
/// These are the names consumers address events by (the SSE `event:` line and
/// `?topics=` filtering), kept separate from [`ChainEvent`] so the payload
/// stays flat with the topic travelling out-of-band.
///
/// One enum for both surfaces, so a name means the same thing on each: every
/// Beacon API eventstream topic, plus the two ethlambda extensions lean serves
/// (`justified_checkpoint`, `aggregate`). [`FromStr`] parses all of them; which
/// ones a surface *accepts* is [`Topic::LEAN`] or [`Topic::BEACON`]. One beacon
/// name is accepted and never emitted: [`Topic::BlobSidecar`], which the node
/// has no producer for and the specification's last release still lists as a
/// valid subscription. `docs/rpc.md` has the table.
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
    /// Beacon: the canonical chain's finalized header changed, or the update
    /// proving it gained a supermajority.
    LightClientFinalityUpdate,
    /// Beacon: the last canonical header a sync committee signed changed.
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

    /// The topic's position in [`Topic::ALL`], which is not declaration
    /// order: the index of its channel on the [`EventBus`]. A compile-time
    /// check below holds the two together.
    pub const fn index(self) -> usize {
        match self {
            Topic::Head => 0,
            Topic::Block => 1,
            Topic::JustifiedCheckpoint => 2,
            Topic::FinalizedCheckpoint => 3,
            Topic::BlockGossip => 4,
            Topic::Attestation => 5,
            Topic::Aggregate => 6,
            Topic::ChainReorg => 7,
            Topic::DataColumnSidecar => 8,
            Topic::SingleAttestation => 9,
            Topic::VoluntaryExit => 10,
            Topic::BlsToExecutionChange => 11,
            Topic::ProposerSlashing => 12,
            Topic::AttesterSlashing => 13,
            Topic::ContributionAndProof => 14,
            Topic::LightClientFinalityUpdate => 15,
            Topic::LightClientOptimisticUpdate => 16,
            Topic::PayloadAttributes => 17,
            Topic::BlobSidecar => 18,
            Topic::HeadV2 => 19,
            Topic::ExecutionPayload => 20,
            Topic::ExecutionPayloadGossip => 21,
            Topic::ExecutionPayloadAvailable => 22,
            Topic::ExecutionPayloadBid => 23,
            Topic::PayloadAttestationMessage => 24,
            Topic::FastConfirmation => 25,
            Topic::ProposerPreferences => 26,
        }
    }

    /// Whether the topic can carry many events a slot (one per vote,
    /// aggregate, column, blob or bid), so its channel gets the bus's whole
    /// capacity where every other topic's (a handful of events a slot at
    /// most) gets at most [`LOW_RATE_TOPIC_CAPACITY`].
    ///
    /// `contribution_and_proof` is the busiest of the rest, a few dozen a
    /// slot (sixteen aggregators expected on each of the four sync
    /// subnets), and stays low-rate: every channel is allocated whole when
    /// the bus is built, and the low-rate ring still holds several slots of
    /// contributions.
    const fn is_high_rate(self) -> bool {
        matches!(
            self,
            Topic::Attestation
                | Topic::SingleAttestation
                | Topic::Aggregate
                | Topic::DataColumnSidecar
                | Topic::BlobSidecar
                | Topic::ExecutionPayloadBid
                | Topic::PayloadAttestationMessage
        )
    }

    /// The capacity of this topic's channel on a bus of `capacity`.
    const fn channel_capacity(self, capacity: usize) -> usize {
        if self.is_high_rate() || capacity <= LOW_RATE_TOPIC_CAPACITY {
            capacity
        } else {
            LOW_RATE_TOPIC_CAPACITY
        }
    }
}

/// How many topics there are, and so how many per-topic channels a bus holds.
const TOPIC_COUNT: usize = Topic::ALL.len();

// `Topic::index` is each topic's position in `Topic::ALL`: what makes it a
// valid index into the bus's per-topic arrays, and keeps `ALL` free of
// repeats.
const _: () = {
    let mut position = 0;
    while position < TOPIC_COUNT {
        assert!(
            Topic::ALL[position].index() == position,
            "Topic::index must be the topic's position in Topic::ALL"
        );
        position += 1;
    }
};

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
    ExecutionPayloadBid(Box<Versioned<gloas::SignedExecutionPayloadBid>>),
    /// Beacon `payload_attestation_message`.
    PayloadAttestationMessage(Versioned<gloas::PayloadAttestationMessage>),
    /// Beacon `proposer_preferences`.
    ProposerPreferences(Box<Versioned<gloas::SignedProposerPreferences>>),
    /// Beacon `single_attestation`: a subnet attestation passed the
    /// `beacon_attestation_{subnet_id}` rules. Boxed for the reason
    /// [`ChainEvent::BeaconAttestation`] is. It is also the highest-rate
    /// topic, so the clone is only made while a client is subscribed (p2p
    /// asks [`EventBus::has_subscribers`] through its gossip-event sink,
    /// which counts a subscriber to any topic), and it travels on a channel
    /// of its own, so a subscriber to other topics is never woken by it.
    SingleAttestation(Box<electra::SingleAttestation>),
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
    /// Beacon `contribution_and_proof`: a contribution passed the
    /// `sync_committee_contribution_and_proof` rules, from gossip or
    /// `POST /eth/v1/validator/contribution_and_proofs`. The container as is,
    /// with no version wrapper, like the operation events, and boxed for the
    /// reason [`ChainEvent::BeaconAttestation`] is.
    BeaconContributionAndProof(Box<altair::SignedContributionAndProof>),
    /// Beacon `light_client_finality_update`, as its JSON payload
    /// (`{"version":"…","data":{…}}`): the bytes the light client endpoints
    /// serve, encoded once when the update was collected. See
    /// [`ChainEvent::encoded_json`].
    LightClientFinalityUpdate(#[serde(serialize_with = "already_encoded")] Bytes),
    /// Beacon `light_client_optimistic_update`, as its JSON payload, like
    /// [`ChainEvent::LightClientFinalityUpdate`].
    LightClientOptimisticUpdate(#[serde(serialize_with = "already_encoded")] Bytes),
}

/// Refuses to serialize a payload that is JSON already: a serializer could only
/// write it as a string or a list of numbers, neither of which is the payload.
/// [`SharedEvent`] sends those bytes as they are and never gets here.
fn already_encoded<S: serde::Serializer>(_: &Bytes, _: S) -> Result<S::Ok, S::Error> {
    Err(serde::ser::Error::custom(
        "the event is encoded already: read ChainEvent::encoded_json",
    ))
}

impl ChainEvent {
    /// The event's JSON payload, for the events that carry it ready-made.
    pub fn encoded_json(&self) -> Option<&Bytes> {
        match self {
            ChainEvent::LightClientFinalityUpdate(json)
            | ChainEvent::LightClientOptimisticUpdate(json) => Some(json),
            _ => None,
        }
    }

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
            ChainEvent::SingleAttestation(_) => Topic::SingleAttestation,
            ChainEvent::VoluntaryExit(_) => Topic::VoluntaryExit,
            ChainEvent::ProposerSlashing(_) => Topic::ProposerSlashing,
            ChainEvent::AttesterSlashing(_) => Topic::AttesterSlashing,
            ChainEvent::BlsToExecutionChange(_) => Topic::BlsToExecutionChange,
            ChainEvent::BeaconContributionAndProof(_) => Topic::ContributionAndProof,
            ChainEvent::LightClientFinalityUpdate(_) => Topic::LightClientFinalityUpdate,
            ChainEvent::LightClientOptimisticUpdate(_) => Topic::LightClientOptimisticUpdate,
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

/// Capacity of the chain-event broadcast channels: the every-event channel
/// behind [`EventBus::subscribe`], and each high-rate topic's own (see
/// [`Topic::is_high_rate`]).
///
/// Chosen so a briefly-stalled subscriber is skipped past (lagged) rather than
/// back-pressuring the actor. Lagged subscribers re-sync via the blocks
/// endpoints.
///
/// Each topic has its own ring (see [`EventBus`]), so the window a slow
/// subscriber can tolerate is `capacity / rate` of the topics it asked for:
/// the high-rate `attestation`, `single_attestation` and `aggregate` events
/// (roughly one per validator per slot) cannot crowd a `head` subscriber's
/// history out. Sized for a few minutes of history at devnet
/// validator counts.
const CHAIN_EVENT_CHANNEL_CAPACITY: usize = 8192;

/// The most events a low-rate topic's channel holds: a handful of events a
/// slot at most, so this is many epochs of history (several slots for
/// `contribution_and_proof`, the busiest of them), and a ring sized for the
/// high-rate topics would only hold memory.
const LOW_RATE_TOPIC_CAPACITY: usize = 512;

/// Cloneable handle to the chain-event broadcast channels.
///
/// What `main` builds and hands out: the HTTP server subscribes through a
/// clone, and [`crate::BlockChainServer`] publishes through the one it wraps
/// in its [`ChainEvents`] (never `Option`, never threaded into `store.rs`).
/// Call sites that must stay eventless (spec tests, `test_driver.rs`) simply
/// never construct a live bus.
///
/// Every topic has a channel of its own, so a subscriber is woken only by
/// the topics it asked for ([`EventBus::subscribe_topics`]): a `head`
/// subscriber neither wakes for, nor lags behind, a burst of attestations.
/// One more channel carries every event, for [`EventBus::subscribe`]. An
/// event goes only to the channels that have a receiver, and is not built
/// into a [`SharedEvent`] at all when none has.
#[derive(Clone)]
pub struct EventBus {
    channels: Arc<Channels>,
}

/// The channels every clone of one [`EventBus`] shares.
struct Channels {
    /// Every event, whatever its topic.
    all: broadcast::Sender<SharedEvent>,
    /// One channel per topic, at [`Topic::index`].
    by_topic: [broadcast::Sender<SharedEvent>; TOPIC_COUNT],
    /// How many live [`TopicSubscription`]s name each topic, at
    /// [`Topic::index`]: what [`EventBus::has_subscribers_for`] reads instead
    /// of locking the topic's channel. In an `Arc` of its own, so a
    /// subscription that counts itself here does not keep the senders, and
    /// with them its own receivers, open.
    subscriptions: Arc<[AtomicUsize; TOPIC_COUNT]>,
    /// How many live every-event receivers ([`EventReceiver`],
    /// [`SharedEventReceiver`]) there are: read for the same reason, since
    /// `all`'s receiver count takes its channel's lock. In an `Arc` of its own
    /// for the same reason too.
    all_subscriptions: Arc<AtomicUsize>,
    /// The next event's [`SharedEvent::seq`], held while that event is sent,
    /// so events enter every channel in the order of their numbers.
    next_seq: Mutex<u64>,
}

/// One emitted event as every subscriber receives it: behind an `Arc`, so the
/// ring buffer and each receiver hold a pointer rather than a copy of the
/// payload, with its topic beside it, and its encodings made at most once, by
/// the first subscriber that wants each, however many want it.
#[derive(Clone)]
pub struct SharedEvent(Arc<SharedEventInner>);

struct SharedEventInner {
    topic: Topic,
    /// The order the bus emitted it in, across every topic.
    seq: u64,
    event: ChainEvent,
    /// `None` once encoding was tried and failed.
    json: OnceLock<Option<Arc<str>>>,
    /// The whole SSE frame; `None` once encoding was tried and failed.
    sse_frame: OnceLock<Option<Arc<[u8]>>>,
}

impl SharedEvent {
    fn new(event: ChainEvent, seq: u64) -> Self {
        Self(Arc::new(SharedEventInner {
            topic: event.topic(),
            seq,
            event,
            json: OnceLock::new(),
            sse_frame: OnceLock::new(),
        }))
    }

    pub fn topic(&self) -> Topic {
        self.0.topic
    }

    /// The event's place in the order the bus emitted every event, whatever
    /// its topic: a later emission has a higher number. Events emitted one
    /// after the other (a `block` then the `head` it made) are numbered in
    /// that order; events emitted concurrently from different threads are
    /// numbered in whichever order they took a number.
    pub fn seq(&self) -> u64 {
        self.0.seq
    }

    pub fn event(&self) -> &ChainEvent {
        &self.0.event
    }

    /// The event's encoded payload: `encode`'s answer the first time any
    /// subscriber asks, shared after that, so however many subscribers want
    /// it, it is encoded once. `None` when the event does not encode.
    ///
    /// Every subscriber asks for the same encoding (the event stream's JSON
    /// `data:` line), which is what makes caching the first answer sound. An
    /// event that carries its JSON ([`ChainEvent::encoded_json`]) answers with
    /// that, and `encode` is never called.
    pub fn encoded_with(
        &self,
        encode: impl FnOnce(&ChainEvent) -> Option<String>,
    ) -> Option<Arc<str>> {
        self.0
            .json
            .get_or_init(|| match self.0.event.encoded_json() {
                Some(json) => std::str::from_utf8(json).ok().map(Arc::from),
                None => encode(&self.0.event).map(Arc::from),
            })
            .clone()
    }

    /// The event as one complete SSE frame, `event: <topic>\ndata:
    /// <payload>\n\n`, with `encode`'s answer as the payload: framed the
    /// first time any subscriber asks and shared after that, so however many
    /// subscribers stream it, it is encoded and framed once and each writes
    /// the same bytes. `None` when the event does not encode.
    ///
    /// Every subscriber asks for the same encoding (the event stream's JSON
    /// payload), which is what makes caching the first answer sound. An event
    /// that carries its JSON ([`ChainEvent::encoded_json`]) is framed around
    /// that, and `encode` is never called. The framing is [`sse_frame`]'s.
    pub fn sse_frame_with(
        &self,
        encode: impl FnOnce(&ChainEvent) -> Option<String>,
    ) -> Option<Arc<[u8]>> {
        self.0
            .sse_frame
            .get_or_init(|| {
                let topic = self.0.topic.as_str();
                let frame = match self.0.event.encoded_json() {
                    Some(json) => sse_frame(topic, std::str::from_utf8(json).ok()?),
                    None => sse_frame(topic, &encode(&self.0.event)?),
                };
                Some(Arc::from(frame))
            })
            .clone()
    }
}

/// `data` framed as one server-sent event named `event`: `event: <event>\n`,
/// then `data: <data>\n`, then the blank line that ends the event. Byte for
/// byte what axum's `Event::default().event(event).data(data)` writes.
///
/// A line break inside `data` would end its field early, so each `\n` or `\r`
/// is kept and followed by a new `data: ` prefix, which a client's parser
/// joins back into the one payload; JSON never carries one raw, so the
/// payload is otherwise copied whole. An empty `data` writes no `data:` line.
fn sse_frame(event: &str, data: &str) -> Vec<u8> {
    const EVENT: &[u8] = b"event: ";
    const DATA: &[u8] = b"data: ";
    const LINE_BREAKS: [char; 2] = ['\r', '\n'];
    let mut frame = Vec::with_capacity(EVENT.len() + event.len() + DATA.len() + data.len() + 3);
    frame.extend_from_slice(EVENT);
    frame.extend_from_slice(event.as_bytes());
    frame.push(b'\n');
    if !data.is_empty() {
        frame.extend_from_slice(DATA);
        if data.contains(LINE_BREAKS) {
            for line in data.split_inclusive(LINE_BREAKS) {
                frame.extend_from_slice(line.as_bytes());
                if line.ends_with(LINE_BREAKS) {
                    frame.extend_from_slice(DATA);
                }
            }
        } else {
            frame.extend_from_slice(data.as_bytes());
        }
        frame.push(b'\n');
    }
    frame.push(b'\n');
    frame
}

/// A receiver that hands out each event as an owned [`ChainEvent`], for the
/// consumers that want the value itself rather than the shared form (the
/// actor's own tests among them). The event stream reads a
/// [`TopicSubscription`] instead, which copies nothing.
pub struct EventReceiver(SharedEventReceiver);

impl EventReceiver {
    pub async fn recv(&mut self) -> Result<ChainEvent, broadcast::error::RecvError> {
        self.0.recv().await.map(|shared| shared.event().clone())
    }

    pub fn try_recv(&mut self) -> Result<ChainEvent, broadcast::error::TryRecvError> {
        self.0.try_recv().map(|shared| shared.event().clone())
    }
}

/// A receiver of every event in the shared form, counted in
/// [`Channels::all_subscriptions`] until it is dropped.
pub struct SharedEventReceiver {
    receiver: broadcast::Receiver<SharedEvent>,
    /// Declared after `receiver`, so the count drops only once it is gone:
    /// [`EventBus::has_subscribers_for`] never answers no while it can still
    /// receive.
    _counted: CountedAll,
}

impl SharedEventReceiver {
    pub async fn recv(&mut self) -> Result<SharedEvent, broadcast::error::RecvError> {
        self.receiver.recv().await
    }

    pub fn try_recv(&mut self) -> Result<SharedEvent, broadcast::error::TryRecvError> {
        self.receiver.try_recv()
    }
}

/// An every-event receiver, counted in [`Channels::all_subscriptions`] until
/// it is dropped.
struct CountedAll(Arc<AtomicUsize>);

impl Drop for CountedAll {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What [`TopicSubscription::poll_recv`] hands out.
#[derive(Clone)]
pub enum Received {
    /// The next event, in the order the bus emitted them.
    Event(SharedEvent),
    /// One of the subscription's topics fell behind: its channel overwrote
    /// this many events the subscriber never read.
    Lagged(u64),
}

/// A pending `recv` on one topic's receiver, which it owns and hands back
/// with the result.
type RecvOutcome = (
    Result<SharedEvent, RecvError>,
    broadcast::Receiver<SharedEvent>,
);

async fn recv_owned(mut receiver: broadcast::Receiver<SharedEvent>) -> RecvOutcome {
    let result = receiver.recv().await;
    (result, receiver)
}

/// One subscribed topic's channel, read through a `recv` that stays pending
/// across polls (so the channel wakes the subscriber) and is restarted in
/// the same allocation after each event.
struct TopicReceiver {
    next: ReusableBoxFuture<'static, RecvOutcome>,
    /// The next event, received but not handed out yet: kept until it is
    /// the earliest any of the subscription's topics holds.
    peeked: Option<SharedEvent>,
    /// Every sender is gone, so nothing more arrives.
    closed: bool,
}

impl TopicReceiver {
    fn new(receiver: broadcast::Receiver<SharedEvent>) -> Self {
        Self {
            next: ReusableBoxFuture::new(recv_owned(receiver)),
            peeked: None,
            closed: false,
        }
    }

    /// Receive into `peeked` if it is empty and an event is waiting, never
    /// waiting for one (a pending channel keeps `cx`'s waker). A gap in the
    /// channel is handed back instead of stored, so the caller reports it
    /// ahead of the events after it.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Option<u64> {
        if self.peeked.is_some() || self.closed {
            return None;
        }
        let Poll::Ready((result, receiver)) = self.next.poll(cx) else {
            return None;
        };
        match result {
            Ok(event) => self.peeked = Some(event),
            Err(RecvError::Lagged(skipped)) => {
                self.next.set(recv_owned(receiver));
                return Some(skipped);
            }
            // The completed `recv` is never polled again: `closed` guards it.
            Err(RecvError::Closed) => {
                self.closed = true;
                return None;
            }
        }
        self.next.set(recv_owned(receiver));
        None
    }

    /// [`Self::poll_fill`] outside tokio's cooperative budget, so an event
    /// already in the channel is received even when the task has spent its
    /// budget (an exhausted budget makes the receive answer `Pending`).
    /// [`TopicSubscription::poll_recv`] charges the budget once per call
    /// instead.
    fn poll_fill_unconstrained(&mut self, cx: &mut Context<'_>) -> Option<u64> {
        let fill =
            tokio::task::unconstrained(std::future::poll_fn(|cx| Poll::Ready(self.poll_fill(cx))));
        match std::pin::pin!(fill).poll(cx) {
            Poll::Ready(skipped) => skipped,
            Poll::Pending => None,
        }
    }
}

/// A subscription's topics, counted in [`Channels::subscriptions`] until it
/// is dropped.
struct CountedTopics {
    subscriptions: Arc<[AtomicUsize; TOPIC_COUNT]>,
    /// The subscribed topics' [`Topic::index`]es, each once.
    indices: Vec<usize>,
}

impl Drop for CountedTopics {
    fn drop(&mut self) {
        for &index in &self.indices {
            if let Some(count) = self.subscriptions.get(index) {
                count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

/// Several topics' channels read as one stream of events, in the order the
/// bus emitted them ([`SharedEvent::seq`]): what [`EventBus::subscribe_topics`]
/// hands out.
///
/// Each topic keeps its own channel, so a topic the subscriber did not ask
/// for never wakes it and never makes it lag. Across its own topics the
/// order is kept by holding each topic's next event until it is the
/// earliest of those already received: a `block` is handed out before the
/// `head` it made, however the two channels are polled.
pub struct TopicSubscription {
    receivers: Vec<TopicReceiver>,
    /// Declared after `receivers`, so the count drops only once they are
    /// gone: [`EventBus::has_subscribers_for`] never answers no while one of
    /// them can still receive.
    _counted: CountedTopics,
}

impl TopicSubscription {
    /// The next event across the subscribed topics, or a gap one of them
    /// fell into, if any is waiting; `Pending` (with `cx`'s waker kept by
    /// every topic) when none is, and `Ready(None)` once every topic's
    /// channel has closed.
    ///
    /// The event handed out is the earliest the subscription holds, and one
    /// publisher's events come out in the order it emitted them. Topics are
    /// polled one after another, so a topic can be found empty just before
    /// its publisher sends to it and then to a topic polled after it (a
    /// `block`, then its `head`). So whenever the subscription holds an
    /// event while one of its open topics is empty, every empty topic is
    /// polled once more before choosing: the publisher's earlier send
    /// happened before the later one already received, so the second look
    /// finds it. An event still on its way from another thread, emitted
    /// earlier by a different publisher, can still be delivered later:
    /// across concurrent emitters the order is whatever their sends make it.
    ///
    /// Each call spends one unit of tokio's cooperative budget, taken up
    /// front: with the budget spent it answers `Pending` and wakes the task
    /// at once, so a loop over busy topics yields to the executor like any
    /// tokio receive. Past that gate both passes receive outside the budget,
    /// since a receive that ran out of it would read a channel holding
    /// events as empty and could hide a `block` behind its `head` mid-merge.
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Received>> {
        let coop = std::task::ready!(tokio::task::coop::poll_proceed(cx));
        for receiver in &mut self.receivers {
            if let Some(skipped) = receiver.poll_fill_unconstrained(cx) {
                coop.made_progress();
                return Poll::Ready(Some(Received::Lagged(skipped)));
            }
        }
        let holds_an_event = self
            .receivers
            .iter()
            .any(|receiver| receiver.peeked.is_some());
        let has_an_empty_topic = self
            .receivers
            .iter()
            .any(|receiver| receiver.peeked.is_none() && !receiver.closed);
        if holds_an_event && has_an_empty_topic {
            for receiver in &mut self.receivers {
                if let Some(skipped) = receiver.poll_fill_unconstrained(cx) {
                    coop.made_progress();
                    return Poll::Ready(Some(Received::Lagged(skipped)));
                }
            }
        }
        let earliest = self
            .receivers
            .iter_mut()
            .filter_map(|receiver| Some((receiver.peeked.as_ref()?.seq(), receiver)))
            .min_by_key(|(seq, _)| *seq)
            .and_then(|(_, receiver)| receiver.peeked.take());
        match earliest {
            Some(event) => {
                coop.made_progress();
                Poll::Ready(Some(Received::Event(event)))
            }
            None if self.receivers.iter().all(|receiver| receiver.closed) => Poll::Ready(None),
            None => Poll::Pending,
        }
    }

    /// [`Self::poll_recv`], waiting for an event, a gap, or the end.
    pub async fn recv(&mut self) -> Option<Received> {
        std::future::poll_fn(|cx| self.poll_recv(cx)).await
    }
}

impl EventBus {
    /// A bus whose high-rate topics, and the every-event channel, hold
    /// `capacity` events each, and whose other topics hold
    /// `capacity.min(`[`LOW_RATE_TOPIC_CAPACITY`]`)`. A zero `capacity` is
    /// taken as one, since a channel cannot hold none.
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let by_topic = std::array::from_fn(|index| {
            let capacity = Topic::ALL
                .get(index)
                .map_or(capacity, |topic| topic.channel_capacity(capacity));
            broadcast::channel(capacity).0
        });
        Self {
            channels: Arc::new(Channels {
                all: broadcast::channel(capacity).0,
                by_topic,
                subscriptions: Arc::new(std::array::from_fn(|_| AtomicUsize::new(0))),
                all_subscriptions: Arc::new(AtomicUsize::new(0)),
                next_seq: Mutex::new(0),
            }),
        }
    }

    /// Publish an event to every current subscriber of its topic, and to
    /// every every-event receiver.
    ///
    /// Never waits on a subscriber, never fails: without a receiver for it
    /// this is a no-op that builds nothing, and a send error (every
    /// subscriber dropped since the check) is ignored.
    ///
    /// The event's sequence number is taken and the event sent under one
    /// lock, so concurrent emitters enter every channel in sequence order: a
    /// number taken by one emitter can never reach a channel after a higher
    /// number another emitter took later. An emitter waits at most for
    /// another's sends, which only copy a pointer into each ring buffer.
    pub fn emit(&self, event: ChainEvent) {
        self.emit_numbered(event, |_| {});
    }

    /// [`Self::emit`], calling `numbered` with the event's sequence number
    /// once it is taken and before the event is sent, under the same lock.
    /// Only a test needs the hook: `emit` passes one that does nothing.
    fn emit_numbered(&self, event: ChainEvent, numbered: impl FnOnce(u64)) {
        let topic = event.topic();
        let topic_tx = self
            .channels
            .by_topic
            .get(topic.index())
            .filter(|tx| tx.receiver_count() > 0);
        let all_tx = Some(&self.channels.all).filter(|tx| tx.receiver_count() > 0);
        if topic_tx.is_none() && all_tx.is_none() {
            return;
        }
        let mut next_seq = self
            .channels
            .next_seq
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let seq = *next_seq;
        *next_seq = seq.wrapping_add(1);
        numbered(seq);
        let shared = SharedEvent::new(event, seq);
        match (topic_tx, all_tx) {
            (Some(topic_tx), Some(all_tx)) => {
                let _ = all_tx.send(shared.clone());
                let _ = topic_tx.send(shared);
            }
            (Some(tx), None) | (None, Some(tx)) => {
                let _ = tx.send(shared);
            }
            (None, None) => {}
        }
        drop(next_seq);
    }

    /// Subscribe a new receiver observing every event emitted from now on,
    /// as owned values.
    pub fn subscribe(&self) -> EventReceiver {
        EventReceiver(self.subscribe_shared())
    }

    /// Subscribe a new receiver observing every event emitted from now on, in
    /// the shared form.
    pub fn subscribe_shared(&self) -> SharedEventReceiver {
        // Counted before the receiver exists, so `has_subscribers_for` never
        // answers no while it can receive.
        let all_subscriptions = &self.channels.all_subscriptions;
        all_subscriptions.fetch_add(1, Ordering::Relaxed);
        let counted = CountedAll(Arc::clone(all_subscriptions));
        SharedEventReceiver {
            receiver: self.channels.all.subscribe(),
            _counted: counted,
        }
    }

    /// Subscribe to `topics` alone, from now on, read as one stream in
    /// emission order (see [`TopicSubscription`]). A topic named twice is
    /// subscribed once.
    pub fn subscribe_topics(&self, topics: &[Topic]) -> TopicSubscription {
        let mut indices: Vec<usize> = Vec::with_capacity(topics.len());
        for topic in topics {
            let index = topic.index();
            if index < TOPIC_COUNT && !indices.contains(&index) {
                indices.push(index);
            }
        }
        // Counted before any receiver exists, so `has_subscribers_for` never
        // answers no while one can receive.
        for &index in &indices {
            if let Some(count) = self.channels.subscriptions.get(index) {
                count.fetch_add(1, Ordering::Relaxed);
            }
        }
        let receivers = indices
            .iter()
            .filter_map(|&index| self.channels.by_topic.get(index))
            .map(|tx| TopicReceiver::new(tx.subscribe()))
            .collect();
        TopicSubscription {
            receivers,
            _counted: CountedTopics {
                subscriptions: Arc::clone(&self.channels.subscriptions),
                indices,
            },
        }
    }

    /// Whether anything would receive an event of `topic`: a subscription
    /// naming it, or an every-event receiver.
    ///
    /// For emission sites whose payload costs something to build (a block
    /// root, a clone of an aggregate): asking first lets a node with no such
    /// subscriber skip that work, where `emit` alone would build the payload
    /// only to drop it. A subscriber to other topics alone does not count.
    pub fn has_subscribers_for(&self, topic: Topic) -> bool {
        self.channels
            .subscriptions
            .get(topic.index())
            .is_some_and(|count| count.load(Ordering::Relaxed) > 0)
            || self.has_every_event_receivers()
    }

    /// Whether anything is subscribed at all, to any topic.
    ///
    /// For emission sites that build several topics' events at once, or
    /// whose topic is not known before the payload is: any subscriber
    /// counts, whatever topics it asked for. A site emitting one topic asks
    /// [`EventBus::has_subscribers_for`] instead.
    pub fn has_subscribers(&self) -> bool {
        self.channels
            .subscriptions
            .iter()
            .any(|count| count.load(Ordering::Relaxed) > 0)
            || self.has_every_event_receivers()
    }

    /// Whether an every-event receiver is live, read off its counter rather
    /// than the channel, whose receiver count takes the channel's lock.
    fn has_every_event_receivers(&self) -> bool {
        self.channels.all_subscriptions.load(Ordering::Relaxed) > 0
    }
}

impl GossipEventSink for EventBus {
    fn has_subscribers(&self) -> bool {
        EventBus::has_subscribers(self)
    }

    fn has_subscribers_for(&self, kind: GossipEventKind) -> bool {
        EventBus::has_subscribers_for(self, gossip_event_topic(kind))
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
            GossipEvent::ExecutionPayloadBid(bid) => {
                ChainEvent::ExecutionPayloadBid(Box::new(Versioned::gloas(*bid)))
            }
            GossipEvent::PayloadAttestationMessage(message) => {
                ChainEvent::PayloadAttestationMessage(Versioned::gloas(message))
            }
            GossipEvent::ProposerPreferences(preferences) => {
                ChainEvent::ProposerPreferences(Box::new(Versioned::gloas(*preferences)))
            }
            GossipEvent::SingleAttestation(attestation) => {
                ChainEvent::SingleAttestation(attestation)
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
            },
            GossipEvent::ContributionAndProof(signed) => {
                ChainEvent::BeaconContributionAndProof(signed)
            }
        };
        EventBus::emit(self, event);
    }
}

/// The topic a [`GossipEvent`] of `kind` goes out on: the one
/// [`GossipEventSink::emit`]'s conversion gives its [`ChainEvent`].
fn gossip_event_topic(kind: GossipEventKind) -> Topic {
    match kind {
        GossipEventKind::ExecutionPayloadGossip => Topic::ExecutionPayloadGossip,
        GossipEventKind::ExecutionPayloadBid => Topic::ExecutionPayloadBid,
        GossipEventKind::PayloadAttestationMessage => Topic::PayloadAttestationMessage,
        GossipEventKind::ProposerPreferences => Topic::ProposerPreferences,
        GossipEventKind::SingleAttestation => Topic::SingleAttestation,
        GossipEventKind::VoluntaryExit => Topic::VoluntaryExit,
        GossipEventKind::ProposerSlashing => Topic::ProposerSlashing,
        GossipEventKind::AttesterSlashing => Topic::AttesterSlashing,
        GossipEventKind::BlsToExecutionChange => Topic::BlsToExecutionChange,
        GossipEventKind::ContributionAndProof => Topic::ContributionAndProof,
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
    /// The justified and finalized checkpoints the last `Checkpoint` line
    /// named (beacon only; see [`Self::log_beacon_checkpoint_move`]). Apart
    /// from the view, which moves only when the head is recomputed: a beacon
    /// import cascade moves the checkpoints block by block before that.
    logged_checkpoints: (Checkpoint, Checkpoint),
}

impl ChainEvents {
    /// Wrap `bus`, with the view starting at `store`'s current head and
    /// checkpoints, so the first diff reports only what moves after the actor
    /// starts.
    ///
    /// The vitals hear of that starting head at once ([`observe_head`]), so
    /// `node_state.json` names it before the head first moves.
    pub(crate) fn new(bus: EventBus, store: &Store) -> Self {
        let view = EventView::capture(store);
        observe_head(store, &view);
        let logged_checkpoints = (view.justified, view.finalized);
        Self {
            bus,
            view,
            logged_checkpoints,
        }
    }

    /// Beacon: logs a `Checkpoint` line when the store's justified or
    /// finalized checkpoint is not the pair the last one named, so each move
    /// gets one line, whichever call sees it first.
    ///
    /// Called after every block an import cascade imports, since a beacon
    /// block moves the checkpoints in its own `fork_choice::on_block` and a
    /// cascade can cross several moves before the head recompute that ends
    /// it, and from [`Self::publish_beacon_changes`], for the moves made
    /// elsewhere (a tick's epoch-boundary pull-up). Its `head` is the head
    /// fork choice last recorded, not the block being imported, which may
    /// never become the head. Lean logs its checkpoints in the state
    /// transition (`Checkpoint justified`, `Checkpoint finalized`), so
    /// nothing is logged here for it.
    pub(crate) fn log_beacon_checkpoint_move(&mut self, store: &Store) {
        if store.chain() != Chain::Beacon {
            return;
        }
        let (Ok(justified), Ok(finalized)) = (store.latest_justified(), store.latest_finalized())
        else {
            return;
        };
        if (justified, finalized) == self.logged_checkpoints {
            return;
        }
        self.logged_checkpoints = (justified, finalized);
        let head = store
            .head()
            .ok()
            .and_then(|head| block_link(store, &head).ok().flatten())
            .map(|(slot, _)| slot);
        info!(
            head,
            justified = justified.slot,
            finalized = finalized.slot,
            finalized_root = %ShortRoot(&finalized.root.0),
            "Checkpoint"
        );
    }

    #[cfg(test)]
    pub(crate) fn subscribe(&self) -> EventReceiver {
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
    ///
    /// A checkpoint move no import already logged is logged here, with or
    /// without a subscriber ([`Self::log_beacon_checkpoint_move`]).
    pub(crate) fn publish_beacon_changes(&mut self, store: &Store, wall_clock_slot: u64) {
        let previous = self.advance_view(store);
        self.log_beacon_checkpoint_move(store);
        let Some(previous) = previous else {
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

    /// Beacon `light_client_finality_update` and
    /// `light_client_optimistic_update`, as the collector called for them once
    /// the updates they carry were readable.
    pub(crate) fn publish_light_client(&self, events: Vec<ChainEvent>) {
        for event in events {
            self.bus.emit(event);
        }
    }

    /// Move the view to `store`'s current values, whether or not anything is
    /// emitted, and hand back the previous one when there is a subscriber to
    /// report the difference to.
    ///
    /// The move is reported to the vitals, and a reorg logged as
    /// `W-FORK-001`, before the subscriber gate: an SSE stream nobody listens
    /// to must not hide a reorg or freeze `node_state.json`.
    fn advance_view(&mut self, store: &Store) -> Option<EventView> {
        let previous = std::mem::replace(&mut self.view, EventView::capture(store));
        observe_view(store, &previous, &self.view);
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
        if !self.bus.has_subscribers_for(Topic::ExecutionPayload)
            && !self
                .bus
                .has_subscribers_for(Topic::ExecutionPayloadAvailable)
        {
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
        if announcement == BlockAnnouncement::Silent
            || !self.bus.has_subscribers_for(Topic::BlockGossip)
        {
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
        if !self.bus.has_subscribers_for(Topic::Attestation) {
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
        if !self.bus.has_subscribers_for(Topic::Attestation) {
            return;
        }
        let attestation = BeaconAttestationEvent::from(aggregate);
        self.bus
            .emit(ChainEvent::BeaconAttestation(Box::new(attestation)));
    }

    /// Whether anything would receive a `topic` event: see
    /// [`EventBus::has_subscribers_for`].
    pub(crate) fn has_subscribers_for(&self, topic: Topic) -> bool {
        self.bus.has_subscribers_for(topic)
    }

    /// Whether anything listens for `payload_attributes`: a subscription
    /// naming that topic, or an every-event receiver, never a subscriber to
    /// other topics alone. The one answer the payload attributes' guards
    /// read: whether to compute them for a listener when no payload build
    /// needs them, and whether to publish an event at once or hold it for
    /// the first listener.
    pub(crate) fn listens_for_payload_attributes(&self) -> bool {
        self.has_subscribers_for(Topic::PayloadAttributes)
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
/// recency. The window is a whole mainnet epoch because a head lagging the
/// clock by several slots is ordinary here during multi-slot catch-up ticks,
/// and such a head is still the live one.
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
/// reads per diff, plus, when the view moved, the vitals' `LiveChain` point
/// reads ([`observe_view`]: two for a head that advanced, a few more for a
/// reorg, and a beacon head's optimistic status). Its block stays readable:
/// neither chain prunes `Table::BlockHeaders`, and an invalidated beacon
/// branch loses only its `LiveChain` rows.
struct EventView {
    head: H256,
    /// The head's slot and parent root, read when the view was taken, so a
    /// later diff still knows where the previous head sat after its
    /// `LiveChain` row is gone (an execution client invalidated its branch).
    head_entry: Option<(u64, H256)>,
    /// The head node's payload status as recorded for `head` (beacon only).
    ///
    /// `None` on lean, and on beacon only in the view taken when the actor
    /// starts, before fork choice first runs. `fork_choice::get_head`, the one
    /// runtime writer of the beacon head, records the status with its root
    /// before it moves the head row, so a view taken after any head move
    /// holds that head's status.
    payload_status: Option<PayloadStatus>,
    /// Published on lean only, since beacon has no justified-checkpoint topic;
    /// reported to the vitals on both ([`observe_view`]).
    justified: Checkpoint,
    finalized: Checkpoint,
}

impl EventView {
    fn capture(store: &Store) -> Self {
        let head = store.head().expect("head block exists");
        Self {
            head,
            head_entry: block_link(store, &head).ok().flatten(),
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

/// Parent links [`observe_view`] follows from a new head looking for the
/// previous one. A head that moved further at once (range sync hands blocks
/// over a batch at a time) is not judged: that is catch-up, not a reorg.
const MAX_DESCENT_STEPS: usize = 256;

/// `root`'s slot and parent root: its `LiveChain` row, or, when the row is
/// gone (an invalidated branch loses only its `LiveChain` rows), its block's
/// own `Table::BlockHeaders` row read header-only ([`Store::try_block_link`]:
/// no block decoded, no panic), which neither chain prunes. `Ok(None)` when
/// no block is stored under `root`, `Err` when its row could not be read.
fn block_link(store: &Store, root: &H256) -> Result<Option<(u64, H256)>, ()> {
    if let Some(link) = store.live_chain_entry(root) {
        return Ok(Some(link));
    }
    store.try_block_link(root).map_err(|_| ())
}

/// Reports a view change to the vitals and logs a reorg as `W-FORK-001`.
///
/// Nothing is read when the view did not change. Otherwise the reads are
/// point reads of `LiveChain` (`Store::live_chain_entry`), and a block's
/// header only for a block whose row is gone: the common case, a new head
/// whose parent is the previous head, costs two. On beacon a head or
/// payload-status change also asks whether the head is optimistic, the way
/// the Beacon API's node endpoints do ([`head_node_is_optimistic`]).
///
/// A reorg is logged with `depth` and `depth_kind` (see [`ReorgDepth`]), and
/// reported to the vitals with the depth measured, exact or a bound; one the
/// walk could not measure at all is logged `depth_kind = "unknown"` with no
/// `depth`, which the flight recorder takes as possibly deep.
fn observe_view(store: &Store, previous: &EventView, current: &EventView) {
    let head_moved = current.head != previous.head;
    let payload_moved = current.payload_status != previous.payload_status;
    if !head_moved
        && !payload_moved
        && current.justified == previous.justified
        && current.finalized == previous.finalized
    {
        return;
    }
    let Some((head_slot, _)) = current.head_entry else {
        return;
    };
    if head_moved && let Some((depth, old_slot)) = reorg_depth(store, previous, current.head) {
        ethlambda_logging::observe::reorg(depth);
        let depth_kind = depth.kind();
        let depth = depth.measured();
        warn!(
            code = "W-FORK-001",
            slot = head_slot,
            depth,
            depth_kind,
            old_head_slot = old_slot,
            old_head = %ShortRoot(&previous.head.0),
            new_head = %ShortRoot(&current.head.0),
            corr_id = %ethlambda_logging::block_corr_id(&format!("{:x}", current.head)),
            "Chain reorganized"
        );
    }
    if head_moved || payload_moved {
        observe_optimism(store, current, head_slot);
    }
    publish_head_observation(store, current, head_slot);
}

/// Reports `view`'s head to the vitals, as [`observe_view`] does after a
/// move: the starting head, before anything moved.
fn observe_head(store: &Store, view: &EventView) {
    let Some((head_slot, _)) = view.head_entry else {
        return;
    };
    observe_optimism(store, view, head_slot);
    publish_head_observation(store, view, head_slot);
}

/// Re-reads whether the current head is optimistic and tells the vitals.
/// For a verdict that changes it without moving the head (a
/// `forkchoiceUpdated` answer marking the head validated, or optimistic
/// again), which no view diff sees.
pub(crate) fn observe_head_optimism(store: &Store) {
    let Ok(head) = store.head() else {
        return;
    };
    let view = EventView {
        head,
        head_entry: block_link(store, &head).ok().flatten(),
        payload_status: store.head_payload_status(),
        justified: Checkpoint::default(),
        finalized: Checkpoint::default(),
    };
    if let Some((head_slot, _)) = view.head_entry {
        observe_optimism(store, &view, head_slot);
    }
}

/// On beacon, whether `view`'s head is optimistic, to the vitals.
fn observe_optimism(store: &Store, view: &EventView, head_slot: u64) {
    if store.chain() != Chain::Beacon {
        return;
    }
    let fork = store
        .config()
        .fork_at_epoch(compute_epoch_at_slot(head_slot));
    let optimistic = head_node_is_optimistic(store, view.head, fork, view.payload_status);
    // Logged when it changes, whatever the sync gate says (the status
    // heartbeat that also carries it is quiet while the node syncs), so a
    // reader of the logs closes an optimistic period at the moment the head
    // was validated, not at the next heartbeat or the end of the run.
    if ethlambda_logging::observe::head_optimistic(optimistic) {
        info!(
            event_id = HEAD_OPTIMISM_CHANGED,
            head_slot,
            head_root = %ShortRoot(&view.head.0),
            optimistic,
            corr_id = %ethlambda_logging::block_corr_id(&format!("{:x}", view.head)),
            "Head optimism changed"
        );
    }
}

/// The event id of the line logged when the head becomes optimistic or is
/// validated ([`observe_optimism`]).
const HEAD_OPTIMISM_CHANGED: &str = "beacon.head_optimistic_changed";

fn publish_head_observation(store: &Store, view: &EventView, head_slot: u64) {
    let beacon = store.chain() == Chain::Beacon;
    let checkpoint = |checkpoint: Checkpoint| ethlambda_logging::observe::CheckpointObservation {
        epoch: beacon.then(|| compute_epoch_at_slot(checkpoint.slot)),
        slot: Some(checkpoint.slot),
    };
    ethlambda_logging::observe::head(ethlambda_logging::observe::HeadObservation {
        slot: head_slot,
        root: format!("0x{:x}", view.head),
        justified: checkpoint(view.justified),
        finalized: checkpoint(view.finalized),
        payload_status: view.payload_status.map(|status| match status {
            PayloadStatus::Full => "FULL",
            _ => "EMPTY",
        }),
    });
}

/// How deep the move from `previous.head` to `head` reorganized the chain,
/// with the previous head's slot, or `None` when `head` descends from it (or
/// that cannot be told within [`MAX_DESCENT_STEPS`]), or when nothing is
/// known of the previous head at all. See [`measure_reorg`], here over
/// [`block_link`].
fn reorg_depth(store: &Store, previous: &EventView, head: H256) -> Option<(ReorgDepth, u64)> {
    measure_reorg(
        (previous.head, previous.head_entry),
        previous.finalized.slot,
        head,
        |root| block_link(store, root),
    )
}

/// How deep the move from `old.0` (with its link `old.1` when known) to
/// `head` reorganized the chain, reading each block's slot and parent root
/// through `read`.
///
/// The depth is the previous head's slot minus the slot of the latest block
/// both chains share, found by walking both back, the higher one first. A
/// walk that stops before the common ancestor (at `floor`, the previous
/// finalized slot, at a block not stored or whose row could not be read, or
/// at its step bound) gives a [`ReorgDepth::LowerBound`], never a made-up
/// exact depth, and one that cannot bound it a [`ReorgDepth::Unknown`]: a
/// failed read degrades the measurement, it never panics the chain actor.
/// Each block is read at most once: every link read is kept for the rest of
/// the walk.
fn measure_reorg(
    old: (H256, Option<(u64, H256)>),
    floor: u64,
    head: H256,
    mut read: impl FnMut(&H256) -> Result<Option<(u64, H256)>, ()>,
) -> Option<(ReorgDepth, u64)> {
    let (old_head, old_entry) = old;
    let (old_slot, old_parent) = match old_entry {
        Some(entry) => entry,
        None => read(&old_head).ok().flatten()?,
    };
    let mut links: HashMap<H256, (u64, H256)> = HashMap::new();
    links.insert(old_head, (old_slot, old_parent));
    let mut link = |root: &H256| -> Result<Option<(u64, H256)>, ()> {
        if let Some(found) = links.get(root) {
            return Ok(Some(*found));
        }
        let found = read(root)?;
        if let Some(found) = found {
            links.insert(*root, found);
        }
        Ok(found)
    };
    // Down the new branch to the previous head's slot: meeting the previous
    // head is no reorg, and a branch that cannot be followed that far (a
    // block not stored or not readable, or more than the step bound:
    // catch-up) is not judged.
    let mut cursor = head;
    let mut entry = link(&head).ok().flatten()?;
    for step in 0.. {
        if cursor == old_head {
            return None;
        }
        if entry.0 <= old_slot {
            break;
        }
        if step == MAX_DESCENT_STEPS {
            return None;
        }
        cursor = entry.1;
        entry = link(&cursor).ok().flatten()?;
    }
    // The new branch passed below the previous head without meeting it: a
    // reorg. Now find the common ancestor.
    let mut old = (old_head, old_slot);
    let mut new = (cursor, entry.0);
    for _ in 0..MAX_DESCENT_STEPS {
        if old.0 == new.0 {
            return Some((ReorgDepth::Exact(old_slot.saturating_sub(old.1)), old_slot));
        }
        // Step the side at the higher slot (the old one on a tie).
        let side = if new.1 > old.1 { &mut new } else { &mut old };
        if side.1 <= floor {
            break;
        }
        let Ok(Some((_, parent))) = link(&side.0) else {
            break;
        };
        let Ok(Some((parent_slot, _))) = link(&parent) else {
            break;
        };
        *side = (parent, parent_slot);
    }
    // The common ancestor is at most as high as the lower of the two blocks
    // the walk stopped at.
    let bound = old_slot.saturating_sub(old.1.min(new.1));
    let depth = if bound == 0 {
        ReorgDepth::Unknown
    } else {
        ReorgDepth::LowerBound(bound)
    };
    Some((depth, old_slot))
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
    use std::sync::{Arc, atomic::AtomicU64};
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

    fn attestation_event(slot: u64) -> ChainEvent {
        ChainEvent::Attestation {
            validator_id: slot,
            data: test_attestation_data(slot),
        }
    }

    /// What a subscription holds right now, without waiting.
    fn poll_now(subscription: &mut TopicSubscription) -> Poll<Option<Received>> {
        subscription.poll_recv(&mut Context::from_waker(std::task::Waker::noop()))
    }

    /// Every event a subscription holds right now, in the order it hands
    /// them out, gaps as `Err`.
    fn drain_now(subscription: &mut TopicSubscription) -> Vec<Result<ChainEvent, u64>> {
        std::iter::from_fn(|| match poll_now(subscription) {
            Poll::Ready(Some(Received::Event(event))) => Some(Ok(event.event().clone())),
            Poll::Ready(Some(Received::Lagged(skipped))) => Some(Err(skipped)),
            Poll::Ready(None) | Poll::Pending => None,
        })
        .collect()
    }

    fn slot_of(event: &ChainEvent) -> u64 {
        match event {
            ChainEvent::Head { slot, .. }
            | ChainEvent::Block { slot, .. }
            | ChainEvent::Attestation {
                data: AttestationData { slot, .. },
                ..
            } => *slot,
            other => panic!("unexpected event: {other:?}"),
        }
    }

    /// The index is each topic's position in `Topic::ALL`, which is not
    /// declaration order; the compile-time check says the same.
    #[test]
    fn every_topic_indexes_its_own_channel() {
        for (position, topic) in Topic::ALL.iter().enumerate() {
            assert_eq!(topic.index(), position, "{topic:?}");
        }
        assert_eq!(Topic::PayloadAttributes.index(), 17);
        assert_eq!(Topic::SingleAttestation.index(), 9);
    }

    /// The frame is the event's whole SSE frame, encoded and framed once
    /// however many times (or by however many subscribers) it is asked for.
    #[test]
    fn an_event_is_framed_once_with_its_topic_and_payload() {
        let bus = EventBus::new(4);
        let mut first = bus.subscribe_topics(&[Topic::Head]);
        let mut second = bus.subscribe_topics(&[Topic::Head]);
        bus.emit(head_event(7));
        let (Poll::Ready(Some(Received::Event(a))), Poll::Ready(Some(Received::Event(b)))) =
            (poll_now(&mut first), poll_now(&mut second))
        else {
            panic!("both subscribers hold the head event");
        };
        let encodings = AtomicUsize::new(0);
        let encode = |event: &ChainEvent| {
            encodings.fetch_add(1, Ordering::Relaxed);
            serde_json::to_string(event).ok()
        };
        let frames = [
            a.sse_frame_with(encode).unwrap(),
            a.sse_frame_with(encode).unwrap(),
            b.sse_frame_with(encode).unwrap(),
        ];
        assert_eq!(encodings.load(Ordering::Relaxed), 1);
        assert!(Arc::ptr_eq(&frames[0], &frames[1]) && Arc::ptr_eq(&frames[0], &frames[2]));

        let json = serde_json::to_string(&head_event(7)).unwrap();
        let expected = format!("event: head\ndata: {json}\n\n");
        assert_eq!(&*frames[0], expected.as_bytes());
    }

    /// A payload with line breaks is split into `data:` lines at each one,
    /// the break kept, as axum's `Event::data` splits it; an empty payload
    /// writes no `data:` line; and a payload that does not encode has no
    /// frame, every time it is asked for.
    #[test]
    fn a_frame_splits_a_payload_at_its_line_breaks() {
        assert_eq!(
            sse_frame("head", "a\nb\r\nc\rd"),
            b"event: head\ndata: a\ndata: b\rdata: \ndata: c\rdata: d\n\n"
        );
        assert_eq!(
            sse_frame("head", "a\n"),
            b"event: head\ndata: a\ndata: \n\n"
        );
        assert_eq!(sse_frame("head", ""), b"event: head\n\n");

        let unencodable = SharedEvent::new(head_event(1), 0);
        assert!(unencodable.sse_frame_with(|_| None).is_none());
        assert!(
            unencodable
                .sse_frame_with(|_| Some("late".into()))
                .is_none(),
            "the failure is kept"
        );
    }

    /// Counts how many times it was woken.
    struct CountingWaker(AtomicUsize);

    impl std::task::Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A flood on one topic, past its channel's capacity, makes that topic's
    /// own subscriber lag and leaves a subscriber to another topic untouched:
    /// never woken, nothing to hand out, no gap, and its next event on time.
    #[test]
    fn a_flood_on_one_topic_never_reaches_another_topics_subscriber() {
        let capacity = 4;
        let bus = EventBus::new(capacity);
        let mut head = bus.subscribe_topics(&[Topic::Head]);
        let mut attestations = bus.subscribe_topics(&[Topic::Attestation]);
        let wakes = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(Arc::clone(&wakes));
        assert!(
            head.poll_recv(&mut Context::from_waker(&waker))
                .is_pending()
        );
        for slot in 0..(capacity as u64 * 2) {
            bus.emit(attestation_event(slot));
        }
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0, "head was never woken");

        assert!(poll_now(&mut head).is_pending(), "nothing for head");
        let flooded = drain_now(&mut attestations);
        assert!(matches!(flooded.first(), Some(&Err(skipped)) if skipped == capacity as u64));
        assert_eq!(flooded.len(), 1 + capacity);

        assert!(
            head.poll_recv(&mut Context::from_waker(&waker))
                .is_pending()
        );
        bus.emit(head_event(9));
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1, "woken by its own topic");
        let delivered = drain_now(&mut head);
        assert_eq!(delivered.len(), 1);
        assert!(matches!(delivered[0], Ok(ChainEvent::Head { slot: 9, .. })));
    }

    /// Across its topics a subscription hands events out in the order the
    /// bus emitted them, whichever topic it names first, and a topic named
    /// twice is subscribed once.
    #[test]
    fn a_subscription_keeps_the_emission_order_across_its_topics() {
        let bus = EventBus::new(16);
        let mut both = bus.subscribe_topics(&[Topic::Head, Topic::Block, Topic::Head]);
        bus.emit(ChainEvent::Block {
            slot: 1,
            block: H256::ZERO,
        });
        bus.emit(head_event(2));
        bus.emit(head_event(3));
        bus.emit(ChainEvent::Block {
            slot: 4,
            block: H256::ZERO,
        });

        let topics: Vec<(Topic, u64)> = drain_now(&mut both)
            .into_iter()
            .map(|event| {
                let event = event.expect("no gap");
                (event.topic(), slot_of(&event))
            })
            .collect();
        assert_eq!(
            topics,
            [
                (Topic::Block, 1),
                (Topic::Head, 2),
                (Topic::Head, 3),
                (Topic::Block, 4),
            ]
        );
    }

    /// How many `block`/`head` pairs a [`spawn_pair_publisher`] emits.
    const PUBLISHED_PAIRS: u64 = 1_000_000;

    /// A publisher on its own thread emitting, for each slot from one to
    /// [`PUBLISHED_PAIRS`], a `block` and then its `head`, at most one pair
    /// ahead of the slot [`PairOrder`] last reported consumed, so no channel
    /// lags and the `block` often lands just as the subscription polls. It gives up once the consumer is gone.
    fn spawn_pair_publisher(
        bus: EventBus,
        consumed: Arc<AtomicU64>,
    ) -> std::thread::JoinHandle<()> {
        const MAX_PAIRS_AHEAD: u64 = 1;
        std::thread::spawn(move || {
            for slot in 1..=PUBLISHED_PAIRS {
                while slot > consumed.load(Ordering::Acquire) + MAX_PAIRS_AHEAD {
                    if Arc::strong_count(&consumed) == 1 {
                        return;
                    }
                    std::thread::yield_now();
                }
                bus.emit(ChainEvent::Block {
                    slot,
                    block: H256::ZERO,
                });
                bus.emit(head_event(slot));
            }
        })
    }

    /// Checks a [`spawn_pair_publisher`]'s events arrive as it emitted them:
    /// each slot's `block`, then its `head`, slot after slot.
    struct PairOrder {
        last_block: u64,
        last_head: u64,
        consumed: Arc<AtomicU64>,
    }

    impl PairOrder {
        fn new() -> Self {
            Self {
                last_block: 0,
                last_head: 0,
                consumed: Arc::new(AtomicU64::new(0)),
            }
        }

        fn done(&self) -> bool {
            self.last_head == PUBLISHED_PAIRS
        }

        fn check(&mut self, received: Received) {
            let event = match received {
                Received::Event(event) => event,
                Received::Lagged(skipped) => panic!("lagged by {skipped}"),
            };
            match *event.event() {
                ChainEvent::Block { slot, .. } => {
                    assert_eq!(slot, self.last_head + 1, "block {slot} out of order");
                    self.last_block = slot;
                }
                ChainEvent::Head { slot, .. } => {
                    assert_eq!(
                        slot, self.last_block,
                        "head {slot} handed out before its block"
                    );
                    self.last_head = slot;
                    self.consumed.store(slot, Ordering::Release);
                }
                ref other => panic!("unexpected event: {other:?}"),
            }
        }
    }

    /// A publisher's `block` is never handed out after the `head` it emitted
    /// next, even when the `block` lands while the subscription is between
    /// its two topics: found empty on the `block` channel, then the `head`
    /// already waiting on the next one. Polled in a tight loop, so that
    /// window is hit often.
    #[test]
    fn a_publishers_block_is_never_handed_out_after_its_head() {
        let bus = EventBus::new(64);
        let mut subscription = bus.subscribe_topics(&[Topic::Block, Topic::Head]);
        let mut order = PairOrder::new();
        let publisher = spawn_pair_publisher(bus, Arc::clone(&order.consumed));
        while !order.done() {
            match poll_now(&mut subscription) {
                Poll::Ready(Some(received)) => order.check(received),
                Poll::Ready(None) => panic!("the bus closed early"),
                Poll::Pending => std::thread::yield_now(),
            }
        }
        publisher.join().expect("the publisher finished");
    }

    /// The same order on a runtime, where every receive spends the task's
    /// cooperative budget and the loop yields whenever it runs out. The
    /// exact case of a receive taking the last of it is pinned by
    /// `a_receive_on_the_last_unit_of_budget_still_merges_in_order`.
    #[tokio::test]
    async fn a_publishers_block_is_never_handed_out_after_its_head_on_a_runtime() {
        let bus = EventBus::new(64);
        let mut subscription = bus.subscribe_topics(&[Topic::Block, Topic::Head]);
        let mut order = PairOrder::new();
        let publisher = spawn_pair_publisher(bus, Arc::clone(&order.consumed));
        while !order.done() {
            let received = subscription.recv().await.expect("the bus closed early");
            order.check(received);
        }
        publisher.join().expect("the publisher finished");
    }

    /// More events than tokio's cooperative budget lets one task poll receive.
    const BUDGET_BURNER_EVENTS: u64 = 512;

    /// A receiver whose channel already holds `count` events (its sender
    /// returned, to keep the channel open).
    fn receiver_holding(count: u64) -> (broadcast::Sender<SharedEvent>, TopicReceiver) {
        let (tx, rx) = broadcast::channel(count as usize);
        for seq in 0..count {
            assert!(tx.send(SharedEvent::new(head_event(seq), seq)).is_ok());
        }
        (tx, TopicReceiver::new(rx))
    }

    /// Receive from `receiver` until it stops filling, which with events
    /// still waiting means the task's cooperative budget is spent, or until
    /// `limit` events were received. Returns how many it received.
    fn receive_up_to(receiver: &mut TopicReceiver, cx: &mut Context<'_>, limit: u64) -> u64 {
        let mut received = 0;
        while received < limit
            && receiver.poll_fill(cx).is_none()
            && receiver.peeked.take().is_some()
        {
            received += 1;
        }
        received
    }

    /// [`receive_up_to`] with no limit: spends the task's whole budget.
    fn spend_budget(receiver: &mut TopicReceiver, cx: &mut Context<'_>) -> u64 {
        receive_up_to(receiver, cx, u64::MAX)
    }

    /// The topic and slot of the event `poll_recv` answers with, which must
    /// be one.
    fn next_event(subscription: &mut TopicSubscription, cx: &mut Context<'_>) -> (Topic, u64) {
        match subscription.poll_recv(cx) {
            Poll::Ready(Some(Received::Event(event))) => {
                (event.event().topic(), slot_of(event.event()))
            }
            _ => panic!("an event is waiting"),
        }
    }

    /// A receive that takes the last unit of the task's cooperative budget
    /// still reads every topic: neither pass runs out of budget halfway, so
    /// it answers with the earliest event rather than `Pending` or a `head`
    /// ahead of its `block`. The next receive, with the budget spent,
    /// yields, and the task resumes in order on a fresh budget.
    #[tokio::test]
    async fn a_receive_on_the_last_unit_of_budget_still_merges_in_order() {
        let bus = EventBus::new(16);
        let mut both = bus.subscribe_topics(&[Topic::Block, Topic::Head]);
        for slot in [1, 2] {
            bus.emit(ChainEvent::Block {
                slot,
                block: H256::ZERO,
            });
            bus.emit(head_event(slot));
        }
        let (_tx, mut burner) = receiver_holding(BUDGET_BURNER_EVENTS);
        let budget = std::future::poll_fn(|cx| Poll::Ready(spend_budget(&mut burner, cx))).await;
        assert!(
            (2..BUDGET_BURNER_EVENTS / 2).contains(&budget),
            "budget {budget} measured"
        );
        // A fresh poll, so a fresh budget of the size just measured.
        tokio::task::yield_now().await;
        std::future::poll_fn(|cx| {
            let left = 1;
            assert_eq!(receive_up_to(&mut burner, cx, budget - left), budget - left);
            assert_eq!(next_event(&mut both, cx), (Topic::Block, 1));
            assert!(both.poll_recv(cx).is_pending(), "the budget is spent");
            Poll::Ready(())
        })
        .await;
        let mut rest = Vec::new();
        for _ in 0..3 {
            let Some(Received::Event(event)) = both.recv().await else {
                panic!("an event is waiting");
            };
            rest.push((event.event().topic(), slot_of(event.event())));
        }
        assert_eq!(
            rest,
            [(Topic::Head, 1), (Topic::Block, 2), (Topic::Head, 2)]
        );
    }

    /// A loop receiving from two topics that never run dry yields to the
    /// executor once its cooperative budget is spent, so another task on a
    /// single-threaded runtime gets to run. Without the budget gate, a spent
    /// budget only made a receive read the topic it had just taken from as
    /// empty while the other held an event, so the second look, outside the
    /// budget, always found the next one and the loop never yielded.
    #[tokio::test(flavor = "current_thread")]
    async fn a_receive_loop_over_busy_topics_lets_other_tasks_run() {
        let backlog = 64;
        let bus = EventBus::new(backlog as usize * 2);
        let mut both = bus.subscribe_topics(&[Topic::Block, Topic::Head]);
        for slot in 0..backlog {
            bus.emit(ChainEvent::Block {
                slot,
                block: H256::ZERO,
            });
            bus.emit(head_event(slot));
        }
        let sibling_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sibling = tokio::spawn({
            let sibling_ran = Arc::clone(&sibling_ran);
            async move { sibling_ran.store(true, Ordering::Release) }
        });
        let mut next_slot = backlog;
        let mut received = 0;
        let (mut last_block, mut last_head) = (None, None);
        while !sibling_ran.load(Ordering::Acquire) {
            assert!(
                received < BUDGET_BURNER_EVENTS * 8,
                "{received} receives and the loop never yielded"
            );
            let Some(Received::Event(event)) = both.recv().await else {
                panic!("the backlog never runs dry or lags");
            };
            received += 1;
            // Put one back on the topic just read, keeping both backlogged.
            match *event.event() {
                ChainEvent::Block { slot, .. } => {
                    assert_eq!(last_head.map_or(0, |head| head + 1), slot, "in order");
                    last_block = Some(slot);
                    bus.emit(ChainEvent::Block {
                        slot: next_slot,
                        block: H256::ZERO,
                    });
                }
                ChainEvent::Head { slot, .. } => {
                    assert_eq!(last_block, Some(slot), "a head after its block");
                    last_head = Some(slot);
                    bus.emit(head_event(next_slot));
                    next_slot += 1;
                }
                ref other => panic!("unexpected event: {other:?}"),
            }
        }
        sibling.await.expect("the sibling finished");
    }

    /// Once a task has spent its cooperative budget, a receive answers
    /// `Pending` with events still waiting; the recheck's receive, outside
    /// the budget, still gets the next one.
    #[tokio::test]
    async fn a_recheck_receives_past_a_spent_budget() {
        let (_tx, mut receiver) = receiver_holding(BUDGET_BURNER_EVENTS);
        std::future::poll_fn(|cx| {
            let received = spend_budget(&mut receiver, cx);
            assert!(received < BUDGET_BURNER_EVENTS, "the budget ran out first");
            assert_eq!(receiver.poll_fill_unconstrained(cx), None, "no gap");
            let next = receiver.peeked.take().expect("received past the budget");
            assert_eq!(next.seq(), received);
            Poll::Ready(())
        })
        .await;
    }

    /// High-rate topics get the bus's whole capacity, the rest at most
    /// `LOW_RATE_TOPIC_CAPACITY`, and a bus smaller than that keeps its own
    /// capacity on every topic.
    #[test]
    fn low_rate_topics_hold_at_most_their_own_capacity() {
        let bus = EventBus::new(LOW_RATE_TOPIC_CAPACITY * 2);
        let mut head = bus.subscribe_topics(&[Topic::Head]);
        let mut attestations = bus.subscribe_topics(&[Topic::Attestation]);
        let emitted = LOW_RATE_TOPIC_CAPACITY as u64 + 10;
        for slot in 0..emitted {
            bus.emit(head_event(slot));
            bus.emit(attestation_event(slot));
        }
        assert!(matches!(drain_now(&mut head).first(), Some(&Err(10))));
        let attestations = drain_now(&mut attestations);
        assert_eq!(
            attestations.len() as u64,
            emitted,
            "no gap: {attestations:?}"
        );

        assert_eq!(Topic::Head.channel_capacity(2), 2);
        assert_eq!(Topic::Attestation.channel_capacity(2), 2);
        // A zero capacity is taken as one rather than refused.
        let tiny = EventBus::new(0);
        let mut head = tiny.subscribe_topics(&[Topic::Head]);
        tiny.emit(head_event(1));
        assert_eq!(drain_now(&mut head).len(), 1);
    }

    /// A subscription counts only for the topics it names, and only while
    /// it lives; an every-event receiver counts for every topic.
    #[test]
    fn subscribers_are_counted_per_topic_while_they_live() {
        let bus = EventBus::new(4);
        assert!(!bus.has_subscribers());
        let head = bus.subscribe_topics(&[Topic::Head]);
        assert!(bus.has_subscribers());
        assert!(bus.has_subscribers_for(Topic::Head));
        assert!(!bus.has_subscribers_for(Topic::Attestation));
        drop(head);
        assert!(!bus.has_subscribers());
        assert!(!bus.has_subscribers_for(Topic::Head));

        let every = bus.subscribe();
        assert!(bus.has_subscribers_for(Topic::Attestation));
        drop(every);
        assert!(!bus.has_subscribers_for(Topic::Attestation));
    }

    /// Every-event receivers, owned or shared and from any clone of the bus,
    /// are counted while they live, and that count is what
    /// `has_subscribers_for` and `has_subscribers` read: they never answer no
    /// while one can receive, nor yes once the last is gone.
    #[test]
    fn every_event_receivers_are_counted_while_they_live() {
        let bus = EventBus::new(4);
        let counted = |bus: &EventBus| bus.channels.all_subscriptions.load(Ordering::Relaxed);
        assert_eq!(counted(&bus), 0);
        assert!(!bus.has_subscribers_for(Topic::Head));

        let owned = bus.subscribe();
        let mut shared = bus.clone().subscribe_shared();
        assert_eq!(counted(&bus), 2);
        assert_eq!(bus.channels.all.receiver_count(), 2, "the count is exact");
        for &topic in Topic::ALL {
            assert!(bus.has_subscribers_for(topic), "{topic:?}");
        }
        assert!(bus.has_subscribers());

        drop(owned);
        assert_eq!(counted(&bus), 1);
        assert!(bus.has_subscribers_for(Topic::Attestation));
        bus.emit(head_event(1));
        assert_eq!(slot_of(shared.try_recv().unwrap().event()), 1);

        drop(shared);
        assert_eq!(counted(&bus), 0);
        assert_eq!(bus.channels.all.receiver_count(), 0);
        assert!(!bus.has_subscribers_for(Topic::Head));
        assert!(!bus.has_subscribers());
    }

    /// Two emitters racing: the first takes its sequence number, then the
    /// second emits in full while the first has not sent yet. Every channel
    /// still receives the events in sequence order, because the second
    /// emitter cannot take a number until the first has sent its event.
    #[test]
    fn concurrent_emitters_enqueue_in_sequence_order() {
        let bus = EventBus::new(16);
        let mut every = bus.subscribe_shared();
        let mut heads = bus.subscribe_topics(&[Topic::Head]);
        let (numbered_tx, numbered_rx) = std::sync::mpsc::channel::<()>();
        let (emitting_tx, emitting_rx) = std::sync::mpsc::channel::<()>();
        let second = {
            let bus = bus.clone();
            std::thread::spawn(move || {
                numbered_rx.recv().unwrap();
                emitting_tx.send(()).unwrap();
                bus.emit(head_event(2));
            })
        };
        bus.emit_numbered(head_event(1), |seq| {
            assert_eq!(seq, 0);
            numbered_tx.send(()).unwrap();
            emitting_rx.recv().unwrap();
            // Time for the second emitter to take a number and send, were it
            // not held back until this event is sent.
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
        second.join().unwrap();

        let received: Vec<(u64, u64)> = std::iter::from_fn(|| every.try_recv().ok())
            .map(|event| (event.seq(), slot_of(event.event())))
            .collect();
        assert_eq!(received, [(0, 1), (1, 2)], "the every-event channel");
        // A one-topic subscription hands events out in its channel's order.
        let delivered: Vec<u64> = drain_now(&mut heads)
            .into_iter()
            .map(|event| slot_of(&event.expect("no gap")))
            .collect();
        assert_eq!(delivered, [1, 2], "the topic channel");
    }

    /// Without a subscriber to its topic, an event is never built into a
    /// shared event: no sequence number is taken for it.
    #[test]
    fn an_event_nobody_subscribed_to_takes_no_sequence_number() {
        let bus = EventBus::new(4);
        let mut head = bus.subscribe_topics(&[Topic::Head]);
        bus.emit(attestation_event(1));
        bus.emit(head_event(2));
        let Poll::Ready(Some(Received::Event(event))) = poll_now(&mut head) else {
            panic!("the head event");
        };
        assert_eq!(event.seq(), 0);
    }

    /// Once every sender is gone, a subscription hands out what it still
    /// holds and then ends.
    #[tokio::test]
    async fn a_subscription_ends_with_the_bus() {
        let bus = EventBus::new(4);
        let mut head = bus.subscribe_topics(&[Topic::Head]);
        bus.emit(head_event(1));
        drop(bus);
        assert!(matches!(head.recv().await, Some(Received::Event(_))));
        assert!(head.recv().await.is_none());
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

    /// genesis <- A(1) <- B(2) <- D(3), and A <- C(3) <- E(4). The vitals'
    /// reorg check, from `LiveChain` point reads alone: a head that moves
    /// forward is no reorg, B to C leaves one slot behind (B at 2, A at 1),
    /// and D to E two (D at 3, A at 1).
    #[test]
    fn reorg_depth_tells_a_forward_move_from_a_reorg_and_counts_its_slots() {
        let mut store = test_store();
        let genesis = store.head().expect("store head exists");
        let [a, b, c, d, e] = [0xa1, 0xb1, 0xc1, 0xd1, 0xe1].map(|byte| H256([byte; 32]));
        insert_test_block(&mut store, a, 1, genesis, H256::default());
        insert_test_block(&mut store, b, 2, a, H256::default());
        insert_test_block(&mut store, c, 3, a, H256::default());
        insert_test_block(&mut store, d, 3, b, H256::default());
        insert_test_block(&mut store, e, 4, c, H256::default());
        let view = |store: &Store, head: H256, finalized_slot: u64| EventView {
            head,
            head_entry: block_link(store, &head).ok().flatten(),
            payload_status: None,
            justified: Checkpoint::default(),
            finalized: Checkpoint {
                root: genesis,
                slot: finalized_slot,
            },
        };
        use ReorgDepth::{Exact, LowerBound};

        assert_eq!(reorg_depth(&store, &view(&store, b, 0), d), None, "forward");
        assert_eq!(
            reorg_depth(&store, &view(&store, a, 0), e),
            None,
            "two blocks forward"
        );
        assert_eq!(
            reorg_depth(&store, &view(&store, b, 0), c),
            Some((Exact(1), 2)),
            "sibling"
        );
        assert_eq!(
            reorg_depth(&store, &view(&store, d, 0), e),
            Some((Exact(2), 3)),
            "two slots"
        );
        // Back to a lower block on another branch is a reorg too.
        assert_eq!(
            reorg_depth(&store, &view(&store, e, 0), b),
            Some((Exact(3), 4))
        );
        // A previous head the store does not know at all is never called a
        // reorg.
        assert_eq!(
            reorg_depth(&store, &view(&store, H256([0xff; 32]), 0), e),
            None
        );
        // The walk stops at the finalized checkpoint (slot 2) before the
        // common ancestor (A, slot 1): a lower bound, never an exact depth.
        assert_eq!(
            reorg_depth(&store, &view(&store, d, 2), e),
            Some((LowerBound(2), 3))
        );
        let logged = [Exact(2), LowerBound(5), ReorgDepth::Unknown]
            .map(|depth| (depth.measured(), depth.kind()));
        assert_eq!(
            logged,
            [
                (Some(2), "exact"),
                (Some(5), "lower_bound"),
                (None, "unknown")
            ]
        );
    }

    /// genesis <- A(1) <- B(2) <- D(3) and A <- C(3) <- E(4), measured over
    /// a reader that can be made to fail: a read failure bounds the depth (or
    /// leaves it unknown) instead of panicking, and no block is read twice.
    #[test]
    fn a_failed_read_bounds_the_reorg_and_no_block_is_read_twice() {
        let [genesis, a, b, c, d, e] =
            [0x01, 0xa5, 0xb5, 0xc5, 0xd5, 0xe5].map(|byte| H256([byte; 32]));
        let links: HashMap<H256, (u64, H256)> = [
            (a, (1, genesis)),
            (b, (2, a)),
            (c, (3, a)),
            (d, (3, b)),
            (e, (4, c)),
        ]
        .into();
        let measure = |unreadable: Option<H256>| {
            let mut reads: HashMap<H256, u32> = HashMap::new();
            let depth = measure_reorg((d, None), 0, e, |root| {
                *reads.entry(*root).or_default() += 1;
                if Some(*root) == unreadable {
                    return Err(());
                }
                Ok(links.get(root).copied())
            });
            assert!(reads.values().all(|&count| count == 1), "{reads:?}");
            depth
        };
        use ReorgDepth::{Exact, LowerBound, Unknown};
        assert_eq!(measure(None), Some((Exact(2), 3)));
        // The common ancestor cannot be read: at least the one slot proven.
        assert_eq!(measure(Some(a)), Some((LowerBound(1), 3)));
        // The previous head's parent cannot be read: nothing proven.
        assert_eq!(measure(Some(b)), Some((Unknown, 3)));
        // The new branch cannot be followed down to the previous head's
        // slot: no reorg can be told, so none is reported.
        assert_eq!(measure(Some(c)), None);
        assert_eq!(measure(Some(e)), None);
    }

    /// genesis <- A(1) <- B(2) <- D(3), and A <- C(3) <- E(4). The execution
    /// client invalidates B's branch while D is the head: B's and D's
    /// `LiveChain` rows go, their blocks stay. The move from D to E is still
    /// measured exactly, from the view's own record of D and the blocks'
    /// headers.
    #[test]
    fn an_invalidated_head_is_still_measured_from_its_headers() {
        let mut store = test_store();
        let genesis = store.head().expect("store head exists");
        let [a, b, c, d, e] = [0xa4, 0xb4, 0xc4, 0xd4, 0xe4].map(|byte| H256([byte; 32]));
        insert_test_block(&mut store, a, 1, genesis, H256::default());
        insert_test_block(&mut store, b, 2, a, H256::default());
        insert_test_block(&mut store, c, 3, a, H256::default());
        insert_test_block(&mut store, d, 3, b, H256::default());
        insert_test_block(&mut store, e, 4, c, H256::default());
        store
            .update_checkpoints(ForkCheckpoints::head_only(d))
            .expect("update_checkpoints should succeed");
        let previous = EventView::capture(&store);
        assert_eq!(previous.head_entry, Some((3, b)));

        store.delete_live_chain_entries(&[(2, b), (3, d)]);
        assert_eq!(store.live_chain_entry(&d), None);
        assert_eq!(
            reorg_depth(&store, &previous, e),
            Some((ReorgDepth::Exact(2), 3))
        );
        // Without the view's record either, the header still answers.
        let forgetful = EventView {
            head_entry: None,
            ..EventView::capture(&store)
        };
        let forgetful = EventView {
            head: d,
            ..forgetful
        };
        assert_eq!(
            reorg_depth(&store, &forgetful, e),
            Some((ReorgDepth::Exact(2), 3))
        );
    }

    /// The execution client invalidates the head's branch on a node nobody
    /// subscribes to: the reorg is still logged as `W-FORK-001` with its
    /// depth and kind, counted with its depth by the vitals, and, at two
    /// slots, dumped by the flight recorder.
    #[test]
    fn an_invalidated_head_logs_counts_and_dumps_its_reorg_without_subscribers() {
        let dir = std::env::temp_dir().join(format!(
            "ethlambda-reorg-{}-{}",
            std::process::id(),
            ethlambda_logging::next_event_seq()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let dir = std::fs::canonicalize(&dir).expect("its real path");
        let config = ethlambda_logging::LogConfig {
            filter: ethlambda_logging::FilterDefaults::Level(tracing::Level::WARN),
            format: ethlambda_logging::LogFormat::Json,
            console_stream: ethlambda_logging::ConsoleStream::Stderr,
            dir: Some(dir.clone()),
            file_format: ethlambda_logging::FileLogFormat::Json,
            flight_recorder_mb: 1,
            ..ethlambda_logging::LogConfig::default()
        };
        let (dispatch, guards) = ethlambda_logging::LoggingBuilder::new(&config)
            .env_lookup(|_| None)
            .build()
            .into_dispatch();

        let mut store = test_store();
        let genesis = store.head().expect("store head exists");
        let [a, b, c, d, e] = [0xa5, 0xb5, 0xc5, 0xd5, 0xe5].map(|byte| H256([byte; 32]));
        insert_test_block(&mut store, a, 1, genesis, H256::default());
        insert_test_block(&mut store, b, 2, a, H256::default());
        insert_test_block(&mut store, c, 3, a, H256::default());
        insert_test_block(&mut store, d, 3, b, H256::default());
        insert_test_block(&mut store, e, 4, c, H256::default());
        store
            .update_checkpoints(ForkCheckpoints::head_only(d))
            .expect("update_checkpoints should succeed");
        let mut events = ChainEvents::new(EventBus::new(8), &store);
        assert!(!events.bus.has_subscribers());
        let before = ethlambda_logging::observe::snapshot().reorgs.count;

        // The invalidation removes the branch's `LiveChain` rows; the head
        // moves to the other branch.
        store.delete_live_chain_entries(&[(2, b), (3, d)]);
        store
            .update_checkpoints(ForkCheckpoints::head_only(e))
            .expect("update_checkpoints should succeed");
        tracing::dispatcher::with_default(&dispatch, || events.publish_lean_changes(&store, 4));

        let observed = ethlambda_logging::observe::snapshot();
        assert!(observed.reorgs.count > before, "{observed:?}");
        assert!(observed.reorgs.max_exact >= Some(2), "{observed:?}");
        let drained = ethlambda_logging::observe::drain_reorg_depths();
        assert!(
            drained.count >= 1 && drained.max_exact >= Some(2),
            "the vitals' digest hears this reorg's depth: {drained:?}"
        );

        let recorder = guards.flight_recorder().expect("a recorder").clone();
        let incidents = recorder.incidents_dir().to_path_buf();
        let file = guards.file_path().expect("a log file").to_path_buf();
        drop(guards);
        let text = std::fs::read_to_string(&file).expect("the log file");
        let reorg: serde_json::Value = text
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("JSON"))
            .find(|line| line["code"] == "W-FORK-001")
            .unwrap_or_else(|| panic!("no W-FORK-001 line: {text}"));
        assert_eq!(reorg["fields"]["depth"], 2, "{reorg}");
        assert_eq!(reorg["fields"]["depth_kind"], "exact", "{reorg}");
        assert_eq!(reorg["fields"]["old_head_slot"], 3, "{reorg}");
        // The deep-reorg dump, written by the recorder's thread.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let dump = loop {
            let found = std::fs::read_dir(&incidents).ok().and_then(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .find(|name| name.starts_with("W-FORK-001_"))
            });
            if let Some(name) = found {
                break name;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no deep-reorg dump in {incidents:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert!(dump.ends_with(".json"), "{dump}");
        recorder.shutdown(std::time::Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Lean gets no `Checkpoint` line from the chain events: its state
    /// transition logs `Checkpoint justified` and `Checkpoint finalized`
    /// itself, so a second line per move would only repeat them. Neither the
    /// lean diff nor the per-import call writes one.
    #[test]
    fn lean_checkpoint_moves_get_no_second_line() {
        let mut store = test_store();
        let genesis = store.head().expect("store head exists");
        let [a, b] = [0xa7, 0xb7].map(|byte| H256([byte; 32]));
        insert_test_block(&mut store, a, 1, genesis, H256::default());
        insert_test_block(&mut store, b, 2, a, H256::default());
        let mut events = ChainEvents::new(EventBus::new(8), &store);
        let checkpoint = Checkpoint { root: a, slot: 1 };
        for update in [
            ForkCheckpoints::new(b, Some(checkpoint), None),
            ForkCheckpoints::new(b, Some(checkpoint), Some(checkpoint)),
        ] {
            store
                .update_checkpoints(update)
                .expect("update_checkpoints should succeed");
            let lines = crate::tests::logged_lines(|| {
                events.log_beacon_checkpoint_move(&store);
                events.publish_lean_changes(&store, 2);
            });
            assert!(
                lines.iter().all(|line| line["message"] != "Checkpoint"),
                "{lines:#?}"
            );
        }
        assert_eq!(
            store.latest_finalized().expect("finalized"),
            checkpoint,
            "the premise: both checkpoints moved"
        );
    }

    /// The vitals count a reorg whether or not anyone subscribes to the event
    /// stream, which skips its own diff without a subscriber.
    #[test]
    fn the_vitals_count_a_reorg_without_any_subscriber() {
        let mut store = test_store();
        let genesis = store.head().expect("store head exists");
        let [a, b, c] = [0xa2, 0xb2, 0xc2].map(|byte| H256([byte; 32]));
        insert_test_block(&mut store, a, 1, genesis, H256::default());
        insert_test_block(&mut store, b, 2, a, H256::default());
        insert_test_block(&mut store, c, 3, a, H256::default());
        store
            .update_checkpoints(ForkCheckpoints::head_only(b))
            .expect("update_checkpoints should succeed");
        let mut events = ChainEvents::new(EventBus::new(8), &store);
        assert!(!events.bus.has_subscribers());
        let before = ethlambda_logging::observe::snapshot().reorgs.count;

        store
            .update_checkpoints(ForkCheckpoints::head_only(c))
            .expect("update_checkpoints should succeed");
        events.publish_lean_changes(&store, 3);

        // Other tests in this binary may report reorgs too: the counter only
        // ever grows, so this one is at least one of them.
        let observed = ethlambda_logging::observe::snapshot();
        assert!(observed.reorgs.count > before, "{observed:?}");
        assert!(observed.head.is_some());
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
            serde_json::from_str(&bid).unwrap(),
        )));
        assert_matches_example(event, Topic::ExecutionPayloadBid, &wrap(&bid));
        let event = ChainEvent::PayloadAttestationMessage(Versioned::gloas(
            serde_json::from_str(&message).unwrap(),
        ));
        assert_matches_example(event, Topic::PayloadAttestationMessage, &wrap(&message));
        let event = ChainEvent::ProposerPreferences(Box::new(Versioned::gloas(
            serde_json::from_str(&preferences).unwrap(),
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

    /// The `contribution_and_proof` event carries the container as is, with no
    /// version wrapper, as the specification's example shows. Its 128
    /// aggregation bits are the mainnet preset's subcommittee.
    #[test]
    fn the_contribution_and_proof_event_matches_the_specification_example() {
        let signed = r#"{"message": {"aggregator_index": "997", "contribution": {"slot": "168097", "beacon_block_root": "0x56f1fd4262c08fa81e27621c370e187e621a67fc80fe42340b07519f84b42ea1", "subcommittee_index": "0", "aggregation_bits": "0xffffffffffffffffffffffffffffffff", "signature": "0x85ab9018e14963026476fdf784cc674da144b3dbdb47516185438768774f077d882087b90ad642469902e782a8b43eed0cfc1b862aa9a473b54c98d860424a702297b4b648f3f30bdaae8a8b7627d10d04cb96a2cc8376af3e54a9aa0c8145e3"}, "selection_proof": "0x87c305f04bfe5db27c2b19fc23e00d7ac496ec7d3e759cbfdd1035cb8cf6caaa17a36a95a08ba78c282725e7b66a76820ca4eb333822bd399ceeb9807a0f2926c67ce67cfe06a0b0006838203b493505a8457eb79913ce1a3bcd1cc8e4ef30ed"}, "signature": "0xac118511474a94f857300b315c50585c32a713e4452e26a6bb98cdb619936370f126ed3b6bb64469259ee92e69791d9e12d324ce6fd90081680ce72f39d85d50b0ff977260a8667465e613362c6d6e6e745e1f9323ec1d6f16041c4e358839ac"}"#;
        let event =
            ChainEvent::BeaconContributionAndProof(Box::new(serde_json::from_str(signed).unwrap()));
        assert_matches_example(event, Topic::ContributionAndProof, signed);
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
        sink.emit(GossipEvent::ExecutionPayloadBid(Box::default()));
        sink.emit(GossipEvent::ProposerPreferences(Box::default()));
        sink.emit(GossipEvent::PayloadAttestationMessage(
            gloas::PayloadAttestationMessage {
                validator_index: 1,
                data: Default::default(),
                signature: Default::default(),
            },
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

    /// One gossip event of every kind, each operation included.
    fn one_gossip_event_of_each_kind() -> Vec<GossipEvent> {
        let indexed = || electra::IndexedAttestation {
            attesting_indices: Default::default(),
            data: Default::default(),
            signature: Default::default(),
        };
        vec![
            GossipEvent::ExecutionPayloadGossip {
                slot: 10,
                builder_index: 42,
                block_hash: root(PAYLOAD_HASH),
                block_root: root(BLOCK),
            },
            GossipEvent::ExecutionPayloadBid(Box::default()),
            GossipEvent::ProposerPreferences(Box::default()),
            GossipEvent::PayloadAttestationMessage(gloas::PayloadAttestationMessage {
                validator_index: 1,
                data: Default::default(),
                signature: Default::default(),
            }),
            GossipEvent::SingleAttestation(Box::new(electra::SingleAttestation {
                committee_index: 1,
                attester_index: 2,
                data: Default::default(),
                signature: Default::default(),
            })),
            GossipEvent::Operation(Box::new(BeaconOperation::VoluntaryExit(Default::default()))),
            GossipEvent::Operation(Box::new(BeaconOperation::ProposerSlashing(
                Default::default(),
            ))),
            GossipEvent::Operation(Box::new(BeaconOperation::AttesterSlashing(
                electra::AttesterSlashing {
                    attestation_1: indexed(),
                    attestation_2: indexed(),
                },
            ))),
            GossipEvent::Operation(Box::new(BeaconOperation::BlsToExecutionChange(
                capella::SignedBLSToExecutionChange {
                    message: capella::BLSToExecutionChange {
                        validator_index: 1,
                        from_bls_pubkey: Default::default(),
                        to_execution_address: Default::default(),
                    },
                    signature: Default::default(),
                },
            ))),
            GossipEvent::ContributionAndProof(Box::new(altair::SignedContributionAndProof {
                message: altair::ContributionAndProof {
                    aggregator_index: 1,
                    contribution: altair::SyncCommitteeContribution {
                        slot: 10,
                        beacon_block_root: root(BLOCK),
                        subcommittee_index: 0,
                        aggregation_bits: Default::default(),
                        signature: Default::default(),
                    },
                    selection_proof: Default::default(),
                },
                signature: Default::default(),
            })),
        ]
    }

    /// The sink's per-kind answer is the bus's for the topic the event of
    /// that kind actually goes out on: a subscriber to exactly that topic
    /// receives the event, and makes `has_subscribers_for` say yes for that
    /// kind and no other. An every-event subscriber makes it yes for all, and
    /// a subscriber to an unrelated topic (`head`) for none, though
    /// `has_subscribers` still says yes.
    #[tokio::test]
    async fn the_sink_answers_per_kind_for_the_topic_each_event_goes_out_on() {
        let events = one_gossip_event_of_each_kind();
        for event in &events {
            let bus = EventBus::new(8);
            let sink: &dyn GossipEventSink = &bus;
            let topic = gossip_event_topic(event.kind());
            let mut subscription = bus.subscribe_topics(&[topic]);
            for other in &events {
                assert_eq!(
                    sink.has_subscribers_for(other.kind()),
                    other.kind() == event.kind(),
                    "{:?} asked while subscribed to {topic:?}",
                    other.kind()
                );
            }
            sink.emit(event.clone());
            let Some(Received::Event(received)) = subscription.recv().await else {
                panic!("expected the {:?} event", event.kind());
            };
            assert_eq!(received.topic(), topic);
        }

        let bus = EventBus::new(8);
        let sink: &dyn GossipEventSink = &bus;
        let _head = bus.subscribe_topics(&[Topic::Head]);
        assert!(sink.has_subscribers());
        assert!(
            events
                .iter()
                .all(|event| !sink.has_subscribers_for(event.kind())),
            "a head subscriber wants none of them"
        );
        let _all = bus.subscribe();
        assert!(
            events
                .iter()
                .all(|event| sink.has_subscribers_for(event.kind()))
        );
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
    fn optimism_flags(rx: &mut EventReceiver) -> Vec<(Topic, bool, Option<&'static str>)> {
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
