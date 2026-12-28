use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;

use ethlambda_types::{
    attestation::{SignedAggregatedAttestation, SignedAttestation},
    beacon::containers::{
        DataColumnSidecar, SignedAggregateAndProof, SignedBeaconBlock,
        altair::{SignedContributionAndProof, SyncCommitteeMessage},
        electra::{AttesterSlashing, SingleAttestation},
        gloas::{
            PayloadAttestationMessage, SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
            SignedProposerPreferences,
        },
    },
    beacon::operation::BeaconOperation,
    beacon::primitives::{Epoch, ExecutionBlockHash, Root, Slot, ValidatorIndex},
    block::SignedBlock,
};
pub use spawned_concurrency::error::ActorError;
use spawned_concurrency::message::Message;
use spawned_concurrency::{Response, protocol};

pub mod sync;

// --- Protocol: BlockChain -> P2P ---

#[protocol]
pub trait BlockChainToP2P: Send + Sync {
    fn publish_block(&self, block: SignedBlock) -> Result<(), ActorError>;
    fn publish_attestation(&self, attestation: SignedAttestation) -> Result<(), ActorError>;
    fn publish_aggregated_attestation(
        &self,
        attestation: SignedAggregatedAttestation,
    ) -> Result<(), ActorError>;
    /// Ask peers for whatever of one block this node is missing.
    fn fetch_block(&self, request: FetchRequest) -> Result<(), ActorError>;
    /// [`Self::fetch_block`] for several blocks at once, which lets the p2p
    /// layer ask each peer for every block's columns it holds in one
    /// `DataColumnsByRoot` request rather than one request per block. The
    /// chain actor's once-a-slot re-ask of every held block and envelope goes
    /// through here; a block asked about on its own still goes through
    /// [`Self::fetch_block`], at once.
    fn fetch_blocks(&self, requests: Vec<FetchRequest>) -> Result<(), ActorError>;
    /// Hand sidecars the chain actor holds to the p2p layer, which decides
    /// what they need before they are stored by where they came from; see
    /// [`SidecarOrigin`].
    ///
    /// For [`SidecarOrigin::Parked`] that is the chain checks: sidecars the
    /// chain actor had parked, now that the block they are checked against has
    /// a post-state (their parent for a fulu sidecar, their own block for a
    /// gloas one). The chain actor keeps a sidecar without checking it, so it
    /// hands these back rather than judging them itself: the p2p layer runs
    /// every column check, off both actors, and sends the ones that pass back
    /// through [`P2PToBlockChain::new_data_column_sidecars`].
    fn check_data_column_sidecars(
        &self,
        sidecars: Vec<DataColumnSidecar>,
        origin: SidecarOrigin,
    ) -> Result<(), ActorError>;
    /// A beacon block's post-state is now cached under `block_root`. The p2p
    /// layer holds the subnet attestations and aggregates that voted for it
    /// before it got there, since their checks read that state, and checks
    /// them again now.
    fn block_state_ready(&self, block_root: Root) -> Result<(), ActorError>;
    /// The chain actor's answer to [`P2PToBlockChain::grow_custody`]: it now
    /// requires `custody`'s columns of every block from `since_slot` on, and
    /// the data directory says so.
    fn custody_grown(&self, custody: GrownCustody, since_slot: Slot) -> Result<(), ActorError>;
}

/// A custody set larger than the one the node holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrownCustody {
    /// How many custody groups `columns` is made of.
    pub group_count: u64,
    /// Every column of those groups, the ones already held included.
    pub columns: Vec<u64>,
}

/// Where the sidecars handed to [`BlockChainToP2P::check_data_column_sidecars`]
/// came from, which decides what the p2p layer does with them before they
/// reach [`P2PToBlockChain::new_data_column_sidecars`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidecarOrigin {
    /// From the network, parked by the chain actor unchecked until the block
    /// they are judged against had a post-state: run the chain checks.
    Parked,
    /// Built by this node from the blobs its own execution client returned
    /// for a held block (`engine_getBlobsV2`).
    ///
    /// Already checked: the chain actor runs every chain check on them, KZG
    /// proofs included, before handing them over, though the fulu
    /// `p2p-interface.md` lets a client skip verifying blobs from its local
    /// execution layer. What is left is what it "MUST" do "as if the
    /// `data_column_sidecar` had been received via gossip": publish each on
    /// its subnet if and only if this node is subscribed to it, and record it
    /// in the anti-equivocation (seen) cache.
    ExecutionLayer,
    /// Rebuilt by this node, a supernode, from at least half of a block's
    /// stored columns (fulu `das-core.md`, "Reconstruction and
    /// cross-seeding"), for a block recent enough that its columns are still
    /// being gossiped.
    ///
    /// Already checked, like [`Self::ExecutionLayer`]: the chain actor runs
    /// every chain check on them, KZG proofs included, before handing them
    /// over. The specification has a node "expose the new column as if it had
    /// received it over the network": publish it on its subnet (a supernode
    /// is subscribed to every one) and record it in the seen cache, which is
    /// what the p2p layer does with it, exactly as for
    /// [`Self::ExecutionLayer`].
    Reconstruction,
}

/// What one block is missing, from the chain actor's point of view.
///
/// One message rather than a block fetch and a column fetch, because the
/// answer to "what does this node still need for this block" is one answer:
/// the block itself, some of its columns, or both. Splitting it left the
/// caller deciding which protocol to reach for, which is the p2p layer's
/// decision and not the chain's.
///
/// Chain-agnostic. A lean node never custodies a column, so it names an empty
/// `columns` and the request degenerates to the by-root block lookup it was
/// before.
#[derive(Clone, Debug)]
pub struct FetchRequest {
    /// The block all of this is about, and the key the p2p layer deduplicates
    /// an in-flight lookup on.
    pub block_root: Root,
    /// Whether the block itself is missing.
    ///
    /// Explicit rather than inferred from an empty `columns`: the two are
    /// disjoint today only by coincidence of the callers, and a p2p layer
    /// reading its own store to find out would pay a DB read per request to
    /// re-derive what the caller already knew.
    pub needs_block: bool,
    /// Whether the block's execution payload envelope is missing (gloas): the
    /// block is known, and it names a payload this node has no envelope for.
    /// Fetched by root, like the block.
    pub needs_envelope: bool,
    /// Columns of this block that this node custodies and does not have.
    ///
    /// Empty when nothing is missing, or when the block itself is, since a
    /// node that has never seen a block does not know what it committed to.
    pub columns: Vec<u64>,
}

/// How a block reached this node.
///
/// Distinguishes blocks announced on gossip from blocks pulled by req/resp
/// during sync: the two have very different arrival-time characteristics, so
/// consumers that care about timeliness must be able to tell them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockSource {
    /// Received on the block gossip topic.
    Gossip,
    /// Fetched via req/resp `BlocksByRange`, by range sync.
    Sync,
    /// Fetched via req/resp `BlocksByRoot`: the answer to this node's own
    /// fetch of that root, which it asks for because a block it holds names
    /// the root as its parent.
    ///
    /// Kept apart from [`Self::Sync`] because the chain actor may refuse such
    /// a block when every block waiting on it contradicts it (see
    /// `refuse_before_transition`): the blocks it was fetched for cannot use
    /// it, and the next block that names it fetches it again. A range-synced
    /// block was asked for by slot, not for any waiting block, so no waiting
    /// block may veto it. Measured as `sync`, like a range-synced block: both
    /// are req/resp arrivals.
    ByRoot,
    /// Re-delivered by the chain actor to itself, for a block it received
    /// before that block's own slot had started and held until it did.
    ///
    /// The p2p layer never sends this one: it is the only variant that says
    /// the block is not arriving now but arriving again, which is what keeps
    /// a held block out of the timeliness measurements its first arrival
    /// already fed.
    Deferred,
    /// Read from a corpus by the offline import benchmark
    /// (`ethlambda benchmark import replay`).
    ///
    /// The p2p layer never sends this one either. It exists so a replayed
    /// block's import sections are published under a label of their own:
    /// with no source at all they would not be published, and the harness
    /// reads its per-phase numbers from exactly those observations, while
    /// under `gossip` or `sync` they would pass for arrivals that crossed a
    /// wire.
    Replay,
}

/// Whether data column sidecars handed over to be parked
/// ([`P2PToBlockChain::data_column_sidecars_awaiting_parent`]) had their
/// signed header's signature verified against a recent state first.
///
/// Copies parked under one `(slot, block_root, index)` key can differ only in
/// that signature: the header's message is the block root itself, and the
/// cells and proofs were verified against the commitments before parking. So
/// a verified copy replaces an unverified one, and a second unverified copy
/// under another signature marks the one held as possibly forged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderSignature {
    /// A recent state verified it: the proposer's own signature.
    Verified,
    /// Nothing checked it: no cached state names its proposer, or the
    /// sidecar carries no signature (gloas).
    Unverified,
}

/// Whether the chain actor announces a block on the `block_gossip` chain
/// event when it arrives.
///
/// Separate from [`BlockSource`], which says how the block arrived and labels
/// its import metrics. The two disagree on the beacon wire: a gossip block
/// handed over on a `Queue` or `Ignore(Overloaded)` verdict arrived by gossip
/// without passing the `beacon_block` topic's validation rules, and a block a
/// validator client published through the Beacon API passed them without
/// arriving by gossip. The Beacon API's `block_gossip` names exactly the blocks
/// that passed, from either path, so only the sender knows which one this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockAnnouncement {
    /// Emit `block_gossip`: a beacon block that passed gossip validation
    /// (on its gossip `Accept`, or checked by the Beacon API before
    /// publishing), or a lean block from gossip, which validates nothing
    /// before import and has always announced every gossip block.
    Announce,
    /// Emit nothing: fetched by req/resp, re-delivered after a hold, replayed,
    /// or handed over on a gossip verdict other than `Accept`.
    Silent,
}

/// When a block's payload reached this node.
///
/// Carried on the message rather than read by the chain actor when it handles
/// one, because the two differ by however long the block sat in that actor's
/// mailbox, and that wait is invisible from the far side. It is also the one
/// thing about a block's arrival that no store state records, which is why it
/// rides here instead of being derived on receipt.
///
/// Instants rather than wall-clock milliseconds: these exist to be subtracted
/// from one another, and a monotonic clock is the only one that may be.
#[derive(Clone, Copy, Debug)]
pub struct BlockArrival {
    /// The payload came off the wire, before decompression.
    ///
    /// `None` where this node did not decode the block itself, which is the
    /// req/resp path: its codec has already produced a block by the time any
    /// handler sees one, so the only instant that path can report is the
    /// hand-off. `None` rather than a copy of `handed_off`, because a decode
    /// of zero reads as "free" where the truth is "not measured".
    pub decode_start: Option<Instant>,
    /// The block is about to be handed to the chain actor.
    ///
    /// Where `decode_start` is set, this doubles as the end of the decode
    /// section: a producer hands a block over as soon as it has one. On the
    /// beacon wire that "as soon as" includes gossip validation, since a
    /// gossiped block is not handed off until it has a verdict
    /// (`crate::beacon::verdict` in `ethlambda-p2p`), so `decode` there also
    /// covers the cheap checks, the stateful check itself, and the verdict's
    /// trip back through the p2p actor's mailbox. Not a wait for a free
    /// validation slot: `try_acquire_owned` never blocks, and a message
    /// arriving with none free is reported `Ignore(Overloaded)` immediately.
    pub handed_off: Instant,
    /// Set when this delivery re-delivers a block held for a slot that had
    /// not started.
    ///
    /// `Some` only alongside [`BlockSource::Deferred`]. It is what lets the
    /// held block's end-to-end timing still start where it really started,
    /// rather than at the re-delivery.
    pub deferred_from: Option<DeferredFrom>,
}

/// Where a re-delivered block was before it was re-delivered.
///
/// Carries the original source as well as the instant, because
/// [`BlockSource::Deferred`] on the re-delivery says how the block reached the
/// actor this time, not how it reached the node. Reporting a deferred block
/// under its own source would take it out of the population it belongs to:
/// a gossip block held for 200ms is still a gossip block, and the hold is
/// already visible as its own section of the import.
#[derive(Clone, Copy, Debug)]
pub struct DeferredFrom {
    pub at: Instant,
    pub source: BlockSource,
}

impl BlockArrival {
    /// The Unix millisecond this delivery came off the wire, given that the
    /// actor picked it up at `picked_up` (an [`Instant`]) at `picked_up_ms`
    /// (Unix milliseconds).
    ///
    /// The wire receipt predates validation and the mailbox wait, and it is
    /// what a sub-slot deadline should be judged against. Meant for every
    /// delivery carrying a [`BlockArrival`], blocks, envelopes and payload
    /// attestations alike.
    pub fn wire_ms(&self, picked_up: Instant, picked_up_ms: u64) -> u64 {
        let received = self.decode_start.unwrap_or(self.handed_off);
        let in_flight_ms = u64::try_from(picked_up.saturating_duration_since(received).as_millis())
            .unwrap_or(u64::MAX);
        picked_up_ms.saturating_sub(in_flight_ms)
    }

    /// An arrival whose earliest knowable moment is now.
    ///
    /// For producers that did not decode the block themselves, so have no
    /// earlier instant to report than the one they hand it over at.
    pub fn now() -> Self {
        Self {
            decode_start: None,
            handed_off: Instant::now(),
            deferred_from: None,
        }
    }
}

// --- Protocol: P2P -> BlockChain ---

#[protocol]
pub trait P2PToBlockChain: Send + Sync {
    /// A block for whichever chain this node follows.
    ///
    /// [`SignedBeaconBlock`] rather than a lean [`SignedBlock`] because its
    /// `Lean` variant carries one, and its `message:` accessors answer for that
    /// variant too. That is what lets the actor's import cascade be written
    /// once for both chains rather than twice.
    fn new_block(
        &self,
        block: SignedBeaconBlock,
        source: BlockSource,
        arrival: BlockArrival,
        announcement: BlockAnnouncement,
    ) -> Result<(), ActorError>;
    fn new_attestation(&self, attestation: SignedAttestation) -> Result<(), ActorError>;
    fn new_aggregated_attestation(
        &self,
        attestation: SignedAggregatedAttestation,
    ) -> Result<(), ActorError>;
    /// Data column sidecars that passed every check: gossip's own, for one it
    /// accepted, or the chain checks (`beacon::gossip::column::chain_checks`
    /// in `ethlambda-state-transition`) for any other.
    ///
    /// The chain actor stores these without checking them again. That is the
    /// point of running the checks in the p2p layer: a KZG batch and a BLS
    /// verification per sidecar cost too much on the actor's single thread,
    /// which also imports every block. Debug builds do check again, so a path
    /// that sends a sidecar it never checked fails a test rather than reaching
    /// the store.
    ///
    /// A batch rather than one sidecar, because every producer but gossip has
    /// a batch to hand: a `DataColumnsByRoot` answer carries every column of
    /// one block a peer held, and a `DataColumnsByRange` answer carries a span
    /// of them. Sending those one message at a time put one mailbox hop per
    /// sidecar between the answer and the actor that needed it, on the path
    /// that drains a backlog. Gossip sends a batch of one.
    ///
    /// The subnet is not carried: the p2p actor has already checked that each
    /// gossiped sidecar's own index maps to the subnet it arrived on, and
    /// nothing on the far side would do anything with it but check that
    /// again.
    fn new_data_column_sidecars(&self, sidecars: Vec<DataColumnSidecar>) -> Result<(), ActorError>;
    /// Data column sidecars the chain checks could not judge yet, because
    /// the block they are judged against has no post-state (a fulu sidecar's
    /// parent, a gloas sidecar's own block): the chain actor parks them and
    /// sends them back through [`BlockChainToP2P::check_data_column_sidecars`]
    /// once that block imports. `signature` says whether every one of them
    /// had its header signature verified first, which decides what a copy
    /// does to another already parked under the same key.
    fn data_column_sidecars_awaiting_parent(
        &self,
        sidecars: Vec<DataColumnSidecar>,
        signature: HeaderSignature,
    ) -> Result<(), ActorError>;
    /// An aggregate that passed every `beacon_aggregate_and_proof` condition,
    /// `attesting_indices` included: either `ethlambda-p2p`'s beacon gossip
    /// verdict machinery accepted it, or the Beacon API ran the same checks on
    /// one a validator client submitted. The chain actor only has to apply it
    /// to fork choice.
    ///
    /// Separate from [`Self::new_aggregated_attestation`], which carries
    /// lean's unrelated [`SignedAggregatedAttestation`]: the two chains'
    /// aggregate containers share no type, so unlike [`Self::new_block`] there
    /// is nothing for one message to be generic over.
    ///
    /// Boxed for the reason `ethlambda-p2p`'s own gossip enum boxes it: two
    /// signed block headers' worth of payload would otherwise set the size of
    /// every message in this protocol.
    ///
    /// `attesting_indices` are the validators whose votes the aggregate
    /// signature verified, resolved once against the committee p2p's gossip
    /// validation already looked up. The chain actor never rebuilds a
    /// committee or checks a signature for this topic: its only consumer is
    /// `ethlambda_state_transition`'s apply-only
    /// `fork_choice::apply_verified_aggregate`.
    ///
    /// One aggregate per message rather than a batch, unlike
    /// [`Self::new_data_column_sidecars`]: each producer has exactly one to
    /// hand. There are two, gossip on `Accept` and
    /// [`RpcToP2P::publish_beacon_aggregate`], since gossip never delivers a
    /// node its own messages: without the second, an aggregate this node's
    /// validator client submitted would reach neither its fork choice nor its
    /// `attestation` event stream.
    fn new_beacon_aggregate(
        &self,
        aggregate: Box<SignedAggregateAndProof>,
        attesting_indices: Vec<ValidatorIndex>,
        arrival: AggregateArrival,
    ) -> Result<(), ActorError>;
    /// A gloas execution payload envelope that passed gossip validation (or
    /// was fetched), for the chain actor to verify against its block's
    /// post-state and apply to fork choice.
    ///
    /// Boxed for the reason [`Self::new_beacon_aggregate`] is: the envelope
    /// carries a whole execution payload. `arrival` is the same shape a block
    /// brings, since the actor reads the clock the envelope arrived at to
    /// judge its payload timeliness.
    fn new_execution_payload_envelope(
        &self,
        envelope: Box<SignedExecutionPayloadEnvelope>,
        arrival: BlockArrival,
    ) -> Result<(), ActorError>;
    /// A gloas payload attestation message that passed gossip validation, for
    /// the chain actor to apply to fork choice. Not queued when its block is
    /// not imported yet: a vote is only valid within its own slot.
    fn new_payload_attestation_message(
        &self,
        message: PayloadAttestationMessage,
        arrival: BlockArrival,
    ) -> Result<(), ActorError>;
    /// Signed proposer preferences for `proposal_slot` were recorded in the
    /// shared builder market, accepted from gossip or submitted through the
    /// Beacon API. The market holds them; this only tells the chain actor,
    /// whose `payload_attributes` event carries the fee recipient and gas
    /// target they name, that the next slot's attributes may have changed.
    fn new_proposer_preferences(&self, proposal_slot: u64) -> Result<(), ActorError>;
    /// An attester slashing that passed the `attester_slashing` gossip
    /// conditions, for the chain actor to run fork choice's
    /// `on_attester_slashing` on: the specification runs it "immediately upon
    /// receiving a new attester slashing from either within a block or
    /// directly on the wire", so the validators it proves equivocating stop
    /// counting towards any block's weight before a block includes it.
    ///
    /// Two producers, as for [`Self::new_beacon_aggregate`]: gossip on
    /// `Accept`, and [`RpcToP2P::publish_beacon_operation`] for one submitted
    /// through the Beacon API's pool, since gossip never delivers a node its
    /// own messages. Neither sends one that slashes no validator it has not
    /// already seen slashed (gossip's first-valid rule, the API's submission
    /// ledger), so how many arrive is bounded by the validators actually
    /// caught equivocating; a repeat changes nothing, as the set only grows.
    ///
    /// The actor checks it again, against the justified state as
    /// `on_attester_slashing` does, so one that is valid under the head state
    /// but not there changes nothing.
    ///
    /// Electra's container, which every fork this node serves operations
    /// under hands over (see [`BeaconOperation`]). Boxed for the reason
    /// [`Self::new_beacon_aggregate`] is.
    fn new_attester_slashing(&self, slashing: Box<AttesterSlashing>) -> Result<(), ActorError>;
    /// The attached validators require more custody groups than the node
    /// holds: hold `custody` from a slot of the chain actor's choosing on, and
    /// answer with [`BlockChainToP2P::custody_grown`].
    ///
    /// The chain actor chooses because it is the only importer of blocks: no
    /// block of that slot or a later one may have been imported on the smaller
    /// set. A set no larger than the one it holds is ignored, so asking again
    /// before the answer came is harmless.
    fn grow_custody(&self, custody: GrownCustody) -> Result<(), ActorError>;
}

/// When an aggregate reached this node, for the one metric that cannot be
/// derived on the far side of the mailbox.
///
/// The mailbox hop is the failure mode applying gossip aggregates introduces:
/// this topic carries up to `MAX_COMMITTEES_PER_SLOT * TARGET_AGGREGATORS_PER_COMMITTEE`
/// messages a slot, and if they start queueing behind block imports the votes
/// arrive too late to move the head while every per-aggregate timing still
/// looks healthy. Measuring it means capturing an instant before the queue and
/// reading it after, which is what this carries.
///
/// [`BlockArrival`]'s shape without its `deferred_from`: an aggregate held for
/// a slot that has not started is held *inside* the chain actor, so that wait
/// is measured where it happens rather than travelling on the message.
///
/// `decode_start` is not optional, unlike [`BlockArrival`]'s: an aggregate a
/// validator client submitted through the Beacon API crossed no wire, so it
/// reports [`AggregateArrival::now`], both instants at the hand-off, and its
/// end-to-end time is the mailbox wait plus the apply.
#[derive(Clone, Copy, Debug)]
pub struct AggregateArrival {
    /// The payload came off the wire, before decompression.
    pub decode_start: Instant,
    /// The aggregate is about to be handed to the chain actor, which is also
    /// the end of the decode.
    pub handed_off: Instant,
}

impl AggregateArrival {
    /// An arrival whose earliest knowable moment is now, for a producer that
    /// decoded nothing.
    pub fn now() -> Self {
        let now = Instant::now();
        Self {
            decode_start: now,
            handed_off: now,
        }
    }
}

// --- Protocol: RPC -> P2P ---

/// What gossipsub did with a publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishOutcome {
    /// Handed to at least one peer.
    Published,
    /// Refused as a duplicate. A message's id is its topic and payload alone,
    /// and gossipsub keeps the id of every message it sent to a peer or
    /// received from one for its duplicate cache's lifetime (`seen_ttl`, two
    /// epochs on the beacon wire), refusing to publish it again until then. So
    /// this very message went out from this node earlier, or a peer sent it
    /// here: it cannot be sent again, and that is not this publish failing.
    /// (An earlier publish that found every peer's queue full left its id
    /// there too, so its retry also lands here although no peer got it, and so
    /// does a message a peer sent here that this node never relayed. The
    /// network actor answers either duplicate of a sync committee message or
    /// contribution with [`Self::Failed`], and with this only one it knows it
    /// sent or relayed.)
    Duplicate,
    /// Not handed to any peer, with the reason for the log: no peer is
    /// subscribed to the topic (`NoPeersSubscribedToTopic`, in which case
    /// gossipsub keeps no trace of the message and a later publish of it can
    /// still go out), every recipient's queue was full (gossipsub keeps the
    /// id then, see [`Self::Duplicate`]), the message is too large, or the
    /// adapter is gone.
    Failed(String),
}

impl PublishOutcome {
    /// Whether no peer was handed the message, so it is still owed a publish.
    pub fn failed(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

/// What the Beacon API asks of the network.
///
/// A protocol of its own rather than more methods on [`BlockChainToP2P`]:
/// these requests come from a validator client through the HTTP server, not
/// from the chain actor, and a beacon node's chain actor has nothing to publish
/// on its own behalf.
#[protocol]
pub trait RpcToP2P: Send + Sync {
    /// Gossip one unaggregated attestation on `beacon_attestation_{subnet_id}`.
    ///
    /// The caller has already validated it and computed its subnet: both need
    /// the committee assignment, which needs a state, and the p2p actor holds
    /// none.
    fn publish_beacon_attestation(
        &self,
        subnet_id: u64,
        attestation: SingleAttestation,
    ) -> Result<(), ActorError>;
    /// Gossip one signed aggregate on `beacon_aggregate_and_proof`, already
    /// validated by the caller for the same reason as above, and hand it to
    /// the chain actor, as [`Self::publish_beacon_block`] does with a block
    /// and for the same reason.
    ///
    /// `attesting_indices` are the validators the caller's validation
    /// resolved the aggregate's bits to, which is what the chain actor applies
    /// to fork choice; see [`P2PToBlockChain::new_beacon_aggregate`].
    fn publish_beacon_aggregate(
        &self,
        aggregate: SignedAggregateAndProof,
        attesting_indices: Vec<ValidatorIndex>,
    ) -> Result<(), ActorError>;
    /// Gossip one operation on its topic, already validated by the caller.
    fn publish_beacon_operation(&self, operation: BeaconOperation) -> Result<(), ActorError>;
    /// Join attestation subnets a validator client's aggregators need, each
    /// until the end of the paired slot, so their committees' attestations
    /// reach this node's pool. `(subnet_id, slot)` pairs.
    fn subscribe_attestation_subnets(&self, subnets: Vec<(u64, u64)>) -> Result<(), ActorError>;
    /// Gossip one sync committee message on `sync_committee_{id}` for every id
    /// in `subnet_ids` (every subnet its validator has a seat in, computed by
    /// the caller from the head state), and mark it seen. Checked by the caller.
    fn publish_sync_committee_message(
        &self,
        subnet_ids: Vec<u64>,
        message: SyncCommitteeMessage,
    ) -> Result<(), ActorError>;
    /// [`Self::publish_sync_committee_message`], answering with what gossipsub
    /// did with the message on each of `subnet_ids`.
    ///
    /// The network actor settles the publish in the node's sync committee pool
    /// (`SyncCommitteePool::settle_message_publish`) before it answers, so the
    /// message is marked seen where the network has it and owed a publish where
    /// it does not whatever becomes of the caller: one that stops waiting, as
    /// the request's timeout makes it, leaves it as it found it.
    ///
    /// The default is for an implementation with no gossipsub to ask, such as a
    /// test's recorder: what it takes counts as published, and its caller is
    /// the one to settle it.
    fn publish_sync_committee_message_reporting(
        &self,
        subnet_ids: Vec<u64>,
        message: SyncCommitteeMessage,
    ) -> Response<Vec<(u64, PublishOutcome)>> {
        let published = subnet_ids
            .iter()
            .map(|&subnet_id| (subnet_id, PublishOutcome::Published))
            .collect();
        Response::ready(
            self.publish_sync_committee_message(subnet_ids, message)
                .map(|()| published),
        )
    }
    /// Gossip one signed contribution on `sync_committee_contribution_and_proof`,
    /// and mark it seen. Checked by the caller.
    fn publish_sync_committee_contribution(
        &self,
        contribution: SignedContributionAndProof,
    ) -> Result<(), ActorError>;
    /// [`Self::publish_sync_committee_contribution`], answering with what
    /// gossipsub did with it, settled in the pool before that as
    /// [`Self::publish_sync_committee_message_reporting`]'s is. The default is
    /// that method's too.
    fn publish_sync_committee_contribution_reporting(
        &self,
        contribution: SignedContributionAndProof,
    ) -> Response<PublishOutcome> {
        Response::ready(
            self.publish_sync_committee_contribution(contribution)
                .map(|()| PublishOutcome::Published),
        )
    }
    /// Join sync committee subnets until the paired epoch (exclusive), so a
    /// validator client's committee members can publish on them and its
    /// aggregators hear their subcommittee. `(subnet_id, until_epoch)` pairs.
    fn subscribe_sync_committee_subnets(&self, subnets: Vec<(u64, u64)>) -> Result<(), ActorError>;
    /// Gossip a block a validator client signed, then every one of its data
    /// column sidecars, and import it with this node's custody columns: gossip
    /// never delivers a node its own messages, so without the second half
    /// this node would not follow its own proposal. Checked by the caller as
    /// above, the sidecars included. `sidecars` is empty for a block without
    /// blobs.
    fn publish_beacon_block(
        &self,
        block: SignedBeaconBlock,
        sidecars: Vec<DataColumnSidecar>,
    ) -> Result<(), ActorError>;
    /// Gossip a gloas execution payload envelope a validator client signed on
    /// `execution_payload`, and its blobs' data column sidecars on their
    /// subnets, then hand both to the chain actor: as for a block, gossip never
    /// delivers a node its own messages. Checked by the caller as above.
    ///
    /// Boxed for the reason [`P2PToBlockChain::new_execution_payload_envelope`]
    /// is: the envelope carries a whole execution payload.
    fn publish_execution_payload_envelope(
        &self,
        envelope: Box<SignedExecutionPayloadEnvelope>,
        sidecars: Vec<DataColumnSidecar>,
    ) -> Result<(), ActorError>;
    /// Gossip a signed execution payload bid on `execution_payload_bid`. The
    /// caller ran the gossip rules and recorded it in the shared
    /// `BuilderMarket` (seen keys and pool), so the p2p actor only publishes.
    fn publish_execution_payload_bid(
        &self,
        bid: SignedExecutionPayloadBid,
    ) -> Result<(), ActorError>;
    /// Gossip signed proposer preferences on `proposer_preferences`, under the
    /// proposal slot's digest. Validated and cached by the caller.
    fn publish_proposer_preferences(
        &self,
        preferences: SignedProposerPreferences,
    ) -> Result<(), ActorError>;
    /// Gossip a payload timeliness committee member's vote on
    /// `payload_attestation_message` and hand it to the chain actor. Checked by
    /// the caller as above.
    fn publish_payload_attestation_message(
        &self,
        message: PayloadAttestationMessage,
    ) -> Result<(), ActorError>;
}

// --- Shared state: P2P -> RPC ---

/// The beacon `MetaData` this node answers its peers with.
///
/// The two bitfields are kept as their SSZ bytes, which is also what the
/// Beacon API's `/eth/v1/node/identity` reports (hex-encoded), so a reader
/// needs neither the subnet counts nor the bitvector types.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdvertisedMetaData {
    pub seq_number: u64,
    /// `attnets`: the attestation subnets this node serves.
    pub attnets: Vec<u8>,
    /// `syncnets`: the sync committee subnets this node serves.
    pub syncnets: Vec<u8>,
    /// `custody_group_count`: how many custody groups this node advertises
    /// (`MetaData` v3). Its ENR's `cgc` carries the same count, and follows it
    /// when validator custody raises it at runtime.
    pub custody_group_count: u64,
}

/// Shared, runtime-readable copy of the node's [`AdvertisedMetaData`].
///
/// The p2p layer is the sole writer: it publishes whenever the `MetaData` it
/// answers peers with changes, which is also every time it bumps
/// `seq_number`. Read paths outside it, the Beacon API's
/// `/eth/v1/node/identity` in particular, clone the handle and read the
/// current value, so that endpoint reports what peers are told rather than a
/// copy taken at startup.
#[derive(Clone, Debug, Default)]
pub struct MetaDataController {
    metadata: Arc<RwLock<AdvertisedMetaData>>,
}

impl MetaDataController {
    /// Publish the current `MetaData`.
    pub fn set(&self, metadata: AdvertisedMetaData) {
        *self.metadata.write().expect("metadata lock poisoned") = metadata;
    }

    /// Read the current `MetaData`.
    pub fn get(&self) -> AdvertisedMetaData {
        self.metadata
            .read()
            .expect("metadata lock poisoned")
            .clone()
    }
}

/// This node's ENR and the addresses it advertises, as the Beacon API's
/// `/eth/v1/node/identity` reports them.
///
/// All three come from one read of the record discovery serves, so they
/// always describe the same record, even while IP voting re-signs it. Strings
/// rather than ENR or libp2p types, so this crate stays free of both.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdvertisedRecord {
    /// The record, `enr:`-prefixed. Empty when there is none.
    pub enr: String,
    /// The libp2p multiaddrs a peer reading the record dials, QUIC first,
    /// each ending in `/p2p/<peer id>`.
    pub p2p_addresses: Vec<String>,
    /// The record's discv5 multiaddr, likewise.
    pub discovery_addresses: Vec<String>,
}

// --- Shared state: BlockChain -> RPC ---

/// The data columns this node custodies, and from which slot on.
///
/// Validator custody can grow the set on a running node. A block from before
/// the growth was imported on the smaller set, so what is required of a block
/// depends on its slot ([`Self::at`]). Empty on a node with nothing to custody.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodySet {
    newest: Vec<u64>,
    /// The set before the last growth, and the first slot it no longer
    /// applies to.
    before: Option<(Slot, Vec<u64>)>,
}

impl CustodySet {
    /// Every column custodied from now on.
    pub fn newest(&self) -> &[u64] {
        &self.newest
    }

    /// The columns required of a block at `slot`.
    pub fn at(&self, slot: Slot) -> &[u64] {
        match &self.before {
            Some((until, columns)) if slot < *until => columns,
            _ => &self.newest,
        }
    }

    /// Require `columns` from `since_slot` on, and what was the newest set
    /// below it.
    ///
    /// Only one earlier set is kept. If the set grows again before the last
    /// growth's slot, the slots below that one are held to the set in between,
    /// which is more than they were and never less.
    pub fn grow(&mut self, columns: Vec<u64>, since_slot: Slot) {
        let before = std::mem::replace(&mut self.newest, columns);
        self.before = Some((since_slot, before));
    }
}

impl From<Vec<u64>> for CustodySet {
    fn from(columns: Vec<u64>) -> Self {
        Self {
            newest: columns,
            before: None,
        }
    }
}

/// Shared, runtime-readable copy of the node's [`CustodySet`].
///
/// The chain actor is the sole writer. The Beacon API reads it per request, so
/// it judges a block's columns by the set the import did.
#[derive(Clone, Debug, Default)]
pub struct CustodyController {
    custody: Arc<RwLock<CustodySet>>,
}

impl CustodyController {
    pub fn new(custody: CustodySet) -> Self {
        Self {
            custody: Arc::new(RwLock::new(custody)),
        }
    }

    /// Publish the current set.
    pub fn set(&self, custody: CustodySet) {
        *self.custody.write().expect("custody lock poisoned") = custody;
    }

    /// Read the current set.
    pub fn get(&self) -> CustodySet {
        self.custody.read().expect("custody lock poisoned").clone()
    }
}

// --- Shared state: RPC -> P2P ---

/// The validators a validator client has said it runs on this node, each with
/// the epoch it was last named in.
///
/// Fulu's validator custody (`validator.md`, "Validator custody") sizes a
/// node's custody by the validators attached to it, and a beacon node learns
/// which those are only from its validator clients' calls. The Beacon API
/// records every index named by `beacon_committee_subscriptions` and
/// `prepare_beacon_proposer`, which a validator client repeats every epoch;
/// the p2p layer reads the set once an epoch. A validator not named again for
/// [`Self::EXPIRY_EPOCHS`] epochs stops counting, so a detached validator
/// client stops raising this node's custody (the count already raised is kept;
/// see the p2p layer's `validator_custody`).
///
/// In memory only, like the fee recipients: a restarted node relearns the set
/// from the next calls. A poisoned lock is recovered, as in
/// [`PeerTableController`]: each critical section is one map operation.
#[derive(Clone, Debug, Default)]
pub struct AttachedValidators {
    last_named: Arc<Mutex<HashMap<ValidatorIndex, Epoch>>>,
}

impl AttachedValidators {
    /// How many epochs past the one a validator was last named in it still
    /// counts as attached. Two, so a validator client that repeats its calls
    /// once an epoch, whenever in the epoch it does so, is never dropped
    /// between them.
    pub const EXPIRY_EPOCHS: Epoch = 2;

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ValidatorIndex, Epoch>> {
        self.last_named
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Record that a validator client named `indices` at `epoch`. A later
    /// mention moves an entry forward; an earlier one never moves it back.
    pub fn record(&self, indices: impl IntoIterator<Item = ValidatorIndex>, epoch: Epoch) {
        let mut last_named = self.lock();
        for index in indices {
            let entry = last_named.entry(index).or_insert(epoch);
            *entry = (*entry).max(epoch);
        }
    }

    /// The validators still attached at `epoch`, ascending: those last named
    /// at most [`Self::EXPIRY_EPOCHS`] epochs before it. Forgets the rest.
    pub fn at(&self, epoch: Epoch) -> Vec<ValidatorIndex> {
        let mut last_named = self.lock();
        last_named.retain(|_, named| named.saturating_add(Self::EXPIRY_EPOCHS) >= epoch);
        let mut indices: Vec<ValidatorIndex> = last_named.keys().copied().collect();
        indices.sort_unstable();
        indices
    }
}

/// Which side opened a peer's first connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerDirection {
    /// The remote dialed us.
    Inbound,
    /// We dialed the remote.
    Outbound,
}

impl PeerDirection {
    /// The value the Beacon API's `Peer.direction` carries.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
        }
    }
}

/// One connected peer, as the Beacon API's `/eth/v1/node/peers` reports it.
///
/// Strings rather than libp2p types, so this crate stays free of libp2p.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectedPeer {
    /// The peer's libp2p id, base58.
    pub peer_id: String,
    pub direction: PeerDirection,
    /// The remote address of the connection that made the peer connected,
    /// ending in `/p2p/<peer id>`. Set on the first connection and not updated
    /// by later ones; for an inbound peer it is the remote's ephemeral source
    /// port, not an address to dial.
    pub last_seen_p2p_address: String,
    /// The peer's `enr:`-prefixed record, when discovery supplied one: the dial
    /// loop keeps it by peer id for every peer it dials, so a peer that
    /// connected inbound first still carries it if we had discovered it too.
    /// `None` otherwise; no request is made to fetch one.
    pub enr: Option<String>,
}

/// Shared, runtime-readable table of the peers this node is connected to.
///
/// The p2p layer is the sole writer: it inserts a peer when its first
/// connection is established and removes it when its last one closes, so only
/// connected peers are ever in the table. The Beacon API's
/// `/eth/v1/node/peers` clones the handle and reads it at request time.
///
/// A poisoned lock is recovered rather than unwrapped: every critical section
/// is a single map call, so a panic while it was held cannot leave the map
/// half-updated, and refusing it would take the p2p actor and every peers
/// request down with it.
#[derive(Clone, Debug, Default)]
pub struct PeerTableController {
    peers: Arc<RwLock<HashMap<String, ConnectedPeer>>>,
}

impl PeerTableController {
    fn read(&self) -> RwLockReadGuard<'_, HashMap<String, ConnectedPeer>> {
        self.peers.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, HashMap<String, ConnectedPeer>> {
        self.peers.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record a peer as connected, replacing any earlier entry for it.
    pub fn insert(&self, peer: ConnectedPeer) {
        self.write().insert(peer.peer_id.clone(), peer);
    }

    /// Drop a peer that no longer holds a connection.
    pub fn remove(&self, peer_id: &str) {
        self.write().remove(peer_id);
    }

    /// One connected peer, if it is.
    pub fn get(&self, peer_id: &str) -> Option<ConnectedPeer> {
        self.read().get(peer_id).cloned()
    }

    /// How many peers are connected, without copying the table.
    pub fn len(&self) -> usize {
        self.read().len()
    }

    /// Whether no peer is connected.
    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }

    /// Every connected peer, ordered by peer id so a response is stable
    /// between polls.
    pub fn snapshot(&self) -> Vec<ConnectedPeer> {
        let mut peers: Vec<_> = self.read().values().cloned().collect();
        peers.sort_by(|a, b| a.peer_id.cmp(&b.peer_id));
        peers
    }
}

#[cfg(test)]
mod peer_table_tests {
    use super::*;

    fn peer(id: &str, direction: PeerDirection) -> ConnectedPeer {
        ConnectedPeer {
            peer_id: id.to_string(),
            direction,
            last_seen_p2p_address: format!("/ip4/10.0.0.1/tcp/9000/p2p/{id}"),
            enr: None,
        }
    }

    #[test]
    fn a_peer_is_present_from_insert_until_remove() {
        let table = PeerTableController::default();
        table.insert(peer("b", PeerDirection::Inbound));
        assert_eq!(table.get("b").unwrap().direction, PeerDirection::Inbound);
        assert_eq!(table.len(), 1);

        table.remove("b");
        assert!(table.get("b").is_none());
        assert!(table.snapshot().is_empty());
        assert!(table.is_empty());
    }

    #[test]
    fn a_poisoned_table_still_reads_and_writes() {
        let table = PeerTableController::default();
        table.insert(peer("a", PeerDirection::Inbound));
        let poisoner = table.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.peers.write().unwrap();
            panic!("poison the peer table lock");
        })
        .join();
        assert!(table.peers.is_poisoned());

        assert_eq!(table.len(), 1);
        table.insert(peer("b", PeerDirection::Outbound));
        assert_eq!(table.snapshot().len(), 2);
    }

    #[test]
    fn inserting_twice_keeps_one_entry_with_the_latest_value() {
        let table = PeerTableController::default();
        table.insert(peer("a", PeerDirection::Inbound));
        table.insert(peer("a", PeerDirection::Outbound));
        let peers = table.snapshot();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].direction, PeerDirection::Outbound);
    }

    #[test]
    fn the_snapshot_is_ordered_by_peer_id_and_shared_between_clones() {
        let table = PeerTableController::default();
        let reader = table.clone();
        table.insert(peer("c", PeerDirection::Outbound));
        table.insert(peer("a", PeerDirection::Inbound));
        let ids: Vec<_> = reader.snapshot().into_iter().map(|p| p.peer_id).collect();
        assert_eq!(ids, ["a", "c"]);
    }
}

// --- Init messages ---
// Used to wire actors together after spawn.

#[derive(Clone)]
pub struct InitP2P {
    pub p2p: BlockChainToP2PRef,
}
impl Message for InitP2P {
    type Result = ();
}

#[derive(Clone)]
pub struct InitBlockChain {
    pub blockchain: P2PToBlockChainRef,
}
impl Message for InitBlockChain {
    type Result = ();
}

// --- Sink: P2P -> event stream ---

/// A gloas gossip object that passed its topic's validation inside
/// `ethlambda-p2p`, for the Beacon API's event stream.
///
/// These are the topics whose objects never reach the chain actor, which is
/// the event bus's usual publisher: bids and proposer preferences are
/// validated and kept in the p2p layer's `BuilderMarket`, and a payload
/// attestation message is pooled there. Carrying only what each event shows
/// keeps the sink free of a dependency on the blockchain crate, which owns
/// the bus.
#[derive(Clone, Debug)]
pub enum GossipEvent {
    /// An `execution_payload` envelope passed gossip validation. Only the
    /// fields the event shows are carried, since the envelope itself holds a
    /// whole execution payload.
    ExecutionPayloadGossip {
        slot: u64,
        builder_index: u64,
        block_hash: ExecutionBlockHash,
        block_root: Root,
    },
    /// An `execution_payload_bid` passed gossip validation.
    ExecutionPayloadBid(Box<SignedExecutionPayloadBid>),
    /// A `payload_attestation_message` passed gossip validation.
    PayloadAttestationMessage(PayloadAttestationMessage),
    /// A `proposer_preferences` message passed gossip validation.
    ProposerPreferences(Box<SignedProposerPreferences>),
    /// A `beacon_attestation_{subnet_id}` single attestation passed gossip
    /// validation (the `single_attestation` event). Boxed because the bus
    /// moves the box as is into its `ChainEvent::SingleAttestation`, the
    /// element its ring stores, which is boxed to keep that ring's slots
    /// small.
    SingleAttestation(Box<SingleAttestation>),
    /// A voluntary exit, proposer slashing, attester slashing or BLS change
    /// passed its topic's gossip rules, from gossip or the Beacon API's pool
    /// routes (the four operation events). Boxed like the other wide payloads.
    Operation(Box<BeaconOperation>),
    /// A `SignedContributionAndProof` passed the
    /// `sync_committee_contribution_and_proof` rules, from gossip or
    /// `POST /eth/v1/validator/contribution_and_proofs` (the
    /// `contribution_and_proof` event). Boxed like the other wide payloads.
    ContributionAndProof(Box<SignedContributionAndProof>),
}

/// Which event-stream topic a [`GossipEvent`] goes out on, known before the
/// event is built.
///
/// The event bus keys its subscriptions by its own topic type, which lives
/// in the blockchain crate above this one, so the sink is asked about a
/// topic in these terms and maps them itself. An operation event's topic is
/// the operation's own: `voluntary_exit`, `proposer_slashing`,
/// `attester_slashing` or `bls_to_execution_change`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipEventKind {
    ExecutionPayloadGossip,
    ExecutionPayloadBid,
    PayloadAttestationMessage,
    ProposerPreferences,
    SingleAttestation,
    VoluntaryExit,
    ProposerSlashing,
    AttesterSlashing,
    BlsToExecutionChange,
    ContributionAndProof,
}

impl GossipEventKind {
    /// The topic an `operation`'s event goes out on.
    pub fn of_operation(operation: &BeaconOperation) -> Self {
        match operation {
            BeaconOperation::VoluntaryExit(_) => Self::VoluntaryExit,
            BeaconOperation::ProposerSlashing(_) => Self::ProposerSlashing,
            BeaconOperation::AttesterSlashing(_) => Self::AttesterSlashing,
            BeaconOperation::BlsToExecutionChange(_) => Self::BlsToExecutionChange,
        }
    }
}

impl GossipEvent {
    /// The topic this event goes out on.
    pub fn kind(&self) -> GossipEventKind {
        match self {
            Self::ExecutionPayloadGossip { .. } => GossipEventKind::ExecutionPayloadGossip,
            Self::ExecutionPayloadBid(_) => GossipEventKind::ExecutionPayloadBid,
            Self::PayloadAttestationMessage(_) => GossipEventKind::PayloadAttestationMessage,
            Self::ProposerPreferences(_) => GossipEventKind::ProposerPreferences,
            Self::SingleAttestation(_) => GossipEventKind::SingleAttestation,
            Self::Operation(operation) => GossipEventKind::of_operation(operation),
            Self::ContributionAndProof(_) => GossipEventKind::ContributionAndProof,
        }
    }
}

/// Where `ethlambda-p2p` reports [`GossipEvent`]s.
///
/// Implemented by the event bus in `ethlambda-blockchain`, so the p2p layer
/// can feed `/eth/v1/events` without depending on the crate that owns it.
/// Best-effort like the bus itself: `emit` never blocks and never fails.
pub trait GossipEventSink: Send + Sync {
    /// Whether anything listens, to any topic. For a site that has not
    /// decided which topic its event is yet; one that has asks
    /// [`Self::has_subscribers_for`].
    fn has_subscribers(&self) -> bool;

    /// Whether anything would receive an event of `kind`: a subscription
    /// naming its topic, or one taking every event. Asked before building a
    /// payload that costs a clone, so a node whose subscribers all follow
    /// other topics (a validator client's `head` stream, say) pays nothing
    /// for the high-rate gossip ones.
    ///
    /// Defaults to [`Self::has_subscribers`], which never answers no where
    /// this would answer yes.
    fn has_subscribers_for(&self, kind: GossipEventKind) -> bool {
        let _ = kind;
        self.has_subscribers()
    }

    /// Publish `event` to every current subscriber.
    fn emit(&self, event: GossipEvent);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A validator stays attached for `EXPIRY_EPOCHS` epochs after it was last
    /// named, and is forgotten the epoch after.
    #[test]
    fn an_attached_validator_expires_after_two_silent_epochs() {
        let attached = AttachedValidators::default();
        attached.record([7, 3], 10);
        assert_eq!(attached.at(10), vec![3, 7]);
        assert_eq!(attached.at(12), vec![3, 7]);
        assert_eq!(attached.at(13), Vec::<ValidatorIndex>::new());
        // Forgotten, not merely hidden: an earlier epoch does not bring it back.
        assert_eq!(attached.at(10), Vec::<ValidatorIndex>::new());
    }

    /// Naming a validator again keeps it attached; naming it with an older
    /// epoch (a late request) does not shorten what a newer one granted.
    #[test]
    fn a_repeated_mention_extends_the_attachment() {
        let attached = AttachedValidators::default();
        attached.record([5], 10);
        attached.record([5, 6], 12);
        attached.record([5], 11);
        assert_eq!(attached.at(14), vec![5, 6]);
        assert_eq!(attached.at(15), Vec::<ValidatorIndex>::new());
    }

    /// Clones share one set: the Beacon API records into the handle the p2p
    /// layer reads.
    #[test]
    fn clones_share_the_attached_set() {
        let attached = AttachedValidators::default();
        attached.clone().record([1], 0);
        assert_eq!(attached.at(0), vec![1]);
    }
}
