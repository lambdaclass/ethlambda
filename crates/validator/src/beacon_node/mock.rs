//! A `BeaconNodeApi` that answers from values a test sets, used by the duty
//! service tests. Compiled only under `cfg(test)`.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ethlambda_telemetry::pq_events::link::{DutyRevision, PublicationEvidence};
use ethlambda_types::beacon::builder::{BlindedBeaconBlock, SignedValidatorRegistrationV1};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::containers::altair;
use ethlambda_types::beacon::containers::electra::{Attestation, SignedAggregateAndProof};
use ethlambda_types::beacon::containers::gloas;
use ethlambda_types::beacon::containers::shared::AttestationData;
use ethlambda_types::beacon::containers::shared::Checkpoint;
use ethlambda_types::beacon::containers::shared::SignedVoluntaryExit;
use ethlambda_types::beacon::containers::{ExecutionPayloadEnvelope, ProposedBlock};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::primitives::{
    BlsPubkey, BlsSignature, Epoch, Root, Slot, ValidatorIndex,
};
use tokio::sync::{Notify, Semaphore};

use crate::beacon_node::block_contents::{
    Contents, GloasPayload, ProducedBlock, Producer, empty_block_for, empty_gloas_block_for,
    empty_gloas_envelope_for, heze_block_from, heze_envelope_from,
};
use crate::beacon_node::dto::{
    AttesterDutyDto, BlobLimits, CommitteeSubscriptionDto, ProposerDutyDto, ProposerPreparationDto,
    PtcDutyDto, SingleAttestationDto, SyncCommitteeSubscriptionDto, SyncDutyDto,
};
use crate::beacon_node::events::{EventSource, EventStream, NodeEvent, Topic};
use crate::beacon_node::health::SyncStatus;
use crate::beacon_node::{
    AggregateAttestation, AggregateKind, AttesterDuties, BeaconCommitteeSelection, BeaconNodeApi,
    BlockRequest, Delivery, EnvelopeBody, Genesis, Liveness, ProposerDuties, PtcDuties, Published,
    ServedSpec, SignedAggregates, SyncCommitteeSelection, ValidatorDetails, ValidatorEntry,
    validate_sync_contribution,
};
use crate::error::{BeaconNodeFailure, Error, Result};

/// What the mock produces at a gloas slot.
#[derive(Debug, Clone, Copy)]
pub struct GloasBlockSpec {
    pub slot: Slot,
    pub proposer_index: ValidatorIndex,
    /// The builder the bid names; `BUILDER_INDEX_SELF_BUILD` for a self-build.
    pub builder_index: u64,
    /// Whether `produce_block` returns the envelope with the block, as
    /// `include_payload=true` does.
    pub include_payload: bool,
}

/// A `BeaconNodeApi` driven entirely by fields and methods a test controls,
/// rather than by a network or a real beacon node.
#[derive(Default)]
pub struct MockBeaconNode {
    /// Failures keyed by method name, plus an optional catch-all.
    ///
    /// Per-method rather than blanket because the scenarios worth testing are
    /// partial: a node that answers `genesis` and `spec` at startup and then
    /// fails `attester_duties` every epoch is a real and common shape, and a
    /// single flag cannot express it.
    pub failures: Mutex<HashMap<&'static str, String>>,
    /// When set, every method fails with this message, regardless of `failures`.
    pub fail_everything: Option<String>,
    pub genesis: Option<Genesis>,
    /// What `spec` answers with. `None` is mainnet's. A test changes it to
    /// have a node start reporting a new schedule after startup.
    pub spec_config: Mutex<Option<Config>>,
    /// When set, `spec` fails with what this builds, for the errors a real
    /// node's answer raises (a body that is not JSON, a spec missing a key)
    /// rather than the request failure `failures` stands for.
    pub spec_error: Mutex<Option<fn() -> Error>>,
    /// How many times `genesis` and `spec` were called, for a test that
    /// checks a node was (or was not) asked.
    pub genesis_calls: std::sync::atomic::AtomicUsize,
    pub spec_calls: std::sync::atomic::AtomicUsize,
    /// How many of those `spec` calls were asked for the blob limits too
    /// (`served_spec`), which nothing but the measurement events wants.
    pub served_spec_calls: std::sync::atomic::AtomicUsize,
    /// The blob limits `served_spec` answers with. A test changes them to
    /// have a node start serving others after startup.
    pub served_blob_limits: Mutex<Option<BlobLimits>>,
    pub syncing: bool,
    /// Tracking a head its execution client has not validated. Separate from
    /// `syncing`, because the pair a real node can report and this client must
    /// still refuse is exactly "synced, but optimistic".
    pub optimistic: bool,
    /// What the node reports about its sync status once set, in place of
    /// `syncing` and `optimistic`: a node whose status changes while a test
    /// runs. See [`MockBeaconNode::set_sync_status`].
    pub sync_status_override: Mutex<Option<SyncStatus>>,
    /// How long `sync_status` takes before it answers, as a hung node would.
    pub sync_status_delay: Option<std::time::Duration>,
    /// When set, a node that takes the request and never answers, as the HTTP
    /// client sees one: each call that checks it ([`Self::stall`]) waits this
    /// long, the request timeout, and then fails as a timeout. Settable while
    /// a test runs, so a hung node can come back. See [`Self::set_hang`].
    pub hang: Mutex<Option<std::time::Duration>>,
    /// The method of every call made while [`Self::hang`] was set, recorded
    /// on entry.
    pub hung_calls: Mutex<Vec<&'static str>>,
    /// When set, a node that answers every call that checks [`Self::hang`],
    /// but this much later: slower than its peers, not hung.
    pub slow: Option<std::time::Duration>,
    pub validators: Vec<ValidatorEntry>,
    pub duties: Mutex<Vec<(Epoch, AttesterDuties)>>,
    pub proposers: Mutex<Vec<(Epoch, ProposerDuties)>>,
    /// What `proposer_duties_v2` answers with, by epoch, like `proposers`.
    pub proposers_v2: Mutex<Vec<(Epoch, ProposerDuties)>>,
    /// Run inside every `proposer_duties_v2` call that gets past the
    /// configured failures, before it answers: the point where a caller has
    /// taken its own snapshot and waits on the node, so a test can change the
    /// world under it there.
    pub on_proposer_duties_v2: Option<Box<dyn Fn() + Send + Sync>>,
    /// Every proposer preferences batch `submit_proposer_preferences`
    /// received, with the fork it was sent under, in call order.
    pub submitted_preferences: Mutex<Vec<(ForkName, Vec<gloas::SignedProposerPreferences>)>>,
    /// Proposal slots whose preference the mock refuses, as a node does one it
    /// holds with other content: a call carrying any of them is an `Err` and
    /// records nothing, like the node's 400 for the whole call.
    pub refused_preference_slots: Mutex<Vec<Slot>>,
    /// How long `submit_proposer_preferences` takes before it answers, as a
    /// slow node would.
    pub preference_delay: Option<std::time::Duration>,
    pub attestation_data: Option<AttestationData>,
    /// Hand `attestation_data` back without checking it, as an implementation
    /// that failed to honour the trait's contract would.
    pub attestation_data_unchecked: bool,
    /// The slot and proposer the mock will produce a block for. `None` makes
    /// `produce_block` fail, the way an unset `attestation_data` does.
    pub produces_block: Option<(Slot, ValidatorIndex)>,
    /// What the mock produces when asked for a gloas block.
    pub produces_gloas_block: Option<GloasBlockSpec>,
    /// When set, the envelope the mock serves is for this root instead of the
    /// produced block's, so a test can present a wrong one.
    pub envelope_root_override: Option<Root>,
    /// Every envelope body published, with `Eth-Blob-Data-Included`.
    pub published_envelopes: Mutex<Vec<(Vec<u8>, bool)>>,
    /// The fork each published envelope was sent as, in call order.
    pub published_envelope_forks: Mutex<Vec<ForkName>>,
    /// Every `execution_payload_envelope` request, as (slot, block root).
    pub envelope_requests: Mutex<Vec<(Slot, Root)>>,
    /// What `publish_block` reports. Defaults to `Imported`; a test that cares
    /// about the 202 path sets it.
    pub publish_outcome: Option<Published>,
    /// When set, `produce_block` answers a pre-gloas request that carries a
    /// `builder_boost_factor` with a blinded block (for the slot and proposer
    /// `produces_block` names), as a node whose builder won the slot does. A
    /// request with no factor still gets a full block, as the contract on
    /// `BeaconNodeApi::produce_block` requires.
    pub produces_blinded: bool,
    /// With [`Self::produces_blinded`], answer with the blinded block even
    /// when the request carries no factor: a node breaking the contract, so a
    /// test can see what the caller does with one.
    pub blinded_regardless: bool,
    /// Every registration `register_validators` received, in call order.
    pub registrations: Mutex<Vec<SignedValidatorRegistrationV1>>,
    /// The size of each `register_validators` call, in call order, so a test
    /// can see how a send was batched.
    pub registration_batches: Mutex<Vec<usize>>,
    /// Every `register_validators` call, refused and still-waiting ones
    /// included, so a test can tell a call reached the node.
    pub registration_attempts: std::sync::atomic::AtomicUsize,
    /// When set, each `register_validators` call takes a permit before it
    /// records its batch, so a test releases calls one at a time instead of
    /// guessing how long a delay must be.
    pub registration_gate: Option<Arc<Semaphore>>,
    /// When set, each `prepare_beacon_proposer` call takes a permit before it
    /// records its preparations and answers, as a slow node does, for as long
    /// as the test holds it back.
    pub preparation_gate: Option<Arc<Semaphore>>,
    /// Notified when `prepare_beacon_proposer` is called, before the gate.
    /// Every call stores a permit (`notify_one`), so a test that awaits it
    /// must not make an earlier call it does not mean to wait for: that call's
    /// permit would answer the wait.
    pub preparation_entered: Arc<Notify>,
    /// Every blinded block published, as (fork, body).
    pub published_blinded: Mutex<Vec<(ForkName, Vec<u8>)>>,
    /// What `publish_blinded_block` reports. `None` is `Ok(HandedToBuilder)`;
    /// `Err(detail)` is a `BlindedUnconfirmed` carrying `detail`.
    pub blinded_publish_outcome: Option<std::result::Result<Published, String>>,
    /// When set, `publish_blinded_block` answers with this status as a node
    /// that definitely refused the block (a 4xx) does: `BeaconNodeStatus`.
    pub blinded_publish_refusal: Option<u16>,
    /// When set, `publish_block` refuses every block with this status.
    pub publish_refusal: Option<u16>,
    /// What `publish_pq_block_measured` names of the block's publication, as
    /// an ethlambda node measuring its publications does. `None` names none.
    pub publication_evidence: Option<PublicationEvidence>,
    /// The duty revisions `publish_pq_block_measured` was told, in order.
    pub measured_duties: Mutex<Vec<DutyRevision>>,
    /// When set, `publish_blinded_block` takes a permit before it records the
    /// block and answers, as a node waiting on a slow relay does, for as long
    /// as the test holds the permit back.
    pub blinded_publish_gate: Option<Arc<Semaphore>>,
    /// Notified when `publish_blinded_block` is called, before the gate. A
    /// test that publishes once can await it whether or not the call came
    /// first, since `notify_one` keeps the permit for a later waiter.
    pub blinded_publish_entered: Arc<Notify>,
    /// When set, `produce_block` takes a permit before it answers, as a node
    /// slow to build a block does, for as long as the test holds it back.
    pub produce_gate: Option<Arc<Semaphore>>,
    /// Notified when `produce_block` or `produce_pq_block` is called, before
    /// the gate.
    pub produce_entered: Arc<Notify>,
    /// When set, `publish_execution_payload_envelope` takes a permit before
    /// it records the envelope and answers, for as long as the test holds it.
    pub envelope_publish_gate: Option<Arc<Semaphore>>,
    /// Notified when `publish_execution_payload_envelope` is called, before
    /// the gate.
    pub envelope_publish_entered: Arc<Notify>,
    /// When set, `execution_payload_envelope` takes a permit before it
    /// answers, as a node slow to return the envelope does.
    pub envelope_fetch_gate: Option<Arc<Semaphore>>,
    /// Notified when `execution_payload_envelope` is called, before the gate.
    pub envelope_fetch_entered: Arc<Notify>,
    /// When set, `execution_payload_envelope` panics, as a bug on that path
    /// would.
    pub envelope_fetch_panics: bool,

    /// What the test asserts against.
    pub submitted: Mutex<Vec<SingleAttestationDto>>,
    /// The `fork_name` argument `submit_attestations` was called with, in
    /// call order; parallel to `submitted` batch-for-batch.
    pub submitted_fork_names: Mutex<Vec<String>>,
    pub subscriptions: Mutex<Vec<CommitteeSubscriptionDto>>,
    pub preparations: Mutex<Vec<ProposerPreparationDto>>,
    /// Every published block body, with the fork named alongside it.
    pub published_blocks: Mutex<Vec<(ForkName, Vec<u8>)>>,
    /// Every `produce_block` request, in call order.
    pub block_requests: Mutex<Vec<BlockRequest>>,
    /// Every `aggregate_attestation` request, as (slot, data root, committee).
    pub aggregate_requests: Mutex<Vec<(Slot, Root, u64)>>,
    /// Every published aggregate body, with the fork named alongside it.
    pub published_aggregates: Mutex<Vec<(ForkName, Vec<SignedAggregateAndProof>)>>,
    /// When set, `aggregate_attestation` answers with an aggregate over this
    /// data. `None` makes it fail the way a node with nothing to fold does.
    pub aggregate: Option<AttestationData>,
    /// The fork the mock names for its aggregate. Defaults to electra.
    pub aggregate_fork: Option<ForkName>,
    /// Every published gloas aggregate batch.
    pub published_gloas_aggregates: Mutex<Vec<(ForkName, Vec<gloas::SignedAggregateAndProof>)>>,
    pub ptc: Mutex<Vec<(Epoch, PtcDuties)>>,
    /// The epoch of every `ptc_duties` request, in call order.
    pub ptc_requests: Mutex<Vec<Epoch>>,
    /// What `payload_attestation_data` answers with. `None` is the 204.
    pub payload_attestation_data: Option<gloas::PayloadAttestationData>,
    pub payload_attestation_data_calls: Mutex<usize>,
    pub submitted_payload_attestations: Mutex<Vec<gloas::PayloadAttestationMessage>>,
    /// The fork each `submit_payload_attestations` call named, in call order.
    pub payload_attestation_forks: Mutex<Vec<ForkName>>,
    /// The fork each `attestation_data` call named, in call order.
    pub attestation_data_forks: Mutex<Vec<ForkName>>,
    pub duties_calls: Mutex<usize>,
    pub validator_indices_calls: Mutex<usize>,
    /// The keys of every `validator_indices` request, in call order.
    pub validator_indices_requests: Mutex<Vec<Vec<BlsPubkey>>>,
    pub proposer_duties_calls: Mutex<usize>,
    pub proposer_duties_v2_calls: Mutex<usize>,
    pub attestation_data_calls: Mutex<usize>,
    /// Sync duties by the epoch they are asked at. An epoch never set answers
    /// no duties, so tests that do not care about sync committees are
    /// unaffected.
    pub sync_duties: Mutex<Vec<(Epoch, Vec<SyncDutyDto>)>>,
    /// Every `sync_duties` request, as (epoch, indices).
    pub sync_duty_requests: Mutex<Vec<(Epoch, Vec<ValidatorIndex>)>>,
    /// What `head_block_root` answers with. `None` fails the call.
    pub head_root: Option<Root>,
    /// The head is one the execution client has not validated.
    pub head_optimistic: bool,
    /// What `canonical_block_root` answers, by slot. A slot with no entry is
    /// the node's 404: no canonical block there.
    pub canonical_roots: HashMap<Slot, Root>,
    pub submitted_sync_messages: Mutex<Vec<altair::SyncCommitteeMessage>>,
    /// Contributions the mock holds; one is served by its `subcommittee_index`.
    /// A subcommittee with none answers like a node's 404.
    pub contributions: Vec<altair::SyncCommitteeContribution>,
    /// Every `sync_committee_contribution` request, as (slot, subcommittee, root).
    pub contribution_requests: Mutex<Vec<(Slot, u64, Root)>>,
    pub published_contributions: Mutex<Vec<altair::SignedContributionAndProof>>,
    pub sync_subscriptions: Mutex<Vec<SyncCommitteeSubscriptionDto>>,
    /// What `validator` answers for any key. `None` is the node's 404.
    pub validator_details: Mutex<Option<ValidatorDetails>>,
    /// What `validator` answers once an exit has been submitted, standing in
    /// for the chain processing it. `None` leaves the answer as it was.
    pub details_after_exit: Mutex<Option<ValidatorDetails>>,
    pub submitted_exits: Mutex<Vec<SignedVoluntaryExit>>,
    /// When set, `submit_voluntary_exit` answers a node's 400 with this
    /// reason and records nothing: an exit the node judged invalid, as
    /// opposed to a node that could not be reached (`failures`).
    pub exit_refusal: Option<String>,
    /// The (epoch, validator) pairs `liveness` answers live; every other pair
    /// it is asked about is answered not live.
    pub live: Mutex<Vec<(Epoch, ValidatorIndex)>>,
    /// Every `liveness` request that got past the configured failures and the
    /// syncing check, as (epoch, indices), in call order.
    pub liveness_requests: Mutex<Vec<(Epoch, Vec<ValidatorIndex>)>>,
    /// How long `liveness` takes before it answers, as a hung node would.
    pub liveness_delay: Option<std::time::Duration>,
    /// How long `spec` takes before it answers, as a hung node would.
    pub spec_delay: Option<std::time::Duration>,
    /// The combined proof `beacon_committee_selections` answers for each
    /// (validator, slot), as a middleware would once the cluster's partials
    /// are in. An entry asked for and not here is left out of the answer.
    pub combined_selections: Mutex<HashMap<(ValidatorIndex, Slot), BlsSignature>>,
    /// Every `beacon_committee_selections` request that got past the
    /// configured failures, in call order.
    pub selection_requests: Mutex<Vec<Vec<BeaconCommitteeSelection>>>,
    /// Leave a `beacon_committee_selections` request unanswered while any
    /// entry in it has no combined proof, as Charon does.
    pub hold_uncombined_selections: bool,
    /// [`Self::combined_selections`] for `sync_committee_selections`, by
    /// (validator, slot, subcommittee).
    pub combined_sync_selections: Mutex<HashMap<(ValidatorIndex, Slot, u64), BlsSignature>>,
    /// Every `sync_committee_selections` request that got past the
    /// configured failures, in call order.
    pub sync_selection_requests: Mutex<Vec<Vec<SyncCommitteeSelection>>>,
    /// Leave a `sync_committee_selections` request unanswered while any
    /// entry in it has no combined proof, as Charon does.
    pub hold_uncombined_sync_selections: bool,
    /// A delay for the first call of each named method only (see
    /// [`Self::with_first_call_delay`]).
    pub first_call_delays: Mutex<HashMap<&'static str, std::time::Duration>>,
    /// The event streams `subscribe` hands out, one per call, in order: the
    /// first one for any topic asked for, or scripted for any topic (`None`).
    /// Once none fits, a subscription fails as an unreachable node's does.
    pub event_streams: Mutex<VecDeque<(Option<Topic>, ScriptedStream)>>,
    /// The topics of every `subscribe` call, in call order.
    pub event_subscriptions: Mutex<Vec<Vec<Topic>>>,
    /// What `pq_validators` answers: every entry whose key was asked about.
    pub pq_validators: Mutex<Vec<crate::beacon_node::PqValidatorEntry>>,
    /// What `produce_pq_block` answers, by slot.
    pub pq_blocks: Mutex<HashMap<Slot, crate::beacon_node::block_contents::PqProducedBlock>>,
    /// Every `produce_pq_block` request, in call order.
    pub pq_block_requests: Mutex<Vec<crate::beacon_node::PqBlockRequest>>,
    pub submitted_pq_attestations:
        Mutex<Vec<ethlambda_types::beacon::containers::pq::SingleAttestation>>,
    pub submitted_pq_payload_attestations:
        Mutex<Vec<ethlambda_types::beacon::containers::pq::PayloadAttestationMessage>>,
    pub submitted_pq_preferences:
        Mutex<Vec<ethlambda_types::beacon::containers::pq::SignedProposerPreferences>>,
    /// What `submit_pq_proposer_preferences` reports once it has recorded a
    /// batch. `None` is [`Delivery::Everywhere`].
    pub pq_preference_delivery: Mutex<Option<Delivery>>,
    /// When set, each `submit_pq_proposer_preferences` call takes a permit
    /// after recording its batch and before it answers, as a slow node does,
    /// for as long as the test holds it back.
    pub pq_preference_gate: Option<Arc<Semaphore>>,
}

/// One step of a scripted event stream.
#[derive(Debug, Clone, Copy)]
pub enum StreamStep {
    /// Send nothing for this long.
    Wait(std::time::Duration),
    /// Deliver this event.
    Event(NodeEvent),
}

/// What a scripted stream does once its steps run out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
    /// The node closes it.
    Close,
    /// It breaks, as a dropped connection does.
    Fail,
    /// It stays open and sends nothing more.
    Hang,
}

/// An event stream the mock hands out: its steps, then its end.
#[derive(Debug, Clone)]
pub struct ScriptedStream {
    pub steps: VecDeque<StreamStep>,
    pub end: StreamEnd,
}

#[async_trait]
impl EventStream for ScriptedStream {
    async fn next_event(&mut self) -> Result<Option<NodeEvent>> {
        while let Some(step) = self.steps.pop_front() {
            match step {
                StreamStep::Wait(delay) => tokio::time::sleep(delay).await,
                StreamStep::Event(event) => return Ok(Some(event)),
            }
        }
        match self.end {
            StreamEnd::Close => Ok(None),
            StreamEnd::Fail => Err(Error::BeaconNode {
                url: "mock".to_string(),
                failure: BeaconNodeFailure::Body,
                detail: "the event stream broke".to_string(),
            }),
            StreamEnd::Hang => std::future::pending().await,
        }
    }
}

#[async_trait]
impl EventSource for MockBeaconNode {
    async fn subscribe(&self, topics: &[Topic]) -> Result<Box<dyn EventStream>> {
        self.event_subscriptions
            .lock()
            .expect("lock")
            .push(topics.to_vec());
        let mut streams = self.event_streams.lock().expect("lock");
        let fits = streams
            .iter()
            .position(|(topic, _)| topic.is_none_or(|topic| topics.contains(&topic)));
        match fits.and_then(|position| streams.remove(position)) {
            Some((_, stream)) => Ok(Box::new(stream)),
            None => Err(Error::BeaconNode {
                url: "mock".to_string(),
                failure: BeaconNodeFailure::Connect,
                detail: "no event stream scripted".to_string(),
            }),
        }
    }
}

impl MockBeaconNode {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fails every call with `message`. For a test that only cares whether the
    /// node is up, not which call it made; failover tests use this.
    pub fn failing(message: &str) -> Self {
        Self {
            fail_everything: Some(message.to_string()),
            ..Self::default()
        }
    }

    /// Fails only the named method (its `BeaconNodeApi` name, e.g.
    /// `"attester_duties"`) with `message`; every other call succeeds
    /// normally. This is what makes "the node is up but its duties poll is
    /// failing" expressible.
    pub fn failing_call(self, what: &'static str, message: &str) -> Self {
        self.failures
            .lock()
            .expect("lock")
            .insert(what, message.to_string());
        self
    }

    pub fn with_duties(
        self,
        epoch: Epoch,
        dependent_root: Root,
        duties: Vec<AttesterDutyDto>,
    ) -> Self {
        self.duties.lock().expect("lock").push((
            epoch,
            AttesterDuties {
                dependent_root,
                duties,
            },
        ));
        self
    }

    /// Replace the duties stored for `epoch`.
    ///
    /// Distinct from `with_duties`, which appends at construction: a reorg is
    /// the same epoch answering differently on a later call, so a test needs
    /// to overwrite between calls without knowing how they are stored.
    pub fn set_duties(&self, epoch: Epoch, dependent_root: Root, duties: Vec<AttesterDutyDto>) {
        let mut stored = self.duties.lock().expect("lock");
        let entry = AttesterDuties {
            dependent_root,
            duties,
        };
        match stored
            .iter_mut()
            .find(|(stored_epoch, _)| *stored_epoch == epoch)
        {
            Some((_, existing)) => *existing = entry,
            None => stored.push((epoch, entry)),
        }
    }

    pub fn with_proposers(
        self,
        epoch: Epoch,
        dependent_root: Root,
        duties: Vec<ProposerDutyDto>,
    ) -> Self {
        self.proposers.lock().expect("lock").push((
            epoch,
            ProposerDuties {
                dependent_root,
                duties,
            },
        ));
        self
    }

    /// Replace the proposer duties stored for `epoch`, the way `set_duties`
    /// replaces the attester ones: a reorg is the same epoch answering
    /// differently on a later call.
    pub fn set_proposers(&self, epoch: Epoch, dependent_root: Root, duties: Vec<ProposerDutyDto>) {
        let mut stored = self.proposers.lock().expect("lock");
        let entry = ProposerDuties {
            dependent_root,
            duties,
        };
        match stored
            .iter_mut()
            .find(|(stored_epoch, _)| *stored_epoch == epoch)
        {
            Some((_, existing)) => *existing = entry,
            None => stored.push((epoch, entry)),
        }
    }

    /// Set the v2 proposer duties for `epoch`, replacing any earlier ones: a
    /// reorg is the same epoch answering with another dependent root.
    pub fn set_proposers_v2(
        &self,
        epoch: Epoch,
        dependent_root: Root,
        duties: Vec<ProposerDutyDto>,
    ) {
        let mut stored = self.proposers_v2.lock().expect("lock");
        let entry = ProposerDuties {
            dependent_root,
            duties,
        };
        match stored
            .iter_mut()
            .find(|(stored_epoch, _)| *stored_epoch == epoch)
        {
            Some((_, existing)) => *existing = entry,
            None => stored.push((epoch, entry)),
        }
    }

    pub fn with_proposers_v2(
        self,
        epoch: Epoch,
        dependent_root: Root,
        duties: Vec<ProposerDutyDto>,
    ) -> Self {
        self.set_proposers_v2(epoch, dependent_root, duties);
        self
    }

    /// How many times `proposer_duties_v2` has been called and got past the
    /// configured failures, answers and misses alike. A call `failures` or
    /// `fail_everything` rejects is not counted.
    pub fn proposer_duties_v2_call_count(&self) -> usize {
        *self.proposer_duties_v2_calls.lock().expect("lock")
    }

    /// Serve `config` as the spec, in place of mainnet's.
    pub fn with_spec(self, config: Config) -> Self {
        self.set_spec(config);
        self
    }

    /// Change the spec this node serves, as an upgraded node does.
    pub fn set_spec(&self, config: Config) {
        *self.spec_config.lock().expect("lock") = Some(config);
    }

    /// Serve this validators root as the chain's, in place of the default.
    pub fn with_genesis_root(mut self, root: Root) -> Self {
        let mut genesis = self.genesis.unwrap_or(Genesis {
            genesis_time: 0,
            genesis_validators_root: Root::ZERO,
        });
        genesis.genesis_validators_root = root;
        self.genesis = Some(genesis);
        self
    }

    pub fn with_attestation_data(mut self, slot: Slot) -> Self {
        self.attestation_data = Some(AttestationData {
            slot,
            index: 0,
            beacon_block_root: Root::ZERO,
            source: Checkpoint {
                epoch: 0,
                root: Root::ZERO,
            },
            target: Checkpoint {
                epoch: slot / 32,
                root: Root::ZERO,
            },
        });
        self
    }

    /// Answer `attestation_data` naming `root` as the head block. Over
    /// [`Self::with_attestation_data`], which names the zero root.
    pub fn with_attestation_block_root(mut self, root: Root) -> Self {
        if let Some(data) = &mut self.attestation_data {
            data.beacon_block_root = root;
        }
        self
    }

    /// Hand `steps`, then `end`, to the next `subscribe`, whatever its topic,
    /// that no stream scripted before this one goes to.
    pub fn with_event_stream(self, steps: Vec<StreamStep>, end: StreamEnd) -> Self {
        self.script_stream(None, steps, end)
    }

    /// [`Self::with_event_stream`], for a subscription to `topic` only.
    pub fn with_topic_stream(self, topic: Topic, steps: Vec<StreamStep>, end: StreamEnd) -> Self {
        self.script_stream(Some(topic), steps, end)
    }

    fn script_stream(self, topic: Option<Topic>, steps: Vec<StreamStep>, end: StreamEnd) -> Self {
        let stream = ScriptedStream {
            steps: steps.into(),
            end,
        };
        self.event_streams
            .lock()
            .expect("lock")
            .push_back((topic, stream));
        self
    }

    /// The topics of every `subscribe` call, in call order.
    pub fn event_subscriptions(&self) -> Vec<Vec<Topic>> {
        self.event_subscriptions.lock().expect("lock").clone()
    }

    /// Answer `produce_block` with a minimal well-formed electra block for
    /// `slot`, proposed by `proposer_index`.
    ///
    /// The same fixture `block_contents`' own tests decode, rather than a
    /// second one: a mock that built its block differently would let a decoding
    /// bug pass here and fail in production.
    pub fn with_block(mut self, slot: Slot, proposer_index: ValidatorIndex) -> Self {
        self.produces_block = Some((slot, proposer_index));
        self
    }

    /// Answer a `produce_block` that carries a `builder_boost_factor` with a
    /// blinded block, for the slot and proposer `with_block` names.
    pub fn with_blinded_block(mut self) -> Self {
        self.produces_blinded = true;
        self
    }

    /// Answer every pre-gloas `produce_block` with a blinded block, factor or
    /// not, as a node breaking the contract on `BeaconNodeApi::produce_block`.
    pub fn with_blinded_block_regardless(mut self) -> Self {
        self.produces_blinded = true;
        self.blinded_regardless = true;
        self
    }

    /// Make `publish_blinded_block` fail as a node that did not confirm the
    /// block, carrying `detail`.
    pub fn with_unconfirmed_blinded_publish(mut self, detail: &str) -> Self {
        self.blinded_publish_outcome = Some(Err(detail.to_string()));
        self
    }

    /// Wait, up to five seconds, until `register_validators` has been called
    /// `calls` times, counting calls still held at the gate.
    pub async fn wait_for_registration_calls(&self, calls: usize) {
        let reached = async {
            while self
                .registration_attempts
                .load(std::sync::atomic::Ordering::SeqCst)
                < calls
            {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), reached)
            .await
            .unwrap_or_else(|_| panic!("register_validators was not called {calls} times"));
    }

    /// Make each `register_validators` call wait for a permit from `gate`
    /// before it records its batch.
    pub fn with_registration_gate(mut self, gate: Arc<Semaphore>) -> Self {
        self.registration_gate = Some(gate);
        self
    }

    /// Make each `prepare_beacon_proposer` call wait for a permit from `gate`
    /// before it records its preparations.
    pub fn with_preparation_gate(mut self, gate: Arc<Semaphore>) -> Self {
        self.preparation_gate = Some(gate);
        self
    }

    /// Make the first call to `what` (`attestation_data`, `head_block_root`,
    /// `payload_attestation_data` or `subscribe_committees`) take `delay`
    /// before it answers, and
    /// every later one answer at once: an early request still out at a
    /// duty's deadline, then the deadline's own request.
    pub fn with_first_call_delay(self, what: &'static str, delay: std::time::Duration) -> Self {
        self.first_call_delays
            .lock()
            .expect("lock")
            .insert(what, delay);
        self
    }

    /// Wait out the delay set for `what`'s first call, if this is it.
    async fn delay_first_call(&self, what: &'static str) {
        let delay = self.first_call_delays.lock().expect("lock").remove(what);
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
    }

    /// Make `produce_block` wait for a permit from `gate` before it answers.
    pub fn with_produce_gate(mut self, gate: Arc<Semaphore>) -> Self {
        self.produce_gate = Some(gate);
        self
    }

    /// Make `liveness` take `delay` before it answers.
    pub fn with_liveness_delay(mut self, delay: std::time::Duration) -> Self {
        self.liveness_delay = Some(delay);
        self
    }

    /// Make `sync_status` take `delay` before it answers.
    pub fn with_sync_status_delay(mut self, delay: std::time::Duration) -> Self {
        self.sync_status_delay = Some(delay);
        self
    }

    /// Hang every call that checks [`Self::hang`] for `timeout`, then fail it
    /// as a timeout, as a node that accepts the request and never answers.
    pub fn with_hang(self, timeout: std::time::Duration) -> Self {
        self.set_hang(Some(timeout));
        self
    }

    /// Start or stop hanging: `None` is a node that answers again.
    pub fn set_hang(&self, timeout: Option<std::time::Duration>) {
        *self.hang.lock().expect("lock") = timeout;
    }

    /// Answer every call that checks [`Self::hang`] `delay` late, as a node
    /// that is slower than its peers but answers.
    pub fn with_slow_answers(mut self, delay: std::time::Duration) -> Self {
        self.slow = Some(delay);
        self
    }

    /// How many calls to `what` were made while the node hung.
    pub fn hung_calls_to(&self, what: &str) -> usize {
        self.hung_calls
            .lock()
            .expect("lock")
            .iter()
            .filter(|called| **called == what)
            .count()
    }

    /// For a call that checks it: when the node hangs, wait out the timeout
    /// and fail as the HTTP client fails a request that got no answer. Checked
    /// by `sync_status`, `attestation_data`, `publish_block`,
    /// `submit_attestations`, `publish_execution_payload_envelope` and the two
    /// selection exchanges, which all also wait out [`Self::slow`] first.
    async fn stall(&self, what: &'static str) -> Result<()> {
        if let Some(delay) = self.slow {
            tokio::time::sleep(delay).await;
        }
        let hang = *self.hang.lock().expect("lock");
        let Some(timeout) = hang else {
            return Ok(());
        };
        self.hung_calls.lock().expect("lock").push(what);
        tokio::time::sleep(timeout).await;
        Err(Error::BeaconNode {
            url: "mock".to_string(),
            failure: BeaconNodeFailure::Timeout,
            detail: format!("{what}: no answer within {} ms", timeout.as_millis()),
        })
    }

    /// Report `status` from now on, whatever `syncing` and `optimistic` say:
    /// the node went optimistic, say, after a test's first probe.
    pub fn set_sync_status(&self, status: SyncStatus) {
        *self.sync_status_override.lock().expect("lock") = Some(status);
    }

    /// What the node reports about its sync status now: the override when one
    /// is set, else `syncing` and `optimistic`, with no head slot.
    pub fn current_status(&self) -> SyncStatus {
        self.sync_status_override
            .lock()
            .expect("lock")
            .unwrap_or(SyncStatus {
                head_slot: None,
                sync_distance: None,
                is_syncing: self.syncing,
                is_optimistic: self.optimistic,
                el_offline: false,
            })
    }

    /// Make `spec` take `delay` before it answers.
    pub fn with_spec_delay(mut self, delay: std::time::Duration) -> Self {
        self.spec_delay = Some(delay);
        self
    }

    /// Answer `beacon_committee_selections` for `validator` at `slot` with
    /// `proof`.
    pub fn with_combined_selection(
        self,
        validator: ValidatorIndex,
        slot: Slot,
        proof: BlsSignature,
    ) -> Self {
        self.combined_selections
            .lock()
            .expect("lock")
            .insert((validator, slot), proof);
        self
    }

    /// Answer `sync_committee_selections` for `validator` at `slot` in
    /// `subcommittee` with `proof`.
    pub fn with_combined_sync_selection(
        self,
        validator: ValidatorIndex,
        slot: Slot,
        subcommittee: u64,
        proof: BlsSignature,
    ) -> Self {
        self.combined_sync_selections
            .lock()
            .expect("lock")
            .insert((validator, slot, subcommittee), proof);
        self
    }

    /// Answer `beacon_committee_selections` as Charon does: never, while an
    /// entry in the request has no combined proof.
    pub fn holding_uncombined_selections(mut self) -> Self {
        self.hold_uncombined_selections = true;
        self
    }

    /// Answer `sync_committee_selections` as Charon does: never, while an
    /// entry in the request has no combined proof.
    pub fn holding_uncombined_sync_selections(mut self) -> Self {
        self.hold_uncombined_sync_selections = true;
        self
    }

    /// Every `beacon_committee_selections` request, in call order.
    pub fn selection_requests(&self) -> Vec<Vec<BeaconCommitteeSelection>> {
        self.selection_requests.lock().expect("lock").clone()
    }

    /// Every `sync_committee_selections` request, in call order.
    pub fn sync_selection_requests(&self) -> Vec<Vec<SyncCommitteeSelection>> {
        self.sync_selection_requests.lock().expect("lock").clone()
    }

    /// Make `submit_proposer_preferences` take `delay` before it answers.
    pub fn with_preference_delay(mut self, delay: std::time::Duration) -> Self {
        self.preference_delay = Some(delay);
        self
    }

    /// The duties `stored` holds for `epoch`, or the error a node without them
    /// answers, naming `what` was asked for.
    fn proposers_at(
        stored: &Mutex<Vec<(Epoch, ProposerDuties)>>,
        epoch: Epoch,
        what: &str,
    ) -> Result<ProposerDuties> {
        stored
            .lock()
            .expect("lock")
            .iter()
            .find(|(held, _)| *held == epoch)
            .map(|(_, duties)| duties.clone())
            .ok_or_else(|| Error::BeaconNode {
                url: "mock".to_string(),
                failure: BeaconNodeFailure::Request,
                detail: format!("no {what} for epoch {epoch}"),
            })
    }

    /// Make `publish_execution_payload_envelope` wait for a permit from
    /// `gate` before it records the envelope and answers.
    pub fn with_envelope_publish_gate(mut self, gate: Arc<Semaphore>) -> Self {
        self.envelope_publish_gate = Some(gate);
        self
    }

    /// Make `execution_payload_envelope` wait for a permit from `gate` before
    /// it answers.
    pub fn with_envelope_fetch_gate(mut self, gate: Arc<Semaphore>) -> Self {
        self.envelope_fetch_gate = Some(gate);
        self
    }

    /// Make `publish_blinded_block` wait for a permit from `gate` before it
    /// records the block and answers.
    pub fn with_blinded_publish_gate(mut self, gate: Arc<Semaphore>) -> Self {
        self.blinded_publish_gate = Some(gate);
        self
    }

    /// Make `publish_block` refuse every block with `status`.
    pub fn with_refused_publish(mut self, status: u16) -> Self {
        self.publish_refusal = Some(status);
        self
    }

    /// Answer a measured PQ block, once taken, naming `evidence` as its
    /// publication.
    pub fn with_publication_evidence(mut self, evidence: PublicationEvidence) -> Self {
        self.publication_evidence = Some(evidence);
        self
    }

    /// Make `publish_blinded_block` fail as a node that definitely refused the
    /// block, with `status`.
    pub fn with_refused_blinded_publish(mut self, status: u16) -> Self {
        self.blinded_publish_refusal = Some(status);
        self
    }

    /// Answer `produce_block` at a gloas slot with a bare gloas block whose
    /// bid names `builder_index`, with its self-built envelope attached when
    /// `include_payload` is set.
    pub fn with_gloas_block(
        mut self,
        slot: Slot,
        proposer_index: ValidatorIndex,
        builder_index: u64,
        include_payload: bool,
    ) -> Self {
        self.produces_gloas_block = Some(GloasBlockSpec {
            slot,
            proposer_index,
            builder_index,
            include_payload,
        });
        self
    }

    /// Serve an envelope for `root` whatever block was produced.
    pub fn with_envelope_for(mut self, root: Root) -> Self {
        self.envelope_root_override = Some(root);
        self
    }

    /// Every envelope body published, with `Eth-Blob-Data-Included`.
    pub fn published_envelopes(&self) -> Vec<(Vec<u8>, bool)> {
        self.published_envelopes.lock().expect("lock").clone()
    }

    /// Every envelope fetch, as (slot, block root).
    pub fn envelope_requests(&self) -> Vec<(Slot, Root)> {
        self.envelope_requests.lock().expect("lock").clone()
    }

    /// Answer `aggregate_attestation` with a gloas aggregate over `data`.
    pub fn with_gloas_aggregate(mut self, data: AttestationData) -> Self {
        self.aggregate = Some(data);
        self.aggregate_fork = Some(ForkName::Gloas);
        self
    }

    /// Every gloas aggregate batch published so far.
    pub fn published_gloas_aggregates(
        &self,
    ) -> Vec<(ForkName, Vec<gloas::SignedAggregateAndProof>)> {
        self.published_gloas_aggregates
            .lock()
            .expect("lock")
            .clone()
    }

    /// Break the contract on `BeaconNodeApi::attestation_data`: answer with
    /// whatever data is set, unchecked. For tests of the caller's own check,
    /// which a mock that honours the contract never lets a wrong answer
    /// reach.
    pub fn without_attestation_data_check(mut self) -> Self {
        self.attestation_data_unchecked = true;
        self
    }

    /// Give `attestation_data` answers a nonzero `index`, the way a gloas node
    /// signals a full payload.
    pub fn with_attestation_index(mut self, index: u64) -> Self {
        if let Some(data) = self.attestation_data.as_mut() {
            data.index = index;
        }
        self
    }

    /// The forks `attestation_data` was asked under, in call order.
    pub fn attestation_data_forks(&self) -> Vec<ForkName> {
        self.attestation_data_forks.lock().expect("lock").clone()
    }

    pub fn with_ptc_duties(
        self,
        epoch: Epoch,
        dependent_root: Root,
        duties: Vec<PtcDutyDto>,
    ) -> Self {
        self.set_ptc_duties(epoch, dependent_root, duties);
        self
    }

    /// Replace the PTC duties stored for `epoch`, the way `set_duties` does.
    pub fn set_ptc_duties(&self, epoch: Epoch, dependent_root: Root, duties: Vec<PtcDutyDto>) {
        let mut stored = self.ptc.lock().expect("lock");
        let entry = PtcDuties {
            dependent_root,
            duties,
        };
        match stored.iter_mut().find(|(held, _)| *held == epoch) {
            Some((_, existing)) => *existing = entry,
            None => stored.push((epoch, entry)),
        }
    }

    pub fn ptc_call_count(&self) -> usize {
        self.ptc_requests.lock().expect("lock").len()
    }

    /// The epochs `ptc_duties` was asked for, in call order.
    pub fn ptc_requested_epochs(&self) -> Vec<Epoch> {
        self.ptc_requests.lock().expect("lock").clone()
    }

    /// Answer `payload_attestation_data` with `data`.
    pub fn with_payload_attestation_data(mut self, data: gloas::PayloadAttestationData) -> Self {
        self.payload_attestation_data = Some(data);
        self
    }

    pub fn payload_attestation_data_call_count(&self) -> usize {
        *self.payload_attestation_data_calls.lock().expect("lock")
    }

    /// Every payload attestation message submitted so far.
    pub fn submitted_payload_attestations(&self) -> Vec<gloas::PayloadAttestationMessage> {
        self.submitted_payload_attestations
            .lock()
            .expect("lock")
            .clone()
    }

    /// Answer `sync_duties` for the period containing `epoch` with `duties`.
    pub fn with_sync_duties(self, epoch: Epoch, duties: Vec<SyncDutyDto>) -> Self {
        self.sync_duties.lock().expect("lock").push((epoch, duties));
        self
    }

    /// Answer `head_block_root` with `root`.
    pub fn with_head_root(mut self, root: Root) -> Self {
        self.head_root = Some(root);
        self
    }

    /// Answer `canonical_block_root` for `slot` with `root`.
    pub fn with_canonical_block(mut self, slot: Slot, root: Root) -> Self {
        self.canonical_roots.insert(slot, root);
        self
    }

    /// Hold `contribution`, to be served for its subcommittee.
    pub fn with_contribution(mut self, contribution: altair::SyncCommitteeContribution) -> Self {
        self.contributions.push(contribution);
        self
    }

    /// Every `sync_duties` request, as (epoch, indices).
    pub fn sync_duty_requests(&self) -> Vec<(Epoch, Vec<ValidatorIndex>)> {
        self.sync_duty_requests.lock().expect("lock").clone()
    }

    pub fn submitted_sync_messages(&self) -> Vec<altair::SyncCommitteeMessage> {
        self.submitted_sync_messages.lock().expect("lock").clone()
    }

    pub fn contribution_requests(&self) -> Vec<(Slot, u64, Root)> {
        self.contribution_requests.lock().expect("lock").clone()
    }

    pub fn published_contributions(&self) -> Vec<altair::SignedContributionAndProof> {
        self.published_contributions.lock().expect("lock").clone()
    }

    pub fn sync_subscriptions(&self) -> Vec<SyncCommitteeSubscriptionDto> {
        self.sync_subscriptions.lock().expect("lock").clone()
    }

    pub fn with_validator_details(self, details: ValidatorDetails) -> Self {
        self.set_validator_details(Some(details));
        self
    }

    pub fn set_validator_details(&self, details: Option<ValidatorDetails>) {
        *self.validator_details.lock().expect("lock") = details;
    }

    pub fn with_details_after_exit(self, details: ValidatorDetails) -> Self {
        *self.details_after_exit.lock().expect("lock") = Some(details);
        self
    }

    pub fn submitted_exits(&self) -> Vec<SignedVoluntaryExit> {
        self.submitted_exits.lock().expect("lock").clone()
    }

    /// Refuses every submitted exit with a 400 carrying `reason`.
    pub fn refusing_exits(mut self, reason: &str) -> Self {
        self.exit_refusal = Some(reason.to_string());
        self
    }

    pub fn with_publish_outcome(mut self, outcome: Published) -> Self {
        self.publish_outcome = Some(outcome);
        self
    }

    /// Every block body published so far, with its fork, in publication order.
    pub fn published_blocks(&self) -> Vec<(ForkName, Vec<u8>)> {
        self.published_blocks.lock().expect("lock").clone()
    }

    /// Every block this mock was asked to produce, in call order. What a test
    /// asserts the randao reveal and graffiti against, since the mock builds
    /// its own block rather than echoing the request back.
    pub fn block_requests(&self) -> Vec<BlockRequest> {
        self.block_requests.lock().expect("lock").clone()
    }

    /// Answer `aggregate_attestation` with an aggregate over `data`.
    pub fn with_aggregate(mut self, data: AttestationData) -> Self {
        self.aggregate = Some(data);
        self
    }

    /// Every aggregate this mock was asked for, as (slot, data root,
    /// committee index), in call order.
    pub fn aggregate_requests(&self) -> Vec<(Slot, Root, u64)> {
        self.aggregate_requests.lock().expect("lock").clone()
    }

    /// Every aggregate body published so far, with its fork.
    pub fn published_aggregates(&self) -> Vec<(ForkName, Vec<SignedAggregateAndProof>)> {
        self.published_aggregates.lock().expect("lock").clone()
    }

    /// Stop failing the named method, so one node can fail a call and then
    /// answer it. A test that needs "failed once, worked next time" cannot get
    /// it from `failing_call` alone, which is fixed at construction.
    pub fn stop_failing(&self, what: &'static str) {
        self.failures.lock().expect("lock").remove(what);
    }

    /// Start failing the named method mid-test, the converse of
    /// [`Self::stop_failing`]: for a call that must answer during a test's
    /// setup and fail after it.
    pub fn start_failing(&self, what: &'static str, message: &str) {
        self.failures
            .lock()
            .expect("lock")
            .insert(what, message.to_string());
    }

    /// The attestations submitted so far, in submission order.
    pub fn submitted(&self) -> Vec<SingleAttestationDto> {
        self.submitted.lock().expect("lock").clone()
    }

    /// The `fork_name` of the most recent `submit_attestations` call.
    pub fn last_submitted_fork_name(&self) -> Option<String> {
        self.submitted_fork_names
            .lock()
            .expect("lock")
            .last()
            .cloned()
    }

    /// The committee subscriptions submitted so far, in submission order.
    pub fn subscriptions(&self) -> Vec<CommitteeSubscriptionDto> {
        self.subscriptions.lock().expect("lock").clone()
    }

    /// The proposer preparations submitted so far, in submission order.
    pub fn preparations(&self) -> Vec<ProposerPreparationDto> {
        self.preparations.lock().expect("lock").clone()
    }

    /// How many times `attester_duties` has been called, successes and
    /// failures alike.
    pub fn duties_call_count(&self) -> usize {
        *self.duties_calls.lock().expect("lock")
    }

    /// How many times `validator_indices` has been called, successes and
    /// failures alike.
    pub fn validator_indices_call_count(&self) -> usize {
        *self.validator_indices_calls.lock().expect("lock")
    }

    /// How many times `proposer_duties` has been called and got past the
    /// configured failures, answers and misses alike. A call `failures` or
    /// `fail_everything` rejects is not counted.
    pub fn proposer_duties_call_count(&self) -> usize {
        *self.proposer_duties_calls.lock().expect("lock")
    }

    /// The `liveness` requests answered so far, in call order.
    pub fn liveness_requests(&self) -> Vec<(Epoch, Vec<ValidatorIndex>)> {
        self.liveness_requests.lock().expect("lock").clone()
    }

    /// How many times `attestation_data` has been called, successes and
    /// failures alike.
    pub fn attestation_data_call_count(&self) -> usize {
        *self.attestation_data_calls.lock().expect("lock")
    }

    fn guard(&self, what: &'static str) -> Result<()> {
        if let Some(detail) = self.failures.lock().expect("lock").get(what) {
            return Err(Error::BeaconNode {
                url: "mock".to_string(),
                failure: BeaconNodeFailure::Request,
                detail: detail.clone(),
            });
        }
        if let Some(detail) = &self.fail_everything {
            return Err(Error::BeaconNode {
                url: "mock".to_string(),
                failure: BeaconNodeFailure::Request,
                detail: detail.clone(),
            });
        }
        Ok(())
    }
}

#[async_trait]
impl BeaconNodeApi for MockBeaconNode {
    async fn genesis(&self) -> Result<Genesis> {
        self.genesis_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.guard("genesis")?;
        self.genesis.ok_or_else(|| Error::BeaconNode {
            url: "mock".to_string(),
            failure: BeaconNodeFailure::Request,
            detail: "no genesis set".into(),
        })
    }

    async fn spec(&self) -> Result<Config> {
        self.spec_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(delay) = self.spec_delay {
            tokio::time::sleep(delay).await;
        }
        self.guard("spec")?;
        if let Some(error) = *self.spec_error.lock().expect("lock") {
            return Err(error());
        }
        Ok(self
            .spec_config
            .lock()
            .expect("lock")
            .clone()
            .unwrap_or_else(Config::mainnet))
    }

    async fn served_spec(&self) -> Result<ServedSpec> {
        self.served_spec_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(ServedSpec {
            config: self.spec().await?,
            blob_limits: self.served_blob_limits.lock().expect("lock").clone(),
        })
    }

    async fn is_optimistic_or_syncing(&self) -> Result<bool> {
        self.guard("is_syncing")?;
        Ok(!self.current_status().is_synced())
    }

    /// Fails with `is_optimistic_or_syncing`, under the same key: both are the
    /// one `/eth/v1/node/syncing` request on a real node.
    async fn sync_status(&self) -> Result<SyncStatus> {
        if let Some(delay) = self.sync_status_delay {
            tokio::time::sleep(delay).await;
        }
        self.stall("sync_status").await?;
        self.guard("is_syncing")?;
        Ok(self.current_status())
    }

    async fn validator_indices(&self, pubkeys: &[BlsPubkey]) -> Result<Vec<ValidatorEntry>> {
        self.guard("validator_indices")?;
        *self.validator_indices_calls.lock().expect("lock") += 1;
        self.validator_indices_requests
            .lock()
            .expect("lock")
            .push(pubkeys.to_vec());
        // Honours the same contract every real implementation does, so a test
        // cannot pass here and ask a live node for the whole registry.
        if pubkeys.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.validators.clone())
    }

    async fn attester_duties(
        &self,
        epoch: Epoch,
        _indices: &[ValidatorIndex],
    ) -> Result<AttesterDuties> {
        self.guard("attester_duties")?;
        *self.duties_calls.lock().expect("lock") += 1;
        self.duties
            .lock()
            .expect("lock")
            .iter()
            .find(|(stored, _)| *stored == epoch)
            .map(|(_, duties)| duties.clone())
            .ok_or_else(|| Error::BeaconNode {
                url: "mock".to_string(),
                failure: BeaconNodeFailure::Request,
                detail: format!("no duties for epoch {epoch}"),
            })
    }

    async fn proposer_duties(&self, epoch: Epoch) -> Result<ProposerDuties> {
        self.guard("proposer_duties")?;
        *self.proposer_duties_calls.lock().expect("lock") += 1;
        Self::proposers_at(&self.proposers, epoch, "proposer duties")
    }

    async fn proposer_duties_v2(&self, epoch: Epoch) -> Result<ProposerDuties> {
        self.guard("proposer_duties_v2")?;
        *self.proposer_duties_v2_calls.lock().expect("lock") += 1;
        if let Some(hook) = &self.on_proposer_duties_v2 {
            hook();
        }
        Self::proposers_at(&self.proposers_v2, epoch, "v2 proposer duties")
    }

    async fn attestation_data(&self, slot: Slot, fork: ForkName) -> Result<AttestationData> {
        self.stall("attestation_data").await?;
        self.guard("attestation_data")?;
        *self.attestation_data_calls.lock().expect("lock") += 1;
        self.delay_first_call("attestation_data").await;
        self.attestation_data_forks.lock().expect("lock").push(fork);
        let data = self.attestation_data.ok_or_else(|| Error::BeaconNode {
            url: "mock".to_string(),
            failure: BeaconNodeFailure::Request,
            detail: "no attestation data set".into(),
        })?;
        // The mock honours the same contract every real implementation does
        // (see `BeaconNodeApi::attestation_data`), so a test double configured
        // with data for another slot behaves like a node stuck on a stale
        // head: it errors, and failover moves past it. Without this the mock
        // would be a more permissive node than any real one, and tests built
        // on it would not reflect what happens in production. Unless a test
        // asks for exactly that, to reach the caller's own check.
        if !self.attestation_data_unchecked {
            crate::beacon_node::validate_attestation_data(slot, fork, &data)?;
        }
        Ok(data)
    }

    /// Honours the same contract every real implementation does (see
    /// `BeaconNodeApi::produce_block`), so a mock configured for another slot
    /// or another proposer behaves like a node on a stale head: it errors, and
    /// failover moves past it.
    async fn produce_block(&self, request: &BlockRequest) -> Result<ProducedBlock> {
        self.guard("produce_block")?;
        self.produce_entered.notify_one();
        if let Some(gate) = &self.produce_gate {
            gate.acquire()
                .await
                .expect("the gate is never closed")
                .forget();
        }
        self.block_requests
            .lock()
            .expect("lock")
            .push(request.clone());
        if request.fork >= ForkName::Gloas {
            let spec = self.produces_gloas_block.ok_or_else(|| Error::BeaconNode {
                url: "mock".to_string(),
                failure: BeaconNodeFailure::Request,
                detail: "no gloas block set".into(),
            })?;
            // The block is the request's fork's container, gloas's or heze's,
            // and the envelope with it.
            let block = empty_gloas_block_for(spec.slot, spec.proposer_index, spec.builder_index);
            let block: ProposedBlock = match request.fork {
                ForkName::Heze => heze_block_from(block).into(),
                _ => block.into(),
            };
            let envelope = empty_gloas_envelope_for(block.block_root(), spec.builder_index);
            let envelope: ExecutionPayloadEnvelope = match request.fork {
                ForkName::Heze => heze_envelope_from(envelope).into(),
                _ => envelope.into(),
            };
            let payload = spec.include_payload.then(|| {
                Box::new(GloasPayload {
                    envelope,
                    kzg_proofs: Default::default(),
                    blobs: Default::default(),
                })
            });
            let block = ProducedBlock {
                fork: block.fork(),
                contents: Contents::Gloas { block, payload },
                producer: Default::default(),
            };
            crate::beacon_node::validate_produced_block(request, &block)?;
            return Ok(block);
        }
        let (slot, proposer_index) = self.produces_block.ok_or_else(|| Error::BeaconNode {
            url: "mock".to_string(),
            failure: BeaconNodeFailure::Request,
            detail: "no block set".into(),
        })?;
        if self.produces_blinded
            && (request.builder_boost_factor.is_some() || self.blinded_regardless)
        {
            let block = ProducedBlock {
                fork: ForkName::Electra,
                contents: Contents::Blinded {
                    block: BlindedBeaconBlock::from(empty_block_for(slot, proposer_index)),
                },
                producer: Default::default(),
            };
            crate::beacon_node::validate_produced_block(request, &block)?;
            return Ok(block);
        }
        // Electra, matching the block shape `empty_block_for` builds. A test
        // that needs a fork mismatch constructs one itself rather than getting
        // it by accident here.
        let block = ProducedBlock {
            fork: ForkName::Electra,
            contents: Contents::WithBlobProofs {
                block: empty_block_for(slot, proposer_index),
                kzg_proofs: Default::default(),
                blobs: Default::default(),
            },
            producer: Default::default(),
        };
        crate::beacon_node::validate_produced_block(request, &block)?;
        Ok(block)
    }

    async fn publish_block(&self, fork: ForkName, body: &[u8]) -> Result<Published> {
        self.stall("publish_block").await?;
        self.guard("publish_block")?;
        if let Some(status) = self.publish_refusal {
            return Err(Error::BeaconNodeStatus {
                status,
                body: "refused".to_string(),
            });
        }
        self.published_blocks
            .lock()
            .expect("lock")
            .push((fork, body.to_vec()));
        Ok(self.publish_outcome.unwrap_or(Published::Imported))
    }

    async fn publish_pq_block_measured(
        &self,
        body: &[u8],
        duty: &DutyRevision,
    ) -> Result<(Published, Option<PublicationEvidence>)> {
        self.measured_duties
            .lock()
            .expect("lock")
            .push(duty.clone());
        let published = self.publish_block(ForkName::Pq, body).await?;
        Ok((published, self.publication_evidence.clone()))
    }

    async fn publish_blinded_block(
        &self,
        _producer: Producer,
        fork: ForkName,
        body: &[u8],
    ) -> Result<Published> {
        // `failures` and `fail_everything` stand for a node that could not be
        // reached, which over HTTP is a definite failure: the request never
        // left. An unconfirmed publish is `with_unconfirmed_blinded_publish`.
        self.guard("publish_blinded_block")?;
        if let Some(status) = self.blinded_publish_refusal {
            return Err(Error::BeaconNodeStatus {
                status,
                body: "refused".to_string(),
            });
        }
        self.blinded_publish_entered.notify_one();
        if let Some(gate) = &self.blinded_publish_gate {
            gate.acquire()
                .await
                .expect("the gate is never closed")
                .forget();
        }
        self.published_blinded
            .lock()
            .expect("lock")
            .push((fork, body.to_vec()));
        match &self.blinded_publish_outcome {
            None => Ok(Published::HandedToBuilder),
            Some(Ok(published)) => Ok(*published),
            Some(Err(detail)) => Err(Error::BlindedUnconfirmed {
                status: None,
                detail: detail.clone(),
            }),
        }
    }

    async fn register_validators(
        &self,
        registrations: &[SignedValidatorRegistrationV1],
    ) -> Result<()> {
        self.registration_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.guard("register_validators")?;
        if let Some(gate) = &self.registration_gate {
            gate.acquire()
                .await
                .expect("the gate is never closed")
                .forget();
        }
        self.registration_batches
            .lock()
            .expect("lock")
            .push(registrations.len());
        self.registrations
            .lock()
            .expect("lock")
            .extend(registrations.iter().cloned());
        Ok(())
    }

    async fn submit_proposer_preferences(
        &self,
        fork: ForkName,
        preferences: &[gloas::SignedProposerPreferences],
    ) -> Result<Delivery> {
        // Before the guard, so a failing node can be a slow one too: one
        // whose answer times out.
        if let Some(delay) = self.preference_delay {
            tokio::time::sleep(delay).await;
        }
        self.guard("submit_proposer_preferences")?;
        let refused = self.refused_preference_slots.lock().expect("lock").clone();
        if let Some(entry) = preferences
            .iter()
            .find(|entry| refused.contains(&entry.message.proposal_slot))
        {
            return Err(Error::BeaconNodeStatus {
                status: 400,
                body: format!(
                    "preference for slot {} refused",
                    entry.message.proposal_slot
                ),
            });
        }
        self.submitted_preferences
            .lock()
            .expect("lock")
            .push((fork, preferences.to_vec()));
        Ok(Delivery::Everywhere)
    }

    async fn execution_payload_envelope(
        &self,
        slot: Slot,
        block_root: Root,
    ) -> Result<ExecutionPayloadEnvelope> {
        self.guard("execution_payload_envelope")?;
        self.envelope_requests
            .lock()
            .expect("lock")
            .push((slot, block_root));
        self.envelope_fetch_entered.notify_one();
        assert!(!self.envelope_fetch_panics, "the envelope fetch panicked");
        if let Some(gate) = &self.envelope_fetch_gate {
            gate.acquire()
                .await
                .expect("the gate is never closed")
                .forget();
        }
        let spec = self
            .produces_gloas_block
            .ok_or_else(|| Error::BeaconNodeStatus {
                status: 404,
                body: "no envelope cached".to_string(),
            })?;
        let root = self.envelope_root_override.unwrap_or(block_root);
        let envelope = empty_gloas_envelope_for(root, spec.builder_index);
        // Honours the contract the real implementation does.
        if envelope.beacon_block_root != block_root {
            return Err(Error::InconsistentResponse(
                "the envelope is for another block".to_string(),
            ));
        }
        Ok(envelope.into())
    }

    async fn publish_execution_payload_envelope(
        &self,
        body: EnvelopeBody<'_>,
        blob_data_included: bool,
    ) -> Result<()> {
        self.stall("publish_execution_payload_envelope").await?;
        self.guard("publish_execution_payload_envelope")?;
        self.envelope_publish_entered.notify_one();
        if let Some(gate) = &self.envelope_publish_gate {
            gate.acquire()
                .await
                .expect("the gate is never closed")
                .forget();
        }
        self.published_envelopes
            .lock()
            .expect("lock")
            .push((body.ssz.to_vec(), blob_data_included));
        self.published_envelope_forks
            .lock()
            .expect("lock")
            .push(body.fork);
        Ok(())
    }

    async fn ptc_duties(&self, epoch: Epoch, _indices: &[ValidatorIndex]) -> Result<PtcDuties> {
        self.guard("ptc_duties")?;
        self.ptc_requests.lock().expect("lock").push(epoch);
        self.ptc
            .lock()
            .expect("lock")
            .iter()
            .find(|(stored, _)| *stored == epoch)
            .map(|(_, duties)| duties.clone())
            .ok_or_else(|| Error::BeaconNode {
                url: "mock".to_string(),
                failure: BeaconNodeFailure::Request,
                detail: format!("no ptc duties for epoch {epoch}"),
            })
    }

    async fn payload_attestation_data(
        &self,
        slot: Slot,
    ) -> Result<Option<gloas::PayloadAttestationData>> {
        self.guard("payload_attestation_data")?;
        *self.payload_attestation_data_calls.lock().expect("lock") += 1;
        self.delay_first_call("payload_attestation_data").await;
        let Some(data) = self.payload_attestation_data else {
            return Ok(None);
        };
        if data.slot != slot {
            return Err(Error::InconsistentResponse(format!(
                "requested payload attestation data for slot {slot}, node answered for slot {}",
                data.slot
            )));
        }
        Ok(Some(data))
    }

    async fn submit_payload_attestations(
        &self,
        fork: ForkName,
        messages: &[gloas::PayloadAttestationMessage],
    ) -> Result<usize> {
        self.guard("submit_payload_attestations")?;
        self.payload_attestation_forks
            .lock()
            .expect("lock")
            .push(fork);
        self.submitted_payload_attestations
            .lock()
            .expect("lock")
            .extend_from_slice(messages);
        Ok(messages.len())
    }

    async fn submit_attestations(
        &self,
        attestations: &[SingleAttestationDto],
        fork_name: &str,
    ) -> Result<usize> {
        self.stall("submit_attestations").await?;
        self.guard("submit_attestations")?;
        self.submitted
            .lock()
            .expect("lock")
            .extend_from_slice(attestations);
        self.submitted_fork_names
            .lock()
            .expect("lock")
            .push(fork_name.to_string());
        Ok(attestations.len())
    }

    /// Honours the slot contract the real implementation does, so a mock
    /// configured for another slot behaves like a node on a stale head.
    async fn aggregate_attestation(
        &self,
        slot: Slot,
        attestation_data_root: Root,
        committee_index: u64,
    ) -> Result<AggregateAttestation> {
        self.guard("aggregate_attestation")?;
        self.aggregate_requests.lock().expect("lock").push((
            slot,
            attestation_data_root,
            committee_index,
        ));

        let data = self.aggregate.ok_or_else(|| Error::BeaconNodeStatus {
            status: 404,
            body: "no aggregate available".to_string(),
        })?;
        if data.slot != slot {
            return Err(Error::InconsistentResponse(format!(
                "requested an aggregate for slot {slot}, node answered for slot {}",
                data.slot
            )));
        }
        if self.aggregate_fork == Some(ForkName::Gloas) {
            return Ok(AggregateAttestation {
                fork: ForkName::Gloas,
                attestation: AggregateKind::Gloas(gloas::Attestation {
                    aggregation_bits: Default::default(),
                    data,
                    signature: Default::default(),
                    committee_bits: Default::default(),
                }),
            });
        }
        Ok(AggregateAttestation {
            fork: ForkName::Electra,
            attestation: AggregateKind::Electra(Attestation {
                aggregation_bits: Default::default(),
                data,
                signature: Default::default(),
                committee_bits: Default::default(),
            }),
        })
    }

    async fn publish_aggregates(
        &self,
        fork: ForkName,
        aggregates: &SignedAggregates,
    ) -> Result<()> {
        self.guard("publish_aggregates")?;
        match aggregates {
            SignedAggregates::Electra(list) => self
                .published_aggregates
                .lock()
                .expect("lock")
                .push((fork, list.clone())),
            SignedAggregates::Gloas(list) => self
                .published_gloas_aggregates
                .lock()
                .expect("lock")
                .push((fork, list.clone())),
        }
        Ok(())
    }

    async fn prepare_beacon_proposer(&self, preparations: &[ProposerPreparationDto]) -> Result<()> {
        self.guard("prepare_beacon_proposer")?;
        self.preparation_entered.notify_one();
        if let Some(gate) = &self.preparation_gate {
            gate.acquire()
                .await
                .expect("the gate is never closed")
                .forget();
        }
        self.preparations
            .lock()
            .expect("lock")
            .extend(preparations.iter().cloned());
        Ok(())
    }

    async fn subscribe_committees(&self, subscriptions: &[CommitteeSubscriptionDto]) -> Result<()> {
        self.delay_first_call("subscribe_committees").await;
        self.guard("subscribe_committees")?;
        self.subscriptions
            .lock()
            .expect("lock")
            .extend_from_slice(subscriptions);
        Ok(())
    }

    async fn sync_duties(
        &self,
        epoch: Epoch,
        indices: &[ValidatorIndex],
    ) -> Result<Vec<SyncDutyDto>> {
        self.guard("sync_duties")?;
        self.sync_duty_requests
            .lock()
            .expect("lock")
            .push((epoch, indices.to_vec()));
        Ok(self
            .sync_duties
            .lock()
            .expect("lock")
            .iter()
            .find(|(stored, _)| *stored == epoch)
            .map(|(_, duties)| duties.clone())
            .unwrap_or_default())
    }

    async fn head_block_root(&self) -> Result<Root> {
        self.guard("head_block_root")?;
        self.delay_first_call("head_block_root").await;
        if self.head_optimistic {
            return Err(Error::BeaconNodeSyncing);
        }
        self.head_root.ok_or_else(|| Error::BeaconNode {
            url: "mock".to_string(),
            failure: BeaconNodeFailure::Request,
            detail: "no head root".to_string(),
        })
    }

    async fn canonical_block_root(&self, slot: Slot) -> Result<Option<Root>> {
        self.guard("canonical_block_root")?;
        Ok(self.canonical_roots.get(&slot).copied())
    }

    async fn submit_sync_committee_messages(
        &self,
        messages: &[altair::SyncCommitteeMessage],
    ) -> Result<usize> {
        self.guard("submit_sync_committee_messages")?;
        self.submitted_sync_messages
            .lock()
            .expect("lock")
            .extend_from_slice(messages);
        Ok(messages.len())
    }

    async fn sync_committee_contribution(
        &self,
        slot: Slot,
        subcommittee_index: u64,
        beacon_block_root: Root,
    ) -> Result<altair::SyncCommitteeContribution> {
        self.guard("sync_committee_contribution")?;
        self.contribution_requests.lock().expect("lock").push((
            slot,
            subcommittee_index,
            beacon_block_root,
        ));
        let contribution = self
            .contributions
            .iter()
            .find(|held| held.subcommittee_index == subcommittee_index)
            .ok_or(Error::BeaconNodeStatus {
                status: 404,
                body: "no contribution".to_string(),
            })?;
        validate_sync_contribution(slot, subcommittee_index, beacon_block_root, contribution)?;
        Ok(contribution.clone())
    }

    async fn publish_contribution_and_proofs(
        &self,
        contributions: &[altair::SignedContributionAndProof],
    ) -> Result<()> {
        self.guard("publish_contribution_and_proofs")?;
        self.published_contributions
            .lock()
            .expect("lock")
            .extend_from_slice(contributions);
        Ok(())
    }

    async fn subscribe_sync_committees(
        &self,
        subscriptions: &[SyncCommitteeSubscriptionDto],
    ) -> Result<()> {
        self.guard("subscribe_sync_committees")?;
        self.sync_subscriptions
            .lock()
            .expect("lock")
            .extend_from_slice(subscriptions);
        Ok(())
    }

    async fn validator(&self, _pubkey: &BlsPubkey) -> Result<Option<ValidatorDetails>> {
        self.guard("validator")?;
        Ok(self.validator_details.lock().expect("lock").clone())
    }

    async fn submit_voluntary_exit(&self, exit: &SignedVoluntaryExit) -> Result<()> {
        self.guard("submit_voluntary_exit")?;
        if let Some(reason) = &self.exit_refusal {
            return Err(Error::BeaconNodeStatus {
                status: 400,
                body: reason.clone(),
            });
        }
        self.submitted_exits
            .lock()
            .expect("lock")
            .push(exit.clone());
        if let Some(details) = self.details_after_exit.lock().expect("lock").take() {
            self.set_validator_details(Some(details));
        }
        Ok(())
    }

    /// Honours the trait's contracts the way a real implementation does: an
    /// empty request is answered without asking, and a syncing or optimistic
    /// node answers `BeaconNodeSyncing`. Each epoch asked about is recorded
    /// as its own request, as it is one on the wire.
    async fn liveness(
        &self,
        epochs: &[Epoch],
        indices: &[ValidatorIndex],
    ) -> Result<Vec<Vec<Liveness>>> {
        // Ahead of the configured failures: an empty request never reaches
        // a node, so no node can fail it.
        if indices.is_empty() {
            return Ok(vec![Vec::new(); epochs.len()]);
        }
        if let Some(delay) = self.liveness_delay {
            tokio::time::sleep(delay).await;
        }
        self.guard("liveness")?;
        if !self.current_status().is_synced() {
            return Err(Error::BeaconNodeSyncing);
        }
        let live = self.live.lock().expect("lock");
        let mut requests = self.liveness_requests.lock().expect("lock");
        Ok(epochs
            .iter()
            .map(|&epoch| {
                requests.push((epoch, indices.to_vec()));
                indices
                    .iter()
                    .map(|&index| Liveness {
                        index,
                        is_live: live.contains(&(epoch, index)),
                    })
                    .collect()
            })
            .collect())
    }

    async fn beacon_committee_selections(
        &self,
        selections: &[BeaconCommitteeSelection],
    ) -> Result<Vec<BeaconCommitteeSelection>> {
        // Ahead of the configured failures, as for `liveness`.
        if selections.is_empty() {
            return Ok(Vec::new());
        }
        self.stall("beacon_committee_selections").await?;
        self.guard("beacon_committee_selections")?;
        self.selection_requests
            .lock()
            .expect("lock")
            .push(selections.to_vec());
        let answered: Vec<_> = {
            let combined = self.combined_selections.lock().expect("lock");
            selections
                .iter()
                .filter_map(|selection| {
                    let proof = combined.get(&selection.key())?;
                    Some(BeaconCommitteeSelection {
                        selection_proof: *proof,
                        ..*selection
                    })
                })
                .collect()
        };
        if self.hold_uncombined_selections && answered.len() < selections.len() {
            std::future::pending::<()>().await;
        }
        Ok(answered)
    }

    async fn sync_committee_selections(
        &self,
        selections: &[SyncCommitteeSelection],
    ) -> Result<Vec<SyncCommitteeSelection>> {
        if selections.is_empty() {
            return Ok(Vec::new());
        }
        self.stall("sync_committee_selections").await?;
        self.guard("sync_committee_selections")?;
        self.sync_selection_requests
            .lock()
            .expect("lock")
            .push(selections.to_vec());
        let answered: Vec<_> = {
            let combined = self.combined_sync_selections.lock().expect("lock");
            selections
                .iter()
                .filter_map(|selection| {
                    let proof = combined.get(&selection.key())?;
                    Some(SyncCommitteeSelection {
                        selection_proof: *proof,
                        ..*selection
                    })
                })
                .collect()
        };
        if self.hold_uncombined_sync_selections && answered.len() < selections.len() {
            std::future::pending::<()>().await;
        }
        Ok(answered)
    }

    async fn pq_validators(
        &self,
        pubkeys: &[ethlambda_types::beacon::primitives::XmssPubkey],
    ) -> Result<Vec<crate::beacon_node::PqValidatorEntry>> {
        self.guard("pq_validators")?;
        if pubkeys.is_empty() {
            return Ok(Vec::new());
        }
        let held = self.pq_validators.lock().expect("lock");
        Ok(held
            .iter()
            .filter(|entry| pubkeys.contains(&entry.pubkey))
            .cloned()
            .collect())
    }

    async fn produce_pq_block(
        &self,
        request: &crate::beacon_node::PqBlockRequest,
    ) -> Result<crate::beacon_node::block_contents::PqProducedBlock> {
        self.guard("produce_pq_block")?;
        self.produce_entered.notify_one();
        if let Some(gate) = &self.produce_gate {
            gate.acquire()
                .await
                .expect("the gate is never closed")
                .forget();
        }
        self.pq_block_requests
            .lock()
            .expect("lock")
            .push(request.clone());
        let block = self
            .pq_blocks
            .lock()
            .expect("lock")
            .get(&request.slot)
            .cloned()
            .ok_or_else(|| Error::BeaconNode {
                url: "mock".to_string(),
                failure: BeaconNodeFailure::Request,
                detail: format!("no PQ block set for slot {}", request.slot),
            })?;
        crate::beacon_node::validate_produced_pq_block(request, &block)?;
        Ok(block)
    }

    async fn submit_pq_attestations(
        &self,
        attestations: &[ethlambda_types::beacon::containers::pq::SingleAttestation],
    ) -> Result<usize> {
        self.guard("submit_pq_attestations")?;
        self.submitted_pq_attestations
            .lock()
            .expect("lock")
            .extend_from_slice(attestations);
        Ok(attestations.len())
    }

    async fn submit_pq_payload_attestations(
        &self,
        messages: &[ethlambda_types::beacon::containers::pq::PayloadAttestationMessage],
    ) -> Result<usize> {
        self.guard("submit_pq_payload_attestations")?;
        self.submitted_pq_payload_attestations
            .lock()
            .expect("lock")
            .extend_from_slice(messages);
        Ok(messages.len())
    }

    async fn submit_pq_proposer_preferences(
        &self,
        preferences: &[ethlambda_types::beacon::containers::pq::SignedProposerPreferences],
    ) -> Result<Delivery> {
        self.guard("submit_pq_proposer_preferences")?;
        self.submitted_pq_preferences
            .lock()
            .expect("lock")
            .extend_from_slice(preferences);
        if let Some(gate) = &self.pq_preference_gate {
            let _permit = gate.acquire().await.expect("the gate is never closed");
        }
        let delivery = *self.pq_preference_delivery.lock().expect("lock");
        Ok(delivery.unwrap_or(Delivery::Everywhere))
    }
}
