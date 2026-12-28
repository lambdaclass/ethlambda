//! What each loaded leanXMSS key does at PQ, slot by slot
//! (consensus-specs `specs/izar/validator.md`).
//!
//! - **Propose** in the slots `/eth/v1/validator/duties/proposer/{epoch}`
//!   gives a loaded key, whether or not the validator attests that epoch: the
//!   RANDAO reveal is the key's leanVRF proof for the slot, the block comes
//!   from `produceBlockV3`, and the block, then the self-built payload's
//!   envelope, are each signed at a new leaf.
//! - **Attest** as a `SingleAttestation` when the validator is in the epoch's
//!   attesting set (its core or its orbit), which is when the attester duties
//!   name it.
//! - **Vote on the payload** when the validator sits on the slot's payload
//!   timeliness committee.
//! - **Announce proposer preferences** for the proposals of this epoch and
//!   the next, except in the upgrade epoch, whose proposers are known only as
//!   it starts.
//!
//! Nothing else: no aggregation, no sync committee, no BLS signature.
//!
//! # Every signature takes a new leaf
//!
//! [`reserve_leaves`] records the leaf as used on disk, in the
//! slashing-protection record, before the signature exists, so a signature
//! abandoned at a deadline, a crash or a restart wastes its leaf and never
//! reuses it. A block or an attestation is checked and recorded in that same
//! transaction, under the key's 48-byte request form, as a BLS key's would
//! be. Doppelganger protection withholds every signature of a key it has not
//! cleared, payload votes and preferences included: a second client running
//! the key keeps a record of its leaves of its own, and the two would sign
//! different messages at the same leaves.
//!
//! # The schedule follows the chain
//!
//! An epoch's committees and proposers are fixed by the block at their
//! dependent root, and a reorg past that block replaces them. An epoch's
//! duties are taken only when the proposer, attester and payload committee
//! answers name one dependent root, so a fetch that straddles a reorg, or a
//! failover between nodes on two branches, is asked again rather than mixed.
//! Late in every slot the node is asked for both held epochs' dependent roots
//! (the proposer and the attester answers'), and a moved one drops that
//! epoch's duties at once, then fetches them again
//! ([`PqDutyService::follow_dependent_roots`]): a fetch that fails leaves
//! nothing of the replaced schedule to sign. A refresh does the same with
//! every answer it gets, so an epoch's start whose refresh fails after one
//! names another root serves nothing of the last epoch's lookahead. Each
//! answer is checked as it arrives, before the next request, so neither a
//! failed request after it nor the slot's end can keep a replaced schedule.
//! A proposer preference is signed over the root it depends on, so each is
//! held by its proposal slot and that root: a moved schedule is announced
//! afresh, and an unmoved one never twice.
//!
//! # Every validator is reported to the node
//!
//! A node custodies columns for the stake attached to it, which it learns
//! from the validator indices a client names. A validator with no fee
//! recipient is in no proposer preparation, and one outside the epoch's
//! attesting set has no committee, so each refresh also names every validator
//! in `/eth/v1/validator/beacon_committee_subscriptions`, without the
//! aggregator role PQ does not have: that attaches the validator and changes
//! nothing about where its blocks pay ([`PqDutyService::attach`]).
//!
//! # The VRF root is checked before every proposal
//!
//! A reveal opens to the VRF root the registry holds for the validator. A
//! key whose tree has another root would only get its blocks refused, so a
//! validator whose registered root is not its key's proposes nothing, and
//! says why.
//!
//! # The same series as the BLS duties
//!
//! Each duty is counted in the series the BLS services count theirs in
//! ([`crate::metrics`], [`crate::performance`]), and each refresh is reported
//! to `/health` ([`crate::client_health`]): the BLS duty loop, which reports
//! its own, serves no PQ slot. A duty the slot's end drops mid-await is counted
//! by a guard ([`CountOnDrop`], `performance::Batch`).
//!
//! The service is driven by explicit slots: [`PqDutyService::run`] calls the
//! same methods a test calls, at each slot's deadlines on the slot clock.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ethlambda_telemetry::pq_events::{
    Recorder, Reference,
    link::{DutyRevision, PublicationEvidence},
    orbit::{self, DutyEnd, DutyToken},
};
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::constants::{
    BUILDER_INDEX_SELF_BUILD, DOMAIN_BEACON_BUILDER, DOMAIN_PROPOSER_PREFERENCES, GENESIS_SLOT,
};
use ethlambda_types::beacon::containers::shared::AttestationData;
use ethlambda_types::beacon::containers::{ExecutionPayloadEnvelope, gloas, pq};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{
    BlsPubkey, Epoch, HashTreeRoot as _, Root, Slot, ValidatorIndex, XmssSignature,
};
use ethlambda_types::beacon::signing::{
    compute_epoch_at_slot, compute_signing_root, compute_start_slot_at_epoch,
};
use libssz::SszEncode as _;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use super::keys::{PqKey, PqKeyStore, ReservedLeaf, reserve_leaves};
use crate::beacon_node::block_contents::PqProducedBlock;
use crate::beacon_node::dto::{
    AttesterDutyDto, CommitteeSubscriptionDto, ProposerDutyDto, ProposerPreparationDto, PtcDutyDto,
    encode_hex,
};
use crate::beacon_node::{
    BeaconNodeApi, Delivery, EnvelopeBody, PqBlockRequest, PqValidatorEntry, Published,
    ValidatorEntry, validate_produced_pq_block,
};
use crate::client_health::ClientHealth;
use crate::error::{Error, Result};
use crate::head_monitor::{Duty, DutyTriggers, Fired};
use crate::metrics::CountOnDrop;
use crate::performance::{self, Batch, CHECK_DELAY_SLOTS, Performance, check_proposal_at};
use crate::proposal::DEFAULT_BUILDER_BOOST_FACTOR;
use crate::proposer_settings::ProposerSettings;
use crate::signing::SigningContext;
use crate::slashing_protection::PqSigning;
use crate::slashing_protection::{self, SharedProtection};
use crate::slot_clock::SlotClock;

/// How a PQ block request treats builders' bids: the flags a gloas request
/// carries in `produceBlockV4`'s body, of which `produceBlockV3`, which serves
/// a PQ slot, takes the boost factor alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BidPolicy {
    /// `--builder-boost-factor`, or `u64::MAX` with
    /// `--prefer-builder-proposals`.
    pub boost_factor: u64,
    /// `--builder-min-bid`, in gwei. The request cannot carry it, so it is held
    /// against the answer: see [`PqDutyService::produce`].
    pub min_bid: u64,
    /// `--self-build-only`.
    pub self_build_only: bool,
}

impl Default for BidPolicy {
    fn default() -> Self {
        Self {
            boost_factor: DEFAULT_BUILDER_BOOST_FACTOR,
            min_bid: 0,
            self_build_only: false,
        }
    }
}

/// What a proposer preference is held by: its proposal slot and the dependent
/// root it is signed over.
type PreferenceKey = (Slot, Root);

/// How far one proposer preference has got.
#[derive(Debug, Clone)]
enum Preference {
    /// Claimed by the call that is signing it, before it took a leaf: another
    /// call leaves it alone.
    Signing,
    /// Signed, and how far its delivery has got: one not yet delivered is
    /// sent again as it is, never signed at a second leaf.
    Signed {
        signed: Box<pq::SignedProposerPreferences>,
        sent: Sent,
        /// Some node took it, and it was counted as published: a re-send is
        /// not counted again.
        taken: bool,
    },
}

/// How far a signed proposer preference's delivery has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// Some node may not hold it: the next call sends it.
    Owed,
    /// A call is sending it: another call leaves it alone, so two never send
    /// it side by side.
    Sending,
    /// Every node took it.
    Delivered,
}

/// What one proposal reports of its duty (`--telemetry-events=orbit`):
/// nothing, at no cost, when duties are not measured.
struct MeasuredProposal<'a>(Option<ProposalMeasure<'a>>);

struct ProposalMeasure<'a> {
    recorder: &'a Recorder,
    /// The schedule named a duty for the slot.
    scheduled: bool,
    /// The duty revision this proposal began, until it is settled. A reorg
    /// that schedules another meanwhile leaves this one naming its own.
    revision: Option<DutyToken>,
    step: ProposeStep,
}

/// The step a failed proposal's duty is attributed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProposeStep {
    /// Before signing anything: the schedule and key lookups, the registry
    /// check.
    Preparing,
    /// Slashing protection, the RANDAO reveal, the leaf and the signature.
    Signing,
    /// `produceBlockV3` and the checks on its answer.
    Construction,
}

impl<'a> MeasuredProposal<'a> {
    fn new(recorder: Option<&'a Arc<Recorder>>) -> Self {
        Self(recorder.map(|recorder| ProposalMeasure {
            recorder,
            scheduled: false,
            revision: None,
            step: ProposeStep::Preparing,
        }))
    }

    /// The schedule drawn under `dependent_root` names this duty.
    fn began(&mut self, slot: Slot, validator: ValidatorIndex, dependent_root: Root) {
        if let Some(measure) = &mut self.0 {
            measure.scheduled = true;
            measure.revision = measure
                .recorder
                .orbit_duty_begun((slot, validator), dependent_root.0);
        }
    }

    /// The proposal moved on to `step`. Construction is the beacon node's
    /// `produceBlockV3`, asked right after: the revision's proposal attempt
    /// exists on the node from then on.
    fn reached(&mut self, step: ProposeStep) {
        if let Some(measure) = &mut self.0 {
            measure.step = step;
        }
        if step == ProposeStep::Construction
            && let Some((recorder, revision)) = self.open()
        {
            recorder.orbit_construction_started(revision);
        }
    }

    /// The revision the proposal serves, as its requests name it to the beacon
    /// node, so the node's records name it back. `None` when not measured.
    fn duty(&self) -> Option<DutyRevision> {
        self.open().map(|(_, revision)| revision.revision())
    }

    /// The beacon node named the proposal attempt that built the block about
    /// to be signed.
    fn built_by(&self, attempt: Option<Reference>) {
        if let Some((recorder, revision)) = self.open()
            && let Some(attempt) = attempt
        {
            recorder.orbit_attempt_named(revision, attempt);
        }
    }

    /// The block is signed: its root stays with the duty however it ends.
    fn signed(&self, block_root: Root) {
        if let Some((recorder, revision)) = self.open() {
            recorder.orbit_block_signed(revision, block_root.0);
        }
    }

    /// The signed block is about to be sent.
    fn submitting(&self) {
        if let Some((recorder, revision)) = self.open() {
            recorder.orbit_block_submitted(revision);
        }
    }

    fn open(&self) -> Option<(&Recorder, &DutyToken)> {
        let measure = self.0.as_ref()?;
        Some((measure.recorder, measure.revision.as_ref()?))
    }

    /// The beacon node answered the signed block, or did not: the duty is
    /// over, whatever becomes of its payload. A success alone is the node
    /// taking the block, which proves no publication, and neither does no
    /// answer prove there was none. A node that names its publication of the
    /// block says what became of it; a refusal says the block went nowhere.
    fn submitted(
        &mut self,
        block_root: Root,
        answer: &Result<(Published, Option<PublicationEvidence>)>,
    ) {
        let block_root = block_root.0;
        self.close(match answer {
            Err(err) if err.refuses_block() => DutyEnd::PublicationFailed { block_root },
            Ok((_, Some(publication))) => DutyEnd::Answered {
                block_root,
                publication: publication.clone(),
            },
            _ => DutyEnd::Unconfirmed { block_root },
        });
    }

    /// The proposal for `slot` came to `proposed`: the duty ends here, unless
    /// its block was sent.
    fn ended(mut self, slot: Slot, proposed: &Result<Option<Root>>) {
        let Some(measure) = &self.0 else {
            return;
        };
        if !measure.scheduled {
            // The schedule holds no duty for the slot any more (dropped by a
            // moved dependent root): one still open is not served.
            measure
                .recorder
                .orbit_duties_ended_at(slot, DutyEnd::Cancelled);
            return;
        }
        let end = match (proposed, measure.step) {
            // A withheld signer (slashed, doppelganger).
            (Ok(_), _) => DutyEnd::Cancelled,
            (Err(_), ProposeStep::Preparing) => DutyEnd::Failed,
            (Err(_), ProposeStep::Signing) => DutyEnd::SigningFailed,
            (Err(_), ProposeStep::Construction) => DutyEnd::ConstructionFailed,
        };
        self.close(end);
    }

    /// Close the revision with `end`, once.
    fn close(&mut self, end: DutyEnd) {
        if let Some(measure) = &mut self.0
            && let Some(revision) = measure.revision.take()
        {
            measure.recorder.orbit_duty_completed(&revision, end);
        }
    }
}

/// The duties held for the epochs the last refresh fetched.
#[derive(Debug, Default)]
struct Schedule {
    /// The epoch the last refresh that got through was for.
    refreshed: Option<Epoch>,
    /// The loaded keys the registry holds, by validator index.
    validators: BTreeMap<ValidatorIndex, PqValidatorEntry>,
    /// This client's proposals by epoch, with the schedule's dependent root,
    /// which the epoch's proposer preferences carry.
    proposers: BTreeMap<Epoch, (Root, Vec<ProposerDutyDto>)>,
    attesters: BTreeMap<Epoch, Vec<AttesterDutyDto>>,
    ptc: BTreeMap<Epoch, Vec<PtcDutyDto>>,
    preferences: BTreeMap<PreferenceKey, Preference>,
    /// The payload votes signed, so a slot served twice does not sign a
    /// validator's vote at a second leaf.
    payload_votes: HashSet<(ValidatorIndex, Slot)>,
}

impl Schedule {
    /// How many attester duties are held.
    fn attester_duties(&self) -> u64 {
        self.attesters.values().map(|held| held.len() as u64).sum()
    }

    /// Whether `slot`'s proposals are still the ones drawn under
    /// `dependent_root`.
    fn proposals_depend_on(&self, slot: Slot, dependent_root: Root) -> bool {
        self.proposers
            .get(&compute_epoch_at_slot(slot))
            .is_some_and(|(root, _)| *root == dependent_root)
    }
}

/// The preferences one call has claimed to sign. Dropping it gives back every
/// one that was not signed, so a failed or abandoned call leaves them to the
/// next.
struct ClaimedPreferences<'a> {
    schedule: &'a Mutex<Schedule>,
    keys: Vec<PreferenceKey>,
}

impl Drop for ClaimedPreferences<'_> {
    fn drop(&mut self) {
        let mut schedule = self.schedule.lock().unwrap_or_else(PoisonError::into_inner);
        for key in &self.keys {
            if matches!(schedule.preferences.get(key), Some(Preference::Signing)) {
                schedule.preferences.remove(key);
            }
        }
    }
}

/// The preferences one call is sending. Dropping it gives back every one
/// whose delivery it did not settle, so a failed or abandoned send leaves
/// them owed to the next call.
struct SendingPreferences<'a> {
    schedule: &'a Mutex<Schedule>,
    keys: Vec<PreferenceKey>,
}

impl Drop for SendingPreferences<'_> {
    fn drop(&mut self) {
        let mut schedule = self.schedule.lock().unwrap_or_else(PoisonError::into_inner);
        for key in &self.keys {
            if let Some(Preference::Signed { sent, .. }) = schedule.preferences.get_mut(key)
                && *sent == Sent::Sending
            {
                *sent = Sent::Owed;
            }
        }
    }
}

/// One epoch's duties for this client's validators, all fixed by one
/// dependent root.
struct EpochDuties {
    dependent_root: Root,
    proposers: Vec<ProposerDutyDto>,
    attesters: Vec<AttesterDutyDto>,
    ptc: Vec<PtcDutyDto>,
}

/// How many times one epoch's duties are asked for when the answers name
/// different dependent roots: a block landing between the requests, or a
/// failover to a node on another branch, leaves one answer of another chain.
const DUTY_FETCH_ATTEMPTS: usize = 3;

/// One validator's duty of some kind, with its key.
struct Assigned<D> {
    validator: ValidatorIndex,
    duty: D,
    key: Arc<PqKey>,
}

/// The PQ duties of every loaded leanXMSS key.
pub struct PqDutyService<B: BeaconNodeApi> {
    beacon_node: Arc<B>,
    keys: Arc<PqKeyStore>,
    context: Arc<SigningContext>,
    protection: SharedProtection,
    settings: Arc<ProposerSettings>,
    bids: BidPolicy,
    schedule: Mutex<Schedule>,
    /// Where the proposal duties are reported, when they are measured.
    recorder: Option<Arc<Recorder>>,
    /// The nodes' `head` reports, which start a slot's attestations when its
    /// block arrives. Off (the deadline alone) unless given.
    triggers: DutyTriggers,
    /// Where each duty's outcome is counted per validator. `None` counts
    /// nothing.
    performance: Option<Arc<Performance>>,
    /// What each refresh is reported to, for `/health`.
    health: Option<Arc<ClientHealth>>,
    /// What the publication delays are measured on and the proposal check is
    /// timed by. `None` does neither.
    clock: Option<SlotClock>,
}

impl<B: BeaconNodeApi + 'static> PqDutyService<B> {
    pub fn new(
        beacon_node: Arc<B>,
        keys: Arc<PqKeyStore>,
        context: Arc<SigningContext>,
        protection: SharedProtection,
        settings: Arc<ProposerSettings>,
    ) -> Self {
        Self {
            beacon_node,
            keys,
            context,
            protection,
            settings,
            bids: BidPolicy::default(),
            schedule: Mutex::default(),
            recorder: orbit::installed(),
            triggers: DutyTriggers::off(),
            performance: None,
            health: None,
            clock: None,
        }
    }

    /// Count each duty's outcome per validator in `performance`.
    pub fn with_performance(mut self, performance: Arc<Performance>) -> Self {
        self.performance = Some(performance);
        self
    }

    /// Report each refresh to `health`.
    pub fn with_health(mut self, health: Arc<ClientHealth>) -> Self {
        self.health = Some(health);
        self
    }

    /// Measure publication delays on `clock`, and check each published block
    /// against the canonical chain a few slots later.
    pub fn with_clock(mut self, clock: SlotClock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Attest when a node reports the slot's block as its head, as the BLS
    /// keys do, rather than only at the attestation deadline.
    pub fn with_triggers(mut self, triggers: DutyTriggers) -> Self {
        self.triggers = triggers;
        self
    }

    /// Report proposal duties to `recorder`, rather than to the process's own
    /// if it has one.
    pub fn with_recorder(mut self, recorder: Arc<Recorder>) -> Self {
        self.recorder = Some(recorder);
        self
    }

    /// Treat builders' bids as `bids` says.
    pub fn with_bid_policy(mut self, bids: BidPolicy) -> Self {
        self.bids = bids;
        self
    }

    fn schedule(&self) -> std::sync::MutexGuard<'_, Schedule> {
        self.schedule.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Where the outcomes of `validators`' `duty` at `slot` are counted.
    fn batch(
        &self,
        duty: performance::Duty,
        slot: Slot,
        validators: impl IntoIterator<Item = ValidatorIndex>,
    ) -> Batch {
        Batch::new(self.performance.as_ref(), duty, slot, validators)
    }

    /// How long ago `slot` started, by the clock when there is one.
    fn since_start_of(&self, slot: Slot) -> Option<Duration> {
        let start = self.clock.as_ref()?.start_of(slot);
        Some(SystemTime::now().duration_since(start).unwrap_or_default())
    }

    /// Tell `/health` that `epoch`'s refresh got through, resolving `resolved`
    /// validators, and how far the attester schedule it left reaches. With no
    /// validator resolved there is no schedule to run out.
    fn report_refreshed(&self, epoch: Epoch, resolved: usize, holds_next: bool) {
        crate::metrics::set_validators_resolved(resolved as u64);
        if let Some(health) = &self.health {
            let covers_next = resolved == 0 || holds_next;
            health.epoch_refreshed(resolved, epoch + u64::from(covers_next));
        }
    }

    fn is_pq(&self, epoch: Epoch) -> bool {
        self.context.config().fork_at_epoch(epoch) >= ForkName::Pq
    }

    /// The epoch the last refresh that got through was for.
    pub fn refreshed_for(&self) -> Option<Epoch> {
        self.schedule().refreshed
    }

    /// Resolve the loaded keys off the head state and fetch the proposer,
    /// attester and payload committee duties of `epoch` and the next, for
    /// whichever of the two are PQ epochs.
    ///
    /// A key the registry does not hold has no duty yet. One whose registered
    /// VRF root is not its key's keeps its attester and committee duties and
    /// proposes nothing (see [`Self::propose`]). The next epoch's fetches only
    /// warn when they fail: losing them costs nothing this epoch, and the
    /// next refresh asks again. A fetch whose answer names a dependent root
    /// other than the held duties' drops those first (see
    /// [`Self::fetch_epoch`]), so a refresh failing after one keeps none.
    ///
    /// # Errors
    ///
    /// [`Error::ValidatorSlashed`] when the head state reports one of the keys
    /// slashed and `--shut-down-when-slashed` is on, before anything is sent
    /// or fetched for the epoch.
    pub async fn refresh(&self, epoch: Epoch) -> Result<()> {
        let pubkeys = self.keys.pubkeys();
        if pubkeys.is_empty() {
            return Ok(());
        }
        let entries = self.beacon_node.pq_validators(&pubkeys).await?;
        let reported: Vec<ValidatorEntry> = entries
            .iter()
            .map(|entry| ValidatorEntry {
                index: entry.index,
                pubkey: entry.pubkey.to_request_key(),
                status: entry.status.clone(),
                slashed: entry.slashed,
                // Only the BLS withdrawal credentials warning reads it.
                withdrawal_prefix: None,
            })
            .collect();
        self.context.slashed().observe_pq(&reported)?;
        let mut validators = BTreeMap::new();
        for entry in entries {
            let Some(key) = self.keys.get(&entry.pubkey) else {
                continue;
            };
            if entry.vrf_root != key.vrf_root() {
                error!(
                    validator = entry.index,
                    pubkey = %encode_hex(&entry.pubkey.0),
                    registered = %encode_hex(&entry.vrf_root.0),
                    key = %encode_hex(&key.vrf_root().0),
                    "The registry's VRF root for this validator is not the root of its VRF key: \
                     every RANDAO reveal it makes would be refused, so it proposes nothing"
                );
            }
            validators.insert(entry.index, entry);
        }
        if validators.is_empty() {
            // Not marked refreshed, so the next slot asks again: the head
            // the node answers from may not hold the keys yet (at the
            // upgrade epoch, until a PQ block is imported).
            info!(
                loaded = pubkeys.len(),
                %epoch,
                "No leanXMSS key has a validator in the node's head state yet; asking again \
                 next slot"
            );
            self.report_refreshed(epoch, 0, false);
            return Ok(());
        }
        if validators.len() < pubkeys.len() {
            info!(
                resolved = validators.len(),
                loaded = pubkeys.len(),
                %epoch,
                "Some leanXMSS keys have no validator in the registry yet"
            );
        }
        let indices: Vec<ValidatorIndex> = validators
            .values()
            .filter(|entry| !entry.slashed)
            .map(|entry| entry.index)
            .collect();

        // Sent with the epoch's duties, so the node builds this client's
        // payloads for the address it is told. A failure costs at most a
        // payload paying elsewhere, which the check before signing reports.
        self.prepare(&validators).await;

        let mut proposers = BTreeMap::new();
        let mut attesters = BTreeMap::new();
        let mut ptc = BTreeMap::new();
        for target in [epoch, epoch + 1] {
            if !self.is_pq(target) {
                continue;
            }
            let fetched = self
                .fetch_epoch(epoch, target, &validators, &indices)
                .await
                .inspect_err(|err| {
                    if target != epoch {
                        warn!(
                            epoch = target,
                            %err,
                            "Lookahead PQ duties fetch failed; asked again at the next refresh"
                        );
                    }
                });
            match fetched {
                Ok(duties) => {
                    proposers.insert(target, (duties.dependent_root, duties.proposers));
                    attesters.insert(target, duties.attesters);
                    ptc.insert(target, duties.ptc);
                }
                Err(err) if target == epoch => return Err(err),
                Err(_) => {}
            }
        }

        self.attach(epoch, &indices, &attesters);

        if let Some(recorder) = &self.recorder {
            let now_slot = recorder.clock().slot_at(unix_ns(SystemTime::now()));
            for (target, (dependent_root, duties)) in &proposers {
                let first = compute_start_slot_at_epoch(*target);
                let held: Vec<(Slot, ValidatorIndex)> = duties
                    .iter()
                    .map(|duty| (duty.slot, duty.validator_index))
                    .collect();
                recorder.orbit_duties_committed(
                    first..first + preset::slots_per_epoch(),
                    &held,
                    dependent_root.0,
                    now_slot,
                );
            }
        }
        self.report_refreshed(
            epoch,
            validators.len(),
            attesters.contains_key(&(epoch + 1)),
        );
        let first_slot = compute_start_slot_at_epoch(epoch);
        let mut schedule = self.schedule();
        schedule.refreshed = Some(epoch);
        schedule.validators = validators;
        schedule.proposers = proposers;
        schedule.attesters = attesters;
        schedule.ptc = ptc;
        schedule
            .preferences
            .retain(|(slot, _), _| *slot >= first_slot);
        schedule
            .payload_votes
            .retain(|(_, slot)| *slot >= first_slot);
        crate::metrics::set_duties_held(schedule.attester_duties());
        Ok(())
    }

    /// One epoch's duties for this client's validators, taken only when the
    /// proposer, attester and payload committee answers name one dependent
    /// root: asked again, up to [`DUTY_FETCH_ATTEMPTS`] times, when they do
    /// not, and refused after that.
    ///
    /// The duties held for `epoch` are dropped as soon as an answer names a
    /// root other than theirs, or the answers disagree (see
    /// [`Self::invalidate`]; `current` is the epoch being refreshed), before
    /// anything else is asked. At an epoch's start the held duties are the
    /// last refresh's lookahead, which the slot serves when the refresh
    /// fails: a failure after such an answer leaves none of them to serve.
    async fn fetch_epoch(
        &self,
        current: Epoch,
        epoch: Epoch,
        validators: &BTreeMap<ValidatorIndex, PqValidatorEntry>,
        indices: &[ValidatorIndex],
    ) -> Result<EpochDuties> {
        let mut named = Vec::new();
        for attempt in 1..=DUTY_FETCH_ATTEMPTS {
            let (duties, roots) = self
                .fetch_epoch_once(current, epoch, validators, indices)
                .await?;
            if roots.iter().all(|root| *root == duties.dependent_root) {
                return Ok(duties);
            }
            self.invalidate(current, epoch);
            debug!(
                %epoch,
                attempt,
                roots = ?roots.iter().map(|root| encode_hex(&root.0)).collect::<Vec<_>>(),
                "The PQ duties' answers name different dependent roots; asking again"
            );
            named = roots;
        }
        Err(Error::InconsistentResponse(format!(
            "the proposer, attester and payload committee duties of epoch {epoch} name \
             different dependent roots ({}): they are of two branches of the chain",
            named
                .iter()
                .map(|root| encode_hex(&root.0))
                .collect::<Vec<_>>()
                .join(", ")
        )))
    }

    /// One fetch of an epoch's duties, with the dependent root each answer
    /// names: the proposer duties', then the attester and payload committee
    /// duties' when there are indices to ask about. Each answer is held
    /// against the held duties' root as it arrives ([`Self::drop_if_moved`]).
    async fn fetch_epoch_once(
        &self,
        current: Epoch,
        epoch: Epoch,
        validators: &BTreeMap<ValidatorIndex, PqValidatorEntry>,
        indices: &[ValidatorIndex],
    ) -> Result<(EpochDuties, Vec<Root>)> {
        // A validator is named by its 40-byte key in each answer; a duty
        // naming another key for one of this client's indices is not one it
        // was asked about, and nothing is signed for it.
        let ours = |index: ValidatorIndex, pubkey: &str| {
            validators.get(&index).is_some_and(|entry| {
                !entry.slashed && pubkey.eq_ignore_ascii_case(&encode_hex(&entry.pubkey.0))
            })
        };
        let proposer_duties = self
            .beacon_node
            .proposer_duties_v2(epoch)
            .await
            .inspect_err(|_| crate::metrics::inc_proposer_preferences_duty_fetch_failures())?;
        self.drop_if_moved(current, epoch, "proposer", proposer_duties.dependent_root);
        let mut roots = vec![proposer_duties.dependent_root];
        // The genesis slot is dropped, as the BLS forks' duties drop it: the
        // answer names a proposer for every slot of the epoch, slot 0
        // included, but slot 0 holds the genesis block and nobody proposes
        // there; a node refuses a block at it ("slot is not after the head
        // block"). A chain that starts at PQ meets it once.
        let proposers: Vec<ProposerDutyDto> = proposer_duties
            .duties
            .into_iter()
            .filter(|duty| duty.slot != GENESIS_SLOT)
            .filter(|duty| ours(duty.validator_index, &duty.pubkey))
            .collect();
        let (attesters, ptc) = if indices.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            let attester_duties = self.beacon_node.attester_duties(epoch, indices).await?;
            self.drop_if_moved(current, epoch, "attester", attester_duties.dependent_root);
            let ptc_duties = self.beacon_node.ptc_duties(epoch, indices).await?;
            self.drop_if_moved(current, epoch, "ptc", ptc_duties.dependent_root);
            roots.extend([attester_duties.dependent_root, ptc_duties.dependent_root]);
            (
                attester_duties
                    .duties
                    .into_iter()
                    .filter(|duty| ours(duty.validator_index, &duty.pubkey))
                    .collect(),
                ptc_duties
                    .duties
                    .into_iter()
                    .filter(|duty| ours(duty.validator_index, &duty.pubkey))
                    .collect(),
            )
        };
        debug!(
            %epoch,
            proposals = proposers.len(),
            attestations = attesters.len(),
            payload_votes = ptc.len(),
            "Fetched PQ duties"
        );
        let duties = EpochDuties {
            dependent_root: proposer_duties.dependent_root,
            proposers,
            attesters,
            ptc,
        };
        Ok((duties, roots))
    }

    /// Tell the node each validator's fee recipient, when it has one.
    async fn prepare(&self, validators: &BTreeMap<ValidatorIndex, PqValidatorEntry>) {
        let preparations: Vec<ProposerPreparationDto> = validators
            .values()
            .filter(|entry| !entry.slashed)
            .filter_map(|entry| {
                let fee_recipient = self
                    .settings
                    .fee_recipient(&entry.pubkey.to_request_key())?;
                Some(ProposerPreparationDto {
                    validator_index: entry.index,
                    fee_recipient: encode_hex(&fee_recipient.0),
                })
            })
            .collect();
        if preparations.is_empty() {
            return;
        }
        let _ = self
            .beacon_node
            .prepare_beacon_proposer(&preparations)
            .await
            .inspect_err(|err| {
                warn!(
                    %err,
                    "Failed to register the leanXMSS validators' fee recipients; a block may pay \
                     somewhere else"
                )
            });
    }

    /// Name every one of `indices` to the node as a validator it serves, for
    /// its custody count: a subscription per attester duty, and one for each
    /// validator that has none, over the epoch's last slot. None claims the
    /// aggregator role, so none asks the node for a subnet.
    ///
    /// Sent from a task of its own: a refresh runs in front of its slot's
    /// proposal, which must not wait for a node slow to take this.
    fn attach(
        &self,
        epoch: Epoch,
        indices: &[ValidatorIndex],
        attesters: &BTreeMap<Epoch, Vec<AttesterDutyDto>>,
    ) {
        let mut subscriptions: Vec<CommitteeSubscriptionDto> = attesters
            .values()
            .flatten()
            .map(|duty| CommitteeSubscriptionDto {
                validator_index: duty.validator_index,
                committee_index: duty.committee_index,
                committees_at_slot: duty.committees_at_slot,
                slot: duty.slot,
                is_aggregator: false,
            })
            .collect();
        let attesting: HashSet<ValidatorIndex> = subscriptions
            .iter()
            .map(|entry| entry.validator_index)
            .collect();
        let last_slot = compute_start_slot_at_epoch(epoch + 1) - 1;
        subscriptions.extend(
            indices
                .iter()
                .filter(|index| !attesting.contains(index))
                .map(|&validator_index| CommitteeSubscriptionDto {
                    validator_index,
                    committee_index: 0,
                    committees_at_slot: 1,
                    slot: last_slot,
                    is_aggregator: false,
                }),
        );
        if subscriptions.is_empty() {
            return;
        }
        let beacon_node = self.beacon_node.clone();
        tokio::spawn(async move {
            let _ = beacon_node
                .subscribe_committees(&subscriptions)
                .await
                .inspect_err(|err| {
                    warn!(
                        %err,
                        "Failed to name the leanXMSS validators to the beacon node; it may \
                         custody too few columns for their stake until the next refresh"
                    )
                });
        });
    }

    /// Fetch the held duties again when the node's dependent root for `epoch`
    /// or the next is not the one they were fetched under: a reorg replaced
    /// the block that fixes them, or the last fetch of that epoch's failed.
    /// Whether they were fetched again.
    ///
    /// Each epoch's root is asked of the v2 proposer duties and of the
    /// attester duties, which name the same root for a PQ epoch: either one
    /// moved is enough. A moved epoch's duties are dropped as the answer
    /// naming the new root arrives, before anything else is asked, so a
    /// request or fetch that fails or runs out of time after it leaves none
    /// of the replaced schedule to sign, and when it is this epoch the next
    /// slot fetches them before its duties. A root request that fails keeps
    /// what the answers before it left; the next slot asks again.
    ///
    /// # Errors
    ///
    /// [`Self::refresh`]'s.
    pub async fn follow_dependent_roots(&self, epoch: Epoch) -> Result<bool> {
        for target in [epoch, epoch + 1] {
            if !self.is_pq(target) {
                continue;
            }
            match self.held_duties_stand(epoch, target).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(err) => {
                    debug!(
                        epoch = target,
                        %err,
                        "PQ dependent root check failed; trying again next slot"
                    );
                    continue;
                }
            }
            self.invalidate(epoch, target);
            self.refresh(epoch).await?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Whether the duties held for `target` still stand: the node's v2
    /// proposer duties, then its attester duties when a validator of this
    /// client can be asked about, name the dependent root they were fetched
    /// under. `false` when none are held.
    ///
    /// Each answer is held against that root as it arrives, and one naming
    /// another drops `target`'s duties before anything else is asked (see
    /// [`Self::drop_if_moved`]): a request that fails after it, or a slot
    /// that ends while one is out, leaves nothing of the replaced schedule.
    async fn held_duties_stand(&self, epoch: Epoch, target: Epoch) -> Result<bool> {
        let indices: Vec<ValidatorIndex> = self
            .schedule()
            .validators
            .values()
            .filter(|entry| !entry.slashed)
            .map(|entry| entry.index)
            .collect();
        let proposer_duties = self.beacon_node.proposer_duties_v2(target).await?;
        if self.drop_if_moved(epoch, target, "proposer", proposer_duties.dependent_root) {
            return Ok(false);
        }
        if !indices.is_empty() {
            let attester_duties = self.beacon_node.attester_duties(target, &indices).await?;
            if self.drop_if_moved(epoch, target, "attester", attester_duties.dependent_root) {
                return Ok(false);
            }
        }
        Ok(self.schedule().proposers.contains_key(&target))
    }

    /// Drop `target`'s held duties when `answer`'s dependent root `named` is
    /// not the one they were fetched under (see [`Self::invalidate`]).
    /// Whether they were dropped: `false` when none are held.
    fn drop_if_moved(&self, epoch: Epoch, target: Epoch, answer: &str, named: Root) -> bool {
        let held = self
            .schedule()
            .proposers
            .get(&target)
            .map(|(root, _)| *root);
        let Some(held) = held.filter(|held| *held != named) else {
            return false;
        };
        info!(
            epoch = target,
            answer,
            held = %encode_hex(&held.0),
            named = %encode_hex(&named.0),
            "A reorg moved the PQ duties' dependent root; dropping them until they are fetched \
             again"
        );
        self.invalidate(epoch, target);
        true
    }

    /// Drop `target`'s duties, which an answer naming another dependent root
    /// replaced, ahead of fetching them again. For this `epoch`, the schedule
    /// is no longer the epoch's either, so the next slot refreshes it before
    /// serving its duties.
    ///
    /// The measured proposer duties of `target` are cancelled by the reorg
    /// here, as they are dropped: the fetch that would replace them may fail,
    /// and a duty it brings back is scheduled afresh.
    fn invalidate(&self, epoch: Epoch, target: Epoch) {
        let mut schedule = self.schedule();
        let dropped_proposers = schedule.proposers.remove(&target).is_some();
        schedule.attesters.remove(&target);
        schedule.ptc.remove(&target);
        if target == epoch {
            schedule.refreshed = None;
        }
        crate::metrics::set_duties_held(schedule.attester_duties());
        drop(schedule);
        if dropped_proposers && let Some(recorder) = &self.recorder {
            let first = compute_start_slot_at_epoch(target);
            recorder.orbit_duties_invalidated(first..first + preset::slots_per_epoch());
        }
    }

    /// The validator `index`'s key, unless the chain reports it slashed or
    /// doppelganger protection has not cleared it.
    fn signer(
        &self,
        index: ValidatorIndex,
        validators: &BTreeMap<ValidatorIndex, PqValidatorEntry>,
    ) -> Option<Arc<PqKey>> {
        let entry = validators.get(&index)?;
        if entry.slashed {
            return None;
        }
        let key = self.keys.get(&entry.pubkey)?;
        if !self.context.doppelganger_allows(&key.request_key()) {
            debug!(
                validator = index,
                "Doppelganger protection has not cleared this validator; it signs nothing yet"
            );
            return None;
        }
        Some(key)
    }

    /// Propose `slot`'s block if one of this client's validators is its
    /// proposer: the block's root, or `None` when there is nothing to
    /// propose.
    ///
    /// Then reveals the self-built payload: its envelope is signed and
    /// published after the block. A failure there is logged, not returned:
    /// the block is out, and with it the proposal.
    pub async fn propose(&self, slot: Slot) -> Result<Option<Root>> {
        let mut measured = MeasuredProposal::new(self.recorder.as_ref());
        let proposed = self.propose_measured(slot, &mut measured).await;
        measured.ended(slot, &proposed);
        proposed
    }

    /// [`Self::propose`], noting in `measured` how far it got.
    async fn propose_measured(
        &self,
        slot: Slot,
        measured: &mut MeasuredProposal<'_>,
    ) -> Result<Option<Root>> {
        let epoch = compute_epoch_at_slot(slot);
        let (duty, entry, key) = {
            let schedule = self.schedule();
            let Some((dependent_root, duty)) =
                schedule.proposers.get(&epoch).and_then(|(root, duties)| {
                    let duty = duties.iter().find(|duty| duty.slot == slot)?;
                    Some((*root, duty.clone()))
                })
            else {
                return Ok(None);
            };
            measured.began(slot, duty.validator_index, dependent_root);
            let Some(entry) = schedule.validators.get(&duty.validator_index).cloned() else {
                return Ok(None);
            };
            let Some(key) = self.signer(duty.validator_index, &schedule.validators) else {
                return Ok(None);
            };
            (duty, entry, key)
        };
        // Counted as failed however this ends before the block is accepted,
        // the slot's end included.
        let mut outcome = self.batch(performance::Duty::Proposal, slot, [duty.validator_index]);
        let unpublished = CountOnDrop::new(crate::metrics::inc_block_proposal_failures);
        if entry.vrf_root != key.vrf_root() {
            return Err(Error::ProposalRefused {
                slot,
                reason: format!(
                    "the registry's VRF root for validator {} is {}, its key's is {}: the reveal \
                     would not verify",
                    entry.index,
                    encode_hex(&entry.vrf_root.0),
                    encode_hex(&key.vrf_root().0)
                ),
            });
        }
        let request_key = key.request_key();
        measured.reached(ProposeStep::Signing);

        // Before paying for a block: production costs the node a payload
        // build. The check that counts is the recording one below.
        let clear = slashing_protection::blocking(&self.protection, move |protection| {
            Ok(protection.check_block(&request_key, slot))
        })
        .await;
        let what = "check this PQ block with slashing protection";
        refuse_unless_safe(slot, duty.validator_index, what, clear)?;

        // The graffiti reads `--graffiti-file` afresh, beside the reveal, so
        // a slow file delays the request only by what it takes beyond it.
        let reveal_key = key.clone();
        let (reveal, graffiti) = tokio::join!(
            tokio::task::spawn_blocking(move || reveal_key.vrf_proof(slot)),
            self.settings.next_graffiti(&request_key),
        );
        let reveal = reveal.map_err(|err| task_stopped(&request_key, err))??;
        measured.reached(ProposeStep::Construction);
        let measured_duty = measured.duty();
        let produced = self
            .produce(PqBlockRequest {
                slot,
                proposer_index: duty.validator_index,
                randao_reveal: Box::new(reveal),
                graffiti,
                builder_boost_factor: if self.bids.self_build_only {
                    0
                } else {
                    self.bids.boost_factor
                },
                self_build_only: self.bids.self_build_only,
                duty: measured_duty.clone(),
            })
            .await?;
        measured.built_by(produced.attempt.clone());
        self.check_fee_recipient(&produced, &request_key, slot, duty.validator_index);

        let block_root = produced.block.hash_tree_root();
        measured.reached(ProposeStep::Signing);
        let signing_root = self.context.block_signing_root(block_root, slot);
        // The slot is recorded in the transaction that moves the key's next
        // leaf past the leaf the block is signed at. A block that could not be
        // recorded with its leaf is refused as one slashing protection
        // judged unsafe is; one whose signature fails after is not.
        let reserved = self
            .reserve_all(vec![key.clone()], PqSigning::Block(slot))
            .await
            .pop()
            .expect("one leaf asked for");
        let leaf = match reserved {
            Ok(leaf) => leaf,
            Err(Error::SlashingRefused(refusal)) => {
                return Err(block_refused(slot, duty.validator_index, refusal));
            }
            Err(err) => {
                let what = "record this PQ block and its leaf";
                return Err(block_unrecorded(slot, duty.validator_index, what, err));
            }
        };
        let signature = {
            let _timing = crate::metrics::time_signing();
            tokio::task::spawn_blocking(move || leaf.sign(signing_root))
                .await
                .map_err(|err| task_stopped(&request_key, err))
                .flatten()
                .inspect_err(|_| crate::metrics::inc_signing_failures())?
        };
        measured.signed(block_root);
        let body = produced.signed_block_ssz(signature);
        measured.submitting();
        let answer = match &measured_duty {
            Some(served) => {
                self.beacon_node
                    .publish_pq_block_measured(&body, served)
                    .await
            }
            None => self
                .beacon_node
                .publish_block(ForkName::Pq, &body)
                .await
                .map(|published| (published, None)),
        };
        // Before the payload is revealed, which the slot may end in the middle
        // of: the block's duty is over either way.
        measured.submitted(block_root, &answer);
        let (published, _) = answer?;
        unpublished.disarm();
        outcome.submitted(&[duty.validator_index], 1);
        crate::metrics::inc_blocks_proposed();
        if let Some(delay) = self.since_start_of(slot) {
            crate::metrics::observe_block_publication_delay(delay.as_secs_f64());
        }
        self.check_later(slot, duty.validator_index, block_root);
        info!(
            %slot,
            validator = duty.validator_index,
            block_root = %encode_hex(&block_root.0),
            "Published a PQ block"
        );
        if published == Published::BroadcastNotImported {
            warn!(
                %slot,
                validator = duty.validator_index,
                "The PQ block was broadcast but the beacon node could not import it; check that \
                 node's execution layer"
            );
            crate::metrics::inc_blocks_broadcast_not_imported();
        }

        let self_built = produced.is_self_built();
        let unrevealed = CountOnDrop::new(crate::metrics::inc_envelope_failures);
        let revealed = self
            .reveal(slot, block_root, produced, &key)
            .await
            .inspect_err(|err| {
                error!(
                    %slot,
                    validator = duty.validator_index,
                    %err,
                    "Failed to reveal the payload of this client's PQ block"
                )
            });
        if revealed.is_ok() {
            unrevealed.disarm();
            if self_built {
                crate::metrics::inc_envelopes_published();
            }
        }
        Ok(Some(block_root))
    }

    /// Check the block published at `slot` against the canonical chain
    /// [`CHECK_DELAY_SLOTS`] later, from a task of its own.
    fn check_later(&self, slot: Slot, validator: ValidatorIndex, block_root: Root) {
        let (Some(performance), Some(clock)) = (&self.performance, &self.clock) else {
            return;
        };
        tokio::spawn(check_proposal_at(
            self.beacon_node.clone(),
            performance.clone(),
            slot,
            validator,
            block_root,
            clock.start_of(slot + CHECK_DELAY_SLOTS),
        ));
    }

    /// A block for `request` that the bid policy allows, or why there is
    /// none. Nothing is recorded or signed yet, so a refusal costs the
    /// proposal and nothing else.
    ///
    /// `produceBlockV3` has no bid floor, so a block built on a bid below
    /// `--builder-min-bid` is turned down here and asked for once more with a
    /// boost factor of 0, which a node answers from its own payload unless it
    /// has none.
    async fn produce(&self, mut request: PqBlockRequest) -> Result<PqProducedBlock> {
        loop {
            let produced = self.beacon_node.produce_pq_block(&request).await?;
            // The implementation's contract, checked again: this is the last
            // point before the slot is recorded and a leaf spent, and the
            // trait is public.
            validate_produced_pq_block(&request, &produced)?;
            let bid = produced.bid();
            let offered = bid.value.saturating_add(bid.execution_payment);
            if produced.is_self_built() || offered >= self.bids.min_bid {
                return Ok(produced);
            }
            if request.builder_boost_factor == 0 {
                return Err(Error::ProposalRefused {
                    slot: request.slot,
                    reason: format!(
                        "the node only offers a block on builder {}'s bid of {offered} gwei, \
                         below --builder-min-bid {}",
                        bid.builder_index, self.bids.min_bid
                    ),
                });
            }
            warn!(
                slot = request.slot,
                builder_index = bid.builder_index,
                bid_gwei = offered,
                min_bid_gwei = self.bids.min_bid,
                "The PQ block is built on a bid below --builder-min-bid; asking for the node's \
                 own payload instead"
            );
            request.builder_boost_factor = 0;
        }
    }

    /// Sign and publish the envelope of a self-built block: the proposer
    /// signs it, under the builder domain, at a new leaf. A block built on a
    /// builder's bid has nothing to reveal here; the builder reveals it.
    async fn reveal(
        &self,
        slot: Slot,
        block_root: Root,
        produced: PqProducedBlock,
        key: &Arc<PqKey>,
    ) -> Result<()> {
        if !produced.is_self_built() {
            return Ok(());
        }
        let producer = produced.producer;
        let (envelope, payload) = match produced.payload {
            Some(payload) => (payload.envelope.clone(), Some(payload)),
            None => match self
                .beacon_node
                .execution_payload_envelope(slot, block_root)
                .await?
            {
                ExecutionPayloadEnvelope::Pq(envelope) => (envelope, None),
                other => {
                    return Err(Error::InconsistentResponse(format!(
                        "asked for the envelope of PQ block {}, node answered with a {} one",
                        encode_hex(&block_root.0),
                        other.fork().as_str()
                    )));
                }
            },
        };
        if envelope.beacon_block_root != block_root
            || envelope.builder_index != BUILDER_INDEX_SELF_BUILD
        {
            return Err(Error::InconsistentResponse(format!(
                "the envelope for slot {slot} is not the self-built payload of block {}",
                encode_hex(&block_root.0)
            )));
        }
        let domain = self
            .context
            .domain(DOMAIN_BEACON_BUILDER, compute_epoch_at_slot(slot));
        let signing_root = compute_signing_root(envelope.hash_tree_root(), domain);
        let signature = self.sign(key, signing_root, PqSigning::Unslashable).await?;
        let (body, included) = match payload {
            Some(payload) => (payload.into_signed_contents_ssz(signature), true),
            None => (
                pq::SignedExecutionPayloadEnvelope {
                    message: envelope,
                    signature,
                }
                .to_ssz(),
                false,
            ),
        };
        let body = EnvelopeBody {
            fork: ForkName::Pq,
            ssz: &body,
        };
        self.beacon_node
            .publish_execution_payload_envelope_produced_by(producer, body, included)
            .await?;
        info!(%slot, block_root = %encode_hex(&block_root.0), "Published a PQ payload envelope");
        Ok(())
    }

    /// Say so when the block's bid pays an address other than the one this
    /// validator asked for, unless it is the address this validator's own
    /// preference for the slot announced, under the schedule's dependent root:
    /// a preference another proposer signed for the slot before a reorg says
    /// nothing of this block. Signed anyway, as a BLS block is: refusing would
    /// lose the consensus reward too, and cost the network the slot. Whether
    /// it said so.
    fn check_fee_recipient(
        &self,
        produced: &PqProducedBlock,
        request_key: &BlsPubkey,
        slot: Slot,
        validator_index: ValidatorIndex,
    ) -> bool {
        let Some(expected) = self.settings.fee_recipient(request_key) else {
            return false;
        };
        let actual = produced.bid().fee_recipient;
        let announced = {
            let schedule = self.schedule();
            schedule
                .proposers
                .get(&compute_epoch_at_slot(slot))
                .and_then(|(dependent_root, _)| schedule.preferences.get(&(slot, *dependent_root)))
                .is_some_and(|held| {
                    matches!(held, Preference::Signed { signed, .. }
                        if signed.message.validator_index == validator_index
                            && signed.message.fee_recipient == actual)
                })
        };
        if actual == expected || announced {
            return false;
        }
        error!(
            %slot,
            expected = %encode_hex(&expected.0),
            actual = %encode_hex(&actual.0),
            "PQ block pays its execution-layer rewards to an address this client did not ask \
             for; signing it anyway. Check this beacon node's proposer preparation"
        );
        crate::metrics::inc_fee_recipient_mismatches();
        true
    }

    /// This client's validators the attester duties put at `slot`, with
    /// their keys.
    fn attesters_at(&self, slot: Slot) -> Vec<Assigned<AttesterDutyDto>> {
        let epoch = compute_epoch_at_slot(slot);
        let schedule = self.schedule();
        schedule
            .attesters
            .get(&epoch)
            .into_iter()
            .flatten()
            .filter(|duty| duty.slot == slot)
            .filter_map(|duty| {
                let key = self.signer(duty.validator_index, &schedule.validators)?;
                Some(Assigned {
                    validator: duty.validator_index,
                    duty: duty.clone(),
                    key,
                })
            })
            .collect()
    }

    /// Attest at `slot` as soon as a node reports the slot's block as its
    /// head and its attestation data names that block, or once `wait` has
    /// passed, whichever comes first: phase0 `validator.md`'s conditions (a)
    /// and (b), which [`DutyTriggers::attest`] keeps for the BLS keys.
    /// Attesting only at the deadline sent every one of this client's votes
    /// after every other client's, at the edge of what the aggregators and
    /// the next proposer had taken in, and a vote that missed the next block
    /// lost its head credit.
    ///
    /// At most one attempt signs: an early one only on data about the
    /// reported block, and the deadline attempt only when none did. Nothing
    /// is asked early at a slot none of this client's validators attests at.
    pub async fn attest_when_due(&self, slot: Slot, wait: Duration) -> Result<usize> {
        let deadline = tokio::time::Instant::now() + wait;
        if !self.attesters_at(slot).is_empty() {
            let mut reports = self.triggers.head_reports(slot, deadline);
            let mut fired = Fired::Deadline;
            while let Some(block) = reports.next().await {
                // Bounded by the deadline, so a request still out then never
                // delays the deadline attempt.
                let early = self.beacon_node.attestation_data(slot, ForkName::Pq);
                let Ok(fetched) = tokio::time::timeout_at(deadline, early).await else {
                    fired = Fired::Mismatch;
                    continue;
                };
                match fetched {
                    Ok(data) if data.beacon_block_root == block => {
                        debug!(%slot, block = %ShortRoot(&block.0), "PQ slot's block is the head; attesting now");
                        crate::metrics::inc_duty_trigger(Duty::Attestation, Fired::Event);
                        return self.attest_with(slot, data).await;
                    }
                    Ok(data) => debug!(
                        %slot,
                        event_block = %ShortRoot(&block.0),
                        data_block = %ShortRoot(&data.beacon_block_root.0),
                        "PQ attestation data names another block than the head event; waiting for the next report or the deadline"
                    ),
                    Err(err) => debug!(
                        %slot,
                        %err,
                        "No PQ attestation data on the head event; waiting for the next report or the deadline"
                    ),
                }
                fired = Fired::Mismatch;
            }
            crate::metrics::inc_duty_trigger(Duty::Attestation, fired);
        }
        tokio::time::sleep_until(deadline).await;
        self.attest(slot).await
    }

    /// Attest at `slot` for every one of this client's validators the
    /// attester duties put there: one `SingleAttestation` each, over the
    /// node's attestation data. How many the node took.
    pub async fn attest(&self, slot: Slot) -> Result<usize> {
        let assigned = self.attesters_at(slot);
        if assigned.is_empty() {
            return Ok(0);
        }
        // From before the data is fetched, so a fetch that fails, or one the
        // slot's end drops, counts every validator's vote as failed.
        let outcomes = self.batch(performance::Duty::Attestation, slot, indices(&assigned));
        let data = self
            .beacon_node
            .attestation_data(slot, ForkName::Pq)
            .await?;
        self.attest_counted(slot, data, outcomes).await
    }

    /// [`Self::attest`] over `data`, already fetched.
    async fn attest_with(&self, slot: Slot, data: AttestationData) -> Result<usize> {
        let outcomes = self.batch(performance::Duty::Attestation, slot, []);
        self.attest_counted(slot, data, outcomes).await
    }

    /// [`Self::attest_with`], counting into `outcomes`.
    async fn attest_counted(
        &self,
        slot: Slot,
        data: AttestationData,
        mut outcomes: Batch,
    ) -> Result<usize> {
        // Read again: a reorg can have replaced the schedule meanwhile.
        let assigned = self.attesters_at(slot);
        outcomes.replace(indices(&assigned));
        if assigned.is_empty() {
            return Ok(0);
        }
        let signing_root = self.context.attestation_signing_root(&data);

        // Each recorded durably, in the one write that moves the keys'
        // watermarks past their leaves, before any of them is signed.
        let signing = PqSigning::Attestation(data);
        let signed = self.sign_each(&assigned, signing_root, signing).await;
        let mut attestations = Vec::with_capacity(signed.len());
        for (one, signature) in assigned.iter().zip(signed) {
            match signature {
                Ok(signature) => attestations.push(pq::SingleAttestation {
                    committee_index: one.duty.committee_index,
                    attester_index: one.duty.validator_index,
                    data,
                    signature,
                }),
                Err(Error::SlashingRefused(refusal)) => warn!(
                    %slot,
                    validator = one.duty.validator_index,
                    %refusal,
                    "Refusing to attest: slashing protection judged this attestation unsafe"
                ),
                Err(err) => error!(
                    %slot,
                    validator = one.duty.validator_index,
                    %err,
                    "Failed to sign a PQ attestation"
                ),
            }
        }
        if attestations.is_empty() {
            return Ok(0);
        }
        let taken = self
            .beacon_node
            .submit_pq_attestations(&attestations)
            .await?;
        let sent: Vec<_> = attestations.iter().map(|one| one.attester_index).collect();
        outcomes.submitted(&sent, taken);
        crate::metrics::inc_attestations_published(taken as u64);
        if taken > 0
            && let Some(delay) = self.since_start_of(slot)
        {
            crate::metrics::observe_publication_delay(delay.as_secs_f64());
        }
        debug!(%slot, signed = attestations.len(), taken, "Submitted PQ attestations");
        Ok(taken)
    }

    /// This client's validators on `slot`'s payload timeliness committee that
    /// have not voted at the slot yet, with their keys.
    fn payload_voters_at(&self, slot: Slot) -> Vec<Assigned<PtcDutyDto>> {
        let epoch = compute_epoch_at_slot(slot);
        let schedule = self.schedule();
        schedule
            .ptc
            .get(&epoch)
            .into_iter()
            .flatten()
            .filter(|duty| duty.slot == slot)
            .filter(|duty| {
                !schedule
                    .payload_votes
                    .contains(&(duty.validator_index, slot))
            })
            .filter_map(|duty| {
                let key = self.signer(duty.validator_index, &schedule.validators)?;
                Some(Assigned {
                    validator: duty.validator_index,
                    duty: duty.clone(),
                    key,
                })
            })
            .collect()
    }

    /// Vote on `slot`'s payload as soon as a node reports it available and
    /// its payload attestation data names the reported block with the
    /// payload and its blob data present, or once `wait` has passed,
    /// whichever comes first: the rule [`DutyTriggers::attest_payload`] keeps
    /// for the BLS keys. The block alone never starts it.
    ///
    /// Voting only at the deadline sent every one of this client's payload
    /// votes at three quarters of the slot, after every other client's, and
    /// left them the least time to reach the next proposer.
    ///
    /// At most one attempt signs (each validator's vote is marked taken
    /// before signing). Nothing is asked early at a slot none of this
    /// client's validators votes at.
    pub async fn payload_attest_when_due(&self, slot: Slot, wait: Duration) -> Result<usize> {
        let deadline = tokio::time::Instant::now() + wait;
        if !self.payload_voters_at(slot).is_empty() {
            let mut reports = self.triggers.payload_reports(slot, deadline);
            let mut fired = Fired::Deadline;
            while let Some(block) = reports.next().await {
                // Bounded by the deadline, so a request still out then never
                // delays the deadline attempt.
                let early = self.beacon_node.payload_attestation_data(slot);
                let Ok(fetched) = tokio::time::timeout_at(deadline, early).await else {
                    fired = Fired::Mismatch;
                    continue;
                };
                match fetched {
                    Ok(Some(data))
                        if data.beacon_block_root == block
                            && data.payload_present
                            && data.blob_data_available =>
                    {
                        debug!(%slot, block = %ShortRoot(&block.0), "PQ slot's payload is available; voting now");
                        crate::metrics::inc_duty_trigger(Duty::PayloadAttestation, Fired::Event);
                        return self.payload_attest_with(slot, data).await;
                    }
                    Ok(Some(data)) => debug!(
                        %slot,
                        event_block = %ShortRoot(&block.0),
                        data_block = %ShortRoot(&data.beacon_block_root.0),
                        payload_present = data.payload_present,
                        blob_data_available = data.blob_data_available,
                        "PQ payload attestation data does not bear out the payload event; waiting for the next report or the deadline"
                    ),
                    Ok(None) => debug!(
                        %slot,
                        "No block known for the PQ payload event's slot; waiting for the next report or the deadline"
                    ),
                    Err(err) => debug!(
                        %slot,
                        %err,
                        "No PQ payload attestation data on the payload event; waiting for the next report or the deadline"
                    ),
                }
                fired = Fired::Mismatch;
            }
            crate::metrics::inc_duty_trigger(Duty::PayloadAttestation, fired);
        }
        tokio::time::sleep_until(deadline).await;
        self.payload_attest(slot).await
    }

    /// Vote on `slot`'s payload for every one of this client's validators on
    /// the slot's payload timeliness committee. How many the node took;
    /// nothing when the node knows no block for the slot, or when every node
    /// is syncing or on an optimistic head, neither of which is a failure.
    pub async fn payload_attest(&self, slot: Slot) -> Result<usize> {
        let assigned = self.payload_voters_at(slot);
        if assigned.is_empty() {
            return Ok(0);
        }
        // From before the data is fetched, as for the attestations.
        let duty = performance::Duty::PayloadAttestation;
        let mut outcomes = self.batch(duty, slot, indices(&assigned));
        let data = match self.beacon_node.payload_attestation_data(slot).await {
            Ok(Some(data)) => data,
            Ok(None) => {
                outcomes.skip_all();
                debug!(%slot, "No block known for the slot; no payload vote");
                return Ok(0);
            }
            Err(Error::BeaconNodeSyncing) => {
                outcomes.skip_all();
                warn!(%slot, "Every beacon node is syncing or on an optimistic head; no PQ payload vote");
                return Ok(0);
            }
            Err(err) => return Err(err),
        };
        self.payload_attest_counted(slot, data, outcomes).await
    }

    /// [`Self::payload_attest`] over `data`, already fetched.
    async fn payload_attest_with(
        &self,
        slot: Slot,
        data: gloas::PayloadAttestationData,
    ) -> Result<usize> {
        let outcomes = self.batch(performance::Duty::PayloadAttestation, slot, []);
        self.payload_attest_counted(slot, data, outcomes).await
    }

    /// [`Self::payload_attest_with`], counting into `outcomes`.
    async fn payload_attest_counted(
        &self,
        slot: Slot,
        data: gloas::PayloadAttestationData,
        mut outcomes: Batch,
    ) -> Result<usize> {
        let assigned = self.payload_voters_at(slot);
        // Marked before signing: a second call for the slot finds them taken,
        // whatever becomes of these signatures.
        let fresh: Vec<Assigned<PtcDutyDto>> = {
            let mut schedule = self.schedule();
            assigned
                .into_iter()
                .filter(|one| {
                    schedule
                        .payload_votes
                        .insert((one.duty.validator_index, slot))
                })
                .collect()
        };
        outcomes.replace(indices(&fresh));
        if fresh.is_empty() {
            return Ok(0);
        }
        self.sign_payload_votes(slot, data, fresh, outcomes).await
    }

    async fn sign_payload_votes(
        &self,
        slot: Slot,
        data: gloas::PayloadAttestationData,
        assigned: Vec<Assigned<PtcDutyDto>>,
        mut outcomes: Batch,
    ) -> Result<usize> {
        let signing_root = self.context.payload_attestation_signing_root(&data);
        let signed = self
            .sign_each(&assigned, signing_root, PqSigning::Unslashable)
            .await;
        let mut messages = Vec::with_capacity(signed.len());
        for (one, signature) in assigned.iter().zip(signed) {
            match signature {
                Ok(signature) => messages.push(pq::PayloadAttestationMessage {
                    validator_index: one.duty.validator_index,
                    data,
                    signature,
                }),
                Err(err) => error!(
                    %slot,
                    validator = one.duty.validator_index,
                    %err,
                    "Failed to sign a PQ payload vote"
                ),
            }
        }
        if messages.is_empty() {
            return Ok(0);
        }
        let taken = self
            .beacon_node
            .submit_pq_payload_attestations(&messages)
            .await?;
        let sent: Vec<_> = messages.iter().map(|one| one.validator_index).collect();
        outcomes.submitted(&sent, taken);
        crate::metrics::inc_payload_attestations_published(taken as u64);
        debug!(%slot, signed = messages.len(), taken, "Submitted PQ payload votes");
        Ok(taken)
    }

    /// Sign the proposer preferences of this client's proposals after
    /// `current_slot`, in its epoch and the next, and send every one no node
    /// has taken yet. Each is signed once per dependent root, at one leaf: it
    /// is claimed before it takes the leaf, so a call still signing it keeps
    /// every other from doing so too. One that was not delivered everywhere is
    /// sent again as it is, for as long as the schedule still depends on its
    /// root, and by one call at a time: a call claims the ones it sends, and
    /// gives back those it did not deliver everywhere.
    ///
    /// None for the upgrade epoch: its proposers are drawn again by the
    /// upgrade, so they are known only as it starts (`pq/validator.md`).
    pub async fn send_preferences(&self, current_slot: Slot) -> Result<usize> {
        let (claimed, unsigned) = self.claim_preferences(current_slot);
        let signed = self
            .sign_all(
                unsigned
                    .iter()
                    .map(|(key, _, signing_root)| (key.clone(), *signing_root))
                    .collect(),
                PqSigning::Unslashable,
            )
            .await;
        for ((_, message, _), signature) in unsigned.into_iter().zip(signed) {
            match signature {
                Ok(signature) => {
                    let key = (message.proposal_slot, message.dependent_root);
                    let signed = Box::new(pq::SignedProposerPreferences { message, signature });
                    let held = Preference::Signed {
                        signed,
                        sent: Sent::Owed,
                        taken: false,
                    };
                    self.schedule().preferences.insert(key, held);
                }
                Err(err) => error!(
                    slot = message.proposal_slot,
                    validator = message.validator_index,
                    %err,
                    "Failed to sign a PQ proposer preference"
                ),
            }
        }
        drop(claimed);

        let (sending, owed) = self.claim_owed_preferences(current_slot);
        if owed.is_empty() {
            return Ok(0);
        }
        let delivery = self.beacon_node.submit_pq_proposer_preferences(&owed).await;
        // Some node refused or did not answer: one count per preference sent.
        if !matches!(delivery, Ok(Delivery::Everywhere)) {
            for _ in &owed {
                crate::metrics::inc_proposer_preferences_failures();
            }
        }
        let delivery = delivery?;
        let mut first_taken = 0;
        {
            let mut schedule = self.schedule();
            for key in &sending.keys {
                if let Some(Preference::Signed { sent, taken, .. }) =
                    schedule.preferences.get_mut(key)
                {
                    first_taken += usize::from(!std::mem::replace(taken, true));
                    if delivery == Delivery::Everywhere {
                        *sent = Sent::Delivered;
                    }
                }
            }
        }
        crate::metrics::inc_proposer_preferences_published(first_taken);
        // What was not delivered everywhere is owed again.
        drop(sending);
        Ok(owed.len())
    }

    /// Claim, for sending, every signed preference after `current_slot` that
    /// some node may not hold, whose proposal still depends on its root and
    /// that no other call is sending, with what is sent. Looked up and
    /// claimed under one hold of the schedule, so two calls never send the
    /// same one side by side.
    fn claim_owed_preferences(
        &self,
        current_slot: Slot,
    ) -> (SendingPreferences<'_>, Vec<pq::SignedProposerPreferences>) {
        let mut schedule = self.schedule();
        schedule
            .preferences
            .retain(|(slot, _), _| *slot > current_slot);
        let owed: Vec<(PreferenceKey, pq::SignedProposerPreferences)> = schedule
            .preferences
            .iter()
            .filter(|((slot, root), _)| schedule.proposals_depend_on(*slot, *root))
            .filter_map(|(key, held)| match held {
                Preference::Signed {
                    signed,
                    sent: Sent::Owed,
                    ..
                } => Some((*key, (**signed).clone())),
                Preference::Signed { .. } | Preference::Signing => None,
            })
            .collect();
        for (key, _) in &owed {
            if let Some(Preference::Signed { sent, .. }) = schedule.preferences.get_mut(key) {
                *sent = Sent::Sending;
            }
        }
        drop(schedule);
        let (keys, owed) = owed.into_iter().unzip();
        let sending = SendingPreferences {
            schedule: &self.schedule,
            keys,
        };
        (sending, owed)
    }

    /// Claim every preference owed after `current_slot` that no call has
    /// claimed or signed, with what each signs. Looked up and claimed under
    /// one hold of the schedule, so two calls never claim the same one.
    fn claim_preferences(
        &self,
        current_slot: Slot,
    ) -> (
        ClaimedPreferences<'_>,
        Vec<(Arc<PqKey>, gloas::ProposerPreferences, Root)>,
    ) {
        let epoch = compute_epoch_at_slot(current_slot);
        let config = self.context.config();
        let mut unsigned = Vec::new();
        let mut schedule = self.schedule();
        for target in [epoch, epoch + 1] {
            if !self.is_pq(target) || target == config.fork_epoch(ForkName::Pq) {
                continue;
            }
            let Some((dependent_root, duties)) = schedule.proposers.get(&target) else {
                continue;
            };
            for duty in duties.iter().filter(|duty| duty.slot > current_slot) {
                if schedule
                    .preferences
                    .contains_key(&(duty.slot, *dependent_root))
                {
                    continue;
                }
                let Some(key) = self.signer(duty.validator_index, &schedule.validators) else {
                    continue;
                };
                let request_key = key.request_key();
                let Some(fee_recipient) = self.settings.fee_recipient(&request_key) else {
                    debug!(
                        slot = duty.slot,
                        validator = duty.validator_index,
                        "No fee recipient for this validator; no proposer preference to announce"
                    );
                    continue;
                };
                let message = gloas::ProposerPreferences {
                    dependent_root: *dependent_root,
                    proposal_slot: duty.slot,
                    validator_index: duty.validator_index,
                    fee_recipient,
                    target_gas_limit: self.settings.gas_limit(&request_key, target),
                };
                let domain = self.context.domain(DOMAIN_PROPOSER_PREFERENCES, target);
                let signing_root = compute_signing_root(message.hash_tree_root(), domain);
                unsigned.push((key, message, signing_root));
            }
        }
        let keys: Vec<PreferenceKey> = unsigned
            .iter()
            .map(|(_, message, _)| (message.proposal_slot, message.dependent_root))
            .collect();
        for key in &keys {
            schedule.preferences.insert(*key, Preference::Signing);
        }
        drop(schedule);
        let claimed = ClaimedPreferences {
            schedule: &self.schedule,
            keys,
        };
        (claimed, unsigned)
    }

    /// `key`'s signature over `signing_root`, at a new leaf, recorded as
    /// `signing` says.
    async fn sign(
        &self,
        key: &Arc<PqKey>,
        signing_root: Root,
        signing: PqSigning,
    ) -> Result<XmssSignature> {
        self.sign_all(vec![(key.clone(), signing_root)], signing)
            .await
            .pop()
            .expect("one signature asked for")
    }

    /// Every assigned key's signature over one root, in order.
    async fn sign_each<D>(
        &self,
        assigned: &[Assigned<D>],
        signing_root: Root,
        signing: PqSigning,
    ) -> Vec<Result<XmssSignature>> {
        let requests = assigned
            .iter()
            .map(|one| (one.key.clone(), signing_root))
            .collect();
        self.sign_all(requests, signing).await
    }

    /// A new leaf of each of `keys`, in order, every one of them recorded as
    /// `signing` says, reserved together in one write of the
    /// slashing-protection record, which also records each block or
    /// attestation. A key slashing protection refuses is
    /// [`Error::SlashingRefused`], and takes no leaf.
    ///
    /// Off the async executor, since the records' writes block. It runs to
    /// its end even if the caller is dropped, and a leaf reserved then is
    /// spent, never answered twice.
    async fn reserve_all(
        &self,
        keys: Vec<Arc<PqKey>>,
        signing: PqSigning,
    ) -> Vec<Result<ReservedLeaf>> {
        if keys.is_empty() {
            return Vec::new();
        }
        let request_keys: Vec<BlsPubkey> = keys.iter().map(|key| key.request_key()).collect();
        let reserved = slashing_protection::blocking(&self.protection, move |protection| {
            Ok(reserve_leaves(protection, &keys, signing))
        })
        .await;
        match reserved {
            Ok(leaves) => leaves,
            Err(err) => {
                let reason = err.to_string();
                request_keys
                    .into_iter()
                    .map(|pubkey| {
                        Err(Error::Signing {
                            pubkey,
                            reason: format!("no leaf was reserved: {reason}"),
                        })
                    })
                    .collect()
            }
        }
    }

    /// Each key's signature over the root beside it, in order, each at a new
    /// leaf ([`Self::reserve_all`]), signed at side by side.
    ///
    /// Off the async executor: the leaves' hashing blocks. Each signature
    /// runs to its end even if the caller is dropped.
    ///
    /// Counts what fails: an attestation no leaf was reserved for as refused,
    /// since its record judged it unsafe or could not take it, and any other
    /// as a failed signature.
    async fn sign_all(
        &self,
        requests: Vec<(Arc<PqKey>, Root)>,
        signing: PqSigning,
    ) -> Vec<Result<XmssSignature>> {
        if requests.is_empty() {
            return Vec::new();
        }
        let keys: Vec<Arc<PqKey>> = requests.iter().map(|(key, _)| key.clone()).collect();
        let count_unreserved = match &signing {
            PqSigning::Attestation(_) => crate::metrics::inc_attestations_refused,
            PqSigning::Block(_) | PqSigning::Unslashable => crate::metrics::inc_signing_failures,
        };
        let leaves = self.reserve_all(keys, signing).await;
        let _timing = crate::metrics::time_signing();
        let signatures = requests
            .into_iter()
            .zip(leaves)
            .map(|((key, root), leaf)| async move {
                let leaf = leaf.inspect_err(|_| count_unreserved())?;
                tokio::task::spawn_blocking(move || leaf.sign(root))
                    .await
                    .map_err(|err| task_stopped(&key.request_key(), err))
                    .flatten()
                    .inspect_err(|_| crate::metrics::inc_signing_failures())
            });
        futures_util::future::join_all(signatures).await
    }

    /// Serve every PQ slot on `clock` until `shutdown` is cancelled, which is
    /// taken between slots only, so a slot that has started runs to its end.
    /// Slots before the PQ fork are left to the BLS duties, and a slot
    /// `signs` withholds (every node that answered the slot's sync probe was
    /// syncing or optimistic) signs nothing.
    ///
    /// # Errors
    ///
    /// [`Error::ValidatorSlashed`], which stops the client, when a refresh
    /// finds a slashed key and `--shut-down-when-slashed` is on. The slot's
    /// other duties are dropped where they stand.
    pub async fn run(
        self: Arc<Self>,
        clock: SlotClock,
        shutdown: CancellationToken,
        signs: impl Fn(Slot) -> bool,
    ) -> Result<()> {
        let mut served: Option<Slot> = None;
        loop {
            let (slot, delay) = clock.next_slot_to_serve(served, SystemTime::now());
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(()),
                () = tokio::time::sleep(delay) => {}
            }
            served = Some(slot);
            if !self.is_pq(compute_epoch_at_slot(slot)) {
                continue;
            }
            // A duty of a slot this loop went past without serving it has
            // no outcome to report.
            if let Some(recorder) = &self.recorder {
                recorder.orbit_duties_expired_before(slot);
            }
            if !signs(slot) {
                warn!(
                    %slot,
                    "Not serving this PQ slot: every beacon node that answered is syncing or \
                     optimistic"
                );
                if let Some(recorder) = &self.recorder {
                    recorder.orbit_duties_ended_at(slot, DutyEnd::Cancelled);
                }
                continue;
            }
            let slot_end = clock.end_of(slot);
            let until_end = slot_end
                .duration_since(SystemTime::now())
                .unwrap_or_default();
            match tokio::time::timeout(until_end, self.serve_slot(&clock, slot)).await {
                Ok(served) => {
                    served?;
                    self.compact_record(&shutdown).await;
                }
                Err(_) => {
                    warn!(%slot, "The slot ended before its PQ duties were done");
                    // The slot's end is the cutoff its proposal is dropped at.
                    if let Some(recorder) = &self.recorder {
                        recorder.orbit_duties_missed(slot, unix_ns(slot_end));
                    }
                }
            }
        }
    }

    /// Fold the slashing-protection record's logs into its rows, once enough
    /// writes have built up ([`SlashingProtection::compact_if_due`]): every
    /// few slots, since a PQ slot's payload votes, envelope and preferences
    /// are writes too.
    ///
    /// Called with the slot's duties done, `follow_dependent_roots` the last
    /// of them, so the fold delays no signature. Not after a slot that ran
    /// past its end, whose fold would hold the record while the next slot's
    /// proposal waits for it; a later slot folds instead, or past its bound
    /// the write that reaches it. A fold that fails costs nothing but a
    /// longer write-ahead log: every write is already durable, and a start
    /// reads the logs.
    ///
    /// [`SlashingProtection::compact_if_due`]: slashing_protection::SlashingProtection::compact_if_due
    async fn compact_record(&self, shutdown: &CancellationToken) {
        if shutdown.is_cancelled() {
            return;
        }
        let compacted =
            slashing_protection::blocking(&self.protection, |record| record.compact_if_due()).await;
        let _ = compacted.inspect_err(
            |err| warn!(%err, "Could not fold the slashing-protection record's write-ahead log"),
        );
    }

    /// One slot's duties, each by its deadline: the refresh when the epoch
    /// has none, then side by side the proposal at the boundary (and the
    /// preferences after it, off the slot's path), the attestation when a
    /// node reports the slot's block as its head or at the attester offset,
    /// whichever comes first, and the payload vote when a node reports the
    /// slot's payload available or at the payload offset, whichever comes
    /// first. A slow block production delays no other validator's vote.
    ///
    /// The dependent roots are checked at the payload offset too, once the
    /// slot's block has had its time to reorg the chain and ahead of the next
    /// slot's proposal. Not in a slot that refreshed.
    ///
    /// `Err` only for what stops the client; everything else is logged.
    async fn serve_slot(self: &Arc<Self>, clock: &SlotClock, slot: Slot) -> Result<()> {
        let epoch = compute_epoch_at_slot(slot);
        let refresh_due = self.refreshed_for() != Some(epoch);
        if refresh_due {
            stop_or_log(
                self.refresh(epoch).await,
                |err| warn!(%epoch, %err, "PQ duties refresh failed; trying again next slot"),
            )?;
        }
        let propose = async {
            let _ = self.propose(slot).await.inspect_err(|err| {
                error!(%slot, %err, "Failed to propose a PQ block");
            });
            let preferences = self.clone();
            tokio::spawn(async move {
                let _ = preferences
                    .send_preferences(slot)
                    .await
                    .inspect_err(|err| debug!(%slot, %err, "PQ proposer preferences not sent"));
            });
            Ok(())
        };
        let attest = async {
            let wait = clock
                .attestation_time(slot)
                .duration_since(SystemTime::now())
                .unwrap_or_default();
            let cut = CountOnDrop::new(|| {
                crate::metrics::inc_attestation_deadline_missed();
                crate::metrics::inc_attestation_failures();
            });
            let attested = self.attest_when_due(slot, wait).await;
            cut.disarm();
            let _ = attested.inspect_err(|err| {
                error!(%slot, %err, "Failed to attest at a PQ slot");
                crate::metrics::inc_attestation_failures();
            });
            Ok(())
        };
        let vote = async {
            let wait = clock
                .payload_attestation_time(slot)
                .duration_since(SystemTime::now())
                .unwrap_or_default();
            let cut = CountOnDrop::new(crate::metrics::inc_payload_attestation_failures);
            let voted = self.payload_attest_when_due(slot, wait).await;
            cut.disarm();
            let _ = voted.inspect_err(|err| {
                warn!(%slot, %err, "Failed to vote on a PQ slot's payload");
                crate::metrics::inc_payload_attestation_failures();
            });
            Ok(())
        };
        let follow = async {
            if refresh_due {
                return Ok(());
            }
            sleep_until(clock.payload_attestation_time(slot)).await;
            stop_or_log(
                self.follow_dependent_roots(epoch).await,
                |err| warn!(%epoch, %err, "PQ duties refetch failed; trying again next slot"),
            )
        };
        tokio::try_join!(propose, attest, vote, follow).map(|_| ())
    }
}

/// The validators `assigned` names.
fn indices<D>(assigned: &[Assigned<D>]) -> impl Iterator<Item = ValidatorIndex> {
    assigned.iter().map(|one| one.validator)
}

/// The error of `outcome` when it is one that stops the client; any other is
/// handed to `log`.
fn stop_or_log<T>(outcome: Result<T>, log: impl FnOnce(&Error)) -> Result<()> {
    match outcome {
        Err(err @ Error::ValidatorSlashed { .. }) => Err(err),
        Err(err) => {
            log(&err);
            Ok(())
        }
        Ok(_) => Ok(()),
    }
}

/// `time` in nanoseconds since the Unix epoch (zero before it).
fn unix_ns(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos())
}

async fn sleep_until(time: SystemTime) {
    let wait = time.duration_since(SystemTime::now()).unwrap_or_default();
    tokio::time::sleep(wait).await;
}

fn task_stopped(pubkey: &BlsPubkey, err: tokio::task::JoinError) -> Error {
    Error::Signing {
        pubkey: *pubkey,
        reason: format!("the signing task stopped: {err}"),
    }
}

/// The proposal's error once slashing protection refused its block.
fn block_refused(
    slot: Slot,
    validator: ValidatorIndex,
    refusal: slashing_protection::Refusal,
) -> Error {
    warn!(
        %slot,
        validator,
        %refusal,
        "Refusing to propose: slashing protection judged this PQ block unsafe"
    );
    crate::metrics::inc_blocks_refused();
    Error::ProposalRefused {
        slot,
        reason: refusal.to_string(),
    }
}

/// The proposal's error once its block could not be judged or recorded:
/// nothing is signed, as for a block slashing protection refused.
fn block_unrecorded(
    slot: Slot,
    validator: ValidatorIndex,
    what: &'static str,
    err: Error,
) -> Error {
    error!(
        %slot,
        validator,
        %err,
        "Could not {what}; refusing to sign"
    );
    crate::metrics::inc_blocks_refused();
    Error::ProposalRefused {
        slot,
        reason: err.to_string(),
    }
}

/// Go on only when slashing protection allowed the block.
fn refuse_unless_safe(
    slot: Slot,
    validator: ValidatorIndex,
    what: &'static str,
    outcome: Result<std::result::Result<(), slashing_protection::Refusal>>,
) -> Result<()> {
    match outcome {
        Ok(Ok(())) => Ok(()),
        Ok(Err(refusal)) => Err(block_refused(slot, validator, refusal)),
        Err(err) => Err(block_unrecorded(slot, validator, what, err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon_node::block_contents::PqPayload;
    use crate::beacon_node::fallback::{Broadcast, BroadcastTopic, FallbackBeaconNode};
    use crate::beacon_node::mock::MockBeaconNode;
    use crate::beacon_node::{AttesterDuties, ProposerDuties, PtcDuties};
    use crate::pq::test_keys::{KeyDirectory, KeySpec, write_key_directory};
    use crate::pq::{LoadOptions, PqKeyStore};
    use ethlambda_crypto::lean_xmss;
    use ethlambda_telemetry::pq_events::{
        Event, Role, Selectors,
        test_collector::{self, Collector},
    };
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::constants::{
        DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_PROPOSER, DOMAIN_PTC_ATTESTER,
    };
    use ethlambda_types::beacon::containers::shared::{AttestationData, Checkpoint};
    use ethlambda_types::beacon::preset::slots_per_epoch;
    use ethlambda_types::beacon::primitives::{ExecutionAddress, VrfRoot};
    use ethlambda_types::beacon::signing::compute_domain;
    use libssz::SszDecode as _;

    const GENESIS_VALIDATORS_ROOT: Root = Root::repeat_byte(0x9e);
    /// The epoch the duties are for.
    const EPOCH: Epoch = 3;

    /// A network at PQ from `pq_epoch`, every earlier fork at genesis.
    fn config(pq_epoch: Epoch) -> Config {
        ForkName::ALL
            .into_iter()
            .filter(|&fork| fork < ForkName::Pq)
            .fold(Config::mainnet(), |config, fork| {
                config.with_fork_epoch(fork, 0)
            })
            .with_fork_epoch(ForkName::Pq, pq_epoch)
    }

    struct World {
        _dir: tempfile::TempDir,
        directory: KeyDirectory,
        keys: Arc<PqKeyStore>,
        protection: SharedProtection,
        node: Arc<MockBeaconNode>,
        config: Config,
    }

    /// Two validators, 0 and 1, whose keys are loaded and whose leaves are
    /// started, with `node` answering for them.
    fn world(config: Config, node: MockBeaconNode) -> World {
        let dir = tempfile::tempdir().unwrap();
        let directory = write_key_directory(dir.path(), &KeySpec::new(2, 0..=63, 0..=255));
        crate::keys::ValidatorDefinitions::discover_if_absent(
            &directory.validators_dir,
            &directory.secrets_dir,
        )
        .unwrap();
        let definitions =
            crate::keys::ValidatorDefinitions::open(&directory.validators_dir).unwrap();
        let options = LoadOptions {
            validators_dir: directory.validators_dir.clone(),
            key_files_dirs: Vec::new(),
            ..Default::default()
        };
        let keys = PqKeyStore::from_definitions(&definitions, &options).unwrap();
        let protection = slashing_protection::SlashingProtection::in_memory();
        keys.bind_leaf_counters(&mut protection.lock().unwrap(), true, None)
            .unwrap();
        *node.pq_validators.lock().unwrap() = directory
            .keys
            .iter()
            .enumerate()
            .map(|(index, key)| PqValidatorEntry {
                index: index as ValidatorIndex,
                pubkey: key.pubkey,
                vrf_root: key.vrf_root,
                status: "active_ongoing".to_string(),
                slashed: false,
            })
            .collect();
        World {
            _dir: dir,
            directory,
            keys: Arc::new(keys),
            protection,
            node: Arc::new(node),
            config,
        }
    }

    fn settings(fee_recipient: Option<ExecutionAddress>) -> ProposerSettings {
        ProposerSettings::new(
            None::<ethlambda_types::beacon::primitives::Bytes32>,
            fee_recipient,
        )
    }

    impl World {
        fn service(&self, context: SigningContext) -> PqDutyService<MockBeaconNode> {
            self.service_with(context, settings(Some(ExecutionAddress::repeat_byte(0x5a))))
        }

        fn service_with(
            &self,
            context: SigningContext,
            settings: ProposerSettings,
        ) -> PqDutyService<MockBeaconNode> {
            PqDutyService::new(
                self.node.clone(),
                self.keys.clone(),
                Arc::new(context),
                self.protection.clone(),
                Arc::new(settings),
            )
        }

        /// Validator `index`'s next unused leaf, as the slashing-protection
        /// record holds it.
        fn next_leaf(&self, index: usize) -> u64 {
            let key = self.key(index);
            let protection = self.protection.lock().unwrap();
            let next = protection.next_leaf(&key.pubkey());
            next.unwrap_or_else(|| panic!("validator {index} has no leaves"))
        }

        /// The subscriptions the last refresh sends, from a task of its own,
        /// taken once they are out.
        async fn next_subscriptions(&self) -> Vec<CommitteeSubscriptionDto> {
            let sent = async {
                loop {
                    let sent = std::mem::take(&mut *self.node.subscriptions.lock().unwrap());
                    if !sent.is_empty() {
                        return sent;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(10), sent)
                .await
                .expect("the validators are named to the node")
        }

        /// Whether a block at `slot` may still be signed for validator
        /// `index`: nothing was recorded for the slot.
        fn may_propose(&self, index: usize, slot: Slot) -> bool {
            let key = self.key(index).request_key();
            let protection = self.protection.lock().unwrap();
            protection.check_block(&key, slot).is_ok()
        }

        fn context(&self) -> SigningContext {
            SigningContext::new(self.config.clone(), GENESIS_VALIDATORS_ROOT)
        }

        fn pubkey_hex(&self, index: usize) -> String {
            encode_hex(&self.directory.keys[index].pubkey.0)
        }

        fn key(&self, index: usize) -> Arc<PqKey> {
            self.keys.get(&self.directory.keys[index].pubkey).unwrap()
        }

        /// The leaf `signature` was made at, checked to verify for
        /// `index`'s key over `object_root` under `domain_type` at PQ.
        fn verified_leaf(
            &self,
            index: usize,
            object_root: Root,
            domain_type: ethlambda_types::beacon::primitives::DomainType,
            signature: &XmssSignature,
        ) -> u32 {
            let domain = compute_domain(
                domain_type,
                self.config.fork_version(ForkName::Pq),
                GENESIS_VALIDATORS_ROOT,
            );
            let root = compute_signing_root(object_root, domain);
            let message = lean_xmss::message_from_signing_root(&root.0);
            assert!(
                lean_xmss::verify_container(
                    &self.directory.keys[index].pubkey,
                    &message,
                    signature
                ),
                "validator {index}'s signature"
            );
            lean_xmss::signature_leaf_index(&signature.0).unwrap()
        }
    }

    fn proposer_duty(world: &World, index: usize, slot: Slot) -> ProposerDutyDto {
        ProposerDutyDto {
            pubkey: world.pubkey_hex(index),
            validator_index: index as ValidatorIndex,
            slot,
        }
    }

    fn attestation_data(slot: Slot) -> AttestationData {
        AttestationData {
            slot,
            index: 0,
            beacon_block_root: Root::repeat_byte(0x33),
            source: Checkpoint {
                epoch: EPOCH - 1,
                root: Root::repeat_byte(0x11),
            },
            target: Checkpoint {
                epoch: EPOCH,
                root: Root::repeat_byte(0x22),
            },
        }
    }

    /// The block the node produces for `slot` on `reveal`, self-built, with
    /// its envelope.
    fn produced(slot: Slot, proposer: ValidatorIndex, reveal: pq::VrfProof) -> PqProducedBlock {
        let mut block = pq::BeaconBlock {
            slot,
            proposer_index: proposer,
            ..Default::default()
        };
        block.body.randao_reveal = reveal;
        block
            .body
            .signed_execution_payload_bid
            .message
            .builder_index = BUILDER_INDEX_SELF_BUILD;
        block
            .body
            .signed_execution_payload_bid
            .message
            .fee_recipient = ExecutionAddress::repeat_byte(0x5a);
        let gloas_shape = crate::beacon_node::block_contents::empty_gloas_envelope_for(
            Root::ZERO,
            BUILDER_INDEX_SELF_BUILD,
        );
        let envelope = pq::ExecutionPayloadEnvelope {
            payload: gloas_shape.payload,
            execution_requests: Default::default(),
            builder_index: BUILDER_INDEX_SELF_BUILD,
            beacon_block_root: block.hash_tree_root(),
            parent_beacon_block_root: Root::ZERO,
        };
        PqProducedBlock {
            block,
            payload: Some(PqPayload {
                envelope,
                kzg_proofs: Default::default(),
                blobs: Default::default(),
            }),
            producer: Default::default(),
            attempt: None,
        }
    }

    /// A node with validator 0 proposing and both attesting at `slot`, and
    /// both on its payload committee.
    fn node_for(world_slot: Slot) -> MockBeaconNode {
        MockBeaconNode {
            attestation_data: Some(attestation_data(world_slot)),
            payload_attestation_data: Some(gloas::PayloadAttestationData {
                beacon_block_root: Root::repeat_byte(0x44),
                slot: world_slot,
                payload_present: true,
                blob_data_available: true,
            }),
            ..MockBeaconNode::default()
        }
    }

    fn schedule(world: &World, slot: Slot) {
        let duty = |index: usize| AttesterDutyDto {
            pubkey: world.pubkey_hex(index),
            validator_index: index as ValidatorIndex,
            committee_index: 0,
            committee_length: 2,
            committees_at_slot: 1,
            validator_committee_index: index as u64,
            slot,
        };
        let ptc = |index: usize| PtcDutyDto {
            pubkey: world.pubkey_hex(index),
            validator_index: index as ValidatorIndex,
            slot,
        };
        for epoch in [EPOCH, EPOCH + 1] {
            let ours = epoch == compute_epoch_at_slot(slot);
            world.node.proposers_v2.lock().unwrap().push((
                epoch,
                ProposerDuties {
                    dependent_root: Root::repeat_byte(epoch as u8),
                    duties: if ours {
                        vec![proposer_duty(world, 0, slot)]
                    } else {
                        vec![proposer_duty(world, 1, slot + slots_per_epoch())]
                    },
                },
            ));
            world.node.duties.lock().unwrap().push((
                epoch,
                AttesterDuties {
                    dependent_root: Root::repeat_byte(epoch as u8),
                    duties: if ours {
                        vec![duty(0), duty(1)]
                    } else {
                        Vec::new()
                    },
                },
            ));
            world.node.ptc.lock().unwrap().push((
                epoch,
                PtcDuties {
                    dependent_root: Root::repeat_byte(epoch as u8),
                    duties: if ours {
                        vec![ptc(0), ptc(1)]
                    } else {
                        Vec::new()
                    },
                },
            ));
        }
        world.node.pq_blocks.lock().unwrap().insert(
            slot,
            produced(slot, 0, world.key(0).vrf_proof(slot).unwrap()),
        );
    }

    /// Every duty answer for `epoch` under `root`: the proposer, attester and
    /// payload committee duties alike, as after a reorg.
    fn move_roots(world: &World, epoch: Epoch, root: Root) {
        for (held, duties) in world.node.proposers_v2.lock().unwrap().iter_mut() {
            if *held == epoch {
                duties.dependent_root = root;
            }
        }
        for (held, duties) in world.node.duties.lock().unwrap().iter_mut() {
            if *held == epoch {
                duties.dependent_root = root;
            }
        }
        for (held, duties) in world.node.ptc.lock().unwrap().iter_mut() {
            if *held == epoch {
                duties.dependent_root = root;
            }
        }
    }

    /// The triggers reading `world`'s node's scripted `head` stream.
    fn head_triggers(world: &World) -> (crate::head_monitor::HeadMonitor, DutyTriggers) {
        let source = world.node.clone() as Arc<dyn crate::beacon_node::events::EventSource>;
        crate::head_monitor::HeadMonitor::spawn(vec![("mock".to_string(), source)], || false)
    }

    fn head_at(slot: Slot, block: Root) -> crate::beacon_node::mock::StreamStep {
        use crate::beacon_node::events::{HeadEvent, NodeEvent};
        crate::beacon_node::mock::StreamStep::Event(NodeEvent::Head(HeadEvent {
            slot,
            block,
            execution_optimistic: false,
        }))
    }

    /// A node reporting the slot's block as its head starts the attestations
    /// then, not at the deadline, and nothing is asked or signed again.
    #[tokio::test]
    async fn a_head_event_for_the_pq_slot_attests_then_and_only_once() {
        use crate::beacon_node::mock::{StreamEnd, StreamStep};
        let slot = EPOCH * slots_per_epoch() + 3;
        let block = attestation_data(slot).beacon_block_root;
        let steps = vec![
            StreamStep::Wait(Duration::from_millis(100)),
            head_at(slot, block),
        ];
        let node = node_for(slot).with_event_stream(steps, StreamEnd::Hang);
        let world = world(config(0), node);
        schedule(&world, slot);
        let (_monitor, triggers) = head_triggers(&world);
        let service = world.service(world.context()).with_triggers(triggers);
        service.refresh(EPOCH).await.unwrap();

        let wait = Duration::from_secs(60);
        let started = std::time::Instant::now();
        assert_eq!(service.attest_when_due(slot, wait).await.unwrap(), 2);
        let took = started.elapsed();
        assert!(
            took < wait / 2,
            "attested {took:?} in, the deadline is {wait:?}"
        );
        assert_eq!(world.node.attestation_data_call_count(), 1);
        assert_eq!(
            world.node.submitted_pq_attestations.lock().unwrap().len(),
            2
        );
    }

    /// A head event for another block than the node's attestation data names
    /// starts nothing: the attestations go out once, at the deadline.
    #[tokio::test]
    async fn a_head_event_for_another_block_leaves_the_pq_attestation_to_the_deadline() {
        use crate::beacon_node::mock::{StreamEnd, StreamStep};
        let slot = EPOCH * slots_per_epoch() + 3;
        let steps = vec![
            StreamStep::Wait(Duration::from_millis(100)),
            head_at(slot, Root::repeat_byte(0x99)),
        ];
        let node = node_for(slot).with_event_stream(steps, StreamEnd::Hang);
        let world = world(config(0), node);
        schedule(&world, slot);
        let (_monitor, triggers) = head_triggers(&world);
        let service = world.service(world.context()).with_triggers(triggers);
        service.refresh(EPOCH).await.unwrap();

        let wait = Duration::from_millis(1_500);
        let started = std::time::Instant::now();
        assert_eq!(service.attest_when_due(slot, wait).await.unwrap(), 2);
        assert!(started.elapsed() >= wait, "attested before the deadline");
        // Asked once on the event, once at the deadline; signed once.
        assert_eq!(world.node.attestation_data_call_count(), 2);
        assert_eq!(
            world.node.submitted_pq_attestations.lock().unwrap().len(),
            2
        );
    }

    fn payload_at(slot: Slot, block_root: Root) -> crate::beacon_node::mock::StreamStep {
        use crate::beacon_node::events::{NodeEvent, PayloadAvailableEvent};
        crate::beacon_node::mock::StreamStep::Event(NodeEvent::PayloadAvailable(
            PayloadAvailableEvent { slot, block_root },
        ))
    }

    /// A node reporting the slot's payload available starts the payload
    /// votes then, not at the deadline, and nothing is asked or signed again.
    #[tokio::test]
    async fn a_payload_event_for_the_pq_slot_votes_then_and_only_once() {
        use crate::beacon_node::mock::{StreamEnd, StreamStep};
        let slot = EPOCH * slots_per_epoch() + 3;
        let node = node_for(slot);
        let block = node.payload_attestation_data.unwrap().beacon_block_root;
        let steps = vec![
            StreamStep::Wait(Duration::from_millis(100)),
            payload_at(slot, block),
        ];
        let node = node.with_topic_stream(
            crate::beacon_node::events::Topic::ExecutionPayloadAvailable,
            steps,
            StreamEnd::Hang,
        );
        let world = world(config(0), node);
        schedule(&world, slot);
        let (_monitor, triggers) = payload_triggers(&world);
        let service = world.service(world.context()).with_triggers(triggers);
        service.refresh(EPOCH).await.unwrap();

        let wait = Duration::from_secs(60);
        let started = std::time::Instant::now();
        assert_eq!(
            service.payload_attest_when_due(slot, wait).await.unwrap(),
            2
        );
        let took = started.elapsed();
        assert!(
            took < wait / 2,
            "voted {took:?} in, the deadline is {wait:?}"
        );
        assert_eq!(world.node.payload_attestation_data_call_count(), 1);
        assert_eq!(
            world
                .node
                .submitted_pq_payload_attestations
                .lock()
                .unwrap()
                .len(),
            2
        );
        // A deadline call afterwards finds both votes taken.
        assert_eq!(service.payload_attest(slot).await.unwrap(), 0);
    }

    /// A payload event whose data says the payload is not there starts
    /// nothing: the votes go out once, at the deadline.
    #[tokio::test]
    async fn a_payload_event_the_data_does_not_bear_out_leaves_the_vote_to_the_deadline() {
        use crate::beacon_node::mock::{StreamEnd, StreamStep};
        let slot = EPOCH * slots_per_epoch() + 3;
        let mut node = node_for(slot);
        let data = node.payload_attestation_data.as_mut().unwrap();
        data.payload_present = false;
        let block = data.beacon_block_root;
        let steps = vec![
            StreamStep::Wait(Duration::from_millis(100)),
            payload_at(slot, block),
        ];
        let node = node.with_topic_stream(
            crate::beacon_node::events::Topic::ExecutionPayloadAvailable,
            steps,
            StreamEnd::Hang,
        );
        let world = world(config(0), node);
        schedule(&world, slot);
        let (_monitor, triggers) = payload_triggers(&world);
        let service = world.service(world.context()).with_triggers(triggers);
        service.refresh(EPOCH).await.unwrap();

        let wait = Duration::from_millis(1_500);
        let started = std::time::Instant::now();
        assert_eq!(
            service.payload_attest_when_due(slot, wait).await.unwrap(),
            2
        );
        assert!(started.elapsed() >= wait, "voted before the deadline");
        // Asked once on the event, once at the deadline; signed once.
        assert_eq!(world.node.payload_attestation_data_call_count(), 2);
        assert_eq!(
            world
                .node
                .submitted_pq_payload_attestations
                .lock()
                .unwrap()
                .len(),
            2
        );
    }

    /// The triggers reading `world`'s node's scripted streams, the payload
    /// stream included (gloas is scheduled).
    fn payload_triggers(world: &World) -> (crate::head_monitor::HeadMonitor, DutyTriggers) {
        let source = world.node.clone() as Arc<dyn crate::beacon_node::events::EventSource>;
        crate::head_monitor::HeadMonitor::spawn(vec![("mock".to_string(), source)], || true)
    }

    #[tokio::test]
    async fn a_pq_slot_is_proposed_attested_and_voted_with_leanxmss_at_new_leaves() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();

        // The proposal: the reveal is the key's VRF proof for the slot, and
        // the block and its envelope are each signed at a new leaf.
        let root = service
            .propose(slot)
            .await
            .unwrap()
            .expect("validator 0 proposes");
        let requests = world.node.pq_block_requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            *requests[0].randao_reveal,
            world.key(0).vrf_proof(slot).unwrap()
        );
        let published = world.node.published_blocks.lock().unwrap().clone();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, ForkName::Pq);
        let block = pq::SignedBeaconBlock::from_ssz_bytes(&published[0].1).unwrap();
        assert_eq!(block.message.hash_tree_root(), root);
        let block_leaf = world.verified_leaf(0, root, DOMAIN_BEACON_PROPOSER, &block.signature);
        let envelopes = world.node.published_envelopes.lock().unwrap().clone();
        assert_eq!(envelopes.len(), 1);
        assert!(envelopes[0].1, "the blobs travel with the envelope");
        assert_eq!(
            *world.node.published_envelope_forks.lock().unwrap(),
            [ForkName::Pq]
        );
        let contents =
            crate::beacon_node::block_contents::PqSignedEnvelopeContents::from_ssz_bytes(
                &envelopes[0].0,
            )
            .unwrap();
        let envelope = contents.signed_execution_payload_envelope;
        let envelope_leaf = world.verified_leaf(
            0,
            envelope.message.hash_tree_root(),
            DOMAIN_BEACON_BUILDER,
            &envelope.signature,
        );
        // A second call for the slot is refused by slashing protection.
        assert!(matches!(
            service.propose(slot).await,
            Err(Error::ProposalRefused { .. })
        ));

        // Both validators attest, each at a new leaf of its own.
        assert_eq!(service.attest(slot).await.unwrap(), 2);
        let votes = world.node.submitted_pq_attestations.lock().unwrap().clone();
        let data_root = attestation_data(slot).hash_tree_root();
        let mut attestation_leaves = Vec::new();
        for vote in &votes {
            assert_eq!(vote.data, attestation_data(slot));
            attestation_leaves.push(world.verified_leaf(
                vote.attester_index as usize,
                data_root,
                DOMAIN_BEACON_ATTESTER,
                &vote.signature,
            ));
        }
        // A second attestation for the same target is refused.
        assert_eq!(service.attest(slot).await.unwrap(), 0);

        // The payload votes, once per validator and slot.
        assert_eq!(service.payload_attest(slot).await.unwrap(), 2);
        assert_eq!(service.payload_attest(slot).await.unwrap(), 0);
        let messages = world
            .node
            .submitted_pq_payload_attestations
            .lock()
            .unwrap()
            .clone();
        assert_eq!(messages.len(), 2);
        for message in &messages {
            world.verified_leaf(
                message.validator_index as usize,
                message.data.hash_tree_root(),
                DOMAIN_PTC_ATTESTER,
                &message.signature,
            );
        }

        // Validator 0 signed four messages, at leaves 1 to 4: leaf 0 is the
        // registration's proof of possession.
        let mut zero = vec![block_leaf, envelope_leaf];
        zero.extend(
            votes
                .iter()
                .zip(&attestation_leaves)
                .filter(|(vote, _)| vote.attester_index == 0)
                .map(|(_, leaf)| *leaf),
        );
        zero.extend(
            messages
                .iter()
                .filter(|m| m.validator_index == 0)
                .map(|m| lean_xmss::signature_leaf_index(&m.signature.0).unwrap()),
        );
        zero.sort_unstable();
        assert_eq!(zero, [1, 2, 3, 4]);
        assert_eq!(world.next_leaf(0), 5);
    }

    /// The outcomes `performance` holds for `validator` in [`EPOCH`], as
    /// `published/attempted`: attestations, proposals and payload votes.
    fn outcomes(performance: &Performance, validator: ValidatorIndex) -> [String; 3] {
        let tally = performance.tally(EPOCH, Some(validator));
        let tally = tally.unwrap_or_default();
        [
            tally.attestations,
            tally.proposals,
            tally.payload_attestations,
        ]
        .map(|counts| counts.to_string())
    }

    /// Each duty counts once per validator, and the refresh is what turns
    /// `/health`, and the gauges set from it, from `starting` to `healthy`.
    #[tokio::test]
    async fn pq_duties_feed_the_outcomes_and_the_health_report() {
        use crate::beacon_node::health::{NodeHealth, Probe, SyncStatus};
        use crate::client_health::Status;

        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);

        let store = crate::keys::ValidatorStore::new();
        let store = Arc::new(tokio::sync::RwLock::new(store));
        let health = Arc::new(ClientHealth::new(1, store).with_pq_keys(world.keys.len()));
        let probes = Arc::new(NodeHealth::new(1));
        // Genesis a day ahead, so every schedule is current.
        let genesis = (unix_ns(SystemTime::now()) / 1_000_000_000) as u64 + 86_400;
        let clock = SlotClock::new(genesis, 12_000, 3_333, 6_667);
        health.attach(probes.clone(), clock, world.protection.clone());
        probes.record(
            0,
            Probe {
                slot,
                at: SystemTime::now(),
                outcome: Ok(SyncStatus {
                    head_slot: Some(slot),
                    sync_distance: Some(0),
                    is_syncing: false,
                    is_optimistic: false,
                    el_offline: false,
                }),
                reply: None,
            },
        );
        assert_eq!(health.report().status, Status::Starting);

        let performance = Arc::new(Performance::new(performance::LABELLED_VALIDATORS));
        let service = world
            .service(world.context())
            .with_performance(performance.clone())
            .with_health(health.clone());
        service.refresh(EPOCH).await.unwrap();
        let report = health.report();
        assert_eq!(report.status, Status::Healthy);
        assert_eq!(report.checks.validators.loaded, 2);
        assert_eq!(report.checks.validators.resolved, 2);

        service.propose(slot).await.unwrap().expect("a block");
        assert_eq!(service.attest(slot).await.unwrap(), 2);
        assert_eq!(service.payload_attest(slot).await.unwrap(), 2);
        // Served already: no vote is owed, so nothing more is counted.
        assert_eq!(service.payload_attest(slot).await.unwrap(), 0);
        assert_eq!(outcomes(&performance, 0), ["1/1", "1/1", "1/1"]);
        assert_eq!(outcomes(&performance, 1), ["1/1", "0/0", "1/1"]);
    }

    /// A duty whose request fails, or is cut while it is out, counts as
    /// failed for each of its validators; a slot with no block to vote on
    /// counts as nothing.
    #[tokio::test]
    async fn pq_duties_that_fail_or_are_cut_count_as_failed() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let mut node = node_for(slot);
        node.payload_attestation_data = None;
        let node = node.with_first_call_delay("attestation_data", Duration::from_secs(60));
        node.failures
            .lock()
            .unwrap()
            .insert("submit_pq_attestations", "refused".to_string());
        let world = world(config(0), node);
        schedule(&world, slot);
        world.node.pq_blocks.lock().unwrap().clear();
        let performance = Arc::new(Performance::new(performance::LABELLED_VALIDATORS));
        let service = world
            .service(world.context())
            .with_performance(performance.clone());
        service.refresh(EPOCH).await.unwrap();

        let cut = tokio::time::timeout(Duration::from_millis(50), service.attest(slot)).await;
        assert!(cut.is_err(), "the first fetch is still out");
        assert_eq!(outcomes(&performance, 0), ["0/1", "0/0", "0/0"]);
        assert!(service.attest(slot).await.is_err(), "the node refuses");
        assert!(service.propose(slot).await.is_err(), "no block to sign");
        assert_eq!(service.payload_attest(slot).await.unwrap(), 0);
        assert_eq!(outcomes(&performance, 0), ["0/2", "0/1", "0/0"]);
        assert_eq!(outcomes(&performance, 1), ["0/2", "0/0", "0/0"]);
    }

    #[tokio::test]
    async fn a_registered_vrf_root_other_than_the_keys_proposes_nothing() {
        let slot = EPOCH * slots_per_epoch();
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        world.node.pq_validators.lock().unwrap()[0].vrf_root = VrfRoot([0x42; 40]);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        match service.propose(slot).await {
            Err(Error::ProposalRefused { reason, .. }) => {
                assert!(reason.contains("VRF root"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        assert!(world.node.pq_block_requests.lock().unwrap().is_empty());
        assert_eq!(world.next_leaf(0), 1);
        // It still attests: only its reveals would fail.
        assert_eq!(service.attest(slot).await.unwrap(), 2);
    }

    #[tokio::test]
    async fn a_block_carrying_another_reveal_is_not_signed() {
        let slot = EPOCH * slots_per_epoch() + 4;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let swapped = produced(slot, 0, world.key(0).vrf_proof(slot + 1).unwrap());
        world.node.pq_blocks.lock().unwrap().insert(slot, swapped);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        assert!(matches!(
            service.propose(slot).await,
            Err(Error::InconsistentResponse(_))
        ));
        assert!(world.node.published_blocks.lock().unwrap().is_empty());
        assert_eq!(world.next_leaf(0), 1);
    }

    #[tokio::test]
    async fn doppelganger_protection_withholds_every_pq_signature() {
        let slot = EPOCH * slots_per_epoch() + 1;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let doppelganger = Arc::new(crate::doppelganger::Doppelganger::new());
        doppelganger.register_fixed(&world.keys.request_keys(), EPOCH);
        let service = world.service(world.context().with_doppelganger(doppelganger));
        service.refresh(EPOCH).await.unwrap();
        assert_eq!(service.propose(slot).await.unwrap(), None);
        assert_eq!(service.attest(slot).await.unwrap(), 0);
        assert_eq!(service.payload_attest(slot).await.unwrap(), 0);
        assert_eq!(service.send_preferences(slot).await.unwrap(), 0);
        for index in 0..2 {
            assert_eq!(world.next_leaf(index), 1);
        }
    }

    #[tokio::test]
    async fn preferences_skip_the_upgrade_epoch_and_are_signed_once() {
        // PQ from `EPOCH`: its proposals are announced by nobody, the next
        // epoch's once each.
        let slot = EPOCH * slots_per_epoch() + 2;
        let world = world(config(EPOCH), node_for(slot));
        schedule(&world, slot + 1);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();

        assert_eq!(service.send_preferences(slot).await.unwrap(), 1);
        let sent = world.node.submitted_pq_preferences.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        let preference = &sent[0];
        assert_eq!(
            preference.message.proposal_slot,
            slot + 1 + slots_per_epoch()
        );
        assert_eq!(preference.message.validator_index, 1);
        assert_eq!(
            preference.message.dependent_root,
            Root::repeat_byte(EPOCH as u8 + 1)
        );
        assert_eq!(
            preference.message.fee_recipient,
            ExecutionAddress::repeat_byte(0x5a)
        );
        let domain = compute_domain(
            DOMAIN_PROPOSER_PREFERENCES,
            world.config.fork_version(ForkName::Pq),
            GENESIS_VALIDATORS_ROOT,
        );
        let root = compute_signing_root(preference.message.hash_tree_root(), domain);
        assert!(lean_xmss::verify_container(
            &world.directory.keys[1].pubkey,
            &lean_xmss::message_from_signing_root(&root.0),
            &preference.signature
        ));

        // Delivered everywhere: nothing more is signed or sent.
        assert_eq!(service.send_preferences(slot).await.unwrap(), 0);
        assert_eq!(world.next_leaf(1), 2);
        assert_eq!(world.next_leaf(0), 1);
    }

    /// A head that holds none of the keys (a pre-PQ head at the upgrade
    /// epoch) leaves the epoch unrefreshed, so the next slot asks again.
    #[tokio::test]
    async fn a_refresh_that_resolves_no_key_is_tried_again() {
        let slot = EPOCH * slots_per_epoch();
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let registered = std::mem::take(&mut *world.node.pq_validators.lock().unwrap());
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        assert_eq!(service.refreshed_for(), None);
        assert_eq!(service.propose(slot).await.unwrap(), None);

        *world.node.pq_validators.lock().unwrap() = registered;
        service.refresh(EPOCH).await.unwrap();
        assert_eq!(service.refreshed_for(), Some(EPOCH));
        assert!(service.propose(slot).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn slots_before_pq_have_no_pq_duties() {
        let slot = EPOCH * slots_per_epoch() + 1;
        let world = world(config(EPOCH + 2), node_for(slot));
        schedule(&world, slot);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        assert_eq!(service.propose(slot).await.unwrap(), None);
        assert_eq!(service.attest(slot).await.unwrap(), 0);
        assert_eq!(service.send_preferences(slot).await.unwrap(), 0);
        assert!(world.node.pq_block_requests.lock().unwrap().is_empty());
    }

    /// `slot`'s block built on builder 3's bid of `value` gwei.
    fn built_on_a_bid(world: &World, slot: Slot, value: u64) {
        let mut on_bid = produced(slot, 0, world.key(0).vrf_proof(slot).unwrap());
        let bid = &mut on_bid.block.body.signed_execution_payload_bid.message;
        bid.builder_index = 3;
        bid.value = value;
        on_bid.payload = None;
        world.node.pq_blocks.lock().unwrap().insert(slot, on_bid);
    }

    /// The boost factor goes with every request, and a block on a builder's
    /// bid is signed without an envelope, which is the builder's to reveal.
    #[tokio::test]
    async fn a_block_on_a_builders_bid_is_signed_under_the_boost_factor() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        built_on_a_bid(&world, slot, 40);
        let service = world.service(world.context()).with_bid_policy(BidPolicy {
            boost_factor: 250,
            min_bid: 40,
            self_build_only: false,
        });
        service.refresh(EPOCH).await.unwrap();
        assert!(service.propose(slot).await.unwrap().is_some());
        let requests = world.node.pq_block_requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].builder_boost_factor, 250);
        assert!(!requests[0].self_build_only);
        assert_eq!(world.node.published_blocks.lock().unwrap().len(), 1);
        assert!(world.node.published_envelopes.lock().unwrap().is_empty());
        assert_eq!(world.next_leaf(0), 2);
    }

    /// `--self-build-only`: the request asks for no bid, and a block on one
    /// anyway is refused with the slot unrecorded and no leaf spent.
    #[tokio::test]
    async fn self_build_only_refuses_a_builders_block_before_recording_the_slot() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        built_on_a_bid(&world, slot, u64::MAX);
        let service = world.service(world.context()).with_bid_policy(BidPolicy {
            boost_factor: 250,
            min_bid: 0,
            self_build_only: true,
        });
        service.refresh(EPOCH).await.unwrap();
        match service.propose(slot).await {
            Err(Error::InconsistentResponse(reason)) => {
                assert!(reason.contains("--self-build-only"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        let requests = world.node.pq_block_requests.lock().unwrap().clone();
        assert_eq!(requests[0].builder_boost_factor, 0);
        assert!(requests[0].self_build_only);
        assert!(world.node.published_blocks.lock().unwrap().is_empty());
        assert!(world.may_propose(0, slot));
        assert_eq!(world.next_leaf(0), 1);

        // The node's own payload is signed.
        let own = produced(slot, 0, world.key(0).vrf_proof(slot).unwrap());
        world.node.pq_blocks.lock().unwrap().insert(slot, own);
        assert!(service.propose(slot).await.unwrap().is_some());
    }

    /// A bid below `--builder-min-bid` is turned down and the node's own
    /// payload asked for; a node that still offers the bid gets nothing
    /// signed.
    #[tokio::test]
    async fn a_bid_below_the_floor_is_turned_down_before_recording_the_slot() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        built_on_a_bid(&world, slot, 39);
        let service = world.service(world.context()).with_bid_policy(BidPolicy {
            boost_factor: 100,
            min_bid: 40,
            self_build_only: false,
        });
        service.refresh(EPOCH).await.unwrap();
        match service.propose(slot).await {
            Err(Error::ProposalRefused { reason, .. }) => {
                assert!(reason.contains("--builder-min-bid"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        let requests = world.node.pq_block_requests.lock().unwrap().clone();
        let factors: Vec<u64> = requests
            .iter()
            .map(|request| request.builder_boost_factor)
            .collect();
        assert_eq!(factors, [100, 0]);
        assert!(world.may_propose(0, slot));
        assert_eq!(world.next_leaf(0), 1);
    }

    /// `--graffiti-file` is read again for every proposal, ahead of the
    /// setting the flag gives.
    #[tokio::test]
    async fn a_proposal_takes_its_graffiti_from_the_file() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        schedule(&world, slot + 1);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("graffiti.txt");
        std::fs::write(&path, "default: first").unwrap();
        let file = crate::graffiti_file::GraffitiFile::open(path.clone()).unwrap();
        let settings = ProposerSettings::new(
            crate::proposer_settings::graffiti_from_text("flag"),
            Some(ExecutionAddress::repeat_byte(0x5a)),
        )
        .with_graffiti_file(Some(file));
        let service = world.service_with(world.context(), settings);
        service.refresh(EPOCH).await.unwrap();
        service.propose(slot).await.unwrap();

        std::fs::write(&path, "default: second").unwrap();
        world.node.proposers_v2.lock().unwrap().clear();
        schedule(&world, slot + 1);
        service.refresh(EPOCH).await.unwrap();
        service.propose(slot + 1).await.unwrap();

        let requests = world.node.pq_block_requests.lock().unwrap().clone();
        let sent: Vec<_> = requests.iter().map(|request| request.graffiti).collect();
        let text = crate::proposer_settings::graffiti_from_text;
        assert_eq!(sent, [text("first"), text("second")]);
    }

    /// Every validator the chain does not report slashed is named to the
    /// node, fee recipient or not, attesting this epoch or not, and none in a
    /// way that sets where its blocks pay or asks for a subnet.
    #[tokio::test]
    async fn every_validator_is_attached_to_the_node_without_a_fee_recipient() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        // Validator 1 attests in neither epoch.
        for (_, duties) in world.node.duties.lock().unwrap().iter_mut() {
            duties.duties.retain(|duty| duty.validator_index == 0);
        }
        let service = world.service_with(world.context(), settings(None));
        service.refresh(EPOCH).await.unwrap();

        assert!(world.node.preparations.lock().unwrap().is_empty());
        let sent = world.next_subscriptions().await;
        assert!(sent.iter().all(|entry| !entry.is_aggregator));
        let named: Vec<_> = sent
            .iter()
            .map(|entry| (entry.validator_index, entry.slot))
            .collect();
        let last_slot = (EPOCH + 1) * slots_per_epoch() - 1;
        assert_eq!(named, [(0, slot), (1, last_slot)]);

        // A slashed one is named no more.
        world.node.pq_validators.lock().unwrap()[1].slashed = true;
        service.refresh(EPOCH).await.unwrap();
        let sent = world.next_subscriptions().await;
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].validator_index, 0);
    }

    /// A key the head state reports slashed: without the flag it loses its
    /// duties and the other key goes on; with it the loop ends in the error
    /// the binary turns into its own exit code, with nothing fetched.
    #[tokio::test]
    async fn a_slashed_key_stops_the_client_only_when_asked_to() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        world.node.pq_validators.lock().unwrap()[0].slashed = true;
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        assert_eq!(service.propose(slot).await.unwrap(), None);
        assert_eq!(service.attest(slot).await.unwrap(), 1);
        assert_eq!(service.context.slashed().indices(), HashSet::from([0]));

        world.next_subscriptions().await;
        let stopping = world
            .context()
            .with_slashed(crate::slashed::SlashedValidators::new(true));
        let service = Arc::new(world.service(stopping));
        let shared = crate::shared_config::SharedConfig::new(world.config.clone());
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let genesis_time = now - slot * world.config.slot_duration_ms / 1000;
        let clock = SlotClock::from_shared(genesis_time, shared);
        let run = service
            .clone()
            .run(clock, CancellationToken::new(), |_| true);
        let stopped = tokio::time::timeout(std::time::Duration::from_secs(30), run)
            .await
            .expect("the loop stops at its first refresh");
        match stopped {
            Err(Error::ValidatorSlashed { validators }) => assert_eq!(validators, [0]),
            other => panic!("{other:?}"),
        }
        assert_eq!(service.refreshed_for(), None);
        assert!(world.node.subscriptions.lock().unwrap().is_empty());
    }

    /// The loop folds the record's logs at the end of a slot once enough
    /// writes have built up, truncating its write-ahead log, and not once
    /// the client is stopping.
    #[tokio::test]
    async fn the_loop_folds_the_slashing_protection_record_after_a_slot() {
        let mut config = config(0);
        config.slot_duration_ms = 1000;
        let slot = EPOCH * slots_per_epoch() + 3;
        let mut world = world(config, node_for(slot));
        let mut record = slashing_protection::SlashingProtection::open(
            &world.directory.validators_dir,
            GENESIS_VALIDATORS_ROOT,
            &[],
            true,
        )
        .unwrap();
        world
            .keys
            .bind_leaf_counters(&mut record, true, None)
            .unwrap();
        let key = world.directory.keys[0].pubkey;
        for leaf in 1..=slashing_protection::database::COMPACT_LOG_ENTRIES as u64 {
            let recorded = record.record_pq_signatures(&[(key, leaf)], &PqSigning::Unslashable);
            assert_eq!(recorded.unwrap(), [Ok(())]);
        }
        let wal = record.path().unwrap().with_extension("sqlite-wal");
        let uncompacted = || wal.metadata().unwrap().len();
        world.protection = SharedProtection::new(record);
        let service = Arc::new(world.service(world.context()));

        let stopping = CancellationToken::new();
        stopping.cancel();
        service.compact_record(&stopping).await;
        assert!(uncompacted() > 0, "nothing is folded once stopping");

        let shared = crate::shared_config::SharedConfig::new(world.config.clone());
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let clock = SlotClock::from_shared(now - slot, shared);
        let shutdown = CancellationToken::new();
        let running = tokio::spawn(service.clone().run(clock, shutdown.clone(), |_| true));
        let folded = async {
            while uncompacted() > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(30), folded)
            .await
            .expect("a slot's end folds the logs");
        shutdown.cancel();
        running.await.unwrap().unwrap();
        let next = world.protection.lock().unwrap().next_leaf(&key);
        let written = slashing_protection::database::COMPACT_LOG_ENTRIES as u64 + 1;
        assert!(next >= Some(written), "{next:?}: no leaf was lowered");
    }

    /// A reorg past the block that fixes the next epoch's duties: they are
    /// fetched again within a slot, and the proposals they hold are announced
    /// over the new root, once, while the old root's are sent no more.
    #[tokio::test]
    async fn a_moved_dependent_root_refreshes_the_duties_and_their_preferences() {
        let slot = EPOCH * slots_per_epoch() + 2;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot + 1);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        assert!(!service.follow_dependent_roots(EPOCH).await.unwrap());
        // This epoch's proposal by validator 0, the next one's by validator 1.
        assert_eq!(service.send_preferences(slot).await.unwrap(), 2);
        assert!(!service.follow_dependent_roots(EPOCH).await.unwrap());
        assert_eq!(service.send_preferences(slot).await.unwrap(), 0);

        // The next epoch's schedule under another root: validator 0 proposes
        // a later slot of it, validator 1 the same one.
        let moved = Root::repeat_byte(0xee);
        let next = slot + 1 + slots_per_epoch();
        {
            let mut held = world.node.proposers_v2.lock().unwrap();
            let duties = &mut held.iter_mut().find(|(epoch, _)| *epoch == EPOCH + 1);
            let duties = &mut duties.as_mut().unwrap().1;
            duties.dependent_root = moved;
            duties.duties.push(proposer_duty(&world, 0, next + 1));
        }
        move_roots(&world, EPOCH + 1, moved);
        world.node.submitted_pq_preferences.lock().unwrap().clear();
        assert!(service.follow_dependent_roots(EPOCH).await.unwrap());
        assert!(!service.follow_dependent_roots(EPOCH).await.unwrap());
        assert_eq!(service.send_preferences(slot).await.unwrap(), 2);
        assert_eq!(service.send_preferences(slot).await.unwrap(), 0);
        let sent = world.node.submitted_pq_preferences.lock().unwrap().clone();
        let mut sent: Vec<_> = sent
            .iter()
            .map(|one| {
                let message = &one.message;
                (
                    message.proposal_slot,
                    message.validator_index,
                    message.dependent_root,
                )
            })
            .collect();
        sent.sort_unstable();
        assert_eq!(sent, [(next, 1, moved), (next + 1, 0, moved)]);
        // Validator 0 signed for this epoch and the next, validator 1 for its
        // slot under each root.
        assert_eq!((world.next_leaf(0), world.next_leaf(1)), (3, 3));
    }

    /// Two overlapping calls sign a preference once: the second finds it
    /// claimed before the first has taken its leaf.
    #[tokio::test]
    async fn overlapping_calls_spend_one_leaf_per_preference() {
        let slot = EPOCH * slots_per_epoch() + 2;
        let world = world(config(EPOCH), node_for(slot));
        schedule(&world, slot + 1);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        let (first, second) = tokio::join!(
            service.send_preferences(slot),
            service.send_preferences(slot),
        );
        assert_eq!((first.unwrap(), second.unwrap()), (1, 0));
        assert_eq!(world.next_leaf(1), 2);
        assert_eq!(service.send_preferences(slot).await.unwrap(), 0);
        assert_eq!(world.next_leaf(1), 2);
    }

    /// A block whose leaf cannot be reserved (here the key is spent) is a
    /// refused proposal, as one slashing protection judged unsafe is: nothing
    /// is published, and neither the slot nor a leaf is recorded.
    #[tokio::test]
    async fn a_block_whose_leaf_cannot_be_reserved_is_refused() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        let key = world.key(0);
        while key.remaining(&world.protection.lock().unwrap()) > 0 {
            let mut protection = world.protection.lock().unwrap();
            reserve_leaves(
                &mut protection,
                std::slice::from_ref(&key),
                PqSigning::Unslashable,
            )
            .pop()
            .unwrap()
            .unwrap();
        }
        let spent = world.next_leaf(0);
        match service.propose(slot).await {
            Err(Error::ProposalRefused { reason, .. }) => {
                assert!(reason.contains("rotated"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        assert!(world.node.published_blocks.lock().unwrap().is_empty());
        assert!(world.may_propose(0, slot));
        assert_eq!(world.next_leaf(0), spent);
    }

    /// A preference that could not be signed is left to the next call, not
    /// held as if it had been.
    #[tokio::test]
    async fn a_failed_preference_is_given_back() {
        let slot = EPOCH * slots_per_epoch() + 2;
        let world = world(config(EPOCH), node_for(slot));
        schedule(&world, slot + 1);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        let key = world.key(1);
        while key.remaining(&world.protection.lock().unwrap()) > 0 {
            let mut protection = world.protection.lock().unwrap();
            reserve_leaves(
                &mut protection,
                std::slice::from_ref(&key),
                PqSigning::Unslashable,
            )
            .pop()
            .unwrap()
            .unwrap();
        }
        assert_eq!(service.send_preferences(slot).await.unwrap(), 0);
        assert!(service.schedule().preferences.is_empty());
    }

    /// A reorg moved this epoch's dependent root, and the fetch of the new
    /// duties fails: the replaced ones are dropped before it is tried, so
    /// nothing of them is proposed, attested or voted, and the next slot
    /// refreshes the epoch first.
    #[tokio::test]
    async fn a_failed_refresh_after_a_reorg_leaves_none_of_the_replaced_duties() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        assert!(!service.follow_dependent_roots(EPOCH).await.unwrap());

        move_roots(&world, EPOCH, Root::repeat_byte(0xee));
        world
            .node
            .failures
            .lock()
            .unwrap()
            .insert("ptc_duties", "the node is down".to_string());
        assert!(service.follow_dependent_roots(EPOCH).await.is_err());
        assert_eq!(service.refreshed_for(), None);
        assert_eq!(service.propose(slot).await.unwrap(), None);
        assert_eq!(service.attest(slot).await.unwrap(), 0);
        assert_eq!(service.payload_attest(slot).await.unwrap(), 0);
        assert!(world.node.pq_block_requests.lock().unwrap().is_empty());
        assert!(
            world
                .node
                .submitted_pq_attestations
                .lock()
                .unwrap()
                .is_empty()
        );
        for index in 0..2 {
            assert_eq!(world.next_leaf(index), 1);
        }

        // Back: the duties under the new root are fetched and served.
        world.node.failures.lock().unwrap().clear();
        service.refresh(EPOCH).await.unwrap();
        assert_eq!(service.attest(slot).await.unwrap(), 2);
    }

    /// Answers naming different dependent roots are of two branches: asked
    /// again, and refused when they keep disagreeing, whichever answer is
    /// the odd one.
    #[tokio::test]
    async fn duties_whose_answers_name_different_dependent_roots_are_not_taken() {
        for odd in ["attester", "ptc"] {
            let slot = EPOCH * slots_per_epoch() + 3;
            let world = world(config(0), node_for(slot));
            schedule(&world, slot);
            let other = Root::repeat_byte(0xee);
            match odd {
                "attester" => world.node.duties.lock().unwrap()[0].1.dependent_root = other,
                _ => world.node.ptc.lock().unwrap()[0].1.dependent_root = other,
            }
            let service = world.service(world.context());
            match service.refresh(EPOCH).await {
                Err(Error::InconsistentResponse(reason)) => {
                    assert!(reason.contains("different dependent roots"), "{reason}")
                }
                other => panic!("{odd}: {other:?}"),
            }
            assert_eq!(
                world.node.proposer_duties_v2_call_count(),
                DUTY_FETCH_ATTEMPTS,
                "{odd}"
            );
            assert_eq!(service.refreshed_for(), None);
            assert_eq!(service.propose(slot).await.unwrap(), None);
            assert_eq!(service.attest(slot).await.unwrap(), 0);
        }
    }

    /// The attester duties' root is followed beside the proposer duties':
    /// either one moved drops the epoch's duties and fetches them again.
    #[tokio::test]
    async fn a_moved_attester_dependent_root_is_followed_too() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        world.node.duties.lock().unwrap()[0].1.dependent_root = Root::repeat_byte(0xee);
        // The proposer and attester answers now disagree: the epoch's duties
        // are dropped, and not taken again while they do.
        assert!(service.follow_dependent_roots(EPOCH).await.is_err());
        assert_eq!(service.attest(slot).await.unwrap(), 0);
        move_roots(&world, EPOCH, Root::repeat_byte(0xee));
        assert!(service.follow_dependent_roots(EPOCH).await.unwrap());
        assert!(!service.follow_dependent_roots(EPOCH).await.unwrap());
        assert_eq!(service.attest(slot).await.unwrap(), 2);
    }

    /// A reorg moved this epoch's proposer dependent root, and the attester
    /// duties request after it fails: the replaced duties are dropped as the
    /// proposer answer arrives, so the failure leaves none of them to serve,
    /// and the next slot refreshes the epoch first.
    #[tokio::test]
    async fn a_moved_proposer_root_drops_the_duties_before_a_failed_attester_request() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();

        let moved = Root::repeat_byte(0xee);
        for (epoch, duties) in world.node.proposers_v2.lock().unwrap().iter_mut() {
            if *epoch == EPOCH {
                duties.dependent_root = moved;
            }
        }
        world
            .node
            .failures
            .lock()
            .unwrap()
            .insert("attester_duties", "the node is down".to_string());
        let followed = service.follow_dependent_roots(EPOCH).await;
        assert_eq!(service.refreshed_for(), None);
        {
            let schedule = service.schedule();
            assert!(!schedule.proposers.contains_key(&EPOCH));
            assert!(!schedule.attesters.contains_key(&EPOCH));
            assert!(!schedule.ptc.contains_key(&EPOCH));
        }
        assert!(followed.is_err(), "{followed:?}");
        assert_eq!(service.propose(slot).await.unwrap(), None);
        assert_eq!(service.attest(slot).await.unwrap(), 0);
        assert_eq!(service.payload_attest(slot).await.unwrap(), 0);
        assert!(world.node.pq_block_requests.lock().unwrap().is_empty());
        assert!(
            world
                .node
                .submitted_pq_attestations
                .lock()
                .unwrap()
                .is_empty()
        );
        for index in 0..2 {
            assert_eq!(world.next_leaf(index), 1);
        }

        // Back: the duties under the new root are fetched and served.
        world.node.failures.lock().unwrap().clear();
        move_roots(&world, EPOCH, moved);
        service.refresh(EPOCH).await.unwrap();
        assert_eq!(service.attest(slot).await.unwrap(), 2);
    }

    /// At an epoch's start its duties are the last refresh's lookahead. A
    /// refresh for the epoch that finds them replaced (an answer naming
    /// another dependent root) and then fails, whether its answers keep
    /// disagreeing or a request fails after the moved one, drops them: the
    /// slot proposes, attests and votes nothing on them.
    #[tokio::test]
    async fn a_failed_refresh_at_an_epoch_start_drops_its_replaced_lookahead_duties() {
        for case in ["attester", "ptc", "moved, then failed"] {
            let slot = (EPOCH + 1) * slots_per_epoch() + 3;
            let world = world(config(0), node_for(slot));
            schedule(&world, slot);
            let service = world.service(world.context());
            service.refresh(EPOCH).await.unwrap();
            {
                let schedule = service.schedule();
                assert!(schedule.proposers.contains_key(&(EPOCH + 1)), "{case}");
                assert!(
                    schedule
                        .attesters
                        .get(&(EPOCH + 1))
                        .is_some_and(|duties| !duties.is_empty()),
                    "{case}"
                );
            }

            let other = Root::repeat_byte(0xee);
            match case {
                "attester" => {
                    let mut held = world.node.duties.lock().unwrap();
                    let duties = held.iter_mut().find(|(epoch, _)| *epoch == EPOCH + 1);
                    duties.unwrap().1.dependent_root = other;
                }
                "ptc" => {
                    let mut held = world.node.ptc.lock().unwrap();
                    let duties = held.iter_mut().find(|(epoch, _)| *epoch == EPOCH + 1);
                    duties.unwrap().1.dependent_root = other;
                }
                _ => {
                    move_roots(&world, EPOCH + 1, other);
                    world
                        .node
                        .failures
                        .lock()
                        .unwrap()
                        .insert("attester_duties", "the node is down".to_string());
                }
            }
            let refreshed = service.refresh(EPOCH + 1).await;
            {
                let schedule = service.schedule();
                assert!(!schedule.proposers.contains_key(&(EPOCH + 1)), "{case}");
                assert!(!schedule.attesters.contains_key(&(EPOCH + 1)), "{case}");
                assert!(!schedule.ptc.contains_key(&(EPOCH + 1)), "{case}");
            }
            assert_eq!(service.refreshed_for(), None, "{case}");
            assert!(refreshed.is_err(), "{case}: {refreshed:?}");
            assert_eq!(service.propose(slot).await.unwrap(), None, "{case}");
            assert_eq!(service.attest(slot).await.unwrap(), 0, "{case}");
            assert_eq!(service.payload_attest(slot).await.unwrap(), 0, "{case}");
            assert!(
                world.node.pq_block_requests.lock().unwrap().is_empty(),
                "{case}"
            );
            assert!(
                world
                    .node
                    .submitted_pq_attestations
                    .lock()
                    .unwrap()
                    .is_empty(),
                "{case}"
            );
            for index in 0..2 {
                assert_eq!(world.next_leaf(index), 1, "{case}");
            }
        }
    }

    /// A preference some node did not take is owed again, and sent by one
    /// call at a time: a call that finds it being sent leaves it alone.
    #[tokio::test]
    async fn an_owed_preference_is_not_sent_by_two_calls_at_once() {
        let slot = EPOCH * slots_per_epoch() + 2;
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let mut node = node_for(slot);
        node.pq_preference_gate = Some(gate.clone());
        *node.pq_preference_delivery.lock().unwrap() = Some(Delivery::Partly);
        let world = world(config(EPOCH), node);
        schedule(&world, slot + 1);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        let sent = || world.node.submitted_pq_preferences.lock().unwrap().len();

        let first = service.send_preferences(slot);
        let second = async {
            while sent() == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            // The first call's send is under way.
            let second = service.send_preferences(slot).await.unwrap();
            gate.add_permits(1);
            second
        };
        let both = async { tokio::join!(first, second) };
        let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(30), both)
            .await
            .expect("the sends end");
        assert_eq!((first.unwrap(), second), (1, 0));
        assert_eq!(sent(), 1);

        // Delivered only partly: owed again, and sent as it was signed.
        assert_eq!(service.send_preferences(slot).await.unwrap(), 1);
        assert_eq!(sent(), 2);
        assert_eq!(world.next_leaf(1), 2);
        // A send that fails gives it back too.
        world
            .node
            .failures
            .lock()
            .unwrap()
            .insert("submit_pq_proposer_preferences", "down".to_string());
        assert!(service.send_preferences(slot).await.is_err());
        world.node.failures.lock().unwrap().clear();
        *world.node.pq_preference_delivery.lock().unwrap() = None;
        assert_eq!(service.send_preferences(slot).await.unwrap(), 1);
        assert_eq!(service.send_preferences(slot).await.unwrap(), 0);
        assert_eq!(sent(), 3);
    }

    /// A block paying elsewhere than asked is reported unless this proposer's
    /// own preference for the slot, under the schedule's root, announced that
    /// address: one another validator signed for the slot, or one signed
    /// under a root a reorg replaced, does not hide it.
    #[tokio::test]
    async fn only_this_proposers_current_preference_excuses_another_fee_recipient() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        let elsewhere = ExecutionAddress::repeat_byte(0x77);
        let mut block = produced(slot, 0, world.key(0).vrf_proof(slot).unwrap());
        block
            .block
            .body
            .signed_execution_payload_bid
            .message
            .fee_recipient = elsewhere;
        let request_key = world.key(0).request_key();
        let current = Root::repeat_byte(EPOCH as u8);
        let announce = |root: Root, validator_index: ValidatorIndex| {
            let message = gloas::ProposerPreferences {
                dependent_root: root,
                proposal_slot: slot,
                validator_index,
                fee_recipient: elsewhere,
                target_gas_limit: 0,
            };
            let held = Preference::Signed {
                signed: Box::new(pq::SignedProposerPreferences {
                    message,
                    signature: XmssSignature::default(),
                }),
                sent: Sent::Delivered,
                taken: true,
            };
            service.schedule().preferences.insert((slot, root), held);
        };

        assert!(service.check_fee_recipient(&block, &request_key, slot, 0));
        // This proposer's, under a replaced root.
        announce(Root::repeat_byte(0xee), 0);
        assert!(service.check_fee_recipient(&block, &request_key, slot, 0));
        // Another validator's, under the current root.
        announce(current, 1);
        assert!(service.check_fee_recipient(&block, &request_key, slot, 0));
        // This proposer's, under the current root.
        announce(current, 0);
        assert!(!service.check_fee_recipient(&block, &request_key, slot, 0));
    }

    /// A recorder of the duties alone, and where its records go.
    async fn duty_recorder() -> (Collector, Arc<Recorder>) {
        let collector = Collector::start().await;
        let selectors = Selectors {
            orbit: true,
            ..Selectors::default()
        };
        let params = test_collector::params(Role::ValidatorClient, selectors, [1, 2, 3, 4]);
        let recorder = Recorder::start(collector.config(&params)).unwrap();
        (collector, recorder)
    }

    /// `slot`'s closures among what `collector` received: the revision, the
    /// outcome, the reason, the closing cause, and the block root and
    /// publication time as they are reported.
    fn closures(
        collector: &Collector,
        recorder: &Recorder,
        slot: Slot,
    ) -> Vec<(u64, String, String, String, String, String)> {
        let records = collector.records();
        assert!(
            records
                .iter()
                .all(|record| record.process_id == recorder.process_id())
        );
        records
            .iter()
            .filter(|record| record.event_name == "eth.orbit.duty_completed")
            .map(|record| &record.data)
            .filter(|data| data["slot"] == slot)
            .map(|data| {
                let said = |value: &serde_json::Value| {
                    let text = value.as_str().or_else(|| value["missing"].as_str());
                    text.expect("a value or why there is none").to_owned()
                };
                (
                    data["revision"].as_u64().unwrap(),
                    said(&data["outcome"]),
                    said(&data["reason"]),
                    said(&data["closed"]["cause"]),
                    said(&data["block_root"]),
                    said(&data["published_at"]),
                )
            })
            .collect()
    }

    fn closure(
        revision: u64,
        ending: [&str; 3],
        block_root: &str,
        published_at: &str,
    ) -> (u64, String, String, String, String, String) {
        let [outcome, reason, cause] = ending.map(str::to_owned);
        (
            revision,
            outcome,
            reason,
            cause,
            block_root.to_owned(),
            published_at.to_owned(),
        )
    }

    #[test]
    fn a_service_reports_to_the_recorder_installed_before_it() {
        test_collector::run_alone("pq::duties::tests::a_service_takes_up_the_installed_recorder");
    }

    /// The client starts the process's recorder and then builds its services:
    /// a service built so reports its duties with nothing more said.
    #[tokio::test]
    #[ignore = "installs the process's measurement recorder; `a_service_reports_to_the_recorder_installed_before_it` runs it"]
    async fn a_service_takes_up_the_installed_recorder() {
        use ethlambda_telemetry::pq_events;

        let slot = EPOCH * slots_per_epoch() + 5;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let collector = Collector::start().await;
        let selectors = Selectors {
            orbit: true,
            ..Selectors::default()
        };
        let params = test_collector::params(Role::ValidatorClient, selectors, [1, 2, 3, 4]);
        pq_events::start(collector.config(&params)).unwrap();
        let recorder = orbit::installed().expect("just installed");
        let service = world.service(world.context());
        service.refresh(EPOCH).await.unwrap();
        let root = service.propose(slot).await.unwrap().expect("a block");
        pq_events::shutdown(std::time::Duration::from_secs(5)).await;
        let root = encode_hex(&root.0);
        assert_eq!(
            closures(&collector, &recorder, slot),
            [closure(
                0,
                ["unknown", "none", "expired"],
                &root,
                "not_exposed"
            )]
        );
    }

    /// The duty's record never says more of the block's publication than the
    /// beacon nodes did. A node that took the block has not heard from its
    /// network, and one that gave no answer may have published it: both leave
    /// the outcome unknown. It failed only when every node asked refused it.
    /// The signed root is there each time, to find the node's own record by.
    #[tokio::test]
    async fn a_duty_reports_no_more_of_its_block_than_the_nodes_answered() {
        const UNKNOWN: [&str; 3] = ["unknown", "none", "expired"];
        const REFUSED: [&str; 3] = ["failed", "publication", "resolved"];
        let node = MockBeaconNode::default;
        let silent = || node().failing_call("publish_block", "connection reset");
        // How the first node answers the block, how the second does, and what
        // the duty can say, whether the block goes to one after the other or
        // to both at once.
        type Publish = fn(MockBeaconNode) -> MockBeaconNode;
        let takes: Publish = |node| node;
        let refuses: Publish = |node| node.with_refused_publish(400);
        let breaks: Publish = |node| node.with_refused_publish(500);
        let lost: Publish = |node| node.with_refused_publish(504);
        let no_answer: Publish = |node| node.failing_call("publish_block", "connection reset");
        let cases: [(&str, Publish, Option<MockBeaconNode>, [&str; 3]); 9] = [
            ("accepted", takes, None, UNKNOWN),
            ("refused with a 400", refuses, None, REFUSED),
            ("refused with a 500", breaks, None, REFUSED),
            ("a gateway's 504", lost, None, UNKNOWN),
            ("no answer", no_answer, None, UNKNOWN),
            (
                "both refuse",
                refuses,
                Some(node().with_refused_publish(503)),
                REFUSED,
            ),
            (
                "no answer, then a refusal",
                no_answer,
                Some(node().with_refused_publish(400)),
                UNKNOWN,
            ),
            (
                "a refusal, then no answer",
                refuses,
                Some(silent()),
                UNKNOWN,
            ),
            ("a refusal, then accepted", refuses, Some(node()), UNKNOWN),
        ];
        let slot = EPOCH * slots_per_epoch() + 5;
        for (index, (case, first, second, ending)) in cases.into_iter().enumerate() {
            let world = world(config(0), node_for(slot));
            schedule(&world, slot);
            let context = Arc::new(world.context());
            let World {
                _dir,
                keys,
                protection,
                node,
                ..
            } = world;
            let first = first(Arc::into_inner(node).expect("the one handle"));
            let nodes = std::iter::once(first).chain(second).collect();
            let broadcast: Broadcast = (index % 2 == 1)
                .then_some(BroadcastTopic::Blocks)
                .into_iter()
                .collect();
            let fallback = FallbackBeaconNode::new(nodes).with_broadcast(broadcast);
            let (collector, recorder) = duty_recorder().await;
            let service = PqDutyService::new(
                Arc::new(fallback),
                keys,
                context,
                protection,
                Arc::new(settings(Some(ExecutionAddress::repeat_byte(0x5a)))),
            )
            .with_recorder(recorder.clone());
            service.refresh(EPOCH).await.unwrap();
            let proposed = service.propose(slot).await;
            let accepted = case.ends_with("accepted");
            assert_eq!(proposed.is_ok(), accepted, "{case}: {proposed:?}");

            recorder.close_open_work();
            assert!(recorder.shutdown(std::time::Duration::from_secs(5)).await);
            collector.dump(&format!("vc-submission-{index}"));
            let closures = closures(&collector, &recorder, slot);
            let root = closures[0].4.clone();
            assert!(root.starts_with("0x") && root.len() == 66, "{case}: {root}");
            if let Ok(proposed) = proposed {
                assert_eq!(root, encode_hex(&proposed.unwrap().0), "{case}");
            }
            let published_at = if ending == REFUSED {
                "not_reached"
            } else {
                "not_exposed"
            };
            assert_eq!(
                closures,
                [closure(0, ending, &root, published_at)],
                "{case}: one closure"
            );
        }
    }

    /// A chain that starts at PQ lists a proposer for its genesis slot, which
    /// holds the genesis block: no proposal is asked for there, while the
    /// epoch's later slots are kept.
    #[tokio::test]
    async fn the_genesis_slot_is_never_proposed_at() {
        let world = world(config(0), node_for(0));
        for epoch in [0, 1] {
            let first = epoch * slots_per_epoch();
            world.node.proposers_v2.lock().unwrap().push((
                epoch,
                ProposerDuties {
                    dependent_root: Root::repeat_byte(0x0e),
                    duties: vec![
                        proposer_duty(&world, 0, first),
                        proposer_duty(&world, 0, first + 1),
                    ],
                },
            ));
            world.node.duties.lock().unwrap().push((
                epoch,
                AttesterDuties {
                    dependent_root: Root::repeat_byte(0x0e),
                    duties: Vec::new(),
                },
            ));
            world.node.ptc.lock().unwrap().push((
                epoch,
                PtcDuties {
                    dependent_root: Root::repeat_byte(0x0e),
                    duties: Vec::new(),
                },
            ));
        }
        let service = world.service(world.context());
        service.refresh(0).await.unwrap();
        let held = |epoch: Epoch| -> Vec<Slot> {
            service.schedule().proposers[&epoch]
                .1
                .iter()
                .map(|duty| duty.slot)
                .collect()
        };
        let next = slots_per_epoch();
        assert_eq!(held(0), [1]);
        assert_eq!(held(1), [next, next + 1]);
        assert_eq!(service.propose(GENESIS_SLOT).await.unwrap(), None);
        assert!(world.node.pq_block_requests.lock().unwrap().is_empty());
    }

    /// A node that names the attempt that built the block and its publication
    /// of it closes the duty on that: published at the node's invocation when
    /// the network accepted it, failed when it did not. The requests name the
    /// revision the proposal serves.
    #[tokio::test]
    async fn a_duty_closes_on_the_publication_the_node_names() {
        use ethlambda_telemetry::pq_events::{Point, link::PublicationOutcome};

        const NODE: &str = "8b888888-8888-4888-8888-888888888888";
        let attempt = Reference {
            process_id: NODE.into(),
            id: "41".into(),
        };
        let invoked = Point {
            process_id: NODE.into(),
            unix_ns: "1800000000061000000".into(),
            mono_ns: "200061000000".into(),
        };
        let slot = EPOCH * slots_per_epoch() + 5;
        for (outcome, ending, published_at) in [
            (
                PublicationOutcome::Accepted,
                ["published", "none", "resolved"],
                invoked.unix_ns.as_str(),
            ),
            (
                PublicationOutcome::Failed,
                ["failed", "publication", "resolved"],
                "not_reached",
            ),
        ] {
            let evidence = PublicationEvidence {
                publication: Reference {
                    process_id: NODE.into(),
                    id: "83".into(),
                },
                invoked: (outcome == PublicationOutcome::Accepted).then_some(invoked.clone()),
                outcome,
            };
            let world = world(
                config(0),
                node_for(slot).with_publication_evidence(evidence.clone()),
            );
            schedule(&world, slot);
            if let Some(block) = world.node.pq_blocks.lock().unwrap().get_mut(&slot) {
                block.attempt = Some(attempt.clone());
            }
            let (collector, recorder) = duty_recorder().await;
            let service = world
                .service(world.context())
                .with_recorder(recorder.clone());
            service.refresh(EPOCH).await.unwrap();
            let root = service.propose(slot).await.unwrap().expect("a block");
            recorder.close_open_work();
            assert!(recorder.shutdown(std::time::Duration::from_secs(5)).await);

            collector.dump("vc-published");
            let records = collector.records();
            let scheduled = records
                .iter()
                .find(|record| record.event_name == "eth.orbit.duty_scheduled")
                .map(|record| record.data.clone())
                .unwrap();
            let named = world.node.measured_duties.lock().unwrap().clone();
            let requested = world.node.pq_block_requests.lock().unwrap().clone();
            assert_eq!(named.len(), 1);
            assert_eq!(serde_json::json!(named[0].duty), scheduled["duty"]);
            assert_eq!(requested[0].duty.as_ref(), Some(&named[0]));
            let completed = records
                .iter()
                .find(|record| record.event_name == "eth.orbit.duty_completed")
                .map(|record| record.data.clone())
                .unwrap();
            let said = |value: &serde_json::Value| {
                value
                    .as_str()
                    .or_else(|| value["missing"].as_str())
                    .or_else(|| value["unix_ns"].as_str())
                    .unwrap()
                    .to_owned()
            };
            assert_eq!(
                [
                    said(&completed["outcome"]),
                    said(&completed["reason"]),
                    said(&completed["closed"]["cause"]),
                    said(&completed["published_at"]),
                ],
                [ending[0], ending[1], ending[2], published_at].map(str::to_owned)
            );
            assert_eq!(completed["proposal_attempt"], serde_json::json!(attempt));
            assert_eq!(
                completed["cl_publication"],
                serde_json::json!(evidence.publication)
            );
            assert_eq!(completed["block_root"], encode_hex(&root.0));
        }
    }

    /// A reorg that moves the schedule while the signed block is on its way:
    /// the revision the proposal began is superseded, keeping the root it
    /// signed, and the one that replaced it is not closed by that proposal.
    #[tokio::test]
    async fn a_proposal_overtaken_by_a_reorg_leaves_the_next_revision_open() {
        let slot = EPOCH * slots_per_epoch() + 5;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let (collector, recorder) = duty_recorder().await;
        let service = world
            .service(world.context())
            .with_recorder(recorder.clone());
        service.refresh(EPOCH).await.unwrap();

        world
            .node
            .set_hang(Some(std::time::Duration::from_millis(300)));
        let reorg = async {
            while world.node.hung_calls_to("publish_block") == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            move_roots(&world, EPOCH, Root::repeat_byte(0xee));
            service.refresh(EPOCH).await.unwrap();
        };
        let (proposed, ()) = tokio::join!(service.propose(slot), reorg);
        proposed.expect_err("the node never answered");
        // The slot goes by with the new revision never served.
        recorder.orbit_duties_expired_before(slot + 1);
        recorder.close_open_work();
        assert!(recorder.shutdown(std::time::Duration::from_secs(5)).await);

        collector.dump("vc-reorg");
        let closures = closures(&collector, &recorder, slot);
        let root = closures[0].4.clone();
        assert!(root.starts_with("0x"), "{root}");
        assert_eq!(
            closures,
            [
                closure(0, ["superseded", "reorg", "resolved"], &root, "not_exposed"),
                closure(
                    1,
                    ["unknown", "none", "expired"],
                    "not_reached",
                    "not_reached"
                ),
            ]
        );
    }

    /// A reorg moves the epoch's dependent root and the fetch that would
    /// replace the duties fails: the measured duty is cancelled by the reorg
    /// as it is dropped, not left open on the replaced schedule. A later
    /// fetch that names it again schedules a new duty, which the proposal
    /// closes.
    #[tokio::test]
    async fn a_moved_root_cancels_its_measured_duty_before_a_failed_refetch() {
        let slot = EPOCH * slots_per_epoch() + 3;
        let world = world(config(0), node_for(slot));
        schedule(&world, slot);
        let (collector, recorder) = duty_recorder().await;
        let service = world
            .service(world.context())
            .with_recorder(recorder.clone());
        service.refresh(EPOCH).await.unwrap();
        let completed = || {
            recorder
                .snapshot()
                .event(Event::OrbitDutyCompleted)
                .generated
        };

        let moved = Root::repeat_byte(0xee);
        for (epoch, duties) in world.node.proposers_v2.lock().unwrap().iter_mut() {
            if *epoch == EPOCH {
                duties.dependent_root = moved;
            }
        }
        world
            .node
            .failures
            .lock()
            .unwrap()
            .insert("attester_duties", "the node is down".to_string());
        assert!(service.follow_dependent_roots(EPOCH).await.is_err());
        assert_eq!(completed(), 1, "cancelled with no fetch through");

        world.node.failures.lock().unwrap().clear();
        move_roots(&world, EPOCH, moved);
        service.refresh(EPOCH).await.unwrap();
        let root = service.propose(slot).await.unwrap().expect("a block");
        recorder.close_open_work();
        assert!(recorder.shutdown(std::time::Duration::from_secs(5)).await);

        collector.dump("vc-invalidated");
        let root = encode_hex(&root.0);
        assert_eq!(
            closures(&collector, &recorder, slot),
            [
                closure(
                    0,
                    ["cancelled", "reorg", "resolved"],
                    "not_reached",
                    "not_reached"
                ),
                closure(0, ["unknown", "none", "expired"], &root, "not_exposed"),
            ]
        );
        let scheduled: Vec<serde_json::Value> = collector
            .records()
            .iter()
            .filter(|record| record.event_name == "eth.orbit.duty_scheduled")
            .filter(|record| record.data["slot"] == slot)
            .map(|record| record.data["duty"].clone())
            .collect();
        assert_eq!(scheduled.len(), 2);
        assert_ne!(scheduled[0], scheduled[1], "a new duty, not a revision");
    }

    /// A duty reports a construction once the proposal asked the node for its
    /// block, whatever closes it, even with no block back yet (the slot's end
    /// while `produceBlockV3` is out); a proposal that stopped before asking
    /// (slashing protection already holds the slot) reached none.
    #[tokio::test]
    async fn a_duty_reports_a_construction_only_once_the_node_was_asked() {
        let slot = EPOCH * slots_per_epoch() + 5;
        let attempt = |collector: &Collector| -> Vec<String> {
            collector
                .records()
                .iter()
                .filter(|record| record.event_name == "eth.orbit.duty_completed")
                .filter(|record| record.data["slot"] == slot)
                .map(|record| {
                    let data = &record.data;
                    let ending = [&data["outcome"], &data["reason"]].map(|v| v.as_str().unwrap());
                    let attempt = data["proposal_attempt"]["missing"].as_str().unwrap();
                    format!("{}/{} {attempt}", ending[0], ending[1])
                })
                .collect()
        };

        // Refused by slashing protection, before the node is asked.
        let refused = world(config(0), node_for(slot));
        schedule(&refused, slot);
        let key = refused.key(0).request_key();
        let recorded = refused
            .protection
            .lock()
            .unwrap()
            .check_and_record_block(&key, slot)
            .unwrap();
        assert!(recorded.is_ok());
        let (collector, recorder) = duty_recorder().await;
        let service = refused
            .service(refused.context())
            .with_recorder(recorder.clone());
        service.refresh(EPOCH).await.unwrap();
        service.propose(slot).await.expect_err("already proposed");
        assert!(refused.node.pq_block_requests.lock().unwrap().is_empty());
        recorder.close_open_work();
        assert!(recorder.shutdown(std::time::Duration::from_secs(5)).await);
        assert_eq!(attempt(&collector), ["failed/signing not_reached"]);

        // The node is asked and holds the request past the slot's end.
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let world = world(config(0), node_for(slot).with_produce_gate(gate));
        schedule(&world, slot);
        let (collector, recorder) = duty_recorder().await;
        let service = world
            .service(world.context())
            .with_recorder(recorder.clone());
        service.refresh(EPOCH).await.unwrap();
        let asked = world.node.produce_entered.clone();
        tokio::select! {
            proposed = service.propose(slot) => panic!("produce is held: {proposed:?}"),
            () = asked.notified() => {}
        }
        recorder.orbit_duties_missed(slot, 1_000);
        recorder.close_open_work();
        assert!(recorder.shutdown(std::time::Duration::from_secs(5)).await);
        assert_eq!(
            attempt(&collector),
            ["missed_deadline/deadline not_exposed"]
        );
    }

    /// The slot ends while the payload of a block the node already took is
    /// still being revealed: the block's duty was over before that, so it is
    /// no missed deadline and keeps its root. One cut off before its block was
    /// produced is.
    #[tokio::test]
    async fn a_slow_reveal_does_not_miss_a_submitted_blocks_deadline() {
        let slot = EPOCH * slots_per_epoch() + 5;
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let node = node_for(slot).with_envelope_publish_gate(gate);
        let world = world(config(0), node);
        schedule(&world, slot);
        let (collector, recorder) = duty_recorder().await;
        let service = world
            .service(world.context())
            .with_recorder(recorder.clone());
        service.refresh(EPOCH).await.unwrap();

        let revealing = world.node.envelope_publish_entered.clone();
        tokio::select! {
            proposed = service.propose(slot) => panic!("the reveal is held: {proposed:?}"),
            () = revealing.notified() => {}
        }
        // Over as soon as the node answered, the reveal still out.
        let closed = recorder
            .snapshot()
            .event(Event::OrbitDutyCompleted)
            .generated;
        assert_eq!(closed, 1);
        // What the duty loop does when the slot's time is up.
        recorder.orbit_duties_missed(slot, 1_000);
        let ahead = slot + slots_per_epoch();
        recorder.orbit_duties_missed(ahead, 2_000);
        recorder.close_open_work();
        assert!(recorder.shutdown(std::time::Duration::from_secs(5)).await);

        collector.dump("vc-slow-reveal");
        assert_eq!(world.node.published_blocks.lock().unwrap().len(), 1);
        let of = |slot| closures(&collector, &recorder, slot);
        let root = of(slot)[0].4.clone();
        assert!(root.starts_with("0x"), "{root}");
        assert_eq!(
            of(slot),
            [closure(
                0,
                ["unknown", "none", "expired"],
                &root,
                "not_exposed"
            )]
        );
        assert_eq!(
            of(ahead),
            [closure(
                0,
                ["missed_deadline", "deadline", "resolved"],
                "not_reached",
                "not_reached"
            )]
        );
    }
}
