//! The `orbit` profile (`spec/orbit.md`): Orbit proposal duties, attestation
//! packing and block signature verification.
//!
//! - On `ethlambda beacon`: one `eth.orbit.proposal_attempt` per PQ block
//!   construction ([`ProposalAttempt`]), with the packer's own counts, and one
//!   `eth.orbit.block_verification` per PQ block import that can verify the
//!   ordinary attestation signatures ([`Verification`]).
//! - On `ethlambda validator`: `eth.orbit.duty_scheduled` and
//!   `eth.orbit.duty_completed` for each local proposal duty revision
//!   ([`Recorder::orbit_duties_committed`] and the closures beside it).
//!
//! The profile covers PQ blocks only. Its context names the fork digest of the
//! slots it covers, which a blob schedule entry changes within the fork, so
//! each record refers to the context in force at its own slot. A process that
//! adopts another fork schedule while it runs hands its digests over
//! ([`schedule_changed`]), and a digest it had no context for takes a new one.
//!
//! Tracking is bounded: [`MAX_TRACKED_DUTIES`] duties and
//! [`MAX_TRACKED_PROPOSAL_ATTEMPTS`] constructions at once, whatever is asked
//! of the process, with what is refused counted as lost. A duty or a
//! construction the telemetry cannot track is served and built all the same.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use serde_json::{Value, json};

use super::{
    ContextChain, Event, LossReason, Point, Profile, Recorder, Reference, Role, Stamp,
    budget::{Budget, Permit},
    cl::{CausalAttempt, hook},
    global, hex,
    link::{DutyRevision, PublicationEvidence, PublicationOutcome},
    missing, point_or,
};

/// Whether the `orbit` profile's hooks emit.
#[inline]
pub fn is_enabled() -> bool {
    super::is_enabled(Profile::Orbit)
}

fn recorder() -> Option<&'static Arc<Recorder>> {
    global(Profile::Orbit)
}

/// The installed recorder, while the profile is on: what the validator
/// client's duty service reports its duties to.
pub fn installed() -> Option<Arc<Recorder>> {
    recorder().cloned()
}

/// Proposal duties tracked at once, and closed ones remembered.
pub const MAX_TRACKED_DUTIES: usize = 4_096;
/// Block constructions tracked at once.
pub const MAX_TRACKED_PROPOSAL_ATTEMPTS: usize = 256;

/// The effective signature caps of a PQ block, read from the active chain
/// configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureLimits {
    /// `MAX_ATTESTATION_SIGNATURES_PER_BLOCK`: ordinary attestation and
    /// attester-slashing signatures together.
    pub total: u64,
    /// `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK`.
    pub orbit: u64,
    /// `MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`.
    pub attester_slashing: u64,
    /// The size of one XMSS signature, in bytes.
    pub xmss_signature_bytes: u64,
}

/// The Orbit contexts' chain settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainParams {
    /// Every fork digest a PQ block can be published under, with the first
    /// slot of the epoch it takes effect at, in slot order.
    pub digests: Vec<(u64, [u8; 4])>,
    pub limits: SignatureLimits,
}

/// The `eth.orbit.context` payload a process of `role` announces for the
/// slots under `fork_digest`.
pub fn context_data(
    chain: &ContextChain,
    fork_digest: [u8; 4],
    limits: &SignatureLimits,
    role: Role,
) -> Value {
    let not_here = |what: &str| {
        hook(
            "not_applicable",
            &format!("This process runs no {what}: see the paired process's context."),
        )
    };
    let hooks = match role {
        Role::BeaconNode => json!({
            "duty": hook("not_applicable", hooks::BN_DUTY),
            "packing": hook("available", hooks::PACKING),
            "verification": hook("available", hooks::VERIFICATION),
        }),
        Role::ValidatorClient => json!({
            "duty": hook("available", hooks::VC_DUTY),
            "packing": not_here("block construction"),
            "verification": not_here("block verification"),
        }),
    };
    json!({
        "chain": chain.chain_json(),
        "fork_digest": hex(&fork_digest),
        "client_revision": chain.client_revision,
        "instrumentation_revision": INSTRUMENTATION_REVISION,
        "deployment_ref": chain.deployment_ref,
        "clock": ContextChain::clock_json(),
        "hooks": hooks,
        "signature_limits": {
            "total": limits.total,
            "orbit": limits.orbit,
            "attester_slashing": limits.attester_slashing,
            "xmss_signature_bytes": limits.xmss_signature_bytes,
        },
    })
}

/// What builds the `orbit` context of a fork digest: everything in it but
/// the digest is fixed for the life of the process.
#[derive(Clone, Debug)]
pub struct ContextSource {
    chain: ContextChain,
    limits: SignatureLimits,
    role: Role,
    /// The service's default name, which every context ID starts with.
    base: &'static str,
}

impl ContextSource {
    pub fn new(
        chain: ContextChain,
        limits: SignatureLimits,
        role: Role,
        base: &'static str,
    ) -> Self {
        Self {
            chain,
            limits,
            role,
            base,
        }
    }

    /// The ID of the context of `fork_digest`: one per digest, whenever the
    /// process learns of it.
    pub fn id(&self, fork_digest: [u8; 4]) -> String {
        format!("{}-orbit-{}", self.base, hex(&fork_digest))
    }

    /// The `eth.orbit.context` payload of `fork_digest`.
    pub fn data(&self, fork_digest: [u8; 4]) -> Value {
        context_data(&self.chain, fork_digest, &self.limits, self.role)
    }
}

/// [`Recorder::orbit_schedule_changed`] on the installed recorder.
pub fn schedule_changed(digests: &[(u64, [u8; 4])]) {
    if let Some(recorder) = recorder() {
        recorder.orbit_schedule_changed(digests);
    }
}

pub(crate) const INSTRUMENTATION_REVISION: &str = "ethlambda eth.telemetry/0.6 registry 0.19.0; orbit on orb-devnet-0, duties linked to the beacon node's attempt and publication";

// ---------------------------------------------------------------------------
// Beacon node: construction and packing
// ---------------------------------------------------------------------------

/// What one packer call observed (`spec/orbit.md`, "Construction and
/// packing"), in the packer's own counting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Packing {
    /// Around the attester-slashing budget and the attestation packer.
    pub started: Option<Stamp>,
    pub finished: Option<Stamp>,
    /// The packer returned a result (`false`: it failed).
    pub completed: bool,
    /// `None`: it failed before it assessed any candidate.
    pub eligible: Option<Eligible>,
    /// Ordinary signatures in the packed result, by target-epoch role.
    pub selected_core: u64,
    pub selected_orbit: u64,
    /// Signatures of both indexed sides of the attester slashings chosen.
    /// `None`: it failed before they were counted.
    pub attester_slashing_selected: Option<u64>,
    /// The ordinary signature limit the packer applied. `None`: it failed
    /// before there was one.
    pub ordinary_limit: Option<u64>,
}

/// Distinct candidates the packer assessed as valid and useful, by
/// target-epoch role.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Eligible {
    pub core: u64,
    pub orbit: u64,
    /// Whether every candidate of the snapshot was assessed (`snapshot`), or
    /// a cap left some unassessed (`examined`).
    pub complete: bool,
}

/// How a construction attempt resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptEnd {
    /// A block came out of construction.
    Built,
    /// Construction failed (state preparation, the payload, assembly).
    FailedConstruction,
}

/// What a construction has established so far.
#[derive(Debug, Default)]
struct Progress {
    proposer_index: Option<u64>,
    parent_root: Option<[u8; 32]>,
    /// When the packer's input snapshot was taken: the instant the vote pool
    /// was copied, the last of the pools read.
    selection_cut: Option<Stamp>,
    packing: PackingProgress,
}

#[derive(Debug, Default)]
enum PackingProgress {
    #[default]
    NotReached,
    /// A packer call runs, and none has returned.
    Running(Stamp),
    /// The last packer call to return.
    Returned(Packing),
}

#[derive(Debug)]
struct SharedProgress {
    progress: Mutex<Progress>,
    /// The construction's entry of the attempt budget: held until the last
    /// task that can write here is done, which an abandoned request does not
    /// end.
    _permit: Permit,
}

/// Where a construction's steps, wherever they run, note what they establish
/// the moment they do, so an attempt that fails or is abandoned later still
/// reports it.
#[derive(Clone, Debug)]
pub struct Construction(Arc<SharedProgress>);

impl Construction {
    fn progress(&self) -> MutexGuard<'_, Progress> {
        self.0
            .progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The block builds on `parent_root`.
    pub fn parent_chosen(&self, parent_root: [u8; 32]) {
        self.progress().parent_root = Some(parent_root);
    }

    /// The slot's proposer is known.
    pub fn proposer_known(&self, proposer_index: u64) {
        self.progress().proposer_index = Some(proposer_index);
    }

    /// The packer's input was fixed at `at`: every pool it packs from had
    /// been copied by then, and nothing that arrives later reaches it. A
    /// construction reads its pools once, so the first reading stands.
    pub fn input_fixed(&self, at: Stamp) {
        self.progress().selection_cut.get_or_insert(at);
    }

    /// A packer call starts. One that returned before it stays what the
    /// attempt reports until this one does.
    pub fn packing_started(&self, at: Stamp) {
        let mut progress = self.progress();
        if matches!(progress.packing, PackingProgress::NotReached) {
            progress.packing = PackingProgress::Running(at);
        }
    }

    /// A packer call returned: the last one to is what the attempt reports.
    pub fn packed(&self, packing: Packing) {
        self.progress().packing = PackingProgress::Returned(packing);
    }
}

/// One PQ block construction for a proposal, from the request's start to its
/// resolution. Emitted once: by [`ProposalAttempt::finish`], or by its `Drop`
/// as cancelled when the request is abandoned (its future dropped).
#[derive(Debug)]
pub struct ProposalAttempt {
    recorder: Arc<Recorder>,
    attempt: Reference,
    slot: u64,
    /// The validator client's duty revision the request named.
    duty: Option<DutyRevision>,
    candidate_root: Option<[u8; 32]>,
    construction: Construction,
    closed: bool,
}

impl Recorder {
    /// Construction for `slot` starts. `None`, the attempt counted lost, when
    /// [`MAX_TRACKED_PROPOSAL_ATTEMPTS`] are tracked already.
    pub fn orbit_proposal_attempt(self: &Arc<Self>, slot: u64) -> Option<ProposalAttempt> {
        let Some(permit) = self.orbit.attempts.reserve() else {
            self.record_observation_losses(Event::OrbitProposalAttempt, LossReason::Capacity, 1);
            return None;
        };
        Some(ProposalAttempt {
            recorder: self.clone(),
            attempt: self.reference(),
            slot,
            duty: None,
            candidate_root: None,
            construction: Construction(Arc::new(SharedProgress {
                progress: Mutex::default(),
                _permit: permit,
            })),
            closed: false,
        })
    }
}

impl ProposalAttempt {
    /// Construction for `slot` starts, on the installed recorder.
    pub fn start(slot: u64) -> Option<Self> {
        recorder()?.orbit_proposal_attempt(slot)
    }

    pub fn reference(&self) -> &Reference {
        &self.attempt
    }

    /// Where the construction's own steps note what they establish.
    pub fn construction(&self) -> Construction {
        self.construction.clone()
    }

    /// The completed unsigned candidate's root, as the construction path
    /// computed it.
    pub fn set_candidate_root(&mut self, root: [u8; 32]) {
        self.candidate_root = Some(root);
    }

    /// The request named the validator client's duty revision it serves
    /// ([`super::link::DUTY_HEADER`]).
    pub fn serves(&mut self, duty: DutyRevision) {
        self.duty = Some(duty);
    }

    /// Emit the record. Whether it was queued: only then may an answer name
    /// it.
    pub fn finish(mut self, end: AttemptEnd) -> bool {
        self.close(Some(end))
    }

    /// Emit the record: `end` is `None` for an abandoned request.
    fn close(&mut self, end: Option<AttemptEnd>) -> bool {
        self.closed = true;
        let (proposer_index, parent_root, packing) = {
            let progress = self.construction.progress();
            let cut = progress.selection_cut;
            let packing = match &progress.packing {
                PackingProgress::NotReached => packing_not_reached(),
                PackingProgress::Running(started) => packing_running(&self.recorder, *started, cut),
                PackingProgress::Returned(packing) => packing_json(&self.recorder, packing, cut),
            };
            (progress.proposer_index, progress.parent_root, packing)
        };
        let Some(proposer_index) = proposer_index else {
            // The proposer is a required field: an attempt that ended before
            // it was known has no record.
            self.recorder.record_observation_losses(
                Event::OrbitProposalAttempt,
                LossReason::Other,
                1,
            );
            return false;
        };
        let at = self.recorder.point();
        let (outcome, reason) = match end {
            Some(AttemptEnd::Built) => ("built", "none"),
            Some(AttemptEnd::FailedConstruction) => ("failed", "construction"),
            None => ("cancelled", "other"),
        };
        let candidate_marker = if end == Some(AttemptEnd::Built) {
            "not_exposed"
        } else {
            "not_reached"
        };
        let duty = self
            .duty
            .as_ref()
            .map_or_else(|| missing("not_exposed"), |duty| json!(duty));
        let data = json!({
            "attempt": self.attempt,
            "duty": duty,
            "slot": self.slot,
            "proposer_index": proposer_index,
            "closed": { "at": at, "cause": "resolved" },
            "outcome": outcome,
            "reason": reason,
            "candidate_root": root_or(self.candidate_root, candidate_marker),
            "packing": packing,
            "parent_root": root_or(parent_root, "not_reached"),
        });
        self.recorder.emit_at_slot(
            Event::OrbitProposalAttempt,
            Profile::Orbit,
            self.slot,
            &at,
            data,
        )
    }
}

impl Drop for ProposalAttempt {
    /// A request abandoned before it resolved (its future dropped): the
    /// construction was cancelled.
    fn drop(&mut self) {
        if !self.closed {
            self.close(None);
        }
    }
}

fn root_or(root: Option<[u8; 32]>, marker: &str) -> Value {
    root.map_or_else(|| missing(marker), |root| json!(hex(&root)))
}

fn count_or(count: Option<u64>, marker: &str) -> Value {
    count.map_or_else(|| missing(marker), |count| json!(count))
}

fn roles(core: Value, orbit: Value) -> Value {
    json!({ "core": core, "orbit": orbit })
}

fn packing_not_reached() -> Value {
    let not_reached = || missing("not_reached");
    json!({
        "selection_cut": not_reached(),
        "started": not_reached(),
        "finished": not_reached(),
        "outcome": "not_reached",
        "eligible": { "scope": "not_reached", "core": not_reached(), "orbit": not_reached() },
        "selected": roles(not_reached(), not_reached()),
        "attester_slashing": { "reserved": missing("not_applicable"), "selected": not_reached() },
        "ordinary_limit": not_reached(),
    })
}

/// The packer's input snapshot instant, once a packer call ran on it.
fn selection_cut(recorder: &Recorder, cut: Option<Stamp>) -> Value {
    let point = cut.map(|cut| recorder.point_at(cut));
    point_or(point.as_ref(), "not_exposed")
}

/// A packer call still running when its attempt was abandoned: it started,
/// and nothing it counts is known.
fn packing_running(recorder: &Recorder, started: Stamp, cut: Option<Stamp>) -> Value {
    let not_exposed = || missing("not_exposed");
    json!({
        "selection_cut": selection_cut(recorder, cut),
        "started": recorder.point_at(started),
        "finished": missing("not_reached"),
        "outcome": "unknown",
        "eligible": { "scope": "not_exposed", "core": not_exposed(), "orbit": not_exposed() },
        "selected": roles(missing("not_reached"), missing("not_reached")),
        "attester_slashing": { "reserved": missing("not_applicable"), "selected": not_exposed() },
        "ordinary_limit": not_exposed(),
    })
}

fn packing_json(recorder: &Recorder, packing: &Packing, cut: Option<Stamp>) -> Value {
    let point = |stamp: Option<Stamp>| {
        let point = stamp.map(|stamp| recorder.point_at(stamp));
        point_or(point.as_ref(), "not_exposed")
    };
    let (outcome, selected) = if packing.completed {
        (
            "completed",
            roles(json!(packing.selected_core), json!(packing.selected_orbit)),
        )
    } else {
        (
            "failed",
            roles(missing("not_reached"), missing("not_reached")),
        )
    };
    let eligible = match packing.eligible {
        Some(eligible) => json!({
            "scope": if eligible.complete { "snapshot" } else { "examined" },
            "core": eligible.core,
            "orbit": eligible.orbit,
        }),
        None => json!({
            "scope": "not_reached",
            "core": missing("not_reached"),
            "orbit": missing("not_reached"),
        }),
    };
    json!({
        "selection_cut": selection_cut(recorder, cut),
        "started": point(packing.started),
        "finished": point(packing.finished),
        "outcome": outcome,
        "eligible": eligible,
        "selected": selected,
        "attester_slashing": {
            "reserved": missing("not_applicable"),
            "selected": count_or(packing.attester_slashing_selected, "not_reached"),
        },
        "ordinary_limit": count_or(packing.ordinary_limit, "not_reached"),
    })
}

// ---------------------------------------------------------------------------
// Beacon node: block signature verification
// ---------------------------------------------------------------------------

/// How the ordinary attestation signature phase of one block import ended,
/// read from its signature decisions alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PhaseEnd {
    /// No signature was checked: an earlier rule ended the import, or it was
    /// held.
    #[default]
    NotReached,
    /// Every ordinary signature verified, an empty set among them, whatever
    /// the block failed on after.
    Valid,
    /// An XMSS signature did not verify.
    Invalid,
    /// Signatures were checked and passed, and a rule that is not a signature
    /// then kept the rest from being checked.
    Failed,
    /// A signature check itself could not run (a key lookup failed).
    BackendError,
}

/// What the attestation signature phase of one PQ block import observed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Phase {
    /// The block's ordinary signature positions, once every attestation was
    /// visited.
    pub input_signatures: Option<u64>,
    /// Distinct positions whose XMSS verification began.
    pub fresh_verifications: u64,
    pub end: PhaseEnd,
    /// When the first attestation's signature checks began.
    pub started: Option<Stamp>,
    /// When the phase's result was known: the end of the check that settled
    /// it.
    pub finished: Option<Stamp>,
}

/// One PQ block import's ordinary attestation signature verification.
#[derive(Clone, Debug)]
pub struct Verification {
    pub slot: u64,
    pub block_root: [u8; 32],
    /// The `cl` processing attempt that delivered the block.
    pub cl_processing: CausalAttempt,
    pub phase: Phase,
    /// The import stopped on a hold rather than a failure.
    pub deferred: bool,
}

impl Recorder {
    /// Emit the `eth.orbit.block_verification` of one PQ block import.
    pub fn orbit_block_verification(&self, verification: &Verification) {
        let at = self.point();
        let phase = verification.phase;
        let (outcome, reason) = match phase.end {
            PhaseEnd::NotReached if verification.deferred => ("not_reached", "deferred"),
            PhaseEnd::NotReached => ("not_reached", "early_gate"),
            PhaseEnd::Valid => ("valid", "none"),
            PhaseEnd::Invalid => ("invalid", "invalid_signature"),
            PhaseEnd::Failed => ("failed", "other"),
            PhaseEnd::BackendError => ("failed", "backend_error"),
        };
        let reached = phase.end != PhaseEnd::NotReached;
        // A block with no signature to check has no verification call, and so
        // no interval; one whose bound no check settled (another rule ended
        // the step, a check could not run) has none exposed.
        let timing = |stamp: Option<Stamp>| match stamp {
            _ if !reached => missing("not_reached"),
            Some(stamp) => json!(self.point_at(stamp)),
            None if phase.input_signatures == Some(0) => missing("not_applicable"),
            None => missing("not_exposed"),
        };
        let cl_processing = match &verification.cl_processing {
            CausalAttempt::Known(attempt) => json!(attempt),
            CausalAttempt::Local => missing("not_applicable"),
            CausalAttempt::Unavailable => missing("not_exposed"),
        };
        let data = json!({
            "attempt": self.reference(),
            "slot": verification.slot,
            "block_root": hex(&verification.block_root),
            "cl_processing": cl_processing,
            "closed": { "at": at, "cause": "resolved" },
            "outcome": outcome,
            "reason": reason,
            "started": timing(phase.started),
            "finished": timing(phase.finished),
            "counts_coverage": if reached { "complete" } else { "not_reached" },
            "input_signatures": count_or(phase.input_signatures, "not_exposed"),
            "fresh_verifications": count_or(
                reached.then_some(phase.fresh_verifications),
                "not_reached",
            ),
            // No verified-signature cache: every position is verified afresh.
            "cache_hits": count_or(reached.then_some(0), "not_reached"),
        });
        self.emit_at_slot(
            Event::OrbitBlockVerification,
            Profile::Orbit,
            verification.slot,
            &at,
            data,
        );
    }
}

/// [`Recorder::orbit_block_verification`] on the installed recorder.
pub fn block_verification(verification: &Verification) {
    if let Some(recorder) = recorder() {
        recorder.orbit_block_verification(verification);
    }
}

// ---------------------------------------------------------------------------
// Validator client: proposal duties
// ---------------------------------------------------------------------------

/// One local proposal duty: its slot and proposer.
pub type DutyKey = (u64, u64);

/// One revision of a duty being served. A proposal closes the revision it
/// began with, and no other: a reorg that schedules the next one meanwhile
/// leaves this naming a revision already closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DutyToken {
    key: DutyKey,
    duty: Reference,
    revision: u64,
}

impl DutyToken {
    /// The revision, as a request serving it names it to the beacon node.
    pub fn revision(&self) -> DutyRevision {
        DutyRevision {
            duty: self.duty.clone(),
            revision: self.revision,
        }
    }
}

/// An open duty revision, with what its proposal has come to so far.
#[derive(Clone, Debug)]
struct Duty {
    duty: Reference,
    revision: u64,
    /// The dependent root the revision was scheduled under.
    dependent_root: [u8; 32],
    /// The context the revision was scheduled under, which every record of
    /// the revision stays under: a fork schedule adopted meanwhile can name
    /// another digest for its slot, and the records of one duty share their
    /// fork digest.
    context: DutyContext,
    /// Its proposal started.
    begun: bool,
    /// Its proposal asked the beacon node to build the block: a proposal
    /// that failed before that (slashing protection, the RANDAO reveal) ran
    /// no construction.
    construction_started: bool,
    /// The root of the block it signed.
    signed_block_root: Option<[u8; 32]>,
    /// The signed block was sent to the beacon node, which may have published
    /// it from then on.
    submitted: bool,
    /// The beacon node's proposal attempt that built the block it signed.
    attempt: Option<Reference>,
}

/// The context a duty revision's records are emitted under.
#[derive(Clone, Copy, Debug)]
enum DutyContext {
    /// The context at this position.
    Pinned(usize),
    /// Its slot had no context when the revision was scheduled (or the
    /// profile has none): every record of the revision is lost, even if a
    /// later schedule gives the slot a digest.
    Unrepresented,
}

#[derive(Default)]
pub(super) struct Duties {
    open: BTreeMap<DutyKey, Duty>,
    /// Duties served, expired or otherwise over, so a later answer naming one
    /// does not schedule it again. A duty a reorg took away before its slot
    /// is not among them: another reorg can bring it back. Pruned with the
    /// slots.
    closed: BTreeSet<DutyKey>,
}

impl Duties {
    /// Remember that `key`'s duty is over, forgetting the oldest one past the
    /// bound. Whether one was forgotten.
    fn close(&mut self, key: DutyKey) -> bool {
        self.closed.insert(key);
        self.closed.len() > MAX_TRACKED_DUTIES && self.closed.pop_first().is_some()
    }

    /// Close the open duties of `keys` as cancelled by a reorg, into
    /// `records`. Only a duty whose proposal ran is over: one still ahead is
    /// left out of the closed set, so the next reorg can give it back. How
    /// many closed duties the bound forgot.
    fn cancel(&mut self, keys: Vec<DutyKey>, records: &mut Vec<DutyRecord>) -> u64 {
        let mut forgotten = 0;
        for key in keys {
            let Some(duty) = self.open.remove(&key) else {
                continue;
            };
            if duty.begun {
                forgotten += u64::from(self.close(key));
            }
            records.push(DutyRecord::Closed(key, duty, Closure::Cancelled));
        }
        forgotten
    }

    /// Remove every open duty of `slots`.
    fn take_open(&mut self, slots: Range<u64>) -> Vec<(DutyKey, Duty)> {
        let keys: Vec<DutyKey> = self
            .open
            .range((slots.start, 0)..(slots.end, 0))
            .map(|(key, _)| *key)
            .collect();
        keys.into_iter()
            .filter_map(|key| self.open.remove(&key).map(|duty| (key, duty)))
            .collect()
    }

    /// The open revision `token` names.
    fn revision(&mut self, token: &DutyToken) -> Option<&mut Duty> {
        self.open
            .get_mut(&token.key)
            .filter(|duty| duty.duty == token.duty && duty.revision == token.revision)
    }
}

/// The `orbit` profile's state, owned by its recorder.
pub(crate) struct Tracker {
    duties: Mutex<Duties>,
    attempts: Budget,
}

impl Default for Tracker {
    fn default() -> Self {
        Self {
            duties: Mutex::default(),
            attempts: Budget::new(MAX_TRACKED_PROPOSAL_ATTEMPTS),
        }
    }
}

impl Tracker {
    /// Taken by the validator client's duty tasks, for a lookup or an update,
    /// and by a schedule change, always ahead of the contexts: no record is
    /// built or queued while it is held.
    pub(super) fn duties(&self) -> MutexGuard<'_, Duties> {
        self.duties.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Duties {
    /// The positions of the contexts the open duties are pinned to, which a
    /// schedule change must not reclaim.
    pub(super) fn pinned_contexts(&self) -> BTreeSet<usize> {
        self.open
            .values()
            .filter_map(|duty| match duty.context {
                DutyContext::Pinned(context) => Some(context),
                DutyContext::Unrepresented => None,
            })
            .collect()
    }
}

/// How a proposal duty revision ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DutyEnd {
    /// The signed block was sent, and nothing says whether it was published:
    /// the beacon node took it without naming its publication, or gave no
    /// answer.
    Unconfirmed { block_root: [u8; 32] },
    /// The beacon node took the signed block and named its publication of it
    /// ([`super::link::PUBLICATION_HEADER`]).
    Answered {
        block_root: [u8; 32],
        publication: PublicationEvidence,
    },
    /// Construction failed (`produceBlockV3`, or its answer was refused).
    ConstructionFailed,
    /// Signing failed or was refused (slashing protection, leaf reservation,
    /// the XMSS or VRF signature).
    SigningFailed,
    /// The beacon node refused the signed block.
    PublicationFailed { block_root: [u8; 32] },
    /// Any other definite failure, before construction.
    Failed,
    /// The client chose not to propose (a withheld signer, a syncing node).
    Cancelled,
}

/// Why an open revision is closed.
enum Closure {
    End(DutyEnd),
    /// A reorg took the duty away.
    Cancelled,
    Superseded,
    /// The client stopped at a known cutoff, `deadline_unix_ns`.
    MissedDeadline {
        deadline_unix_ns: u128,
    },
    /// Closed without an outcome: `expired` or `interrupted`.
    Unknown(&'static str),
}

/// A record to emit once the duties are unlocked.
enum DutyRecord {
    Scheduled(DutyKey, Duty),
    Closed(DutyKey, Duty, Closure),
}

impl Recorder {
    /// An epoch's proposer duties were committed under `dependent_root`:
    /// `held` are this client's `(slot, proposer_index)` duties in
    /// `epoch_slots`. A new duty is scheduled at revision zero; a held duty
    /// whose dependent root moved is superseded by its next revision; a
    /// tracked duty of the epoch no longer held is cancelled by the reorg.
    /// Slots already served are left alone, and so is an entry of `held`
    /// outside `epoch_slots`, which names no duty of this epoch.
    pub fn orbit_duties_committed(
        &self,
        epoch_slots: Range<u64>,
        held: &[DutyKey],
        dependent_root: [u8; 32],
        now_slot: u64,
    ) {
        let mut records = Vec::new();
        let (mut refused, mut forgotten) = (0, 0);
        let mut duties = self.orbit.duties();
        // Read under the lock, so no revision closes before it was known.
        let at = self.point();
        let gone: Vec<DutyKey> = duties
            .open
            .range((epoch_slots.start, 0)..(epoch_slots.end, 0))
            .map(|(key, _)| *key)
            .filter(|key| !held.contains(key))
            .collect();
        forgotten += duties.cancel(gone, &mut records);
        for key in held {
            if !epoch_slots.contains(&key.0) || key.0 < now_slot || duties.closed.contains(key) {
                continue;
            }
            let context = match self.context_index(Profile::Orbit, key.0) {
                Some(context) => DutyContext::Pinned(context),
                None => DutyContext::Unrepresented,
            };
            let fresh = |duty, revision| Duty {
                duty,
                revision,
                dependent_root,
                context,
                begun: false,
                construction_started: false,
                signed_block_root: None,
                submitted: false,
                attempt: None,
            };
            let full = duties.open.len() >= MAX_TRACKED_DUTIES;
            match duties.open.get_mut(key) {
                Some(duty) if duty.dependent_root == dependent_root => {}
                Some(duty) => {
                    // The next revision of one duty stays under its context.
                    let next = Duty {
                        context: duty.context,
                        ..fresh(duty.duty.clone(), duty.revision + 1)
                    };
                    let superseded = std::mem::replace(duty, next.clone());
                    records.push(DutyRecord::Closed(*key, superseded, Closure::Superseded));
                    records.push(DutyRecord::Scheduled(*key, next));
                }
                None if full => refused += 1,
                None => {
                    let duty = fresh(self.reference(), 0);
                    records.push(DutyRecord::Scheduled(*key, duty.clone()));
                    duties.open.insert(*key, duty);
                }
            }
        }
        // Keep the closed set to the recent past.
        let floor = epoch_slots
            .start
            .saturating_sub(2 * (epoch_slots.end - epoch_slots.start));
        duties.closed.retain(|(slot, _)| *slot >= floor);
        drop(duties);
        self.record_observation_losses(
            Event::OrbitDutyScheduled,
            LossReason::Capacity,
            refused + forgotten,
        );
        self.orbit_emit_duties(records, &at);
    }

    /// The client dropped the proposer duties of `epoch_slots`: an answer
    /// named another dependent root than theirs. Every open duty of those
    /// slots whose proposal has not begun is cancelled by the reorg now, not
    /// when the duties are fetched again, which may fail; none is remembered
    /// as over, so one a later commit names again is scheduled afresh. A duty
    /// whose proposal runs is left to it, or to that commit.
    pub fn orbit_duties_invalidated(&self, epoch_slots: Range<u64>) {
        let mut records = Vec::new();
        let mut duties = self.orbit.duties();
        let at = self.point();
        let dropped: Vec<DutyKey> = duties
            .open
            .range((epoch_slots.start, 0)..(epoch_slots.end, 0))
            .filter(|(_, duty)| !duty.begun)
            .map(|(key, _)| *key)
            .collect();
        let forgotten = duties.cancel(dropped, &mut records);
        drop(duties);
        self.record_observation_losses(Event::OrbitDutyScheduled, LossReason::Capacity, forgotten);
        self.orbit_emit_duties(records, &at);
    }

    /// The proposal of `key`'s duty starts, served from the schedule of
    /// `dependent_root`: the revision it closes. `None` when no revision is
    /// open under that root, so the proposal has none to report on.
    pub fn orbit_duty_begun(&self, key: DutyKey, dependent_root: [u8; 32]) -> Option<DutyToken> {
        let mut duties = self.orbit.duties();
        let duty = duties
            .open
            .get_mut(&key)
            .filter(|duty| duty.dependent_root == dependent_root)?;
        duty.begun = true;
        Some(DutyToken {
            key,
            duty: duty.duty.clone(),
            revision: duty.revision,
        })
    }

    /// The revision's proposal asks the beacon node to build its block.
    pub fn orbit_construction_started(&self, token: &DutyToken) {
        if let Some(duty) = self.orbit.duties().revision(token) {
            duty.construction_started = true;
        }
    }

    /// The beacon node named the proposal attempt that built the block the
    /// revision goes on with: the latest named, the one whose block is signed.
    pub fn orbit_attempt_named(&self, token: &DutyToken, attempt: Reference) {
        if let Some(duty) = self.orbit.duties().revision(token) {
            duty.attempt = Some(attempt);
        }
    }

    /// The revision's block is signed: whatever closes it from here on names
    /// `block_root`.
    pub fn orbit_block_signed(&self, token: &DutyToken, block_root: [u8; 32]) {
        if let Some(duty) = self.orbit.duties().revision(token) {
            duty.signed_block_root = Some(block_root);
        }
    }

    /// The signed block is about to be sent to the beacon node.
    pub fn orbit_block_submitted(&self, token: &DutyToken) {
        if let Some(duty) = self.orbit.duties().revision(token) {
            duty.submitted = true;
        }
    }

    /// Close the revision `token` names with `end`, unless something else
    /// closed it first.
    pub fn orbit_duty_completed(&self, token: &DutyToken, end: DutyEnd) {
        let mut duties = self.orbit.duties();
        let at = self.point();
        if duties.revision(token).is_none() {
            return;
        }
        let duty = duties.open.remove(&token.key).expect("found above");
        let forgotten = duties.close(token.key);
        drop(duties);
        self.record_observation_losses(
            Event::OrbitDutyScheduled,
            LossReason::Capacity,
            u64::from(forgotten),
        );
        let record = DutyRecord::Closed(token.key, duty, Closure::End(end));
        self.orbit_emit_duties(vec![record], &at);
    }

    /// Close every open duty of a slot before `slot` as unknown: its
    /// observation ended (the client went on without resolving it).
    pub fn orbit_duties_expired_before(&self, slot: u64) {
        self.orbit_close_slots(0..slot, |_| Closure::Unknown("expired"));
    }

    /// Close every open duty of `slot` that its proposal left open, as
    /// abandoned at the slot's cutoff. One whose block was already sent was
    /// not abandoned before publication, only its answer was: its outcome is
    /// unknown.
    pub fn orbit_duties_missed(&self, slot: u64, deadline_unix_ns: u128) {
        self.orbit_close_slots(slot..slot.saturating_add(1), |duty| {
            if duty.submitted {
                Closure::Unknown("expired")
            } else {
                Closure::MissedDeadline { deadline_unix_ns }
            }
        });
    }

    /// Close every open duty of `slot` with `end`.
    pub fn orbit_duties_ended_at(&self, slot: u64, end: DutyEnd) {
        self.orbit_close_slots(slot..slot.saturating_add(1), |_| Closure::End(end.clone()));
    }

    /// Close every open duty as unknown, its observation interrupted.
    pub(crate) fn orbit_interrupt_open_duties(&self) {
        if self.has(Profile::Orbit) {
            self.orbit_close_slots(0..u64::MAX, |_| Closure::Unknown("interrupted"));
        }
    }

    fn orbit_close_slots(&self, slots: Range<u64>, closure: impl Fn(&Duty) -> Closure) {
        let mut duties = self.orbit.duties();
        let at = self.point();
        let ended = duties.take_open(slots);
        let mut forgotten = 0;
        for (key, _) in &ended {
            forgotten += u64::from(duties.close(*key));
        }
        drop(duties);
        self.record_observation_losses(Event::OrbitDutyScheduled, LossReason::Capacity, forgotten);
        let records = ended
            .into_iter()
            .map(|(key, duty)| {
                let closure = closure(&duty);
                DutyRecord::Closed(key, duty, closure)
            })
            .collect();
        self.orbit_emit_duties(records, &at);
    }

    /// Build and queue `records`, read at `at`, with the duties unlocked.
    fn orbit_emit_duties(&self, records: Vec<DutyRecord>, at: &Point) {
        for record in records {
            let (event, context, data) = match record {
                DutyRecord::Scheduled(key, duty) => (
                    Event::OrbitDutyScheduled,
                    duty.context,
                    self.orbit_scheduled(key, &duty, at),
                ),
                DutyRecord::Closed(key, duty, closure) => (
                    Event::OrbitDutyCompleted,
                    duty.context,
                    completed(key, &duty, at, &closure),
                ),
            };
            match context {
                DutyContext::Pinned(context) => {
                    self.emit_in_context(event, context, at, data);
                }
                DutyContext::Unrepresented => {
                    if self.has(Profile::Orbit) {
                        self.record_observation_losses(event, LossReason::Capacity, 1);
                    }
                }
            }
        }
    }

    fn orbit_scheduled(&self, (slot, proposer_index): DutyKey, duty: &Duty, at: &Point) -> Value {
        json!({
            "duty": duty.duty,
            "revision": duty.revision,
            "slot": slot,
            "proposer_index": proposer_index,
            "known": at,
            "scheduled_publish_unix_ns": self.clock.slot_start_unix_ns(slot).to_string(),
        })
    }
}

/// A `duty_completed` payload: what `closure` says of how the revision ended,
/// and what `duty` holds of how far its proposal got, on every outcome.
fn completed((slot, proposer_index): DutyKey, duty: &Duty, at: &Point, closure: &Closure) -> Value {
    let publication = match closure {
        Closure::End(DutyEnd::Answered { publication, .. }) => Some(publication),
        _ => None,
    };
    let (outcome, reason, cause) = match closure {
        Closure::End(DutyEnd::Unconfirmed { .. }) => ("unknown", "none", "expired"),
        Closure::End(DutyEnd::Answered { publication, .. }) => match publication.outcome {
            PublicationOutcome::Accepted => ("published", "none", "resolved"),
            PublicationOutcome::Failed => ("failed", "publication", "resolved"),
            // A copy the network already held, or no result: not this
            // duty's publication, as far as the node can tell.
            PublicationOutcome::DuplicateSuppressed | PublicationOutcome::Unknown => {
                ("unknown", "none", "expired")
            }
        },
        Closure::End(DutyEnd::ConstructionFailed) => ("failed", "construction", "resolved"),
        Closure::End(DutyEnd::SigningFailed) => ("failed", "signing", "resolved"),
        Closure::End(DutyEnd::PublicationFailed { .. }) => ("failed", "publication", "resolved"),
        Closure::End(DutyEnd::Failed) => ("failed", "other", "resolved"),
        Closure::End(DutyEnd::Cancelled) => ("cancelled", "other", "resolved"),
        Closure::Cancelled => ("cancelled", "reorg", "resolved"),
        Closure::Superseded => ("superseded", "reorg", "resolved"),
        Closure::MissedDeadline { .. } => ("missed_deadline", "deadline", "resolved"),
        Closure::Unknown(cause) => ("unknown", "none", *cause),
    };
    let (block_root, submitted) = match closure {
        Closure::End(
            DutyEnd::Unconfirmed { block_root }
            | DutyEnd::Answered { block_root, .. }
            | DutyEnd::PublicationFailed { block_root },
        ) => (Some(*block_root), true),
        _ => (duty.signed_block_root, duty.submitted),
    };
    // Construction ran on the beacon node if the proposal asked for it, which
    // the node's answer does not name: a proposal that failed or stopped
    // before asking reached none.
    let constructed = duty.construction_started
        || duty.signed_block_root.is_some()
        || matches!(
            closure,
            Closure::End(
                DutyEnd::Unconfirmed { .. }
                    | DutyEnd::Answered { .. }
                    | DutyEnd::PublicationFailed { .. }
                    | DutyEnd::ConstructionFailed
            )
        );
    // A block sent to the node may have been published from then on, except
    // one the node refused.
    let refused = matches!(closure, Closure::End(DutyEnd::PublicationFailed { .. }));
    let reached = |reached| {
        missing(if reached {
            "not_exposed"
        } else {
            "not_reached"
        })
    };
    // The node's own references, as it named them: the attempt that built
    // the signed block, and the publication of it. A published duty's
    // `published_at` is that publication's invocation, read on the node's
    // clock; a failed one never published.
    let proposal_attempt = duty
        .attempt
        .as_ref()
        .map_or_else(|| reached(constructed), |attempt| json!(attempt));
    let (cl_publication, published_at) = match publication {
        Some(publication) => (
            json!(publication.publication),
            match (&publication.invoked, outcome) {
                (Some(invoked), "published") => json!(invoked),
                (_, "failed") => missing("not_reached"),
                _ => missing("not_exposed"),
            },
        ),
        None => (reached(submitted), reached(submitted && !refused)),
    };
    let mut data = json!({
        "duty": duty.duty,
        "revision": duty.revision,
        "slot": slot,
        "proposer_index": proposer_index,
        "closed": { "at": at, "cause": cause },
        "outcome": outcome,
        "reason": reason,
        "proposal_attempt": proposal_attempt,
        "block_root": root_or(block_root, "not_reached"),
        "cl_publication": cl_publication,
        "published_at": published_at,
    });
    if let Closure::MissedDeadline { deadline_unix_ns } = closure {
        data["deadline_unix_ns"] = json!(deadline_unix_ns.to_string());
    }
    data
}

pub(crate) mod hooks {
    pub(crate) const BN_DUTY: &str = "A beacon node schedules no proposer duty: the validator client owns duty discovery and closure and announces them under its own context. A construction names the duty revision its produceBlockV3 request named in the ethlambda-private ethlambda-orbit-duty header (an ethlambda validator client measuring its duties sends it), not_exposed when the request named none; the answer then names the attempt in ethlambda-orbit-proposal-attempt once its record is queued.";
    pub(crate) const PACKING: &str = "ethlambda_rpc::beacon::gloas_proposal produce_block_response at a PQ slot (produceBlockV3 and V4): an attempt is allocated when construction starts, after the request's own checks; at most 256 are tracked at once, one past that being built and counted lost. parent_root is fork choice's head when prepare reads it and proposer_index comes from the head state advanced to the slot, noted as soon as it is computed, before the payload attributes and the RANDAO reveal check; an attempt that fails before the proposer is known is counted lost. selection_cut is read in body_candidates, which copies the slashing pool and then the vote pool, under the vote pool's lock: nothing either pool takes after it reaches the attempt, and the bid path's fallback packs the same copy; not_exposed if no reading was taken. started/finished bracket, in pack_pq, the choice of the attester slashings within their signature budget (choose_pq_attester_slashings) and compute_block_attestations: ranking, inclusion and participation filters, core/orbit classification by the target epoch's attesting set, the budget left by the chosen slashings' signatures (no separate reservation) and grouping. Proposer slashings, state preparation, payload build, signing and publication are outside. eligible counts the candidates found valid and useful, selected or left out by the group cap; scope is snapshot when every ranked candidate was assessed, examined when the total budget or the orbit cap left some unassessed, not_reached when ranking failed. When the bid path falls back to the local build, the last packer call to return is reported; a packing failure builds without attestations. candidate_root is the unsigned block root the payload cache computes, not_exposed for a block on a bid. built when a block response is produced, failed/construction otherwise; a request abandoned mid-way is cancelled, with what it had established, its packing unknown if the packer was still running.";
    pub(crate) const VERIFICATION: &str = "ethlambda_blockchain::BlockChainServer::process_block for a PQ block: one record per call, closed when the import resolves; not_reached/deferred when the block is held before that call (for its parent, its parent's payload or its slot within clock disparity), not_reached/early_gate when refused before it (slot beyond clock disparity, a precheck); each later try is its own record. Observed in ethlambda_state_transition stf::pq::process_operations through an observer only this import passes. started: the first attestation's signature checks begin, signing root still to compute; finished: the check that settles the outcome ends (the last attestation's for valid, the bad signature's for invalid). Both from the import's last transition run, so never across the wait for the execution client. Checks are interleaved per attestation, so the interval also holds the committee, participation, builder payment and reward steps of the attestations between the first and last check. not_applicable for a block with no attestations; finished not_exposed when no check settled the outcome. input_signatures is summed as the loop visits each attestation: exact once all were visited, not_exposed when a failure left some unvisited. fresh_verifications counts distinct positions whose XMSS verification began; a rerun after an unusable speculation counts only positions past those an earlier run reached. No verified-signature cache: cache_hits is 0, every position is verified at import. outcome is the signatures' own: valid once every attestation's passed, even if the block then failed another rule; invalid/invalid_signature on the first that did not; failed/other when another rule ended the loop after some passed; failed/backend_error when a check could not run; not_reached/early_gate when the import ended before the first check. Proposer, bid, RANDAO and slashing signatures are outside. cl_processing links the gossip processing attempt when cl is on; not_exposed otherwise or for request deliveries, not_applicable for own blocks.";
    pub(crate) const VC_DUTY: &str = "ethlambda_validator pq::duties PqDutyService. Scheduled when refresh commits an epoch's proposer duties for this client's keys; known is the commit time, scheduled_publish_unix_ns the slot start. An answer naming another dependent root than the held duties' cancels (reorg) the epoch's open duties not yet begun as the client drops them; a commit under another root supersedes a duty still open and ours (reorg) with its next revision, and cancels (reorg) one no longer ours, which a later commit can schedule afresh. A proposal closes only the revision it began. Its produceBlockV3 and POST /eth/v2/beacon/blocks requests name the revision (private header ethlambda-orbit-duty). An ethlambda beacon node answers the first with its proposal attempt (proposal_attempt, the one whose block is signed) and the second, once its network answered, with its eth.cl.object_publication: reference (cl_publication), invocation and outcome. published when that outcome is accepted, published_at being the node's own invoked point; failed/publication when it failed; unknown/expired for a suppressed duplicate or no result. A node naming none (another client, cl off, no network answer in 500 ms) leaves a 2xx, like no answer, unknown/expired with the signed block_root, those three not_exposed. failed/publication, with the root, when every node asked answered with an HTTP refusal; failed/construction when produceBlockV3 fails or its answer is refused; failed/signing when slashing protection, the leaf reservation, the RANDAO proof or the signature fails, proposal_attempt not_reached if before produceBlockV3; failed/other on a registry VRF key mismatch; cancelled/other when the schedule no longer holds the duty, its signer is withheld or every node is syncing. Settled when the block request resolves, before the payload is revealed. missed_deadline at the slot's end, with the root if signed; unknown/expired if the block was already sent, or a later slot finds the duty open; unknown/interrupted at shutdown.";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_descriptions_fit_the_schema() {
        for text in [
            hooks::BN_DUTY,
            hooks::PACKING,
            hooks::VERIFICATION,
            hooks::VC_DUTY,
        ] {
            assert!(!text.is_empty() && text.len() <= 2048, "{}", text.len());
        }
        assert!(INSTRUMENTATION_REVISION.len() <= 256);
    }
}
