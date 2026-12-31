//! `eth.cl.object_publication`: one publication of a complete signed object,
//! from its application handoff to the networking API's result
//! (`spec/cl.md`, "Publication lifecycle"), for the `cl` profile's blocks and
//! envelopes and the vote profiles' individual attestations and PTC votes.
//!
//! A [`Publication`] is built at the handoff, carried with the object through
//! the p2p actor's mailbox and the swarm adapter's command queue, and emitted
//! once: by [`Publication::finish`] with the result, by
//! [`Publication::finish_locally`] for a failure before the networking API was
//! invoked (the actor's mailbox refusing it among them, [`Handoff::refused`]),
//! or, for one dropped before any result (a message or command discarded at
//! shutdown), by its `Drop`, as interrupted or expired.
//!
//! It exists only while its profile is on; once it exists, it is recorded
//! even after the profile stops taking new work, so a publication cut off by
//! shutdown is counted rather than lost silently.

use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};
use tokio::sync::oneshot;

use super::{
    Event, LossReason, Point, Profile, Recorder, Reference, Stamp,
    budget::Permit,
    hex,
    link::{PublicationEvidence, PublicationOutcome},
    missing,
};

/// A publication on its way to the p2p actor. Its two ends share it: an actor
/// whose mailbox is closed drops the message it refuses, and what the caller
/// still holds is then what says so ([`Self::refused`]).
#[derive(Clone, Debug)]
pub struct Handoff(Arc<Mutex<Option<Box<Publication>>>>);

impl Handoff {
    pub fn new(publication: Publication) -> Self {
        Self(Arc::new(Mutex::new(Some(Box::new(publication)))))
    }

    /// The publication, for whoever goes on with it: the p2p actor, once it
    /// has the object.
    pub fn take(self) -> Option<Box<Publication>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    /// What the publication's record will say, once it is emitted: for a
    /// caller that answers with it (a measured duty's `publishBlockV2`, see
    /// [`super::link`]). Ask before the object is handed on. `None` when the
    /// publication has already left.
    ///
    /// The sender is dropped, and the answer never comes, when the record is
    /// not queued: a reference to a record no collector receives would leave
    /// the duty that names it unresolved.
    pub fn evidence(&self) -> Option<oneshot::Receiver<PublicationEvidence>> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let publication = held.as_mut()?;
        let (sender, receiver) = oneshot::channel();
        publication.report = Some(sender);
        Some(receiver)
    }

    /// The actor's mailbox did not take the object: the publication failed
    /// here, before the networking API.
    pub fn refused(self) {
        if let Some(publication) = self.take() {
            publication.finish_locally("shutdown");
        }
    }
}

/// A publication's role and origin evidence (`spec/cl.md`, the role table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// Handed in through the Beacon API by a caller of unknown provenance.
    ApiSubmission,
    /// Handed in through the Beacon API of a node whose operator says who its
    /// one producer is ([`PRODUCER_ATTRIBUTE`](super::settings::PRODUCER_ATTRIBUTE)).
    ConfiguredProducer { reference: String },
    /// This process constructed the object for a proposer duty (`local_duty`):
    /// a block it built, or the envelope of the payload it built. The
    /// reference names the duty, see [`Role::built_for`].
    Originator { reference: String },
}

impl Role {
    /// The role of an object this process built for the proposer of `slot`,
    /// `proposer_index`: its block and its own payload's envelope name the
    /// same duty, `proposer_duty/<slot>/<proposer_index>`.
    pub fn built_for(slot: u64, proposer_index: u64) -> Self {
        Self::Originator {
            reference: format!("proposer_duty/{slot}/{proposer_index}"),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ApiSubmission => "api_submission",
            Self::ConfiguredProducer { .. } | Self::Originator { .. } => "originator",
        }
    }

    /// The record's `origin`: evidence for an object built here, and what the
    /// operator declared for one the API was handed.
    fn origin(&self) -> Value {
        match self {
            Self::ApiSubmission => json!({ "basis": "unknown" }),
            Self::ConfiguredProducer { reference } => {
                json!({ "basis": "configured_producer", "reference": reference })
            }
            Self::Originator { reference } => {
                json!({ "basis": "local_duty", "reference": reference })
            }
        }
    }
}

/// How the networking API answered a publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishResult {
    /// `publish` returned `Ok`.
    Accepted,
    /// `publish` refused a message it already holds.
    Duplicate,
    /// `publish` failed, with its `reason` in the publication vocabulary
    /// (`no_peers`, `queue_full`, `encode_error`, `other`).
    Failed(&'static str),
}

#[derive(Debug)]
pub struct Publication {
    recorder: Arc<Recorder>,
    /// Its entry of the shared pending-summary budget.
    _permit: Permit,
    profile: Profile,
    id: Reference,
    kind: &'static str,
    object: Value,
    /// The observed route, for an individual attestation only.
    attestation_subnet: Option<u64>,
    /// The full topic, once the publication path has chosen it.
    topic: Option<String>,
    role: Role,
    handoff: Point,
    /// Who waits for the record's evidence ([`Handoff::evidence`]).
    report: Option<oneshot::Sender<PublicationEvidence>>,
    /// The record is emitted.
    closed: bool,
}

impl Publication {
    /// Open a publication whose handoff was read at `handoff`, unless the
    /// shared pending-summary budget is spent (counted lost).
    ///
    /// An entry whose summary or stage correlation expired goes back to the
    /// budget only when a hook retires it, so a full budget first reclaims
    /// what expired by `handoff` and is asked once more: expired entries
    /// never refuse a publication. The reclaim takes the `cl` state with
    /// `try_lock`, and only then, so a vote publication still never waits for
    /// it.
    pub(crate) fn open(
        recorder: &Arc<Recorder>,
        profile: Profile,
        kind: &'static str,
        object: Value,
        attestation_subnet: Option<u64>,
        role: Role,
        handoff: Point,
    ) -> Option<Self> {
        let permit = recorder.pending_summaries.reserve().or_else(|| {
            recorder.cl_expire(&handoff);
            recorder.pending_summaries.reserve()
        });
        let Some(permit) = permit else {
            recorder.record_observation_losses(Event::ClObjectPublication, LossReason::Capacity, 1);
            return None;
        };
        Some(Self {
            recorder: recorder.clone(),
            _permit: permit,
            profile,
            id: recorder.reference(),
            kind,
            object,
            attestation_subnet,
            topic: None,
            role,
            handoff,
            report: None,
            closed: false,
        })
    }

    /// The publication's own reference, for a record that names it.
    pub fn reference(&self) -> &Reference {
        &self.id
    }

    /// The topic the object goes out on, chosen with the fork digest its
    /// encoding uses: an individual vote (an attestation or a PTC vote),
    /// whose object names that digest, records it.
    pub fn on_topic(mut self: Box<Self>, topic: &str, fork_digest: [u8; 4]) -> Box<Self> {
        self.topic = Some(topic.to_owned());
        if let Some(object) = self.object.as_object_mut()
            && object.contains_key("fork_digest")
        {
            object.insert("fork_digest".into(), json!(hex(&fork_digest)));
        }
        self
    }

    /// An observation opportunity before `publish` is invoked (the p2p actor
    /// taking the object from its mailbox, the swarm adapter taking the
    /// command): a publication whose two-slot horizon has passed is closed
    /// here as expired, and the object goes on without it.
    pub fn at_opportunity(mut self: Box<Self>) -> Option<Box<Self>> {
        let now = self.recorder.point();
        if !self.past_horizon(&now) {
            return Some(self);
        }
        self.close_unresolved(&now, "expired");
        None
    }

    fn past_horizon(&self, now: &Point) -> bool {
        now.mono().saturating_sub(self.handoff.mono()) >= self.recorder.horizon_ns()
    }

    /// The publication failed before the networking API was invoked, with
    /// its reason (`shutdown`, `other`).
    pub fn finish_locally(mut self: Box<Self>, reason: &'static str) {
        self.closed = true;
        let at = self.recorder.point();
        let result = json!({ "stage": "local", "outcome": "failed", "at": at, "reason": reason });
        let data = self.record(
            missing("not_exposed"),
            missing("not_reached"),
            result,
            &at,
            "resolved",
        );
        let emitted = self
            .recorder
            .emit(Event::ClObjectPublication, self.profile, &at, data);
        self.report(emitted, None, PublicationOutcome::Failed);
    }

    /// The networking API answered: emit the publication. `invoked` is read
    /// right before the API call, `returned` at its return; `gossip_id` is the
    /// message ID the API returned, when it returned one.
    pub fn finish(
        mut self: Box<Self>,
        invoked: Stamp,
        returned: Stamp,
        result: PublishResult,
        gossip_id: Option<&[u8]>,
    ) {
        self.closed = true;
        let invoked = self.recorder.point_at(invoked);
        let at = self.recorder.point_at(returned);
        let (outcome, reason, reported) = match result {
            PublishResult::Accepted => ("accepted", "none", PublicationOutcome::Accepted),
            PublishResult::Duplicate => (
                "duplicate_suppressed",
                "duplicate",
                PublicationOutcome::DuplicateSuppressed,
            ),
            PublishResult::Failed(reason) => ("failed", reason, PublicationOutcome::Failed),
        };
        let message = match (&self.topic, gossip_id) {
            (Some(topic), Some(id)) => json!({ "topic": topic, "gossip_id": hex(id) }),
            // No ID was created, or the API did not expose the one it made.
            _ => missing("not_exposed"),
        };
        let result = json!({ "stage": "network", "outcome": outcome, "at": at, "reason": reason });
        let data = self.record(message, json!(invoked), result, &at, "resolved");
        let emitted = self
            .recorder
            .emit(Event::ClObjectPublication, self.profile, &at, data);
        self.report(emitted, Some(invoked), reported);
    }

    /// Hand the emitted record's evidence to whoever asked for it.
    fn report(&mut self, emitted: bool, invoked: Option<Point>, outcome: PublicationOutcome) {
        let Some(report) = self.report.take().filter(|_| emitted) else {
            return;
        };
        let _ = report.send(PublicationEvidence {
            publication: self.id.clone(),
            invoked,
            outcome,
        });
    }

    /// Close without a result, `publish` never reached: `cause` is
    /// `expired` or `interrupted`.
    fn close_unresolved(&mut self, now: &Point, cause: &str) {
        self.closed = true;
        let data = self.record(
            missing("not_exposed"),
            missing("not_reached"),
            json!({ "outcome": "unknown" }),
            now,
            cause,
        );
        let emitted = self
            .recorder
            .emit(Event::ClObjectPublication, self.profile, now, data);
        self.report(emitted, None, PublicationOutcome::Unknown);
    }

    fn record(
        &self,
        message: Value,
        invoked: Value,
        result: Value,
        at: &Point,
        cause: &str,
    ) -> Value {
        let mut data = json!({
            "publication": self.id,
            "object_kind": self.kind,
            "object": self.object,
            "message": message,
            "role": self.role.as_str(),
            "origin": self.role.origin(),
            "handoff": self.handoff,
            "invoked": invoked,
            "result": result,
            "closed": { "at": at, "cause": cause },
        });
        if let Some(subnet) = self.attestation_subnet {
            data["attestation_subnet"] = json!(subnet);
        }
        data
    }
}

impl Drop for Publication {
    /// Closes a publication dropped with no result: the message or command
    /// carrying it was discarded before `publish` (the actor or the swarm loop
    /// stopped).
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        let now = self.recorder.point();
        let cause = if self.past_horizon(&now) {
            "expired"
        } else {
            "interrupted"
        };
        self.close_unresolved(&now, cause);
    }
}
