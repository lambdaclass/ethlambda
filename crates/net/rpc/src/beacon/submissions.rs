//! What the submission endpoints remember between requests, so that each
//! submission is one transaction: validate, publish, and only then accept.
//!
//! A submission used to be accepted locally (pooled, marked live, reported on
//! the event stream, recorded as seen) before its publish was known to have
//! been handed to the network actor. A publish that failed (the actor gone, at
//! shutdown) then left a record that the submission had gone out, and a retry
//! was answered from that record without being published at all. Here the
//! order is fixed:
//!
//! 1. **Check**: a submission already published through this API is answered
//!    at once, before any expensive validation, and a different one under the
//!    same dedup key is refused.
//! 2. **Validate**, outside any lock.
//! 3. **Claim, publish, commit**, with no `.await` once the claim exists: the
//!    claim ([`Claim`]) is taken only by a submission that validated, so a
//!    forged one never holds a validator's key, and it is a guard that gives
//!    the key back when dropped uncommitted. A failed publish therefore
//!    records nothing and a retry is published afresh, and a request cancelled
//!    at any `.await` holds no claim to leak. The one `.await`, a wait for
//!    another request's claim to settle, comes before this request's own
//!    claim is taken.
//! 4. **Accept** (pool, liveness, event) only once committed.
//!
//! The dedup rules are gossip's (the first valid attestation per validator and
//! target epoch; the first valid operation per validator), applied across the
//! API's own requests, which gossip's caches never see: a node is never
//! delivered its own messages. A repeat of something already published is a
//! success that publishes nothing; a *different* message under a published
//! key is refused, since gossip would ignore it and it may be slashable. Two
//! copies racing in may both be validated; only one is published.
//!
//! "Already published" is only ever said of a submission whose publish was
//! handed over and committed. A request that finds the identical attestation
//! claimed by another, whose publish is under way, waits for that outcome
//! ([`SubmissionLedger::claim_attestation`]): a commit answers it as
//! published, a claim given back (a failed publish) lets it claim and publish
//! the attestation itself. A failed publish can therefore never be reported
//! as a success to a request racing it. The wait is asynchronous: it parks
//! the request's task, never the runtime thread serving it.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use axum::Extension;
use ethlambda_state_transition::beacon::gossip::operations::SeenOperations;
use ethlambda_types::{
    beacon::{
        operation::BeaconOperation,
        primitives::{Epoch, Root, ValidatorIndex},
    },
    primitives::HashTreeRoot as _,
};
use tokio::{sync::Notify, time::Instant};

/// The most attestation claims held at once: two epochs of one claim per
/// validator for a node serving up to about 130,000 validators through its
/// API. A request past it is refused rather than letting the ledger grow.
const MAX_ATTESTATION_CLAIMS: usize = 1 << 18;

/// The longest a request waits for another's in-flight publish of the
/// identical attestation to settle. A claim is held across no `.await` (claim,
/// publish and commit are one synchronous step), so it settles in
/// microseconds; the bound only keeps a wedged owner from holding the waiter,
/// which then answers with a retryable refusal rather than a success.
const IN_FLIGHT_WAIT: Duration = Duration::from_secs(2);

/// The refusal for a wait on an in-flight claim that ran out.
const STILL_IN_FLIGHT: &str = "an identical attestation is being published; retry";

/// What the ledger holds for one validator's attestation for one target
/// epoch, or for one operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// Claimed by a submission that validated and is being published now;
    /// its data root.
    InFlight(Root),
    /// Published; its data root.
    Published(Root),
}

/// What [`SubmissionLedger::check_attestation`] and
/// [`SubmissionLedger::claim_attestation`] found.
#[derive(Debug)]
pub(crate) enum Reservation {
    /// Nothing held: go on (from a check), or publish under this claim.
    Fresh(Option<Claim>),
    /// The identical attestation was already published through this API.
    AlreadyPublished,
}

#[derive(Default)]
struct Ledger {
    attestations: HashMap<(Epoch, ValidatorIndex), Held>,
    /// The newest target epoch any claim named; claims two epochs older are
    /// dropped, since gossip would no longer accept their attestations.
    newest_epoch: Epoch,
    /// Gossip's per-validator operation records, for the API's operations.
    operations: SeenOperations,
    /// The roots of operations being published right now.
    operations_in_flight: HashSet<Root>,
}

/// The ledger and the signal its claims settle on: every commit and every
/// claim given back wakes the requests waiting on an in-flight one. The
/// signal is async (`Notify`), since the waiters are request handlers on the
/// runtime; the ledger's lock is held for map operations only, never across
/// an `.await`.
#[derive(Default)]
struct Shared {
    ledger: Mutex<Ledger>,
    settled: Notify,
}

/// The API's submission records, one per router (`build_beacon_api_router`
/// layers it). A handler served without one gets an empty ledger per request,
/// which checks nothing across requests, as before the ledger existed.
#[derive(Clone, Default)]
pub(crate) struct SubmissionLedger(Arc<Shared>);

/// A claim on a dedup key, held while its submission is published. Committed,
/// it records the submission as published; dropped uncommitted (a failed
/// publish, a panic), it gives the key back, so nothing is left behind.
/// Either way, the requests waiting on it are woken.
pub(crate) struct Claim {
    shared: Arc<Shared>,
    key: ClaimKey,
    committed: bool,
}

impl std::fmt::Debug for Claim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Claim")
            .field("key", &self.key)
            .field("committed", &self.committed)
            .finish()
    }
}

#[derive(Debug)]
enum ClaimKey {
    Attestation {
        epoch: Epoch,
        validator: ValidatorIndex,
        data_root: Root,
    },
    Operation {
        root: Root,
        operation: Box<BeaconOperation>,
    },
}

impl Claim {
    /// Record the claimed submission as published.
    pub(crate) fn commit(mut self) {
        let mut ledger = lock(&self.shared.ledger);
        match &self.key {
            ClaimKey::Attestation {
                epoch,
                validator,
                data_root,
            } => {
                ledger
                    .attestations
                    .insert((*epoch, *validator), Held::Published(*data_root));
            }
            ClaimKey::Operation { root, operation } => {
                ledger.operations_in_flight.remove(root);
                ledger.operations.record(operation);
            }
        }
        self.committed = true;
        drop(ledger);
        self.shared.settled.notify_waiters();
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut ledger = lock(&self.shared.ledger);
        match &self.key {
            ClaimKey::Attestation {
                epoch, validator, ..
            } => {
                if let Some(Held::InFlight(_)) = ledger.attestations.get(&(*epoch, *validator)) {
                    ledger.attestations.remove(&(*epoch, *validator));
                }
            }
            ClaimKey::Operation { root, .. } => {
                ledger.operations_in_flight.remove(root);
            }
        }
        drop(ledger);
        self.shared.settled.notify_waiters();
    }
}

fn lock(ledger: &Mutex<Ledger>) -> MutexGuard<'_, Ledger> {
    ledger.lock().expect("submission ledger lock poisoned")
}

impl SubmissionLedger {
    pub(crate) fn of(extension: Option<Extension<SubmissionLedger>>) -> SubmissionLedger {
        extension
            .map(|Extension(ledger)| ledger)
            .unwrap_or_default()
    }

    /// What is held for `(target_epoch, validator)`, read before validating:
    /// the identical attestation already published, a different one held, or
    /// nothing. Takes no claim.
    pub(crate) fn check_attestation(
        &self,
        target_epoch: Epoch,
        validator: ValidatorIndex,
        data_root: Root,
    ) -> Result<Reservation, &'static str> {
        let ledger = lock(&self.0.ledger);
        match ledger.attestations.get(&(target_epoch, validator)) {
            Some(Held::Published(root)) if *root == data_root => Ok(Reservation::AlreadyPublished),
            Some(Held::Published(_)) => Err("the validator already attested to this target epoch"),
            Some(Held::InFlight(_)) | None => Ok(Reservation::Fresh(None)),
        }
    }

    /// Claim `(target_epoch, validator)` for a validated attestation about to
    /// be published. Commit the claim once the publish was handed over, with
    /// no `.await` between this returning and the commit.
    ///
    /// The identical attestation claimed by another request is not answered
    /// as published while that request's publish is under way: this waits
    /// (at most [`IN_FLIGHT_WAIT`], parking the task rather than the thread)
    /// for it to settle, then answers from the outcome, `AlreadyPublished`
    /// after a commit and a fresh claim after the key was given back. A wait
    /// that runs out is a retryable refusal.
    pub(crate) async fn claim_attestation(
        &self,
        target_epoch: Epoch,
        validator: ValidatorIndex,
        data_root: Root,
    ) -> Result<Reservation, &'static str> {
        let deadline = Instant::now() + IN_FLIGHT_WAIT;
        loop {
            let notified = self.0.settled.notified();
            tokio::pin!(notified);
            // The lock's scope ends before the `.await`: the guard is never
            // held across it.
            {
                let mut ledger = lock(&self.0.ledger);
                // A no-op after the first pass, which raised `newest_epoch`.
                if target_epoch > ledger.newest_epoch {
                    ledger.newest_epoch = target_epoch;
                    let oldest_kept = target_epoch.saturating_sub(1);
                    ledger
                        .attestations
                        .retain(|(epoch, _), _| *epoch >= oldest_kept);
                }
                match ledger.attestations.get(&(target_epoch, validator)) {
                    Some(Held::Published(root)) if *root == data_root => {
                        return Ok(Reservation::AlreadyPublished);
                    }
                    Some(Held::InFlight(root)) if *root == data_root => {
                        if Instant::now() >= deadline {
                            return Err(STILL_IN_FLIGHT);
                        }
                        // Registered with the signal before the lock is
                        // released, so a commit or a claim given back between
                        // the release and the `.await` still wakes this
                        // request.
                        notified.as_mut().enable();
                    }
                    Some(_) => return Err("the validator already attested to this target epoch"),
                    None => {
                        if ledger.attestations.len() >= MAX_ATTESTATION_CLAIMS {
                            return Err("the node is handling too many attestations; retry later");
                        }
                        ledger
                            .attestations
                            .insert((target_epoch, validator), Held::InFlight(data_root));
                        return Ok(Reservation::Fresh(Some(Claim {
                            shared: Arc::clone(&self.0),
                            key: ClaimKey::Attestation {
                                epoch: target_epoch,
                                validator,
                                data_root,
                            },
                            committed: false,
                        })));
                    }
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(STILL_IN_FLIGHT);
            }
        }
    }

    /// Whether gossip's first-per-validator rule lets `operation` through,
    /// read before validating. Takes no claim.
    pub(crate) fn check_operation(&self, operation: &BeaconOperation) -> Result<(), String> {
        if lock(&self.0.ledger).operations.is_new(operation) {
            Ok(())
        } else {
            Err("an operation for this validator was already published".to_owned())
        }
    }

    /// Claim a validated `operation` about to be published: refused when the
    /// first-per-validator rule has been met since it was checked, or the
    /// identical operation is being published right now.
    pub(crate) fn claim_operation(&self, operation: &BeaconOperation) -> Result<Claim, String> {
        let root = operation_root(operation);
        let mut ledger = lock(&self.0.ledger);
        if !ledger.operations.is_new(operation) {
            return Err("an operation for this validator was already published".to_owned());
        }
        if !ledger.operations_in_flight.insert(root) {
            return Err("an identical operation is being published".to_owned());
        }
        Ok(Claim {
            shared: Arc::clone(&self.0),
            key: ClaimKey::Operation {
                root,
                operation: Box::new(operation.clone()),
            },
            committed: false,
        })
    }
}

/// An operation's identity: the root of the container it travels as.
fn operation_root(operation: &BeaconOperation) -> Root {
    match operation {
        BeaconOperation::ProposerSlashing(op) => op.hash_tree_root(),
        BeaconOperation::AttesterSlashing(op) => op.hash_tree_root(),
        BeaconOperation::VoluntaryExit(op) => op.hash_tree_root(),
        BeaconOperation::BlsToExecutionChange(op) => op.hash_tree_root(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn claim(ledger: &SubmissionLedger, epoch: Epoch, validator: u64, root: Root) -> Claim {
        match ledger.claim_attestation(epoch, validator, root).await {
            Ok(Reservation::Fresh(Some(claim))) => claim,
            other => panic!("expected a fresh claim, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_dropped_claim_gives_its_key_back_and_a_committed_one_records_it() {
        let ledger = SubmissionLedger::default();
        let root = Root::repeat_byte(1);
        drop(claim(&ledger, 5, 3, root).await);
        assert!(matches!(
            ledger.check_attestation(5, 3, root),
            Ok(Reservation::Fresh(None))
        ));
        claim(&ledger, 5, 3, root).await.commit();
        assert!(matches!(
            ledger.check_attestation(5, 3, root),
            Ok(Reservation::AlreadyPublished)
        ));
        assert!(matches!(
            ledger.claim_attestation(5, 3, root).await,
            Ok(Reservation::AlreadyPublished)
        ));
        assert!(
            ledger
                .check_attestation(5, 3, Root::repeat_byte(2))
                .is_err(),
            "a different vote for a published epoch is refused"
        );
    }

    /// Only one of two different votes from one validator for one epoch is
    /// published, even when both validated.
    #[tokio::test]
    async fn a_second_vote_cannot_claim_while_the_first_is_published() {
        let ledger = SubmissionLedger::default();
        let first = claim(&ledger, 5, 3, Root::repeat_byte(1)).await;
        assert!(
            ledger
                .claim_attestation(5, 3, Root::repeat_byte(2))
                .await
                .is_err()
        );
        first.commit();
        assert!(
            ledger
                .claim_attestation(5, 3, Root::repeat_byte(2))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn attestation_claims_two_epochs_old_are_dropped() {
        let ledger = SubmissionLedger::default();
        let root = Root::repeat_byte(1);
        claim(&ledger, 5, 3, root).await.commit();
        claim(&ledger, 6, 4, root).await.commit();
        assert_eq!(lock(&ledger.0.ledger).attestations.len(), 2);
        claim(&ledger, 7, 4, root).await.commit();
        assert!(!lock(&ledger.0.ledger).attestations.contains_key(&(5, 3)));
    }

    /// A request racing another's publish of the identical attestation never
    /// hears "already published" from a publish that failed: it waits, and a
    /// claim given back lets it claim the attestation itself, while a
    /// committed one is answered as published.
    ///
    /// The racer is parked on the in-flight claim before the owner settles
    /// it, and the runtime has one thread: the owner can settle the claim
    /// only because the waiting racer does not block that thread.
    async fn racer_answer(publish_succeeds: bool) -> &'static str {
        let root = Root::repeat_byte(1);
        let ledger = SubmissionLedger::default();
        let owner = claim(&ledger, 5, 3, root).await;
        let racer = {
            let ledger = ledger.clone();
            tokio::spawn(async move {
                match ledger.claim_attestation(5, 3, root).await {
                    Ok(Reservation::AlreadyPublished) => "published",
                    Ok(Reservation::Fresh(Some(claim))) => {
                        claim.commit();
                        "claimed"
                    }
                    Ok(Reservation::Fresh(None)) => "unexpected",
                    Err(_) => "refused",
                }
            })
        };
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !racer.is_finished(),
            "the racer waits on the in-flight claim"
        );
        if publish_succeeds {
            owner.commit();
        } else {
            drop(owner);
        }
        racer.await.unwrap()
    }

    #[tokio::test]
    async fn an_in_flight_attestation_that_commits_is_answered_as_published() {
        assert_eq!(racer_answer(true).await, "published");
    }

    #[tokio::test]
    async fn an_in_flight_attestation_given_back_is_claimed_by_the_waiter() {
        assert_eq!(racer_answer(false).await, "claimed");
    }

    /// Every request waiting on one claim is woken when it settles, and only
    /// one of them claims the key given back.
    #[tokio::test]
    async fn every_waiter_is_woken_and_one_claims_a_key_given_back() {
        let root = Root::repeat_byte(1);
        let ledger = SubmissionLedger::default();
        let owner = claim(&ledger, 5, 3, root).await;
        let waiters: Vec<_> = (0..3)
            .map(|_| {
                let ledger = ledger.clone();
                tokio::spawn(async move {
                    match ledger.claim_attestation(5, 3, root).await {
                        Ok(Reservation::Fresh(Some(claim))) => {
                            claim.commit();
                            "claimed"
                        }
                        Ok(Reservation::AlreadyPublished) => "published",
                        _ => "unexpected",
                    }
                })
            })
            .collect();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        drop(owner);
        let mut answers = Vec::new();
        for waiter in waiters {
            answers.push(waiter.await.unwrap());
        }
        answers.sort_unstable();
        assert_eq!(answers, ["claimed", "published", "published"]);
    }

    /// A wait that outlasts its bound is a retryable refusal, never a success.
    #[tokio::test]
    async fn a_wedged_owner_is_a_refusal_not_a_success() {
        let ledger = SubmissionLedger::default();
        let root = Root::repeat_byte(1);
        let _owner = claim(&ledger, 5, 3, root).await;
        let started = Instant::now();
        assert_eq!(
            ledger.claim_attestation(5, 3, root).await.unwrap_err(),
            STILL_IN_FLIGHT
        );
        assert!(started.elapsed() >= IN_FLIGHT_WAIT);
    }
}
