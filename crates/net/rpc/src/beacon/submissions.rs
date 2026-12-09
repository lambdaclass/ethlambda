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
//!    at any `.await` holds no claim to leak. Between the claim and the
//!    publish, the local pool is asked whether it has room for the
//!    submission; one it has none for is refused the same way, dropping the
//!    claim, so nothing is published that this node could not pool. The one `.await`, a wait for
//!    another request's claim to settle, comes before this request's own
//!    claim is taken.
//! 4. **Accept** (pool, liveness, event) only once committed.
//!
//! The dedup rules are gossip's, applied across the API's own requests,
//! which gossip's caches never see: a node is never delivered its own
//! messages. The first valid attestation per validator and target epoch, the
//! first valid aggregate per aggregator and target epoch, the first valid
//! payload attestation per validator and slot ([`Kind`]), and the first valid
//! operation per validator (an attester slashing: per slashed validator). A
//! repeat of something already published is a success that publishes
//! nothing, though it may still be pooled, if a pool filled by gossip had no
//! room for it when it went out; a *different* message under a published key
//! is refused, since gossip would ignore it and it may be slashable. Two
//! copies racing in may both be validated; only one is published.
//!
//! "Already published" is only ever said of a submission whose publish was
//! handed over and committed. A request that finds the identical message
//! claimed by another, whose publish is under way, waits for that outcome
//! ([`SubmissionLedger::claim`]): a commit answers it as published, a claim
//! given back (a failed publish) lets it claim and publish the message
//! itself. A failed publish can therefore never be reported as a success to a
//! request racing it. The wait is asynchronous: it parks the request's task,
//! never the runtime thread serving it.

use std::{
    collections::{HashMap, HashSet},
    mem::Discriminant,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use axum::Extension;
use ethlambda_state_transition::beacon::gossip::operations::SeenOperations;
use ethlambda_types::beacon::{
    operation::BeaconOperation,
    primitives::{HashTreeRoot as _, Root, ValidatorIndex},
};
use tokio::{sync::Notify, time::Instant};

/// The longest a request waits for another's in-flight publish of the
/// identical message to settle. A claim is held across no `.await` (claim,
/// publish and commit are one synchronous step), so it settles in
/// microseconds; the bound only keeps a wedged owner from holding the waiter,
/// which then answers with a retryable refusal rather than a success.
const IN_FLIGHT_WAIT: Duration = Duration::from_secs(2);

/// A message gossip takes only the first valid one of per validator and
/// period, and so the ledger records per `(period, validator)`. The period is
/// a target epoch or a slot, by kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `beacon_attestation_{subnet_id}`: per attester and target epoch.
    Attestation,
    /// `beacon_aggregate_and_proof`: per aggregator and target epoch.
    Aggregate,
    /// `payload_attestation_message`: per validator and slot.
    PayloadAttestation,
}

impl Kind {
    /// The most claims of this kind held at once. A request past it is
    /// refused rather than letting the ledger grow.
    fn max_claims(self) -> usize {
        match self {
            // Two epochs of one per validator, for a node serving up to about
            // 130,000 validators through its API.
            Self::Attestation => 1 << 18,
            // Two epochs of twice the aggregators a full mainnet validator set
            // expects (16 per committee, 64 committees a slot).
            Self::Aggregate => 1 << 17,
            // Two slots of the payload timeliness committee, several times
            // over.
            Self::PayloadAttestation => 1 << 12,
        }
    }

    /// The refusal for a different message under a published key.
    fn already_published(self) -> &'static str {
        match self {
            Self::Attestation => "the validator already attested to this target epoch",
            Self::Aggregate => {
                "the aggregator already published an aggregate for this target epoch"
            }
            Self::PayloadAttestation => {
                "the validator already published a payload attestation for this slot"
            }
        }
    }

    /// The refusal for a wait on an in-flight claim that ran out.
    pub(crate) fn still_in_flight(self) -> &'static str {
        match self {
            Self::Attestation => "an identical attestation is being published; retry",
            Self::Aggregate => "an identical aggregate is being published; retry",
            Self::PayloadAttestation => {
                "an identical payload attestation is being published; retry"
            }
        }
    }

    fn too_many(self) -> &'static str {
        match self {
            Self::Attestation => "the node is handling too many attestations; retry later",
            Self::Aggregate => "the node is handling too many aggregates; retry later",
            Self::PayloadAttestation => {
                "the node is handling too many payload attestations; retry later"
            }
        }
    }
}

/// What the ledger holds for one `(period, validator)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// Claimed by a submission that validated and is being published now;
    /// its root.
    InFlight(Root),
    /// Published; its root.
    Published(Root),
}

/// What [`SubmissionLedger::check`] and [`SubmissionLedger::claim`] found.
#[derive(Debug)]
pub(crate) enum Reservation {
    /// Nothing held: go on (from a check), or publish under this claim.
    Fresh(Option<Claim>),
    /// The identical message was already published through this API.
    AlreadyPublished,
}

/// What [`SubmissionLedger::claim_operation`] found.
#[derive(Debug)]
pub(crate) enum OperationClaim {
    /// The identical operation was already published through this API
    /// (perhaps by a request that raced this one after its check): nothing
    /// to claim, and nothing to publish again.
    AlreadyPublished,
    /// Publish under this claim.
    Claimed(Claim),
}

/// One [`Kind`]'s records, by `(period, validator)`.
#[derive(Default)]
struct Claims {
    held: HashMap<(u64, ValidatorIndex), Held>,
    /// The newest period any claim named; records two periods older are
    /// dropped, since gossip would no longer accept their messages.
    newest: u64,
}

impl Claims {
    fn advance_to(&mut self, period: u64) {
        if period > self.newest {
            self.newest = period;
            let oldest_kept = period.saturating_sub(1);
            self.held.retain(|(held, _), _| *held >= oldest_kept);
        }
    }
}

/// An operation's dedup key: gossip's first-per-validator rule names one
/// validator per operation, and one per slashed validator for an attester
/// slashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum OperationKey {
    VoluntaryExit(ValidatorIndex),
    ProposerSlashing(ValidatorIndex),
    AttesterSlashed(ValidatorIndex),
    BlsToExecutionChange(ValidatorIndex),
}

/// The keys `operation` would be the first for, given what `seen` recorded:
/// empty exactly when gossip would ignore it.
fn new_operation_keys(seen: &SeenOperations, operation: &BeaconOperation) -> Vec<OperationKey> {
    let key: fn(ValidatorIndex) -> OperationKey = match operation {
        BeaconOperation::VoluntaryExit(_) => OperationKey::VoluntaryExit,
        BeaconOperation::ProposerSlashing(_) => OperationKey::ProposerSlashing,
        BeaconOperation::AttesterSlashing(_) => OperationKey::AttesterSlashed,
        BeaconOperation::BlsToExecutionChange(_) => OperationKey::BlsToExecutionChange,
    };
    seen.new_indices(operation).into_iter().map(key).collect()
}

/// An operation's identity: its kind and the root of its signed container,
/// so the identical operation is recognized and nothing else is.
type OperationId = (Discriminant<BeaconOperation>, Root);

fn operation_id(operation: &BeaconOperation) -> OperationId {
    let root = match operation {
        BeaconOperation::ProposerSlashing(op) => op.hash_tree_root(),
        BeaconOperation::AttesterSlashing(op) => op.hash_tree_root(),
        BeaconOperation::VoluntaryExit(op) => op.hash_tree_root(),
        BeaconOperation::BlsToExecutionChange(op) => op.hash_tree_root(),
    };
    (std::mem::discriminant(operation), root)
}

#[derive(Default)]
struct Ledger {
    attestations: Claims,
    aggregates: Claims,
    payload_attestations: Claims,
    /// Gossip's per-validator operation records, for the API's operations.
    operations: SeenOperations,
    /// The operations published through this API, exactly: a retry of one
    /// is answered as published (and only pooled, if the pool had no room
    /// when it went out), where `operations` alone would refuse it as a
    /// second operation for its validator. Bounded like `operations`: each
    /// entry was the first for at least one validator key, of which the
    /// registry has a fixed number per kind.
    published_operations: HashSet<OperationId>,
    /// The keys of operations being published right now.
    operations_in_flight: HashSet<OperationKey>,
}

impl Ledger {
    fn claims(&self, kind: Kind) -> &Claims {
        match kind {
            Kind::Attestation => &self.attestations,
            Kind::Aggregate => &self.aggregates,
            Kind::PayloadAttestation => &self.payload_attestations,
        }
    }

    fn claims_mut(&mut self, kind: Kind) -> &mut Claims {
        match kind {
            Kind::Attestation => &mut self.attestations,
            Kind::Aggregate => &mut self.aggregates,
            Kind::PayloadAttestation => &mut self.payload_attestations,
        }
    }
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
    Message {
        kind: Kind,
        period: u64,
        validator: ValidatorIndex,
        root: Root,
    },
    Operation {
        /// The keys this claim reserved: the operation's new keys no other
        /// claim held.
        keys: Vec<OperationKey>,
        operation: Box<BeaconOperation>,
    },
}

impl Claim {
    /// Record the claimed submission as published.
    pub(crate) fn commit(mut self) {
        let mut ledger = lock(&self.shared.ledger);
        match &self.key {
            ClaimKey::Message {
                kind,
                period,
                validator,
                root,
            } => {
                ledger
                    .claims_mut(*kind)
                    .held
                    .insert((*period, *validator), Held::Published(*root));
            }
            ClaimKey::Operation { keys, operation } => {
                for key in keys {
                    ledger.operations_in_flight.remove(key);
                }
                ledger.operations.record(operation);
                ledger.published_operations.insert(operation_id(operation));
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
            ClaimKey::Message {
                kind,
                period,
                validator,
                ..
            } => {
                let held = &mut ledger.claims_mut(*kind).held;
                if let Some(Held::InFlight(_)) = held.get(&(*period, *validator)) {
                    held.remove(&(*period, *validator));
                }
            }
            ClaimKey::Operation { keys, .. } => {
                for key in keys {
                    ledger.operations_in_flight.remove(key);
                }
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

    /// What is held for `kind`'s `(period, validator)`, read before
    /// validating: the identical message (by `root`) already published, a
    /// different one published, or nothing. Takes no claim.
    pub(crate) fn check(
        &self,
        kind: Kind,
        period: u64,
        validator: ValidatorIndex,
        root: Root,
    ) -> Result<Reservation, &'static str> {
        let ledger = lock(&self.0.ledger);
        match ledger.claims(kind).held.get(&(period, validator)) {
            Some(Held::Published(held)) if *held == root => Ok(Reservation::AlreadyPublished),
            Some(Held::Published(_)) => Err(kind.already_published()),
            Some(Held::InFlight(_)) | None => Ok(Reservation::Fresh(None)),
        }
    }

    /// Claim `kind`'s `(period, validator)` for a validated message, by
    /// `root`, about to be published. Commit the claim once the publish was
    /// handed over, with no `.await` between this returning and the commit.
    ///
    /// The identical message claimed by another request is not answered as
    /// published while that request's publish is under way: this waits (at
    /// most [`IN_FLIGHT_WAIT`], parking the task rather than the thread) for
    /// it to settle, then answers from the outcome, `AlreadyPublished` after a
    /// commit and a fresh claim after the key was given back. A wait that
    /// runs out is a retryable refusal. A different message under the key,
    /// published or in flight, is refused at once.
    pub(crate) async fn claim(
        &self,
        kind: Kind,
        period: u64,
        validator: ValidatorIndex,
        root: Root,
    ) -> Result<Reservation, &'static str> {
        let deadline = Instant::now() + IN_FLIGHT_WAIT;
        loop {
            let notified = self.0.settled.notified();
            tokio::pin!(notified);
            // The lock's scope ends before the `.await`: the guard is never
            // held across it.
            {
                let mut ledger = lock(&self.0.ledger);
                let claims = ledger.claims_mut(kind);
                // A no-op after the first pass, which raised `newest`.
                claims.advance_to(period);
                match claims.held.get(&(period, validator)) {
                    Some(Held::Published(held)) if *held == root => {
                        return Ok(Reservation::AlreadyPublished);
                    }
                    Some(Held::InFlight(held)) if *held == root => {
                        if Instant::now() >= deadline {
                            return Err(kind.still_in_flight());
                        }
                        // Registered with the signal before the lock is
                        // released, so a commit or a claim given back between
                        // the release and the `.await` still wakes this
                        // request.
                        notified.as_mut().enable();
                    }
                    Some(_) => return Err(kind.already_published()),
                    None => {
                        if claims.held.len() >= kind.max_claims() {
                            return Err(kind.too_many());
                        }
                        claims
                            .held
                            .insert((period, validator), Held::InFlight(root));
                        return Ok(Reservation::Fresh(Some(Claim {
                            shared: Arc::clone(&self.0),
                            key: ClaimKey::Message {
                                kind,
                                period,
                                validator,
                                root,
                            },
                            committed: false,
                        })));
                    }
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(kind.still_in_flight());
            }
        }
    }

    /// Whether gossip's first-per-validator rule lets `operation` through,
    /// read before validating: `AlreadyPublished` for the identical
    /// operation published through this API, a refusal for a different one
    /// under a key a published one took, and `Fresh` otherwise. Takes no
    /// claim.
    pub(crate) fn check_operation(
        &self,
        operation: &BeaconOperation,
    ) -> Result<Reservation, String> {
        let ledger = lock(&self.0.ledger);
        if ledger
            .published_operations
            .contains(&operation_id(operation))
        {
            Ok(Reservation::AlreadyPublished)
        } else if ledger.operations.is_new(operation) {
            Ok(Reservation::Fresh(None))
        } else {
            Err("an operation for this validator was already published".to_owned())
        }
    }

    /// Whether the identical `operation` has been published through this API,
    /// read now: a request whose checks ran while an identical one published
    /// it reads this after them rather than trusting its earlier
    /// `check_operation`.
    pub(crate) fn is_operation_published(&self, operation: &BeaconOperation) -> bool {
        lock(&self.0.ledger)
            .published_operations
            .contains(&operation_id(operation))
    }

    /// Claim a validated `operation` about to be published, on every key it
    /// would be the first for that no other claim holds: refused when the
    /// first-per-validator rule has been met since it was checked, or when
    /// every one of its new keys is held by an operation being published
    /// right now. So two different operations for one validator (two exits,
    /// two changes, two slashings of one proposer, two attester slashings
    /// slashing only the same validators) are never both published.
    ///
    /// The identical operation published since the check (an identical
    /// request racing this one) is `AlreadyPublished`, read under the same
    /// lock as the claim, not a refusal: the caller pools it as a retry's
    /// would be. One still being published (claimed, not yet committed) is
    /// refused like any operation holding its keys.
    pub(crate) fn claim_operation(
        &self,
        operation: &BeaconOperation,
    ) -> Result<OperationClaim, String> {
        let mut ledger = lock(&self.0.ledger);
        if ledger
            .published_operations
            .contains(&operation_id(operation))
        {
            return Ok(OperationClaim::AlreadyPublished);
        }
        let new_keys = new_operation_keys(&ledger.operations, operation);
        if new_keys.is_empty() {
            return Err("an operation for this validator was already published".to_owned());
        }
        let keys: Vec<OperationKey> = new_keys
            .into_iter()
            .filter(|key| !ledger.operations_in_flight.contains(key))
            .collect();
        if keys.is_empty() {
            return Err("an operation for this validator is being published".to_owned());
        }
        ledger.operations_in_flight.extend(keys.iter().copied());
        Ok(OperationClaim::Claimed(Claim {
            shared: Arc::clone(&self.0),
            key: ClaimKey::Operation {
                keys,
                operation: Box::new(operation.clone()),
            },
            committed: false,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::containers::{
        SignedVoluntaryExit, VoluntaryExit,
        electra::{AttesterSlashing, IndexedAttestation},
    };

    const ALL: [Kind; 3] = [Kind::Attestation, Kind::Aggregate, Kind::PayloadAttestation];

    async fn claim_of(
        ledger: &SubmissionLedger,
        kind: Kind,
        period: u64,
        validator: u64,
        root: Root,
    ) -> Claim {
        match ledger.claim(kind, period, validator, root).await {
            Ok(Reservation::Fresh(Some(claim))) => claim,
            other => panic!("expected a fresh {kind:?} claim, got {other:?}"),
        }
    }

    async fn claim(ledger: &SubmissionLedger, epoch: u64, validator: u64, root: Root) -> Claim {
        claim_of(ledger, Kind::Attestation, epoch, validator, root).await
    }

    #[tokio::test]
    async fn a_dropped_claim_gives_its_key_back_and_a_committed_one_records_it() {
        for kind in ALL {
            let ledger = SubmissionLedger::default();
            let root = Root::repeat_byte(1);
            drop(claim_of(&ledger, kind, 5, 3, root).await);
            assert!(matches!(
                ledger.check(kind, 5, 3, root),
                Ok(Reservation::Fresh(None))
            ));
            claim_of(&ledger, kind, 5, 3, root).await.commit();
            assert!(matches!(
                ledger.check(kind, 5, 3, root),
                Ok(Reservation::AlreadyPublished)
            ));
            assert!(matches!(
                ledger.claim(kind, 5, 3, root).await,
                Ok(Reservation::AlreadyPublished)
            ));
            assert_eq!(
                ledger.check(kind, 5, 3, Root::repeat_byte(2)).unwrap_err(),
                kind.already_published(),
                "a different {kind:?} under a published key is refused"
            );
        }
    }

    /// Only one of two different messages under one key is published, even
    /// when both validated, whatever the kind.
    #[tokio::test]
    async fn a_competing_message_cannot_claim_a_held_key() {
        for kind in ALL {
            let ledger = SubmissionLedger::default();
            let first = claim_of(&ledger, kind, 5, 3, Root::repeat_byte(1)).await;
            assert!(
                ledger
                    .claim(kind, 5, 3, Root::repeat_byte(2))
                    .await
                    .is_err()
            );
            first.commit();
            assert!(
                ledger
                    .claim(kind, 5, 3, Root::repeat_byte(2))
                    .await
                    .is_err()
            );
        }
    }

    /// The kinds keep separate records: an aggregate claim does not hold
    /// the aggregator's own attestation, or its payload vote, back.
    #[tokio::test]
    async fn the_kinds_are_recorded_apart() {
        let ledger = SubmissionLedger::default();
        let root = Root::repeat_byte(1);
        claim_of(&ledger, Kind::Aggregate, 5, 3, root)
            .await
            .commit();
        claim(&ledger, 5, 3, Root::repeat_byte(2)).await.commit();
        claim_of(&ledger, Kind::PayloadAttestation, 5, 3, root)
            .await
            .commit();
    }

    #[tokio::test]
    async fn claims_two_periods_old_are_dropped() {
        let ledger = SubmissionLedger::default();
        let root = Root::repeat_byte(1);
        claim(&ledger, 5, 3, root).await.commit();
        claim(&ledger, 6, 4, root).await.commit();
        assert_eq!(lock(&ledger.0.ledger).attestations.held.len(), 2);
        claim(&ledger, 7, 4, root).await.commit();
        assert!(
            !lock(&ledger.0.ledger)
                .attestations
                .held
                .contains_key(&(5, 3))
        );
    }

    /// A request racing another's publish of the identical message never
    /// hears "already published" from a publish that failed: it waits, and a
    /// claim given back lets it claim the message itself, while a committed
    /// one is answered as published.
    ///
    /// The racer is parked on the in-flight claim before the owner settles
    /// it, and the runtime has one thread: the owner can settle the claim
    /// only because the waiting racer does not block that thread.
    async fn racer_answer(kind: Kind, publish_succeeds: bool) -> &'static str {
        let root = Root::repeat_byte(1);
        let ledger = SubmissionLedger::default();
        let owner = claim_of(&ledger, kind, 5, 3, root).await;
        let racer = {
            let ledger = ledger.clone();
            tokio::spawn(async move {
                match ledger.claim(kind, 5, 3, root).await {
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
    async fn an_in_flight_message_that_commits_is_answered_as_published() {
        for kind in ALL {
            assert_eq!(racer_answer(kind, true).await, "published", "{kind:?}");
        }
    }

    #[tokio::test]
    async fn an_in_flight_message_given_back_is_claimed_by_the_waiter() {
        for kind in ALL {
            assert_eq!(racer_answer(kind, false).await, "claimed", "{kind:?}");
        }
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
                    match ledger.claim(Kind::Attestation, 5, 3, root).await {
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
            ledger
                .claim(Kind::Attestation, 5, 3, root)
                .await
                .unwrap_err(),
            Kind::Attestation.still_in_flight()
        );
        assert!(started.elapsed() >= IN_FLIGHT_WAIT);
    }

    fn exit(validator_index: u64, epoch: u64) -> BeaconOperation {
        BeaconOperation::VoluntaryExit(SignedVoluntaryExit {
            message: VoluntaryExit {
                epoch,
                validator_index,
            },
            signature: Default::default(),
        })
    }

    fn attester_slashing(indices: &[u64]) -> BeaconOperation {
        let attestation = |indices: &[u64]| IndexedAttestation {
            attesting_indices: indices.to_vec().try_into().unwrap(),
            data: Default::default(),
            signature: Default::default(),
        };
        BeaconOperation::AttesterSlashing(AttesterSlashing {
            attestation_1: attestation(indices),
            attestation_2: attestation(indices),
        })
    }

    /// The claim `claim_operation` hands out, panicking on anything else.
    fn claimed(outcome: Result<OperationClaim, String>) -> Claim {
        match outcome {
            Ok(OperationClaim::Claimed(claim)) => claim,
            other => panic!("expected a claim, got {other:?}"),
        }
    }

    /// Two different operations for one validator cannot hold claims at
    /// once: the second is refused while the first is being published, and
    /// after it commits too; a dropped claim lets the other through.
    #[test]
    fn two_operations_for_one_validator_cannot_both_be_claimed() {
        let ledger = SubmissionLedger::default();
        let first = claimed(ledger.claim_operation(&exit(3, 10)));
        assert_eq!(
            ledger.claim_operation(&exit(3, 11)).unwrap_err(),
            "an operation for this validator is being published"
        );
        assert!(
            ledger.claim_operation(&exit(4, 11)).is_ok(),
            "another validator's exit is not held back"
        );
        drop(first);
        let second = claimed(ledger.claim_operation(&exit(3, 11)));
        second.commit();
        assert!(ledger.claim_operation(&exit(3, 10)).is_err());
        assert!(ledger.check_operation(&exit(3, 10)).is_err());
        assert!(
            matches!(
                ledger.check_operation(&exit(3, 11)),
                Ok(Reservation::AlreadyPublished)
            ),
            "the published operation itself is answered as published"
        );
        assert!(matches!(
            ledger.check_operation(&exit(4, 11)),
            Ok(Reservation::Fresh(None))
        ));
    }

    /// An attester slashing claims the validators it is first to slash: one
    /// slashing only validators another one in flight already slashes is
    /// refused, one that slashes a validator no claim holds goes through.
    #[test]
    fn attester_slashings_are_claimed_per_slashed_validator() {
        let ledger = SubmissionLedger::default();
        let first = claimed(ledger.claim_operation(&attester_slashing(&[1, 2])));
        assert!(ledger.claim_operation(&attester_slashing(&[1, 2])).is_err());
        assert!(ledger.claim_operation(&attester_slashing(&[2])).is_err());
        let wider = claimed(ledger.claim_operation(&attester_slashing(&[2, 3])));
        first.commit();
        wider.commit();
        assert!(ledger.claim_operation(&attester_slashing(&[1, 3])).is_err());
    }

    /// The identical operation committed since a request's check is
    /// answered as published at claim time, not refused as a second
    /// operation for its validator: what two identical requests racing each
    /// other see. A different operation for the validator is still refused.
    #[test]
    fn a_claim_of_the_identical_published_operation_is_already_published() {
        let ledger = SubmissionLedger::default();
        let operation = exit(3, 10);
        assert!(matches!(
            ledger.check_operation(&operation),
            Ok(Reservation::Fresh(None))
        ));
        claimed(ledger.claim_operation(&operation)).commit();
        assert!(matches!(
            ledger.claim_operation(&operation),
            Ok(OperationClaim::AlreadyPublished)
        ));
        assert_eq!(
            ledger.claim_operation(&exit(3, 11)).unwrap_err(),
            "an operation for this validator was already published"
        );

        let slashing = attester_slashing(&[5, 6]);
        claimed(ledger.claim_operation(&slashing)).commit();
        assert!(matches!(
            ledger.claim_operation(&slashing),
            Ok(OperationClaim::AlreadyPublished)
        ));
        assert!(ledger.claim_operation(&attester_slashing(&[5])).is_err());
    }
}
