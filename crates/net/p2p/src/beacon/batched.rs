//! Batched stateful checks for the gossip kinds that arrive in bursts and cost
//! a pairing or a KZG proof each: subnet attestations and aggregates, sync
//! committee messages, and data column sidecars.
//!
//! Verifying them one by one pays each pairing's final exponentiation (and
//! each KZG call's fixed work) once per message. Here a message is queued
//! instead, and whichever blocking task is draining takes everything queued
//! and verifies it as one batch, through its kind's `stateful_checks_batch`:
//! one pairing batch per stage of the rules
//! ([`settle`](ethlambda_state_transition::beacon::gossip::signatures::settle)),
//! or KZG batches of up to
//! [`KZG_BATCH_COLUMNS`](ethlambda_state_transition::beacon::gossip::column::KZG_BATCH_COLUMNS)
//! columns. Only when a batch fails is each of its messages checked on its own,
//! which yields exactly the verdicts the one-by-one path yields: the batch is
//! an optimization over a pass that is almost always all-valid, never a
//! different rule.
//!
//! # Queue protocol
//!
//! There is no standing worker. A [`Batcher`] holds a queue and a `draining`
//! flag under one lock. The enqueue that finds no drainer running takes a
//! permit from the kind's usual pool and spawns one; every other enqueue just
//! pushes. The drainer loops, taking up to [`BATCH_CAP`] items at a time, and
//! clears the flag under the same lock that observes the queue empty, so a
//! message pushed after that starts a new drainer instead of waiting on one
//! that is already leaving.
//!
//! A drainer holds its permit for its whole run, and the `draining` flag
//! allows one drainer per kind at a time: that single drainer is the batching
//! point, since everything that arrives while it works lands in the next
//! batch. The work inside a batch is not serial, though: preparing each
//! message and, after a failed batch, checking each message on its own are
//! spread across cores with rayon, and the one combined crypto call
//! parallelises internally. A message that cannot be queued
//! (the queue is at [`QUEUE_CAP`], or it needs a drainer and the pool has no
//! permit) is answered `Ignore(Overloaded)` at once, as a message with no
//! permit always was: it is never held past the time gossipsub can wait.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use ethlambda_state_transition::beacon::gossip::{self, IgnoreReason, Outcome, RejectReason};
use ethlambda_storage::Store;
use rayon::prelude::*;
use spawned_concurrency::tasks::{ActorRef, Context};
use tracing::warn;

use crate::beacon::verdict::{self, Check, GossipId, GossipVerdict, Validated, guarded_try};
use crate::{P2PServer, metrics};

/// The most messages one drain pass verifies together. Large enough that the
/// fixed cost of a batch is spread thin; small enough that a forged message
/// costs the rest of its batch one fallback pass rather than an unbounded one.
const BATCH_CAP: usize = 1024;

/// The most messages that may wait for a drainer. Past it a message is
/// answered `Ignore(Overloaded)`: a longer queue would only make verdicts
/// later than gossipsub's cache can wait for.
const QUEUE_CAP: usize = 4 * BATCH_CAP;

/// A message waiting to be verified.
pub(crate) struct Queued {
    id: GossipId,
    object: Validated,
}

/// What [`Batcher::push`] decided.
pub(crate) enum Push<T, P> {
    /// Queued behind a drainer that is already running.
    Queued,
    /// Queued, and no drainer was running: the caller spawns one, holding the
    /// permit it was handed.
    StartDrainer(P),
    /// Not queued: the queue is full, or a drainer was needed and no permit
    /// was free. The item comes back so the caller can answer it.
    Overloaded(T),
}

struct QueueState<T> {
    items: VecDeque<T>,
    /// Whether a drainer is running, or about to be (its permit is taken and
    /// its task is being spawned).
    draining: bool,
}

/// A queue plus the "a drainer is running" flag, behind one lock.
pub(crate) struct Batcher<T> {
    state: Mutex<QueueState<T>>,
    queue_cap: usize,
    batch_cap: usize,
}

impl<T> Batcher<T> {
    pub(crate) fn new(queue_cap: usize, batch_cap: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                items: VecDeque::new(),
                draining: false,
            }),
            queue_cap,
            batch_cap,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, QueueState<T>> {
        // Nothing under the lock can panic midway, so a poisoned lock still
        // holds a consistent queue.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Queue `item`. `acquire` takes the permit a new drainer needs, and is
    /// only called when none is running. It runs under the lock, so it must
    /// not block: a semaphore's `try_acquire` is what it is for.
    pub(crate) fn push<P>(&self, item: T, acquire: impl FnOnce() -> Option<P>) -> Push<T, P> {
        let mut state = self.lock();
        if state.items.len() >= self.queue_cap {
            return Push::Overloaded(item);
        }
        if state.draining {
            state.items.push_back(item);
            return Push::Queued;
        }
        let Some(permit) = acquire() else {
            return Push::Overloaded(item);
        };
        state.draining = true;
        state.items.push_back(item);
        Push::StartDrainer(permit)
    }

    /// The next batch, or `None` once the queue is empty, which also marks
    /// the drainer as gone, under the lock the emptiness was seen under.
    pub(crate) fn take_batch(&self) -> Option<Vec<T>> {
        let mut state = self.lock();
        if state.items.is_empty() {
            state.draining = false;
            return None;
        }
        let take = state.items.len().min(self.batch_cap);
        Some(state.items.drain(..take).collect())
    }

    /// Mark the drainer gone without the queue having been seen empty, for a
    /// drainer that is unwinding: the next push then starts a new one, which
    /// takes whatever is still queued.
    fn abandon(&self) {
        self.lock().draining = false;
    }
}

/// Clears the `draining` flag if the drainer unwinds, so a panic cannot leave
/// the queue without a drainer for ever.
struct DrainGuard<'a, T>(&'a Batcher<T>);

impl<T> Drop for DrainGuard<'_, T> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.abandon();
        }
    }
}

/// The three batched kinds' queues, one per permit pool they draw from.
pub(crate) struct Batchers {
    /// Subnet attestations and aggregates, from the attestation pool.
    votes: Batcher<Queued>,
    /// Sync committee messages, from the sync pool.
    sync: Batcher<Queued>,
    /// Data column sidecars, from the gossip pool.
    columns: Batcher<Queued>,
}

impl Default for Batchers {
    fn default() -> Self {
        Self {
            votes: Batcher::new(QUEUE_CAP, BATCH_CAP),
            sync: Batcher::new(QUEUE_CAP, BATCH_CAP),
            columns: Batcher::new(QUEUE_CAP, BATCH_CAP),
        }
    }
}

/// Which batcher an object goes through.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    Votes,
    Sync,
    Columns,
}

impl Kind {
    /// `None` for every object that keeps the per-message path.
    pub(crate) fn of(object: &Validated) -> Option<Self> {
        match object {
            Validated::Attestation { .. } | Validated::Aggregate { .. } => Some(Self::Votes),
            Validated::SyncCommitteeMessage { .. } => Some(Self::Sync),
            Validated::Column(_) => Some(Self::Columns),
            Validated::Block { .. }
            | Validated::Envelope(_)
            | Validated::ExecutionPayloadBid { .. }
            | Validated::ProposerPreferences(_)
            | Validated::PayloadAttestation(_)
            | Validated::Operation(_)
            | Validated::SyncContribution(_) => None,
        }
    }

    /// The metric label.
    fn label(self) -> &'static str {
        match self {
            Self::Votes => "votes",
            Self::Sync => "sync_committee",
            Self::Columns => "column",
        }
    }

    fn batcher(self, batchers: &Batchers) -> &Batcher<Queued> {
        match self {
            Self::Votes => &batchers.votes,
            Self::Sync => &batchers.sync,
            Self::Columns => &batchers.columns,
        }
    }
}

/// Queue `object` for batched verification, which the caller has found to be
/// of batched `kind`.
pub(crate) fn enqueue(
    server: &P2PServer,
    ctx: &Context<P2PServer>,
    kind: Kind,
    id: GossipId,
    object: Validated,
) {
    let pool = verdict::pool_of(&object);
    let permits = verdict::permits_for(server, &object).clone();
    let batchers = Arc::clone(&server.batchers);
    let topic = id.kind;
    let pushed = kind
        .batcher(&batchers)
        .push(Queued { id, object }, || permits.try_acquire_owned().ok());
    match pushed {
        Push::Queued => {}
        Push::Overloaded(Queued { id, object }) => {
            verdict::report_overloaded(server, pool, id, object)
        }
        Push::StartDrainer(permit) => {
            let store = server.store.clone();
            let actor = ctx.actor_ref();
            let in_use = metrics::PoolInUse::new(pool);
            let task = metrics::BlockingTask::new(topic);
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _in_use = in_use;
                let _run = task.start();
                drain(kind.batcher(&batchers), kind, &store, &actor);
            });
        }
    }
}

/// The drainer: verify batches until the queue is empty. It is the only one
/// running for its kind, which is what makes a batch; the per-message work
/// inside [`verify_batch`] is spread across cores with rayon.
fn drain(batcher: &Batcher<Queued>, kind: Kind, store: &Store, actor: &ActorRef<P2PServer>) {
    let _guard = DrainGuard(batcher);
    while let Some(batch) = batcher.take_batch() {
        let (ids, mut objects): (Vec<GossipId>, Vec<Validated>) = batch
            .into_iter()
            .map(|queued| (queued.id, queued.object))
            .unzip();
        let outcomes = verify_batch(store, kind, &mut objects);
        for ((id, object), (outcome, check)) in ids.into_iter().zip(objects).zip(outcomes) {
            let verdict = GossipVerdict {
                id,
                outcome,
                object,
                check,
            };
            let _ = actor
                .send(verdict)
                .inspect_err(|_| warn!("P2P actor stopped before a gossip verdict arrived"));
        }
    }
}

/// Verify `objects` as one batch and return one verdict per object, in order,
/// filling in what an `Accept` carries (an aggregate's attesting indices, a
/// sync message's seats).
///
/// A panic in the batch (a `Store` read's `.expect()` on a DB error, say) has
/// each object checked alone, where it costs only the one that causes it.
///
/// A vote whose block has no cached post-state is checked alone too: whether
/// it parks, or its state is read back, is [`verdict::check_alone`]'s call.
pub(crate) fn verify_batch(
    store: &Store,
    kind: Kind,
    objects: &mut [Validated],
) -> Vec<(Outcome, Check)> {
    metrics::observe_gossip_batch_size(kind.label(), objects.len());
    let Ok(outcomes) = guarded_try(|| batch_outcomes(store, objects)) else {
        return objects
            .par_iter_mut()
            .map(|object| verdict::check_alone(store, object))
            .collect();
    };
    if outcomes.len() > 1 && outcomes.iter().any(failed_its_crypto) {
        metrics::inc_gossip_batch_fallback(kind.label());
    }
    objects
        .par_iter_mut()
        .zip(outcomes)
        .map(|(object, outcome)| {
            if kind == Kind::Votes && outcome == Outcome::Ignore(IgnoreReason::StateUnavailable) {
                verdict::check_alone(store, object)
            } else {
                (outcome, Check::First)
            }
        })
        .collect()
}

/// Whether a signature or a proof is what failed: such a message fails its
/// whole batch, which is then checked one by one.
fn failed_its_crypto(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Reject(
            RejectReason::BadSignature
                | RejectReason::SelectionProof
                | RejectReason::AggregatorSignature
                | RejectReason::AggregateSignature
                | RejectReason::Kzg
        )
    )
}

/// Each object's outcome from its own kind's batched rules, in order.
fn batch_outcomes(store: &Store, objects: &mut [Validated]) -> Vec<Outcome> {
    let mut attestations = Vec::new();
    let mut aggregates = Vec::new();
    let mut messages = Vec::new();
    let mut columns = Vec::new();
    for object in objects.iter() {
        match object {
            Validated::Attestation {
                attestation,
                subnet_id,
            } => attestations.push((&**attestation, *subnet_id)),
            Validated::Aggregate { aggregate, .. } => aggregates.push(&**aggregate),
            Validated::SyncCommitteeMessage {
                message, subnet_id, ..
            } => messages.push((message, *subnet_id)),
            Validated::Column(sidecar) => columns.push(&**sidecar),
            // [`Kind::of`] queues the four kinds above only.
            _ => {}
        }
    }
    let mut attestations =
        gossip::attestation::stateful_checks_batch(store, &attestations).into_iter();
    let mut aggregates = gossip::aggregate::stateful_checks_batch(store, &aggregates).into_iter();
    let mut messages =
        gossip::sync_committee::message_stateful_checks_batch(store, &messages).into_iter();
    let mut columns = gossip::column::stateful_checks_batch(store, &columns).into_iter();
    let internal = Outcome::Ignore(IgnoreReason::Internal);
    objects
        .iter_mut()
        .map(|object| match object {
            Validated::Attestation { .. } => attestations.next().unwrap_or(internal),
            Validated::Column(_) => columns.next().unwrap_or(internal),
            Validated::Aggregate {
                attesting_indices, ..
            } => fill(attesting_indices, aggregates.next()),
            Validated::SyncCommitteeMessage { seats, .. } => fill(seats, messages.next()),
            _ => internal,
        })
        .collect()
}

/// `answer` as an outcome, with what an `Accept` carries put in `slot`.
fn fill<T>(slot: &mut T, answer: Option<Result<T, Outcome>>) -> Outcome {
    match answer.unwrap_or(Err(Outcome::Ignore(IgnoreReason::Internal))) {
        Ok(value) => {
            *slot = value;
            Outcome::Accept
        }
        Err(outcome) => outcome,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn batcher(queue_cap: usize, batch_cap: usize) -> Batcher<u32> {
        Batcher::new(queue_cap, batch_cap)
    }

    #[test]
    fn the_first_push_starts_a_drainer_and_later_ones_queue_behind_it() {
        let batcher = batcher(8, 8);
        assert!(matches!(
            batcher.push(1, || Some(())),
            Push::StartDrainer(())
        ));
        assert!(matches!(
            batcher.push(2, || -> Option<()> { panic!("no second permit") }),
            Push::Queued
        ));
        assert_eq!(batcher.take_batch(), Some(vec![1, 2]));
    }

    #[test]
    fn a_push_without_a_permit_is_overloaded_and_queues_nothing() {
        let batcher = batcher(8, 8);
        assert!(matches!(
            batcher.push(1, || None::<()>),
            Push::Overloaded(1)
        ));
        // Nothing was queued and no drainer is recorded: the next push may
        // still start one.
        assert!(matches!(
            batcher.push(2, || Some(())),
            Push::StartDrainer(())
        ));
        assert_eq!(batcher.take_batch(), Some(vec![2]));
    }

    #[test]
    fn a_full_queue_answers_overloaded() {
        let batcher = batcher(2, 8);
        assert!(matches!(
            batcher.push(1, || Some(())),
            Push::StartDrainer(())
        ));
        assert!(matches!(batcher.push(2, || Some(())), Push::Queued));
        assert!(matches!(batcher.push(3, || Some(())), Push::Overloaded(3)));
        // Taking a batch frees room again.
        assert_eq!(batcher.take_batch(), Some(vec![1, 2]));
        assert!(matches!(batcher.push(4, || Some(())), Push::Queued));
    }

    #[test]
    fn a_batch_is_at_most_the_batch_cap_and_keeps_arrival_order() {
        let batcher = batcher(16, 3);
        for item in 0..7 {
            batcher.push(item, || Some(()));
        }
        assert_eq!(batcher.take_batch(), Some(vec![0, 1, 2]));
        assert_eq!(batcher.take_batch(), Some(vec![3, 4, 5]));
        assert_eq!(batcher.take_batch(), Some(vec![6]));
        assert_eq!(batcher.take_batch(), None);
    }

    #[test]
    fn a_message_pushed_after_the_drainer_saw_an_empty_queue_starts_a_new_drainer() {
        let batcher = batcher(8, 8);
        batcher.push(1, || Some(()));
        assert_eq!(batcher.take_batch(), Some(vec![1]));
        assert_eq!(batcher.take_batch(), None);
        // The drainer has left; this one must not wait behind it.
        assert!(matches!(
            batcher.push(2, || Some(())),
            Push::StartDrainer(())
        ));
        assert_eq!(batcher.take_batch(), Some(vec![2]));
    }

    #[test]
    fn an_abandoned_drainer_leaves_its_queue_to_the_next_push() {
        let batcher = batcher(8, 8);
        batcher.push(1, || Some(()));
        batcher.abandon();
        assert!(matches!(
            batcher.push(2, || Some(())),
            Push::StartDrainer(())
        ));
        assert_eq!(batcher.take_batch(), Some(vec![1, 2]));
    }

    /// Hammer one batcher from several producers while drainers come and go:
    /// every item pushed is either rejected on the spot or taken by exactly
    /// one batch, and none is left behind once the producers stop.
    #[test]
    fn every_pushed_item_is_answered_while_drainers_finish_and_restart() {
        let batcher = Arc::new(batcher(64, 5));
        let answered = Arc::new(AtomicUsize::new(0));
        let producers = 4;
        let per_producer = 500;
        let mut handles = Vec::new();
        for producer in 0..producers {
            let batcher = Arc::clone(&batcher);
            let answered = Arc::clone(&answered);
            handles.push(std::thread::spawn(move || {
                let mut drainers = Vec::new();
                for item in 0..per_producer {
                    match batcher.push((producer * per_producer + item) as u32, || Some(())) {
                        Push::Queued => {}
                        Push::Overloaded(_) => {
                            answered.fetch_add(1, Ordering::SeqCst);
                        }
                        Push::StartDrainer(()) => {
                            let batcher = Arc::clone(&batcher);
                            let answered = Arc::clone(&answered);
                            drainers.push(std::thread::spawn(move || {
                                while let Some(batch) = batcher.take_batch() {
                                    answered.fetch_add(batch.len(), Ordering::SeqCst);
                                }
                            }));
                        }
                    }
                }
                for drainer in drainers {
                    drainer.join().expect("drainer");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("producer");
        }
        // Whatever a drainer left queued when it exited is picked up by a
        // push that came after, so nothing is stranded.
        assert_eq!(batcher.take_batch(), None);
        assert_eq!(answered.load(Ordering::SeqCst), producers * per_producer);
    }
}

/// [`verify_batch`] against states that verify real signatures.
#[cfg(test)]
mod verify_tests {
    use ethlambda_state_transition::beacon::bls;
    use ethlambda_state_transition::beacon::constants::{
        DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_BEACON_ATTESTER, DOMAIN_SELECTION_PROOF,
    };
    use ethlambda_state_transition::beacon::fork::ForkName;
    use ethlambda_state_transition::beacon::gossip::attestation::compute_subnet_for_attestation;
    use ethlambda_state_transition::beacon::gossip::{IgnoreReason, RejectReason};
    use ethlambda_state_transition::beacon::helpers::accessors::{
        CommitteeCacheExt as _, get_beacon_committee,
    };
    use ethlambda_state_transition::beacon::helpers::misc::{
        compute_domain, compute_signing_root, compute_start_slot_at_epoch,
    };
    use ethlambda_state_transition::beacon::helpers::test_state::{
        sign_for, with_signing_validators_at,
    };
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_storage::{CacheKey, Store};
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::electra::{self, SingleAttestation};
    use ethlambda_types::beacon::containers::shared::{AttestationData, Checkpoint, Fork};
    use ethlambda_types::beacon::containers::{
        DataColumnSidecar, SignedAggregateAndProof, SignedBeaconBlock,
    };
    use ethlambda_types::beacon::primitives::{H256, HashTreeRoot as _, Root};

    use super::*;
    use crate::test_support::valid_shaped_sidecar;

    const FULU_EPOCH: u64 = 2;

    /// A store holding the vote block's state, `attesters` correctly signed
    /// votes from distinct members of one committee, and their subnet. The
    /// vote is cast in a fork's first slot with no block, so it is signed
    /// under the schedule's domain, as the rules' own tests do.
    fn votes(attesters: usize) -> (Store, Vec<SingleAttestation>, u64) {
        let config = Config::mainnet()
            .with_fork_epoch(ForkName::Electra, 0)
            .with_fork_epoch(ForkName::Fulu, FULU_EPOCH);
        let mut state = with_signing_validators_at(ForkName::Electra, 256);
        let pre_fork_slot = compute_start_slot_at_epoch(FULU_EPOCH) - 1;
        *state.slot_mut() = pre_fork_slot;
        *state.fork_mut() = Fork {
            previous_version: config.deneb_fork_version,
            current_version: config.electra_fork_version,
            epoch: 0,
        };
        state.apply_pending_mutations();

        let anchor = ethlambda_types::checkpoint::Checkpoint {
            root: H256::ZERO,
            slot: 0,
        };
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            config.genesis_time,
            config.clone(),
            H256::ZERO,
            anchor,
            0,
        );
        let block_root = Root::repeat_byte(7);
        let block = SignedBeaconBlock::Electra(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: pre_fork_slot,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        });
        store
            .insert_pending_block(block_root, block)
            .expect("insert the voted block");
        store.cache_state(CacheKey::BlockState(block_root), Arc::new(state.clone()));

        let slot = compute_start_slot_at_epoch(FULU_EPOCH);
        let committee = get_beacon_committee(&state, slot, 0).expect("committee");
        assert!(committee.len() >= attesters, "the committee is big enough");
        let data = AttestationData {
            slot,
            index: 0,
            beacon_block_root: block_root,
            source: Default::default(),
            target: Checkpoint {
                epoch: FULU_EPOCH,
                root: block_root,
            },
        };
        let domain = compute_domain(
            DOMAIN_BEACON_ATTESTER,
            config.fulu_fork_version,
            state.genesis_validators_root(),
        );
        let signing_root = compute_signing_root(data.hash_tree_root(), domain);
        let votes = committee
            .iter()
            .take(attesters)
            .map(|&attester_index| SingleAttestation {
                committee_index: 0,
                attester_index,
                data,
                signature: sign_for(attester_index as usize, signing_root),
            })
            .collect();
        let committees_per_slot = store
            .committee_cache()
            .committees(&state, FULU_EPOCH)
            .committees_per_slot();
        let subnet_id = compute_subnet_for_attestation(committees_per_slot, slot, 0, &config);
        (store, votes, subnet_id)
    }

    fn object(attestation: SingleAttestation, subnet_id: u64) -> Validated {
        Validated::Attestation {
            attestation: Box::new(attestation),
            subnet_id,
        }
    }

    fn outcomes(store: &Store, kind: Kind, objects: &mut [Validated]) -> Vec<Outcome> {
        verify_batch(store, kind, objects)
            .into_iter()
            .map(|(outcome, _)| outcome)
            .collect()
    }

    #[test]
    fn a_drain_of_valid_attestations_accepts_every_one() {
        let (store, votes, subnet_id) = votes(6);
        let mut objects: Vec<Validated> = votes
            .into_iter()
            .map(|vote| object(vote, subnet_id))
            .collect();
        let outcomes = outcomes(&store, Kind::Votes, &mut objects);
        assert_eq!(outcomes, vec![Outcome::Accept; 6]);
    }

    /// The batch fails on the forged signature, and the fallback then settles
    /// each message on its own: only the forged one is rejected.
    #[test]
    fn one_forged_signature_rejects_only_that_attestation() {
        let (store, mut votes, subnet_id) = votes(6);
        let forged = 3;
        votes[forged].signature = sign_for(
            votes[forged].attester_index as usize + 1,
            votes[forged].data.hash_tree_root(),
        );
        let mut objects: Vec<Validated> = votes
            .into_iter()
            .map(|vote| object(vote, subnet_id))
            .collect();
        let outcomes = outcomes(&store, Kind::Votes, &mut objects);
        for (position, outcome) in outcomes.into_iter().enumerate() {
            if position == forged {
                assert_eq!(outcome, Outcome::Reject(RejectReason::BadSignature));
            } else {
                assert_eq!(outcome, Outcome::Accept, "message {position}");
            }
        }
    }

    /// A message that fails a rule before its signature is judged by that rule
    /// and takes nothing from the batch; one that fails a rule after a good
    /// signature gets that rule's verdict; the rest are accepted.
    #[test]
    fn rule_failures_in_a_batch_keep_their_own_verdicts() {
        let (store, votes, subnet_id) = votes(4);
        let mut objects = vec![
            object(votes[0].clone(), subnet_id),
            // On the wrong subnet.
            object(votes[1].clone(), subnet_id + 1),
            // An unknown block: nothing to verify.
            object(
                {
                    let mut vote = votes[2].clone();
                    vote.data.beacon_block_root = Root::repeat_byte(1);
                    vote
                },
                subnet_id,
            ),
            object(votes[3].clone(), subnet_id),
        ];
        let outcomes = outcomes(&store, Kind::Votes, &mut objects);
        assert_eq!(
            outcomes,
            vec![
                Outcome::Accept,
                Outcome::Reject(RejectReason::WrongSubnet),
                Outcome::Ignore(IgnoreReason::UnknownBlock),
                Outcome::Accept,
            ]
        );
    }

    /// The aggregate of every vote in `votes`, sent by the first voter.
    fn aggregate_of(
        store: &Store,
        votes: &[SingleAttestation],
    ) -> electra::SignedAggregateAndProof {
        let data = votes[0].data;
        let config = store.config();
        let state = store
            .cached_state(CacheKey::BlockState(data.beacon_block_root))
            .expect("the voted state");
        let committee = get_beacon_committee(&state, data.slot, 0).expect("committee");
        let bits: Vec<bool> = committee
            .iter()
            .map(|member| votes.iter().any(|vote| vote.attester_index == *member))
            .collect();
        let mut committee_bits = electra::CommitteeBits::default();
        committee_bits.set(0, true).expect("committee 0");
        let signatures: Vec<_> = votes.iter().map(|vote| vote.signature).collect();
        let aggregator_index = votes[0].attester_index;
        let sign = |domain_type, root| {
            let domain = compute_domain(
                domain_type,
                config.fulu_fork_version,
                state.genesis_validators_root(),
            );
            sign_for(
                aggregator_index as usize,
                compute_signing_root(root, domain),
            )
        };
        let message = electra::AggregateAndProof {
            aggregator_index,
            aggregate: electra::Attestation {
                aggregation_bits: bits.try_into().expect("within the bound"),
                data,
                signature: bls::aggregate(&signatures).expect("signatures to aggregate"),
                committee_bits,
            },
            selection_proof: sign(DOMAIN_SELECTION_PROOF, data.slot.hash_tree_root()),
        };
        let signature = sign(DOMAIN_AGGREGATE_AND_PROOF, message.hash_tree_root());
        electra::SignedAggregateAndProof { message, signature }
    }

    /// Aggregates failing at each stage of the rules, among valid ones and a
    /// subnet vote, get the verdicts they get alone, and the valid ones their
    /// attesting indices.
    #[test]
    fn aggregates_in_a_batch_get_the_verdicts_they_get_alone() {
        let (store, votes, subnet_id) = votes(6);
        let valid = aggregate_of(&store, &votes);
        let mut bad_envelope = valid.clone();
        bad_envelope.signature = votes[1].signature;
        let mut bad_proof = valid.clone();
        bad_proof.message.selection_proof = votes[1].signature;
        // Its votes' signature misses one of the attesters it names.
        let mut bad_votes = aggregate_of(&store, &votes);
        bad_votes.message.aggregate.signature = votes[0].signature;
        let bad_votes = resigned(&store, bad_votes);
        let cases = [
            (valid.clone(), Outcome::Accept),
            (
                bad_envelope,
                Outcome::Reject(RejectReason::AggregatorSignature),
            ),
            (bad_proof, Outcome::Reject(RejectReason::SelectionProof)),
            (bad_votes, Outcome::Reject(RejectReason::AggregateSignature)),
            (valid, Outcome::Accept),
        ];
        let mut objects: Vec<Validated> = vec![object(votes[2].clone(), subnet_id)];
        let mut expected = vec![Outcome::Accept];
        for (aggregate, outcome) in cases {
            let aggregate = SignedAggregateAndProof::Electra(aggregate);
            let alone = gossip::aggregate::stateful_checks(&store, &aggregate);
            assert_eq!(alone.map_or_else(|err| err, |_| Outcome::Accept), outcome);
            expected.push(outcome);
            objects.push(Validated::Aggregate {
                aggregate: Box::new(aggregate),
                attesting_indices: Vec::new(),
            });
        }
        assert_eq!(outcomes(&store, Kind::Votes, &mut objects), expected);
        let mut voters: Vec<_> = votes.iter().map(|vote| vote.attester_index).collect();
        voters.sort_unstable();
        for (object, outcome) in objects.iter().zip(expected).skip(1) {
            let Validated::Aggregate {
                attesting_indices, ..
            } = object
            else {
                panic!("an aggregate");
            };
            let mut indices = attesting_indices.clone();
            indices.sort_unstable();
            let resolved = if outcome == Outcome::Accept {
                voters.clone()
            } else {
                Vec::new()
            };
            assert_eq!(indices, resolved);
        }
    }

    /// `signed` with its envelope signed again, after a change inside it.
    fn resigned(
        store: &Store,
        mut signed: electra::SignedAggregateAndProof,
    ) -> electra::SignedAggregateAndProof {
        let root = signed.message.aggregate.data.beacon_block_root;
        let state = store
            .cached_state(CacheKey::BlockState(root))
            .expect("the voted state");
        let domain = compute_domain(
            DOMAIN_AGGREGATE_AND_PROOF,
            store.config().fulu_fork_version,
            state.genesis_validators_root(),
        );
        signed.signature = sign_for(
            signed.message.aggregator_index as usize,
            compute_signing_root(signed.message.hash_tree_root(), domain),
        );
        signed
    }

    #[test]
    fn a_single_message_batch_matches_the_one_by_one_verdict() {
        let (store, votes, subnet_id) = votes(1);
        let mut objects = vec![object(votes[0].clone(), subnet_id)];
        assert_eq!(
            outcomes(&store, Kind::Votes, &mut objects),
            vec![Outcome::Accept]
        );
    }

    #[test]
    fn an_empty_batch_has_no_verdicts() {
        let (store, _, _) = votes(0);
        assert!(outcomes(&store, Kind::Votes, &mut []).is_empty());
    }

    /// Columns whose parent is unknown and whose header no state can check are
    /// ignored by the rules before their proofs; the batch has no proofs to verify for them, and each still gets its verdict.
    #[test]
    fn columns_decided_before_their_proofs_get_their_verdicts() {
        let (store, _, _) = votes(0);
        let mut objects: Vec<Validated> = (0..3)
            .map(|index| {
                Validated::Column(Box::new(DataColumnSidecar::Fulu(valid_shaped_sidecar(
                    5, index,
                ))))
            })
            .collect();
        let outcomes = outcomes(&store, Kind::Columns, &mut objects);
        assert_eq!(
            outcomes,
            vec![Outcome::Ignore(IgnoreReason::SignatureUnverified); 3]
        );
    }
}
