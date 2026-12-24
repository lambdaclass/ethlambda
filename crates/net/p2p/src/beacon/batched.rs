//! Gossip kinds whose stateful checks run many messages at a time.
//!
//! A block's data columns, and a slot's `sync_committee_{subnet_id}` messages,
//! all arrive at almost the same moment, and most of what checking one costs
//! can be shared: a KZG batch and a signature batch each pay their fixed work
//! once however much is in them, and the block or head state the rules read is
//! the same for all of them. So these two kinds are queued here instead of
//! taking a blocking task each:
//!
//! ```text
//! cheap checks ─ permit? ─no─► Ignore(Overloaded)
//!                  │ yes
//!                  ▼
//!               waiting ──► up to `workers` blocking tasks, each taking
//!                           whatever is waiting, `max_batch` at most, until
//!                           nothing is left ──► one GossipVerdict a message
//! ```
//!
//! Nothing waits for a batch to fill. A message arriving with a worker free is
//! checked at once and alone; batches form only from what arrives while every
//! worker is busy, which is when they pay.
//!
//! A message holds its permit from the queue until its verdict is sent, so the
//! pool's size bounds how much waits as well as how much runs. Each message
//! gets the verdict it would get alone: a batch that fails is checked again
//! one by one.

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use ethlambda_state_transition::beacon::gossip::{IgnoreReason, Outcome, column, sync_committee};
use ethlambda_storage::Store;
use spawned_concurrency::tasks::ActorRef;
use tokio::sync::OwnedSemaphorePermit;
use tracing::{error, warn};

use crate::beacon::verdict::{Check, GossipId, GossipVerdict, Validated, guarded};
use crate::{P2PServer, metrics};

/// How many columns one worker checks at once. See
/// [`column::KZG_BATCH_COLUMNS`] for why 16.
const COLUMN_BATCH: usize = column::KZG_BATCH_COLUMNS;

/// The most column workers at once: a supernode's 128 columns of one block in
/// batches of 16. Fewer on a machine with fewer cores, since a KZG batch is
/// one core's work from start to end.
const MAX_COLUMN_WORKERS: usize = 8;

/// How many sync committee messages one worker checks at once. The signature
/// batch saves little more past this, and a bad signature has its whole batch
/// checked again one by one.
const SYNC_MESSAGE_BATCH: usize = 64;

/// The most sync committee message workers at once. Two, so a batch being
/// checked again one by one does not hold up the messages behind it.
const SYNC_MESSAGE_WORKERS: usize = 2;

/// The queues of the kinds checked in batches.
#[derive(Clone)]
pub(crate) struct BatchedChecks {
    columns: Arc<Queue>,
    sync_messages: Arc<Queue>,
}

impl Default for BatchedChecks {
    fn default() -> Self {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        Self {
            columns: Arc::new(Queue::new(COLUMN_BATCH, cores.min(MAX_COLUMN_WORKERS))),
            sync_messages: Arc::new(Queue::new(SYNC_MESSAGE_BATCH, SYNC_MESSAGE_WORKERS)),
        }
    }
}

impl BatchedChecks {
    /// The queue `object`'s kind is checked through. `None` for a kind that
    /// takes a blocking task a message.
    pub(crate) fn queue_for(&self, object: &Validated) -> Option<&Arc<Queue>> {
        match object {
            Validated::Column(_) => Some(&self.columns),
            Validated::SyncCommitteeMessage { .. } => Some(&self.sync_messages),
            _ => None,
        }
    }
}

/// One message waiting for its checks, with the permit it holds until its
/// verdict is sent.
pub(crate) struct Waiting {
    pub(crate) id: GossipId,
    pub(crate) object: Validated,
    pub(crate) permit: OwnedSemaphorePermit,
    pub(crate) in_use: metrics::PoolInUse,
}

pub(crate) struct Queue {
    max_batch: usize,
    max_workers: usize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    waiting: VecDeque<(Waiting, Instant)>,
    /// Blocking tasks taking from `waiting`, spawned and not finished.
    workers: usize,
}

impl Queue {
    fn new(max_batch: usize, max_workers: usize) -> Self {
        Self {
            max_batch,
            max_workers,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing panics while holding it, and the queue is whole at every
        // point it could.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue `waiting`, with another worker for it if there is room for one.
    pub(crate) fn push(
        self: &Arc<Self>,
        store: &Store,
        actor: ActorRef<P2PServer>,
        waiting: Waiting,
    ) {
        {
            let mut state = self.state();
            state.waiting.push_back((waiting, Instant::now()));
            if state.workers >= self.max_workers {
                // A worker leaves only once it has found the queue empty,
                // under this lock, so one of them will take this message.
                return;
            }
            state.workers += 1;
        }
        let queue = self.clone();
        let store = store.clone();
        tokio::task::spawn_blocking(move || {
            while let Some(batch) = queue.next_batch() {
                check_batch(&store, &actor, batch);
            }
        });
    }

    /// The next messages to check together, oldest first. `None` when nothing
    /// waits, and then the calling worker no longer counts and must stop.
    fn next_batch(&self) -> Option<Vec<Waiting>> {
        let mut state = self.state();
        if state.waiting.is_empty() {
            state.workers -= 1;
            return None;
        }
        let size = state.waiting.len().min(self.max_batch);
        let batch: Vec<(Waiting, Instant)> = state.waiting.drain(..size).collect();
        drop(state);
        let batch = batch.into_iter().map(|(waiting, queued_at)| {
            metrics::observe_validation_queue(waiting.id.kind, queued_at.elapsed());
            waiting
        });
        Some(batch.collect())
    }
}

/// Check `batch`, messages of one queue, and send the actor a verdict each.
fn check_batch(store: &Store, actor: &ActorRef<P2PServer>, mut batch: Vec<Waiting>) {
    let Some(kind) = batch.first().map(|waiting| waiting.id.kind) else {
        return;
    };
    metrics::observe_gossip_batch_size(kind, batch.len());
    let outcomes = {
        let _run = metrics::BlockingRun::start(kind);
        let mut objects: Vec<&mut Validated> = batch
            .iter_mut()
            .map(|waiting| &mut waiting.object)
            .collect();
        outcomes(store, &mut objects)
    };
    for (waiting, outcome) in batch.into_iter().zip(outcomes) {
        let Waiting {
            id,
            object,
            permit,
            in_use,
        } = waiting;
        let verdict = GossipVerdict {
            id,
            outcome,
            object,
            check: Check::First,
        };
        let _ = actor
            .send(verdict)
            .inspect_err(|_| warn!("P2P actor stopped before a gossip verdict arrived"));
        drop((permit, in_use));
    }
}

/// The outcome of each of `objects`, in order. A panic in the batch (a `Store`
/// read's `.expect()` on a DB error, say) has each checked alone, so it costs
/// only the messages that cause it (see [`guarded`]).
fn outcomes(store: &Store, objects: &mut [&mut Validated]) -> Vec<Outcome> {
    // One message has nothing to share: the ordinary path.
    if objects.len() > 1 {
        let together = catch_unwind(AssertUnwindSafe(|| batch_outcomes(store, objects)));
        match together {
            Ok(outcomes) if outcomes.len() == objects.len() => return outcomes,
            Ok(_) => error!("A gossip batch answered for another number of messages"),
            Err(_) => error!("A gossip batch panicked; checking its messages one by one"),
        }
    }
    objects
        .iter_mut()
        .map(|object| guarded(|| object.stateful_checks(store)))
        .collect()
}

fn batch_outcomes(store: &Store, objects: &mut [&mut Validated]) -> Vec<Outcome> {
    let columns: Vec<_> = objects
        .iter()
        .filter_map(|object| match object {
            Validated::Column(sidecar) => Some(&**sidecar),
            _ => None,
        })
        .collect();
    let messages: Vec<_> = objects
        .iter()
        .filter_map(|object| match object {
            Validated::SyncCommitteeMessage {
                message, subnet_id, ..
            } => Some((message, *subnet_id)),
            _ => None,
        })
        .collect();
    let mut columns = column::stateful_checks_batch(store, &columns).into_iter();
    let mut messages = sync_committee::message_stateful_checks_batch(store, &messages).into_iter();
    let missing = Outcome::Ignore(IgnoreReason::Internal);
    objects
        .iter_mut()
        .map(|object| match object {
            Validated::Column(_) => columns.next().unwrap_or(missing),
            Validated::SyncCommitteeMessage { seats, .. } => match messages.next() {
                Some(Ok(resolved)) => {
                    *seats = resolved;
                    Outcome::Accept
                }
                Some(Err(outcome)) => outcome,
                None => missing,
            },
            // `BatchedChecks::queue_for` queues the two kinds above only.
            other => other.stateful_checks(store),
        })
        .collect()
}
