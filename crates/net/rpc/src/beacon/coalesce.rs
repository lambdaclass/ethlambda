//! Sharing the Beacon API's expensive reads between the requests that want
//! them at once ([`SingleFlight`]), and keeping a few of their answers for the
//! requests that follow ([`WeightedLru`]).
//!
//! A state rebuild or a blob recovery costs up to a second of CPU and
//! hundreds of megabytes, and clients ask for the same one together: every
//! client following `finalized` asks for the new finalized state within
//! moments of the epoch that finalized it. Without sharing, each of those
//! requests queues at the same admission gate to repeat the same work, and
//! the queue overflowing turns work the node is already doing into `503`s.
//!
//! # A flight
//!
//! The first request for a key *leads*: it registers the key, admits itself
//! through the work's gate, and runs the work. Every request for that key
//! arriving before the leader answers *follows*: it takes no permit and no
//! queue place, and waits (at most a deadline its caller picks) for the
//! leader's answer, which it gets as a copy, an error included. An answer is
//! handed to that flight's followers only, never kept by the flight: the next
//! request after it starts afresh, so a transient failure (a `503`, data
//! columns that have not arrived yet) is never served to a later request.
//!
//! The leader answers in a fixed order: whatever it caches is cached first,
//! then its entry is removed, then the answer is published. A request arriving
//! after the removal finds the cache (or, after a failure, starts a fresh
//! flight), never a finished flight whose answer it would inherit.
//!
//! The answer is published through a [`Flight`] guard, which the leader moves
//! into its blocking task with its permit, so a client hanging up cannot
//! abandon work its followers wait on. A guard dropped unanswered (a leader
//! cancelled while still queued for its permit, or a task that panicked)
//! removes the entry and closes the channel; each follower then goes round
//! once more, and one of them leads.

use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use tokio::sync::watch;

use super::ApiError;

/// What a flight publishes: `None` until the leader has an answer.
type Answer<V> = Option<Result<V, ApiError>>;

/// The flights under way, by key, each with the channel its answer is
/// published on.
type InFlight<K, V> = Mutex<HashMap<K, watch::Receiver<Answer<V>>>>;

/// How many times a request joins a key's flight before giving up: its first
/// try, and one more after a leader that left without answering.
const MAX_JOINS: usize = 2;

/// The `503` for a request that found no answer in time.
fn busy() -> ApiError {
    ApiError::ServiceUnavailable("the node is busy; retry later")
}

/// One computation per key at a time, shared by every request that wants it
/// while it runs. See the module documentation.
pub(crate) struct SingleFlight<K, V> {
    in_flight: Arc<InFlight<K, V>>,
}

impl<K, V> Default for SingleFlight<K, V> {
    fn default() -> Self {
        Self {
            in_flight: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

/// A request's place in its key's flight.
pub(crate) enum Joined<K: Eq + Hash, V> {
    /// No flight was under way: this request runs the work and answers
    /// everyone through the [`Flight`].
    Lead(Flight<K, V>),
    /// Another request leads: this one waits for its answer.
    Follow(Follower<V>),
}

impl<K: Eq + Hash + Clone, V: Clone> SingleFlight<K, V> {
    /// Joins `key`'s flight, or starts it. Looked up and registered under one
    /// hold of the lock, so two requests can never both lead one key.
    pub(crate) fn join(&self, key: K) -> Joined<K, V> {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(answer) = in_flight.get(&key) {
            return Joined::Follow(Follower(answer.clone()));
        }
        let (sender, answer) = watch::channel(None);
        in_flight.insert(key.clone(), answer);
        Joined::Lead(Flight {
            in_flight: Arc::clone(&self.in_flight),
            key,
            sender,
            removed: false,
        })
    }

    /// `key`'s value: `cached`'s when it has one, otherwise the answer of the
    /// flight computing it, waited for as a follower for at most `max_wait`
    /// (a `503` past it), or computed as its leader by `lead`.
    ///
    /// `lead` is handed the [`Flight`] and must answer through it (moving it
    /// into the blocking task that does the work, so the answer outlives this
    /// request); it runs at most once, and only when this request leads.
    /// `cached` is asked before each join and again on taking the lead, so
    /// an answer a flight cached just before it ended is taken rather than
    /// computed again. A follower whose leader left without answering joins
    /// again, once.
    pub(crate) async fn run<Lead, Fut>(
        &self,
        key: K,
        max_wait: Duration,
        cached: impl Fn() -> Option<V>,
        lead: Lead,
    ) -> Result<V, ApiError>
    where
        Lead: FnOnce(Flight<K, V>) -> Fut,
        Fut: Future<Output = Result<V, ApiError>>,
    {
        for _ in 0..MAX_JOINS {
            if let Some(value) = cached() {
                return Ok(value);
            }
            match self.join(key.clone()) {
                Joined::Lead(flight) => {
                    if let Some(value) = cached() {
                        flight.publish(Ok(value.clone()));
                        return Ok(value);
                    }
                    return lead(flight).await;
                }
                Joined::Follow(follower) => match follower.wait(max_wait).await {
                    Waited::Answered(answer) => return answer,
                    Waited::TimedOut => return Err(busy()),
                    Waited::Abandoned => continue,
                },
            }
        }
        Err(busy())
    }

    /// How many flights are under way, for tests.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// The leader's hold on its flight: answering through it, or dropping it
/// unanswered, is what ends the flight.
pub(crate) struct Flight<K: Eq + Hash, V> {
    in_flight: Arc<InFlight<K, V>>,
    key: K,
    sender: watch::Sender<Answer<V>>,
    /// Whether the entry has been removed already, so [`Drop`] does not
    /// remove it again (by then it could be a newer flight's).
    removed: bool,
}

impl<K: Eq + Hash, V> Flight<K, V> {
    /// Hands `answer` to every follower. The entry is removed first, so a
    /// request arriving from here on starts afresh (finding whatever the
    /// leader cached beforehand) rather than joining a flight that is over.
    pub(crate) fn publish(mut self, answer: Result<V, ApiError>) {
        self.remove();
        self.sender.send_replace(Some(answer));
    }

    fn remove(&mut self) {
        if std::mem::replace(&mut self.removed, true) {
            return;
        }
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // The entry under the key is this flight's until it is removed here,
        // since no other flight for the key can start before then; checked
        // anyway, so a removal can only ever take its own entry.
        let ours = in_flight
            .get(&self.key)
            .is_some_and(|answer| answer.same_channel(&self.sender.subscribe()));
        if ours {
            in_flight.remove(&self.key);
        }
    }
}

impl<K: Eq + Hash, V> Drop for Flight<K, V> {
    /// A flight ending unanswered (its leader cancelled, or its task
    /// panicking) removes its entry; the sender, dropped next, closes the
    /// channel, which tells each follower to join again.
    fn drop(&mut self) {
        self.remove();
    }
}

/// A follower's wait for its leader's answer.
pub(crate) struct Follower<V>(watch::Receiver<Answer<V>>);

/// How a follower's wait ended.
pub(crate) enum Waited<V> {
    Answered(Result<V, ApiError>),
    /// The leader left without answering.
    Abandoned,
    TimedOut,
}

impl<V: Clone> Follower<V> {
    /// Waits at most `max_wait` for the leader's answer.
    pub(crate) async fn wait(mut self, max_wait: Duration) -> Waited<V> {
        match tokio::time::timeout(max_wait, self.0.wait_for(Option::is_some)).await {
            // Copied out at once: the borrow holds the channel's read lock.
            Ok(Ok(answer)) => match answer.clone() {
                Some(answer) => Waited::Answered(answer),
                None => Waited::Abandoned,
            },
            Ok(Err(_closed)) => Waited::Abandoned,
            Err(_elapsed) => Waited::TimedOut,
        }
    }
}

/// A least-recently-used map bounded by the total weight of its values (a
/// count, with every weight one, or a byte budget).
///
/// For a handful to a few hundred entries: a lookup scans them, which at that
/// size costs less than the requests it saves and needs no second index.
pub(crate) struct WeightedLru<K, V> {
    /// Least recently used first.
    entries: VecDeque<(K, V, usize)>,
    weight: usize,
    max_weight: usize,
}

impl<K: PartialEq, V: Clone> WeightedLru<K, V> {
    pub(crate) fn new(max_weight: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            weight: 0,
            max_weight,
        }
    }

    /// `key`'s value, which becomes the most recently used.
    pub(crate) fn get(&mut self, key: &K) -> Option<V> {
        let position = self.entries.iter().position(|(held, ..)| held == key)?;
        let entry = self.entries.remove(position)?;
        let value = entry.1.clone();
        self.entries.push_back(entry);
        Some(value)
    }

    /// Keeps `value` under `key`, weighing `weight`, replacing what `key`
    /// held, and evicts the least recently used entries until the total fits
    /// the budget. A value heavier than the whole budget is not kept.
    pub(crate) fn insert(&mut self, key: K, value: V, weight: usize) {
        if let Some(position) = self.entries.iter().position(|(held, ..)| *held == key)
            && let Some((_, _, replaced)) = self.entries.remove(position)
        {
            self.weight -= replaced;
        }
        if weight > self.max_weight {
            return;
        }
        while self.weight + weight > self.max_weight {
            let Some((_, _, evicted)) = self.entries.pop_front() else {
                break;
            };
            self.weight -= evicted;
        }
        self.weight += weight;
        self.entries.push_back((key, value, weight));
    }

    /// The total weight held, for tests.
    #[cfg(test)]
    pub(crate) fn weight(&self) -> usize {
        self.weight
    }

    /// How many entries are held, for tests.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const WAIT: Duration = Duration::from_secs(5);

    /// Runs `key`'s flight with `lead` parked until `release` fires, then
    /// answering `value`, so a test can line followers up behind it.
    async fn parked_run(
        flights: Arc<SingleFlight<u32, u64>>,
        key: u32,
        calls: Arc<AtomicUsize>,
        release: Arc<tokio::sync::Notify>,
        value: Result<u64, ApiError>,
    ) -> Result<u64, ApiError> {
        flights
            .run(
                key,
                WAIT,
                || None,
                |flight| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    release.notified().await;
                    flight.publish(value.clone());
                    value
                },
            )
            .await
    }

    async fn until(condition: impl Fn() -> bool) {
        for _ in 0..1000 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("the condition never held");
    }

    /// A burst for one key runs the work once and hands everyone its answer;
    /// the entry is gone once it has.
    #[tokio::test]
    async fn a_burst_for_one_key_runs_once() {
        let flights = Arc::new(SingleFlight::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Notify::new());
        let tasks: Vec<_> = (0..16)
            .map(|_| {
                tokio::spawn(parked_run(
                    flights.clone(),
                    7,
                    calls.clone(),
                    release.clone(),
                    Ok(42),
                ))
            })
            .collect();
        until(|| calls.load(Ordering::SeqCst) == 1).await;
        // Every other request has joined by now or joins the flight still
        // under way: the leader is parked until released.
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_one();
        for task in tasks {
            assert_eq!(task.await.unwrap().unwrap(), 42);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(flights.len(), 0);
    }

    /// A leader's error reaches its followers, and the next request computes
    /// afresh rather than being handed it again.
    #[tokio::test]
    async fn an_error_is_shared_with_followers_but_not_kept() {
        let flights = Arc::new(SingleFlight::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Notify::new());
        let failed = Err(ApiError::NotFound("not yet"));
        let leader = tokio::spawn(parked_run(
            flights.clone(),
            1,
            calls.clone(),
            release.clone(),
            failed.clone(),
        ));
        until(|| calls.load(Ordering::SeqCst) == 1).await;
        let follower = tokio::spawn(parked_run(
            flights.clone(),
            1,
            calls.clone(),
            release.clone(),
            Ok(0),
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_one();
        for task in [leader, follower] {
            assert!(matches!(
                task.await.unwrap(),
                Err(ApiError::NotFound("not yet"))
            ));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let later = flights
            .run(
                1,
                WAIT,
                || None,
                |flight| async move {
                    flight.publish(Ok(5));
                    Ok(5)
                },
            )
            .await;
        assert_eq!(later.unwrap(), 5, "the error was not kept");
    }

    /// A leader dropped before it answered leaves no entry behind, and its
    /// follower leads the work itself rather than waiting forever.
    #[tokio::test]
    async fn a_follower_of_a_cancelled_leader_leads_instead() {
        let flights = Arc::new(SingleFlight::<u32, u64>::default());
        let leader = {
            let flights = flights.clone();
            tokio::spawn(async move {
                flights
                    .run(
                        3,
                        WAIT,
                        || None,
                        |flight| async move {
                            // Held, never answered, until the task is
                            // cancelled.
                            let _flight = flight;
                            std::future::pending::<()>().await;
                            Ok(0)
                        },
                    )
                    .await
            })
        };
        until(|| flights.len() == 1).await;
        let follower = {
            let flights = flights.clone();
            tokio::spawn(async move {
                flights
                    .run(
                        3,
                        WAIT,
                        || None,
                        |flight| async move {
                            flight.publish(Ok(9));
                            Ok(9)
                        },
                    )
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        leader.abort();
        let answered = tokio::time::timeout(WAIT, follower)
            .await
            .expect("the follower did not hang")
            .unwrap();
        assert_eq!(answered.unwrap(), 9, "it led the work itself");
        assert_eq!(flights.len(), 0, "no entry leaked");
    }

    /// A follower gives up at its deadline with a `503`; the flight goes on.
    #[tokio::test]
    async fn a_follower_gives_up_at_its_deadline() {
        let flights = Arc::new(SingleFlight::<u32, u64>::default());
        let Joined::Lead(flight) = flights.join(4) else {
            panic!("the first join leads");
        };
        let waited = flights
            .run(4, Duration::from_millis(10), || None, |_| async { Ok(0) })
            .await;
        assert!(matches!(waited, Err(ApiError::ServiceUnavailable(_))));
        assert_eq!(flights.len(), 1, "the leader still holds its flight");
        flight.publish(Ok(1));
        assert_eq!(flights.len(), 0);
    }

    /// A value cached before the join is taken without a flight, and one a
    /// just-ended flight cached is taken by the next leader without running
    /// the work.
    #[tokio::test]
    async fn a_cached_value_is_taken_without_running_the_work() {
        let flights = SingleFlight::<u32, u64>::default();
        let value = flights
            .run(5, WAIT, || Some(8), |_| async { panic!("never led") })
            .await;
        assert_eq!(value.unwrap(), 8);
        assert_eq!(flights.len(), 0);

        // A miss before the join, a hit once leading.
        let asked = AtomicUsize::new(0);
        let cached = || (asked.fetch_add(1, Ordering::SeqCst) > 0).then_some(6);
        let value = flights
            .run(5, WAIT, cached, |_| async { panic!("never led") })
            .await;
        assert_eq!(value.unwrap(), 6);
        assert_eq!(flights.len(), 0);
    }

    #[test]
    fn the_lru_evicts_the_least_recently_used_to_fit_its_budget() {
        let mut lru = WeightedLru::new(10);
        lru.insert(1, "a", 4);
        lru.insert(2, "b", 4);
        assert_eq!(lru.get(&1), Some("a"), "1 is now the most recent");
        lru.insert(3, "c", 4);
        assert_eq!(lru.get(&2), None, "the least recently used went");
        assert_eq!(lru.get(&1), Some("a"));
        assert_eq!(lru.get(&3), Some("c"));
        assert_eq!(lru.weight(), 8);

        lru.insert(1, "A", 6);
        assert_eq!(lru.get(&1), Some("A"), "replaced");
        assert_eq!(lru.weight(), 10);
        assert_eq!(lru.len(), 2);

        lru.insert(9, "too heavy", 11);
        assert_eq!(lru.get(&9), None, "never kept");
        assert_eq!(lru.weight(), 10, "and nothing evicted for it");
        assert_eq!(lru.len(), 2);

        lru.insert(4, "d", 10);
        assert_eq!(lru.len(), 1, "everything else went to fit it");
        assert_eq!(lru.weight(), 10);
    }

    #[test]
    fn a_count_bounded_lru_keeps_its_count() {
        let mut lru = WeightedLru::new(4);
        for key in 0..10u32 {
            lru.insert(key, key, 1);
            assert!(lru.len() <= 4);
        }
        assert_eq!(lru.len(), 4);
        assert_eq!(lru.get(&5), None);
        assert_eq!(lru.get(&9), Some(9));
    }
}
