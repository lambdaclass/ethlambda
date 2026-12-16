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
//! once more, and one of them leads. Going round does not restart the wait:
//! a request's joins share one deadline, set when it first asked.
//!
//! Followers take no permit, but each holds a request open and a copy of the
//! answer's channel, so they are bounded too: at most
//! [`MAX_FOLLOWERS_PER_KEY`] wait on one key and [`MAX_FOLLOWERS`] on every
//! key together. A request past either bound is a `503` at once, as one
//! refused by a full gate is. Each follower's place is released by a guard
//! however its wait ends (an answer, its deadline, or the request dropped).

use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{sync::watch, time::Instant};

use super::{ApiError, admission::Gate};

/// What a flight publishes: `None` until the leader has an answer.
type Answer<V> = Option<Result<V, ApiError>>;

/// The flights under way, by key.
type InFlight<K, V> = Mutex<HashMap<K, FlightEntry<V>>>;

/// One flight under way: the channel its answer is published on, and how many
/// followers wait on it.
struct FlightEntry<V> {
    answer: watch::Receiver<Answer<V>>,
    followers: Arc<AtomicUsize>,
}

/// How many times a request joins a key's flight before giving up: its first
/// try, and one more after a leader that left without answering.
const MAX_JOINS: usize = 2;

/// How many requests may wait on one key's flight at once.
pub(crate) const MAX_FOLLOWERS_PER_KEY: usize = 256;

/// How many requests may wait on any of one [`SingleFlight`]'s flights at
/// once.
pub(crate) const MAX_FOLLOWERS: usize = 1024;

/// The `503` for a request that found no answer in time.
fn busy() -> ApiError {
    ApiError::ServiceUnavailable("the node is busy; retry later")
}

/// One computation per key at a time, shared by every request that wants it
/// while it runs. See the module documentation.
pub(crate) struct SingleFlight<K, V> {
    in_flight: Arc<InFlight<K, V>>,
    /// How many followers wait on any flight, against `max_followers`.
    followers: Arc<AtomicUsize>,
    max_followers_per_key: usize,
    max_followers: usize,
}

impl<K, V> Default for SingleFlight<K, V> {
    fn default() -> Self {
        Self::with_follower_limits(MAX_FOLLOWERS_PER_KEY, MAX_FOLLOWERS)
    }
}

/// A request's place in its key's flight.
pub(crate) enum Joined<K: Eq + Hash, V> {
    /// No flight was under way: this request runs the work and answers
    /// everyone through the [`Flight`].
    Lead(Flight<K, V>),
    /// Another request leads: this one waits for its answer.
    Follow(Follower<V>),
    /// Another request leads, and its flight, or every flight together,
    /// already has as many followers as it admits.
    Full,
}

impl<K, V> SingleFlight<K, V> {
    /// A single flight admitting at most `per_key` followers on one key and
    /// `total` on every key together.
    pub(crate) fn with_follower_limits(per_key: usize, total: usize) -> Self {
        Self {
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            followers: Arc::new(AtomicUsize::new(0)),
            max_followers_per_key: per_key,
            max_followers: total,
        }
    }
}

impl<K: Eq + Hash + Clone, V: Clone> SingleFlight<K, V> {
    /// Joins `key`'s flight, or starts it. Looked up and registered under one
    /// hold of the lock, so two requests can never both lead one key.
    ///
    /// A follower's place is counted under the same hold, so the bounds are
    /// never overshot: places are only taken under the lock, and giving one
    /// back (from [`FollowerSlot`]'s drop, without it) only lowers a count.
    pub(crate) fn join(&self, key: K) -> Joined<K, V> {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = in_flight.get(&key) {
            let on_key = entry.followers.load(Ordering::Acquire);
            let in_total = self.followers.load(Ordering::Acquire);
            if on_key >= self.max_followers_per_key || in_total >= self.max_followers {
                return Joined::Full;
            }
            entry.followers.fetch_add(1, Ordering::AcqRel);
            self.followers.fetch_add(1, Ordering::AcqRel);
            return Joined::Follow(Follower {
                answer: entry.answer.clone(),
                _slot: FollowerSlot {
                    on_key: Arc::clone(&entry.followers),
                    in_total: Arc::clone(&self.followers),
                },
            });
        }
        let (sender, answer) = watch::channel(None);
        let entry = FlightEntry {
            answer,
            followers: Arc::new(AtomicUsize::new(0)),
        };
        in_flight.insert(key.clone(), entry);
        Joined::Lead(Flight {
            in_flight: Arc::clone(&self.in_flight),
            key,
            sender,
            removed: false,
        })
    }

    /// `key`'s value: `cached`'s when it has one, otherwise the answer of the
    /// flight computing it, waited for as a follower until `max_wait` after
    /// this call (a `503` past it), or computed as its leader by `lead`.
    ///
    /// `lead` is handed the [`Flight`] and must answer through it (moving it
    /// into the blocking task that does the work, so the answer outlives this
    /// request); it runs at most once, and only when this request leads.
    /// `cached` is asked before each join and again on taking the lead, so
    /// an answer a flight cached just before it ended is taken rather than
    /// computed again. A follower whose leader left without answering joins
    /// again, once, waiting no later than the deadline its first join set. A
    /// request finding the key's followers, or every key's, at their bound is
    /// a `503` at once.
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
        let deadline = deadline_after(max_wait);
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
                Joined::Follow(follower) => match follower.wait(deadline).await {
                    Waited::Answered(answer) => return answer,
                    Waited::TimedOut => return Err(busy()),
                    Waited::Abandoned => continue,
                },
                Joined::Full => return Err(busy()),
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

    /// How many followers wait on any flight, for tests.
    #[cfg(test)]
    pub(crate) fn followers(&self) -> usize {
        self.followers.load(Ordering::Acquire)
    }
}

/// `max_wait` from now, or, for a wait too long to be represented, a deadline
/// far enough away to never come (as tokio's own `sleep` takes one).
fn deadline_after(max_wait: Duration) -> Instant {
    const FAR_FUTURE: Duration = Duration::from_secs(86_400 * 365 * 30);
    let now = Instant::now();
    now.checked_add(max_wait)
        .unwrap_or_else(|| now + FAR_FUTURE)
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
            .is_some_and(|entry| entry.answer.same_channel(&self.sender.subscribe()));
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

/// A follower's wait for its leader's answer, holding its place among the
/// flight's followers until it is dropped.
pub(crate) struct Follower<V> {
    answer: watch::Receiver<Answer<V>>,
    _slot: FollowerSlot,
}

/// A follower's place, counted on its flight and on its [`SingleFlight`],
/// given back to both when it is dropped, however the wait ends. It holds the
/// counters themselves, not the key, so the place it gives back is always its
/// own flight's, even after a newer flight for the key has started.
struct FollowerSlot {
    on_key: Arc<AtomicUsize>,
    in_total: Arc<AtomicUsize>,
}

impl Drop for FollowerSlot {
    fn drop(&mut self) {
        self.on_key.fetch_sub(1, Ordering::AcqRel);
        self.in_total.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How a follower's wait ended.
pub(crate) enum Waited<V> {
    Answered(Result<V, ApiError>),
    /// The leader left without answering.
    Abandoned,
    TimedOut,
}

impl<V: Clone> Follower<V> {
    /// Waits for the leader's answer until `deadline`.
    pub(crate) async fn wait(mut self, deadline: Instant) -> Waited<V> {
        match tokio::time::timeout_at(deadline, self.answer.wait_for(Option::is_some)).await {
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
/// count, with every weight one, or a byte budget) and by how many entries it
/// holds.
///
/// For a handful to a few hundred entries: a lookup scans them, which at that
/// size costs less than the requests it saves and needs no second index. The
/// entry cap is what keeps the scan that short whatever the weights are.
pub(crate) struct WeightedLru<K, V> {
    /// Least recently used first.
    entries: VecDeque<(K, V, usize)>,
    weight: usize,
    max_weight: usize,
    max_entries: usize,
}

impl<K: PartialEq, V: Clone> WeightedLru<K, V> {
    /// A map holding at most `max_weight` in total and `max_entries` entries.
    pub(crate) fn new(max_weight: usize, max_entries: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            weight: 0,
            max_weight,
            max_entries,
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

    /// Keeps `value` under `key`, weighing `weight` (at least one), replacing
    /// what `key` held, and evicts the least recently used entries until both
    /// the total weight and the entry count fit.
    ///
    /// A value heavier than the whole budget is not kept, and is refused
    /// before anything is removed: what `key` held stays, as does every other
    /// entry. A weight of zero counts as one, so weightless entries cannot
    /// pile up past the budget, and the total is added with overflow checked,
    /// so a weight near `usize::MAX` cannot wrap it below the budget.
    pub(crate) fn insert(&mut self, key: K, value: V, weight: usize) {
        let weight = weight.max(1);
        if weight > self.max_weight || self.max_entries == 0 {
            return;
        }
        if let Some(position) = self.entries.iter().position(|(held, ..)| *held == key)
            && let Some((_, _, replaced)) = self.entries.remove(position)
        {
            self.weight -= replaced;
        }
        let total = loop {
            let total = self
                .weight
                .checked_add(weight)
                .filter(|total| *total <= self.max_weight);
            if let Some(total) = total
                && self.entries.len() < self.max_entries
            {
                break total;
            }
            // Empty, a weight within the budget always fits, so this only
            // returns if that stops being true.
            let Some((_, _, evicted)) = self.entries.pop_front() else {
                return;
            };
            self.weight -= evicted;
        };
        self.weight = total;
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

/// Values that never change under their key, each computed once for every
/// request that wants it at the same time, the last few kept up to a byte
/// budget: a [`SingleFlight`] in front of a [`WeightedLru`].
///
/// What a response says about a value that can change (whether its block is
/// finalized, say) is never part of it.
pub(crate) struct SharedCache<K, V> {
    kept: Mutex<WeightedLru<K, V>>,
    flights: SingleFlight<K, V>,
}

impl<K, V> SharedCache<K, V>
where
    K: Eq + Hash + Clone + Send + 'static,
    V: Clone + Send + Sync + 'static,
{
    /// A cache keeping at most `max_bytes` in at most `max_entries` values.
    pub(crate) fn new(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            kept: Mutex::new(WeightedLru::new(max_bytes, max_entries)),
            flights: SingleFlight::default(),
        }
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, WeightedLru<K, V>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `key`'s value, if it is kept.
    pub(crate) fn cached(&self, key: &K) -> Option<V> {
        self.kept().get(key)
    }

    /// Keeps a value found elsewhere than by [`Self::get_or_compute`].
    pub(crate) fn keep(&self, key: K, value: V, bytes: usize) {
        self.kept().insert(key, value, bytes);
    }

    /// `key`'s value: the kept one, the answer of whoever is computing it, or
    /// `compute`'s own.
    ///
    /// `prepare` gathers what `compute` needs, taking whatever permits that
    /// takes; `compute` then runs on the blocking pool under a permit of
    /// `gate`, which moves into it with the flight, so it finishes and answers
    /// the others even if this request goes away. Only the request leading
    /// takes any permit. The others wait for its answer, an error included, at
    /// most `max_wait`. The value is kept, weighing the bytes `compute` gives
    /// it, before anyone is answered; an error is kept nowhere.
    pub(crate) async fn get_or_compute<I, P, C>(
        self: &Arc<Self>,
        gate: &Gate,
        max_wait: Duration,
        key: K,
        prepare: P,
        compute: C,
    ) -> Result<V, ApiError>
    where
        I: Send + 'static,
        P: Future<Output = Result<I, ApiError>>,
        C: FnOnce(I) -> Result<(V, usize), ApiError> + Send + 'static,
    {
        let lead = |flight: Flight<K, V>| async {
            let admitted = async { Ok((prepare.await?, gate.enter().await?)) }.await;
            let (input, permit) = match admitted {
                Ok(admitted) => admitted,
                Err(err) => {
                    let err: ApiError = err;
                    flight.publish(Err(err.clone()));
                    return Err(err);
                }
            };
            let cache = Arc::clone(self);
            let key = key.clone();
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let answer = compute(input).map(|(value, bytes)| {
                    cache.keep(key, value.clone(), bytes);
                    value
                });
                flight.publish(answer.clone());
                answer
            })
            .await
            .map_err(|err| {
                tracing::error!(%err, "A Beacon API blocking task failed");
                ApiError::Internal("the request's work did not complete")
            })?
        };
        self.flights
            .run(key.clone(), max_wait, || self.cached(&key), lead)
            .await
    }

    /// How many bytes are kept, for tests.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.kept().weight()
    }

    /// How many computations are under way, for tests.
    #[cfg(test)]
    pub(crate) fn flights(&self) -> usize {
        self.flights.len()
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
        let mut lru = WeightedLru::new(10, usize::MAX);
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
        let mut lru = WeightedLru::new(4, 4);
        for key in 0..10u32 {
            lru.insert(key, key, 1);
            assert!(lru.len() <= 4);
        }
        assert_eq!(lru.len(), 4);
        assert_eq!(lru.get(&5), None);
        assert_eq!(lru.get(&9), Some(9));
    }

    /// The bounds both halves of this module keep, whatever is asked of
    /// them. The cache: a replacement too heavy for the budget leaves the old
    /// value in place; weightless values count as one, so the entry cap and
    /// the budget still hold; one insert evicts as many entries as it must,
    /// oldest first; and weights near `usize::MAX` neither wrap the total
    /// nor leave it over the budget. The flights: followers past the per-key
    /// cap, or past the total cap, are refused at once, and a follower whose
    /// wait ends gives its place back.
    #[tokio::test]
    async fn reward_cache_never_exceeds_its_byte_or_entry_budget() {
        // A replacement heavier than the whole budget is refused before the
        // entry it would replace is touched.
        let mut lru = WeightedLru::new(10, 8);
        lru.insert(1, "kept", 4);
        lru.insert(1, "oversized", 11);
        assert_eq!(lru.get(&1), Some("kept"), "the old value survives");
        assert_eq!((lru.len(), lru.weight()), (1, 4));

        // Zero weights count as one: the entry cap and the budget both hold.
        let mut lru = WeightedLru::new(5, 3);
        for key in 0..100u32 {
            lru.insert(key, key, 0);
            assert!(lru.len() <= 3 && lru.weight() <= 5, "after {key}");
        }
        assert_eq!((lru.len(), lru.weight()), (3, 3));
        assert_eq!(lru.get(&96), None);
        assert_eq!(lru.get(&97), Some(97));
        let mut lru = WeightedLru::new(2, usize::MAX);
        for key in 0..100u32 {
            lru.insert(key, key, 0);
        }
        assert_eq!(
            (lru.len(), lru.weight()),
            (2, 2),
            "the budget bounds them too"
        );

        // One insert evicts every entry it must, least recently used first,
        // and no more.
        let mut lru = WeightedLru::new(10, 8);
        for key in 1..=5u32 {
            lru.insert(key, key, 2);
        }
        assert_eq!(lru.get(&1), Some(1), "1 is now the most recent");
        lru.insert(6, 6, 7);
        for gone in [2, 3, 4, 5] {
            assert_eq!(lru.get(&gone), None, "{gone} was evicted");
        }
        assert_eq!(lru.get(&1), Some(1));
        assert_eq!(lru.get(&6), Some(6));
        assert_eq!((lru.len(), lru.weight()), (2, 9));

        // The entry cap evicts on its own, with weight to spare.
        let mut lru = WeightedLru::new(usize::MAX, 2);
        for key in 0..5u32 {
            lru.insert(key, key, 1);
        }
        assert_eq!((lru.len(), lru.weight()), (2, 2));
        assert_eq!(lru.get(&2), None);
        assert_eq!(lru.get(&4), Some(4));

        // Near `usize::MAX`: the total never wraps, so a second heavy value
        // evicts the first rather than both staying.
        let mut lru = WeightedLru::new(usize::MAX, 8);
        lru.insert(1, 1, usize::MAX - 1);
        lru.insert(2, 2, 5);
        assert_eq!(lru.get(&1), None, "the heavy entry made room");
        assert_eq!(lru.get(&2), Some(2));
        assert_eq!((lru.len(), lru.weight()), (1, 5));
        lru.insert(3, 3, usize::MAX);
        assert_eq!(lru.get(&2), None);
        assert_eq!(lru.get(&3), Some(3));
        assert_eq!((lru.len(), lru.weight()), (1, usize::MAX));
        lru.insert(3, 4, usize::MAX);
        assert_eq!(lru.get(&3), Some(4), "replaced in place at the full budget");
        assert_eq!((lru.len(), lru.weight()), (1, usize::MAX));

        // Followers: two on one key fill its cap, three in all fill the
        // total, and either way the next request is refused.
        let flights = SingleFlight::<u32, u64>::with_follower_limits(2, 3);
        let Joined::Lead(first) = flights.join(1) else {
            panic!("the first join leads");
        };
        let Joined::Lead(second) = flights.join(2) else {
            panic!("another key's first join leads");
        };
        let Joined::Follow(on_first_a) = flights.join(1) else {
            panic!("a follower within the caps");
        };
        let Joined::Follow(on_first_b) = flights.join(1) else {
            panic!("a follower within the caps");
        };
        assert!(matches!(flights.join(1), Joined::Full), "the key's cap");
        let Joined::Follow(on_second) = flights.join(2) else {
            panic!("a follower within the caps");
        };
        assert!(matches!(flights.join(2), Joined::Full), "the total cap");
        assert_eq!(flights.followers(), 3);
        let refused = tokio::time::timeout(
            WAIT,
            flights.run(2, WAIT, || None, |_| async { panic!("never led") }),
        )
        .await
        .expect("refused at once, not after a wait");
        assert!(matches!(refused, Err(ApiError::ServiceUnavailable(_))));

        // A follower whose wait ends gives its place back.
        let timed_out = on_first_a.wait(Instant::now()).await;
        assert!(matches!(timed_out, Waited::TimedOut));
        assert_eq!(flights.followers(), 2);
        let Joined::Follow(again) = flights.join(2) else {
            panic!("the freed place is taken");
        };
        first.publish(Ok(10));
        second.publish(Ok(20));
        let deadline = deadline_after(WAIT);
        for (follower, expected) in [(on_first_b, 10), (on_second, 20), (again, 20)] {
            let Waited::Answered(answer) = follower.wait(deadline).await else {
                panic!("the leader answered");
            };
            assert_eq!(answer.unwrap(), expected);
        }
        assert_eq!(flights.followers(), 0, "every place was given back");
        assert_eq!(flights.len(), 0);
    }

    /// A follower whose leader left without answering joins again, but no
    /// later than the deadline its first join set: going round does not
    /// start a fresh wait.
    #[tokio::test]
    async fn a_rejoining_follower_keeps_its_first_deadline() {
        const MAX_WAIT: Duration = Duration::from_secs(1);
        let flights = Arc::new(SingleFlight::<u32, u64>::default());
        let Joined::Lead(abandoned) = flights.join(8) else {
            panic!("the first join leads");
        };
        let started = std::time::Instant::now();
        let follower = {
            let flights = flights.clone();
            tokio::spawn(async move {
                let answer = flights
                    .run(8, MAX_WAIT, || None, |_| async { panic!("never led") })
                    .await;
                (answer, started.elapsed())
            })
        };
        until(|| flights.followers() == 1).await;
        tokio::time::sleep(MAX_WAIT * 6 / 10).await;
        // Within one poll of this task, so the follower can only rejoin once
        // the new leader holds the key.
        drop(abandoned);
        let Joined::Lead(still_working) = flights.join(8) else {
            panic!("the next join leads");
        };
        let (answer, waited) = follower.await.unwrap();
        assert!(matches!(answer, Err(ApiError::ServiceUnavailable(_))));
        assert!(
            waited < MAX_WAIT * 14 / 10,
            "waited {waited:?}: the rejoin restarted the wait"
        );
        assert!(
            waited >= MAX_WAIT,
            "gave up at {waited:?}, before its deadline"
        );
        drop(still_working);
        assert_eq!(flights.followers(), 0);
    }

    /// A burst for one key prepares and computes once; the value is kept for
    /// the next request, which takes no permit. An error is handed to everyone
    /// waiting and kept for nobody.
    #[tokio::test]
    async fn a_shared_cache_computes_once_and_keeps_no_error() {
        let cache = Arc::new(SharedCache::<u32, u64>::new(1024, 4));
        let gate = Gate::new("test", 1, 0, WAIT);
        let (prepared, computed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let ask = |key: u32, answer: Result<u64, ApiError>| {
            let (cache, gate) = (cache.clone(), gate.clone());
            let (prepared, computed) = (prepared.clone(), computed.clone());
            async move {
                let prepare = async {
                    prepared.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok(1)
                };
                let compute = move |input: u64| {
                    computed.fetch_add(1, Ordering::SeqCst);
                    answer.map(|answer| (answer + input, 100))
                };
                cache
                    .get_or_compute(&gate, WAIT, key, prepare, compute)
                    .await
            }
        };
        let answers = futures_util::future::join_all((0..20).map(|_| ask(1, Ok(6)))).await;
        assert!(answers.into_iter().all(|answer| answer.unwrap() == 7));
        assert_eq!(prepared.load(Ordering::SeqCst), 1);
        assert_eq!(computed.load(Ordering::SeqCst), 1);
        assert_eq!((cache.bytes(), cache.flights()), (100, 0));

        let held = gate.try_enter().unwrap();
        assert_eq!(ask(1, Ok(0)).await.unwrap(), 7, "kept");
        assert!(ask(2, Ok(0)).await.is_err(), "no permit to compute under");
        drop(held);
        let refused = || ask(3, Err(ApiError::NotFound("not yet")));
        let answers = futures_util::future::join_all((0..5).map(|_| refused())).await;
        assert!(
            answers
                .iter()
                .all(|answer| matches!(answer, Err(ApiError::NotFound(_))))
        );
        assert_eq!(cache.cached(&3), None);
        assert_eq!(ask(3, Ok(1)).await.unwrap(), 2, "asked again");
        assert_eq!(cache.bytes(), 200);
    }
}
