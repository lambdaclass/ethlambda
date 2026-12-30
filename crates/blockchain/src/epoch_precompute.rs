//! Beacon epoch-transition precompute.
//!
//! The first block of an epoch runs `process_epoch` inline on the import path,
//! then pays the post-epoch rehash for its state-root check. Both can be done
//! before the block arrives, since the parent is known by the end of the last
//! slot of the previous epoch: clone the head state, advance it to the epoch's
//! first slot on a blocking worker, hash it, and park it in the store's state
//! cache under [`CacheKey::CheckpointState`]. `fork_choice::on_block` resumes
//! from that entry when it finds one, and falls back to the inline path when it
//! does not, so the precompute is a pure speed trade.
//!
//! Two triggers feed the same worker:
//!
//! | Trigger | When | Covers |
//! |---|---|---|
//! | [`Trigger::Head`] | an import leaves a last-slot block as head | a late last-slot block |
//! | [`Trigger::Timer`] | three quarters into a last slot | a skipped last slot |
//!
//! Either trigger advances the head across one epoch boundary at most. At most
//! one worker runs at a time, and a key already in the cache is never
//! recomputed. A block that arrives while the worker is still running imports
//! inline; the late result is stored and simply goes unused by that block.
//!
//! The worker advances through the store's checkpoint single flight
//! (`Store::advance_checkpoint_state_shared`), the same one the Beacon API's
//! duty and attestation data requests and the gossip checks use for that
//! key: a validator client asking for the next epoch's duties while the worker
//! runs joins it, and the worker joins such a request already under way,
//! rather than either running a second epoch transition beside the other. A
//! state the worker joins is hashed before it reaches the actor, as one it
//! advances is.
//!
//! The worker reports to the actor however it ends, a panic included, and the
//! actor clears its one in-flight worker on that report: a worker gone
//! without one would keep every later epoch from being precomputed.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ethlambda_state_transition::beacon::fork_choice;
use ethlambda_state_transition::beacon::helpers::accessors::CommitteeCacheExt as _;
use ethlambda_state_transition::beacon::helpers::misc::compute_start_slot_at_epoch;
use ethlambda_state_transition::metrics as stf_metrics;
use ethlambda_storage::{CacheKey, Chain, Store};
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::containers::BeaconState;
use ethlambda_types::beacon::preset;
use ethlambda_types::primitives::H256;
use spawned_concurrency::message::Message;
use spawned_concurrency::tasks::{Context, Handler, send_after};
use tracing::{debug, info, warn};

use crate::BlockChainServer;

/// What caused a precompute, and the label it is counted under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trigger {
    /// An import made a last-slot block the head.
    Head,
    /// The three-quarter point of a last slot, carrying that slot.
    Timer { slot: u64 },
}

impl Trigger {
    fn label(self) -> &'static str {
        match self {
            Trigger::Head => "head",
            Trigger::Timer { .. } => "timer",
        }
    }
}

/// The state a precompute produces: the head's post-state advanced to the first
/// slot of `epoch`. The same identity as `CacheKey::CheckpointState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PrecomputeKey {
    pub(crate) epoch: u64,
    pub(crate) root: H256,
}

/// Everything [`decide`] reads, gathered so the decision is a pure function.
pub(crate) struct DecisionInputs {
    pub(crate) trigger: Trigger,
    pub(crate) syncing: bool,
    pub(crate) head_slot: u64,
    pub(crate) head_root: H256,
    /// The wall-clock slot now.
    pub(crate) current_slot: u64,
    /// The worker running right now, if any.
    pub(crate) in_flight: Option<PrecomputeKey>,
    /// Whether the store already holds a state for the candidate key.
    pub(crate) already_cached: bool,
}

fn is_last_slot_of_epoch(slot: u64) -> bool {
    (slot + 1).is_multiple_of(preset::slots_per_epoch())
}

/// Whether to start a precompute, and for which key.
///
/// `None` when the node is syncing, when the trigger does not sit on the last
/// slot of an epoch, when a worker is already running (at most one), or when
/// the store already holds the state. A head trigger also requires the head to
/// be fresh (at most one slot behind the wall clock): the sync tracker moves
/// once per slot, so a follower importing history would otherwise precompute
/// every epoch it replays. A timer trigger requires the head to be in the
/// timer slot's own epoch, so a worker crosses one epoch boundary at most: in
/// a network-wide stall the sync tracker reports the node synced, and a timer
/// epochs past a stalled head would otherwise replay every epoch in between.
pub(crate) fn decide(inputs: &DecisionInputs) -> Option<PrecomputeKey> {
    if inputs.syncing || inputs.in_flight.is_some() {
        return None;
    }
    let epoch = match inputs.trigger {
        Trigger::Head => {
            if !is_last_slot_of_epoch(inputs.head_slot)
                || inputs.current_slot > inputs.head_slot.saturating_add(1)
            {
                return None;
            }
            inputs.head_slot / preset::slots_per_epoch() + 1
        }
        Trigger::Timer { slot } => {
            // A head past the slot would be a stale message racing a newer
            // import; one already at the boundary has nothing left to advance.
            // A head before the slot's own epoch is a stalled chain: advancing
            // it would replay every epoch it missed, and each later timer would
            // replay them again under a new key from the same head.
            let slot_epoch = slot / preset::slots_per_epoch();
            if !is_last_slot_of_epoch(slot)
                || inputs.head_slot > slot
                || inputs.head_slot < compute_start_slot_at_epoch(slot_epoch)
            {
                return None;
            }
            slot_epoch + 1
        }
    };
    if inputs.head_slot >= compute_start_slot_at_epoch(epoch) {
        return None;
    }
    let key = PrecomputeKey {
        epoch,
        root: inputs.head_root,
    };
    (!inputs.already_cached).then_some(key)
}

/// Delay from the start of a slot to its three-quarter point.
pub(crate) fn three_quarter_slot(slot_duration_ms: u64) -> Duration {
    Duration::from_millis(slot_duration_ms / 4 * 3)
}

/// Self-message armed at a last slot's start, delivered at its three-quarter point.
pub(crate) struct EpochPrecomputeCheck {
    pub(crate) slot: u64,
}
impl Message for EpochPrecomputeCheck {
    type Result = ();
}

/// A worker's result, sent back to the actor.
pub(crate) struct EpochPrecomputed {
    pub(crate) key: PrecomputeKey,
    pub(crate) result: Result<Arc<BeaconState>, String>,
}
impl Message for EpochPrecomputed {
    type Result = ();
}

impl BlockChainServer {
    /// Arm the three-quarter check if `slot` is the last of its epoch.
    ///
    /// Called from the once-per-slot tick, which fires at the slot boundary, so
    /// the delay is the three-quarter point less whatever of the slot the tick
    /// has already consumed (a tick delayed by a long import).
    pub(crate) fn arm_epoch_precompute_check(&self, slot: u64, ctx: &Context<Self>) {
        if self.store.chain() != Chain::Beacon || !is_last_slot_of_epoch(slot) {
            return;
        }
        let slot_duration_ms = self.store.config().time_grid().milliseconds_per_slot;
        let into_slot = Duration::from_millis(self.ms_into_slot(slot).max(0) as u64);
        let delay = three_quarter_slot(slot_duration_ms).saturating_sub(into_slot);
        send_after(delay, ctx.clone(), EpochPrecomputeCheck { slot });
    }

    /// Start a precompute for the current head if [`decide`] allows one.
    pub(crate) fn maybe_start_epoch_precompute(&mut self, trigger: Trigger, ctx: &Context<Self>) {
        if self.store.chain() != Chain::Beacon {
            return;
        }
        let Some((head_slot, head_root)) = self.store.beacon_head() else {
            return;
        };
        let candidate_epoch = match trigger {
            Trigger::Head => head_slot / preset::slots_per_epoch() + 1,
            Trigger::Timer { slot } => slot / preset::slots_per_epoch() + 1,
        };
        let cached = self.store.cached_state(CacheKey::CheckpointState {
            epoch: candidate_epoch,
            root: head_root,
        });
        let inputs = DecisionInputs {
            trigger,
            syncing: self.sync_status.is_syncing(),
            head_slot,
            head_root,
            current_slot: self.wall_clock_slot(),
            in_flight: self.epoch_precompute_in_flight,
            already_cached: cached.is_some(),
        };
        let Some(key) = decide(&inputs) else {
            // Another path already advanced the state to the epoch's start
            // (validating a gloas bid for the epoch's first slot does), so no
            // worker runs, and the worker is what warms the key sums. Asked
            // again as if nothing were cached, `decide` says whether that cache
            // hit is the only reason no worker runs; if so, warm the sums from
            // the cached state, or the epoch would import without them.
            let only_the_cache_stopped_the_worker = decide(&DecisionInputs {
                already_cached: false,
                ..inputs
            })
            .is_some();
            // One warm-only task at a time. A second would not build the sums
            // again (they sit behind a `OnceLock`), but it would hold a
            // blocking thread waiting on the first.
            if let Some(state) = cached
                && only_the_cache_stopped_the_worker
                && !self.key_sums_warming.swap(true, Ordering::AcqRel)
            {
                let committee_cache = self.store.committee_cache();
                let warming = ClearOnDrop(Arc::clone(&self.key_sums_warming));
                tokio::task::spawn_blocking(move || {
                    let _warming = warming;
                    warm_epoch_key_sums(&committee_cache, &state, candidate_epoch)
                });
            }
            return;
        };
        // The head's post-state is resident (it was just imported); a read that
        // cannot find it means the head moved to a block this node has no state
        // for, which a later trigger can retry.
        let Ok(Some(head_state)) = self.store.get_state(&head_root) else {
            return;
        };

        self.epoch_precompute_in_flight = Some(key);
        stf_metrics::inc_epoch_precompute_started(trigger.label());
        debug!(
            epoch = key.epoch,
            head_slot,
            head_root = %ShortRoot(&head_root.0),
            trigger = trigger.label(),
            "Starting epoch precompute"
        );

        let config = self.store.config();
        let actor = ctx.actor_ref();
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            run_epoch_precompute(
                &store,
                key,
                || {
                    fork_choice::advance_to_epoch_start(&head_state, key.epoch, &config)
                        .map_err(|err| err.to_string())
                },
                move |report| {
                    let _ = actor.send(report);
                },
            )
        });
    }

    /// Takes a worker's report: no worker runs any more, and the state it
    /// gave, if any, is cached.
    fn on_epoch_precomputed(&mut self, msg: EpochPrecomputed) {
        self.epoch_precompute_in_flight = None;
        match msg.result {
            Ok(state) => {
                // Stored even if the block it was meant for already imported
                // inline: attestation targets for the epoch read the same key.
                self.store.cache_state(
                    CacheKey::CheckpointState {
                        epoch: msg.key.epoch,
                        root: msg.key.root,
                    },
                    state,
                );
                info!(
                    epoch = msg.key.epoch,
                    head_root = %ShortRoot(&msg.key.root.0),
                    "Epoch precompute stored"
                );
            }
            Err(err) => warn!(
                epoch = msg.key.epoch,
                head_root = %ShortRoot(&msg.key.root.0),
                %err,
                "Epoch precompute failed"
            ),
        }
    }
}

/// The precompute worker: advances `key`'s state with `advance` through the
/// store's checkpoint single flight, reports the outcome through `report`
/// (the actor's mailbox), then warms the epoch's key sums.
///
/// `report` is called once however the worker ends: with the outcome, or
/// with a failure when the worker unwinds before it has one (`advance`
/// panicked). The actor clears `epoch_precompute_in_flight` only on a report,
/// and starts no worker while it is set, so a worker gone without one would
/// leave every later epoch without a precompute.
fn run_epoch_precompute(
    store: &Store,
    key: PrecomputeKey,
    advance: impl FnOnce() -> Result<BeaconState, String>,
    report: impl FnOnce(EpochPrecomputed),
) {
    let report = ReportOnDrop {
        key,
        report: Some(report),
    };
    let _running = crate::metrics::EpochPrecomputeRunning::start();
    let result = {
        let _timing = stf_metrics::time_epoch_precompute();
        advance_through_single_flight(store, key, advance)
    };
    let advanced = result.as_ref().ok().map(Arc::clone);
    // The state goes to the actor first: the epoch's first block must not
    // wait for key sums, which only make its attestations cheaper.
    report.send(result);
    if let Some(state) = advanced {
        warm_epoch_key_sums(&store.committee_cache(), &state, key.epoch);
    }
}

/// A worker's one report to the actor. Sent with the outcome by
/// [`Self::send`]; dropped unsent, as a worker unwinding out of a panic
/// drops it, it sends a failure instead.
struct ReportOnDrop<F: FnOnce(EpochPrecomputed)> {
    key: PrecomputeKey,
    report: Option<F>,
}

impl<F: FnOnce(EpochPrecomputed)> ReportOnDrop<F> {
    fn send(mut self, result: Result<Arc<BeaconState>, String>) {
        if let Some(report) = self.report.take() {
            report(EpochPrecomputed {
                key: self.key,
                result,
            });
        }
    }
}

impl<F: FnOnce(EpochPrecomputed)> Drop for ReportOnDrop<F> {
    fn drop(&mut self) {
        if let Some(report) = self.report.take() {
            report(EpochPrecomputed {
                key: self.key,
                result: Err("epoch precompute worker panicked".to_owned()),
            });
        }
    }
}

/// The state `advance` gives for `key`, run through the store's checkpoint
/// single flight under `CacheKey::CheckpointState`, the identity fork choice
/// and the Beacon API give an epoch-start state: an advancement of the same
/// `(epoch, root)` already under way is joined instead of `advance` running,
/// and a caller arriving while `advance` runs joins it. The state is cached
/// either way.
///
/// A state `advance` did not give, joined or found cached, is hashed here
/// before it is returned. Another caller's advancement (a Beacon API
/// request's `process_slots`) leaves the tree's hashes uncomputed, and the
/// epoch's first block would pay for them on import; the tree nodes memoize
/// their hashes through the shared `Arc`, so hashing it warms the cached
/// entry itself, and one already hashed costs only its flat fields.
///
/// The error is `advance`'s when it ran here; when the advancement joined
/// gave nothing there is no reason to report, only that it failed.
fn advance_through_single_flight(
    store: &Store,
    key: PrecomputeKey,
    advance: impl FnOnce() -> Result<BeaconState, String>,
) -> Result<Arc<BeaconState>, String> {
    let cache_key = CacheKey::CheckpointState {
        epoch: key.epoch,
        root: key.root,
    };
    let mut failure = None;
    let mut advanced_here = false;
    let state = store
        .advance_checkpoint_state_shared(cache_key, || {
            advanced_here = true;
            match advance() {
                Ok(state) => Some(Arc::new(state)),
                Err(err) => {
                    failure = Some(err);
                    None
                }
            }
        })
        .ok_or_else(|| {
            failure.unwrap_or_else(|| "the advancement of the same checkpoint failed".to_owned())
        })?;
    if !advanced_here {
        let _ = state.hash_tree_root();
    }
    Ok(state)
}

/// Warms the key sums `epoch`'s blocks read: `epoch`'s own, and the previous
/// epoch's for the attestations those blocks carry from it. The previous
/// epoch's are normally warm already, from the last boundary; after a restart
/// mid-epoch, or a boundary whose worker did not run, they are not. Both calls
/// return at once when the sums are resident.
fn warm_epoch_key_sums(
    committee_cache: &ethlambda_storage::CommitteeCache,
    state: &BeaconState,
    epoch: u64,
) {
    committee_cache.warm_key_sums(state, epoch);
    committee_cache.warm_key_sums(state, epoch.saturating_sub(1));
}

/// Clears the flag it holds when dropped, so a warm-only task releases
/// `key_sums_warming` however it ends, a panic included.
struct ClearOnDrop(Arc<AtomicBool>);

impl Drop for ClearOnDrop {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Handler<EpochPrecomputeCheck> for BlockChainServer {
    async fn handle(&mut self, msg: EpochPrecomputeCheck, ctx: &Context<Self>) {
        self.maybe_start_epoch_precompute(Trigger::Timer { slot: msg.slot }, ctx);
    }
}

impl Handler<EpochPrecomputed> for BlockChainServer {
    async fn handle(&mut self, msg: EpochPrecomputed, _ctx: &Context<Self>) {
        self.on_epoch_precomputed(msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spe() -> u64 {
        preset::slots_per_epoch()
    }

    fn inputs(trigger: Trigger, head_slot: u64) -> DecisionInputs {
        DecisionInputs {
            trigger,
            syncing: false,
            head_slot,
            head_root: H256([7; 32]),
            current_slot: head_slot,
            in_flight: None,
            already_cached: false,
        }
    }

    #[test]
    fn a_last_slot_head_precomputes_the_next_epoch() {
        let key = decide(&inputs(Trigger::Head, 2 * spe() - 1)).expect("starts");
        assert_eq!(key.epoch, 2);
        assert_eq!(key.root, H256([7; 32]));
    }

    #[test]
    fn a_head_elsewhere_in_the_epoch_starts_nothing() {
        assert!(decide(&inputs(Trigger::Head, spe())).is_none());
        assert!(decide(&inputs(Trigger::Head, 2 * spe() - 2)).is_none());
    }

    #[test]
    fn a_syncing_node_starts_nothing() {
        let mut i = inputs(Trigger::Head, 2 * spe() - 1);
        i.syncing = true;
        assert!(decide(&i).is_none());
    }

    #[test]
    fn a_stale_head_trigger_starts_nothing() {
        let mut i = inputs(Trigger::Head, 2 * spe() - 1);
        i.current_slot = 2 * spe() + 5;
        assert!(decide(&i).is_none());
    }

    #[test]
    fn a_running_worker_blocks_a_second_one() {
        let mut i = inputs(Trigger::Head, 2 * spe() - 1);
        i.in_flight = Some(PrecomputeKey {
            epoch: 2,
            root: H256([7; 32]),
        });
        assert!(decide(&i).is_none());
    }

    #[test]
    fn a_state_already_cached_is_not_recomputed() {
        let mut i = inputs(
            Trigger::Timer {
                slot: 2 * spe() - 1,
            },
            2 * spe() - 3,
        );
        i.already_cached = true;
        assert!(decide(&i).is_none());
    }

    #[test]
    fn the_timer_covers_a_skipped_last_slot() {
        let key = decide(&inputs(
            Trigger::Timer {
                slot: 2 * spe() - 1,
            },
            2 * spe() - 3,
        ))
        .expect("starts");
        assert_eq!(key.epoch, 2);
    }

    #[test]
    fn the_timer_covers_an_epoch_whose_only_block_is_its_first() {
        let key = decide(&inputs(
            Trigger::Timer {
                slot: 3 * spe() - 1,
            },
            2 * spe(),
        ))
        .expect("starts");
        assert_eq!(key.epoch, 3);
    }

    #[test]
    fn a_stale_timer_trigger_starts_nothing() {
        // The timer's epoch holds no block: the head is the previous epoch's
        // last slot.
        assert!(
            decide(&inputs(
                Trigger::Timer {
                    slot: 3 * spe() - 1
                },
                2 * spe() - 1
            ))
            .is_none()
        );
        // A stall several epochs long.
        assert!(
            decide(&inputs(
                Trigger::Timer {
                    slot: 6 * spe() - 1
                },
                2 * spe() - 5
            ))
            .is_none()
        );
    }

    #[test]
    fn the_timer_ignores_slots_that_are_not_the_last() {
        assert!(decide(&inputs(Trigger::Timer { slot: spe() }, spe() - 1)).is_none());
    }

    #[test]
    fn the_timer_skips_a_head_already_at_the_boundary() {
        assert!(
            decide(&inputs(
                Trigger::Timer {
                    slot: 2 * spe() - 1
                },
                2 * spe()
            ))
            .is_none()
        );
    }

    #[test]
    fn three_quarters_follows_the_configured_slot_duration() {
        assert_eq!(three_quarter_slot(12_000), Duration::from_secs(9));
        assert_eq!(three_quarter_slot(6_000), Duration::from_millis(4_500));
    }

    /// A fresh state behind its own `Arc`, so two advancements' results are
    /// told apart by pointer. Lean's is the cheapest to build, and nothing
    /// here reads it.
    fn fresh_state() -> BeaconState {
        BeaconState::Lean(ethlambda_types::state::State::from_genesis(0, vec![]))
    }

    fn cache_key(key: PrecomputeKey) -> CacheKey {
        CacheKey::CheckpointState {
            epoch: key.epoch,
            root: key.root,
        }
    }

    /// Spins until `done`, failing with `what` after ten seconds.
    fn wait_until(what: &str, done: &dyn Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Released on every way out of a scope, a failed assertion included, so
    /// a held advancement never keeps the scope waiting.
    struct ReleaseOnDrop<'a>(&'a AtomicBool);

    impl Drop for ReleaseOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// The worker advances through the store's checkpoint single flight. A
    /// caller asking for the same `(epoch, root)` while the worker runs joins
    /// the worker's advancement, gets its state and advances nothing itself.
    /// A worker for a key another caller is advancing joins that caller,
    /// gets its state and runs nothing. Each advancement is held open until
    /// the store counts the second caller inside it, so the outcome does not
    /// depend on timing. Advancing outside the flight, even caching the
    /// result as the flight does, would leave the other caller nothing to
    /// join, so it would run its own.
    #[test]
    fn the_precompute_advances_through_the_stores_single_flight() {
        let store = crate::tests::beacon_store(0, 0);

        // A caller joins the worker.
        let key = PrecomputeKey {
            epoch: 2,
            root: H256([7; 32]),
        };
        let entered = AtomicBool::new(false);
        let released = AtomicBool::new(false);
        let caller_ran = AtomicBool::new(false);
        let (precomputed, joined) = std::thread::scope(|scope| {
            let _release = ReleaseOnDrop(&released);
            let worker = scope.spawn(|| {
                advance_through_single_flight(&store, key, || {
                    entered.store(true, Ordering::SeqCst);
                    while !released.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Ok(fresh_state())
                })
            });
            wait_until("the worker never started", &|| {
                entered.load(Ordering::SeqCst)
            });
            let caller = scope.spawn(|| {
                store.advance_checkpoint_state_shared(cache_key(key), || {
                    caller_ran.store(true, Ordering::SeqCst);
                    Some(Arc::new(fresh_state()))
                })
            });
            // Held until the caller waits inside the worker's advancement, or
            // has finished with none to join.
            wait_until("the caller neither joined nor finished", &|| {
                store.checkpoint_advance_callers(cache_key(key)) >= 2 || caller.is_finished()
            });
            released.store(true, Ordering::SeqCst);
            (worker.join().unwrap(), caller.join().unwrap())
        });
        let precomputed = precomputed.expect("the worker advanced");
        let joined = joined.expect("the caller got a state");
        assert!(
            !caller_ran.load(Ordering::SeqCst),
            "the caller joined the precompute rather than advancing beside it"
        );
        assert!(Arc::ptr_eq(&precomputed, &joined));
        let cached = store.cached_state(cache_key(key)).expect("cached");
        assert!(Arc::ptr_eq(&precomputed, &cached));

        // The worker joins a caller.
        let key = PrecomputeKey {
            epoch: 3,
            root: H256([7; 32]),
        };
        let entered = AtomicBool::new(false);
        let released = AtomicBool::new(false);
        let worker_ran = AtomicBool::new(false);
        let (held, precomputed) = std::thread::scope(|scope| {
            let _release = ReleaseOnDrop(&released);
            let caller = scope.spawn(|| {
                store.advance_checkpoint_state_shared(cache_key(key), || {
                    entered.store(true, Ordering::SeqCst);
                    while !released.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Some(Arc::new(fresh_state()))
                })
            });
            wait_until("the caller never started", &|| {
                entered.load(Ordering::SeqCst)
            });
            let worker = scope.spawn(|| {
                advance_through_single_flight(&store, key, || {
                    worker_ran.store(true, Ordering::SeqCst);
                    Ok(fresh_state())
                })
            });
            wait_until("the worker neither joined nor finished", &|| {
                store.checkpoint_advance_callers(cache_key(key)) >= 2 || worker.is_finished()
            });
            released.store(true, Ordering::SeqCst);
            (caller.join().unwrap(), worker.join().unwrap())
        });
        let held = held.expect("the caller advanced");
        let precomputed = precomputed.expect("the worker got the caller's state");
        assert!(
            !worker_ran.load(Ordering::SeqCst),
            "the worker joined the caller rather than advancing beside it"
        );
        assert!(Arc::ptr_eq(&held, &precomputed));
    }

    /// A worker that panics mid-advance still reports to the actor. Its
    /// advancement is held until a second caller waits inside it; that caller
    /// takes the advancement over and finishes with a state of its own, the
    /// actor is sent the worker's failure once, and taking it clears
    /// `epoch_precompute_in_flight`, so the next epoch's precompute starts. A
    /// worker that unwound without a report would keep the actor's one
    /// worker slot taken for good.
    #[test]
    fn a_panicking_precompute_worker_still_reports_and_frees_the_next_epoch() {
        let store = crate::tests::beacon_store(0, 0);
        let key = PrecomputeKey {
            epoch: 2,
            root: H256([5; 32]),
        };
        let mut server = crate::tests::beacon_server(store.clone());
        server.epoch_precompute_in_flight = Some(key);
        let (sender, reports) = std::sync::mpsc::channel();
        let entered = AtomicBool::new(false);
        let waiter_ran = AtomicBool::new(false);
        let (worker, waited) = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                run_epoch_precompute(
                    &store,
                    key,
                    || {
                        entered.store(true, Ordering::SeqCst);
                        wait_until("the waiter never joined the worker", &|| {
                            store.checkpoint_advance_callers(cache_key(key)) >= 2
                        });
                        panic!("the worker panics mid-advance");
                    },
                    move |report| {
                        let _ = sender.send(report);
                    },
                )
            });
            wait_until("the worker never started", &|| {
                entered.load(Ordering::SeqCst)
            });
            let waiter = scope.spawn(|| {
                store.advance_checkpoint_state_shared(cache_key(key), || {
                    waiter_ran.store(true, Ordering::SeqCst);
                    Some(Arc::new(fresh_state()))
                })
            });
            (worker.join(), waiter.join().unwrap())
        });

        assert!(worker.is_err(), "the worker panicked");
        assert!(waited.is_some(), "the waiter finished with a state");
        assert!(
            waiter_ran.load(Ordering::SeqCst),
            "the waiter took the advancement over"
        );
        let report = reports
            .try_recv()
            .expect("the panicking worker reported to the actor");
        assert!(reports.try_recv().is_err(), "it reported once");
        assert_eq!(report.key, key);
        assert_eq!(
            report.result.as_ref().err().map(String::as_str),
            Some("epoch precompute worker panicked")
        );
        server.on_epoch_precomputed(report);
        assert_eq!(server.epoch_precompute_in_flight, None);
        let next = decide(&DecisionInputs {
            in_flight: server.epoch_precompute_in_flight,
            ..inputs(Trigger::Head, 3 * spe() - 1)
        });
        assert_eq!(
            next.map(|next| next.epoch),
            Some(3),
            "the next epoch's precompute starts"
        );
    }

    /// A failed advancement reports its own error, and caches nothing, so a
    /// later worker advances again.
    #[test]
    fn a_failed_precompute_reports_its_error_and_is_not_remembered() {
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_types::beacon::config::Config;

        let anchor = ethlambda_types::checkpoint::Checkpoint {
            root: H256::ZERO,
            slot: 0,
        };
        let store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            0,
            Config::mainnet(),
            H256::ZERO,
            anchor,
            0,
        );
        let key = PrecomputeKey {
            epoch: 2,
            root: H256([9; 32]),
        };
        let failed = advance_through_single_flight(&store, key, || Err("no state".to_owned()));
        assert_eq!(failed.err().as_deref(), Some("no state"));
        let again = advance_through_single_flight(&store, key, || Ok(fresh_state()));
        assert!(again.is_ok(), "the next worker advances again");
    }
}
