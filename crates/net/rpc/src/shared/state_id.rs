//! The Beacon API's `state_id` path parameter, resolved apart from `block_id`.
//!
//! A state id names a *state*, which is not the same thing as a block's
//! post-state: the finalized and justified states sit at their checkpoint's
//! epoch boundary, which is after the checkpoint block whenever that slot was
//! empty; a numeric id may name a slot no block was proposed in; and a `0x` id
//! is a state root, which no block root equals. So resolution yields a
//! [`ResolvedState`]: the state at the slot asked for, the block it was built
//! from, and its canonical root.
//!
//! States are stored per block and pruned below finality, so a state that is
//! not some block's stored post-state is rebuilt by advancing that block's
//! state through the empty slots, at most [`max_advance_slots`] of them, under
//! the API's reconstruction admission. A state whose base has been pruned, or
//! that lies further than that from one, is a `404`, never a different state.
//!
//! A state the store does not hold in memory (the finalized one, two epochs
//! behind the head, is usually not) is rebuilt without entering the store's
//! cache, which holds what consensus is about to need, and is kept instead in
//! the API's own small cache ([`RpcStateCache`]), as is every state advanced
//! for a request. Concurrent requests for one state share one rebuild or
//! advance: only the request leading it takes a reconstruction permit, so a
//! burst for the new finalized state is one rebuild and no `503`s.
//!
//! Naming a state is usually a point read or two, done where the request is.
//! What can be more (walking back over empty slots, decoding a block the
//! summary index does not cover) runs on the blocking pool under the job gate,
//! so a slow disk holds up that request and not the others on its thread.

use std::sync::{Arc, Mutex, PoisonError};

use ethlambda_state_transition::beacon::block_production::advance_to_slot;
use ethlambda_storage::{CacheKey, Store};
use ethlambda_types::{
    beacon::{
        containers::BeaconState,
        preset,
        signing::{compute_epoch_at_slot, compute_start_slot_at_epoch},
    },
    primitives::H256,
};

use crate::{
    beacon::{
        ApiError,
        admission::{Gate, RpcAdmission},
        coalesce::{Flight, SingleFlight, WeightedLru},
    },
    shared::block_id::{BlockId, IdError, genesis_root},
};

/// How many states [`RpcStateCache`] keeps: enough for the finalized and
/// justified states to stay resident through their epoch, beside two states
/// rebuilt for other ids, while bounding what the API holds beyond the
/// store's own cache. The states share most of their registry with the
/// store's resident ones (see `Store::get_state_without_caching`), so each
/// costs far less than a whole state.
pub(crate) const RPC_STATE_CACHE_CAPACITY: usize = 4;

/// What [`RpcStateCache`] keys a state by: the block whose stored state it
/// was built from, and the slot it was advanced to (`None`: as stored).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RpcStateKey {
    pub(crate) block_root: H256,
    pub(crate) target_slot: Option<u64>,
}

/// The states the Beacon API rebuilt or advanced, beside the store's cache:
/// the last [`RPC_STATE_CACHE_CAPACITY`] of them, and the builds under way.
///
/// A block root names one stored state, and advancing it to a slot is
/// deterministic, so an entry never goes stale; the response flags
/// (finality, optimism) are worked out per request and never kept here. A
/// state the store already holds in memory (the head, recent states) is
/// answered from there and never takes one of these entries.
pub(crate) struct RpcStateCache {
    states: Mutex<WeightedLru<RpcStateKey, Arc<BeaconState>>>,
    flights: SingleFlight<RpcStateKey, Arc<BeaconState>>,
}

impl Default for RpcStateCache {
    fn default() -> Self {
        Self {
            // Every state weighs one, so the count bounds both.
            states: Mutex::new(WeightedLru::new(
                RPC_STATE_CACHE_CAPACITY,
                RPC_STATE_CACHE_CAPACITY,
            )),
            flights: SingleFlight::default(),
        }
    }
}

impl RpcStateCache {
    /// `key`'s state, if it is still kept.
    pub(crate) fn cached(&self, key: &RpcStateKey) -> Option<Arc<BeaconState>> {
        self.states
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
    }

    fn keep(&self, key: RpcStateKey, state: Arc<BeaconState>) {
        self.states
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, state, 1);
    }

    /// `key`'s state: `resident`'s (a state the store holds in memory) or a
    /// kept one when there is one, otherwise the answer of the build under
    /// way for `key`, or `build`'s own.
    ///
    /// Only the request leading the build takes a `gate` permit (queueing
    /// for it as any request does, and a `503` when that fails, which its
    /// followers get too); every other request for `key` waits for the
    /// leader's answer, at most the gate's deadline, without a permit or a
    /// queue place. `build` runs on the blocking pool with the permit and
    /// the flight moved into it, so it finishes and answers the followers
    /// even if the leading request goes away. A state it builds is kept
    /// before the flight ends; an error is handed to the followers and kept
    /// nowhere.
    pub(crate) async fn get_or_build<F>(
        self: &Arc<Self>,
        gate: &Gate,
        key: RpcStateKey,
        resident: impl Fn() -> Option<Arc<BeaconState>>,
        build: F,
    ) -> Result<Arc<BeaconState>, ApiError>
    where
        F: FnOnce() -> Result<Arc<BeaconState>, ApiError> + Send + 'static,
    {
        let cached = || resident().or_else(|| self.cached(&key));
        let lead = |flight: Flight<RpcStateKey, Arc<BeaconState>>| async move {
            let permit = match gate.enter().await {
                Ok(permit) => permit,
                Err(err) => {
                    flight.publish(Err(err.clone()));
                    return Err(err);
                }
            };
            let cache = Arc::clone(self);
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let built = build();
                if let Ok(state) = &built {
                    cache.keep(key, Arc::clone(state));
                }
                flight.publish(built.clone());
                built
            })
            .await
            .map_err(|err| {
                tracing::error!(%err, "A Beacon API state rebuild task failed");
                ApiError::Internal("the request's work did not complete")
            })?
        };
        self.flights.run(key, gate.max_wait(), cached, lead).await
    }

    /// How many builds are under way, for tests.
    #[cfg(test)]
    pub(crate) fn flights(&self) -> usize {
        self.flights.len()
    }
}

/// The most empty slots a state is advanced through to answer a request: two
/// epochs, so a checkpoint whose block sits up to an epoch before its boundary
/// (and a slot just past it) resolves, without one request buying an
/// arbitrary number of epoch transitions.
pub(crate) fn max_advance_slots() -> u64 {
    2 * preset::slots_per_epoch()
}

/// A `state_id` path parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StateId {
    Head,
    Genesis,
    Finalized,
    Justified,
    Slot(u64),
    /// A state root.
    Root(H256),
}

impl StateId {
    /// Parse without touching the store. The grammar is `block_id`'s; only
    /// what a `0x` id means differs.
    pub(crate) fn parse(raw: &str) -> Result<Self, ApiError> {
        let id = BlockId::parse(raw).map_err(|_| ApiError::BadRequest("invalid state id"))?;
        Ok(match id {
            BlockId::Head => Self::Head,
            BlockId::Genesis => Self::Genesis,
            BlockId::Finalized => Self::Finalized,
            BlockId::Justified => Self::Justified,
            BlockId::Slot(slot) => Self::Slot(slot),
            BlockId::Root(root) => Self::Root(root),
        })
    }
}

/// A state a `state_id` named, with what the responses about it report.
#[derive(Clone)]
pub(crate) struct ResolvedState {
    /// The state, as stored or advanced. Its `latest_block_header` may carry
    /// the cached root (see `BeaconState::compute_state_root`); anything
    /// handing the state itself out goes through
    /// `BeaconState::to_canonical` first.
    pub(crate) state: Arc<BeaconState>,
    /// The state's canonical root, when resolution already computed it (a
    /// `0x` id, whose root is checked against the state it names).
    known_root: Option<H256>,
    /// The latest block the state includes.
    pub(crate) block_root: H256,
    pub(crate) execution_optimistic: bool,
    pub(crate) finalized: bool,
}

impl ResolvedState {
    pub(crate) fn slot(&self) -> u64 {
        self.state.slot()
    }

    /// The state's canonical root (`BeaconState::compute_state_root`).
    ///
    /// Merkleizing a whole state is seconds of CPU on a large registry, so it
    /// is never done unless asked for, and never on the async runtime: a
    /// root resolution already computed, or the one the state caches in its
    /// latest block header inside its block's slot, is returned at once;
    /// any other is computed on the blocking pool under `admission`'s job
    /// gate.
    pub(crate) async fn canonical_state_root(
        &self,
        admission: &RpcAdmission,
    ) -> Result<H256, ApiError> {
        if let Some(root) = self.known_root.or_else(|| cached_root(&self.state)) {
            return Ok(root);
        }
        let state = Arc::clone(&self.state);
        admission
            .jobs
            .run_blocking(move || state.compute_state_root())
            .await
    }
}

/// The root `state` caches in its latest block header, which
/// `BeaconState::compute_state_root` returns without merkleizing: set, and
/// the state still inside that block's slot.
fn cached_root(state: &BeaconState) -> Option<H256> {
    let header = state.latest_block_header();
    (state.slot() == header.slot && !header.state_root.is_zero()).then_some(header.state_root)
}

fn not_found(err: IdError) -> ApiError {
    match err {
        IdError::Malformed => ApiError::BadRequest("invalid state id"),
        IdError::NotFound => ApiError::NotFound("state not found"),
        IdError::Storage => ApiError::Internal("store read failed"),
    }
}

fn storage_failed<E: std::fmt::Display>(err: E) -> ApiError {
    tracing::warn!(%err, "A Beacon API state read failed");
    ApiError::Internal("store read failed")
}

/// Where a state id's state comes from: the block whose stored state is its
/// base, and the slot to advance that state to (`None`: as stored).
struct Location {
    block_root: H256,
    target_slot: Option<u64>,
    /// The canonical root the caller asked for, when it named one.
    expected_root: Option<H256>,
}

/// Resolve `raw` against `store`, rebuilding or advancing a state under
/// `admission`'s reconstruction gate when it is not already in memory.
pub(crate) async fn resolve(
    store: &Store,
    admission: &RpcAdmission,
    raw: &str,
) -> Result<ResolvedState, ApiError> {
    let id = StateId::parse(raw)?;
    let location = locate(store, admission, id).await?;
    let state = match location.target_slot {
        None => base_state(store, admission, location.block_root).await?,
        Some(target) => state_at(store, admission, location.block_root, target).await?,
    };
    // Only a `0x` id needs the root now, to check the state is the one it
    // named; everyone else gets it from `canonical_state_root` if they ask.
    let known_root = match location.expected_root {
        None => None,
        Some(expected) => {
            let root = match cached_root(&state) {
                Some(root) => root,
                None => {
                    let state = Arc::clone(&state);
                    admission
                        .jobs
                        .run_blocking(move || state.compute_state_root())
                        .await?
                }
            };
            if root != expected {
                // The index pointed at a state that is no longer the one it
                // named; a different state is never served under the root
                // asked for.
                return Err(ApiError::NotFound("state not found"));
            }
            Some(root)
        }
    };

    let flags = state_flags(store, admission, location.block_root, state.slot()).await?;
    Ok(ResolvedState {
        execution_optimistic: flags.execution_optimistic,
        finalized: flags.finalized,
        state,
        known_root,
        block_root: location.block_root,
    })
}

/// What a response about a state says of it besides its contents. Both change
/// while the state does not, so they are read for each response and never kept
/// with anything derived from the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StateFlags {
    pub(crate) execution_optimistic: bool,
    pub(crate) finalized: bool,
}

/// The flags of the state at `state_slot` whose latest block is `block_root`:
/// finalized when that block is and the checkpoint has passed the state's own
/// slot too.
///
/// Read on the blocking pool, all of it: the block's slot comes off its
/// summary row, or its block decoded where none is indexed yet, and its
/// finality and optimism are store reads that can decode blocks too.
pub(crate) async fn state_flags(
    store: &Store,
    admission: &RpcAdmission,
    block_root: H256,
    state_slot: u64,
) -> Result<StateFlags, ApiError> {
    let reader = store.clone();
    admission
        .jobs
        .run_blocking(move || {
            let block_slot = reader
                .api_block_summary(&block_root)
                .map_err(storage_failed)?
                .ok_or(ApiError::NotFound("state not found"))?
                .slot;
            let finalized_slot = reader.latest_finalized().map_err(storage_failed)?.slot;
            let finalized = state_slot <= finalized_slot
                && reader
                    .is_beacon_block_finalized(&block_root, block_slot)
                    .map_err(storage_failed)?;
            Ok(StateFlags {
                execution_optimistic: crate::shared::optimistic::block_is_optimistic(
                    &reader, block_root,
                ),
                finalized,
            })
        })
        .await?
}

/// The state of the block at `block_root`, advanced to `target` if it is not
/// there already.
pub(crate) async fn state_at(
    store: &Store,
    admission: &RpcAdmission,
    block_root: H256,
    target: u64,
) -> Result<Arc<BeaconState>, ApiError> {
    // A state already advanced and kept needs no base: looked up first, so an
    // evicted base is not rebuilt only to find it.
    let advanced = RpcStateKey {
        block_root,
        target_slot: Some(target),
    };
    if let Some(state) = admission.states.cached(&advanced) {
        return Ok(state);
    }
    let base = base_state(store, admission, block_root).await?;
    advance(store, admission, block_root, base, target).await
}

async fn locate(
    store: &Store,
    admission: &RpcAdmission,
    id: StateId,
) -> Result<Location, ApiError> {
    match id {
        StateId::Head => {
            let (_slot, root) = store
                .try_beacon_head()
                .map_err(storage_failed)?
                .ok_or(ApiError::NotFound("state not found"))?;
            Ok(Location {
                block_root: root,
                target_slot: None,
                expected_root: None,
            })
        }
        StateId::Finalized | StateId::Justified => {
            let checkpoint = if id == StateId::Finalized {
                store.latest_finalized()
            } else {
                store.latest_justified()
            }
            .map_err(storage_failed)?;
            // The checkpoint state: the block's state at the epoch boundary.
            Ok(Location {
                block_root: checkpoint.root,
                target_slot: Some(checkpoint.slot),
                expected_root: None,
            })
        }
        StateId::Genesis => {
            let reader = store.clone();
            let root = admission
                .jobs
                .run_blocking(move || genesis_root(&reader))
                .await?
                .map_err(not_found)?
                .ok_or(ApiError::NotFound("state not found"))?;
            Ok(Location {
                block_root: root,
                target_slot: Some(0),
                expected_root: None,
            })
        }
        StateId::Slot(slot) => Ok(Location {
            block_root: canonical_block_before(store, admission, slot).await?,
            target_slot: Some(slot),
            expected_root: None,
        }),
        StateId::Root(state_root) => {
            if let Some(location) = store
                .api_state_location(&state_root)
                .map_err(storage_failed)?
            {
                return Ok(Location {
                    block_root: location.block_root,
                    target_slot: Some(location.state_slot),
                    expected_root: Some(state_root),
                });
            }
            // Not a stored state's root: a skipped slot's state on the
            // canonical chain, which the head state's `state_roots` names.
            let slot = canonical_slot_of_state_root(store, admission, state_root)
                .await?
                .ok_or(ApiError::NotFound("state not found"))?;
            Ok(Location {
                block_root: canonical_block_before(store, admission, slot).await?,
                target_slot: Some(slot),
                expected_root: Some(state_root),
            })
        }
    }
}

/// The block whose state, advanced to `slot`, is the canonical chain's there:
/// the latest canonical block at or before it, within [`max_advance_slots`].
/// A `404` when there is none, and for a slot past the head's state, which the
/// chain has not decided yet.
pub(crate) async fn canonical_block_before(
    store: &Store,
    admission: &RpcAdmission,
    slot: u64,
) -> Result<H256, ApiError> {
    let (head_slot, head_root) = store
        .try_beacon_head()
        .map_err(storage_failed)?
        .ok_or(ApiError::NotFound("state not found"))?;
    if slot > head_slot {
        // The head's own state may sit past its block (an advanced anchor),
        // so a request for a slot up to that state's is the head state. Its
        // slot is read from memory when the state is resident, and otherwise
        // from the stored state (rebuilt under the reconstruction gate), so
        // a state evicted from the cache is still found; a slot further past
        // the head block than any advanced state can sit reads nothing.
        let head_state_slot = match store.cached_state(CacheKey::BlockState(head_root)) {
            Some(state) => state.slot(),
            None if slot - head_slot <= max_advance_slots() => {
                base_state(store, admission, head_root).await?.slot()
            }
            None => head_slot,
        };
        if slot > head_state_slot {
            return Err(ApiError::NotFound("no state at a slot past the head"));
        }
    }
    // Most slots have a block, which is one read of the canonical index.
    if let Some(root) = store.canonical_root_at_slot(slot).map_err(storage_failed)? {
        return Ok(root);
    }
    // An empty one, or one the index does not cover, can take a read per slot
    // and the decode of the checkpoints' blocks.
    let reader = store.clone();
    admission
        .jobs
        .run_blocking(move || {
            let floor = slot.saturating_sub(max_advance_slots());
            for candidate in (floor..=slot).rev() {
                match BlockId::Slot(candidate).resolve_beacon(&reader) {
                    Ok(root) => return Ok(root),
                    Err(IdError::NotFound) => continue,
                    Err(err) => return Err(not_found(err)),
                }
            }
            Err(ApiError::NotFound(
                "no retained block within reach of the slot",
            ))
        })
        .await?
}

/// The slot whose canonical state has `state_root`, from the head state's
/// `state_roots` ring (and the head state's own root), which covers the last
/// `SLOTS_PER_HISTORICAL_ROOT` slots.
async fn canonical_slot_of_state_root(
    store: &Store,
    admission: &RpcAdmission,
    state_root: H256,
) -> Result<Option<u64>, ApiError> {
    let Some((_slot, head_root)) = store.try_beacon_head().map_err(storage_failed)? else {
        return Ok(None);
    };
    let head = base_state(store, admission, head_root).await?;
    let jobs = admission.jobs.clone();
    jobs.run_blocking(move || {
        if head.compute_state_root() == state_root {
            return Some(head.slot());
        }
        let ring = preset::slots_per_historical_root() as u64;
        let roots = head.state_roots();
        (head.slot().saturating_sub(ring)..head.slot())
            .rev()
            .find(|slot| roots[(slot % ring) as usize] == state_root)
    })
    .await
}

/// `block_root`'s stored state: from the store's memory when resident (never
/// copied into the API's cache), else kept by the API, else rebuilt under the
/// reconstruction gate, once for every request wanting it at the same time,
/// and kept by the API rather than the store (see [`RpcStateCache`]). A `404`
/// when the block has no state on record (never imported, or pruned below
/// finality).
pub(crate) async fn base_state(
    store: &Store,
    admission: &RpcAdmission,
    block_root: H256,
) -> Result<Arc<BeaconState>, ApiError> {
    let key = RpcStateKey {
        block_root,
        target_slot: None,
    };
    let resident = || store.cached_state(CacheKey::BlockState(block_root));
    let reader = store.clone();
    let build = move || {
        reader
            .get_state_without_caching(&block_root)
            .map_err(storage_failed)?
            .ok_or(ApiError::NotFound("state not available"))
    };
    admission
        .states
        .get_or_build(&admission.state_reconstructions, key, resident, build)
        .await
}

/// `base` advanced to `target`. A state already there is returned as it is;
/// one past it cannot be rewound (a `404`), and one further than
/// [`max_advance_slots`] behind it is not advanced (a `404`).
async fn advance(
    store: &Store,
    admission: &RpcAdmission,
    block_root: H256,
    base: Arc<BeaconState>,
    target: u64,
) -> Result<Arc<BeaconState>, ApiError> {
    if base.slot() == target {
        return Ok(base);
    }
    if base.slot() > target {
        return Err(ApiError::NotFound("state not available at that slot"));
    }
    if target - base.slot() > max_advance_slots() {
        return Err(ApiError::NotFound(
            "the state is too far from a retained one to rebuild",
        ));
    }
    // An epoch boundary is what fork choice caches as a checkpoint state.
    let epoch = compute_epoch_at_slot(target);
    if compute_start_slot_at_epoch(epoch) == target
        && let Some(state) = store.cached_state(CacheKey::CheckpointState {
            epoch,
            root: block_root,
        })
        && state.slot() == target
    {
        return Ok(state);
    }
    // Advanced once for every request wanting it at the same time, and kept.
    let key = RpcStateKey {
        block_root,
        target_slot: Some(target),
    };
    let config = store.config();
    let build = move || {
        advance_to_slot(&base, target, &config)
            .map(|mut state| {
                state.apply_pending_mutations();
                Arc::new(state)
            })
            .map_err(|err| {
                tracing::warn!(%err, target, "Advancing a state for the Beacon API failed");
                ApiError::Internal("advancing the state failed")
            })
    };
    admission
        .states
        .get_or_build(&admission.state_reconstructions, key, || None, build)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::beacon_fixture;

    const ANCHOR_SLOT: u64 = 64;

    async fn resolve_in(store: &Store, raw: &str) -> Result<ResolvedState, ApiError> {
        resolve(store, &RpcAdmission::default(), raw).await
    }

    fn status(err: ApiError) -> axum::http::StatusCode {
        axum::response::IntoResponse::into_response(err).status()
    }

    #[test]
    fn ids_parse_like_block_ids() {
        assert_eq!(StateId::parse("head").unwrap(), StateId::Head);
        assert_eq!(StateId::parse("12").unwrap(), StateId::Slot(12));
        let root = format!("0x{}", "ab".repeat(32));
        assert_eq!(
            StateId::parse(&root).unwrap(),
            StateId::Root(H256::repeat_byte(0xab))
        );
        assert!(StateId::parse("nope").is_err());
    }

    #[tokio::test]
    async fn head_and_checkpoints_resolve_to_their_states() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let head = resolve_in(&fixture.store, "head").await.unwrap();
        assert_eq!(head.block_root, fixture.head_root);
        assert_eq!(head.slot(), fixture.head_slot);
        assert!(!head.finalized);

        let finalized = resolve_in(&fixture.store, "finalized").await.unwrap();
        assert_eq!(finalized.block_root, fixture.anchor_root);
        assert_eq!(finalized.slot(), ANCHOR_SLOT);
        assert!(finalized.finalized);
    }

    /// Every resolved state's root is the one the state merkleizes to once
    /// the cached header root is cleared, and a `0x` id finds it again.
    #[tokio::test]
    async fn a_state_root_resolves_back_to_its_state() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let admission = RpcAdmission::default();
        let head = resolve_in(&fixture.store, "head").await.unwrap();
        let head_root = head.canonical_state_root(&admission).await.unwrap();
        let canonical = head
            .state
            .to_canonical()
            .unwrap_or_else(|| (*head.state).clone());
        assert_eq!(canonical.hash_tree_root(), head_root);

        let by_root = resolve_in(&fixture.store, &format!("0x{head_root:x}"))
            .await
            .unwrap();
        assert_eq!(by_root.block_root, head.block_root);
        assert_eq!(
            by_root.canonical_state_root(&admission).await.unwrap(),
            head_root
        );

        let unknown = resolve_in(&fixture.store, &format!("0x{}", "cd".repeat(32))).await;
        assert_eq!(
            status(unknown.err().unwrap()),
            axum::http::StatusCode::NOT_FOUND
        );
    }

    /// `genesis` is the real slot-0 state or nothing: a checkpoint-synced
    /// store's anchor is never called genesis.
    #[tokio::test]
    async fn genesis_is_never_the_anchor() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let refused = resolve_in(&fixture.store, "genesis").await;
        assert_eq!(
            status(refused.err().unwrap()),
            axum::http::StatusCode::NOT_FOUND
        );

        let genesis = beacon_fixture(0);
        let resolved = resolve_in(&genesis.store, "genesis").await.unwrap();
        assert_eq!(resolved.block_root, genesis.anchor_root);
        assert_eq!(resolved.slot(), 0);
    }

    /// A store anchored at genesis still resolves `genesis` once finality has
    /// pruned the states of the intervals below it: the prune leaves the
    /// slot-0 state, and the block stays indexed. Read through a reopened
    /// store, whose empty cache cannot hide a deleted row.
    #[tokio::test]
    async fn genesis_outlives_the_finalized_state_prune() {
        use crate::test_utils::{beacon_fixture_on, phase0_beacon_block, phase0_beacon_state};
        use ethlambda_storage::{ForkCheckpoints, StorageBackend, backend::InMemoryBackend};
        use ethlambda_types::{beacon::fork::ForkName, checkpoint::Checkpoint};

        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::default());
        let fixture = beacon_fixture_on(backend.clone(), 0);
        let mut store = fixture.store;
        let interval = ForkName::Phase0.snapshot_interval();

        // A chain on from the fixture's head, finalized two intervals in.
        let finalized_slot = 2 * interval + 1;
        let mut parent = fixture.head_root;
        let mut finalized = None;
        for slot in fixture.head_slot + 1..=finalized_slot + 1 {
            let block = phase0_beacon_block(slot, parent);
            let root = block.message_hash_tree_root();
            let state = BeaconState::Phase0(phase0_beacon_state(slot, parent));
            store.insert_signed_block(root, block).unwrap();
            store.insert_state(root, state).unwrap();
            if slot == finalized_slot {
                finalized = Some(Checkpoint { root, slot });
            }
            parent = root;
        }
        let checkpoints = ForkCheckpoints::new(parent, None, finalized);
        store.update_checkpoints(checkpoints).unwrap();
        let pruned = store.prune_finalized_states().unwrap();
        assert_eq!(pruned.map(|range| range.end), Some(2 * interval));
        drop(store);

        let reopened = Store::from_db_state(backend).unwrap().unwrap();
        // The prune ran: the state of the genesis block's child is gone.
        assert!(reopened.get_state(&fixture.head_root).unwrap().is_none());
        let genesis = resolve_in(&reopened, "genesis").await.unwrap();
        assert_eq!(genesis.block_root, fixture.anchor_root);
        assert_eq!(genesis.slot(), 0);
        assert_eq!(
            BlockId::Genesis.resolve_beacon(&reopened),
            Ok(fixture.anchor_root)
        );
        let block = reopened.get_admitted_block(&fixture.anchor_root).unwrap();
        assert_eq!(block.map(|block| block.slot()), Some(0));
    }

    /// A slot with no block is the latest block's state advanced to it, and
    /// the same state is found again by its root through the head state's
    /// `state_roots`.
    #[tokio::test]
    async fn a_skipped_slot_is_advanced_to_and_found_again_by_its_root() {
        use ethlambda_storage::ForkCheckpoints;
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store;
        let config = store.config();
        let base = store.get_state(&fixture.head_root).unwrap().unwrap();
        // A block three slots on: its state records the two skipped slots'.
        let head_slot = fixture.head_slot + 3;
        let block = crate::test_utils::phase0_beacon_block(head_slot, fixture.head_root);
        let root = block.message_hash_tree_root();
        let mut post = advance_to_slot(&base, head_slot, &config).unwrap();
        let header = post.latest_block_header_mut();
        header.slot = head_slot;
        header.parent_root = fixture.head_root;
        header.state_root = H256::ZERO;
        store.insert_signed_block(root, block).unwrap();
        store.insert_state(root, post.clone()).unwrap();
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .unwrap();

        let skipped_slot = head_slot - 1;
        let skipped = resolve_in(&store, &skipped_slot.to_string()).await.unwrap();
        assert_eq!(skipped.slot(), skipped_slot);
        assert_eq!(skipped.block_root, fixture.head_root);
        let admission = RpcAdmission::default();
        let skipped_root = skipped.canonical_state_root(&admission).await.unwrap();
        let ring = preset::slots_per_historical_root();
        assert_eq!(
            skipped_root,
            post.state_roots()[skipped_slot as usize % ring],
            "the root the chain recorded for the skipped slot"
        );

        let by_root = resolve_in(&store, &format!("0x{skipped_root:x}"))
            .await
            .unwrap();
        assert_eq!(by_root.slot(), skipped_slot);
        assert_eq!(
            by_root.canonical_state_root(&admission).await.unwrap(),
            skipped_root
        );
    }

    /// A slot further than the cap from any retained block is a `404`, not an
    /// unbounded advance.
    #[tokio::test]
    async fn a_slot_beyond_the_advance_cap_is_a_404() {
        use ethlambda_storage::ForkCheckpoints;
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store;
        let head_slot = fixture.head_slot + max_advance_slots() + 10;
        let block = crate::test_utils::phase0_beacon_block(head_slot, fixture.head_root);
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block).unwrap();
        store
            .insert_state(
                root,
                ethlambda_types::beacon::containers::BeaconState::Phase0(
                    crate::test_utils::phase0_beacon_state(head_slot, fixture.head_root),
                ),
            )
            .unwrap();
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .unwrap();
        let refused = resolve_in(&store, &(head_slot - 1).to_string()).await;
        assert_eq!(
            status(refused.err().unwrap()),
            axum::http::StatusCode::NOT_FOUND
        );
    }

    /// A head whose stored state sits past its block (a checkpoint-synced
    /// anchor whose boundary slot was empty) answers a slot up to that
    /// state's, even once the state has left the in-memory cache, and a slot
    /// past it is still a `404`.
    #[tokio::test]
    async fn an_advanced_head_state_resolves_after_leaving_the_cache() {
        use ethlambda_storage::ForkCheckpoints;
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store;
        let config = store.config();
        let base = store.get_state(&fixture.head_root).unwrap().unwrap();
        let block_slot = fixture.head_slot + 1;
        let block = crate::test_utils::phase0_beacon_block(block_slot, fixture.head_root);
        let root = block.message_hash_tree_root();
        let mut post = advance_to_slot(&base, block_slot, &config).unwrap();
        let header = post.latest_block_header_mut();
        header.slot = block_slot;
        header.parent_root = fixture.head_root;
        header.state_root = H256::ZERO;
        // The state is advanced past its block through empty slots.
        let state_slot = block_slot + 5;
        let advanced = advance_to_slot(&post, state_slot, &config).unwrap();
        assert_eq!(advanced.latest_block_header().slot, block_slot);
        store.insert_signed_block(root, block).unwrap();
        store.insert_state(root, advanced).unwrap();
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .unwrap();
        store.uncache_state(CacheKey::BlockState(root));
        assert!(store.cached_state(CacheKey::BlockState(root)).is_none());

        let resolved = resolve_in(&store, &state_slot.to_string()).await.unwrap();
        assert_eq!(resolved.slot(), state_slot);
        assert_eq!(resolved.block_root, root);

        store.uncache_state(CacheKey::BlockState(root));
        let past = resolve_in(&store, &(state_slot + 1).to_string()).await;
        assert_eq!(
            status(past.err().unwrap()),
            axum::http::StatusCode::NOT_FOUND
        );
    }

    /// A canonical block whose state is not stored (pruned, as below
    /// finality) is a `404` for its slot, never another block's state.
    #[tokio::test]
    async fn a_block_without_a_stored_state_is_a_404() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store;
        let slot = fixture.head_slot + 1;
        let block = crate::test_utils::phase0_beacon_block(slot, fixture.head_root);
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block).unwrap();
        store
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(root))
            .unwrap();
        let refused = resolve_in(&store, &slot.to_string()).await;
        assert_eq!(
            status(refused.err().unwrap()),
            axum::http::StatusCode::NOT_FOUND
        );
        let earlier = resolve_in(&store, &fixture.head_slot.to_string())
            .await
            .unwrap();
        assert_eq!(earlier.block_root, fixture.head_root);
    }

    /// Resolution computes no root unless the id is one: an advanced state's
    /// root is left for whoever asks, and comes from the blocking pool then.
    #[tokio::test]
    async fn only_a_root_id_computes_the_root_while_resolving() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let finalized = resolve_in(&fixture.store, "finalized").await.unwrap();
        assert_eq!(finalized.known_root, None);
        let admission = RpcAdmission::default();
        let root = finalized.canonical_state_root(&admission).await.unwrap();
        let by_root = resolve_in(&fixture.store, &format!("0x{root:x}"))
            .await
            .unwrap();
        assert_eq!(by_root.known_root, Some(root));
    }

    fn state_at(slot: u64) -> Arc<BeaconState> {
        Arc::new(BeaconState::Phase0(crate::test_utils::phase0_beacon_state(
            slot,
            H256::ZERO,
        )))
    }

    async fn until(condition: impl Fn() -> bool) {
        for _ in 0..2000 {
            if condition() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        panic!("the condition never held");
    }

    /// A burst for one state while its build runs takes the build's one
    /// permit and no other: with a one-permit gate that queues nobody, every
    /// request but the leader would be a `503` if it went to the gate. All
    /// get the leader's own state, which is kept once the build ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_burst_for_one_state_builds_it_once_under_one_permit() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cache = Arc::new(RpcStateCache::default());
        let gate = Gate::new("test", 1, 0, std::time::Duration::from_secs(10));
        let key = RpcStateKey {
            block_root: H256::repeat_byte(1),
            target_slot: None,
        };
        let built = state_at(5);
        let builds = Arc::new(AtomicUsize::new(0));
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Arc::new(Mutex::new(released));
        let tasks: Vec<_> = (0..32)
            .map(|_| {
                let (cache, gate, built, builds, released) = (
                    cache.clone(),
                    gate.clone(),
                    built.clone(),
                    builds.clone(),
                    released.clone(),
                );
                tokio::spawn(async move {
                    let build = move || {
                        builds.fetch_add(1, Ordering::SeqCst);
                        // Parked until the test releases it, so every other
                        // request arrives while it runs.
                        let _ = released.lock().unwrap().recv();
                        Ok(built)
                    };
                    cache.get_or_build(&gate, key, || None, build).await
                })
            })
            .collect();
        until(|| builds.load(Ordering::SeqCst) == 1).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(gate.available(), 0, "the leader holds the permit");
        assert_eq!(cache.flights(), 1);
        release.send(()).unwrap();
        for task in tasks {
            let state = task.await.unwrap().expect("no request was refused");
            assert!(Arc::ptr_eq(&state, &built));
        }
        assert_eq!(builds.load(Ordering::SeqCst), 1, "built once");
        assert_eq!(cache.flights(), 0, "the flight is gone");
        assert_eq!(gate.available(), 1, "the permit is back");
        assert!(
            cache
                .cached(&key)
                .is_some_and(|kept| Arc::ptr_eq(&kept, &built))
        );
    }

    /// The same through `resolve`: a burst for the finalized state, which the
    /// store does not hold in memory, rebuilds it once (every request gets
    /// one `Arc`) with a one-permit gate that queues nobody, so no `503`. The
    /// rebuild is kept by the API and leaves the store's cache as it was.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_burst_for_an_uncached_state_is_one_rebuild_and_no_503() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let store = fixture.store;
        let anchor = CacheKey::BlockState(fixture.anchor_root);
        store.uncache_state(anchor);
        let admission = RpcAdmission {
            state_reconstructions: Gate::new("test", 1, 0, std::time::Duration::from_secs(10)),
            ..RpcAdmission::default()
        };
        let burst = (0..32).map(|_| resolve(&store, &admission, "finalized"));
        let resolved = futures_util::future::join_all(burst).await;
        let states: Vec<Arc<BeaconState>> = resolved
            .into_iter()
            .map(|resolved| resolved.expect("no request was refused").state)
            .collect();
        for state in &states {
            assert!(Arc::ptr_eq(state, &states[0]), "one rebuild, not copies");
        }
        assert_eq!(states[0].slot(), ANCHOR_SLOT);
        assert!(
            store.cached_state(anchor).is_none(),
            "the store's cache was left alone"
        );
        let key = RpcStateKey {
            block_root: fixture.anchor_root,
            target_slot: None,
        };
        assert!(admission.states.cached(&key).is_some(), "kept by the API");
        assert_eq!(admission.states.flights(), 0);
        assert_eq!(admission.state_reconstructions.available(), 1);
    }

    /// A state resident in the store's cache (the head) is answered from it
    /// and never takes one of the API's entries.
    #[tokio::test]
    async fn a_resident_state_takes_no_entry_of_the_apis_cache() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let admission = RpcAdmission::default();
        assert!(
            fixture
                .store
                .cached_state(CacheKey::BlockState(fixture.head_root))
                .is_some()
        );
        resolve(&fixture.store, &admission, "head").await.unwrap();
        let key = RpcStateKey {
            block_root: fixture.head_root,
            target_slot: None,
        };
        assert!(admission.states.cached(&key).is_none());
    }

    /// Concurrent requests for one skipped slot advance its state once, and
    /// the advanced state is kept: asked again with the reconstruction gate
    /// full, it is still answered, where an admission with nothing kept is a
    /// `503`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_advanced_state_is_shared_and_kept() {
        use ethlambda_storage::ForkCheckpoints;
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let mut store = fixture.store;
        let config = store.config();
        let base = store.get_state(&fixture.head_root).unwrap().unwrap();
        let head_slot = fixture.head_slot + 3;
        let block = crate::test_utils::phase0_beacon_block(head_slot, fixture.head_root);
        let root = block.message_hash_tree_root();
        let mut post = advance_to_slot(&base, head_slot, &config).unwrap();
        let header = post.latest_block_header_mut();
        header.slot = head_slot;
        header.parent_root = fixture.head_root;
        header.state_root = H256::ZERO;
        store.insert_signed_block(root, block).unwrap();
        store.insert_state(root, post).unwrap();
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .unwrap();

        let skipped = (head_slot - 1).to_string();
        // A queue of none refuses a second leader at once; the deadline is
        // what a follower waits for the leader, so it is a real one.
        let admission = RpcAdmission {
            state_reconstructions: Gate::new("test", 1, 0, std::time::Duration::from_secs(10)),
            ..RpcAdmission::default()
        };
        let burst = (0..16).map(|_| resolve(&store, &admission, &skipped));
        let states: Vec<Arc<BeaconState>> = futures_util::future::join_all(burst)
            .await
            .into_iter()
            .map(|resolved| resolved.expect("no request was refused").state)
            .collect();
        for state in &states {
            assert!(Arc::ptr_eq(state, &states[0]), "advanced once");
        }
        let key = RpcStateKey {
            block_root: fixture.head_root,
            target_slot: Some(head_slot - 1),
        };
        assert!(
            admission
                .states
                .cached(&key)
                .is_some_and(|kept| Arc::ptr_eq(&kept, &states[0]))
        );

        // The base leaves the store's cache too, so only the kept advanced
        // state, looked up before any base, can answer without a permit.
        store.uncache_state(CacheKey::BlockState(fixture.head_root));
        let _held = admission.state_reconstructions.try_enter().unwrap();
        let again = resolve(&store, &admission, &skipped)
            .await
            .expect("kept, so no permit is needed");
        assert!(Arc::ptr_eq(&again.state, &states[0]));
        let nothing_kept = RpcAdmission {
            states: Arc::new(RpcStateCache::default()),
            ..admission.clone()
        };
        let refused = resolve(&store, &nothing_kept, &skipped).await;
        assert_eq!(
            status(refused.err().unwrap()),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// A leader cancelled while it still queues for its permit leaves no
    /// flight behind, and the request that was following it leads the build
    /// itself rather than waiting forever; following took no queue place.
    #[tokio::test]
    async fn a_cancelled_leader_neither_hangs_its_followers_nor_leaks_its_flight() {
        let cache = Arc::new(RpcStateCache::default());
        let gate = Gate::new("test", 1, 4, std::time::Duration::from_secs(10));
        let held = gate.try_enter().unwrap();
        let key = RpcStateKey {
            block_root: H256::repeat_byte(2),
            target_slot: Some(9),
        };
        let leader = {
            let (cache, gate) = (cache.clone(), gate.clone());
            tokio::spawn(async move {
                let never = || -> Result<Arc<BeaconState>, ApiError> {
                    panic!("a leader cancelled before its permit never builds")
                };
                cache.get_or_build(&gate, key, || None, never).await
            })
        };
        until(|| cache.flights() == 1 && gate.waiting() == 1).await;
        let built = state_at(9);
        let follower = {
            let (cache, gate, built) = (cache.clone(), gate.clone(), built.clone());
            tokio::spawn(async move {
                cache
                    .get_or_build(&gate, key, || None, move || Ok(built))
                    .await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(gate.waiting(), 1, "the follower takes no queue place");
        leader.abort();
        assert!(leader.await.unwrap_err().is_cancelled());
        // The follower leads now, and queues for the permit in its turn.
        until(|| gate.waiting() == 1 && cache.flights() == 1).await;
        drop(held);
        let state = tokio::time::timeout(std::time::Duration::from_secs(5), follower)
            .await
            .expect("the follower did not hang")
            .unwrap()
            .expect("it built the state itself");
        assert!(Arc::ptr_eq(&state, &built));
        assert_eq!(cache.flights(), 0, "no flight leaked");
        assert_eq!(gate.waiting(), 0);
        assert_eq!(gate.available(), 1);
    }

    /// A leader whose request goes away once its build runs still finishes
    /// it: the build owns the flight, so its follower gets the leader's own
    /// state rather than building one, and the state is kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_leader_cancelled_mid_build_still_answers_its_followers() {
        let cache = Arc::new(RpcStateCache::default());
        let gate = Gate::new("test", 1, 0, std::time::Duration::from_secs(10));
        let key = RpcStateKey {
            block_root: H256::repeat_byte(4),
            target_slot: Some(3),
        };
        let built = state_at(3);
        let (started, has_started) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let leader = {
            let (cache, gate, built) = (cache.clone(), gate.clone(), built.clone());
            tokio::spawn(async move {
                let build = move || {
                    let _ = started.send(());
                    let _ = released.recv();
                    Ok(built)
                };
                cache.get_or_build(&gate, key, || None, build).await
            })
        };
        tokio::task::spawn_blocking(move || has_started.recv())
            .await
            .unwrap()
            .expect("the leader's build started");
        let follower = {
            let (cache, gate) = (cache.clone(), gate.clone());
            tokio::spawn(async move {
                let never =
                    || -> Result<Arc<BeaconState>, ApiError> { panic!("a follower never builds") };
                cache.get_or_build(&gate, key, || None, never).await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        leader.abort();
        assert!(leader.await.unwrap_err().is_cancelled());
        assert_eq!(cache.flights(), 1, "the build still runs");
        release.send(()).unwrap();
        let state = tokio::time::timeout(std::time::Duration::from_secs(5), follower)
            .await
            .expect("the follower did not hang")
            .unwrap()
            .expect("the leader's answer");
        assert!(Arc::ptr_eq(&state, &built));
        assert!(
            cache
                .cached(&key)
                .is_some_and(|kept| Arc::ptr_eq(&kept, &built))
        );
        assert_eq!(cache.flights(), 0);
        until(|| gate.available() == 1).await;
    }

    /// A failed build is handed to its followers and kept nowhere: the next
    /// request builds again.
    #[tokio::test]
    async fn a_failed_build_is_not_kept() {
        let cache = Arc::new(RpcStateCache::default());
        let gate = Gate::new("test", 1, 4, std::time::Duration::from_secs(10));
        let key = RpcStateKey {
            block_root: H256::repeat_byte(3),
            target_slot: None,
        };
        let failed = cache
            .get_or_build(
                &gate,
                key,
                || None,
                || Err(ApiError::NotFound("state not available")),
            )
            .await;
        assert!(matches!(failed, Err(ApiError::NotFound(_))));
        assert!(cache.cached(&key).is_none());
        let built = state_at(1);
        let rebuilt = cache
            .get_or_build(&gate, key, || None, {
                let built = built.clone();
                move || Ok(built)
            })
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&rebuilt, &built));
    }

    /// The API keeps at most `RPC_STATE_CACHE_CAPACITY` states.
    #[test]
    fn the_apis_cache_is_bounded() {
        let cache = RpcStateCache::default();
        for slot in 0..(RPC_STATE_CACHE_CAPACITY as u64 + 3) {
            let key = RpcStateKey {
                block_root: H256::repeat_byte(slot as u8),
                target_slot: Some(slot),
            };
            cache.keep(key, state_at(slot));
        }
        let kept = (0..(RPC_STATE_CACHE_CAPACITY as u64 + 3))
            .filter(|slot| {
                cache
                    .cached(&RpcStateKey {
                        block_root: H256::repeat_byte(*slot as u8),
                        target_slot: Some(*slot),
                    })
                    .is_some()
            })
            .count();
        assert_eq!(kept, RPC_STATE_CACHE_CAPACITY);
    }

    #[tokio::test]
    async fn a_slot_past_the_head_or_below_the_anchor_is_a_404() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        for id in [format!("{}", fixture.head_slot + 1), "10".to_owned()] {
            let refused = resolve_in(&fixture.store, &id).await;
            assert_eq!(
                status(refused.err().unwrap()),
                axum::http::StatusCode::NOT_FOUND,
                "{id}"
            );
        }
        let at_head = resolve_in(&fixture.store, &fixture.head_slot.to_string())
            .await
            .unwrap();
        assert_eq!(at_head.block_root, fixture.head_root);
    }
}
