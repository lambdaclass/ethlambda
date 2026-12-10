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

use std::sync::Arc;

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
    beacon::{ApiError, admission::RpcAdmission},
    shared::block_id::{BlockId, IdError, genesis_root},
};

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
    let base = base_state(store, admission, location.block_root).await?;

    let state = match location.target_slot {
        None => base,
        Some(target) => advance(store, admission, location.block_root, base, target).await?,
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

    let block_slot = store
        .api_block_summary(&location.block_root)
        .map_err(storage_failed)?
        .ok_or(ApiError::NotFound("state not found"))?
        .slot;
    let finalized_slot = store.latest_finalized().map_err(storage_failed)?.slot;
    let finalized = state.slot() <= finalized_slot
        && store
            .is_beacon_block_finalized(&location.block_root, block_slot)
            .map_err(storage_failed)?;
    Ok(ResolvedState {
        execution_optimistic: crate::shared::optimistic::block_is_optimistic(
            store,
            location.block_root,
        ),
        finalized,
        state,
        known_root,
        block_root: location.block_root,
    })
}

async fn locate(
    store: &Store,
    admission: &RpcAdmission,
    id: StateId,
) -> Result<Location, ApiError> {
    match id {
        StateId::Head => {
            let (_slot, root) = store
                .beacon_head()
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
            let root = genesis_root(store)
                .map_err(not_found)?
                .ok_or(ApiError::NotFound("state not found"))?;
            Ok(Location {
                block_root: root,
                target_slot: Some(0),
                expected_root: None,
            })
        }
        StateId::Slot(slot) => slot_location(store, admission, slot).await,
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
            let mut location = slot_location(store, admission, slot).await?;
            location.expected_root = Some(state_root);
            Ok(location)
        }
    }
}

/// The state at `slot` on the canonical chain: the latest canonical block at
/// or before it, within [`max_advance_slots`], advanced to `slot`.
async fn slot_location(
    store: &Store,
    admission: &RpcAdmission,
    slot: u64,
) -> Result<Location, ApiError> {
    let (head_slot, head_root) = store
        .beacon_head()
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
    let floor = slot.saturating_sub(max_advance_slots());
    for candidate in (floor..=slot).rev() {
        let root = BlockId::Slot(candidate).resolve_beacon(store);
        match root {
            Ok(root) => {
                return Ok(Location {
                    block_root: root,
                    target_slot: Some(slot),
                    expected_root: None,
                });
            }
            Err(IdError::NotFound) => continue,
            Err(err) => return Err(not_found(err)),
        }
    }
    Err(ApiError::NotFound(
        "no retained block within reach of the slot",
    ))
}

/// The slot whose canonical state has `state_root`, from the head state's
/// `state_roots` ring (and the head state's own root), which covers the last
/// `SLOTS_PER_HISTORICAL_ROOT` slots.
async fn canonical_slot_of_state_root(
    store: &Store,
    admission: &RpcAdmission,
    state_root: H256,
) -> Result<Option<u64>, ApiError> {
    let Some((_slot, head_root)) = store.beacon_head() else {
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

/// `block_root`'s stored state: from memory when resident, otherwise rebuilt
/// under the reconstruction gate. A `404` when the block has no state on
/// record (never imported, or pruned below finality).
async fn base_state(
    store: &Store,
    admission: &RpcAdmission,
    block_root: H256,
) -> Result<Arc<BeaconState>, ApiError> {
    if let Some(state) = store.cached_state(CacheKey::BlockState(block_root)) {
        return Ok(state);
    }
    let reader = store.clone();
    admission
        .state_reconstructions
        .run_blocking(move || reader.get_state(&block_root))
        .await?
        .map_err(storage_failed)?
        .ok_or(ApiError::NotFound("state not available"))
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
    let config = store.config();
    admission
        .state_reconstructions
        .run_blocking(move || {
            advance_to_slot(&base, target, &config).map(|mut state| {
                state.apply_pending_mutations();
                Arc::new(state)
            })
        })
        .await?
        .map_err(|err| {
            tracing::warn!(%err, target, "Advancing a state for the Beacon API failed");
            ApiError::Internal("advancing the state failed")
        })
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
