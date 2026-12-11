//! The fork-choice debug routes:
//!
//! | Route | Answer |
//! |---|---|
//! | `GET /eth/v2/debug/beacon/heads` | the leaves of the fork-choice tree, one per `(root, payload_status)` |
//! | `GET /eth/v2/debug/fork_choice` | every fork-choice node, with weights, validity and PTC counts |
//! | `GET /eth/v1/debug/fork_choice` | the deprecated one-node-per-block projection of the same |
//!
//! All three read the snapshot the chain actor publishes after each head
//! computation (`ethlambda_storage::fork_choice_snapshot`), never the cached
//! weights themselves, so a request never takes the fork-choice lock for
//! longer than a pointer copy and never rebuilds anything. Before the first
//! head computation there is no snapshot, and the routes answer `503`.
//!
//! Every answer runs to every node the snapshot holds, so each takes the
//! API's large-response admission before anything is built from the snapshot
//! (the fork-choice routes' description of every node included), is encoded
//! on the blocking pool, and holds the permit until it has been sent
//! (`RpcAdmission::run_held_body_with`): a `503` while that gate is
//! full, with nothing read or allocated for the tree.
//!
//! Before gloas a block is one fork-choice node, `full`. From gloas a block is
//! a `pending` node with an `empty` child and, once its payload envelope has
//! been verified, a `full` one; a child block builds on whichever of those
//! its bid names. Weights are the raw cached subtree weights in Gwei, with no
//! proposer boost. PTC counts count committee positions, so a validator
//! holding two positions counts twice.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    Extension, Router,
    extract::State,
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_storage::{
    CacheKey, Store,
    fork_choice_snapshot::{ForkChoiceSnapshot, NodeExecutionHashes, NodeValidity, SnapshotBlock},
};
use ethlambda_types::{
    beacon::{
        containers::Checkpoint,
        fork_choice::PayloadStatus,
        primitives::{ExecutionBlockHash, Gwei},
    },
    primitives::H256,
};
use serde::Serialize;
use tokio::sync::OwnedSemaphorePermit;

use crate::beacon::{
    ApiError,
    admission::{RpcAdmission, run_blocking_carrying},
    encoded_body_response, to_json_bytes,
};
use crate::shared::content::Encoding;

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route("/eth/v2/debug/beacon/heads", get(get_heads))
        .route("/eth/v2/debug/fork_choice", get(get_fork_choice_v2))
        .route("/eth/v1/debug/fork_choice", get(get_fork_choice_v1))
        .route_layer(axum::middleware::from_fn(super::json_only))
}

fn status_name(status: PayloadStatus) -> &'static str {
    match status {
        PayloadStatus::Pending => "pending",
        PayloadStatus::Empty => "empty",
        PayloadStatus::Full => "full",
    }
}

/// `{}`: the specification's `extra_data`, which this node fills with nothing.
#[derive(Serialize)]
struct ExtraData {}

/// What a snapshot block reports beyond its weights, with anything import
/// could not record filled in.
struct Described<'a> {
    block: &'a SnapshotBlock,
    hashes: NodeExecutionHashes,
    justified: Checkpoint,
    finalized: Checkpoint,
}

impl Described<'_> {
    /// Whether the block is a gloas block: by its link, or, with none known,
    /// by whether its hashes name a bid.
    fn is_gloas(&self) -> bool {
        match self.block.link {
            Some(link) => link.is_gloas(),
            None => self.hashes.bid_parent.is_some(),
        }
    }

    /// The weight of `status`'s node: a pre-gloas block's one node weighs its
    /// whole subtree.
    fn weight(&self, status: PayloadStatus) -> Gwei {
        if self.is_gloas() {
            self.block.weights[status as usize]
        } else {
            self.block.weights[PayloadStatus::Pending as usize]
        }
    }
}

/// The published snapshot, or a `503` before the chain actor's first head
/// computation.
fn snapshot(store: &Store) -> Result<Arc<ForkChoiceSnapshot>, ApiError> {
    store
        .fork_choice_snapshot()
        .ok_or(ApiError::ServiceUnavailable(
            "fork choice has not computed a head yet",
        ))
}

fn storage_failed<E: std::fmt::Display>(err: E) -> ApiError {
    tracing::warn!(%err, "Reading a fork-choice node for the Beacon API failed");
    ApiError::Internal("store read failed")
}

/// The most fork-choice blocks whose state one request reads from storage to
/// fill in their checkpoints.
const MAX_STATE_READS_PER_REQUEST: usize = 4;

/// Every block of `snapshot` with its hashes and post-state checkpoints.
///
/// Import records both. A block imported before a restart has its hashes
/// recorded on resume but not its checkpoints, which only its post-state
/// holds: that state is read here, from memory when resident (free) and
/// otherwise rebuilt under the API's reconstruction gate without entering the
/// store's state cache (a debug read must not evict a state consensus is
/// about to need), and the answer recorded, so each such block is read once
/// for the life of the process. At
/// most [`MAX_STATE_READS_PER_REQUEST`] states are rebuilt per request: while
/// blocks remain unfilled past that, the request is a `503` to retry, and each
/// retry fills the next few, so no one request reads the whole window.
///
/// `held` is the large-response permit the answer is held under. It travels
/// with every blocking task here and comes back beside the description, so a
/// request dropped mid-read releases it only once the task, and what the
/// task allocated, is done.
async fn describe<'a>(
    store: &Store,
    admission: &RpcAdmission,
    snapshot: &'a ForkChoiceSnapshot,
    held: OwnedSemaphorePermit,
) -> Result<(Vec<Described<'a>>, OwnedSemaphorePermit), ApiError> {
    let mut held = held;
    // The hashes the snapshot does not carry are read from the blocks
    // themselves, every one in one task on the blocking pool under the job
    // gate: each is a block decode.
    let unrecorded: Vec<H256> = snapshot
        .blocks
        .iter()
        .filter(|block| block.record.is_none())
        .map(|block| block.root)
        .collect();
    let mut read_hashes = if unrecorded.is_empty() {
        HashMap::new()
    } else {
        let reader = store.clone();
        let job = admission.jobs.enter().await?;
        let (read, returned) = run_blocking_carrying("jobs", job, held, move || {
            unrecorded
                .into_iter()
                .map(|root| {
                    let hashes = reader
                        .get_signed_block(&root)
                        .map_err(storage_failed)?
                        .map(|signed| NodeExecutionHashes::of(&signed))
                        .ok_or(ApiError::Internal("a fork-choice block is not stored"))?;
                    Ok((root, hashes))
                })
                .collect::<Result<HashMap<_, _>, ApiError>>()
        })
        .await?;
        held = returned;
        read?
    };
    let mut described = Vec::with_capacity(snapshot.blocks.len());
    let mut reads_left = MAX_STATE_READS_PER_REQUEST;
    let mut unfilled = false;
    for block in &snapshot.blocks {
        let record = block.record;
        let hashes = match record {
            Some(record) => record.hashes,
            None => read_hashes
                .remove(&block.root)
                .ok_or(ApiError::Internal("a fork-choice block is not stored"))?,
        };
        let recorded = record
            .and_then(|record| record.checkpoints)
            .or_else(|| store.fork_choice_record(&block.root)?.checkpoints);
        let (justified, finalized) = match recorded {
            Some(checkpoints) => checkpoints,
            None => {
                let state = match store.cached_state(CacheKey::BlockState(block.root)) {
                    Some(state) => state,
                    None if reads_left == 0 => {
                        unfilled = true;
                        continue;
                    }
                    None => {
                        reads_left -= 1;
                        let reader = store.clone();
                        let root = block.root;
                        let reconstruction = admission.state_reconstructions.enter().await?;
                        let (read, returned) = run_blocking_carrying(
                            "state_reconstructions",
                            reconstruction,
                            held,
                            move || reader.get_state_without_caching(&root),
                        )
                        .await?;
                        held = returned;
                        read.map_err(storage_failed)?.ok_or(ApiError::Internal(
                            "a fork-choice block's state is not stored",
                        ))?
                    }
                };
                let checkpoints = (
                    state.current_justified_checkpoint(),
                    state.finalized_checkpoint(),
                );
                store.record_fork_choice_node(block.root, block.slot, hashes, Some(checkpoints));
                checkpoints
            }
        };
        described.push(Described {
            block,
            hashes,
            justified,
            finalized,
        });
    }
    if unfilled {
        return Err(ApiError::ServiceUnavailable(
            "fork choice checkpoints are still being read after a restart; retry",
        ));
    }
    Ok((described, held))
}

/// One fork-choice node of the v2 tree.
struct TreeNode<'a> {
    described: &'a Described<'a>,
    status: PayloadStatus,
}

impl TreeNode<'_> {
    fn block(&self) -> &SnapshotBlock {
        self.described.block
    }

    /// The parent node: the block's own `pending` node for a gloas `empty` or
    /// `full` node, otherwise the parent block's node the block builds on,
    /// whose status is `None` when that block is not retained.
    fn parent(&self) -> (H256, Option<PayloadStatus>) {
        let block = self.block();
        let is_gloas = self.described.is_gloas();
        if is_gloas && self.status != PayloadStatus::Pending {
            return (block.root, Some(PayloadStatus::Pending));
        }
        let parent_status = if block.parent_retained {
            // A pre-gloas block always builds on its parent's FULL node; a
            // gloas block whose link is unknown has no status to name.
            block
                .link
                .and_then(|link| link.parent_status())
                .or((!is_gloas).then_some(PayloadStatus::Full))
        } else {
            None
        };
        (block.parent_root, parent_status)
    }

    fn execution_block_hash(&self) -> ExecutionBlockHash {
        match self.status {
            PayloadStatus::Full => self.described.hashes.payload,
            PayloadStatus::Pending | PayloadStatus::Empty => self
                .described
                .hashes
                .bid_parent
                .unwrap_or(self.described.hashes.payload),
        }
    }

    fn validity(&self) -> NodeValidity {
        let block = self.block();
        match self.status {
            PayloadStatus::Full => block.payload_validity,
            PayloadStatus::Pending | PayloadStatus::Empty => block.builds_on_validity,
        }
    }
}

/// The nodes of the v2 tree, block by block in the snapshot's order (parents
/// first): one `full` node per pre-gloas block; `pending`, `empty` and, once
/// the payload is verified, `full` per gloas block.
fn tree_nodes<'a>(described: &'a [Described<'a>]) -> Vec<TreeNode<'a>> {
    let mut nodes = Vec::with_capacity(described.len() * 3);
    for entry in described {
        if !entry.is_gloas() {
            nodes.push(TreeNode {
                described: entry,
                status: PayloadStatus::Full,
            });
            continue;
        }
        nodes.push(TreeNode {
            described: entry,
            status: PayloadStatus::Pending,
        });
        nodes.push(TreeNode {
            described: entry,
            status: PayloadStatus::Empty,
        });
        if entry.block.payload_verified {
            nodes.push(TreeNode {
                described: entry,
                status: PayloadStatus::Full,
            });
        }
    }
    nodes
}

/// A JSON body for `value`, built and encoded on the blocking pool under the
/// job gate and held under the large-response gate (`held`, taken by the
/// caller before it built anything) until it has been sent.
async fn large_json<T, F>(
    admission: &RpcAdmission,
    held: OwnedSemaphorePermit,
    build: F,
) -> Result<Response, ApiError>
where
    F: FnOnce() -> Result<T, ApiError> + Send + 'static,
    T: Serialize,
{
    let (body, ()) = admission
        .run_held_body_with(held, move || Ok((to_json_bytes(&build()?)?, ())))
        .await?;
    Ok(encoded_body_response(body, Encoding::Json))
}

/// The described blocks of the snapshot, owned so they can leave for the
/// blocking pool.
struct OwnedDescription {
    snapshot: Arc<ForkChoiceSnapshot>,
    /// Per block, in the snapshot's order: hashes and checkpoints.
    extras: Vec<(NodeExecutionHashes, Checkpoint, Checkpoint)>,
}

impl OwnedDescription {
    /// Describes `snapshot`'s blocks. Called under the large-response permit
    /// the answer will be held under (`held`), never before it: the
    /// description is tree-sized. `held` travels with the blocking reads and
    /// is handed back beside the description.
    async fn load(
        store: &Store,
        admission: &RpcAdmission,
        snapshot: Arc<ForkChoiceSnapshot>,
        held: OwnedSemaphorePermit,
    ) -> Result<(Self, OwnedSemaphorePermit), ApiError> {
        let (described, held) = describe(store, admission, &snapshot, held).await?;
        let extras = described
            .into_iter()
            .map(|described| (described.hashes, described.justified, described.finalized))
            .collect();
        Ok((Self { snapshot, extras }, held))
    }

    fn described(&self) -> Vec<Described<'_>> {
        self.snapshot
            .blocks
            .iter()
            .zip(&self.extras)
            .map(|(block, &(hashes, justified, finalized))| Described {
                block,
                hashes,
                justified,
                finalized,
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Heads
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct Head {
    root: H256,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    slot: u64,
    execution_optimistic: bool,
    payload_status: &'static str,
}

#[derive(Serialize)]
struct Data<T> {
    data: T,
}

/// The leaves of the v2 tree: every `empty` or `full` node (a pre-gloas
/// block's only node is `full`) that no retained block builds on. A gloas
/// block can be two leaves at once. A child whose link to its parent's payload
/// is unknown counts against both of its parent's branches.
fn leaves(snapshot: &ForkChoiceSnapshot) -> Vec<Head> {
    let mut builds_on: HashMap<H256, (bool, bool)> = HashMap::new();
    for block in snapshot.blocks.iter().filter(|block| block.parent_retained) {
        let entry = builds_on.entry(block.parent_root).or_default();
        let parent_status = block
            .link
            .and_then(|link| link.parent_status())
            .or((!block.is_gloas()).then_some(PayloadStatus::Full));
        match parent_status {
            Some(PayloadStatus::Empty) => entry.0 = true,
            Some(PayloadStatus::Full) => entry.1 = true,
            Some(PayloadStatus::Pending) | None => *entry = (true, true),
        }
    }
    let mut heads = Vec::new();
    for block in &snapshot.blocks {
        let (empty_taken, full_taken) = builds_on.get(&block.root).copied().unwrap_or_default();
        let mut push = |status: PayloadStatus, validity: NodeValidity| {
            heads.push(Head {
                root: block.root,
                slot: block.slot,
                execution_optimistic: validity != NodeValidity::Valid,
                payload_status: status_name(status),
            })
        };
        if !block.is_gloas() {
            if !(empty_taken || full_taken) {
                push(PayloadStatus::Full, block.payload_validity);
            }
            continue;
        }
        if !empty_taken {
            push(PayloadStatus::Empty, block.builds_on_validity);
        }
        if block.payload_verified && !full_taken {
            push(PayloadStatus::Full, block.payload_validity);
        }
    }
    heads
}

/// `GET /eth/v2/debug/beacon/heads`.
async fn get_heads(
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
) -> Response {
    let admission = RpcAdmission::of(admission);
    let result = async {
        // Before the permit: a store with no head yet is a `503` that takes
        // none.
        let snapshot = snapshot(&store)?;
        let held = admission.large_responses.enter().await?;
        large_json(&admission, held, move || {
            Ok(Data {
                data: leaves(&snapshot),
            })
        })
        .await
    }
    .await;
    result.unwrap_or_else(IntoResponse::into_response)
}

// ---------------------------------------------------------------------------
// Fork choice, v2
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct NodeV2 {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    slot: u64,
    block_root: H256,
    payload_status: &'static str,
    parent_root: H256,
    parent_payload_status: Option<&'static str>,
    justified_checkpoint: Checkpoint,
    finalized_checkpoint: Checkpoint,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    weight: Gwei,
    validity: &'static str,
    execution_block_hash: ExecutionBlockHash,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    payload_attester_count: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    payload_availability_yes_count: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    payload_data_availability_yes_count: u64,
    extra_data: ExtraData,
}

#[derive(Serialize)]
struct ForkChoiceV2 {
    justified_checkpoint: Checkpoint,
    finalized_checkpoint: Checkpoint,
    fork_choice_nodes: Vec<NodeV2>,
    extra_data: ExtraData,
}

fn fork_choice_v2(description: &OwnedDescription) -> ForkChoiceV2 {
    let described = description.described();
    let nodes = tree_nodes(&described)
        .iter()
        .map(|node| {
            let block = node.block();
            let (parent_root, parent_status) = node.parent();
            NodeV2 {
                slot: block.slot,
                block_root: block.root,
                payload_status: status_name(node.status),
                parent_root,
                parent_payload_status: parent_status.map(status_name),
                justified_checkpoint: node.described.justified,
                finalized_checkpoint: node.described.finalized,
                weight: node.described.weight(node.status),
                validity: node.validity().as_str(),
                execution_block_hash: node.execution_block_hash(),
                payload_attester_count: block.ptc.attesters,
                payload_availability_yes_count: block.ptc.payload_present,
                payload_data_availability_yes_count: block.ptc.blob_data_available,
                extra_data: ExtraData {},
            }
        })
        .collect();
    ForkChoiceV2 {
        justified_checkpoint: description.snapshot.justified,
        finalized_checkpoint: description.snapshot.finalized,
        fork_choice_nodes: nodes,
        extra_data: ExtraData {},
    }
}

/// `GET /eth/v2/debug/fork_choice`.
async fn get_fork_choice_v2(
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
) -> Response {
    let admission = RpcAdmission::of(admission);
    let result = async {
        let snapshot = snapshot(&store)?;
        // Taken before the description, which is as large as the tree.
        let held = admission.large_responses.enter().await?;
        let (description, held) =
            OwnedDescription::load(&store, &admission, snapshot, held).await?;
        large_json(&admission, held, move || {
            Ok(Data {
                data: fork_choice_v2(&description),
            })
        })
        .await
    }
    .await;
    result.unwrap_or_else(IntoResponse::into_response)
}

// ---------------------------------------------------------------------------
// Fork choice, v1
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct NodeV1 {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    slot: u64,
    block_root: H256,
    parent_root: H256,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    justified_epoch: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    finalized_epoch: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    weight: Gwei,
    validity: &'static str,
    execution_block_hash: ExecutionBlockHash,
    extra_data: ExtraData,
}

#[derive(Serialize)]
struct ForkChoiceV1 {
    justified_checkpoint: Checkpoint,
    finalized_checkpoint: Checkpoint,
    fork_choice_nodes: Vec<NodeV1>,
    extra_data: ExtraData,
}

/// One node per block: a pre-gloas block's one node, a gloas block's
/// `pending` node (its whole subtree's weight, and the payload it builds on).
fn fork_choice_v1(description: &OwnedDescription) -> ForkChoiceV1 {
    let nodes = description
        .described()
        .iter()
        .map(|described| {
            let block = described.block;
            let (status, validity, hash) = if described.is_gloas() {
                (
                    PayloadStatus::Pending,
                    block.builds_on_validity,
                    described.hashes.bid_parent.unwrap_or_default(),
                )
            } else {
                (
                    PayloadStatus::Full,
                    block.payload_validity,
                    described.hashes.payload,
                )
            };
            NodeV1 {
                slot: block.slot,
                block_root: block.root,
                parent_root: block.parent_root,
                justified_epoch: described.justified.epoch,
                finalized_epoch: described.finalized.epoch,
                weight: described.weight(status),
                validity: validity.as_str(),
                execution_block_hash: hash,
                extra_data: ExtraData {},
            }
        })
        .collect();
    ForkChoiceV1 {
        justified_checkpoint: description.snapshot.justified,
        finalized_checkpoint: description.snapshot.finalized,
        fork_choice_nodes: nodes,
        extra_data: ExtraData {},
    }
}

/// `GET /eth/v1/debug/fork_choice` (deprecated): unwrapped, no `data`.
async fn get_fork_choice_v1(
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
) -> Response {
    let admission = RpcAdmission::of(admission);
    let result = async {
        let snapshot = snapshot(&store)?;
        // Taken before the description, which is as large as the tree.
        let held = admission.large_responses.enter().await?;
        let (description, held) =
            OwnedDescription::load(&store, &admission, snapshot, held).await?;
        large_json(&admission, held, move || Ok(fork_choice_v1(&description))).await
    }
    .await;
    result.unwrap_or_else(IntoResponse::into_response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::beacon_fixture;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ethlambda_storage::fork_choice_snapshot::{ForkChoiceNodeRecord, PtcCounts};
    use ethlambda_types::beacon::fork_choice::BlockPayloadLink;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    async fn get(store: &Store, uri: &str) -> (StatusCode, serde_json::Value) {
        get_with(store, RpcAdmission::default(), uri).await
    }

    /// [`get`] under `admission`, rather than the shared default other
    /// modules' tests also draw on.
    async fn get_with(
        store: &Store,
        admission: RpcAdmission,
        uri: &str,
    ) -> (StatusCode, serde_json::Value) {
        let response = routes()
            .with_state(store.clone())
            .layer(Extension(admission))
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    fn root(byte: u8) -> H256 {
        H256::repeat_byte(byte)
    }

    fn checkpoint(epoch: u64, byte: u8) -> Checkpoint {
        Checkpoint {
            epoch,
            root: root(byte),
        }
    }

    fn record(slot: u64, payload: u8, bid_parent: Option<u8>) -> Option<ForkChoiceNodeRecord> {
        Some(ForkChoiceNodeRecord {
            slot,
            hashes: NodeExecutionHashes {
                payload: root(payload),
                bid_parent: bid_parent.map(root),
            },
            checkpoints: Some((checkpoint(1, 0xaa), checkpoint(0, 0xbb))),
        })
    }

    fn gloas_link(parent_status: PayloadStatus) -> Option<BlockPayloadLink> {
        Some(BlockPayloadLink::Gloas {
            parent_status: Some(parent_status),
        })
    }

    /// ```text
    /// A (fulu, slot 10) - B (gloas, 11, payload verified) -FULL- C (gloas, 12)
    ///                                                     -EMPTY- D (gloas, 12, verified)
    /// ```
    ///
    /// B builds on A's FULL node (the boundary rule). C builds on B's FULL
    /// node and D on B's EMPTY one, so B is no leaf; C's EMPTY and D's EMPTY
    /// and FULL are.
    fn snapshot() -> ForkChoiceSnapshot {
        let a = SnapshotBlock {
            root: root(0xa),
            slot: 10,
            parent_root: root(0x9),
            parent_retained: false,
            link: Some(BlockPayloadLink::PreGloas),
            weights: [0, 0, 1_000],
            record: record(10, 0xa1, None),
            payload_verified: false,
            ptc: PtcCounts::default(),
            builds_on_validity: NodeValidity::Valid,
            payload_validity: NodeValidity::Valid,
        };
        let b = SnapshotBlock {
            root: root(0xb),
            slot: 11,
            parent_root: root(0xa),
            parent_retained: true,
            link: gloas_link(PayloadStatus::Full),
            weights: [300, 500, 900],
            record: record(11, 0xb1, Some(0xa1)),
            payload_verified: true,
            ptc: PtcCounts::of(
                &[Some(true), Some(true), None, Some(false)],
                &[Some(true), None, None, Some(true)],
            ),
            builds_on_validity: NodeValidity::Valid,
            payload_validity: NodeValidity::Optimistic,
        };
        let c = SnapshotBlock {
            root: root(0xc),
            slot: 12,
            parent_root: root(0xb),
            parent_retained: true,
            link: gloas_link(PayloadStatus::Full),
            weights: [100, 0, 100],
            record: record(12, 0xc1, Some(0xb1)),
            payload_verified: false,
            ptc: PtcCounts::default(),
            builds_on_validity: NodeValidity::Optimistic,
            payload_validity: NodeValidity::Optimistic,
        };
        let d = SnapshotBlock {
            root: root(0xd),
            slot: 12,
            parent_root: root(0xb),
            parent_retained: true,
            link: gloas_link(PayloadStatus::Empty),
            weights: [20, 40, 60],
            record: record(12, 0xd1, Some(0xa1)),
            payload_verified: true,
            ptc: PtcCounts::default(),
            builds_on_validity: NodeValidity::Valid,
            payload_validity: NodeValidity::Invalid,
        };
        ForkChoiceSnapshot {
            version: 0,
            justified: checkpoint(1, 0xa),
            finalized: checkpoint(0, 0x9),
            blocks: vec![a, b, c, d],
        }
    }

    fn store_with_snapshot() -> Store {
        let store = beacon_fixture(64).store;
        store.install_fork_choice_snapshot(snapshot());
        store
    }

    #[tokio::test]
    async fn every_route_is_a_503_before_the_first_head() {
        let store = beacon_fixture(64).store;
        for uri in [
            "/eth/v2/debug/beacon/heads",
            "/eth/v2/debug/fork_choice",
            "/eth/v1/debug/fork_choice",
        ] {
            assert_eq!(
                get(&store, uri).await.0,
                StatusCode::SERVICE_UNAVAILABLE,
                "{uri}"
            );
        }
    }

    /// Every route's answer needs memory admission: a `503` while that gate
    /// is full, a `200` once it is free, and the permit is back once the
    /// body has been read.
    #[tokio::test]
    async fn every_route_needs_memory_admission() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        let store = store_with_snapshot();
        let admission = RpcAdmission {
            large_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let uris = [
            "/eth/v2/debug/beacon/heads",
            "/eth/v2/debug/fork_choice",
            "/eth/v1/debug/fork_choice",
        ];
        let held = admission.large_responses.try_enter().unwrap();
        for uri in uris {
            let (status, _) = get_with(&store, admission.clone(), uri).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        }
        drop(held);
        for uri in uris {
            let (status, _) = get_with(&store, admission.clone(), uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
        }
        assert_eq!(admission.large_responses.available(), 1);
    }

    /// The large-response permit comes before the tree is described: while
    /// that gate is full the fork-choice routes answer `503` having read and
    /// recorded nothing (a block with no recorded checkpoints keeps none),
    /// and once it frees the same request describes the block.
    #[tokio::test]
    async fn a_refused_fork_choice_request_describes_nothing() {
        use crate::beacon::admission::{AdmissionLimits, Gate};
        let fixture = beacon_fixture(64);
        let store = fixture.store;
        let mut lone = snapshot().blocks[0].clone();
        lone.root = fixture.head_root;
        lone.record = None;
        store.install_fork_choice_snapshot(ForkChoiceSnapshot {
            version: 0,
            justified: checkpoint(0, 0),
            finalized: checkpoint(0, 0),
            blocks: vec![lone],
        });
        let admission = RpcAdmission {
            large_responses: Gate::new("test", 1, 0, std::time::Duration::ZERO),
            ..RpcAdmission::new(AdmissionLimits::default())
        };
        let uris = ["/eth/v2/debug/fork_choice", "/eth/v1/debug/fork_choice"];

        let held = admission.large_responses.try_enter().unwrap();
        for uri in uris {
            let (status, _) = get_with(&store, admission.clone(), uri).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
            assert!(
                store.fork_choice_record(&fixture.head_root).is_none(),
                "{uri}: nothing was described before admission"
            );
        }
        assert_eq!(admission.jobs.available(), AdmissionLimits::default().jobs);
        assert_eq!(
            admission.state_reconstructions.available(),
            AdmissionLimits::default().state_reconstructions
        );

        drop(held);
        for uri in uris {
            let (status, _) = get_with(&store, admission.clone(), uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
        }
        let recorded = store.fork_choice_record(&fixture.head_root).unwrap();
        assert!(recorded.checkpoints.is_some(), "described once admitted");
        assert_eq!(admission.large_responses.available(), 1);
    }

    /// A gloas block is a leaf twice when nothing builds on either branch.
    #[tokio::test]
    async fn heads_are_the_empty_and_full_leaves() {
        let (status, json) = get(&store_with_snapshot(), "/eth/v2/debug/beacon/heads").await;
        assert_eq!(status, StatusCode::OK);
        let heads: Vec<(String, &str, &str, bool)> = json["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|head| {
                (
                    head["root"].as_str().unwrap().to_owned(),
                    head["slot"].as_str().unwrap(),
                    head["payload_status"].as_str().unwrap(),
                    head["execution_optimistic"].as_bool().unwrap(),
                )
            })
            .collect();
        let hex = |byte: u8| format!("0x{:x}", root(byte));
        assert_eq!(
            heads,
            vec![
                (hex(0xc), "12", "empty", true),
                (hex(0xd), "12", "empty", false),
                (hex(0xd), "12", "full", true),
            ]
        );
    }

    #[tokio::test]
    async fn the_v2_tree_links_branches_to_their_pending_node() {
        let (status, json) = get(&store_with_snapshot(), "/eth/v2/debug/fork_choice").await;
        assert_eq!(status, StatusCode::OK);
        let data = &json["data"];
        assert_eq!(data["justified_checkpoint"]["epoch"], "1");
        assert_eq!(
            data["finalized_checkpoint"]["root"],
            format!("0x{:x}", root(0x9))
        );
        assert_eq!(data["extra_data"], serde_json::json!({}));
        let nodes = data["fork_choice_nodes"].as_array().unwrap();
        // A: one node; B: three; C: two (payload not verified); D: three.
        assert_eq!(nodes.len(), 1 + 3 + 2 + 3);
        let find = |byte: u8, status: &str| {
            nodes
                .iter()
                .find(|node| {
                    node["block_root"] == format!("0x{:x}", root(byte))
                        && node["payload_status"] == status
                })
                .unwrap_or_else(|| panic!("no {status} node for {byte:x}"))
        };
        let hex = |byte: u8| format!("0x{:x}", root(byte));

        let a = find(0xa, "full");
        assert_eq!(
            a["parent_payload_status"],
            serde_json::Value::Null,
            "not retained"
        );
        assert_eq!(
            a["weight"], "1000",
            "a pre-gloas node weighs its whole subtree"
        );
        assert_eq!(a["execution_block_hash"], hex(0xa1));
        assert_eq!(a["payload_attester_count"], "0");
        assert_eq!(a["justified_checkpoint"]["epoch"], "1");
        assert_eq!(a["extra_data"], serde_json::json!({}));

        let b_pending = find(0xb, "pending");
        assert_eq!(b_pending["parent_root"], hex(0xa));
        assert_eq!(b_pending["parent_payload_status"], "full");
        assert_eq!(b_pending["weight"], "900");
        assert_eq!(
            b_pending["execution_block_hash"],
            hex(0xa1),
            "the bid's parent hash"
        );
        assert_eq!(b_pending["validity"], "valid");
        for (status, weight, hash, validity) in [
            ("empty", "300", hex(0xa1), "valid"),
            ("full", "500", hex(0xb1), "optimistic"),
        ] {
            let node = find(0xb, status);
            assert_eq!(node["parent_root"], hex(0xb), "its own pending node");
            assert_eq!(node["parent_payload_status"], "pending");
            assert_eq!(node["weight"], weight, "raw Gwei");
            assert_eq!(node["execution_block_hash"], hash);
            assert_eq!(node["validity"], validity);
            // Positions 0 and 1 voted present, position 3 absent; positions 0
            // and 3 voted the data available. Every node of the block.
            assert_eq!(node["payload_attester_count"], "3");
            assert_eq!(node["payload_availability_yes_count"], "2");
            assert_eq!(node["payload_data_availability_yes_count"], "2");
        }

        assert_eq!(find(0xc, "pending")["parent_payload_status"], "full");
        assert_eq!(find(0xd, "pending")["parent_payload_status"], "empty");
        assert_eq!(find(0xd, "full")["validity"], "invalid");
    }

    #[tokio::test]
    async fn the_v1_projection_is_one_unwrapped_node_per_block() {
        let (status, json) = get(&store_with_snapshot(), "/eth/v1/debug/fork_choice").await;
        assert_eq!(status, StatusCode::OK);
        assert!(json.get("data").is_none(), "unwrapped");
        let nodes = json["fork_choice_nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 4);
        assert_eq!(nodes[1]["block_root"], format!("0x{:x}", root(0xb)));
        assert_eq!(nodes[1]["weight"], "900", "a gloas block's pending weight");
        assert_eq!(
            nodes[1]["execution_block_hash"],
            format!("0x{:x}", root(0xa1))
        );
        assert_eq!(nodes[1]["justified_epoch"], "1");
        assert_eq!(nodes[1]["finalized_epoch"], "0");
        assert_eq!(nodes[0]["validity"], "valid");
    }

    /// A block imported before a restart has no checkpoints recorded: they
    /// are read from its state once and recorded, and its hashes from the
    /// block when even those are missing.
    #[tokio::test]
    async fn missing_checkpoints_are_read_from_the_state_once() {
        let fixture = beacon_fixture(64);
        let store = fixture.store;
        let mut lone = snapshot().blocks[0].clone();
        lone.root = fixture.head_root;
        lone.record = None;
        store.install_fork_choice_snapshot(ForkChoiceSnapshot {
            version: 0,
            justified: checkpoint(0, 0),
            finalized: checkpoint(0, 0),
            blocks: vec![lone],
        });
        assert!(store.fork_choice_record(&fixture.head_root).is_none());
        let (status, json) = get(&store, "/eth/v2/debug/fork_choice").await;
        assert_eq!(status, StatusCode::OK);
        let node = &json["data"]["fork_choice_nodes"][0];
        assert_eq!(node["justified_checkpoint"]["epoch"], "0");
        assert_eq!(node["execution_block_hash"], format!("0x{:x}", H256::ZERO));
        let recorded = store.fork_choice_record(&fixture.head_root).unwrap();
        assert!(recorded.checkpoints.is_some(), "recorded for the next read");
    }

    /// After a restart no request reads more than a few states: past the
    /// budget it is a `503`, and the retry fills the rest from what the first
    /// one recorded.
    #[tokio::test]
    async fn state_reads_for_missing_checkpoints_are_bounded_per_request() {
        use crate::test_utils::{phase0_beacon_block, phase0_beacon_state};
        use ethlambda_types::beacon::containers::{BeaconState, SignedBeaconBlock};
        let fixture = beacon_fixture(64);
        let mut store = fixture.store;
        let template = snapshot().blocks[0].clone();
        let mut blocks = Vec::new();
        let mut parent = fixture.head_root;
        for offset in 0..(MAX_STATE_READS_PER_REQUEST as u64 + 2) {
            let slot = fixture.head_slot + 1 + offset;
            let SignedBeaconBlock::Phase0(mut block) = phase0_beacon_block(slot, parent) else {
                unreachable!("the helper builds a phase0 block")
            };
            block.message.proposer_index = offset;
            let block = SignedBeaconBlock::Phase0(block);
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block).unwrap();
            store
                .insert_state(root, BeaconState::Phase0(phase0_beacon_state(slot, parent)))
                .unwrap();
            store.uncache_state(CacheKey::BlockState(root));
            blocks.push(SnapshotBlock {
                root,
                slot,
                parent_root: parent,
                record: None,
                ..template.clone()
            });
            parent = root;
        }
        let roots: Vec<H256> = blocks.iter().map(|block| block.root).collect();
        store.install_fork_choice_snapshot(ForkChoiceSnapshot {
            version: 0,
            justified: checkpoint(0, 0),
            finalized: checkpoint(0, 0),
            blocks,
        });
        let filled = |store: &Store| {
            roots
                .iter()
                .filter(|root| {
                    store
                        .fork_choice_record(root)
                        .is_some_and(|record| record.checkpoints.is_some())
                })
                .count()
        };

        let (status, _) = get(&store, "/eth/v2/debug/fork_choice").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(filled(&store), MAX_STATE_READS_PER_REQUEST);
        let (status, json) = get(&store, "/eth/v2/debug/fork_choice").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(filled(&store), roots.len());
        assert_eq!(
            json["data"]["fork_choice_nodes"].as_array().unwrap().len(),
            roots.len()
        );
    }

    /// A backend whose reads from any thread but the test's own stall until
    /// released, once armed: the fork-choice description's block reads run on
    /// the blocking pool, so the test can cancel the request while one is
    /// stuck there, without ever blocking its own thread.
    type StorageError = Box<dyn std::error::Error + Send + Sync>;

    struct StallingBackend {
        inner: ethlambda_storage::backend::InMemoryBackend,
        test_thread: std::thread::ThreadId,
        armed: std::sync::atomic::AtomicBool,
        entered: std::sync::Mutex<std::sync::mpsc::Sender<()>>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl ethlambda_storage::StorageBackend for StallingBackend {
        fn begin_read(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageReadView + '_>, StorageError> {
            let off_the_test_thread = std::thread::current().id() != self.test_thread;
            if off_the_test_thread && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                self.entered.lock().unwrap().send(()).unwrap();
                // A dropped sender (a failed test) releases the read too.
                let _ = self.release.lock().unwrap().recv();
            }
            self.inner.begin_read()
        }

        fn begin_write(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageWriteBatch + 'static>, StorageError> {
            self.inner.begin_write()
        }
    }

    /// A client that hangs up while the description's block reads still run
    /// on the blocking pool releases neither the large-response permit the
    /// answer is held under nor the job permit those reads run under until
    /// the reads return: the tree-sized map they build still exists until
    /// then.
    #[tokio::test]
    async fn a_cancelled_fork_choice_request_holds_its_permits_until_its_reads_return() {
        use crate::beacon::admission::AdmissionLimits;
        use crate::test_utils::phase0_beacon_block;
        use ethlambda_types::beacon::config::Config;
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let backend = Arc::new(StallingBackend {
            inner: Default::default(),
            test_thread: std::thread::current().id(),
            armed: false.into(),
            entered: entered_tx.into(),
            release: release_rx.into(),
        });
        let anchor = phase0_beacon_block(64, H256::ZERO);
        let anchor_root = anchor.message_hash_tree_root();
        let mut store = Store::init_beacon(
            backend.clone(),
            1_606_824_023,
            Config::mainnet(),
            anchor_root,
            ethlambda_types::checkpoint::Checkpoint {
                root: anchor_root,
                slot: 64,
            },
            64,
        );
        store.insert_signed_block(anchor_root, anchor).unwrap();
        let mut lone = snapshot().blocks[0].clone();
        lone.root = anchor_root;
        lone.record = None;
        store.install_fork_choice_snapshot(ForkChoiceSnapshot {
            version: 0,
            justified: checkpoint(0, 0),
            finalized: checkpoint(0, 0),
            blocks: vec![lone],
        });
        let limits = AdmissionLimits::default();
        let admission = RpcAdmission::new(limits);

        for uri in ["/eth/v2/debug/fork_choice", "/eth/v1/debug/fork_choice"] {
            backend
                .armed
                .store(true, std::sync::atomic::Ordering::SeqCst);
            // Boxed, so dropping it below drops the request itself.
            let mut request = Box::pin(
                routes()
                    .with_state(store.clone())
                    .layer(Extension(admission.clone()))
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap()),
            );
            assert!(
                futures_util::poll!(request.as_mut()).is_pending(),
                "{uri}: waiting for the block reads"
            );
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("the block reads reach storage");

            drop(request);
            assert_eq!(
                admission.large_responses.available(),
                limits.large_responses - 1,
                "{uri}: the large-response permit outlives the cancelled request"
            );
            assert_eq!(
                admission.jobs.available(),
                limits.jobs - 1,
                "{uri}: the reads still run under their job permit"
            );

            release_tx.send(()).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while admission.large_responses.available() < limits.large_responses
                    || admission.jobs.available() < limits.jobs
                {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{uri}: both permits are released once the reads return ({} {})",
                    admission.large_responses.available(),
                    admission.jobs.available()
                )
            });
        }
    }

    /// A block the snapshot knows no link for (imported before a restart)
    /// still names its retained pre-gloas parent's `full` node.
    #[tokio::test]
    async fn a_pre_gloas_block_without_a_link_names_its_parents_full_node() {
        let store = beacon_fixture(64).store;
        let mut tree = snapshot();
        tree.blocks.truncate(1);
        let mut child = tree.blocks[0].clone();
        child.root = root(0xe);
        child.slot = 11;
        child.parent_root = root(0xa);
        child.parent_retained = true;
        child.link = None;
        child.record = record(11, 0xe1, None);
        tree.blocks.push(child);
        store.install_fork_choice_snapshot(tree);
        let (status, json) = get(&store, "/eth/v2/debug/fork_choice").await;
        assert_eq!(status, StatusCode::OK);
        let nodes = json["data"]["fork_choice_nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[1]["payload_status"], "full");
        assert_eq!(nodes[1]["parent_payload_status"], "full");
        let (_, heads) = get(&store, "/eth/v2/debug/beacon/heads").await;
        let heads = heads["data"].as_array().unwrap();
        assert_eq!(heads.len(), 1, "the parent is not a leaf");
        assert_eq!(heads[0]["root"], format!("0x{:x}", root(0xe)));
    }
}
