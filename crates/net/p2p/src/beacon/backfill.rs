//! Block backfill, which every beacon node runs: fetching the finalized
//! blocks and execution payload envelopes from below the checkpoint this node
//! started from, down to the start of the window peers may ask for.
//!
//! It works downwards from the oldest block held. One step at a time, one
//! request in flight:
//!
//! 1. Ask a peer for the [`BATCH_SLOTS`] slots below the oldest block.
//! 2. Check the answer off the actor ([`check_blocks`]): its last block must be
//!    the parent of the oldest one held, every other the parent of the next,
//!    and every proposer signature valid. The parent links are what tells a
//!    block the peer left out from an empty slot.
//! 3. In gloas, ask for the envelope of every block whose child builds on its
//!    payload, and check each ([`check_envelopes`]).
//! 4. Store the blocks and envelopes in one batch, and start over from the new
//!    oldest block.
//!
//! So the chain held never has a gap, whenever the node stops, and its oldest
//! block is all a restart needs to go on from.
//!
//! The data columns come right behind the blocks, in [`column_backfill`]: they
//! go first whenever there are blocks above the retention window's start whose
//! columns are missing.
//!
//! A step begins only while the node is synced and no forward lookup is
//! waiting ([`has_nothing_better_to_do`]), at most one every [`BATCH_PAUSE`],
//! and asks each peer at most once every [`PEER_PAUSE`]. No peer is penalized
//! for an answer here, only left alone for [`PEER_COOLDOWN`]. The blocks go
//! straight to the store: none reaches the chain actor, fork choice or the
//! execution client.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ethlambda_state_transition::beacon::history;
use ethlambda_storage::{OldestBlock, Store};
use ethlambda_types::beacon::containers::fulu::ColumnIndices;
use ethlambda_types::beacon::containers::gloas::SignedExecutionPayloadEnvelope;
use ethlambda_types::beacon::containers::{BeaconState, DataColumnSidecar, SignedBeaconBlock};
use ethlambda_types::beacon::primitives::BlsPubkey;
use ethlambda_types::primitives::H256;
use libp2p::PeerId;
use rand::seq::IteratorRandom as _;
use spawned_concurrency::tasks::{Context, send_after};
use tracing::{debug, info, warn};

use super::column_backfill::{self, Asked, ColumnBatch, Due, Taken};
use super::messages::{DataColumnsByRangeRequest, ExecutionPayloadEnvelopesByRangeRequest};
use crate::req_resp::Request;
use crate::req_resp::handlers::check_column_range_answer;
use crate::req_resp::messages::BlocksByRangeRequest;
use crate::{
    P2PServer, PendingRequestKind, ReqRespProtocol, metrics, p2p_protocol, wall_clock_slot,
};

/// Slots asked for at once. Half of what one request may name
/// (`MAX_REQUEST_BLOCKS_DENEB`), so that an answer (5 MB or so on mainnet)
/// does not take a peer's uplink, or this node's, for long.
const BATCH_SLOTS: u64 = 64;

/// The wait between the end of a step and the next, which is what bounds the
/// load: 64 slots every four seconds at the very most, some 1.2 MB/s of
/// mainnet's blocks. Peers to ask and lookups to wait for bring it well below
/// (a Sepolia node made 6.5 slots a second).
const BATCH_PAUSE: Duration = Duration::from_secs(3);

/// The wait before looking again when there is nobody to ask, or nothing to
/// work down from yet.
const IDLE_PAUSE: Duration = Duration::from_secs(12);

/// How long a peer is left alone after a request, whatever it answered.
/// Clients limit the blocks they serve one peer (Lighthouse to 128 per ten
/// seconds), and range sync may want the same peer.
const PEER_PAUSE: Duration = Duration::from_secs(10);

/// How long a peer is left alone after an answer that was no use.
const PEER_COOLDOWN: Duration = Duration::from_secs(300);

/// How far the head may be behind the clock with the node still counted as
/// synced: a few empty slots.
const MAX_HEAD_LAG_SLOTS: u64 = 4;

/// How often progress is logged, or the lack of it.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(60);

/// Requests in a row without an envelope wanted before that is logged. Fewer
/// are ordinary: a peer may be busy, or hold less than its `Status` said.
const FRUITLESS_LOGGED_FROM: u32 = 10;

/// Blocks that passed [`check_blocks`], in slot order, waiting for envelopes.
#[derive(Debug, Clone)]
pub(crate) struct Batch {
    /// The block they were checked against: the last one is its parent.
    above: H256,
    blocks: Vec<(H256, SignedBeaconBlock)>,
    /// The blocks whose envelope is still missing, in slot order, each as its
    /// place in `blocks` with the key its payload is signed with, if a recent
    /// state still has it ([`history::payload_signer`]).
    wanted: Vec<(usize, Option<BlsPubkey>)>,
    envelopes: Vec<SignedExecutionPayloadEnvelope>,
    /// How many of `envelopes` had no key to check their signature with.
    signer_unknown: u64,
}

impl Batch {
    /// The slots between the first missing envelope and the last.
    fn wanted_span(&self) -> Option<(u64, u64)> {
        let slot = |(at, _): &(usize, Option<BlsPubkey>)| self.blocks[*at].1.slot();
        Some((slot(self.wanted.first()?), slot(self.wanted.last()?)))
    }
}

/// What a range answer about blocks came to.
#[derive(Debug, Clone)]
pub(crate) enum Checked {
    Batch(Batch),
    /// No block in the slots asked for: perhaps they were empty.
    Empty,
    /// The oldest block held is the first after genesis.
    ReachedGenesis,
}

/// What a step's work off the actor came back with. See [`run`].
#[derive(Debug, Clone)]
pub(crate) enum StepDone {
    /// Where the chain held ends; `None` when that could not be read.
    Located(Option<OldestBlock>),
    BlocksChecked {
        peer: PeerId,
        start_slot: u64,
        checked: Result<Checked, String>,
    },
    EnvelopesChecked {
        peer: PeerId,
        batch: Batch,
        /// Whether the peer sent at least one that was missing, and nothing
        /// that does not hold.
        useful: bool,
    },
    Stored {
        blocks: u64,
        envelopes: u64,
        signer_unknown: u64,
        oldest: Option<OldestBlock>,
    },
    /// The columns missing in the next slots down; `None` when none were.
    ColumnsPlanned(Result<Option<ColumnBatch>, String>),
    ColumnsTaken {
        peer: PeerId,
        batch: ColumnBatch,
        taken: Result<Taken, String>,
    },
}

/// What the backfill is waiting for.
#[derive(Debug, Default)]
enum Stage {
    /// The next tick.
    #[default]
    Idle,
    /// The next tick, to ask for the envelopes `Batch` still wants.
    Holding(Batch),
    /// The answer to a request for blocks from `start_slot` to `end_slot`.
    AskedBlocks { start_slot: u64, end_slot: u64 },
    /// The answer to a request for envelopes.
    AskedEnvelopes(Batch),
    /// The answer to a request for columns.
    AskedColumns(Asked),
    /// Work off the actor, which ends in a [`StepDone`].
    Working,
    /// Nothing: every block and column peers may ask for is held. No tick is
    /// due until the custody set grows ([`custody_grew`]).
    Done,
}

/// The backfill's state, all of it rebuilt from the store on a restart.
#[derive(Debug, Default)]
pub(crate) struct Backfill {
    stage: Stage,
    /// The oldest block of the chain held, once it has been looked up.
    oldest: Option<OldestBlock>,
    /// The slot below which nothing has been asked since `oldest` was stored:
    /// lower than it once a range came back empty.
    empty_from: Option<u64>,
    /// Every block peers may ask for is held.
    blocks_done: bool,
    /// Until when each peer is left alone.
    resting: HashMap<PeerId, Instant>,
    /// When progress was last logged, and the oldest slot then.
    logged: Option<(Instant, u64)>,
    /// Requests for the batch in hand that ended without an envelope it wants,
    /// and when that was last logged.
    fruitless: (u32, Option<Instant>),
}

/// Run `work` on the blocking pool and send what it returns back to the actor.
/// One that panicked is reported as a chain end that could not be read, which
/// starts over from the store.
fn run(
    server: &mut P2PServer,
    ctx: &Context<P2PServer>,
    work: impl FnOnce(&Store) -> StepDone + Send + 'static,
) {
    server.backfill.stage = Stage::Working;
    let store = server.store.clone();
    let back = ctx.clone();
    tokio::spawn(async move {
        let done = tokio::task::spawn_blocking(move || work(&store))
            .await
            .inspect_err(|err| warn!(%err, "A block backfill step panicked"))
            .unwrap_or(StepDone::Located(None));
        let _ = back
            .send(p2p_protocol::BackfillStepDone { done })
            .inspect_err(|err| warn!(%err, "Failed to report a block backfill step"));
    });
}

fn tick_after(ctx: &Context<P2PServer>, wait: Duration) {
    send_after(wait, ctx.clone(), p2p_protocol::BackfillBlocks);
}

/// Whether the node is synced and waiting for nothing: range sync, and block,
/// envelope and column lookups all come before history.
fn has_nothing_better_to_do(server: &P2PServer) -> bool {
    server.range_sync_state.is_none()
        && server.pending_root_requests.is_empty()
        && server.pending_envelope_requests.is_empty()
        && server.pending_column_requests.is_empty()
        && server.head_slot() + MAX_HEAD_LAG_SLOTS >= wall_clock_slot(&server.store)
}

/// A peer to ask about slots from `start_slot` on: one whose `Status` says it
/// serves them, not resting. Peers are not asked on a guess: most keep only
/// the recent slots, and one that has not said would mostly refuse.
fn choose_peer(server: &mut P2PServer, start_slot: u64) -> Option<PeerId> {
    let now = Instant::now();
    server.backfill.resting.retain(|_, until| *until > now);
    let peer = (server.connected_peers.keys())
        .filter(|peer| !server.backfill.resting.contains_key(peer))
        .filter(|peer| server.custody_ledger.says_it_serves(peer, start_slot))
        .choose(&mut rand::thread_rng())
        .copied()?;
    server.backfill.resting.insert(peer, now + PEER_PAUSE);
    Some(peer)
}

/// Take the next step, when one is due. Every way a step ends schedules the
/// next tick, so there is one at a time, and none after the window is whole.
pub(crate) async fn tick(server: &mut P2PServer, ctx: &Context<P2PServer>) {
    if !has_nothing_better_to_do(server) {
        // Mostly the lookups around a new block, over in a second or two.
        tick_after(ctx, BATCH_PAUSE);
        return;
    }
    match std::mem::take(&mut server.backfill.stage) {
        Stage::Idle => match server.backfill.oldest {
            None => locate(server, ctx),
            Some(oldest) => {
                match column_backfill::due(server, oldest.slot, server.backfill.blocks_done) {
                    Due::Now { from_slot, below } => {
                        ask_for_columns(server, ctx, from_slot, below).await;
                    }
                    Due::Later | Due::Never if !server.backfill.blocks_done => {
                        ask_for_blocks(server, ctx, oldest).await;
                    }
                    Due::Later => tick_after(ctx, IDLE_PAUSE),
                    // Both are whole: no further tick.
                    Due::Never => server.backfill.stage = Stage::Done,
                }
            }
        },
        Stage::Holding(batch) => ask_for_envelopes(server, ctx, batch).await,
        // A step is running, and schedules the next tick itself.
        stage @ (Stage::AskedBlocks { .. }
        | Stage::AskedEnvelopes(_)
        | Stage::AskedColumns(_)
        | Stage::Working
        | Stage::Done) => {
            server.backfill.stage = stage;
        }
    }
}

/// The node custodies more columns than it did: fetch their older ones too,
/// starting again if everything was held.
pub(crate) fn custody_grew(server: &mut P2PServer, ctx: &Context<P2PServer>) {
    column_backfill::custody_grew(server);
    if matches!(server.backfill.stage, Stage::Done) {
        server.backfill.stage = Stage::Idle;
        tick_after(ctx, Duration::ZERO);
    }
}

/// Look up where the chain held ends. Once per start, and again when a step
/// finds the store changed under it.
fn locate(server: &mut P2PServer, ctx: &Context<P2PServer>) {
    run(server, ctx, |store| {
        let oldest = store
            .latest_finalized()
            .and_then(|finalized| store.oldest_linked_block(finalized.root))
            .inspect_err(|err| warn!(%err, "Failed to look up the oldest block held"))
            .unwrap_or_default();
        StepDone::Located(oldest)
    });
}

/// The first slot worth having: the window's start, or where pruning got to
/// under a config with a shorter window.
fn target_slot(store: &Store) -> u64 {
    let cutoff = store.config().block_history_cutoff(wall_clock_slot(store));
    store
        .block_history_pruned_below()
        .map_or(cutoff, |pruned| pruned.max(cutoff))
}

async fn ask_for_blocks(server: &mut P2PServer, ctx: &Context<P2PServer>, oldest: OldestBlock) {
    let target = target_slot(&server.store);
    if oldest.slot <= target {
        finish(server, ctx, oldest.slot);
        return;
    }
    let below = server.backfill.empty_from.unwrap_or(oldest.slot);
    let start_slot = below.saturating_sub(BATCH_SLOTS).max(target);
    if start_slot >= below {
        // Every slot down to the target came back empty, and the parent of the
        // oldest block is still to be found. Either it is below the target,
        // which will have moved past the oldest block's slot within an epoch
        // or so, or a peer left it out: ask again.
        server.backfill.empty_from = None;
        tick_after(ctx, IDLE_PAUSE);
        return;
    }
    let Some(peer) = choose_peer(server, start_slot) else {
        debug!(start_slot, "No peer to ask for block history");
        tick_after(ctx, IDLE_PAUSE);
        return;
    };
    let count = below - start_slot;
    let request = Request::BlocksByRange(BlocksByRangeRequest::new(start_slot, count));
    let protocol = ReqRespProtocol::BeaconBlocksByRange;
    let stage = Stage::AskedBlocks {
        start_slot,
        end_slot: below - 1,
    };
    ask(server, ctx, peer, request, protocol, stage).await;
}

/// Take the column backfill's next step: find out what is missing in the slots
/// `from_slot..below`, or ask for more of the batch in hand.
async fn ask_for_columns(
    server: &mut P2PServer,
    ctx: &Context<P2PServer>,
    from_slot: u64,
    below: u64,
) {
    let Some((custody, joined_at)) = column_custody(server) else {
        return;
    };
    let batch = server.column_backfill.batch.as_ref();
    if !batch.is_some_and(|batch| batch.is_for(&custody, joined_at)) {
        run(server, ctx, move |store| {
            let planned = column_backfill::plan(store, &custody, joined_at, from_slot, below);
            StepDone::ColumnsPlanned(planned)
        });
        return;
    }
    let resting = |server: &P2PServer, peer: &PeerId| {
        (server.backfill.resting.get(peer)).is_some_and(|until| *until > Instant::now())
    };
    let Some((peer, asked)) = column_backfill::next_request(server, resting) else {
        debug!(below, "No peer to ask for column history");
        column_backfill::note_nobody_to_ask(server);
        tick_after(ctx, BATCH_PAUSE);
        return;
    };
    let Ok(columns) = ColumnIndices::try_from(asked.columns.clone()) else {
        // Distinct columns of the matrix always fit.
        warn!("A column request does not fit its list");
        return;
    };
    let until = Instant::now() + PEER_PAUSE;
    server.backfill.resting.insert(peer, until);
    let request = Request::DataColumnsByRange(DataColumnsByRangeRequest {
        start_slot: asked.start_slot,
        count: asked.end_slot - asked.start_slot + 1,
        columns,
    });
    let protocol = ReqRespProtocol::DataColumnSidecarsByRange;
    let stage = Stage::AskedColumns(asked);
    ask(server, ctx, peer, request, protocol, stage).await;
}

/// The columns custodied, and the slot a backfill of them joins at.
fn column_custody(server: &P2PServer) -> Option<(Vec<u64>, u64)> {
    let wire = server.wire.beacon()?;
    let joined_at = super::handler::column_floor_without_backfill(&server.store, wire);
    Some((wire.custody_columns.clone(), joined_at))
}

pub(crate) fn on_columns(
    server: &mut P2PServer,
    peer: PeerId,
    sidecars: Vec<DataColumnSidecar>,
    ctx: &Context<P2PServer>,
) {
    let asked = match std::mem::take(&mut server.backfill.stage) {
        Stage::AskedColumns(asked) => asked,
        stage => {
            server.backfill.stage = stage;
            on_failure(server, peer, ctx);
            return;
        }
    };
    let allowed =
        check_column_range_answer(&sidecars, asked.start_slot, asked.end_slot, &asked.columns);
    let (Some(mut batch), Ok(())) = (server.column_backfill.batch.take(), &allowed) else {
        debug!(%peer, ?allowed, "Refusing an answer about column history");
        // Planned again from the store, which has what was taken so far.
        server.backfill.stage = Stage::AskedColumns(asked);
        on_failure(server, peer, ctx);
        return;
    };
    run(server, ctx, move |store| {
        let taken = column_backfill::take(store, &mut batch, sidecars);
        StepDone::ColumnsTaken { peer, batch, taken }
    });
}

async fn ask_for_envelopes(server: &mut P2PServer, ctx: &Context<P2PServer>, batch: Batch) {
    let Some((start_slot, end_slot)) = batch.wanted_span() else {
        store_batch(server, ctx, batch);
        return;
    };
    let Some(peer) = choose_peer(server, start_slot) else {
        debug!(start_slot, "No peer to ask for envelope history");
        server.backfill.stage = Stage::Holding(batch);
        tick_after(ctx, IDLE_PAUSE);
        return;
    };
    let count = end_slot - start_slot + 1;
    let request = ExecutionPayloadEnvelopesByRangeRequest { start_slot, count };
    let request = Request::ExecutionPayloadEnvelopesByRange(request);
    let protocol = ReqRespProtocol::ExecutionPayloadEnvelopesByRange;
    let stage = Stage::AskedEnvelopes(batch);
    ask(server, ctx, peer, request, protocol, stage).await;
}

/// Send a request, which `stage` then waits for.
async fn ask(
    server: &mut P2PServer,
    ctx: &Context<P2PServer>,
    peer: PeerId,
    request: Request,
    protocol: ReqRespProtocol,
    stage: Stage,
) {
    server.backfill.stage = stage;
    let sent = server.swarm_handle.send_request(peer, request, protocol);
    match sent.await {
        Some(id) => {
            debug!(%peer, "Asked for block or envelope history");
            server
                .outbound_requests
                .insert(id, PendingRequestKind::Backfill);
        }
        None => on_failure(server, peer, ctx),
    }
}

/// A backfill request ended without a usable answer: a refusal, a timeout, a
/// lost connection. What it was for is asked of another peer.
pub(crate) fn on_failure(server: &mut P2PServer, peer: PeerId, ctx: &Context<P2PServer>) {
    rest(server, peer);
    server.backfill.stage = match std::mem::take(&mut server.backfill.stage) {
        Stage::AskedEnvelopes(batch) => {
            note_fruitless(server, &batch);
            Stage::Holding(batch)
        }
        Stage::AskedBlocks { .. } => Stage::Idle,
        Stage::AskedColumns(_) => {
            column_backfill::note_result(server, false);
            Stage::Idle
        }
        stage @ (Stage::Idle | Stage::Holding(_) | Stage::Working | Stage::Done) => {
            server.backfill.stage = stage;
            return;
        }
    };
    tick_after(ctx, BATCH_PAUSE);
}

/// Count a request that brought no envelope `batch` wants, and say so once a
/// minute: the backfill goes no further until some peer has it.
fn note_fruitless(server: &mut P2PServer, batch: &Batch) {
    let (requests, logged_at) = &mut server.backfill.fruitless;
    *requests += 1;
    let now = Instant::now();
    if *requests < FRUITLESS_LOGGED_FROM
        || logged_at.is_some_and(|at| now.duration_since(at) < PROGRESS_INTERVAL)
    {
        return;
    }
    *logged_at = Some(now);
    if let Some((_, slot)) = batch.wanted_span() {
        warn!(
            slot,
            missing = batch.wanted.len(),
            requests = *requests,
            "No peer asked has the envelopes the block backfill needs to go on"
        );
    }
}

fn rest(server: &mut P2PServer, peer: PeerId) {
    let until = Instant::now() + PEER_COOLDOWN;
    server.backfill.resting.insert(peer, until);
}

pub(crate) fn on_blocks(
    server: &mut P2PServer,
    peer: PeerId,
    blocks: Vec<SignedBeaconBlock>,
    ctx: &Context<P2PServer>,
) {
    let (
        Stage::AskedBlocks {
            start_slot,
            end_slot,
        },
        Some(oldest),
    ) = (&server.backfill.stage, server.backfill.oldest)
    else {
        on_failure(server, peer, ctx);
        return;
    };
    let (start_slot, end_slot) = (*start_slot, *end_slot);
    run(server, ctx, move |store| StepDone::BlocksChecked {
        peer,
        start_slot,
        checked: check_blocks(store, blocks, start_slot, end_slot, oldest),
    });
}

pub(crate) fn on_envelopes(
    server: &mut P2PServer,
    peer: PeerId,
    envelopes: Vec<SignedExecutionPayloadEnvelope>,
    ctx: &Context<P2PServer>,
) {
    match std::mem::take(&mut server.backfill.stage) {
        Stage::AskedEnvelopes(mut batch) => run(server, ctx, move |store| {
            let useful = check_envelopes(store, &mut batch, envelopes);
            StepDone::EnvelopesChecked {
                peer,
                batch,
                useful,
            }
        }),
        stage => {
            server.backfill.stage = stage;
            on_failure(server, peer, ctx);
        }
    }
}

pub(crate) fn on_step_done(server: &mut P2PServer, done: StepDone, ctx: &Context<P2PServer>) {
    server.backfill.stage = Stage::Idle;
    match done {
        StepDone::Located(oldest) => {
            server.backfill.empty_from = None;
            server.backfill.oldest = oldest;
            let Some(oldest) = oldest else {
                tick_after(ctx, IDLE_PAUSE);
                return;
            };
            metrics::set_backfill_oldest_slot(oldest.slot);
            let to_slot = target_slot(&server.store);
            info!(from_slot = oldest.slot, to_slot, "Backfilling blocks");
            tick_after(ctx, Duration::ZERO);
        }
        StepDone::BlocksChecked {
            peer,
            start_slot,
            checked,
        } => match checked {
            Ok(Checked::Batch(batch)) => {
                server.backfill.stage = Stage::Holding(batch);
                tick_after(ctx, Duration::ZERO);
            }
            Ok(Checked::Empty) => {
                debug!(%peer, start_slot, "No block in a range of history");
                server.backfill.empty_from = Some(start_slot);
                tick_after(ctx, BATCH_PAUSE);
            }
            Ok(Checked::ReachedGenesis) => {
                let oldest_slot = server.backfill.oldest.map_or(0, |oldest| oldest.slot);
                finish(server, ctx, oldest_slot);
            }
            Err(reason) => {
                // The peer left a block out, is on another chain, or one asked
                // before it called slots empty that were not. Nothing tells
                // which, so start again from the oldest block, with another.
                debug!(%peer, start_slot, %reason, "Refusing an answer about block history");
                rest(server, peer);
                server.backfill.empty_from = None;
                tick_after(ctx, BATCH_PAUSE);
            }
        },
        StepDone::EnvelopesChecked {
            peer,
            batch,
            useful,
        } => {
            if useful {
                server.backfill.fruitless = Default::default();
            } else {
                debug!(%peer, missing = batch.wanted.len(), "No use in an answer about envelope history");
                rest(server, peer);
                note_fruitless(server, &batch);
            }
            let wait = if batch.wanted.is_empty() {
                Duration::ZERO
            } else {
                BATCH_PAUSE
            };
            server.backfill.stage = Stage::Holding(batch);
            tick_after(ctx, wait);
        }
        StepDone::ColumnsPlanned(planned) => match planned {
            Ok(batch) => {
                // Nothing missing: straight on to the next slots.
                server.column_backfill.batch = batch;
                tick_after(ctx, Duration::ZERO);
            }
            Err(err) => {
                warn!(%err, "Cannot tell which columns are missing");
                tick_after(ctx, IDLE_PAUSE);
            }
        },
        StepDone::ColumnsTaken { peer, batch, taken } => {
            match taken {
                Ok(taken) => {
                    let whole = batch.is_whole();
                    metrics::inc_backfilled("column", taken.fetched);
                    metrics::inc_backfilled("column_rebuilt", taken.rebuilt);
                    server.column_backfill.batch = Some(batch);
                    column_backfill::note_result(server, taken.fetched > 0);
                    if taken.fetched == 0 {
                        rest(server, peer);
                    }
                    if whole {
                        column_backfill::batch_done(server);
                    }
                }
                Err(reason) => {
                    debug!(%peer, %reason, "Refusing an answer about column history");
                    column_backfill::note_result(server, false);
                    rest(server, peer);
                }
            }
            tick_after(ctx, BATCH_PAUSE);
        }
        StepDone::Stored {
            blocks,
            envelopes,
            signer_unknown,
            oldest,
        } => {
            metrics::inc_backfilled("block", blocks);
            metrics::inc_backfilled("envelope", envelopes);
            metrics::inc_backfilled("envelope_signer_unknown", signer_unknown);
            // `None` starts over from what the store holds.
            server.backfill.oldest = oldest;
            server.backfill.empty_from = None;
            if let Some(oldest) = oldest {
                metrics::set_backfill_oldest_slot(oldest.slot);
                log_progress(server, oldest.slot);
            }
            tick_after(ctx, BATCH_PAUSE);
        }
    }
}

fn log_progress(server: &mut P2PServer, oldest_slot: u64) {
    let now = Instant::now();
    let Some((logged_at, logged_slot)) = server.backfill.logged else {
        server.backfill.logged = Some((now, oldest_slot));
        return;
    };
    let elapsed = now.duration_since(logged_at);
    if elapsed < PROGRESS_INTERVAL {
        return;
    }
    server.backfill.logged = Some((now, oldest_slot));
    let slots_left = oldest_slot.saturating_sub(target_slot(&server.store));
    let slots_per_second = logged_slot.saturating_sub(oldest_slot) / elapsed.as_secs().max(1);
    info!(
        oldest_slot,
        slots_left, slots_per_second, "Backfilling blocks"
    );
}

fn finish(server: &mut P2PServer, ctx: &Context<P2PServer>, oldest_slot: u64) {
    server.backfill.blocks_done = true;
    // Columns may still be missing.
    tick_after(ctx, BATCH_PAUSE);
    metrics::set_backfill_oldest_slot(oldest_slot);
    info!(
        oldest_slot,
        "Block backfill complete: every block peers may ask for is held"
    );
}

/// Store `batch`, then look up the new oldest block: usually the first of the
/// batch, or further down when that one meets blocks held from before a gap.
fn store_batch(server: &mut P2PServer, ctx: &Context<P2PServer>, batch: Batch) {
    run(server, ctx, move |store| {
        let first = batch.blocks.first().map(|(root, _)| *root);
        let stored = store
            .insert_block_history(batch.above, &batch.blocks, &batch.envelopes)
            .inspect_err(|err| warn!(%err, "Failed to store block history"))
            .unwrap_or(false);
        let oldest = first.filter(|_| stored).and_then(|first| {
            store
                .oldest_linked_block(first)
                .inspect_err(|err| warn!(%err, "Failed to look up the oldest block held"))
                .unwrap_or_default()
        });
        let count = |n: usize| if stored { n as u64 } else { 0 };
        StepDone::Stored {
            blocks: count(batch.blocks.len()),
            envelopes: count(batch.envelopes.len()),
            signer_unknown: if stored { batch.signer_unknown } else { 0 },
            oldest,
        }
    });
}

/// A state later than any block being backfilled, for its registries: the
/// head's, which is cached.
fn recent_state(store: &Store) -> Result<Arc<BeaconState>, String> {
    let head = store.head().map_err(|err| err.to_string())?;
    store
        .get_state(&head)
        .map_err(|err| err.to_string())?
        .ok_or_else(|| "the head has no state".to_string())
}

/// Check that `blocks`, asked for between `start_slot` and `end_slot`, are the
/// chain below `oldest` with nothing left out: in slot order, each the parent
/// of the next and the last one `oldest`'s, and signed by their proposers.
///
/// Slots left empty at the front of the range cannot be told from blocks left
/// out there, and need not be: the next range is checked against the first of
/// these blocks.
fn check_blocks(
    store: &Store,
    blocks: Vec<SignedBeaconBlock>,
    start_slot: u64,
    end_slot: u64,
    oldest: OldestBlock,
) -> Result<Checked, String> {
    if blocks.is_empty() {
        return Ok(Checked::Empty);
    }
    if let Some(slot) = (blocks.iter().map(SignedBeaconBlock::slot))
        .find(|slot| !(start_slot..=end_slot).contains(slot))
    {
        return Err(format!("slot {slot} was not asked for"));
    }
    if !blocks.is_sorted_by(|a, b| a.slot() < b.slot()) {
        return Err("the blocks are not in slot order".to_string());
    }
    // From the newest down, so that a block that does not belong stops the
    // hashing at itself.
    let mut linked = Vec::with_capacity(blocks.len());
    let mut child_parent = oldest.parent_root;
    for block in blocks.into_iter().rev() {
        let root = block.message_hash_tree_root();
        if root != child_parent {
            return Err(format!(
                "the block at slot {} is not the parent of the one above it",
                block.slot()
            ));
        }
        child_parent = block.parent_root();
        linked.push((root, block));
    }
    linked.reverse();
    // Genesis is no signed block: it ends the chain, and is not stored.
    if linked[0].1.slot() == 0 {
        linked.remove(0);
        if linked.is_empty() {
            return Ok(Checked::ReachedGenesis);
        }
    }

    let state = recent_state(store)?;
    if !history::proposer_signatures_hold(&store.config(), &state, &linked) {
        return Err("a proposer signature does not verify".to_string());
    }

    let above = store
        .get_admitted_block(&oldest.root)
        .map_err(|err| err.to_string())?
        .ok_or("the oldest block is no longer held")?;
    let mut wanted = Vec::new();
    for (at, (_, block)) in linked.iter().enumerate() {
        let SignedBeaconBlock::Gloas(block) = block else {
            continue;
        };
        let child = linked.get(at + 1).map_or(&above, |(_, child)| child);
        if !history::builds_on_payload(child, &block.message) {
            continue;
        }
        wanted.push((at, history::payload_signer(&state, &block.message)));
    }
    Ok(Checked::Batch(Batch {
        above: oldest.root,
        blocks: linked,
        wanted,
        envelopes: Vec::new(),
        signer_unknown: 0,
    }))
}

/// Move the envelopes `batch` wants out of an answer into it, each once it
/// passed [`history::envelope_holds`]. An envelope it does not want is passed
/// over. Returns whether the answer was of use: at least one envelope wanted,
/// and none that failed.
///
/// An answer that stops short is an honest one (servers cut them by size): the
/// rest is asked for next.
fn check_envelopes(
    store: &Store,
    batch: &mut Batch,
    envelopes: Vec<SignedExecutionPayloadEnvelope>,
) -> bool {
    let state = match recent_state(store) {
        Ok(state) => state,
        Err(err) => {
            warn!(%err, "Cannot check envelope history");
            return false;
        }
    };
    let config = store.config();
    let mut taken = false;
    for envelope in envelopes {
        let root = envelope.message.beacon_block_root;
        let Some(place) = (batch.wanted.iter()).position(|(at, _)| batch.blocks[*at].0 == root)
        else {
            continue;
        };
        let (at, signer) = &batch.wanted[place];
        let SignedBeaconBlock::Gloas(block) = &batch.blocks[*at].1 else {
            continue;
        };
        if !history::envelope_holds(&config, &state, &block.message, signer.as_ref(), &envelope) {
            return false;
        }
        batch.signer_unknown += u64::from(signer.is_none());
        batch.wanted.remove(place);
        batch.envelopes.push(envelope);
        taken = true;
    }
    taken
}

#[cfg(test)]
mod tests {
    use ethlambda_state_transition::beacon::execution_block_hash::compute_execution_block_hash;
    use ethlambda_state_transition::beacon::helpers::accessors::get_domain_from_schedule;
    use ethlambda_state_transition::beacon::helpers::test_state::{
        sign_for, with_signing_validators_at,
    };
    use ethlambda_storage::BeaconAnchor;
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::constants::{
        BUILDER_INDEX_SELF_BUILD, DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER,
    };
    use ethlambda_types::beacon::containers::{Checkpoint, gloas};
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::signing::compute_signing_root;
    use ethlambda_types::primitives::HashTreeRoot as _;

    use super::*;
    use crate::test_support::envelope;

    /// With every column held no tick is due, so a custody set that grows then
    /// has to start one. A backfill still under way has its own tick coming,
    /// and what it was doing is left alone.
    #[tokio::test]
    async fn a_grown_custody_set_restarts_a_finished_backfill() {
        let elsewhere = crate::req_resp::handlers::tests::elsewhere().await;
        let ctx = elsewhere.context();
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;

        server.backfill.stage = Stage::Done;
        custody_grew(&mut server, &ctx);
        assert!(matches!(server.backfill.stage, Stage::Idle));

        server.backfill.stage = Stage::Working;
        custody_grew(&mut server, &ctx);
        assert!(matches!(server.backfill.stage, Stage::Working));
    }

    const PROPOSER: u64 = 1;
    /// The checkpoint's slot. Slot 4 is empty, and slot 3's payload was never
    /// revealed: the block after it builds on slot 2's.
    const ANCHOR: u64 = 8;

    /// A signed gloas chain over genesis up to [`ANCHOR`], its envelopes, and a
    /// store started from its last block alone.
    fn anchored() -> (
        Store,
        Vec<SignedBeaconBlock>,
        Vec<SignedExecutionPayloadEnvelope>,
        OldestBlock,
    ) {
        let config = ForkName::ALL
            .into_iter()
            .filter(|fork| *fork <= ForkName::Gloas)
            .fold(Config::mainnet(), |config, fork| {
                config.with_fork_epoch(fork, 0)
            });
        let mut state = with_signing_validators_at(ForkName::Gloas, 4);
        let sign = |state: &BeaconState, domain, root| {
            let domain = get_domain_from_schedule(&config, state, domain, 0);
            sign_for(PROPOSER as usize, compute_signing_root(root, domain))
        };
        let mut blocks = Vec::new();
        let mut envelopes = Vec::new();
        let mut parent_root = H256::ZERO;
        let mut parent_hash = Default::default();
        for slot in (0..=ANCHOR).filter(|&slot| slot != 4) {
            let mut payload = envelope(0, 0).message.payload;
            payload.slot_number = slot;
            payload.parent_hash = parent_hash;
            let requests = gloas::ExecutionRequests::default();
            payload.block_hash = compute_execution_block_hash(&payload, parent_root, &requests);
            let mut body = gloas::BeaconBlockBody::default();
            let bid = &mut body.signed_execution_payload_bid.message;
            bid.parent_block_hash = parent_hash;
            bid.block_hash = payload.block_hash;
            bid.builder_index = BUILDER_INDEX_SELF_BUILD;
            bid.execution_requests_root = requests.hash_tree_root();
            let message = gloas::BeaconBlock {
                slot,
                proposer_index: PROPOSER,
                parent_root,
                state_root: H256::ZERO,
                body,
            };
            let root = message.hash_tree_root();
            let signature = match slot {
                0 => Default::default(),
                _ => sign(&state, DOMAIN_BEACON_PROPOSER, root),
            };
            blocks.push(SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
                message,
                signature,
            }));
            if slot != 3 {
                parent_hash = payload.block_hash;
                let message = gloas::ExecutionPayloadEnvelope {
                    payload,
                    execution_requests: requests,
                    builder_index: BUILDER_INDEX_SELF_BUILD,
                    beacon_block_root: root,
                    parent_beacon_block_root: parent_root,
                };
                let signature = sign(&state, DOMAIN_BEACON_BUILDER, message.hash_tree_root());
                envelopes.push(SignedExecutionPayloadEnvelope { message, signature });
            }
            parent_root = root;
        }
        *state.slot_mut() = ANCHOR;
        let checkpoint = Checkpoint {
            root: parent_root,
            epoch: 0,
        };
        let anchor = BeaconAnchor {
            root: parent_root,
            block: blocks.last().unwrap().clone(),
            state,
            checkpoint,
            time_ms: 0,
            gloas_timeliness: None,
        };
        let store =
            Store::init_beacon_anchor(Arc::new(InMemoryBackend::new()), config, anchor).unwrap();
        let oldest = store.oldest_linked_block(parent_root).unwrap().unwrap();
        assert_eq!(oldest.slot, ANCHOR);
        (store, blocks, envelopes, oldest)
    }

    fn at(blocks: &[SignedBeaconBlock], slots: std::ops::Range<u64>) -> Vec<SignedBeaconBlock> {
        let wanted = blocks.iter().filter(|block| slots.contains(&block.slot()));
        wanted.cloned().collect()
    }

    fn batch(checked: Result<Checked, String>) -> Batch {
        match checked {
            Ok(Checked::Batch(batch)) => batch,
            other => panic!("expected a batch, got {other:?}"),
        }
    }

    /// The whole way down to genesis in two batches: every block stored and
    /// served, with the envelopes of the payloads on the chain and no other,
    /// and nothing of it in fork choice.
    #[test]
    fn a_backfill_fills_the_chain_down_to_genesis() {
        let (store, blocks, envelopes, mut oldest) = anchored();
        for (start, end, wants) in [(5, 7, vec![5, 6, 7]), (0, 4, vec![1, 2])] {
            let answer = at(&blocks, start..end + 1);
            let mut batch = batch(check_blocks(&store, answer, start, end, oldest));
            let slots: Vec<u64> = (batch.wanted.iter())
                .map(|(at, _)| batch.blocks[*at].1.slot())
                .collect();
            assert_eq!(slots, wants, "slot 3's payload is not on the chain");
            // Two answers, the first cut short; what is not wanted is passed over.
            let one = envelopes
                .iter()
                .position(|envelope| envelope.message.payload.slot_number == wants[0]);
            let one = envelopes[one.unwrap()].clone();
            assert!(check_envelopes(&store, &mut batch, vec![one]));
            assert_eq!(batch.wanted.len(), wants.len() - 1);
            assert!(check_envelopes(&store, &mut batch, envelopes.clone()));
            assert!(batch.wanted.is_empty());
            let first = batch.blocks[0].0;
            let stored = store.insert_block_history(batch.above, &batch.blocks, &batch.envelopes);
            assert!(stored.unwrap());
            oldest = store.oldest_linked_block(first).unwrap().unwrap();
        }
        assert_eq!(oldest.slot, 1);
        assert_eq!(store.earliest_servable_block_slot().unwrap(), 1);
        assert!(matches!(
            check_blocks(&store, at(&blocks, 0..1), 0, 0, oldest),
            Ok(Checked::ReachedGenesis)
        ));

        for block in &blocks[1..] {
            let root = block.message_hash_tree_root();
            assert!(store.has_admitted_block(&root).unwrap());
            assert_eq!(
                store.canonical_root_at_slot(block.slot()).unwrap(),
                Some(root)
            );
        }
        assert_eq!(store.block_index().len(), 1, "fork choice has the anchor");
        let held = store.canonical_execution_payload_envelopes(0, ANCHOR);
        let held: Vec<u64> = held.unwrap().map(|row| row.unwrap().slot).collect();
        assert_eq!(held, [1, 2, 5, 6, 7]);
    }

    /// A block left out shows in the parent links, wherever it is, and so does
    /// a block of another chain; an answer with nothing says nothing.
    #[test]
    fn a_block_left_out_is_not_taken_for_an_empty_slot() {
        let (store, blocks, _, oldest) = anchored();
        let check = |answer, start| check_blocks(&store, answer, start, ANCHOR - 1, oldest);

        assert!(matches!(check(Vec::new(), 1), Ok(Checked::Empty)));
        // The newest one, then one in the middle.
        assert!(check(at(&blocks, 1..7), 1).is_err());
        let mut holed = at(&blocks, 1..8);
        holed.remove(2);
        assert!(check(holed, 1).is_err());
        // Missing at the front, which the next range finds.
        assert!(check(at(&blocks, 5..8), 1).is_ok());
        // Out of the range asked for, and out of order.
        assert!(check(at(&blocks, 1..8), 2).is_err());
        let mut reversed = at(&blocks, 1..8);
        reversed.reverse();
        assert!(check(reversed, 1).is_err());
    }

    /// The root commits to everything but the signature, so a block with a
    /// signature that is not its proposer's still links, and is refused.
    #[test]
    fn a_block_with_another_signature_is_refused() {
        let (store, mut blocks, _, oldest) = anchored();
        let another = blocks[1].signature();
        let SignedBeaconBlock::Gloas(tampered) = &mut blocks[4] else {
            panic!("a gloas chain");
        };
        tampered.signature = another;
        let checked = check_blocks(&store, at(&blocks, 1..8), 1, 7, oldest);
        assert_eq!(checked.unwrap_err(), "a proposer signature does not verify");
    }

    /// An envelope whose signature, contents or claimed hash is off is not
    /// taken, and is still wanted afterwards.
    #[test]
    fn an_envelope_that_does_not_hold_is_still_wanted() {
        let (store, blocks, envelopes, oldest) = anchored();
        let good = envelopes
            .iter()
            .find(|envelope| envelope.message.payload.slot_number == 7)
            .unwrap();
        let mut unsigned = good.clone();
        unsigned.signature = envelopes[0].signature;
        let mut altered = good.clone();
        altered.message.payload.gas_used = 1;
        for bad in [unsigned, altered] {
            let mut batch = batch(check_blocks(&store, at(&blocks, 7..8), 7, 7, oldest));
            assert!(!check_envelopes(&store, &mut batch, vec![bad]));
            assert_eq!(batch.wanted.len(), 1);
            assert!(batch.envelopes.is_empty());
            assert!(check_envelopes(&store, &mut batch, vec![good.clone()]));
            assert!(batch.wanted.is_empty());
        }
    }

    /// With the builder's key gone from the state, the signature cannot be
    /// checked and the envelope is kept as it came. Everything else about it
    /// still is.
    #[test]
    fn an_envelope_whose_signer_is_unknown_is_held_to_its_block() {
        let (store, blocks, envelopes, oldest) = anchored();
        let mut unsigned = envelopes
            .iter()
            .find(|envelope| envelope.message.payload.slot_number == 7)
            .unwrap()
            .clone();
        unsigned.signature = envelopes[0].signature;
        let mut altered = unsigned.clone();
        altered.message.payload.gas_used = 1;
        let mut batch = batch(check_blocks(&store, at(&blocks, 7..8), 7, 7, oldest));
        assert!(batch.wanted[0].1.is_some());
        batch.wanted[0].1 = None;
        assert!(!check_envelopes(&store, &mut batch, vec![altered]));
        assert_eq!(batch.wanted.len(), 1);
        assert!(check_envelopes(&store, &mut batch, vec![unsigned]));
        assert!(batch.wanted.is_empty());
        assert_eq!(batch.signer_unknown, 1);
    }
}
