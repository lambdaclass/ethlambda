//! End-to-end timing for one block's journey from the wire to a post-state.
//!
//! # Instants, not durations
//!
//! Every field here is an [`Instant`]: the moment a boundary was crossed.
//! Nothing in this module's capture path subtracts anything. A duration is an
//! interpretation of two timings, and only the consumer knows which pairs are
//! meaningful for the chain, the outcome and the holds a particular block
//! actually went through, so all the arithmetic lives in [`BlockImportReport`]
//! and nowhere else.
//!
//! `None` means the boundary was never crossed. That is what lets one report
//! serve both chains: a lean block leaves every beacon-only instant `None`, a
//! beacon block leaves `verify_*` `None`, and the printed tree simply omits
//! the rows that did not run rather than showing a column of zeros.
//!
//! # Why the holds are `_start`/`_end` pairs
//!
//! A block that is held does not walk the timeline once, it loops. Guards run
//! again for a block held for its parent; the availability check runs again
//! for one held for its custody columns. A single instant per boundary assumes
//! each boundary is crossed exactly once, so a second pass would overwrite the
//! first and the wait would disappear into whichever section straddled it.
//!
//! The three holds therefore carry explicit pairs, and so does every other
//! section, so that no row's meaning depends on which other rows happen to be
//! `Some`. A section that repeats keeps its first start and its last end; the
//! per-section timings of an abandoned pass are overwritten by the final pass,
//! which is why a held block's rows sum to slightly less than its end-to-end
//! time.
//!
//! # What the clock covers
//!
//! End to end is measured from the first instant recorded through to the last.
//! It deliberately spans holds: a block that waited two slots for its parent
//! reports those two slots, with a `parent_wait` row accounting for them.
//!
//! Where that first instant is depends on how the block arrived, because only
//! one path decodes a block itself:
//!
//! - **gossip** starts at `decode_start`, the moment the payload came off the
//!   wire, and so reports a `decode` row covering decompression and SSZ.
//! - **req/resp** starts at `queue_start`, the hand-off to this actor. Its
//!   codec had already turned the bytes into a block before any handler saw
//!   one, so there is no decode boundary left to take and the path reports no
//!   `decode` row at all. A zero would be worse than nothing: it reads as free
//!   work rather than as unmeasured work, and it would drag the decode
//!   histogram down with samples that measured nothing.
//! - **storage** (an ancestor walk pulling a block out of RocksDB, or a
//!   locally built one) starts at the pull, since no earlier moment is
//!   knowable.
//!
//! A beacon block's state transition is two pairs: `cl`, the transition
//! computed ahead of `fork_choice::on_block`, and `store`, that call, which
//! writes the block and its post-state. The call ends by handing the
//! post-state to the storage crate's background writer and blocks while that
//! writer's queue is full. That wait is nested inside the `store` pair and is
//! recorded as its own `writer_wait` pair. The `store` row reports its pair
//! minus the wait (saturating), so the rows still sum to the end-to-end time.
//! Lean's state transition is its own `stf` pair, with no wait recorded.
//!
//! One consequence worth keeping in mind when reading the numbers: a gossip
//! block's total and a fetched block's total do not start at the same point in
//! the block's life, and a fetched block's total excludes the request round
//! trip entirely.

use std::time::{Duration, Instant};

use ethlambda_network_api::BlockSource;
use ethlambda_telemetry::BlockEvent;

use crate::metrics;
use ethlambda_types::{ShortRoot, primitives::H256};
use tracing::debug;

/// Timings taken inside lean's `store::on_block`.
///
/// Separate from [`ImportTimings`] so that `store.rs` fills in only the
/// boundaries it owns and knows nothing about the arrival, hold and beacon
/// sections wrapped around it. The caller folds these in with
/// [`ImportTimings::absorb_store`].
#[derive(Debug, Clone, Copy, Default)]
pub struct StoreTimings {
    pub guards_start: Option<Instant>,
    pub guards_end: Option<Instant>,
    pub verify_structural_start: Option<Instant>,
    pub verify_structural_end: Option<Instant>,
    pub verify_crypto_start: Option<Instant>,
    pub verify_crypto_end: Option<Instant>,
    pub stf_start: Option<Instant>,
    pub stf_end: Option<Instant>,
    pub writer_wait_start: Option<Instant>,
    pub writer_wait_end: Option<Instant>,
    pub db_write_start: Option<Instant>,
    pub db_write_end: Option<Instant>,
    pub fc_head_start: Option<Instant>,
    pub fc_head_end: Option<Instant>,
}

/// Timings taken inside `store::verify_block_signatures`.
///
/// Returned rather than logged so the one caller that is not the import path
/// (the Hive test driver's `verify_signatures` endpoint) can ignore them.
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyTimings {
    pub structural_start: Option<Instant>,
    pub structural_end: Option<Instant>,
    pub crypto_start: Option<Instant>,
    pub crypto_end: Option<Instant>,
}

/// What became of the state transition a beacon import computed while the
/// execution client's verdict was in flight (see [`ImportTimings::cl_start`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpeculationOutcome {
    /// Handed to `fork_choice::on_block_speculative` with a verdict that lets it
    /// stand in for the transition. A speculation is only computed for a block
    /// that passes the checks `on_block` makes before its transition, so this
    /// is the transition `on_block` took.
    Used,
    /// The verdict was `INVALIDATED`, so `on_block` runs its own transition
    /// with an `invalid()` engine.
    DiscardedInvalidated,
    /// The block was held without importing: no verdict, or a `SYNCING` or
    /// `ACCEPTED` answer for a block that is not an optimistic candidate.
    DiscardedHeld,
    /// Computed for another root or parent. Not expected from the actor.
    DiscardedMismatch,
}

impl SpeculationOutcome {
    /// The `outcome` label of `lean_engine_speculation_total`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Used => "used",
            Self::DiscardedInvalidated => "discarded_invalidated",
            Self::DiscardedHeld => "discarded_held",
            Self::DiscardedMismatch => "discarded_mismatch",
        }
    }
}

/// Every boundary one block crosses on its way to a post-state.
///
/// Carried alongside the block itself: through the actor mailbox in
/// `NewBlock`, through a hold in `BlockChainServer::held_timings`, and through
/// the import cascade's own queue. See the module documentation for why the
/// fields are timings rather than durations, and why the holds are pairs.
#[derive(Debug, Clone, Copy, Default)]
pub struct ImportTimings {
    /// How the block reached this node. Not a mark, but it travels with them
    /// for the same reason they do: only the arriving message knows it, and
    /// the report is built long after that message is gone.
    pub source: Option<BlockSource>,

    // --- Off-actor: the p2p side and the mailbox hop. ---
    /// The payload came off the wire, before decompression.
    pub decode_start: Option<Instant>,
    /// The block is decoded and about to be handed to the chain actor.
    pub decode_end: Option<Instant>,
    /// Handed to the actor.
    pub queue_start: Option<Instant>,
    /// The actor took the message off its mailbox.
    pub queue_end: Option<Instant>,

    // --- Hold: the block's slot has not started yet (beacon). ---
    pub defer_start: Option<Instant>,
    pub defer_end: Option<Instant>,

    /// What the mailbox handler did before handing the block to the import
    /// path: the gossip bookkeeping, the early-slot decision, and the
    /// store-clock catch-up, which can run a whole tick.
    pub admit_start: Option<Instant>,
    pub admit_end: Option<Instant>,

    // --- Hold: the parent has no post-state. ---
    pub parent_wait_start: Option<Instant>,
    pub parent_wait_end: Option<Instant>,

    /// From the parent's import completing to this block being popped off the
    /// cascade queue. Nonzero when one arrival unblocks several children and
    /// this one was not first in line.
    pub cascade_wait_start: Option<Instant>,
    pub cascade_wait_end: Option<Instant>,

    // --- The import pass proper. Overwritten by each pass, so these are the
    // --- final, successful pass's timings.
    /// Finality and future-slot guards, the already-imported check and the
    /// parent-state lookup, all of which run before the import call.
    ///
    /// Re-marked from scratch on every pass, not carried: a block held for its
    /// parent runs these again when it comes back, and keeping the first
    /// pass's start would stretch this section across the whole hold and
    /// double-count what `parent_wait` already reports.
    pub guards_start: Option<Instant>,
    pub guards_end: Option<Instant>,

    /// Lean: the checks `store::on_block` makes of its own before verifying
    /// anything, including loading the parent state and scanning the block for
    /// duplicate attestation data.
    pub preamble_start: Option<Instant>,
    pub preamble_end: Option<Instant>,

    /// Beacon: the custody-column availability check itself, not the wait.
    pub da_check_start: Option<Instant>,
    pub da_check_end: Option<Instant>,

    // --- Hold: custody columns have not all arrived (beacon). ---
    pub columns_wait_start: Option<Instant>,
    pub columns_wait_end: Option<Instant>,

    /// Beacon: what the execution client's verdict cost the import beyond the
    /// state transition it overlapped: building and sending the request (a
    /// copy of the payload), and then any wait for the answer left once that
    /// transition finished.
    ///
    /// This pair spans the whole question, from building the request to the
    /// later of the answer and the end of the transition that ran meanwhile
    /// (see [`Self::cl_start`]). That transition lies inside it, and the
    /// `el_wait` row reports the pair minus it, the way `store` excludes
    /// `writer_wait`, so the overlap is counted once, under `cl`. Both ends
    /// are the same instant, a recorded zero taken before the transition,
    /// when there was no request to send (no execution client, or a block
    /// with no payload in it: pre-merge or gloas). How long the execution
    /// client itself took is `lean_engine_new_payload_seconds`, not this.
    pub engine_start: Option<Instant>,
    pub engine_end: Option<Instant>,
    /// Beacon: the execution client's answer, for the `el_start` and
    /// `el_end` rows. `None` when no client answered, which is what keeps
    /// those rows off a node with no `--execution-endpoint`.
    pub engine_answer: Option<EngineAnswer>,

    /// Lean: participant bounds checks and pubkey resolution.
    pub verify_structural_start: Option<Instant>,
    pub verify_structural_end: Option<Instant>,
    /// Lean: the leanVM multi-message aggregate verification.
    pub verify_crypto_start: Option<Instant>,
    pub verify_crypto_end: Option<Instant>,

    /// Lean: the state transition, inside `store::on_block`.
    pub stf_start: Option<Instant>,
    pub stf_end: Option<Instant>,

    /// Beacon: the block's state transition, computed ahead of
    /// `fork_choice::on_block`, whether the import then used it or not: while
    /// the execution client's verdict is in flight, when there is a request
    /// to send, and on its own otherwise.
    ///
    /// A request's round trip overlaps it, so it lies inside the `engine`
    /// pair, and the `el_wait` row subtracts it, so the rows still sum to the
    /// end-to-end time instead of counting the overlap twice. A discarded one
    /// is reported too, so the transition an `INVALIDATED` verdict makes
    /// `on_block` run again (inside `store`) shows as the second transition
    /// it is, and a held block still shows the one it paid for.
    /// `None` only for a block `fork_choice::speculate_transition` declined,
    /// which `on_block` then refuses before any transition.
    pub cl_start: Option<Instant>,
    pub cl_end: Option<Instant>,

    /// Beacon: `fork_choice::on_block`, after the verdict: the store writes
    /// and fork-choice bookkeeping that must wait for it, given the
    /// transition `cl` computed. It writes the post-state too, so `db_write`
    /// stays `None` on beacon. An `INVALIDATED` verdict makes it run the
    /// transition again, with an `invalid()` engine.
    ///
    /// This pair brackets the whole call, writer wait included. The `store`
    /// row reports it minus [`Self::writer_wait_start`]..[`Self::writer_wait_end`].
    pub store_start: Option<Instant>,
    pub store_end: Option<Instant>,

    /// Beacon: what became of the `cl` transition when the execution client
    /// was asked, set by [`Self::record_speculation`]. Not a mark, like
    /// [`Self::source`]: it travels with them so the import's log line can
    /// say whether its `store` row holds a transition run again after the
    /// `cl` one was discarded.
    pub speculation: Option<SpeculationOutcome>,

    /// Beacon: the blocking hand-off of the post-state to the storage crate's
    /// background writer, which waits while the writer's queue is full. It
    /// lies inside the `store` pair; only the report separates the two.
    pub writer_wait_start: Option<Instant>,
    pub writer_wait_end: Option<Instant>,

    /// Lean: the block write (`insert_signed_block`) and the state hand-off
    /// (`insert_state`, which since the storage crate moved state writes to a
    /// background thread only enqueues the state — cache, buffer and a
    /// channel send). The state's own encode/diff/commit cost is no longer in
    /// this row; it is `lean_state_write_seconds` on the storage crate's
    /// writer thread instead.
    pub db_write_start: Option<Instant>,
    pub db_write_end: Option<Instant>,

    /// Lean: `update_head`.
    pub fc_head_start: Option<Instant>,
    pub fc_head_end: Option<Instant>,

    /// Beacon: replaying the block's own attestations and slashings into fork
    /// choice, including the `LiveChain` scan they share.
    pub block_atts_start: Option<Instant>,
    pub block_atts_end: Option<Instant>,

    /// Whether every custody column for this block was already present the
    /// first time the block was looked at, before the parent check.
    ///
    /// This is what separates the two readings of an absent `columns_wait`
    /// row. `Some(true)`: the columns were never missing. `Some(false)` with
    /// no `columns_wait`: they landed while the block was held for its parent,
    /// so availability finished first. `None` on lean, which custodies none.
    pub da_complete_on_arrival: Option<bool>,
}

impl ImportTimings {
    /// Records what became of this pass's speculative transition, here and in
    /// `lean_engine_speculation_total`, so the two cannot disagree.
    pub fn record_speculation(&mut self, outcome: SpeculationOutcome) {
        self.speculation = Some(outcome);
        metrics::inc_engine_speculation(outcome.label());
    }

    /// The `source` label this block reports under, or `None` for a block
    /// that is not reported at all.
    ///
    /// Two values reach the metric on a node, `gossip` and `sync` (range-synced
    /// and by-root blocks alike), and the two that do not are deliberate. A
    /// third, `replay`, only ever appears in the
    /// offline import benchmark's own process, which reads its per-phase
    /// numbers back from these observations.
    ///
    /// [`BlockSource::Deferred`] never appears. It says how a block reached
    /// the actor this time, not how it reached the node, and a deferred block
    /// is a gossip or sync block that waited: reporting it separately would
    /// take it out of the population it belongs to, and the wait is already
    /// its own `defer` section. `Handler<NewBlock>` resolves it back to the
    /// source the block first arrived on before these timings are built, so a
    /// `Deferred` reaching here would be a defect rather than a case to label.
    ///
    /// A block this node built itself is not reported either: it crossed no
    /// wire, so its `decode` and `queue` sections are zeroes taken at the
    /// moment the import began, and mixing those into a wire source's
    /// percentiles would understate it.
    pub fn source_label(&self) -> Option<&'static str> {
        source_label(self.source)
    }

    /// What the log calls this block's source, which unlike the metric label
    /// has a name for every case, a line costing nothing to write.
    pub fn source_name(&self) -> &'static str {
        match self.source {
            Some(BlockSource::Gossip) => "gossip",
            Some(BlockSource::Sync) => "sync",
            Some(BlockSource::ByRoot) => "by_root",
            Some(BlockSource::Deferred) => "deferred",
            Some(BlockSource::Replay) => "replay",
            None => "local",
        }
    }

    /// Timings for a block whose earliest knowable moment is now.
    ///
    /// Used where a block enters the import path from storage rather than the
    /// wire: the ancestor walk in `process_or_pend_block`, and a locally built
    /// block being imported by its own proposer.
    pub fn starting_now() -> Self {
        let now = Instant::now();
        Self {
            // No decode: the block was already a block. Only `queue`, and an
            // empty one, so the report has a clock to start from.
            queue_start: Some(now),
            queue_end: Some(now),
            ..Self::default()
        }
    }

    /// Charge the bookkeeping that follows an import to whichever section it
    /// follows, by moving that section's end.
    ///
    /// Event emission, the finality eviction sweep and the gauge refresh used
    /// to be three sections of their own. Across 5248 imports on a mainnet
    /// follower none of them ever reached a millisecond, so they were three
    /// rows that never moved in every tree printed, and three label values on
    /// a histogram that never said anything. The work still happens and is
    /// still counted; it is simply counted where it happens, at the end of the
    /// last section that ran, which is `fc_head` on lean and `block_atts` on
    /// beacon.
    ///
    /// Extending the last section rather than the first keeps the sections
    /// contiguous: whatever ran last is what this follows.
    pub fn absorb_tail(&mut self, end: Instant) {
        let last = [
            &mut self.block_atts_end,
            &mut self.fc_head_end,
            &mut self.db_write_end,
            &mut self.stf_end,
            &mut self.store_end,
        ]
        .into_iter()
        .filter(|slot| slot.is_some())
        .max_by_key(|slot| slot.expect("just filtered"));
        if let Some(slot) = last {
            *slot = Some(end);
        }
    }

    /// Fold in the timings lean's `store::on_block` took.
    pub fn absorb_store(&mut self, store: StoreTimings) {
        // Into `preamble`, not `guards`: the outer guards are this actor's own
        // and have already been marked by the time the store is called.
        self.preamble_start = store.guards_start;
        self.preamble_end = store.guards_end;
        self.verify_structural_start = store.verify_structural_start;
        self.verify_structural_end = store.verify_structural_end;
        self.verify_crypto_start = store.verify_crypto_start;
        self.verify_crypto_end = store.verify_crypto_end;
        self.stf_start = store.stf_start;
        self.stf_end = store.stf_end;
        self.writer_wait_start = store.writer_wait_start;
        self.writer_wait_end = store.writer_wait_end;
        self.db_write_start = store.db_write_start;
        self.db_write_end = store.db_write_end;
        self.fc_head_start = store.fc_head_start;
        self.fc_head_end = store.fc_head_end;
    }

    /// Fold in the timings `store::verify_block_signatures` took.
    pub fn absorb_verify(&mut self, verify: VerifyTimings) {
        self.verify_structural_start = verify.structural_start;
        self.verify_structural_end = verify.structural_end;
        self.verify_crypto_start = verify.crypto_start;
        self.verify_crypto_end = verify.crypto_end;
    }

    /// The first moment recorded, which is where end to end starts.
    ///
    /// Not always `decode_start`: only the gossip path decodes the block
    /// itself, so a fetched or replayed block's timeline begins at the moment
    /// it was handed to this actor.
    fn first_instant(&self) -> Option<Instant> {
        self.decode_start.or(self.queue_start)
    }

    /// The last moment recorded, whichever section it belongs to.
    fn last_instant(&self) -> Option<Instant> {
        self.rows()
            .into_iter()
            .filter_map(|row| row.end)
            .max()
            .or_else(|| self.first_instant())
    }

    /// Every section, in the order a block crosses them, whether or not it
    /// crossed this one. The names are the `block_events` sections', so a row
    /// here and a `<name>_start`/`<name>_end` pair there are the same span,
    /// with two exceptions that keep the rows summing to the end-to-end time:
    ///
    /// - `store` excludes `writer_wait` when one was recorded, since the wait
    ///   is nested inside the `store` pair.
    /// - `el_wait` is the `engine` pair less the `cl` transition, which ran
    ///   inside it when a request overlapped it: building the request, and
    ///   the wait for the answer left once the transition was done. The
    ///   request itself is `block_events`' `el_start`..`el_end`, and
    ///   `lean_engine_new_payload_seconds`.
    ///
    /// Lean's state transition is `stf`; beacon's is `cl` and then `store`.
    fn rows(&self) -> Vec<Row> {
        let writer_wait = Row::new("writer_wait", self.writer_wait_start, self.writer_wait_end);
        let mut store = Row::new("store", self.store_start, self.store_end);
        if let (Some(total), Some(wait)) = (store.elapsed, writer_wait.elapsed) {
            store.elapsed = Some(total.saturating_sub(wait));
        }
        let cl = Row::new("cl", self.cl_start, self.cl_end);
        let mut el_wait = Row::new("el_wait", self.engine_start, self.engine_end);
        if let Some(transition) = cl.elapsed {
            el_wait.elapsed = el_wait
                .elapsed
                .map(|total| total.saturating_sub(transition));
        }
        vec![
            Row::new("decode", self.decode_start, self.decode_end),
            Row::new("queue", self.queue_start, self.queue_end),
            Row::new("defer", self.defer_start, self.defer_end),
            Row::new("admit", self.admit_start, self.admit_end),
            Row::new("guards", self.guards_start, self.guards_end),
            Row::new("preamble", self.preamble_start, self.preamble_end),
            Row::new("parent_wait", self.parent_wait_start, self.parent_wait_end),
            Row::new(
                "cascade_wait",
                self.cascade_wait_start,
                self.cascade_wait_end,
            ),
            Row::new("da_check", self.da_check_start, self.da_check_end),
            Row::new(
                "columns_wait",
                self.columns_wait_start,
                self.columns_wait_end,
            ),
            cl,
            el_wait,
            Row::new(
                "verify_struct",
                self.verify_structural_start,
                self.verify_structural_end,
            ),
            Row::new(
                "verify_crypto",
                self.verify_crypto_start,
                self.verify_crypto_end,
            ),
            Row::new("stf", self.stf_start, self.stf_end),
            store,
            writer_wait,
            Row::new("db_write", self.db_write_start, self.db_write_end),
            Row::new("fc_head", self.fc_head_start, self.fc_head_end),
            Row::new("block_atts", self.block_atts_start, self.block_atts_end),
        ]
    }
}

/// One section of the timeline, resolved from its two timings.
#[derive(Debug, Clone, Copy)]
struct Row {
    name: &'static str,
    end: Option<Instant>,
    elapsed: Option<Duration>,
}

impl Row {
    fn new(name: &'static str, start: Option<Instant>, end: Option<Instant>) -> Self {
        let elapsed = match (start, end) {
            // `saturating_duration_since` rather than `-`: a pair of instants can
            // arrive out of order if a section's end was recorded on an
            // earlier pass than its start, and a panic in a logging path would
            // be a far worse outcome than a zero.
            (Some(start), Some(end)) => Some(end.saturating_duration_since(start)),
            _ => None,
        };
        Self { name, end, elapsed }
    }
}

/// The headline numbers of one import, for the single row the chain actor
/// logs per imported block at INFO. The full per-section tree is
/// [`BlockImportReport::log`]'s, at DEBUG.
///
/// Milliseconds, rounded to two decimals. `None` for a number the block's
/// path never produced: `new_payload_ms` and `el_wait_ms` on lean or with no
/// execution client, `cl_ms` for a block refused before its transition.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ImportSummary {
    /// From the first mark to the last, the report's end to end.
    pub e2e_ms: Option<f64>,
    /// Milliseconds into its own slot at which the import finished.
    pub slot_offset_ms: Option<i64>,
    /// The consensus state transition: beacon's `cl` row, lean's `stf`.
    pub cl_ms: Option<f64>,
    /// The `engine_newPayload` round trip, retry ladder included.
    pub new_payload_ms: Option<f64>,
    /// What the execution client's verdict cost beyond the transition it
    /// overlapped: the `el_wait` row.
    pub el_wait_ms: Option<f64>,
    /// Whether this pass imported the block itself
    /// ([`BlockImportReport::imported_here`]), not just found it stored.
    pub imported_here: bool,
}

/// One block's timings plus the context needed to make sense of them.
///
/// This is where every subtraction happens. Built at the end of an import,
/// consumed immediately by [`Self::log`].
pub struct BlockImportReport {
    pub slot: u64,
    pub block_root: H256,
    pub attestations: usize,
    /// What became of the block: `"imported"`, `"held"` or `"failed"`.
    pub outcome: &'static str,
    /// Milliseconds into its own slot at which the import finished, when the
    /// caller could work it out.
    pub slot_offset_ms: Option<i64>,
    pub timings: ImportTimings,
}

impl BlockImportReport {
    /// Total wall time from the payload leaving the wire to the last mark.
    pub fn end_to_end(&self) -> Option<Duration> {
        match (self.timings.first_instant(), self.timings.last_instant()) {
            (Some(start), Some(end)) => Some(end.saturating_duration_since(start)),
            _ => None,
        }
    }

    /// The block was imported by this pass's own state transition.
    ///
    /// Not merely `outcome == "imported"`: a block the store already holds
    /// reports imported too (lean's `store::on_block` returns early with only
    /// the guards marked), and a re-delivery is not a second import.
    pub fn imported_here(&self) -> bool {
        let transitioned = self.timings.stf_start.or(self.timings.store_start);
        self.outcome == "imported" && transitioned.is_some()
    }

    /// This report as `block_events` rows (`docs/telemetry.md`).
    ///
    /// Only a final pass is written: one that imported the block here, or
    /// failed it. A held block's timings travel with it, so writing every held
    /// pass too would repeat its early rows. Not every mark is the final
    /// pass's own: `import_start`, `decode_*`, `queue_*`, `defer_*`, `admit_*`
    /// and the `*_wait_start` marks survive a hold, while `guards_*`,
    /// `da_check_*` and everything after them are overwritten by each pass, so
    /// they describe the last pass only. The population is the histogram's: a
    /// source with no metric label writes no rows.
    ///
    /// Every row is a section's `_start` or `_end`. The whole import is one
    /// too, `import_start`..`import_end` (the log line's end to end), and
    /// `import_end` carries the outcome in `verdict`, `Imported` or `Failed`,
    /// as `el_end` carries the execution client's. Beacon's `fc_head_*` rows
    /// are not written here: beacon recomputes the head once per arrival,
    /// after the cascade (see [`CascadeTelemetry`]).
    pub fn telemetry_events(&self) -> Vec<BlockEvent> {
        let Some(source) = self.timings.source_label() else {
            return Vec::new();
        };
        let outcome = match self.outcome {
            "imported" if self.imported_here() => "Imported",
            "failed" => "Failed",
            _ => return Vec::new(),
        };
        let t = &self.timings;
        let marks = [
            ("import_start", t.first_instant()),
            ("decode_start", t.decode_start),
            ("decode_end", t.decode_end),
            ("queue_start", t.queue_start),
            ("queue_end", t.queue_end),
            ("defer_start", t.defer_start),
            ("defer_end", t.defer_end),
            ("admit_start", t.admit_start),
            ("admit_end", t.admit_end),
            ("guards_start", t.guards_start),
            ("guards_end", t.guards_end),
            ("preamble_start", t.preamble_start),
            ("preamble_end", t.preamble_end),
            ("parent_wait_start", t.parent_wait_start),
            ("parent_wait_end", t.parent_wait_end),
            ("cascade_wait_start", t.cascade_wait_start),
            ("cascade_wait_end", t.cascade_wait_end),
            ("da_check_start", t.da_check_start),
            ("da_check_end", t.da_check_end),
            ("columns_wait_start", t.columns_wait_start),
            ("columns_wait_end", t.columns_wait_end),
            ("verify_struct_start", t.verify_structural_start),
            ("verify_struct_end", t.verify_structural_end),
            ("verify_crypto_start", t.verify_crypto_start),
            ("verify_crypto_end", t.verify_crypto_end),
            // Beacon: the consensus half, the block's transition computed
            // ahead of `on_block`, while the request (`el_start`..`el_end`)
            // is in flight when there is one. Written whether or not it was
            // used, as the log line's `cl` row is.
            ("cl_start", t.cl_start),
            ("cl_end", t.cl_end),
            // Lean's transition.
            ("stf_start", t.stf_start),
            ("stf_end", t.stf_end),
            // Beacon: `on_block` after the verdict, given that transition.
            ("store_start", t.store_start),
            ("store_end", t.store_end),
            ("writer_wait_start", t.writer_wait_start),
            ("writer_wait_end", t.writer_wait_end),
            ("db_write_start", t.db_write_start),
            ("db_write_end", t.db_write_end),
            ("fc_head_start", t.fc_head_start),
            ("fc_head_end", t.fc_head_end),
            ("block_atts_start", t.block_atts_start),
            ("block_atts_end", t.block_atts_end),
        ];
        let mut events: Vec<BlockEvent> = marks
            .into_iter()
            .filter_map(|(stage, at)| Some(self.event(stage, at?, source, None)))
            .collect();
        if let Some(answer) = t.engine_answer {
            events.push(self.event("el_start", answer.sent, source, None));
            events.push(self.event("el_end", answer.answered, source, Some(answer.verdict)));
        }
        if let Some(end) = t.last_instant() {
            events.push(self.event("import_end", end, source, Some(outcome)));
        }
        events
    }

    fn event(
        &self,
        stage: &'static str,
        at: Instant,
        source: &'static str,
        verdict: Option<&'static str>,
    ) -> BlockEvent {
        BlockEvent {
            verdict,
            ..row(stage, at, self.slot, self.block_root, source)
        }
    }

    /// The tree's child lines, one per section that ran.
    ///
    /// Split from [`Self::log`] so the rendering can be asserted without a
    /// tracing subscriber: this is a pure function of the timings, and it is
    /// where every subtraction that reaches an operator's eyes happens.
    pub fn lines(&self) -> Vec<String> {
        let Some(e2e) = self.end_to_end() else {
            return Vec::new();
        };
        let rows: Vec<Row> = self
            .timings
            .rows()
            .into_iter()
            .filter(|row| row.elapsed.is_some())
            .collect();
        let Some(bottleneck) = rows
            .iter()
            .max_by_key(|row| row.elapsed.unwrap_or_default())
            .map(|row| row.name)
        else {
            return Vec::new();
        };

        let e2e_ms = ms(e2e);
        let last = rows.len() - 1;
        rows.iter()
            .enumerate()
            .map(|(index, row)| {
                let elapsed_ms = ms(row.elapsed.unwrap_or_default());
                let share = if e2e_ms > 0.0 {
                    (elapsed_ms / e2e_ms * 100.0).round() as u64
                } else {
                    0
                };
                let branch = if index == last { '`' } else { '|' };
                let marker = if row.name == bottleneck {
                    " << BOTTLENECK"
                } else {
                    ""
                };
                format!(
                    "  {branch}- {name:<13} {elapsed_ms:>9.2} ms  ({share:>2}%){marker}",
                    name = row.name,
                )
            })
            .collect()
    }

    /// The numbers the per-block INFO row carries (see [`ImportSummary`]).
    pub fn summary(&self) -> ImportSummary {
        let rows = self.timings.rows();
        let elapsed = |name: &str| {
            rows.iter()
                .find(|row| row.name == name)
                .and_then(|row| row.elapsed)
                .map(rounded_ms)
        };
        ImportSummary {
            e2e_ms: self.end_to_end().map(rounded_ms),
            slot_offset_ms: self.slot_offset_ms,
            cl_ms: elapsed("cl").or_else(|| elapsed("stf")),
            new_payload_ms: self
                .timings
                .engine_answer
                .map(|answer| rounded_ms(answer.answered.saturating_duration_since(answer.sent))),
            el_wait_ms: elapsed("el_wait"),
            imported_here: self.imported_here(),
        }
    }

    /// The section that took longest, which is the one worth reading first.
    fn bottleneck(&self) -> Option<&'static str> {
        self.timings
            .rows()
            .into_iter()
            .filter(|row| row.elapsed.is_some())
            .max_by_key(|row| row.elapsed.unwrap_or_default())
            .map(|row| row.name)
    }

    /// Publish this block's sections to Prometheus.
    ///
    /// Separate from [`Self::log`] so the two can be reasoned about apart: the
    /// log is for the operator reading one block, this is for the dashboard
    /// reading a million. A section that did not run writes nothing rather
    /// than a zero, so a lean node never creates the beacon-only series.
    pub fn observe(&self) {
        let Some(source) = self.timings.source_label() else {
            return;
        };
        for row in self.timings.rows() {
            if let Some(elapsed) = row.elapsed {
                metrics::observe_block_import_phase(row.name, source, elapsed);
            }
        }
        // Only a finished import has a total. A held block's sections are all
        // real and are published above, but the span from the wire to wherever
        // it stopped is not an import time, and publishing it as one is what an
        // `outcome` label would have had to exist to undo.
        if self.outcome == "imported"
            && let Some(e2e) = self.end_to_end()
        {
            metrics::observe_block_import_phase(metrics::BLOCK_IMPORT_TOTAL_PHASE, source, e2e);
        }
    }

    /// Emit the tree, at DEBUG.
    ///
    /// The header carries the fields worth querying; the child lines are for
    /// reading. Rows that never ran are omitted, so a lean block prints no
    /// beacon sections and vice versa. The INFO line for an imported block is
    /// the chain actor's single row, built from [`Self::summary`].
    pub fn log(&self) {
        let Some(e2e) = self.end_to_end() else {
            return;
        };
        let lines = self.lines();
        if lines.is_empty() {
            return;
        }

        debug!(
            slot = self.slot,
            block_root = %ShortRoot(&self.block_root.0),
            source = self.timings.source_name(),
            outcome = self.outcome,
            attestations = self.attestations,
            e2e_ms = format_args!("{:.2}", ms(e2e)),
            slot_offset_ms = self.slot_offset_ms,
            bottleneck = self.bottleneck(),
            da_complete_on_arrival = self.timings.da_complete_on_arrival,
            speculation = self.timings.speculation.map(SpeculationOutcome::label),
            "Block import timing"
        );
        for line in lines {
            debug!("{line}");
        }
    }
}

/// Timings taken once per arrival rather than once per block, so a cascade that
/// imports six children charges them once.
#[derive(Debug, Clone, Copy, Default)]
pub struct CascadeTimings {
    /// The `source` of the block whose arrival opened this cascade. Set by
    /// `on_block` from the arriving block's own timings.
    pub source: Option<BlockSource>,
    pub cascade_start: Option<Instant>,
    pub cascade_end: Option<Instant>,
    pub prune_start: Option<Instant>,
    pub prune_end: Option<Instant>,
    pub head_start: Option<Instant>,
    pub head_end: Option<Instant>,
    pub fcu_start: Option<Instant>,
    pub fcu_end: Option<Instant>,
    /// The head computation succeeded. A failed one still spent the time, so
    /// its instants are kept, but no block became attestable at it.
    pub head_ok: bool,
}

/// An `engine_newPayload` answer as the `el_start` and `el_end` rows
/// record it.
///
/// Its own instants rather than the `engine` pair: that pair runs from
/// building the request to the later of the answer and the state transition
/// computed while it was in flight, so it does not bracket the request itself.
/// These are taken on the task that sends the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineAnswer {
    /// The request went out.
    pub sent: Instant,
    /// The answer came back, retry ladder included.
    pub answered: Instant,
    /// The verdict, as the row's `verdict` column records it.
    pub verdict: &'static str,
}

/// Timings taken while re-running beacon fork choice after an import.
///
/// Returned by `recompute_beacon_head` rather than written through a borrow,
/// because its other caller is the tick, which has no report to put them in.
#[derive(Debug, Clone, Copy, Default)]
pub struct HeadTimings {
    pub head_start: Option<Instant>,
    pub head_end: Option<Instant>,
    /// Whether fork choice failed to find a head, leaving the stored one
    /// where it was. The Fast Confirmation Rule is not run on a stale head.
    pub head_failed: bool,
    pub fcu_start: Option<Instant>,
    pub fcu_end: Option<Instant>,
    pub head_ok: bool,
}

impl CascadeTimings {
    /// The `source` this arrival reports under; the same two exclusions a
    /// block's own sections make (see `ImportTimings::source_label`).
    fn source_label(&self) -> Option<&'static str> {
        source_label(self.source)
    }

    pub fn absorb_head(&mut self, head: HeadTimings) {
        self.head_start = head.head_start;
        self.head_end = head.head_end;
        self.fcu_start = head.fcu_start;
        self.fcu_end = head.fcu_end;
        self.head_ok = head.head_ok;
    }

    pub fn starting_now() -> Self {
        Self {
            cascade_start: Some(Instant::now()),
            ..Self::default()
        }
    }

    /// Publish the arrival-scope sections.
    ///
    /// `cascade` is the whole drain, which is why it is a phase here rather
    /// than the sum of the per-block metrics: those are per block, this is per
    /// arrival, and dividing one by the other's count is the mistake keeping
    /// them in separate metrics prevents.
    pub fn observe(&self, blocks: usize) {
        let Some(source) = self.source_label() else {
            return;
        };
        metrics::observe_block_import_cascade_blocks(blocks);

        // The whole time this arrival held the actor: from the cascade opening
        // to the last thing done on its behalf, which is the head recomputation
        // when there is one and the prune otherwise.
        let last = [
            self.fcu_end,
            self.head_end,
            self.prune_end,
            self.cascade_end,
        ]
        .into_iter()
        .flatten()
        .max();
        for (phase, elapsed) in [
            ("arrival", span(self.cascade_start, last)),
            ("cascade", span(self.cascade_start, self.cascade_end)),
            ("prune", span(self.prune_start, self.prune_end)),
            ("get_head", span(self.head_start, self.head_end)),
            ("fcu", span(self.fcu_start, self.fcu_end)),
        ] {
            if let Some(elapsed) = elapsed {
                metrics::observe_block_import_phase(phase, source, elapsed);
            }
        }
    }

    /// Emit the one-line arrival summary, at DEBUG beside the per-block tree.
    ///
    /// Skipped for the ordinary case of a single block with nothing after it:
    /// the per-block tree already said everything, and one line per block is
    /// enough without a second that repeats it.
    pub fn log(&self, blocks: usize) {
        let cascade = span(self.cascade_start, self.cascade_end);
        let prune = span(self.prune_start, self.prune_end);
        let head = span(self.head_start, self.head_end);
        let fcu = span(self.fcu_start, self.fcu_end);
        if blocks <= 1 && prune.is_none() && head.is_none() && fcu.is_none() {
            return;
        }
        let Some(cascade) = cascade else {
            return;
        };
        debug!(
            blocks,
            cascade_ms = format_args!("{:.2}", ms(cascade)),
            prune_ms = prune.map(|d| format!("{:.2}", ms(d))),
            get_head_ms = head.map(|d| format!("{:.2}", ms(d))),
            fcu_ms = fcu.map(|d| format!("{:.2}", ms(d))),
            "Block arrival timing"
        );
    }
}

/// What one import cascade did, for its telemetry rows: filled while the
/// cascade runs, read once its head is recomputed.
///
/// Lives on the chain actor rather than on [`CascadeTimings`] because the
/// arriving block's root is only computed inside `process_or_pend_block`,
/// and recording it there saves hashing the block a second time.
#[derive(Debug, Default)]
pub struct CascadeTelemetry {
    /// Slot and root of the block whose arrival opened the cascade.
    pub arrival: Option<(u64, H256)>,
    /// Blocks this cascade's own state transitions imported, with the
    /// `source` each reports under.
    pub imported: Vec<(u64, H256, &'static str)>,
}

impl CascadeTelemetry {
    /// The arrival-scope sections, filed under the arriving block when the
    /// arriving block was imported here, and the head recomputation again as
    /// `fc_head_start`..`fc_head_end` under every block imported here that the
    /// new head includes (`on_head`): the head computation that made it
    /// attestable, as lean's own `fc_head` pair is. A block imported onto a
    /// losing branch never became attestable, so it writes none.
    pub fn events(
        &self,
        cascade: &CascadeTimings,
        on_head: impl Fn(&H256) -> bool,
    ) -> Vec<BlockEvent> {
        let mut events = Vec::new();
        if let (Some((slot, root)), Some(source)) = (self.arrival, cascade.source_label())
            && self
                .imported
                .iter()
                .any(|&(_, imported, _)| imported == root)
        {
            let marks = [
                ("cascade_start", cascade.cascade_start),
                ("cascade_end", cascade.cascade_end),
                ("prune_start", cascade.prune_start),
                ("prune_end", cascade.prune_end),
                ("get_head_start", cascade.head_start),
                ("get_head_end", cascade.head_end),
                ("fcu_start", cascade.fcu_start),
                ("fcu_end", cascade.fcu_end),
            ];
            events.extend(
                marks
                    .into_iter()
                    .filter_map(|(stage, at)| Some(row(stage, at?, slot, root, source))),
            );
        }
        // Beacon only: lean recomputes no head per arrival, and its
        // `fc_head` pair comes with the block's own rows.
        if cascade.head_ok
            && let (Some(head_start), Some(head_end)) = (cascade.head_start, cascade.head_end)
        {
            for &(slot, root, source) in self.imported.iter().filter(|(_, root, _)| on_head(root)) {
                events.push(row("fc_head_start", head_start, slot, root, source));
                events.push(row("fc_head_end", head_end, slot, root, source));
            }
        }
        events
    }
}

/// The `source` a block or arrival reports under, shared by both so the two
/// cannot disagree about which sources are measured.
fn source_label(source: Option<BlockSource>) -> Option<&'static str> {
    match source {
        Some(BlockSource::Gossip) => Some("gossip"),
        // Both req/resp arrivals, measured as one population.
        Some(BlockSource::Sync | BlockSource::ByRoot) => Some("sync"),
        Some(BlockSource::Replay) => Some("replay"),
        Some(BlockSource::Deferred) | None => None,
    }
}

fn row(
    stage: &'static str,
    at: Instant,
    slot: u64,
    root: H256,
    source: &'static str,
) -> BlockEvent {
    BlockEvent {
        stage,
        at,
        slot,
        block_root: root.0,
        source,
        verdict: None,
        column_index: None,
    }
}

fn span(start: Option<Instant>, end: Option<Instant>) -> Option<Duration> {
    match (start, end) {
        (Some(start), Some(end)) => Some(end.saturating_duration_since(start)),
        _ => None,
    }
}

/// [`ms`] rounded to two decimals, so a log field prints `12.35` rather than
/// every digit of the float.
fn rounded_ms(duration: Duration) -> f64 {
    (ms(duration) * 100.0).round() / 100.0
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pair of instants whose start is `offset_ms` after `base` and which lasts
    /// `len_ms`.
    fn pair(base: Instant, offset_ms: u64, len_ms: u64) -> (Option<Instant>, Option<Instant>) {
        let start = base + Duration::from_millis(offset_ms);
        (Some(start), Some(start + Duration::from_millis(len_ms)))
    }

    #[test]
    fn rows_omit_sections_that_never_ran() {
        let base = Instant::now();
        let mut timings = ImportTimings::default();
        (timings.decode_start, timings.decode_end) = pair(base, 0, 3);
        (timings.stf_start, timings.stf_end) = pair(base, 3, 90);

        let present: Vec<&str> = timings
            .rows()
            .into_iter()
            .filter(|row| row.elapsed.is_some())
            .map(|row| row.name)
            .collect();
        assert_eq!(present, vec!["decode", "stf"]);
    }

    #[test]
    fn end_to_end_spans_a_parent_hold() {
        let base = Instant::now();
        let mut timings = ImportTimings::default();
        (timings.decode_start, timings.decode_end) = pair(base, 0, 3);
        // Held two whole slots waiting for a parent.
        (timings.parent_wait_start, timings.parent_wait_end) = pair(base, 3, 8_000);
        (timings.stf_start, timings.stf_end) = pair(base, 8_003, 90);

        let report = report(timings);
        let e2e = report.end_to_end().expect("both ends are marked");
        assert_eq!(e2e, Duration::from_millis(8_093));
    }

    #[test]
    fn the_two_waits_are_reported_separately() {
        let base = Instant::now();
        let mut timings = ImportTimings::default();
        (timings.decode_start, timings.decode_end) = pair(base, 0, 1);
        (timings.parent_wait_start, timings.parent_wait_end) = pair(base, 1, 1_200);
        (timings.columns_wait_start, timings.columns_wait_end) = pair(base, 1_300, 800);

        let waits: Vec<(&str, u128)> = timings
            .rows()
            .into_iter()
            .filter(|row| row.name.ends_with("_wait"))
            .filter_map(|row| row.elapsed.map(|d| (row.name, d.as_millis())))
            .collect();
        assert_eq!(
            waits,
            vec![("parent_wait", 1_200), ("columns_wait", 800)],
            "a parent hold and a column hold must never collapse into one row"
        );
    }

    #[test]
    fn an_out_of_order_pair_reports_zero_rather_than_panicking() {
        let base = Instant::now();
        let timings = ImportTimings {
            stf_start: Some(base + Duration::from_millis(10)),
            stf_end: Some(base),
            ..ImportTimings::default()
        };

        let row = timings
            .rows()
            .into_iter()
            .find(|row| row.name == "stf")
            .expect("stf row exists");
        assert_eq!(row.elapsed, Some(Duration::ZERO));
    }

    #[test]
    fn a_block_with_no_timings_produces_no_report() {
        let report = report(ImportTimings::default());
        assert!(report.end_to_end().is_none());
    }

    #[test]
    fn starting_now_anchors_the_clock_without_claiming_a_decode() {
        let timings = ImportTimings::starting_now();
        assert!(timings.decode_start.is_none());
        assert!(timings.queue_start.is_some());
        assert!(report(timings).end_to_end().is_some());
    }

    /// Only gossip decodes the block itself. A fetched one has no decode to
    /// report, and reporting a zero would put it in the decode histogram as
    /// free work rather than leaving it out.
    #[test]
    fn a_block_this_node_did_not_decode_starts_its_clock_at_the_mailbox() {
        let base = Instant::now();
        let mut timings = ImportTimings {
            source: Some(BlockSource::Sync),
            ..Default::default()
        };
        (timings.queue_start, timings.queue_end) = pair(base, 0, 40);
        (timings.stf_start, timings.stf_end) = pair(base, 40, 15);

        let report = report(timings);
        assert_eq!(report.end_to_end(), Some(Duration::from_millis(55)));
        let names: Vec<&str> = report
            .timings
            .rows()
            .into_iter()
            .filter(|row| row.elapsed.is_some())
            .map(|row| row.name)
            .collect();
        assert_eq!(names, vec!["queue", "stf"]);
    }

    #[test]
    fn the_tail_extends_the_last_section_that_ran() {
        let base = Instant::now();
        let tail_end = base + Duration::from_millis(110);

        // Lean: the last section is fc_head.
        let mut lean = ImportTimings::default();
        (lean.stf_start, lean.stf_end) = pair(base, 0, 90);
        (lean.db_write_start, lean.db_write_end) = pair(base, 90, 10);
        (lean.fc_head_start, lean.fc_head_end) = pair(base, 100, 5);
        lean.absorb_tail(tail_end);
        assert_eq!(
            lean.fc_head_end,
            Some(tail_end),
            "lean charges it to fc_head"
        );
        assert_eq!(
            lean.db_write_end,
            Some(base + Duration::from_millis(100)),
            "the sections before it are untouched"
        );

        // Beacon: the last section is block_atts, and there is no db_write or
        // fc_head to confuse it with.
        let mut beacon = ImportTimings::default();
        (beacon.store_start, beacon.store_end) = pair(base, 0, 90);
        (beacon.block_atts_start, beacon.block_atts_end) = pair(base, 90, 15);
        beacon.absorb_tail(tail_end);
        assert_eq!(beacon.block_atts_end, Some(tail_end));
        assert_eq!(beacon.store_end, Some(base + Duration::from_millis(90)));

        // A beacon import that failed in `on_block`: the tail extends `store`.
        let mut failed = ImportTimings::default();
        (failed.store_start, failed.store_end) = pair(base, 0, 90);
        failed.absorb_tail(tail_end);
        assert_eq!(failed.store_end, Some(tail_end));
    }

    fn row_elapsed(timings: &ImportTimings, name: &str) -> Option<Duration> {
        timings
            .rows()
            .into_iter()
            .find(|row| row.name == name)
            .and_then(|row| row.elapsed)
    }

    #[test]
    fn the_store_row_excludes_the_writer_wait() {
        let base = Instant::now();
        let mut timings = ImportTimings::default();
        (timings.store_start, timings.store_end) = pair(base, 0, 90);
        (timings.writer_wait_start, timings.writer_wait_end) = pair(base, 60, 30);

        assert_eq!(
            row_elapsed(&timings, "store"),
            Some(Duration::from_millis(60))
        );
        assert_eq!(
            row_elapsed(&timings, "writer_wait"),
            Some(Duration::from_millis(30))
        );
        let present: Vec<&str> = timings
            .rows()
            .into_iter()
            .filter(|row| row.elapsed.is_some())
            .map(|row| row.name)
            .collect();
        assert_eq!(present, vec!["store", "writer_wait"]);
    }

    #[test]
    fn an_absent_writer_wait_leaves_store_unchanged() {
        let base = Instant::now();
        let mut timings = ImportTimings::default();
        (timings.store_start, timings.store_end) = pair(base, 0, 90);

        assert_eq!(
            row_elapsed(&timings, "store"),
            Some(Duration::from_millis(90))
        );
        assert_eq!(row_elapsed(&timings, "writer_wait"), None);
    }

    #[test]
    fn an_overlapped_transition_is_charged_to_cl_and_not_to_el_wait() {
        // 5 ms building the request, a 70 ms transition while it is in flight,
        // 30 ms more waiting for the answer, then 20 ms of import. The
        // el_wait row keeps the 35 ms the transition did not hide, building
        // the request included, and cl has the 70 ms.
        let base = Instant::now();
        let mut timings = ImportTimings::default();
        (timings.engine_start, timings.engine_end) = pair(base, 0, 105);
        (timings.cl_start, timings.cl_end) = pair(base, 5, 70);
        (timings.store_start, timings.store_end) = pair(base, 105, 20);

        assert_eq!(
            row_elapsed(&timings, "el_wait"),
            Some(Duration::from_millis(35))
        );
        assert_eq!(row_elapsed(&timings, "cl"), Some(Duration::from_millis(70)));
        assert_eq!(
            row_elapsed(&timings, "store"),
            Some(Duration::from_millis(20))
        );
        let rows: Duration = timings
            .rows()
            .into_iter()
            .filter_map(|row| row.elapsed)
            .sum();
        assert_eq!(
            rows,
            Duration::from_millis(125),
            "the rows still tile the span, building the request included"
        );
    }

    #[test]
    fn an_engine_question_with_no_transition_is_all_el_wait() {
        // A request sent, but nothing computed meanwhile (the block failed a
        // guard the speculation shares with `on_block`): every moment of the
        // question is the wait's, none of it disappears.
        let base = Instant::now();
        let mut timings = ImportTimings::default();
        (timings.engine_start, timings.engine_end) = pair(base, 0, 40);

        assert_eq!(
            row_elapsed(&timings, "el_wait"),
            Some(Duration::from_millis(40))
        );
        assert_eq!(row_elapsed(&timings, "cl"), None);
    }

    #[test]
    fn a_held_block_still_reports_its_transition() {
        // No verdict: the 70 ms transition ran, then 300 ms of waiting, then
        // the block was held without reaching `on_block`.
        let base = Instant::now();
        let mut timings = ImportTimings::default();
        (timings.cl_start, timings.cl_end) = pair(base, 0, 70);
        (timings.engine_start, timings.engine_end) = pair(base, 0, 370);

        assert_eq!(row_elapsed(&timings, "cl"), Some(Duration::from_millis(70)));
        assert_eq!(
            row_elapsed(&timings, "el_wait"),
            Some(Duration::from_millis(300))
        );
    }

    #[test]
    fn an_engine_with_nothing_to_wait_for_is_a_recorded_zero() {
        // No request sent: the row is present and zero, so every beacon block
        // observes it, and the transition computed after it is all `cl`.
        let base = Instant::now();
        let mut timings = ImportTimings::default();
        (timings.engine_start, timings.engine_end) = (Some(base), Some(base));
        (timings.cl_start, timings.cl_end) = pair(base, 0, 70);
        (timings.store_start, timings.store_end) = pair(base, 70, 5);

        assert_eq!(row_elapsed(&timings, "el_wait"), Some(Duration::ZERO));
        assert_eq!(row_elapsed(&timings, "cl"), Some(Duration::from_millis(70)));
        assert_eq!(
            row_elapsed(&timings, "store"),
            Some(Duration::from_millis(5))
        );
    }

    #[test]
    fn a_writer_wait_longer_than_store_saturates_store_to_zero() {
        let base = Instant::now();
        let mut timings = ImportTimings::default();
        (timings.store_start, timings.store_end) = pair(base, 0, 10);
        (timings.writer_wait_start, timings.writer_wait_end) = pair(base, 0, 25);

        assert_eq!(row_elapsed(&timings, "store"), Some(Duration::ZERO));
        assert_eq!(
            row_elapsed(&timings, "writer_wait"),
            Some(Duration::from_millis(25))
        );
    }

    #[test]
    fn the_tail_of_an_import_that_ran_nothing_lands_nowhere() {
        // A re-delivered block whose post-state the store already held runs no
        // section at all, so there is nothing for the tail to extend and it
        // must not invent one.
        let mut timings = ImportTimings::default();
        timings.absorb_tail(Instant::now());
        assert!(timings.rows().into_iter().all(|row| row.elapsed.is_none()));
    }

    #[test]
    fn every_row_is_a_declared_phase_label() {
        let rows: Vec<&str> = ImportTimings::default()
            .rows()
            .into_iter()
            .map(|row| row.name)
            .collect();
        assert_eq!(
            rows,
            crate::metrics::BLOCK_IMPORT_PHASES,
            "the tree's sections and the metric's per-block `phase` labels are the same list \
             in the same order: a row added to one without the other either logs a section no \
             dashboard can find or declares a series nothing writes"
        );
    }

    #[test]
    fn a_locally_built_block_is_logged_but_not_measured() {
        let local = ImportTimings::default();
        assert_eq!(local.source_label(), None, "nothing to compare it against");
        assert_eq!(local.source_name(), "local", "still worth printing");
    }

    #[test]
    fn a_deferred_block_never_reaches_the_metric_as_its_own_source() {
        // `Handler<NewBlock>` resolves the re-delivery back to the source the
        // block first arrived on, so this state should not occur; if it ever
        // does, it must not open a third series.
        let deferred = ImportTimings {
            source: Some(BlockSource::Deferred),
            ..ImportTimings::default()
        };
        assert_eq!(deferred.source_label(), None);
        assert_eq!(deferred.source_name(), "deferred");
    }

    #[test]
    fn a_held_block_does_not_charge_its_wait_to_guards_as_well() {
        let base = Instant::now();
        let mut timings = ImportTimings::default();
        (timings.decode_start, timings.decode_end) = pair(base, 0, 1);
        // First pass: guards ran, then the block was held for its parent.
        (timings.guards_start, timings.guards_end) = pair(base, 1, 2);
        (timings.parent_wait_start, timings.parent_wait_end) = pair(base, 3, 8_000);
        // Second pass re-marks guards from scratch rather than keeping the
        // first pass's start, which would otherwise span the whole hold.
        (timings.guards_start, timings.guards_end) = pair(base, 8_003, 2);
        (timings.stf_start, timings.stf_end) = pair(base, 8_005, 90);

        let rows: Vec<(&str, u128)> = timings
            .rows()
            .into_iter()
            .filter_map(|row| row.elapsed.map(|d| (row.name, d.as_millis())))
            .collect();
        assert!(
            rows.contains(&("guards", 2)),
            "guards is one pass's worth, not the span across the hold: {rows:?}"
        );
        assert!(rows.contains(&("parent_wait", 8_000)));
        let total: u128 = rows.iter().map(|(_, ms)| ms).sum();
        assert!(
            total <= 8_095,
            "the sections must not sum past the end-to-end span: {rows:?}"
        );
    }

    #[test]
    fn only_a_finished_import_reports_a_total() {
        let base = Instant::now();
        let mut timings = ImportTimings {
            source: Some(BlockSource::Gossip),
            ..ImportTimings::default()
        };
        (timings.decode_start, timings.decode_end) = pair(base, 0, 3);
        (timings.columns_wait_start, timings.columns_wait_end) = pair(base, 3, 4_000);

        let mut held = report(timings);
        held.outcome = "held";
        assert!(
            held.end_to_end().is_some(),
            "the span exists and the log prints it"
        );
        // What `observe` does with it is the point: a held block publishes its
        // sections and no total, which is what keeps a four-second wait out of
        // the import-cost percentiles without an `outcome` label.
        assert_ne!(held.outcome, "imported");
    }

    #[test]
    fn renders_a_tree_with_the_slowest_section_marked() {
        let base = Instant::now();
        let mut timings = ImportTimings {
            source: Some(BlockSource::Gossip),
            ..ImportTimings::default()
        };
        (timings.decode_start, timings.decode_end) = pair(base, 0, 3);
        (timings.queue_start, timings.queue_end) = pair(base, 3, 18);
        (timings.verify_crypto_start, timings.verify_crypto_end) = pair(base, 21, 609);
        (timings.stf_start, timings.stf_end) = pair(base, 630, 94);

        let lines = report(timings).lines();
        assert_eq!(lines.len(), 4, "one line per section that ran");
        assert!(lines[0].contains("decode"), "sections keep timeline order");
        assert!(
            lines[0].starts_with("  |-"),
            "every line but the last branches"
        );
        assert!(
            lines[3].starts_with("  `-"),
            "the last line closes the tree"
        );
        assert!(
            lines[2].contains("verify_crypto") && lines[2].ends_with("<< BOTTLENECK"),
            "the slowest section is the marked one, got: {}",
            lines[2]
        );
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.contains("BOTTLENECK"))
                .count(),
            1,
            "exactly one section is marked"
        );
    }

    #[test]
    fn a_report_with_nothing_to_say_renders_nothing() {
        assert!(report(ImportTimings::default()).lines().is_empty());
    }

    fn at(base: Instant, ms: u64) -> Option<Instant> {
        Some(base + Duration::from_millis(ms))
    }

    fn stages(report: &BlockImportReport) -> Vec<&'static str> {
        report
            .telemetry_events()
            .iter()
            .map(|event| event.stage)
            .collect()
    }

    /// A gossip beacon block that waited for nothing, with an execution client.
    fn beacon_gossip(base: Instant) -> ImportTimings {
        ImportTimings {
            source: Some(BlockSource::Gossip),
            decode_start: Some(base),
            decode_end: at(base, 1),
            queue_start: at(base, 1),
            queue_end: at(base, 2),
            guards_start: at(base, 2),
            guards_end: at(base, 3),
            da_check_start: at(base, 3),
            da_check_end: at(base, 4),
            engine_start: at(base, 4),
            engine_end: at(base, 40),
            engine_answer: Some(EngineAnswer {
                sent: base + Duration::from_millis(4),
                answered: base + Duration::from_millis(40),
                verdict: "Valid",
            }),
            store_start: at(base, 40),
            store_end: at(base, 45),
            block_atts_start: at(base, 45),
            block_atts_end: at(base, 46),
            ..ImportTimings::default()
        }
    }

    #[test]
    fn every_stage_is_a_section_start_or_end() {
        let base = Instant::now();
        let report = report(beacon_gossip(base));

        assert_eq!(
            stages(&report),
            [
                "import_start",
                "decode_start",
                "decode_end",
                "queue_start",
                "queue_end",
                "guards_start",
                "guards_end",
                "da_check_start",
                "da_check_end",
                "store_start",
                "store_end",
                "block_atts_start",
                // Beacon's `fc_head` pair waits for the head recomputation,
                // which is per arrival: `CascadeTelemetry` writes it.
                "block_atts_end",
                "el_start",
                "el_end",
                "import_end",
            ]
        );
        let events = report.telemetry_events();
        assert!(events.iter().all(|event| event.source == "gossip"
            && event.slot == 12_345
            && event.column_index.is_none()));
        assert_eq!(events[0].at, base, "arrival is the wire, not the hand-off");
        let verdict = events.iter().find(|event| event.stage == "el_end").unwrap();
        assert_eq!(verdict.verdict, Some("Valid"));
        assert_eq!(verdict.at, base + Duration::from_millis(40));
        let end = events.last().unwrap();
        assert_eq!(end.verdict, Some("Imported"));
        assert_eq!(end.at, base + Duration::from_millis(46), "the last instant");
    }

    /// The rows bracket the request, not the `engine` section: that section
    /// is the time the import waited, which need not be the request's own
    /// round trip (one overlapped by other work waits less than it lasts).
    #[test]
    fn the_engine_rows_bracket_the_request_not_the_wait() {
        let base = Instant::now();
        let report = report(ImportTimings {
            engine_start: at(base, 30),
            engine_end: at(base, 30),
            engine_answer: Some(EngineAnswer {
                sent: base + Duration::from_millis(4),
                answered: base + Duration::from_millis(20),
                verdict: "Valid",
            }),
            ..beacon_gossip(base)
        });

        let events = report.telemetry_events();
        let at_of = |stage| {
            events
                .iter()
                .find(|event| event.stage == stage)
                .map(|event| event.at)
        };
        assert_eq!(at_of("el_start"), at(base, 4));
        assert_eq!(at_of("el_end"), at(base, 20));
    }

    /// The transition computed ahead of `on_block` gets rows of its own,
    /// ahead of `store_start`: `store_start`..`store_end` holds only the rest
    /// of the import, so without them a reader of the rows loses the
    /// transition itself.
    #[test]
    fn an_overlapped_transition_writes_its_own_rows() {
        let base = Instant::now();
        let report = report(ImportTimings {
            cl_start: at(base, 5),
            cl_end: at(base, 35),
            speculation: Some(SpeculationOutcome::Used),
            ..beacon_gossip(base)
        });

        let stages = stages(&report);
        let position = |name| stages.iter().position(|stage| *stage == name);
        let (Some(cl_start), Some(cl_end), Some(store_start)) = (
            position("cl_start"),
            position("cl_end"),
            position("store_start"),
        ) else {
            panic!("missing a transition row: {stages:?}");
        };
        assert!(cl_start < cl_end && cl_end < store_start, "{stages:?}");

        let events = report.telemetry_events();
        let at_of = |stage| {
            events
                .iter()
                .find(|event| event.stage == stage)
                .map(|event| event.at)
        };
        assert_eq!(at_of("cl_start"), at(base, 5));
        assert_eq!(at_of("cl_end"), at(base, 35));
    }

    /// A speculation the import discarded is written too, as the log line's
    /// `cl` row is: an `INVALID` verdict fails the block after a second
    /// transition, and both are state-transition work it paid for.
    #[test]
    fn a_discarded_speculation_is_written_with_the_failed_import() {
        let base = Instant::now();
        let mut failed = report(ImportTimings {
            cl_start: at(base, 5),
            cl_end: at(base, 35),
            speculation: Some(SpeculationOutcome::DiscardedInvalidated),
            ..beacon_gossip(base)
        });
        failed.outcome = "failed";

        let stages = stages(&failed);
        for name in ["cl_start", "cl_end", "store_start", "store_end"] {
            assert!(stages.contains(&name), "missing {name}: {stages:?}");
        }
    }

    #[test]
    fn a_fetched_block_starts_at_its_hand_off() {
        let base = Instant::now();
        let fetched = report(ImportTimings {
            source: Some(BlockSource::Sync),
            decode_start: None,
            decode_end: None,
            ..beacon_gossip(base)
        });

        assert_eq!(
            stages(&fetched)[..3],
            ["import_start", "queue_start", "queue_end"]
        );
        let events = fetched.telemetry_events();
        assert_eq!(events[0].at, base + Duration::from_millis(1));
        assert!(events.iter().all(|event| event.source == "sync"));
    }

    #[test]
    fn a_failed_import_ends_with_its_outcome() {
        let base = Instant::now();
        let mut failed = report(beacon_gossip(base));
        failed.outcome = "failed";

        let events = failed.telemetry_events();
        let stages: Vec<_> = events.iter().map(|event| event.stage).collect();
        for name in ["store_end", "block_atts_end"] {
            assert!(stages.contains(&name), "missing {name}");
        }
        let end = events.last().unwrap();
        assert_eq!(end.stage, "import_end");
        assert_eq!(end.verdict, Some("Failed"));
        assert_eq!(
            end.at,
            base + Duration::from_millis(46),
            "the last instant recorded"
        );
    }

    #[test]
    fn a_held_pass_writes_nothing() {
        let mut held = report(beacon_gossip(Instant::now()));
        held.outcome = "held";
        assert!(held.telemetry_events().is_empty());
    }

    /// Lean's store reports a block it already holds as imported, with only
    /// the guards marked: a re-delivery, not a second import.
    #[test]
    fn a_block_already_imported_writes_nothing() {
        let base = Instant::now();
        let redelivered = report(ImportTimings {
            source: Some(BlockSource::Gossip),
            decode_start: Some(base),
            decode_end: at(base, 1),
            queue_start: at(base, 1),
            queue_end: at(base, 2),
            guards_start: at(base, 2),
            guards_end: at(base, 3),
            // What `absorb_store` copies in from the store's early return.
            preamble_start: at(base, 3),
            preamble_end: at(base, 3),
            ..ImportTimings::default()
        });
        assert!(!redelivered.imported_here());
        assert!(redelivered.telemetry_events().is_empty());
    }

    #[test]
    fn a_source_the_histogram_skips_writes_nothing() {
        let local = report(ImportTimings {
            source: None,
            ..beacon_gossip(Instant::now())
        });
        assert!(local.telemetry_events().is_empty());
    }

    #[test]
    fn no_execution_client_means_no_el_rows() {
        let no_engine = report(ImportTimings {
            engine_answer: None,
            ..beacon_gossip(Instant::now())
        });
        let stages = stages(&no_engine);
        assert!(!stages.contains(&"el_start") && !stages.contains(&"el_end"));
    }

    #[test]
    fn a_lean_block_writes_its_own_head_update() {
        let base = Instant::now();
        let lean = report(ImportTimings {
            source: Some(BlockSource::Gossip),
            decode_start: Some(base),
            decode_end: at(base, 1),
            queue_start: at(base, 1),
            queue_end: at(base, 2),
            verify_crypto_start: at(base, 2),
            verify_crypto_end: at(base, 30),
            stf_start: at(base, 30),
            stf_end: at(base, 35),
            fc_head_start: at(base, 35),
            fc_head_end: at(base, 36),
            ..ImportTimings::default()
        });

        let events = lean.telemetry_events();
        let head = events
            .iter()
            .find(|event| event.stage == "fc_head_end")
            .unwrap();
        assert_eq!(head.at, base + Duration::from_millis(36));
        assert!(
            events
                .iter()
                .all(|event| event.verdict.is_none() || event.stage == "import_end")
        );
    }

    fn arrival_cascade(base: Instant) -> CascadeTimings {
        CascadeTimings {
            source: Some(BlockSource::Gossip),
            cascade_start: Some(base),
            cascade_end: at(base, 50),
            head_start: at(base, 50),
            head_end: at(base, 52),
            fcu_start: at(base, 52),
            fcu_end: at(base, 60),
            head_ok: true,
            ..CascadeTimings::default()
        }
    }

    #[test]
    fn an_imported_arrival_files_its_rows_and_every_import_gets_the_head() {
        let base = Instant::now();
        let arriving = H256::repeat_byte(3);
        let child = H256::repeat_byte(4);
        let telemetry = CascadeTelemetry {
            arrival: Some((7, arriving)),
            imported: vec![(7, arriving, "gossip"), (8, child, "sync")],
        };

        let events = telemetry.events(&arrival_cascade(base), |_| true);
        let rows: Vec<_> = events
            .iter()
            .map(|event| (event.stage, event.slot, event.block_root, event.source))
            .collect();
        assert_eq!(
            rows,
            [
                ("cascade_start", 7, [3; 32], "gossip"),
                ("cascade_end", 7, [3; 32], "gossip"),
                ("get_head_start", 7, [3; 32], "gossip"),
                ("get_head_end", 7, [3; 32], "gossip"),
                ("fcu_start", 7, [3; 32], "gossip"),
                ("fcu_end", 7, [3; 32], "gossip"),
                ("fc_head_start", 7, [3; 32], "gossip"),
                ("fc_head_end", 7, [3; 32], "gossip"),
                ("fc_head_start", 8, [4; 32], "sync"),
                ("fc_head_end", 8, [4; 32], "sync"),
            ]
        );
        let head_end = base + Duration::from_millis(52);
        assert!(
            events
                .iter()
                .filter(|event| event.stage == "fc_head_end")
                .all(|event| event.at == head_end)
        );
    }

    /// A re-delivered block the store already holds reports imported without
    /// running anything: no arrival rows under it. A child it released and
    /// that did import still gets the head that included it.
    #[test]
    fn a_re_delivered_arrival_files_nothing_under_itself() {
        let base = Instant::now();
        let telemetry = CascadeTelemetry {
            arrival: Some((7, H256::repeat_byte(3))),
            imported: vec![(8, H256::repeat_byte(4), "gossip")],
        };

        let events = telemetry.events(&arrival_cascade(base), |_| true);
        assert_eq!(
            events
                .iter()
                .map(|event| (event.stage, event.slot))
                .collect::<Vec<_>>(),
            [("fc_head_start", 8), ("fc_head_end", 8)]
        );
    }

    /// A block the cascade imported onto a branch the new head does not
    /// include never became attestable, so only the head's chain gets the
    /// rows.
    #[test]
    fn a_block_off_the_new_head_is_not_attestable() {
        let base = Instant::now();
        let canonical = H256::repeat_byte(3);
        let side_fork = H256::repeat_byte(4);
        let telemetry = CascadeTelemetry {
            arrival: Some((7, side_fork)),
            imported: vec![(7, canonical, "sync"), (7, side_fork, "gossip")],
        };

        let on_head: Vec<_> = telemetry
            .events(&arrival_cascade(base), |root| *root == canonical)
            .into_iter()
            .filter(|event| event.stage == "fc_head_end")
            .map(|event| event.block_root)
            .collect();
        assert_eq!(on_head, [[3; 32]]);
    }

    /// A head computation that failed still spent its time, so the arrival's
    /// `get_head` rows stay, but nothing became attestable at it.
    #[test]
    fn a_failed_head_computation_makes_nothing_attestable() {
        let base = Instant::now();
        let telemetry = CascadeTelemetry {
            arrival: Some((7, H256::repeat_byte(3))),
            imported: vec![(7, H256::repeat_byte(3), "gossip")],
        };
        let failed = CascadeTimings {
            head_ok: false,
            ..arrival_cascade(base)
        };

        let stages: Vec<_> = telemetry
            .events(&failed, |_| true)
            .iter()
            .map(|event| event.stage)
            .collect();
        assert!(stages.contains(&"get_head_end"));
        assert!(!stages.contains(&"fc_head_end"));
    }

    /// Lean has no per-arrival head recomputation: its `fc_head` pair comes
    /// with the block's own rows, so none is written here.
    #[test]
    fn a_lean_cascade_writes_no_head_rows() {
        let base = Instant::now();
        let lean = CascadeTimings {
            source: Some(BlockSource::Gossip),
            cascade_start: Some(base),
            cascade_end: at(base, 40),
            prune_start: at(base, 40),
            prune_end: at(base, 41),
            ..CascadeTimings::default()
        };
        let telemetry = CascadeTelemetry {
            arrival: Some((7, H256::repeat_byte(3))),
            imported: vec![(7, H256::repeat_byte(3), "gossip")],
        };
        assert_eq!(
            telemetry
                .events(&lean, |_| true)
                .iter()
                .map(|event| event.stage)
                .collect::<Vec<_>>(),
            ["cascade_start", "cascade_end", "prune_start", "prune_end"]
        );
    }

    fn report(timings: ImportTimings) -> BlockImportReport {
        BlockImportReport {
            slot: 12_345,
            block_root: H256::ZERO,
            attestations: 42,
            outcome: "imported",
            slot_offset_ms: Some(2_812),
            timings,
        }
    }
}
