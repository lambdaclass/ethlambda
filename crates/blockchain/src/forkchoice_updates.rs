//! Single ordered sender task for `engine_forkchoiceUpdated`.
//!
//! Every `forkchoiceUpdated` call in the node (head announcements from the
//! chain actor, early payload builds prepared ahead of a slot, and
//! on-demand payload builds from Beacon API block production) passes through
//! this task so the execution client observes a single serialized stream of
//! calls, never overlapping or out-of-order retries from competing tasks.
//!
//! The chain actor never awaits `forkchoiceUpdated`. It writes the latest
//! [`Announcement`] into a [`watch`] channel and continues processing blocks
//! and ticks. This task sends the newest state, drops superseded updates
//! between retry attempts (never cancelling an in-flight single attempt),
//! posts verdicts back to the actor as [`ForkchoiceAnswered`] messages, and
//! serializes block-production build requests from [`ForkchoiceUpdates`],
//! refusing any whose head has already moved with [`BuildRefused::HeadMoved`].

use std::time::{Duration, Instant};

use ethlambda_engine::building::PayloadId;
use ethlambda_engine::client::{BACKOFF_MULTIPLIER, ENGINE_INITIAL_BACKOFF, ENGINE_MAX_ATTEMPTS};
use ethlambda_engine::{
    CustodyColumns, EngineClient, EngineError, ForkchoiceCall, ForkchoiceStateV1,
    ForkchoiceUpdatedResponse, PayloadStatusV1,
};
use ethlambda_storage::Store;
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::fork_choice::PayloadStatus;
use ethlambda_types::beacon::primitives::Slot;
use ethlambda_types::primitives::H256;
use spawned_concurrency::message::Message;
use spawned_concurrency::tasks::ActorRef;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::BlockChainServer;
use crate::payload_attributes::{BuildAttributes, PreparedPayloads};

/// Bounded capacity for concurrent block-production build requests waiting on
/// the ordered sender task.
const BUILD_REQUEST_CAPACITY: usize = 16;

/// Arrival-scope timing metadata carried from `BlockChainServer::on_block` to
/// the sender task so `lean_block_import_phase_seconds{phase="fcu"}` and
/// ClickHouse `fcu_start`/`fcu_end` rows are recorded when the announcement's
/// `forkchoiceUpdated` finishes off the actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FcuTag {
    pub(crate) source: &'static str,
    /// `(slot, block_root)` of the arriving block when that block itself was
    /// imported in the cascade; `None` emits the Prometheus phase observation
    /// without ClickHouse arrival rows.
    pub(crate) row: Option<(u64, H256)>,
}

/// An early payload build held by the actor to ride on the next
/// `forkchoiceUpdated` announcement for its head.
#[derive(Debug, Clone)]
pub(crate) struct HeldBuild {
    pub(crate) id: u64,
    pub(crate) proposal_slot: Slot,
    pub(crate) parent_hash: H256,
    pub(crate) build_on_full: Option<bool>,
    pub(crate) attributes: BuildAttributes,
    pub(crate) deadline: Instant,
}

/// The latest forkchoice state published by the chain actor into the watch
/// channel.
#[derive(Debug, Clone)]
pub(crate) struct Announcement {
    pub(crate) seq: u64,
    pub(crate) head_root: H256,
    pub(crate) head_slot: u64,
    pub(crate) head_payload_status: Option<PayloadStatus>,
    pub(crate) state: ForkchoiceStateV1,
    pub(crate) gloas: bool,
    pub(crate) build: Option<HeldBuild>,
    pub(crate) arrival: Option<FcuTag>,
}

/// Verdict and build-attempt bookkeeping posted back to [`BlockChainServer`]
/// after a `forkchoiceUpdated` call completes on the sender task.
pub(crate) struct ForkchoiceAnswered {
    pub(crate) head_root: H256,
    pub(crate) head_slot: u64,
    pub(crate) head_hash: H256,
    /// `None` when the call failed.
    pub(crate) status: Option<PayloadStatusV1>,
    pub(crate) build_attempted: Option<u64>,
    /// The newest [`Announcement`] this settles, answered or given up on.
    /// `None` for a build request that covered no announcement.
    pub(crate) seq: Option<u64>,
}

impl Message for ForkchoiceAnswered {
    type Result = ();
}

/// Why a Beacon API block-production build request could not start a payload
/// build through the ordered forkchoice sender task.
#[derive(Debug, thiserror::Error)]
pub enum BuildRefused {
    /// The canonical head (or on gloas its payload status) moved before the
    /// request could be sent or retried.
    #[error("head moved before payload build could be started")]
    HeadMoved,
    /// The execution client failed to answer or refused the call.
    #[error(transparent)]
    Engine(#[from] EngineError),
    /// The ordered sender task is not running or has shut down.
    #[error("forkchoice sender task is unavailable")]
    Unavailable,
}

struct BuildRequest {
    head_root: H256,
    expected_head_payload_status: Option<PayloadStatus>,
    forkchoice: ForkchoiceStateV1,
    attributes: BuildAttributes,
    reply: oneshot::Sender<Result<(PayloadStatusV1, Option<PayloadId>), BuildRefused>>,
}

/// Handle held by Beacon API block production to route `forkchoiceUpdated`
/// with payload attributes through the single ordered sender task.
#[derive(Clone)]
pub struct ForkchoiceUpdates {
    requests: mpsc::Sender<BuildRequest>,
}

/// Receiver side of [`channel`], handed once to [`crate::BlockChain::spawn_beacon`]
/// so the HTTP server can be constructed before the chain actor spawns.
pub struct ForkchoiceInbox {
    requests: mpsc::Receiver<BuildRequest>,
}

/// Create a paired handle and inbox for the ordered forkchoice sender task.
pub fn channel() -> (ForkchoiceUpdates, ForkchoiceInbox) {
    let (tx, rx) = mpsc::channel(BUILD_REQUEST_CAPACITY);
    (
        ForkchoiceUpdates { requests: tx },
        ForkchoiceInbox { requests: rx },
    )
}

impl ForkchoiceUpdates {
    /// Request a payload build through the ordered sender task.
    ///
    /// Refuses with [`BuildRefused::HeadMoved`] if the store's head moved off
    /// `head_root` (or, when `expected_head_payload_status` is `Some`, if the
    /// head's payload status changed) before the attempt or between retries.
    pub async fn start_build(
        &self,
        head_root: H256,
        expected_head_payload_status: Option<PayloadStatus>,
        forkchoice: ForkchoiceStateV1,
        attributes: BuildAttributes,
    ) -> Result<(PayloadStatusV1, Option<PayloadId>), BuildRefused> {
        let (reply, rx) = oneshot::channel();
        self.requests
            .send(BuildRequest {
                head_root,
                expected_head_payload_status,
                forkchoice,
                attributes,
                reply,
            })
            .await
            .map_err(|_| BuildRefused::Unavailable)?;
        rx.await.map_err(|_| BuildRefused::Unavailable)?
    }

    /// Spawn a standalone ordered sender task with no chain actor attached,
    /// for Beacon API routers exercised in tests without a full
    /// [`crate::BlockChain`].
    ///
    /// The task exits cleanly as soon as the last [`ForkchoiceUpdates`] clone
    /// is dropped.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn standalone(
        engine: EngineClient,
        store: Store,
        custody_columns: Option<CustodyColumns>,
    ) -> Self {
        let (updates, inbox) = channel();
        let (watch_tx, watch_rx) = watch::channel(None);
        drop(watch_tx);
        let task = ForkchoiceTask::new(
            engine,
            store,
            custody_columns,
            PreparedPayloads::default(),
            watch_rx,
            inbox,
            None,
            CancellationToken::new(),
            ENGINE_INITIAL_BACKOFF,
        );
        tokio::spawn(task.run());
        updates
    }
}

/// Owned lifecycle handle for the background sender task held by
/// [`crate::BlockChain`].
pub(crate) struct ForkchoiceTaskHandle {
    shutdown: CancellationToken,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl ForkchoiceTaskHandle {
    /// Wait for the sender task to drain once its channels close, cancelling
    /// and aborting it if an in-flight call outlives `timeout`.
    pub(crate) async fn shutdown(&mut self, timeout: Duration) {
        let Some(mut join) = self.join.take() else {
            return;
        };
        tokio::select! {
            _ = &mut join => {}
            _ = tokio::time::sleep(timeout) => {
                warn!(
                    timeout_secs = timeout.as_secs(),
                    "Timed out waiting for the forkchoice sender task to drain; cancelling"
                );
                self.shutdown.cancel();
                join.abort();
                let _ = join.await;
            }
        }
    }
}

impl Drop for ForkchoiceTaskHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

/// Spawn the single ordered sender task owned by [`crate::BlockChain`].
pub(crate) fn spawn(
    engine: EngineClient,
    store: Store,
    custody: Option<CustodyColumns>,
    prepared: PreparedPayloads,
    announcements: watch::Receiver<Option<Announcement>>,
    inbox: ForkchoiceInbox,
    actor: ActorRef<BlockChainServer>,
) -> ForkchoiceTaskHandle {
    let shutdown = CancellationToken::new();
    let task = ForkchoiceTask::new(
        engine,
        store,
        custody,
        prepared,
        announcements,
        inbox,
        Some(actor),
        shutdown.clone(),
        ENGINE_INITIAL_BACKOFF,
    );
    let join = tokio::spawn(task.run());
    ForkchoiceTaskHandle {
        shutdown,
        join: Some(join),
    }
}

#[cfg(test)]
pub(crate) fn spawn_without_actor_for_test(
    engine: EngineClient,
    store: Store,
    custody: Option<CustodyColumns>,
    announcements: watch::Receiver<Option<Announcement>>,
    inbox: ForkchoiceInbox,
) -> ForkchoiceTaskHandle {
    let shutdown = CancellationToken::new();
    let task = ForkchoiceTask::new(
        engine,
        store,
        custody,
        PreparedPayloads::default(),
        announcements,
        inbox,
        None,
        shutdown.clone(),
        ENGINE_INITIAL_BACKOFF,
    );
    let join = tokio::spawn(task.run());
    ForkchoiceTaskHandle {
        shutdown,
        join: Some(join),
    }
}

struct PlannedCall<'a> {
    state: ForkchoiceStateV1,
    build: Option<&'a HeldBuild>,
    gloas: bool,
    custody: Option<CustodyColumns>,
}

impl PlannedCall<'_> {
    fn version(&self) -> ForkchoiceCall<'_> {
        match self.build.map(|build| &build.attributes) {
            Some(BuildAttributes::V3(attributes)) => ForkchoiceCall::V3(Some(attributes)),
            Some(BuildAttributes::V4(attributes)) => {
                ForkchoiceCall::V4(Some(attributes), self.custody)
            }
            None if self.gloas => ForkchoiceCall::V4(None, self.custody),
            None => ForkchoiceCall::V3(None),
        }
    }
}

enum NextWork {
    Build(BuildRequest),
    Announce(Announcement),
}

enum AnnounceBackoff {
    Retry,
    Superseded(Announcement),
    Build(BuildRequest),
    Stop,
}

enum BuildBackoff {
    Retry,
    HeadMoved,
    Abort,
}

enum ReconcileOutcome {
    /// The request may proceed. Carries `Some(seq)` when an unseen same-head
    /// announcement carries no unstarted early build or arrival tag and can be
    /// subsumed once the request succeeds.
    Ready(Option<u64>),
    /// The store's head moved while reconciling the watch channel.
    HeadMoved,
}

struct ForkchoiceTask {
    engine: EngineClient,
    store: Store,
    custody: Option<CustodyColumns>,
    prepared: PreparedPayloads,
    announcements: watch::Receiver<Option<Announcement>>,
    requests: mpsc::Receiver<BuildRequest>,
    actor: Option<ActorRef<BlockChainServer>>,
    shutdown: CancellationToken,
    initial_backoff: Duration,
    watch_open: bool,
    requests_open: bool,
    last_seen_seq: u64,
    last_build_attempted: Option<u64>,
}

impl ForkchoiceTask {
    #[allow(clippy::too_many_arguments)]
    fn new(
        engine: EngineClient,
        store: Store,
        custody: Option<CustodyColumns>,
        prepared: PreparedPayloads,
        announcements: watch::Receiver<Option<Announcement>>,
        inbox: ForkchoiceInbox,
        actor: Option<ActorRef<BlockChainServer>>,
        shutdown: CancellationToken,
        initial_backoff: Duration,
    ) -> Self {
        Self {
            engine,
            store,
            custody,
            prepared,
            announcements,
            requests: inbox.requests,
            actor,
            shutdown,
            initial_backoff,
            watch_open: true,
            requests_open: true,
            last_seen_seq: 0,
            last_build_attempted: None,
        }
    }

    async fn run(mut self) {
        while let Some(work) = self.next_work().await {
            match work {
                NextWork::Build(req) => {
                    self.handle_build_request(req).await;
                }
                NextWork::Announce(ann) => self.announce_newest(ann).await,
            }
        }
    }

    async fn next_work(&mut self) -> Option<NextWork> {
        loop {
            if self.shutdown.is_cancelled() || (!self.watch_open && !self.requests_open) {
                return None;
            }
            if let Some(work) = self.poll_ready() {
                return Some(work);
            }
            if let Some(work) = self.wait_for_work().await {
                return Some(work);
            }
        }
    }

    fn poll_ready(&mut self) -> Option<NextWork> {
        if self.requests_open {
            match self.requests.try_recv() {
                Ok(req) => return Some(NextWork::Build(req)),
                Err(mpsc::error::TryRecvError::Disconnected) => self.requests_open = false,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
        }
        self.take_newer_announcement().map(NextWork::Announce)
    }

    async fn wait_for_work(&mut self) -> Option<NextWork> {
        if !self.watch_open && !self.requests_open {
            return None;
        }
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => None,
            req = self.requests.recv(), if self.requests_open => match req {
                Some(req) => Some(NextWork::Build(req)),
                None => {
                    self.requests_open = false;
                    None
                }
            },
            changed = self.announcements.changed(), if self.watch_open => match changed {
                Ok(()) => self.take_newer_announcement().map(NextWork::Announce),
                Err(_) => {
                    self.watch_open = false;
                    None
                }
            },
        }
    }

    fn take_newer_announcement(&mut self) -> Option<Announcement> {
        let ann = self.announcements.borrow_and_update().clone()?;
        if ann.seq > self.last_seen_seq {
            self.last_seen_seq = ann.seq;
            Some(ann)
        } else {
            None
        }
    }

    fn should_retry(&self, err: &EngineError) -> bool {
        !matches!(err, EngineError::Rpc { .. })
    }

    fn has_unstarted_build(&self, ann: &Announcement) -> bool {
        ann.build.as_ref().is_some_and(|build| {
            self.last_build_attempted != Some(build.id) && Instant::now() < build.deadline
        })
    }

    fn request_head_moved(&self, req: &BuildRequest) -> bool {
        if self.store.head().ok() != Some(req.head_root) {
            return true;
        }
        matches!(
            (req.expected_head_payload_status, self.store.head_payload_status()),
            (Some(expected), Some(current)) if expected != current
        )
    }

    fn announcement_payload_status_is_stale(&self, ann: &Announcement) -> bool {
        matches!(
            (ann.head_payload_status, self.store.head_payload_status()),
            (Some(announced), Some(current)) if announced != current
        )
    }

    fn refresh_request_checkpoints(
        &self,
        req: &mut BuildRequest,
        latest_ann: Option<&Announcement>,
    ) -> bool {
        let fresh = crate::payload_attributes::building_forkchoice_state(
            &self.store,
            req.head_root,
            req.forkchoice.head_block_hash,
        );
        let same_head_ann = latest_ann.filter(|ann| ann.head_root == req.head_root);
        let safe = if !fresh.safe_block_hash.is_zero() {
            Some(fresh.safe_block_hash)
        } else {
            same_head_ann
                .map(|ann| ann.state.safe_block_hash)
                .filter(|hash| !hash.is_zero())
        };
        let finalized = if !fresh.finalized_block_hash.is_zero() {
            Some(fresh.finalized_block_hash)
        } else {
            same_head_ann
                .map(|ann| ann.state.finalized_block_hash)
                .filter(|hash| !hash.is_zero())
        };
        if let Some(hash) = safe {
            req.forkchoice.safe_block_hash = hash;
        }
        if let Some(hash) = finalized {
            req.forkchoice.finalized_block_hash = hash;
        }
        !self.request_head_moved(req)
    }

    fn reconcile_announcement_for_request(&mut self, req: &mut BuildRequest) -> ReconcileOutcome {
        let pending = self.announcements.borrow_and_update().clone();
        if self.request_head_moved(req) || !self.refresh_request_checkpoints(req, pending.as_ref())
        {
            return ReconcileOutcome::HeadMoved;
        }
        let Some(ann) = pending else {
            return ReconcileOutcome::Ready(None);
        };
        if ann.seq <= self.last_seen_seq {
            return ReconcileOutcome::Ready(None);
        }
        if ann.head_root != req.head_root || self.announcement_payload_status_is_stale(&ann) {
            // `store.head()` and its payload status still match `req`, so this
            // unseen announcement is for an older head or stale gloas branch.
            // Consume it so it is never sent after this build request.
            self.last_seen_seq = ann.seq;
            return ReconcileOutcome::Ready(None);
        }
        let can_subsume = ann.state.head_block_hash == req.forkchoice.head_block_hash
            && ann.arrival.is_none()
            && !self.has_unstarted_build(&ann);
        ReconcileOutcome::Ready(can_subsume.then_some(ann.seq))
    }

    fn plan_announcement<'a>(&mut self, ann: &'a Announcement) -> (PlannedCall<'a>, Option<u64>) {
        let mut expired_build = None;
        let attached_build = match ann.build.as_ref() {
            Some(build) if self.last_build_attempted != Some(build.id) => {
                if Instant::now() < build.deadline {
                    Some(build)
                } else {
                    self.last_build_attempted = Some(build.id);
                    expired_build = Some(build.id);
                    warn!(
                        proposal_slot = build.proposal_slot,
                        head_root = %ShortRoot(&ann.head_root.0),
                        "The execution client did not start the next slot's payload build before the slot"
                    );
                    None
                }
            }
            _ => None,
        };
        let mut state = ann.state.clone();
        if let Some(build) = attached_build {
            state.head_block_hash = build.parent_hash;
        }
        let call = PlannedCall {
            state,
            build: attached_build,
            gloas: ann.gloas,
            custody: self.custody,
        };
        (call, expired_build)
    }

    async fn wait_announce_backoff(&mut self, deadline: tokio::time::Instant) -> AnnounceBackoff {
        loop {
            tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => return AnnounceBackoff::Stop,
                req = self.requests.recv(), if self.requests_open => match req {
                    Some(req) => return AnnounceBackoff::Build(req),
                    None => self.requests_open = false,
                },
                changed = self.announcements.changed(), if self.watch_open => match changed {
                    Ok(()) => {
                        if let Some(next) = self.take_newer_announcement() {
                            return AnnounceBackoff::Superseded(next);
                        }
                    }
                    Err(_) => {
                        self.watch_open = false;
                        return AnnounceBackoff::Stop;
                    }
                },
                _ = tokio::time::sleep_until(deadline) => {
                    return match self.take_newer_announcement() {
                        Some(next) => AnnounceBackoff::Superseded(next),
                        None => AnnounceBackoff::Retry,
                    };
                }
            }
        }
    }

    fn announcement_subsumed_by(&self, ann: &Announcement, sent: Option<(H256, H256)>) -> bool {
        sent == Some((ann.head_root, ann.state.head_block_hash))
            && ann.arrival.is_none()
            && !self.has_unstarted_build(ann)
    }

    async fn announce_newest(&mut self, initial: Announcement) {
        let mut current = Some(initial);
        let mut started = Instant::now();
        let (mut attempt, mut backoff) = (1, self.initial_backoff);
        let mut expired_build = None;

        while let Some(ann) = current.take() {
            let (planned, newly_expired) = self.plan_announcement(&ann);
            expired_build = expired_build.or(newly_expired);
            let answer = self
                .engine
                .forkchoice_updated_once(&planned.state, planned.version())
                .await;
            match answer {
                Err(err) if self.should_retry(&err) && attempt < ENGINE_MAX_ATTEMPTS => {
                    warn!(
                        attempt,
                        %err,
                        head_root = %ShortRoot(&ann.head_root.0),
                        "forkchoiceUpdated failed"
                    );
                    let deadline = tokio::time::Instant::now() + backoff;
                    match self.wait_announce_backoff(deadline).await {
                        AnnounceBackoff::Stop => return,
                        AnnounceBackoff::Superseded(next) => {
                            current = Some(next);
                            started = Instant::now();
                            (attempt, backoff, expired_build) = (1, self.initial_backoff, None);
                        }
                        AnnounceBackoff::Build(req) => {
                            let sent = self.handle_build_request(req).await;
                            if let Some(next) = self.take_newer_announcement() {
                                current = Some(next);
                                started = Instant::now();
                                (attempt, backoff, expired_build) = (1, self.initial_backoff, None);
                            } else if !self.announcement_subsumed_by(&ann, sent) {
                                current = Some(ann);
                                attempt += 1;
                                backoff *= BACKOFF_MULTIPLIER;
                            } else {
                                // The build request already posted the verdict
                                // for this head: only the number is left to
                                // report.
                                self.notify_actor(ForkchoiceAnswered {
                                    head_root: ann.head_root,
                                    head_slot: ann.head_slot,
                                    head_hash: ann.state.head_block_hash,
                                    status: None,
                                    build_attempted: None,
                                    seq: Some(ann.seq),
                                });
                            }
                        }
                        AnnounceBackoff::Retry => {
                            current = Some(ann);
                            attempt += 1;
                            backoff *= BACKOFF_MULTIPLIER;
                        }
                    }
                }
                answer => {
                    self.finish_announcement(
                        &ann,
                        &planned,
                        expired_build.take(),
                        answer,
                        started,
                        Instant::now(),
                    );
                }
            }
        }
    }

    fn record_early_build_outcome(
        &self,
        build: &HeldBuild,
        head_root: ShortRoot<'_>,
        answer: &Result<ForkchoiceUpdatedResponse, EngineError>,
    ) {
        match answer {
            Ok(response) => match response.payload_id {
                Some(payload_id) => {
                    info!(
                        proposal_slot = build.proposal_slot,
                        %head_root,
                        build_on_full = ?build.build_on_full,
                        "Started the next slot's payload build"
                    );
                    self.prepared.insert(
                        build.proposal_slot,
                        build.parent_hash,
                        build.attributes.clone(),
                        payload_id,
                    );
                }
                None => {
                    warn!(
                        proposal_slot = build.proposal_slot,
                        %head_root,
                        status = ?response.payload_status.status,
                        "The execution client declined to start the next slot's payload build"
                    );
                }
            },
            Err(err) => {
                warn!(
                    proposal_slot = build.proposal_slot,
                    %head_root,
                    %err,
                    "Starting the next slot's payload build failed"
                );
            }
        }
    }

    fn finish_announcement(
        &mut self,
        ann: &Announcement,
        planned: &PlannedCall<'_>,
        expired_build: Option<u64>,
        answer: Result<ForkchoiceUpdatedResponse, EngineError>,
        started: Instant,
        finished: Instant,
    ) {
        let head_root = ShortRoot(&ann.head_root.0);
        let build_attempted = if let Some(build) = planned.build {
            self.last_build_attempted = Some(build.id);
            self.record_early_build_outcome(build, head_root, &answer);
            Some(build.id)
        } else {
            if let Err(err) = &answer {
                warn!(%err, %head_root, "forkchoiceUpdated failed");
            }
            expired_build
        };

        let status = answer.ok().map(|response| response.payload_status);

        if let Some(tag) = ann.arrival {
            crate::metrics::observe_block_import_phase(
                "fcu",
                tag.source,
                finished.saturating_duration_since(started),
            );
            ethlambda_telemetry::emit(|| crate::import_timing::fcu_rows(tag, started, finished));
        }

        self.notify_actor(ForkchoiceAnswered {
            head_root: ann.head_root,
            head_slot: ann.head_slot,
            head_hash: planned.state.head_block_hash,
            status,
            build_attempted,
            seq: Some(ann.seq),
        });
    }

    fn build_call<'a>(&self, attributes: &'a BuildAttributes) -> ForkchoiceCall<'a> {
        match attributes {
            BuildAttributes::V3(attributes) => ForkchoiceCall::V3(Some(attributes)),
            BuildAttributes::V4(attributes) => ForkchoiceCall::V4(Some(attributes), self.custody),
        }
    }

    async fn wait_build_backoff(
        &mut self,
        req: &mut BuildRequest,
        same_head_ann_seq: &mut Option<u64>,
        deadline: tokio::time::Instant,
    ) -> BuildBackoff {
        loop {
            tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => return BuildBackoff::Abort,
                _ = req.reply.closed() => return BuildBackoff::Abort,
                changed = self.announcements.changed(), if self.watch_open => match changed {
                    Ok(()) => match self.reconcile_announcement_for_request(req) {
                        ReconcileOutcome::Ready(seq) => {
                            if seq.is_some() {
                                *same_head_ann_seq = seq;
                            }
                        }
                        ReconcileOutcome::HeadMoved => return BuildBackoff::HeadMoved,
                    },
                    Err(_) => self.watch_open = false,
                },
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        if req.reply.is_closed() {
            return BuildBackoff::Abort;
        }
        match self.reconcile_announcement_for_request(req) {
            ReconcileOutcome::Ready(seq) => {
                if seq.is_some() {
                    *same_head_ann_seq = seq;
                }
                BuildBackoff::Retry
            }
            ReconcileOutcome::HeadMoved => BuildBackoff::HeadMoved,
        }
    }

    fn complete_build_response(
        &mut self,
        req: BuildRequest,
        head_slot: u64,
        same_head_ann_seq: Option<u64>,
        response: ForkchoiceUpdatedResponse,
    ) -> (H256, H256) {
        if let Some(seq) = same_head_ann_seq {
            self.last_seen_seq = self.last_seen_seq.max(seq);
        }
        let head_root = req.head_root;
        let head_hash = req.forkchoice.head_block_hash;
        let status = response.payload_status;
        self.notify_actor(ForkchoiceAnswered {
            head_root,
            head_slot,
            head_hash,
            status: Some(status.clone()),
            build_attempted: None,
            seq: same_head_ann_seq,
        });
        let _ = req.reply.send(Ok((status, response.payload_id)));
        (head_root, head_hash)
    }

    async fn handle_build_request(&mut self, mut req: BuildRequest) -> Option<(H256, H256)> {
        if req.reply.is_closed() {
            return None;
        }
        let mut same_head_ann_seq = match self.reconcile_announcement_for_request(&mut req) {
            ReconcileOutcome::Ready(seq) => seq,
            ReconcileOutcome::HeadMoved => {
                let _ = req.reply.send(Err(BuildRefused::HeadMoved));
                return None;
            }
        };

        let head_root = req.head_root;
        let head_slot = self
            .store
            .block_entry(&head_root)
            .map_or(0, |(slot, _)| slot);
        let mut backoff = self.initial_backoff;

        for attempt in 1..=ENGINE_MAX_ATTEMPTS {
            let call = self.build_call(&req.attributes);
            let result = self
                .engine
                .forkchoice_updated_once(&req.forkchoice, call)
                .await;
            match result {
                Ok(response) => {
                    return Some(self.complete_build_response(
                        req,
                        head_slot,
                        same_head_ann_seq,
                        response,
                    ));
                }
                Err(err) if self.should_retry(&err) && attempt < ENGINE_MAX_ATTEMPTS => {
                    warn!(
                        attempt,
                        %err,
                        head_root = %ShortRoot(&head_root.0),
                        "forkchoiceUpdated with payload attributes failed"
                    );
                    let deadline = tokio::time::Instant::now() + backoff;
                    match self
                        .wait_build_backoff(&mut req, &mut same_head_ann_seq, deadline)
                        .await
                    {
                        BuildBackoff::Retry => backoff *= BACKOFF_MULTIPLIER,
                        BuildBackoff::HeadMoved => {
                            let _ = req.reply.send(Err(BuildRefused::HeadMoved));
                            return None;
                        }
                        BuildBackoff::Abort => return None,
                    }
                }
                Err(err) => {
                    warn!(
                        attempt,
                        %err,
                        head_root = %ShortRoot(&head_root.0),
                        "forkchoiceUpdated with payload attributes failed"
                    );
                    let _ = req.reply.send(Err(BuildRefused::Engine(err)));
                    return None;
                }
            }
        }
        None
    }

    fn notify_actor(&self, msg: ForkchoiceAnswered) {
        if let Some(actor) = &self.actor {
            let _ = actor.send(msg);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use ethlambda_engine::building::PayloadAttributesV3;
    use ethlambda_engine::{JwtSecret, PayloadStatusValue};
    use ethlambda_storage::ForkCheckpoints;
    use ethlambda_types::beacon::containers::{SignedBeaconBlock, gloas};
    use ethlambda_types::beacon::fork_choice::PayloadStatusEnum;
    use ethlambda_types::beacon::primitives::ExecutionAddress;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    use super::*;

    const FAST_BACKOFF: Duration = Duration::from_millis(25);
    const INTERRUPTIBLE_BACKOFF: Duration = Duration::from_millis(250);

    #[derive(Debug, Clone)]
    struct RecordedCall {
        method: String,
        head_block_hash: String,
        safe_block_hash: String,
        finalized_block_hash: String,
        has_attributes: bool,
    }

    enum MockStep {
        Ok {
            status: &'static str,
            payload_id: Option<&'static str>,
        },
        Http500,
        RpcError {
            code: i64,
            message: &'static str,
        },
        Gated {
            arrived: oneshot::Sender<()>,
            release: oneshot::Receiver<MockReply>,
        },
        Hang,
    }

    #[derive(Debug)]
    enum MockReply {
        Ok {
            status: &'static str,
            payload_id: Option<&'static str>,
        },
    }

    struct ScriptedEngine {
        client: EngineClient,
        recorded: Arc<Mutex<Vec<RecordedCall>>>,
        notify: Arc<Notify>,
    }

    async fn read_http_json_request(
        socket: &mut TcpStream,
        pending: &mut Vec<u8>,
    ) -> Option<RecordedCall> {
        let (head_end, body_len) = loop {
            if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&pending[..end]).to_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                break (end + 4, len);
            }
            let mut chunk = [0u8; 8192];
            let read = socket.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            pending.extend_from_slice(&chunk[..read]);
        };
        while pending.len() < head_end + body_len {
            let mut chunk = [0u8; 8192];
            let read = socket.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            pending.extend_from_slice(&chunk[..read]);
        }
        let body = String::from_utf8_lossy(&pending[head_end..head_end + body_len]).to_string();
        pending.drain(..head_end + body_len);

        let json: serde_json::Value = serde_json::from_str(&body).expect("json body");
        let params = json["params"].as_array().expect("params");
        Some(RecordedCall {
            method: json["method"].as_str().unwrap_or_default().to_string(),
            head_block_hash: params[0]["headBlockHash"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            safe_block_hash: params[0]["safeBlockHash"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            finalized_block_hash: params[0]["finalizedBlockHash"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            has_attributes: !params[1].is_null(),
        })
    }

    async fn reply_for_step(step: MockStep) -> Option<Vec<u8>> {
        match step {
            MockStep::Ok { status, payload_id } => Some(http_ok_status(status, payload_id)),
            MockStep::Http500 => {
                Some(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec())
            }
            MockStep::RpcError { code, message } => {
                let payload = format!(
                    r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{code},"message":"{message}"}}}}"#
                );
                Some(http_200(&payload))
            }
            MockStep::Gated { arrived, release } => {
                let _ = arrived.send(());
                match release.await {
                    Ok(MockReply::Ok { status, payload_id }) => {
                        Some(http_ok_status(status, payload_id))
                    }
                    Err(_) => None,
                }
            }
            MockStep::Hang => {
                std::future::pending::<()>().await;
                None
            }
        }
    }

    impl ScriptedEngine {
        async fn start(steps: Vec<MockStep>) -> Self {
            let queue = Arc::new(Mutex::new(VecDeque::from(steps)));
            let recorded = Arc::new(Mutex::new(Vec::new()));
            let notify = Arc::new(Notify::new());
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("local addr");

            let queue_srv = Arc::clone(&queue);
            let recorded_srv = Arc::clone(&recorded);
            let notify_srv = Arc::clone(&notify);
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let queue = Arc::clone(&queue_srv);
                    let recorded = Arc::clone(&recorded_srv);
                    let notify = Arc::clone(&notify_srv);
                    tokio::spawn(async move {
                        let mut pending: Vec<u8> = Vec::new();
                        while let Some(call) =
                            read_http_json_request(&mut socket, &mut pending).await
                        {
                            recorded.lock().unwrap().push(call);
                            notify.notify_waiters();
                            let step = queue.lock().unwrap().pop_front().unwrap_or(MockStep::Ok {
                                status: "VALID",
                                payload_id: None,
                            });
                            let Some(reply_bytes) = reply_for_step(step).await else {
                                return;
                            };
                            if socket.write_all(&reply_bytes).await.is_err() {
                                return;
                            }
                        }
                    });
                }
            });

            let client =
                EngineClient::new(format!("http://{addr}"), JwtSecret::new([0x0f; 32])).unwrap();
            Self {
                client,
                recorded,
                notify,
            }
        }

        async fn wait_for_calls(&self, count: usize) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                if self.recorded.lock().unwrap().len() >= count {
                    return;
                }
                let notified = self.notify.notified();
                if self.recorded.lock().unwrap().len() >= count {
                    return;
                }
                tokio::time::timeout_at(deadline, notified)
                    .await
                    .expect("timed out waiting for mock engine call");
            }
        }

        fn calls(&self) -> Vec<RecordedCall> {
            self.recorded.lock().unwrap().clone()
        }
    }

    fn http_200(payload: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        )
        .into_bytes()
    }

    fn http_ok_status(status: &str, payload_id: Option<&str>) -> Vec<u8> {
        let pid = payload_id.map_or("null".to_string(), |id| format!("\"{id}\""));
        let payload = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"payloadStatus":{{"status":"{status}","latestValidHash":null,"validationError":null}},"payloadId":{pid}}}}}"#
        );
        http_200(&payload)
    }

    fn fcu_state(head: u8, safe: u8, finalized: u8) -> ForkchoiceStateV1 {
        ForkchoiceStateV1 {
            head_block_hash: H256::repeat_byte(head),
            safe_block_hash: H256::repeat_byte(safe),
            finalized_block_hash: H256::repeat_byte(finalized),
        }
    }

    fn v3_attrs(parent_root: H256) -> BuildAttributes {
        BuildAttributes::V3(PayloadAttributesV3 {
            timestamp: 1200,
            prev_randao: H256::repeat_byte(3),
            suggested_fee_recipient: ExecutionAddress::repeat_byte(4),
            withdrawals: Vec::new(),
            parent_beacon_block_root: parent_root,
        })
    }

    fn announcement(seq: u64, head_byte: u8, build: Option<HeldBuild>) -> Announcement {
        Announcement {
            seq,
            head_root: H256::repeat_byte(head_byte),
            head_slot: seq,
            head_payload_status: None,
            state: fcu_state(head_byte, 1, 1),
            gloas: false,
            build,
            arrival: None,
        }
    }

    fn hex_byte(b: u8) -> String {
        format!("0x{}", format!("{b:02x}").repeat(32))
    }

    fn gloas_block(
        slot: u64,
        parent_root: H256,
        parent_hash: H256,
        hash: H256,
    ) -> SignedBeaconBlock {
        SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                parent_root,
                body: gloas::BeaconBlockBody {
                    signed_execution_payload_bid: gloas::SignedExecutionPayloadBid {
                        message: gloas::ExecutionPayloadBid {
                            parent_block_hash: parent_hash,
                            block_hash: hash,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            signature: Default::default(),
        })
    }

    fn store_with_heads(heads: &[(H256, u64)], initial_head: H256) -> Store {
        let mut store = crate::tests::beacon_store(0, 0);
        store
            .insert_pending_block(H256::ZERO, crate::tests::fulu_block(H256::ZERO, 0, 0))
            .expect("insert anchor");
        for &(root, slot) in heads {
            store
                .insert_pending_block(root, crate::tests::fulu_block(H256::ZERO, slot, 0))
                .expect("insert head block");
        }
        store
            .update_checkpoints(ForkCheckpoints::head_only(initial_head))
            .expect("set initial head");
        store
    }

    fn default_test_store() -> Store {
        let head = H256::repeat_byte(0x0a);
        store_with_heads(&[(head, 1)], head)
    }

    fn spawn_task(
        engine: EngineClient,
        store: Store,
        prepared: PreparedPayloads,
        backoff: Duration,
    ) -> (
        watch::Sender<Option<Announcement>>,
        ForkchoiceUpdates,
        ForkchoiceTaskHandle,
    ) {
        let (watch_tx, watch_rx) = watch::channel(None);
        let (updates, inbox) = channel();
        let shutdown = CancellationToken::new();
        let task = ForkchoiceTask::new(
            engine,
            store,
            None,
            prepared,
            watch_rx,
            inbox,
            None,
            shutdown.clone(),
            backoff,
        );
        let join = tokio::spawn(task.run());
        (
            watch_tx,
            updates,
            ForkchoiceTaskHandle {
                shutdown,
                join: Some(join),
            },
        )
    }

    /// While attempt A is in flight, B followed by C coalesce on the watch
    /// channel so the execution client observes `[A, C]` only.
    #[tokio::test]
    async fn newest_state_coalescing_drops_intermediate_head() {
        let (arrived_tx, arrived_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let mock = ScriptedEngine::start(vec![
            MockStep::Gated {
                arrived: arrived_tx,
                release: release_rx,
            },
            MockStep::Ok {
                status: "VALID",
                payload_id: None,
            },
        ])
        .await;

        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            default_test_store(),
            PreparedPayloads::default(),
            FAST_BACKOFF,
        );
        let _ = watch_tx.send_replace(Some(announcement(1, 0x0a, None)));
        arrived_rx.await.expect("A in flight");

        let _ = watch_tx.send_replace(Some(announcement(2, 0x0b, None)));
        let _ = watch_tx.send_replace(Some(announcement(3, 0x0c, None)));
        release_tx
            .send(MockReply::Ok {
                status: "VALID",
                payload_id: None,
            })
            .unwrap();

        mock.wait_for_calls(2).await;
        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;

        let hashes: Vec<_> = mock
            .calls()
            .into_iter()
            .map(|c| c.head_block_hash)
            .collect();
        assert_eq!(hashes, vec![hex_byte(0x0a), hex_byte(0x0c)]);
    }

    /// When a head update fails and enters retry backoff, a newer announcement
    /// drops the failed update immediately and restarts attempt 1 with the new
    /// state.
    #[tokio::test]
    async fn stale_retry_is_dropped_when_newer_announcement_arrives() {
        let mock = ScriptedEngine::start(vec![
            MockStep::Http500,
            MockStep::Ok {
                status: "VALID",
                payload_id: None,
            },
        ])
        .await;

        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            default_test_store(),
            PreparedPayloads::default(),
            INTERRUPTIBLE_BACKOFF,
        );
        let _ = watch_tx.send_replace(Some(announcement(1, 0x0a, None)));
        mock.wait_for_calls(1).await;

        // Publish B while A is sleeping in its 250 ms retry backoff.
        let started = Instant::now();
        let _ = watch_tx.send_replace(Some(announcement(2, 0x0b, None)));
        mock.wait_for_calls(2).await;
        assert!(
            started.elapsed() < INTERRUPTIBLE_BACKOFF,
            "newer announcement should interrupt backoff immediately"
        );

        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;

        let hashes: Vec<_> = mock
            .calls()
            .into_iter()
            .map(|c| c.head_block_hash)
            .collect();
        assert_eq!(hashes, vec![hex_byte(0x0a), hex_byte(0x0b)]);
    }

    /// Without a newer announcement, retryable failures run up to
    /// `ENGINE_MAX_ATTEMPTS` attempts and stop; JSON-RPC errors are never
    /// retried. Channels stay open past the next would-be backoff so an
    /// uncapped or wrongly retried ladder would emit extra calls.
    #[tokio::test]
    async fn retry_ladder_runs_three_attempts_and_rpc_error_never_retries() {
        let mock = ScriptedEngine::start(vec![
            MockStep::Http500,
            MockStep::Http500,
            MockStep::Http500,
            MockStep::Http500,
        ])
        .await;
        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            default_test_store(),
            PreparedPayloads::default(),
            FAST_BACKOFF,
        );
        let _ = watch_tx.send_replace(Some(announcement(1, 0x0a, None)));
        mock.wait_for_calls(ENGINE_MAX_ATTEMPTS as usize).await;
        // Keep channels alive past a would-be 4th backoff (4 * FAST_BACKOFF = 100 ms).
        tokio::time::sleep(FAST_BACKOFF * 8).await;
        assert_eq!(mock.calls().len(), ENGINE_MAX_ATTEMPTS as usize);
        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;

        let rpc_mock = ScriptedEngine::start(vec![
            MockStep::RpcError {
                code: -38005,
                message: "Unsupported fork",
            },
            MockStep::Ok {
                status: "VALID",
                payload_id: None,
            },
        ])
        .await;
        let (watch_tx, updates, mut handle) = spawn_task(
            rpc_mock.client.clone(),
            default_test_store(),
            PreparedPayloads::default(),
            FAST_BACKOFF,
        );
        let _ = watch_tx.send_replace(Some(announcement(1, 0x0a, None)));
        rpc_mock.wait_for_calls(1).await;
        tokio::time::sleep(FAST_BACKOFF * 4).await;
        assert_eq!(rpc_mock.calls().len(), 1);
        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;
    }

    /// Block-production build requests are refused with `HeadMoved` when the
    /// store head moved or on gloas when the head's payload status flipped
    /// `Empty -> Full`.
    #[tokio::test]
    async fn build_request_refuses_moved_head_and_gloas_empty_to_full_flip() {
        let head_1 = H256::repeat_byte(0x01);
        let head_2 = H256::repeat_byte(0x02);
        let store = store_with_heads(&[(head_1, 1), (head_2, 2)], head_2);
        store.set_head_payload_status(head_2, PayloadStatus::Full);

        let mock = ScriptedEngine::start(vec![MockStep::Ok {
            status: "VALID",
            payload_id: Some("0x0102030405060708"),
        }])
        .await;
        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            store.clone(),
            PreparedPayloads::default(),
            FAST_BACKOFF,
        );

        let err = updates
            .start_build(head_1, None, fcu_state(1, 1, 1), v3_attrs(head_1))
            .await
            .expect_err("stale head");
        assert!(matches!(err, BuildRefused::HeadMoved), "{err:?}");
        assert!(mock.calls().is_empty());

        let err = updates
            .start_build(
                head_2,
                Some(PayloadStatus::Empty),
                fcu_state(1, 1, 1),
                v3_attrs(head_2),
            )
            .await
            .expect_err("Empty -> Full flip");
        assert!(matches!(err, BuildRefused::HeadMoved), "{err:?}");
        assert!(mock.calls().is_empty());

        let (status, pid) = updates
            .start_build(
                head_2,
                Some(PayloadStatus::Full),
                fcu_state(2, 1, 1),
                v3_attrs(head_2),
            )
            .await
            .expect("current head succeeds");
        assert_eq!(status.status, PayloadStatusValue::Valid);
        assert_eq!(pid, Some(PayloadId([1, 2, 3, 4, 5, 6, 7, 8])));
        assert_eq!(mock.calls().len(), 1);

        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;
    }

    /// A block-production request merges fresher `safe`/`finalized` hashes
    /// from an unseen same-head announcement without swallowing an unstarted
    /// `HeldBuild` carried by that announcement.
    #[tokio::test]
    async fn build_request_merges_same_head_safe_finalized_without_swallowing_held_build() {
        let head_root = H256::repeat_byte(0x0a);
        let store = store_with_heads(&[(head_root, 10)], head_root);

        let (arrived_tx, arrived_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let mock = ScriptedEngine::start(vec![
            MockStep::Gated {
                arrived: arrived_tx,
                release: release_rx,
            },
            MockStep::Ok {
                status: "VALID",
                payload_id: Some("0x0101010101010101"),
            },
            MockStep::Ok {
                status: "VALID",
                payload_id: Some("0x0202020202020202"),
            },
        ])
        .await;

        let prepared = PreparedPayloads::default();
        let (watch_tx, updates, mut handle) =
            spawn_task(mock.client.clone(), store, prepared.clone(), FAST_BACKOFF);

        let _ = watch_tx.send_replace(Some(announcement(1, 0x0a, None)));
        arrived_rx.await.expect("call 1 in flight");

        let held_attrs = v3_attrs(head_root);
        let held = HeldBuild {
            id: 7,
            proposal_slot: 11,
            parent_hash: H256::repeat_byte(0x0a),
            build_on_full: None,
            attributes: held_attrs.clone(),
            deadline: Instant::now() + Duration::from_secs(30),
        };
        let _ = watch_tx.send_replace(Some(Announcement {
            seq: 2,
            head_root,
            head_slot: 10,
            head_payload_status: None,
            state: fcu_state(0x0a, 0x08, 0x07),
            gloas: false,
            build: Some(held),
            arrival: None,
        }));

        let updates_for_build = updates.clone();
        let build_handle = tokio::spawn(async move {
            updates_for_build
                .start_build(
                    head_root,
                    None,
                    fcu_state(0x0a, 0x01, 0x01),
                    v3_attrs(head_root),
                )
                .await
        });
        tokio::task::yield_now().await;

        release_tx
            .send(MockReply::Ok {
                status: "VALID",
                payload_id: None,
            })
            .unwrap();

        let (_, pid) = build_handle.await.unwrap().expect("build request ok");
        assert_eq!(pid, Some(PayloadId([1; 8])));

        mock.wait_for_calls(3).await;
        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;

        let calls = mock.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[1].safe_block_hash, hex_byte(0x08));
        assert_eq!(calls[1].finalized_block_hash, hex_byte(0x07));
        assert!(calls[1].has_attributes);
        assert!(calls[2].has_attributes);
        let stored = prepared
            .take(11, H256::repeat_byte(0x0a), &held_attrs)
            .expect("held build recorded");
        assert_eq!(stored.payload_id, PayloadId([2; 8]));
    }

    /// A block-production request prepared before an already-sent same-head
    /// announcement refreshes `safe`/`finalized` so the execution client never
    /// observes those checkpoints moving backward.
    #[tokio::test]
    async fn build_request_refreshes_safe_finalized_after_seen_announcement() {
        let head_root = H256::repeat_byte(0x0a);
        let store = store_with_heads(&[(head_root, 10)], head_root);
        let mock = ScriptedEngine::start(vec![
            MockStep::Ok {
                status: "VALID",
                payload_id: None,
            },
            MockStep::Ok {
                status: "VALID",
                payload_id: Some("0x0101010101010101"),
            },
        ])
        .await;

        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            store,
            PreparedPayloads::default(),
            FAST_BACKOFF,
        );

        let _ = watch_tx.send_replace(Some(Announcement {
            seq: 1,
            head_root,
            head_slot: 10,
            head_payload_status: None,
            state: fcu_state(0x0a, 0x08, 0x07),
            gloas: false,
            build: None,
            arrival: None,
        }));
        mock.wait_for_calls(1).await;

        // Seq 1 is now already seen; a request carrying older safe/finalized
        // must still send the fresher hashes.
        let (_, pid) = updates
            .start_build(
                head_root,
                None,
                fcu_state(0x0a, 0x01, 0x01),
                v3_attrs(head_root),
            )
            .await
            .expect("build succeeds");
        assert_eq!(pid, Some(PayloadId([1; 8])));

        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;

        let calls = mock.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].safe_block_hash, hex_byte(0x08));
        assert_eq!(calls[1].finalized_block_hash, hex_byte(0x07));
    }

    /// An unseen stale Gloas `Empty` announcement (after the store flipped to
    /// `Full`) or an unseen older-head announcement is consumed while serving a
    /// current `BuildRequest` so it is never sent afterward.
    #[tokio::test]
    async fn build_request_consumes_stale_gloas_empty_and_older_head_announcements() {
        // Part A: unseen Gloas Empty announcement behind a Full BuildRequest.
        let head = H256::repeat_byte(0x0a);
        let store = store_with_heads(&[(head, 10)], head);
        store.set_head_payload_status(head, PayloadStatus::Full);
        let (arrived_tx, arrived_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let mock = ScriptedEngine::start(vec![
            MockStep::Gated {
                arrived: arrived_tx,
                release: release_rx,
            },
            MockStep::Ok {
                status: "VALID",
                payload_id: Some("0x0101010101010101"),
            },
        ])
        .await;
        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            store,
            PreparedPayloads::default(),
            FAST_BACKOFF,
        );

        let _ = watch_tx.send_replace(Some(announcement(1, 0x01, None)));
        arrived_rx.await.expect("call 1 in flight");
        // Queue a stale Empty announcement for `head` (parent hash 0x09), then
        // queue a Full BuildRequest (block hash 0x0a).
        let _ = watch_tx.send_replace(Some(Announcement {
            seq: 2,
            head_root: head,
            head_slot: 10,
            head_payload_status: Some(PayloadStatus::Empty),
            state: fcu_state(0x09, 0x01, 0x01),
            gloas: true,
            build: None,
            arrival: None,
        }));
        let updates_clone = updates.clone();
        let req_handle = tokio::spawn(async move {
            updates_clone
                .start_build(
                    head,
                    Some(PayloadStatus::Full),
                    fcu_state(0x0a, 0x01, 0x01),
                    v3_attrs(head),
                )
                .await
        });
        tokio::task::yield_now().await;
        release_tx
            .send(MockReply::Ok {
                status: "VALID",
                payload_id: None,
            })
            .unwrap();
        req_handle.await.unwrap().expect("full build succeeds");
        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;

        let calls = mock.calls();
        assert_eq!(
            calls.len(),
            2,
            "stale Empty announcement must not follow Full build"
        );
        assert_eq!(calls[1].head_block_hash, hex_byte(0x0a));

        // Part B: unseen older-head announcement consumed while store.head() == head_2.
        let head_1 = H256::repeat_byte(0x01);
        let head_2 = H256::repeat_byte(0x02);
        let store = store_with_heads(&[(head_1, 1), (head_2, 2)], head_2);
        let (arrived_tx, arrived_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let mock = ScriptedEngine::start(vec![
            MockStep::Gated {
                arrived: arrived_tx,
                release: release_rx,
            },
            MockStep::Ok {
                status: "VALID",
                payload_id: Some("0x0202020202020202"),
            },
        ])
        .await;
        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            store,
            PreparedPayloads::default(),
            FAST_BACKOFF,
        );
        let _ = watch_tx.send_replace(Some(announcement(1, 0x01, None)));
        arrived_rx.await.expect("call 1 in flight");
        let _ = watch_tx.send_replace(Some(announcement(2, 0x01, None)));
        let updates_clone = updates.clone();
        let req_handle = tokio::spawn(async move {
            updates_clone
                .start_build(head_2, None, fcu_state(0x02, 0x01, 0x01), v3_attrs(head_2))
                .await
        });
        tokio::task::yield_now().await;
        release_tx
            .send(MockReply::Ok {
                status: "VALID",
                payload_id: None,
            })
            .unwrap();
        req_handle.await.unwrap().expect("head_2 build succeeds");
        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;

        let calls = mock.calls();
        assert_eq!(
            calls.len(),
            2,
            "older-head announcement must not follow head_2 build"
        );
        assert_eq!(calls[1].head_block_hash, hex_byte(0x02));
    }

    /// A `BuildRequest` arriving while a failed announcement sleeps in retry
    /// backoff preempts the backoff immediately and subsumes the plain
    /// announcement once it succeeds for the same head.
    #[tokio::test]
    async fn build_request_preempts_announcement_retry_backoff() {
        let head = H256::repeat_byte(0x0a);
        let store = store_with_heads(&[(head, 1)], head);
        let mock = ScriptedEngine::start(vec![
            MockStep::Http500,
            MockStep::Ok {
                status: "VALID",
                payload_id: Some("0x0505050505050505"),
            },
        ])
        .await;
        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            store,
            PreparedPayloads::default(),
            INTERRUPTIBLE_BACKOFF,
        );

        let _ = watch_tx.send_replace(Some(announcement(1, 0x0a, None)));
        mock.wait_for_calls(1).await;

        let started = Instant::now();
        let (_, pid) = updates
            .start_build(head, None, fcu_state(0x0a, 0x01, 0x01), v3_attrs(head))
            .await
            .expect("build request preempts backoff");
        assert!(
            started.elapsed() < INTERRUPTIBLE_BACKOFF,
            "BuildRequest should not wait out announcement retry backoff"
        );
        assert_eq!(pid, Some(PayloadId([5; 8])));

        tokio::time::sleep(FAST_BACKOFF * 2).await;
        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;

        let calls = mock.calls();
        assert_eq!(calls.len(), 2, "subsumed announcement must not retry");
        assert!(!calls[0].has_attributes);
        assert!(calls[1].has_attributes);
    }

    /// A BuildRequest whose caller disconnects during retry backoff aborts its
    /// retries promptly; one whose head moves during backoff returns
    /// `HeadMoved` and lets the newer head announcement run immediately.
    #[tokio::test]
    async fn build_request_aborts_retry_on_dropped_caller_or_head_move() {
        // Part A: caller drops during retry backoff -> task exits promptly with 1 call.
        let head_1 = H256::repeat_byte(0x01);
        let head_2 = H256::repeat_byte(0x02);
        let mut store = store_with_heads(&[(head_1, 1), (head_2, 2)], head_1);
        let mock = ScriptedEngine::start(vec![MockStep::Http500, MockStep::Http500]).await;
        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            store.clone(),
            PreparedPayloads::default(),
            INTERRUPTIBLE_BACKOFF,
        );
        let req_task = tokio::spawn({
            let updates = updates.clone();
            async move {
                updates
                    .start_build(head_1, None, fcu_state(1, 1, 1), v3_attrs(head_1))
                    .await
            }
        });
        mock.wait_for_calls(1).await;
        let aborted_at = Instant::now();
        req_task.abort();
        let _ = req_task.await;
        // Dropping both channels after aborting the caller lets handle.shutdown
        // join as soon as the backoff select notices `req.reply.closed()`.
        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;
        assert!(
            aborted_at.elapsed() < INTERRUPTIBLE_BACKOFF,
            "dropped caller should cancel backoff before sleep expires"
        );
        assert_eq!(mock.calls().len(), 1);

        // Part B: head moves during retry backoff -> HeadMoved, then newer head sent.
        let mock = ScriptedEngine::start(vec![
            MockStep::Http500,
            MockStep::Ok {
                status: "VALID",
                payload_id: None,
            },
        ])
        .await;
        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            store.clone(),
            PreparedPayloads::default(),
            INTERRUPTIBLE_BACKOFF,
        );
        let req_task = tokio::spawn({
            let updates = updates.clone();
            async move {
                updates
                    .start_build(head_1, None, fcu_state(1, 1, 1), v3_attrs(head_1))
                    .await
            }
        });
        mock.wait_for_calls(1).await;
        store
            .update_checkpoints(ForkCheckpoints::head_only(head_2))
            .unwrap();
        let _ = watch_tx.send_replace(Some(announcement(1, 0x02, None)));

        let err = req_task
            .await
            .unwrap()
            .expect_err("head moved during backoff");
        assert!(matches!(err, BuildRefused::HeadMoved), "{err:?}");
        mock.wait_for_calls(2).await;
        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;

        let calls = mock.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].head_block_hash, hex_byte(0x01));
        assert_eq!(calls[1].head_block_hash, hex_byte(0x02));
        assert!(!calls[1].has_attributes);
    }

    /// A `HeldBuild` attaches once before its deadline, records its payload id
    /// in `PreparedPayloads`, is not re-sent on a later announcement carrying
    /// the same id, and is dropped if its deadline has already passed.
    #[tokio::test]
    async fn held_build_dedups_by_id_and_drops_past_deadline() {
        let mock = ScriptedEngine::start(vec![
            MockStep::Ok {
                status: "VALID",
                payload_id: Some("0x0a0b0c0d0e0f1011"),
            },
            MockStep::Ok {
                status: "VALID",
                payload_id: None,
            },
            MockStep::Ok {
                status: "VALID",
                payload_id: None,
            },
        ])
        .await;
        let prepared = PreparedPayloads::default();
        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            default_test_store(),
            prepared.clone(),
            FAST_BACKOFF,
        );

        let head_root = H256::repeat_byte(0x0a);
        let attrs = v3_attrs(head_root);
        let live_build = HeldBuild {
            id: 1,
            proposal_slot: 20,
            parent_hash: H256::repeat_byte(0xaa),
            build_on_full: None,
            attributes: attrs.clone(),
            deadline: Instant::now() + Duration::from_secs(30),
        };
        let _ = watch_tx.send_replace(Some(announcement(1, 0x0a, Some(live_build.clone()))));
        mock.wait_for_calls(1).await;

        let _ = watch_tx.send_replace(Some(announcement(2, 0x0a, Some(live_build))));
        mock.wait_for_calls(2).await;

        let expired_build = HeldBuild {
            id: 2,
            proposal_slot: 21,
            parent_hash: H256::repeat_byte(0xbb),
            build_on_full: None,
            attributes: attrs.clone(),
            deadline: Instant::now() - Duration::from_secs(1),
        };
        let _ = watch_tx.send_replace(Some(announcement(3, 0x0a, Some(expired_build))));
        mock.wait_for_calls(3).await;

        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;

        let calls = mock.calls();
        assert_eq!(calls.len(), 3);
        assert!(
            calls
                .iter()
                .all(|c| c.method == "engine_forkchoiceUpdatedV3")
        );
        assert!(calls[0].has_attributes);
        assert_eq!(calls[0].head_block_hash, hex_byte(0xaa));
        assert!(!calls[1].has_attributes);
        assert_eq!(calls[1].head_block_hash, hex_byte(0x0a));
        assert!(!calls[2].has_attributes);
        assert_eq!(calls[2].head_block_hash, hex_byte(0x0a));

        let stored = prepared
            .take(20, H256::repeat_byte(0xaa), &attrs)
            .expect("live build recorded");
        assert_eq!(
            stored.payload_id,
            PayloadId([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11])
        );
        assert!(prepared.take(21, H256::repeat_byte(0xbb), &attrs).is_none());
    }

    /// A `HeldBuild` whose deadline passes between retry attempts drops its
    /// attributes on the retry, and `ForkchoiceTaskHandle::shutdown` aborts a
    /// hung engine call once its drain timeout elapses.
    #[tokio::test]
    async fn held_build_expires_between_retries_and_shutdown_aborts_hung_call() {
        let head_root = H256::repeat_byte(0x0a);
        let attrs = v3_attrs(head_root);
        let mock = ScriptedEngine::start(vec![
            MockStep::Http500,
            MockStep::Ok {
                status: "VALID",
                payload_id: None,
            },
        ])
        .await;
        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            default_test_store(),
            PreparedPayloads::default(),
            Duration::from_millis(80),
        );
        let short_build = HeldBuild {
            id: 9,
            proposal_slot: 30,
            parent_hash: H256::repeat_byte(0xaa),
            build_on_full: None,
            attributes: attrs,
            deadline: Instant::now() + Duration::from_millis(35),
        };
        let _ = watch_tx.send_replace(Some(announcement(1, 0x0a, Some(short_build))));
        mock.wait_for_calls(2).await;
        drop(watch_tx);
        drop(updates);
        handle.shutdown(Duration::from_secs(2)).await;

        let calls = mock.calls();
        assert_eq!(calls.len(), 2);
        assert!(calls[0].has_attributes);
        assert!(
            !calls[1].has_attributes,
            "expired held build must not attach attributes on retry"
        );

        // Shutdown timeout aborts a hung engine call promptly.
        let hung_mock = ScriptedEngine::start(vec![MockStep::Hang]).await;
        let (watch_tx, updates, mut handle) = spawn_task(
            hung_mock.client.clone(),
            default_test_store(),
            PreparedPayloads::default(),
            FAST_BACKOFF,
        );
        let _ = watch_tx.send_replace(Some(announcement(1, 0x0a, None)));
        hung_mock.wait_for_calls(1).await;
        drop(watch_tx);
        drop(updates);
        let started = Instant::now();
        handle.shutdown(Duration::from_millis(60)).await;
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "shutdown timeout should abort hung call promptly"
        );
    }

    /// Dropping the actor's watch sender stops head updates while keeping the
    /// sender task alive to drain in-flight HTTP block-production requests
    /// until the last `ForkchoiceUpdates` handle drops.
    #[tokio::test]
    async fn split_watch_and_request_shutdown_drains_proposals_cleanly() {
        let head_root = H256::repeat_byte(0x05);
        let store = store_with_heads(&[(head_root, 5)], head_root);
        let mock = ScriptedEngine::start(vec![MockStep::Ok {
            status: "VALID",
            payload_id: Some("0x0102030405060708"),
        }])
        .await;

        let (watch_tx, updates, mut handle) = spawn_task(
            mock.client.clone(),
            store,
            PreparedPayloads::default(),
            FAST_BACKOFF,
        );

        drop(watch_tx);
        tokio::task::yield_now().await;

        let (status, pid) = updates
            .start_build(head_root, None, fcu_state(5, 1, 1), v3_attrs(head_root))
            .await
            .expect("proposal drains after watch closes");
        assert_eq!(status.status, PayloadStatusValue::Valid);
        assert!(pid.is_some());

        drop(updates);
        let started = Instant::now();
        handle.shutdown(Duration::from_secs(2)).await;
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    /// `on_forkchoice_answered` ignores stale `VALID` and `INVALID` verdicts
    /// for blocks still present in `Table::Blocks` after leaving `LiveChain`
    /// (including a gloas child whose live ancestor holds the named payload),
    /// and skips re-announcing when an `INVALID` head recompute fails.
    #[tokio::test]
    async fn verdicts_guard_live_chain_and_failed_recompute_skips_reannounce() {
        let mut store = crate::tests::beacon_store(0, 0);
        store
            .insert_pending_block(H256::ZERO, crate::tests::fulu_block(H256::ZERO, 0, 0))
            .unwrap();

        // Live head block `root_a` (fulu) and a stale optimistic block
        // `stale_valid_root` that exists in `Table::Blocks` and optimistic
        // markers, but is absent from `LiveChain`.
        let block_a = crate::tests::fulu_block(H256::ZERO, 1, 0);
        let root_a = block_a.message_hash_tree_root();
        store.insert_pending_block(root_a, block_a).unwrap();
        store.insert_live_chain_entry(1, root_a, H256::ZERO);
        store.insert_beacon_el_block_hash(root_a, 1, H256::repeat_byte(0x0a));
        store.insert_beacon_optimistic_root(root_a, 1);

        let stale_valid_block = crate::tests::fulu_block(H256::ZERO, 2, 1);
        let stale_valid_root = stale_valid_block.message_hash_tree_root();
        store
            .insert_pending_block(stale_valid_root, stale_valid_block)
            .unwrap();
        store.insert_beacon_el_block_hash(stale_valid_root, 2, H256::repeat_byte(0x0b));
        store.insert_beacon_optimistic_root(stale_valid_root, 2);

        // Gloas parent in `LiveChain` holding payload `parent_hash`, and a
        // gloas child in `Table::Blocks` (absent from `LiveChain`) pointing at
        // `parent_hash`. Without the `LiveChain` guard, an `INVALID` verdict
        // for `(gloas_child_root, parent_hash)` would walk `payload_holder`
        // to the live parent and condemn it.
        let parent_hash = H256::repeat_byte(0x41);
        let child_hash = H256::repeat_byte(0x42);
        let gloas_parent = gloas_block(3, H256::ZERO, H256::ZERO, parent_hash);
        let gloas_parent_root = gloas_parent.message_hash_tree_root();
        store
            .insert_pending_block(gloas_parent_root, gloas_parent)
            .unwrap();
        store.insert_live_chain_entry(3, gloas_parent_root, H256::ZERO);
        store.insert_beacon_block_payload_status(gloas_parent_root, 3, PayloadStatusEnum::Syncing);

        let gloas_child = gloas_block(4, gloas_parent_root, parent_hash, child_hash);
        let gloas_child_root = gloas_child.message_hash_tree_root();
        store
            .insert_pending_block(gloas_child_root, gloas_child)
            .unwrap();

        store
            .update_checkpoints(ForkCheckpoints::head_only(root_a))
            .unwrap();

        let (watch_tx, watch_rx) = watch::channel(None);
        let mut server = crate::tests::beacon_server(store);
        server.forkchoice = Some(watch_tx);
        server.announce_forkchoice(None);

        // Stale VALID for `stale_valid_root` (present in Blocks + optimistic,
        // absent from LiveChain) must NOT clear its optimistic marker.
        assert!(!server.on_forkchoice_answered(ForkchoiceAnswered {
            head_root: stale_valid_root,
            head_slot: 2,
            head_hash: H256::repeat_byte(0x0b),
            status: Some(PayloadStatusV1 {
                status: PayloadStatusValue::Valid,
                latest_valid_hash: None,
                validation_error: None,
            }),
            build_attempted: None,
            seq: None,
        }));
        assert!(
            server.store.is_beacon_optimistic(stale_valid_root),
            "LiveChain guard must prevent stale VALID from clearing optimistic marker"
        );

        // Stale INVALID for `gloas_child_root` (present in Blocks, absent from
        // LiveChain) must NOT condemn its live ancestor `gloas_parent_root`.
        assert!(!server.on_forkchoice_answered(ForkchoiceAnswered {
            head_root: gloas_child_root,
            head_slot: 4,
            head_hash: parent_hash,
            status: Some(PayloadStatusV1 {
                status: PayloadStatusValue::Invalid,
                latest_valid_hash: Some(H256::ZERO),
                validation_error: Some("stale child".to_string()),
            }),
            build_attempted: None,
            seq: None,
        }));
        assert!(
            server.store.block_index().contains_key(&gloas_parent_root),
            "LiveChain guard must prevent stale gloas child INVALID from condemning live ancestor"
        );
        assert_eq!(
            server.store.beacon_block_payload_status(gloas_parent_root),
            PayloadStatusEnum::Syncing,
        );

        // Live INVALID removes `root_a`; in this hand-built store without a
        // justified state, `get_head` fails (`timings.head_failed == true`),
        // so the failed/invalidated head must NOT be re-announced.
        let seq_before = watch_rx.borrow().as_ref().expect("announced").seq;
        assert!(server.on_forkchoice_answered(ForkchoiceAnswered {
            head_root: root_a,
            head_slot: 1,
            head_hash: H256::repeat_byte(0x0a),
            status: Some(PayloadStatusV1 {
                status: PayloadStatusValue::Invalid,
                latest_valid_hash: Some(H256::ZERO),
                validation_error: Some("bad payload".to_string()),
            }),
            build_attempted: None,
            seq: None,
        }));
        assert!(!server.store.block_index().contains_key(&root_a));
        assert_eq!(
            watch_rx.borrow().as_ref().expect("still prior seq").seq,
            seq_before,
            "must not re-announce when head recomputation failed"
        );
    }
}
