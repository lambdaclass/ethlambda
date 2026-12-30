//! Bounded admission for the Beacon API's expensive work.
//!
//! The router's own body limits bound what a request can *send*; what one can
//! make the node *do* is bounded here. Each kind of heavy work goes through a
//! [`Gate`]: a semaphore with a short queue in front of it. A request that
//! finds the gate saturated and the queue full, or waits in the queue past its
//! deadline, is a `503` rather than more work: these are service limits, not
//! consensus ones, and refusing is how the node stays responsive to the
//! duties that matter.
//!
//! Admission happens before the expensive allocation or the blocking task, and
//! the permit lives as long as the work does: it moves into the blocking
//! closure ([`Gate::run_blocking`]), so a client that hangs up cannot release
//! it while its task still runs. A full state export's permit moves on into
//! the response body ([`permit_body`]), so the one export at a time holds it
//! until the last of its chunks has been let go of; the job gate's permits
//! are released once a body is encoded, so slow readers cannot hold them.
//!
//! Memory is bounded apart from CPU, in two sizes. A body covering the whole
//! registry (every validator, balance or identity) can run to hundreds of
//! megabytes, a block's blobs to tens, and the fork-choice debug routes' tree
//! runs to every node fork choice holds; each stays in memory until the
//! client has read it, which a slow client can make last. Such a body is
//! held under a `large_responses` permit, of which there are two
//! ([`RpcAdmission::run_large_body`]). A body of many records that is
//! usually a few megabytes (an epoch's committees, about 7.5 MiB of JSON on
//! mainnet; a long headers list; many of a block's data column sidecars; the
//! attestation pool; a pending queue) is held under a `medium_responses`
//! permit instead, of which there are as many as `jobs`
//! ([`RpcAdmission::run_medium_body`]): sharing the two large permits with
//! whole-registry exports used to refuse those bodies whenever two exports
//! were being read. Not every such body is small at its worst: every column
//! of a block with many blobs is tens of megabytes, the unfiltered pool runs
//! to the pool's byte budget, and the deposit queue (list limit 2^27) can
//! hold hundreds of thousands of entries, so up to that many of them can be
//! held at once. (A sidecar request naming a few
//! columns, a headers list of a few blocks, and a list of up to
//! [`MAX_IDS_WITHOUT_MEMORY_GATE`] validators are bounded by what they name
//! and skip both gates; a list of up to [`MAX_IDS_FOR_MEDIUM_GATE`] is a
//! medium body.) Either way the body is encoded under a `jobs` permit
//! (a blob recovery's under a `blob_reconstructions` one), released once it
//! is encoded, while the memory permit is taken before the encoding and
//! released only once the body has been sent. Both permits move into the
//! blocking closure ([`Gate::run_blocking_carrying`]), so a client that hangs
//! up mid-encoding releases neither while the encoding still runs. The gates
//! are separate, so slow readers of large bodies hold no `jobs` or
//! `blob_reconstructions` permit and cannot starve the recoveries or the
//! reads that need one.
//!
//! Some reads are also shared rather than repeated. A state rebuilt or
//! advanced for a request, a blob recovered from data columns, an epoch's or a
//! block's rewards and a light client bootstrap are each
//! computed once for every request that wants it at the same time (one of
//! them takes the gate's permit, the rest wait for its answer without one;
//! see [`super::coalesce`]), and the last few are kept: the states in a
//! cache of [`crate::shared::state_id::RPC_STATE_CACHE_CAPACITY`] entries
//! beside the store's own, which the API's rebuilds never fill, the blobs in
//! one bounded by bytes. Errors are never kept.
//!
//! Proposals are admitted apart from everything else. Publishing a block, a
//! blinded block or an execution payload envelope (its decode, the parent's
//! state, every check and the envelope's wait for its block) runs under a
//! `publish_jobs` permit, never a `jobs` one, so registry scans, attestation
//! batches and block reads saturating `jobs` can neither delay nor `503` a
//! proposal. The gate is still bounded, with the same queue, so a flood of
//! publishes is refused like any other overload. An envelope publish gives
//! that permit back while it waits for its block, for seconds, holding the
//! envelope, its blobs and an event subscription; so how many may be in
//! progress at once has a gate of its own around the whole of each
//! (`envelope_publishes`).
//!
//! A publish's body is admitted before it is read. It runs to tens of
//! megabytes ([`super::MAX_PUBLISH_BODY_BYTES`]), so read first and admitted
//! after, any number of them could be in memory at once. Its permit stays with
//! the bytes until they are decoded and dropped ([`AdmittedBody`]), the wait
//! for a `publish_jobs` permit included. It is no `publish_jobs` permit, which
//! a caller sending its body slowly would then hold, and the bodies of blocks
//! (`block_bodies`) and of envelopes (`envelope_bodies`) have a gate each, so
//! envelopes sent slowly, or waiting for a place, keep no block out.
//!
//! Validator duty and pool submissions are admitted apart from reads too: the
//! checks of a submitted attestation batch, aggregate, payload attestation,
//! operation or execution payload bid run under a `submission_jobs` permit,
//! never a `jobs` one, so heavy reads saturating `jobs` cannot delay a duty
//! or answer it `503`. Bounded with the same queue and deadline.
//!
//! Validator duties are admitted apart too. Proposer, attester and sync
//! committee duties (which can advance a state or derive every committee of
//! an epoch), and an aggregator's `aggregate_attestation` (a BLS aggregation
//! of its committee's votes), run under a `duty_jobs` permit, so a validator
//! client asking for its duties never queues behind registry reads filling
//! `jobs`, and a flood of duty requests is still bounded and refused like the
//! rest.
//!
//! Block production is admitted apart from the duties. `produceBlockV3` and
//! `produceBlockV4` (the head state's advance, then the packing, the build
//! and the encoding) and the execution payload envelope `GET` that follows a
//! gloas proposal run under a `proposal_jobs` permit, never a `duty_jobs`
//! one, so a flood of duty or `liveness` requests filling `duty_jobs` can
//! neither delay nor `503` a proposal. Sized and bounded like
//! `publish_jobs`, so a flood of productions is still refused.

use std::{
    convert::Infallible,
    ops::Deref,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::body::Bytes;
use axum::extract::{FromRequest as _, Request};
use axum::response::{IntoResponse, Response};
use axum::{Extension, body::Body};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{ApiError, blobs::BlobCache, light_client::BootstrapCache, rewards::RewardCache};
use crate::shared::state_id::RpcStateCache;

/// A bounded pool of permits for one kind of work, with a bounded queue.
#[derive(Clone)]
pub(crate) struct Gate {
    name: &'static str,
    semaphore: Arc<Semaphore>,
    /// How many requests may wait for a permit at once.
    max_waiting: usize,
    waiting: Arc<AtomicUsize>,
    /// How long one may wait.
    max_wait: Duration,
}

/// Takes one off a gate's waiting count when the waiter leaves, however it
/// leaves (a permit, a timeout, or the request being dropped).
struct Waiting(Arc<AtomicUsize>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Gate {
    pub(crate) fn new(
        name: &'static str,
        permits: usize,
        max_waiting: usize,
        max_wait: Duration,
    ) -> Self {
        Self {
            name,
            semaphore: Arc::new(Semaphore::new(permits.max(1))),
            max_waiting,
            waiting: Arc::new(AtomicUsize::new(0)),
            max_wait,
        }
    }

    /// How long a request may queue for one of this gate's permits: also
    /// how long a request sharing the work of one that holds a permit waits
    /// for its answer.
    pub(crate) fn max_wait(&self) -> Duration {
        self.max_wait
    }

    fn saturated(&self) -> ApiError {
        tracing::debug!(gate = self.name, "Beacon API admission refused a request");
        ApiError::ServiceUnavailable("the node is busy; retry later")
    }

    /// A permit now, or a `503` when none is free. For work with no queue,
    /// such as a long-lived event stream.
    pub(crate) fn try_enter(&self) -> Result<OwnedSemaphorePermit, ApiError> {
        Arc::clone(&self.semaphore)
            .try_acquire_owned()
            .map_err(|_| self.saturated())
    }

    /// A permit, waiting in the queue for one if none is free; a `503` when
    /// the queue is full or the wait runs past its deadline.
    pub(crate) async fn enter(&self) -> Result<OwnedSemaphorePermit, ApiError> {
        self.enter_within(self.max_wait).await
    }

    /// [`Self::enter`], queuing no later than `deadline` either: a request
    /// with a deadline of its own is refused at whichever bound comes first,
    /// never held in the queue past the point its answer is due. A permit
    /// free now is taken even past `deadline`.
    pub(crate) async fn enter_by(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<OwnedSemaphorePermit, ApiError> {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        self.enter_within(self.max_wait.min(left)).await
    }

    /// [`Self::enter`], queuing at most `wait`.
    async fn enter_within(&self, wait: Duration) -> Result<OwnedSemaphorePermit, ApiError> {
        if let Ok(permit) = Arc::clone(&self.semaphore).try_acquire_owned() {
            return Ok(permit);
        }
        if self.waiting.fetch_add(1, Ordering::AcqRel) >= self.max_waiting {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            return Err(self.saturated());
        }
        let _waiting = Waiting(Arc::clone(&self.waiting));
        match tokio::time::timeout(wait, Arc::clone(&self.semaphore).acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) | Err(_) => Err(self.saturated()),
        }
    }

    /// Read `request`'s body under one of this gate's permits, taken before any
    /// of it is read and kept with the bytes ([`read_admitted_body`]).
    pub(crate) async fn read_body(&self, request: Request) -> Result<AdmittedBody, Response> {
        let permit = self.enter().await.map_err(IntoResponse::into_response)?;
        let bytes = read_admitted_body(request).await?;
        Ok(AdmittedBody {
            bytes,
            _permit: permit,
        })
    }

    /// Run `work` on the blocking pool under one of this gate's permits,
    /// held until `work` returns, whether or not anyone still waits for it.
    pub(crate) async fn run_blocking<T, F>(&self, work: F) -> Result<T, ApiError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let permit = self.enter().await?;
        self.run_admitted(permit, work).await
    }

    /// [`Self::run_blocking`], queuing for its permit no later than
    /// `deadline` ([`Self::enter_by`]) and waiting for `work`'s answer no
    /// later than `deadline` either: past it the caller gets this gate's
    /// `503`, while `work` runs to the end under the permit, which stays
    /// occupied until it returns.
    pub(crate) async fn run_blocking_by<T, F>(
        &self,
        deadline: tokio::time::Instant,
        work: F,
    ) -> Result<T, ApiError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let permit = self.enter_by(deadline).await?;
        tokio::time::timeout_at(deadline, self.run_admitted(permit, work))
            .await
            .map_err(|_| self.saturated())?
    }

    /// Run `work` on the blocking pool under `permit`, which moves into the
    /// task and is released when `work` returns, even if the caller stops
    /// waiting for it first.
    pub(crate) async fn run_admitted<T, F>(
        &self,
        permit: OwnedSemaphorePermit,
        work: F,
    ) -> Result<T, ApiError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        // The pool's thread knows nothing of the span this is called in.
        let span = tracing::Span::current();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            span.in_scope(work)
        })
        .await
        .map_err(|err| {
            tracing::error!(%err, gate = self.name, "A Beacon API blocking task failed");
            ApiError::Internal("the request's work did not complete")
        })
    }

    /// Run `work` on the blocking pool under one of this gate's permits,
    /// released once `work` returns, carrying `held` (a memory permit taken
    /// earlier) with it and handing it back beside the outcome, so a request
    /// dropped while `work` runs releases neither early
    /// ([`run_blocking_carrying`]).
    pub(crate) async fn run_blocking_carrying<T, F>(
        &self,
        held: OwnedSemaphorePermit,
        work: F,
    ) -> Result<(T, OwnedSemaphorePermit), ApiError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let job = self.enter().await?;
        run_blocking_carrying(self.name, job, held, work).await
    }

    /// Run `work`, which encodes a response body, on the blocking pool under
    /// one of this gate's permits, and hand the permit on to the body, so it
    /// is held until the body has been sent, not only while it was encoded.
    pub(crate) async fn run_blocking_into_body<F>(&self, work: F) -> Result<Body, ApiError>
    where
        F: FnOnce() -> Result<Vec<u8>, ApiError> + Send + 'static,
    {
        let permit = self.enter().await?;
        let (bytes, permit) = tokio::task::spawn_blocking(move || (work(), permit))
            .await
            .map_err(|err| {
                tracing::error!(%err, gate = self.name, "A Beacon API blocking task failed");
                ApiError::Internal("the request's work did not complete")
            })?;
        Ok(permit_body(bytes?, permit))
    }

    /// How many permits are free right now, for tests.
    #[cfg(test)]
    pub(crate) fn available(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// How many requests are queued for a permit right now, for tests.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }
}

/// The sizes of every [`Gate`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct AdmissionLimits {
    /// Concurrent state rebuilds and slot advances.
    pub(crate) state_reconstructions: usize,
    /// Concurrent full state exports (`/eth/v2/debug/beacon/states`).
    pub(crate) state_exports: usize,
    /// Concurrent blocking API jobs: registry scans, large serializations,
    /// block reads.
    pub(crate) jobs: usize,
    /// Concurrent validator duty computations (proposer, attester and sync
    /// committee duties, and aggregate attestations).
    pub(crate) duty_jobs: usize,
    /// Bodies of block and blinded block publishes in memory at once, from the
    /// first byte read to the end of their decode.
    pub(crate) block_bodies: usize,
    /// Bodies of execution payload envelope publishes, likewise.
    pub(crate) envelope_bodies: usize,
    /// Concurrent block, blinded block and execution payload envelope
    /// publishes, from the body's decode to the last check.
    pub(crate) publish_jobs: usize,
    /// Execution payload envelope publishes in progress, from before the
    /// body's decode to the answer, the wait for the envelope's block
    /// included.
    pub(crate) envelope_publishes: usize,
    /// Concurrent block productions (`produceBlockV3` and `V4`, each half of
    /// one) and execution payload envelope reads for a proposal.
    pub(crate) proposal_jobs: usize,
    /// Concurrent submission checks: attestations, aggregates, payload
    /// attestations, pool operations and execution payload bids, signature
    /// checks included.
    pub(crate) submission_jobs: usize,
    /// Concurrent attester slashing submissions, taken before their
    /// `submission_jobs` permit. Their key checks run on the two-thread pool
    /// gossip's slashings use too, so more at once would only wait for it,
    /// and waiting there while holding a submission permit would take those
    /// permits from every other submission.
    pub(crate) attester_slashing_jobs: usize,
    /// Concurrent event-stream subscribers.
    pub(crate) event_subscribers: usize,
    /// Concurrent blob reconstructions from data columns
    /// (`/eth/v1/beacon/blobs`), each a Reed-Solomon recovery and a
    /// commitment per blob.
    pub(crate) blob_reconstructions: usize,
    /// Response bodies that can run with the registry, with a block's blobs
    /// or with the fork-choice tree (whole-registry validator, balance and
    /// identity lists, blobs, the fork-choice debug routes) held in memory at
    /// once, from the start of their encoding until they have been sent.
    pub(crate) large_responses: usize,
    /// Response bodies of many records, usually a few megabytes (an epoch's
    /// committees, long header lists, many data column sidecars, the
    /// attestation pool, the pending queues), held in memory at once, from
    /// the start of their encoding until they have been sent. Some can run
    /// larger at their worst: every column of a many-blob block, a full
    /// pool, a long deposit queue.
    pub(crate) medium_responses: usize,
}

impl Default for AdmissionLimits {
    fn default() -> Self {
        let parallelism = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        Self {
            state_reconstructions: 2,
            state_exports: 1,
            jobs: half_the_cores(parallelism),
            duty_jobs: half_the_cores(parallelism),
            block_bodies: 4,
            envelope_bodies: 4,
            publish_jobs: 2,
            envelope_publishes: 8,
            proposal_jobs: 2,
            submission_jobs: parallelism.clamp(1, 4),
            attester_slashing_jobs: 2,
            event_subscribers: 64,
            blob_reconstructions: 1,
            large_responses: 2,
            medium_responses: half_the_cores(parallelism),
        }
    }
}

/// Half of `parallelism`, rounded up, between 1 and 6: what each of the API's
/// two read gates (`jobs` and `duty_jobs`) may run at once, and how many
/// medium bodies may be held (each encoded under a `jobs` permit, so more
/// could not be encoded at once anyway). Either gate alone
/// leaves half the cores to the chain actor and p2p; both full at once can
/// take every core of a host with twelve or fewer, which needs registry reads
/// and a duty flood together. A single core still serves one of each at a
/// time, and past twelve cores more readers would only contend for the same
/// store.
fn half_the_cores(parallelism: usize) -> usize {
    parallelism.div_ceil(2).clamp(1, 6)
}

/// The most validators a request may name and still have its body encoded
/// under a `jobs` permit alone: about 512 KiB of JSON for that many
/// validators, a tenth of that for balances or identities, which a `jobs`
/// permit bounds well enough.
pub(crate) const MAX_IDS_WITHOUT_MEMORY_GATE: usize = 1024;

/// The most validators a request may name and still have its body held under
/// the medium-response gate rather than the large one: about 2 MiB of JSON
/// for that many validators, a medium body. Past this a list of ids can cover
/// as much of the registry as a request naming none does, so it is gated the
/// same way.
pub(crate) const MAX_IDS_FOR_MEDIUM_GATE: usize = 4096;

/// Whether a request naming `ids` validators (none: every one) can answer
/// with a body large enough to go through [`RpcAdmission::run_large_body`].
pub(crate) fn may_cover_registry(ids: usize) -> bool {
    ids == 0 || ids > MAX_IDS_FOR_MEDIUM_GATE
}

/// Whether a request naming `ids` validators answers with a body held under
/// [`RpcAdmission::run_medium_body`]: more than a `jobs` permit alone bounds,
/// but not enough to cover the registry.
pub(crate) fn needs_medium_gate(ids: usize) -> bool {
    ids > MAX_IDS_WITHOUT_MEMORY_GATE && ids <= MAX_IDS_FOR_MEDIUM_GATE
}

/// How long the body of a request that already holds a permit may take to
/// arrive. A caller that sends its headers and then stalls would otherwise keep
/// the permit for as long as it kept the connection open.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Read the body of a request admitted before it was read, within the route's
/// body limit and [`BODY_READ_TIMEOUT`]. For a handler that takes its permit
/// first, so that what waits for one is a request and not a body in memory.
pub(crate) async fn read_admitted_body(request: Request) -> Result<Bytes, Response> {
    tokio::time::timeout(BODY_READ_TIMEOUT, Bytes::from_request(request, &()))
        .await
        .map_err(|_| {
            ApiError::BadRequest("the request body did not arrive in time").into_response()
        })?
        .map_err(IntoResponse::into_response)
}

/// A request body with the permit it was read under ([`Gate::read_body`]),
/// released when the bytes are dropped.
pub(crate) struct AdmittedBody {
    bytes: Bytes,
    _permit: OwnedSemaphorePermit,
}

impl Deref for AdmittedBody {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

/// How many requests may queue behind a busy gate.
pub(crate) const MAX_WAITING: usize = 32;
/// How many requests may queue behind the two read gates, `jobs` and
/// `duty_jobs`. Most `jobs` reads (headers, roots, blocks, balances) take
/// milliseconds, so a burst of them drains well inside `MAX_WAIT`, and the
/// queue is deeper than the connections a busy client pool keeps open, so
/// such a burst waits its turn rather than being refused. Slower work (a
/// whole-registry encoding, a duty request that advances a state or derives
/// an epoch's committees) still waits at most `MAX_WAIT` before its `503`.
const MAX_READ_WAITING: usize = 128;
/// How long a queued request waits before it is a `503`.
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(10);
/// How long a queued state export waits: one export can take seconds to
/// produce on a large state.
const MAX_EXPORT_WAIT: Duration = Duration::from_secs(30);

/// Every gate the Beacon API admits work through, and the caches of the
/// reads it shares. One per router, shared by every request it serves.
#[derive(Clone)]
pub(crate) struct RpcAdmission {
    pub(crate) state_reconstructions: Gate,
    pub(crate) state_exports: Gate,
    pub(crate) jobs: Gate,
    pub(crate) duty_jobs: Gate,
    pub(crate) block_bodies: Gate,
    pub(crate) envelope_bodies: Gate,
    pub(crate) publish_jobs: Gate,
    pub(crate) envelope_publishes: Gate,
    pub(crate) proposal_jobs: Gate,
    pub(crate) submission_jobs: Gate,
    pub(crate) attester_slashing_jobs: Gate,
    pub(crate) event_subscribers: Gate,
    pub(crate) blob_reconstructions: Gate,
    pub(crate) large_responses: Gate,
    pub(crate) medium_responses: Gate,
    /// States rebuilt or advanced for requests, shared while they are built
    /// and the last few kept.
    pub(crate) states: Arc<RpcStateCache>,
    /// Blobs recovered for requests, shared while they are recovered and
    /// kept up to a byte budget.
    pub(crate) blobs: Arc<BlobCache>,
    /// Rewards computed for requests, likewise.
    pub(crate) rewards: Arc<RewardCache>,
    /// Light client bootstraps encoded for requests, likewise.
    pub(crate) bootstraps: Arc<BootstrapCache>,
}

impl RpcAdmission {
    pub(crate) fn new(limits: AdmissionLimits) -> Self {
        Self {
            state_reconstructions: Gate::new(
                "state_reconstructions",
                limits.state_reconstructions,
                MAX_WAITING,
                MAX_WAIT,
            ),
            state_exports: Gate::new("state_exports", limits.state_exports, 4, MAX_EXPORT_WAIT),
            jobs: Gate::new("jobs", limits.jobs, MAX_READ_WAITING, MAX_WAIT),
            duty_jobs: Gate::new("duty_jobs", limits.duty_jobs, MAX_READ_WAITING, MAX_WAIT),
            block_bodies: Gate::new("block_bodies", limits.block_bodies, MAX_WAITING, MAX_WAIT),
            envelope_bodies: Gate::new(
                "envelope_bodies",
                limits.envelope_bodies,
                MAX_WAITING,
                MAX_WAIT,
            ),
            publish_jobs: Gate::new("publish_jobs", limits.publish_jobs, MAX_WAITING, MAX_WAIT),
            envelope_publishes: Gate::new(
                "envelope_publishes",
                limits.envelope_publishes,
                MAX_WAITING,
                MAX_WAIT,
            ),
            proposal_jobs: Gate::new("proposal_jobs", limits.proposal_jobs, MAX_WAITING, MAX_WAIT),
            submission_jobs: Gate::new(
                "submission_jobs",
                limits.submission_jobs,
                MAX_WAITING,
                MAX_WAIT,
            ),
            attester_slashing_jobs: Gate::new(
                "attester_slashing_jobs",
                limits.attester_slashing_jobs,
                MAX_WAITING,
                MAX_WAIT,
            ),
            event_subscribers: Gate::new(
                "event_subscribers",
                limits.event_subscribers,
                0,
                Duration::ZERO,
            ),
            blob_reconstructions: Gate::new(
                "blob_reconstructions",
                limits.blob_reconstructions,
                4,
                MAX_EXPORT_WAIT,
            ),
            large_responses: Gate::new(
                "large_responses",
                limits.large_responses,
                4,
                MAX_EXPORT_WAIT,
            ),
            medium_responses: Gate::new(
                "medium_responses",
                limits.medium_responses,
                MAX_WAITING,
                MAX_WAIT,
            ),
            states: Arc::new(RpcStateCache::default()),
            blobs: Arc::new(BlobCache::default()),
            rewards: Arc::new(RewardCache::default()),
            bootstraps: Arc::new(super::light_client::bootstrap_cache()),
        }
    }

    /// Encode a body that may cover the whole registry: a `large_responses`
    /// permit is taken first and moves into the body, which holds it until it
    /// has been sent; the encoding runs on the blocking pool under a `jobs`
    /// permit, released as soon as the bytes exist. So at most
    /// `large_responses` such bodies are in memory at once however slowly
    /// they are read, while the CPU gate is free again once encoding ends.
    /// Both permits travel with the blocking task, so a request dropped
    /// mid-encoding releases neither until the encoding is done.
    pub(crate) async fn run_large_body<F>(&self, work: F) -> Result<Body, ApiError>
    where
        F: FnOnce() -> Result<Vec<u8>, ApiError> + Send + 'static,
    {
        let (body, ()) = self
            .run_large_body_with(move || work().map(|bytes| (bytes, ())))
            .await?;
        Ok(body)
    }

    /// [`Self::run_large_body`] for work that learns something the response
    /// needs beside its bytes (the fork it is tagged with, say), handed back
    /// with the body.
    pub(crate) async fn run_large_body_with<M, F>(&self, work: F) -> Result<(Body, M), ApiError>
    where
        F: FnOnce() -> Result<(Vec<u8>, M), ApiError> + Send + 'static,
        M: Send + 'static,
    {
        let held = self.large_responses.enter().await?;
        self.run_held_body_with(held, work).await
    }

    /// Encode a body of many records, usually a few megabytes, as
    /// [`Self::run_large_body`] encodes one that may cover the registry, but
    /// held under a `medium_responses` permit: taken first, moved into the
    /// body and released once it has been sent, with the encoding run under
    /// a `jobs` permit released as soon as the bytes exist. Kept apart from
    /// `large_responses` so these bodies are never refused because two
    /// whole-registry exports are being read.
    pub(crate) async fn run_medium_body<F>(&self, work: F) -> Result<Body, ApiError>
    where
        F: FnOnce() -> Result<Vec<u8>, ApiError> + Send + 'static,
    {
        let (body, ()) = self
            .run_medium_body_with(move || work().map(|bytes| (bytes, ())))
            .await?;
        Ok(body)
    }

    /// [`Self::run_medium_body`] for work that learns something the response
    /// needs beside its bytes, handed back with the body.
    pub(crate) async fn run_medium_body_with<M, F>(&self, work: F) -> Result<(Body, M), ApiError>
    where
        F: FnOnce() -> Result<(Vec<u8>, M), ApiError> + Send + 'static,
        M: Send + 'static,
    {
        let held = self.medium_responses.enter().await?;
        self.run_held_body_with(held, work).await
    }

    /// `work`'s body, encoded under a `jobs` permit, held under a memory
    /// permit (`held`, `large_responses` or `medium_responses`) taken before
    /// the encoding, by [`Self::run_large_body_with`] and
    /// [`Self::run_medium_body_with`] or by a caller that takes it itself
    /// before building what `work` encodes, so the memory gate bounds that
    /// build as well and a request it refuses allocates nothing. Both permits
    /// travel with the blocking task, so a request dropped mid-encoding
    /// releases neither until the encoding is done, and `held` moves on into
    /// the body, released once it has been sent.
    pub(crate) async fn run_held_body_with<M, F>(
        &self,
        held: OwnedSemaphorePermit,
        work: F,
    ) -> Result<(Body, M), ApiError>
    where
        F: FnOnce() -> Result<(Vec<u8>, M), ApiError> + Send + 'static,
        M: Send + 'static,
    {
        let (outcome, held) = self.jobs.run_blocking_carrying(held, work).await?;
        let (bytes, meta) = outcome?;
        Ok((permit_body(bytes, held), meta))
    }

    /// The router's admission, or, for a router built without one (a
    /// handler's own tests), one shared default's gates, so every handler is
    /// bounded either way.
    ///
    /// The fallback's caches are fresh on every call, never shared: they are
    /// keyed by block root, which only names one state and one set of blobs
    /// within one store, and the routers built without an admission are the
    /// tests', each over a store of its own. Without one, nothing is kept or
    /// shared between requests, which only costs the repeated work.
    pub(crate) fn of(extension: Option<Extension<RpcAdmission>>) -> RpcAdmission {
        static FALLBACK: LazyLock<RpcAdmission> =
            LazyLock::new(|| RpcAdmission::new(AdmissionLimits::default()));
        extension
            .map(|Extension(admission)| admission)
            .unwrap_or_else(|| RpcAdmission {
                states: Arc::new(RpcStateCache::default()),
                blobs: Arc::new(BlobCache::default()),
                rewards: Arc::new(RewardCache::default()),
                bootstraps: Arc::new(super::light_client::bootstrap_cache()),
                ..FALLBACK.clone()
            })
    }
}

impl Default for RpcAdmission {
    fn default() -> Self {
        Self::new(AdmissionLimits::default())
    }
}

/// Run `work` on the blocking pool under `job`, released as soon as `work`
/// returns, carrying `held` with it and handing it back beside the outcome.
///
/// Neither permit stays in the caller's future: a request dropped while
/// `work` still runs (a client that hangs up mid-encoding) releases `job`
/// only when `work` returns, and `held` only once the finished task's output
/// is dropped, never while the allocation `held` stands for still exists.
pub(crate) async fn run_blocking_carrying<T, F>(
    gate: &'static str,
    job: OwnedSemaphorePermit,
    held: OwnedSemaphorePermit,
    work: F,
) -> Result<(T, OwnedSemaphorePermit), ApiError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let outcome = {
            let _job = job;
            work()
        };
        (outcome, held)
    })
    .await
    .map_err(|err| {
        tracing::error!(%err, gate, "A Beacon API blocking task failed");
        ApiError::Internal("the request's work did not complete")
    })
}

/// The size of the chunks [`permit_body`] hands the connection.
const BODY_CHUNK: usize = 1 << 20;

/// A piece of a body whose bytes other responses may share, holding the permit
/// of the response it is part of.
struct PermitShared {
    bytes: Bytes,
    _permit: Arc<OwnedSemaphorePermit>,
}

impl AsRef<[u8]> for PermitShared {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// [`permit_body`] for a body put together from `parts`, sent one after the
/// other, none of them copied: bytes kept in a cache stay there, shared by
/// every response carrying them, between the parts that are this response's
/// own.
///
/// Each chunk holds `permit` as [`permit_body`]'s do, so it is released when
/// the last one is dropped, although the shared bytes may outlive it: what they
/// cost is the cache's to bound, what a slow reader of them costs is the gate's.
/// `permit` is shared, so whatever else built the parts under it (an encoding
/// still running for a request that went away) can hold it too.
pub(crate) fn permit_body_of(parts: Vec<Bytes>, permit: Arc<OwnedSemaphorePermit>) -> Body {
    let mut parts = std::collections::VecDeque::from(parts);
    let chunks = std::iter::from_fn(move || {
        loop {
            let part = parts.front_mut()?;
            if part.is_empty() {
                parts.pop_front();
                continue;
            }
            let chunk = part.split_to(part.len().min(BODY_CHUNK));
            return Some(Ok::<_, Infallible>(Bytes::from_owner(PermitShared {
                bytes: chunk,
                _permit: Arc::clone(&permit),
            })));
        }
    });
    Body::from_stream(futures_util::stream::iter(chunks))
}

/// An encoded body and the permit admitting the memory it occupies, owned
/// together: the permit is released only when the bytes are freed.
struct PermitBacked {
    bytes: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for PermitBacked {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// A body that streams `bytes` in chunks and holds `permit` for as long as
/// any of them is alive, so a large response counts against its gate until
/// the connection has let go of it, not only while it was being encoded.
///
/// Every chunk is a slice of one shared allocation that owns the permit along
/// with the bytes. The permit is therefore released when the last reference
/// to that allocation goes, whichever it is: the stream once it has handed
/// out every chunk, or a chunk the connection (or a client of this body)
/// still holds after the stream has ended. Releasing it with the stream would
/// let a retained chunk keep the whole allocation alive unaccounted.
pub(crate) fn permit_body(bytes: Vec<u8>, permit: OwnedSemaphorePermit) -> Body {
    let bytes = Bytes::from_owner(PermitBacked {
        bytes,
        _permit: permit,
    });
    let stream = futures_util::stream::unfold((bytes, 0usize), |(bytes, offset)| async move {
        if offset >= bytes.len() {
            return None;
        }
        let end = offset.saturating_add(BODY_CHUNK).min(bytes.len());
        let chunk = bytes.slice(offset..end);
        Some((Ok::<_, Infallible>(chunk), (bytes, end)))
    });
    Body::from_stream(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;

    #[tokio::test]
    async fn a_full_gate_with_a_full_queue_refuses_at_once() {
        let gate = Gate::new("test", 1, 0, Duration::from_secs(60));
        let held = gate.enter().await.expect("a free permit");
        let refused = gate.enter().await.expect_err("no permit, no queue");
        assert_eq!(
            axum::response::IntoResponse::into_response(refused).status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        drop(held);
        assert!(gate.enter().await.is_ok(), "a released permit is reusable");
    }

    #[tokio::test]
    async fn a_queued_request_gives_up_at_its_deadline() {
        let gate = Gate::new("test", 1, 4, Duration::from_millis(20));
        let _held = gate.enter().await.unwrap();
        assert!(gate.enter().await.is_err());
        assert_eq!(gate.waiting.load(Ordering::Acquire), 0, "the waiter left");
    }

    #[tokio::test]
    async fn a_queued_request_gets_the_next_permit() {
        let gate = Gate::new("test", 1, 4, Duration::from_secs(5));
        let held = gate.enter().await.unwrap();
        let waiter = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.enter().await.map(drop) })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(held);
        assert!(waiter.await.unwrap().is_ok());
    }

    /// The permit outlives the request's interest in the result: a blocking
    /// task keeps it until it returns.
    #[tokio::test]
    async fn a_blocking_task_holds_its_permit_until_it_returns() {
        let gate = Gate::new("test", 1, 0, Duration::ZERO);
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let task = {
            let gate = gate.clone();
            tokio::spawn(async move {
                gate.run_blocking(move || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })
                .await
            })
        };
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        task.abort();
        assert_eq!(gate.available(), 0, "the aborted request's task still runs");
        release_tx.send(()).unwrap();
        for _ in 0..100 {
            if gate.available() == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the permit was never released");
    }

    /// A deadline-bounded blocking task answers its caller at the deadline,
    /// not when the work ends, while the work keeps its permit until it
    /// returns.
    #[tokio::test]
    async fn a_deadline_bounded_task_answers_at_the_deadline_and_keeps_its_permit() {
        let gate = Gate::new("test", 1, 0, Duration::from_secs(60));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let started = tokio::time::Instant::now();
        let deadline = started + Duration::from_millis(50);
        let answer = gate
            .run_blocking_by(deadline, move || {
                release_rx.recv().unwrap();
            })
            .await;
        let waited = started.elapsed();
        let refused = answer.expect_err("the work outlived the deadline");
        assert_eq!(
            axum::response::IntoResponse::into_response(refused).status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            waited < Duration::from_secs(5),
            "answered {waited:?} after the start, not at the deadline"
        );
        assert_eq!(gate.available(), 0, "the unfinished work holds its permit");
        release_tx.send(()).unwrap();
        for _ in 0..100 {
            if gate.available() == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the permit was never released");
    }

    /// A whole-registry body releases its `jobs` permit once encoded and
    /// holds its `large_responses` permit until it has been read; with that
    /// gate full, another such request is refused without touching `jobs`.
    #[tokio::test]
    async fn a_large_body_holds_memory_admission_until_sent_and_frees_jobs_at_once() {
        let admission = RpcAdmission::new(AdmissionLimits {
            jobs: 1,
            large_responses: 1,
            ..AdmissionLimits::default()
        });
        let body = admission
            .run_large_body(|| Ok(vec![1u8; BODY_CHUNK + 1]))
            .await
            .unwrap();
        assert_eq!(admission.jobs.available(), 1, "jobs is free once encoded");
        assert_eq!(admission.large_responses.available(), 0);

        let saturated = RpcAdmission {
            large_responses: Gate::new("test", 1, 0, Duration::ZERO),
            ..admission.clone()
        };
        let _occupied = saturated.large_responses.try_enter().unwrap();
        let refused = saturated
            .run_large_body(|| panic!("never encoded"))
            .await
            .expect_err("no memory admission");
        assert_eq!(
            axum::response::IntoResponse::into_response(refused).status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(saturated.jobs.available(), 1);

        body.collect().await.unwrap();
        assert_eq!(admission.large_responses.available(), 1);
    }

    /// A large body's request dropped while its encoding still runs holds
    /// on to its memory admission, and its job permit, until the encoding
    /// returns: the allocation the permit stands for is still being made.
    #[tokio::test]
    async fn a_cancelled_large_body_holds_its_permits_until_encoding_ends() {
        let admission = RpcAdmission::new(AdmissionLimits {
            jobs: 1,
            large_responses: 1,
            ..AdmissionLimits::default()
        });
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let task = {
            let admission = admission.clone();
            tokio::spawn(async move {
                admission
                    .run_large_body(move || {
                        started_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        Ok(vec![1u8; 8])
                    })
                    .await
                    .map(drop)
            })
        };
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(
            admission.large_responses.available(),
            0,
            "the encoding still runs"
        );
        assert_eq!(admission.jobs.available(), 0);

        release_tx.send(()).unwrap();
        for _ in 0..100 {
            if admission.large_responses.available() == 1 && admission.jobs.available() == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the permits were never released");
    }

    /// A medium body's request dropped mid-encoding holds on to its
    /// `medium_responses` and `jobs` permits until the encoding returns, as a
    /// large body's does.
    #[tokio::test]
    async fn a_cancelled_medium_body_holds_its_permits_until_encoding_ends() {
        let admission = RpcAdmission::new(AdmissionLimits {
            jobs: 1,
            medium_responses: 1,
            ..AdmissionLimits::default()
        });
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let task = {
            let admission = admission.clone();
            tokio::spawn(async move {
                admission
                    .run_medium_body(move || {
                        started_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        Ok(vec![1u8; 8])
                    })
                    .await
                    .map(drop)
            })
        };
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(
            admission.medium_responses.available(),
            0,
            "the encoding still runs"
        );
        assert_eq!(admission.jobs.available(), 0);

        release_tx.send(()).unwrap();
        for _ in 0..100 {
            if admission.medium_responses.available() == 1 && admission.jobs.available() == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the permits were never released");
    }

    /// With `duty_jobs` saturated (every permit held and its queue full, as
    /// a flood of duty or `liveness` requests leaves it), a block production
    /// still gets a `proposal_jobs` permit and runs at once; with
    /// `proposal_jobs` saturated, a production is refused while duties still
    /// run.
    #[tokio::test]
    async fn a_saturated_duty_gate_does_not_hold_back_a_proposal() {
        let saturated = RpcAdmission {
            duty_jobs: Gate::new("duty_jobs", 1, 0, Duration::ZERO),
            proposal_jobs: Gate::new("proposal_jobs", 1, 0, Duration::ZERO),
            ..RpcAdmission::default()
        };
        let duty = saturated.duty_jobs.try_enter().unwrap();
        assert!(
            saturated.duty_jobs.enter().await.is_err(),
            "duties saturated"
        );

        let produced = tokio::time::timeout(
            Duration::from_secs(1),
            saturated.proposal_jobs.run_blocking(|| 7),
        )
        .await
        .expect("a production is not queued behind duties");
        assert_eq!(produced.unwrap(), 7);
        assert_eq!(saturated.duty_jobs.available(), 0, "duties still held");
        assert_eq!(saturated.proposal_jobs.available(), 1, "released once done");

        // And the other way round: a full proposal gate is the production's
        // `503`, and leaves `duty_jobs` alone.
        let _proposal = saturated.proposal_jobs.try_enter().unwrap();
        assert!(matches!(
            saturated.proposal_jobs.run_blocking(|| 7).await,
            Err(ApiError::ServiceUnavailable(_))
        ));
        drop(duty);
        assert_eq!(saturated.duty_jobs.run_blocking(|| 1).await.unwrap(), 1);
    }

    /// A submission never waits on the job gate: with every `jobs` permit
    /// held and its queue full, a submission's checks still get a
    /// `submission_jobs` permit and run at once.
    #[tokio::test]
    async fn a_saturated_job_gate_does_not_hold_back_a_submission() {
        let admission = RpcAdmission {
            jobs: Gate::new("jobs", 1, 0, Duration::ZERO),
            ..RpcAdmission::new(AdmissionLimits {
                submission_jobs: 1,
                ..AdmissionLimits::default()
            })
        };
        let _job = admission.jobs.try_enter().unwrap();
        assert!(admission.jobs.enter().await.is_err(), "jobs is saturated");

        let checked = tokio::time::timeout(
            Duration::from_secs(1),
            admission.submission_jobs.run_blocking(|| 7),
        )
        .await
        .expect("a submission is not queued behind jobs");
        assert_eq!(checked.unwrap(), 7);
        assert_eq!(admission.jobs.available(), 0, "jobs is still held");
        assert_eq!(admission.submission_jobs.available(), 1);
    }

    /// A medium body carries its `medium_responses` permit into the body
    /// until it has been read and frees `jobs` once encoded, like a large
    /// one, but takes nothing from `large_responses`: with that gate full a
    /// medium body is still served, and with its own gate full it is refused
    /// without touching `jobs`.
    #[tokio::test]
    async fn a_medium_body_holds_its_own_memory_admission_until_sent() {
        let admission = RpcAdmission::new(AdmissionLimits {
            jobs: 1,
            large_responses: 1,
            medium_responses: 1,
            ..AdmissionLimits::default()
        });
        let large_held = admission.large_responses.try_enter().unwrap();
        let body = admission
            .run_medium_body(|| Ok(vec![2u8; BODY_CHUNK + 1]))
            .await
            .expect("served with the large-response gate full");
        assert_eq!(admission.jobs.available(), 1, "jobs is free once encoded");
        assert_eq!(admission.medium_responses.available(), 0);
        assert_eq!(admission.large_responses.available(), 0);

        let saturated = RpcAdmission {
            medium_responses: Gate::new("test", 1, 0, Duration::ZERO),
            ..admission.clone()
        };
        let _occupied = saturated.medium_responses.try_enter().unwrap();
        let refused = saturated
            .run_medium_body(|| panic!("never encoded"))
            .await
            .expect_err("no memory admission");
        assert_eq!(
            axum::response::IntoResponse::into_response(refused).status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(saturated.jobs.available(), 1);

        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected.len(), BODY_CHUNK + 1);
        assert_eq!(
            admission.medium_responses.available(),
            1,
            "released once read"
        );
        drop(large_held);
        assert_eq!(admission.large_responses.available(), 1);
    }

    /// A medium body dropped unread gives its permit back too.
    #[tokio::test]
    async fn a_medium_body_dropped_unread_releases_its_permit() {
        let admission = RpcAdmission::new(AdmissionLimits {
            medium_responses: 1,
            ..AdmissionLimits::default()
        });
        let (body, meta) = admission
            .run_medium_body_with(|| Ok((vec![3u8; 16], 7u8)))
            .await
            .unwrap();
        assert_eq!(meta, 7);
        assert_eq!(admission.medium_responses.available(), 0);
        drop(body);
        assert_eq!(admission.medium_responses.available(), 1);
    }

    /// Up to `MAX_IDS_WITHOUT_MEMORY_GATE` ids needs no memory gate, up to
    /// `MAX_IDS_FOR_MEDIUM_GATE` the medium one and never the large one;
    /// none, or more, can cover the registry and needs the large one only.
    #[test]
    fn an_id_list_needs_the_memory_gate_its_length_names() {
        assert_eq!(MAX_IDS_WITHOUT_MEMORY_GATE, 1024);
        assert_eq!(MAX_IDS_FOR_MEDIUM_GATE, 4096);
        for ids in [1, 1000, MAX_IDS_WITHOUT_MEMORY_GATE] {
            assert!(!needs_medium_gate(ids), "{ids}");
            assert!(!may_cover_registry(ids), "{ids}");
        }
        for ids in [
            MAX_IDS_WITHOUT_MEMORY_GATE + 1,
            2000,
            MAX_IDS_FOR_MEDIUM_GATE,
        ] {
            assert!(needs_medium_gate(ids), "{ids}");
            assert!(!may_cover_registry(ids), "{ids}");
        }
        for ids in [0, MAX_IDS_FOR_MEDIUM_GATE + 1] {
            assert!(!needs_medium_gate(ids), "{ids}");
            assert!(may_cover_registry(ids), "{ids}");
        }
    }

    /// The medium gate admits as many bodies as `jobs` runs encodings, and
    /// the large one keeps its two.
    #[test]
    fn the_medium_gate_is_sized_like_jobs() {
        let limits = AdmissionLimits::default();
        assert_eq!(limits.medium_responses, limits.jobs);
        assert_eq!(limits.large_responses, 2);
    }

    /// A proposal never waits on the job gate: with every `jobs` permit held
    /// and its queue full, a publish still gets a `publish_jobs` permit and
    /// runs at once, and the two gates' permits are counted apart.
    #[tokio::test]
    async fn a_saturated_job_gate_does_not_hold_back_a_publish() {
        let admission = RpcAdmission::new(AdmissionLimits {
            jobs: 1,
            publish_jobs: 1,
            ..AdmissionLimits::default()
        });
        let saturated = RpcAdmission {
            jobs: Gate::new("jobs", 1, 0, Duration::ZERO),
            ..admission
        };
        let job = saturated.jobs.try_enter().unwrap();
        assert!(saturated.jobs.enter().await.is_err(), "jobs is saturated");

        let published = tokio::time::timeout(
            Duration::from_secs(1),
            saturated.publish_jobs.run_blocking(|| 7),
        )
        .await
        .expect("a publish is not queued behind jobs");
        assert_eq!(published.unwrap(), 7);
        assert_eq!(saturated.jobs.available(), 0, "jobs is still held");
        assert_eq!(saturated.publish_jobs.available(), 1, "released once done");

        // And the other way round: a held publish permit leaves `jobs` alone.
        let _publish = saturated.publish_jobs.try_enter().unwrap();
        assert!(saturated.publish_jobs.try_enter().is_err());
        drop(job);
        assert_eq!(saturated.jobs.run_blocking(|| 1).await.unwrap(), 1);
    }

    /// A body holds its permit from before its first byte is read until its
    /// bytes are dropped, and one that did not arrive gives it back.
    #[tokio::test]
    async fn a_read_body_holds_its_permit_until_it_is_dropped() {
        let gate = Gate::new("bodies", 1, 0, Duration::ZERO);
        let request = |body| Request::post("/").body(body).unwrap();

        let body = gate.read_body(request(Body::from("block"))).await;
        let body = body.unwrap_or_else(|_| panic!("admitted"));
        assert_eq!(&*body, b"block");
        assert_eq!(gate.available(), 0);
        let refused = gate.read_body(request(Body::from("another"))).await;
        let refused = refused.err().expect("no permit is free");
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        drop(body);
        assert_eq!(gate.available(), 1);

        let broken = futures_util::stream::once(async { Err::<Bytes, _>("cut short") });
        let failed = gate.read_body(request(Body::from_stream(broken))).await;
        assert_eq!(
            failed.err().map(|refusal| refusal.status()),
            Some(StatusCode::BAD_REQUEST)
        );
        assert_eq!(gate.available(), 1);
    }

    /// Half the cores, rounded up, never none and never more than six.
    #[test]
    fn the_read_gates_take_half_the_cores() {
        for (parallelism, permits) in [(1, 1), (2, 1), (3, 2), (4, 2), (8, 4), (12, 6), (64, 6)] {
            assert_eq!(half_the_cores(parallelism), permits, "{parallelism} cores");
        }
        assert_eq!(half_the_cores(0), 1, "an unknown count still admits one");
    }

    /// The read gates queue `MAX_READ_WAITING` requests; the gates for
    /// memory-heavy work keep their short queues.
    #[test]
    fn only_the_read_gates_queue_deep() {
        let admission = RpcAdmission::default();
        assert_eq!(admission.jobs.max_waiting, MAX_READ_WAITING);
        assert_eq!(admission.duty_jobs.max_waiting, MAX_READ_WAITING);
        assert_eq!(admission.state_exports.max_waiting, 4);
        assert_eq!(admission.large_responses.max_waiting, 4);
        assert_eq!(admission.medium_responses.max_waiting, MAX_WAITING);
        assert_eq!(admission.medium_responses.max_wait, MAX_WAIT);
        assert_eq!(admission.blob_reconstructions.max_waiting, 4);
        assert_eq!(admission.publish_jobs.max_waiting, MAX_WAITING);
        assert_eq!(admission.proposal_jobs.max_waiting, MAX_WAITING);
        assert_eq!(admission.proposal_jobs.max_wait, MAX_WAIT);
        assert_eq!(admission.state_reconstructions.max_waiting, MAX_WAITING);
    }

    /// The body holds its permit until it has been read to the end.
    #[tokio::test]
    async fn a_permit_body_releases_its_permit_once_consumed() {
        let gate = Gate::new("test", 1, 0, Duration::ZERO);
        let permit = gate.try_enter().unwrap();
        let payload = vec![7u8; BODY_CHUNK * 2 + 3];
        let body = permit_body(payload.clone(), permit);
        assert_eq!(gate.available(), 0);
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected.as_ref(), payload.as_slice());
        assert_eq!(gate.available(), 1);
    }

    /// A body's memory admission lasts as long as its bytes do, and no
    /// shorter. A request dropped while its body is still being encoded
    /// releases neither the job permit nor the memory permit until the
    /// encoding returns. A body that was sent keeps its memory permit while a
    /// chunk of it is still held after the stream has ended and the body
    /// itself is gone, and gives it back when that last chunk is dropped.
    #[tokio::test]
    async fn reward_body_owns_memory_until_the_final_retained_chunk_drops() {
        let admission = RpcAdmission::new(AdmissionLimits {
            jobs: 1,
            large_responses: 1,
            ..AdmissionLimits::default()
        });

        // Cancelled mid-encoding: both permits stay with the running work.
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let cancelled = {
            let admission = admission.clone();
            tokio::spawn(async move {
                admission
                    .run_large_body(move || {
                        started_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        Ok(vec![1u8; 8])
                    })
                    .await
                    .map(drop)
            })
        };
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        assert_eq!(admission.jobs.available(), 0, "the encoding still runs");
        assert_eq!(admission.large_responses.available(), 0);
        release_tx.send(()).unwrap();
        for _ in 0..200 {
            if admission.jobs.available() == 1 && admission.large_responses.available() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(admission.jobs.available(), 1, "released once encoded");
        assert_eq!(admission.large_responses.available(), 1);

        // Sent in full, with the last chunk kept past the end of the stream.
        let payload_len = BODY_CHUNK * 2 + 3;
        let mut body = admission
            .run_large_body(move || Ok(vec![5u8; payload_len]))
            .await
            .unwrap();
        assert_eq!(admission.jobs.available(), 1, "jobs is free once encoded");
        assert_eq!(admission.large_responses.available(), 0);
        let mut last = None;
        let mut sent = 0;
        while let Some(frame) = body.frame().await {
            let chunk = frame.unwrap().into_data().expect("a data frame");
            sent += chunk.len();
            // Each earlier chunk is dropped as the next replaces it.
            last = Some(chunk);
        }
        assert_eq!(sent, payload_len);
        drop(body);
        let last = last.expect("at least one chunk");
        assert_eq!(last.len(), 3);
        assert_eq!(
            admission.large_responses.available(),
            0,
            "the retained chunk still holds the body's memory"
        );
        drop(last);
        assert_eq!(admission.large_responses.available(), 1);
    }

    /// A body of shared parts is sent whole and in order, copies none of them,
    /// and holds its permit until its last chunk is dropped, whoever else still
    /// has the bytes.
    #[tokio::test]
    async fn a_body_of_shared_parts_holds_its_permit_to_the_last_chunk() {
        let gate = Gate::new("test", 1, 0, Duration::ZERO);
        let shared = Bytes::from(vec![7u8; BODY_CHUNK + 5]);
        let parts = vec![
            Bytes::from_static(b"head"),
            Bytes::new(),
            shared.clone(),
            Bytes::from_static(b"}"),
        ];
        let mut body = permit_body_of(parts, Arc::new(gate.try_enter().unwrap()));
        let mut sent = Vec::new();
        while let Some(frame) = body.frame().await {
            sent.push(frame.unwrap().into_data().expect("a data frame"));
        }
        drop(body);
        let lengths: Vec<usize> = sent.iter().map(Bytes::len).collect();
        assert_eq!(lengths, [4, BODY_CHUNK, 5, 1]);
        assert_eq!(sent[1].as_ptr(), shared.as_ptr(), "not copied");
        assert_eq!([&b"head"[..], &shared, b"}"].concat(), sent.concat());
        while let Some(chunk) = sent.pop() {
            assert_eq!(gate.available(), 0, "a chunk is still held");
            drop(chunk);
        }
        assert_eq!(gate.available(), 1);
        assert_eq!(shared.len(), BODY_CHUNK + 5, "the cache's bytes stay");

        // With nothing to send, the permit goes with the body.
        let empty = permit_body_of(Vec::new(), Arc::new(gate.try_enter().unwrap()));
        assert!(empty.collect().await.unwrap().to_bytes().is_empty());
        assert_eq!(gate.available(), 1);
    }
}
