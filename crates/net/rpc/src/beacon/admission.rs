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
//! until it has been sent; the job gate's permits are released once a body
//! is encoded, so slow readers cannot hold them.
//!
//! Memory is bounded apart from CPU. A body covering the whole registry
//! (every validator, balance or identity) can run to hundreds of megabytes,
//! and it stays in memory until the client has read it, which a slow client
//! can make last; so can a block's data column sidecars or blobs, a list of
//! every branch's headers, or the fork-choice debug routes' tree. Such a body
//! is encoded under a `jobs` permit (a blob recovery's under a
//! `blob_reconstructions` one), released once it is encoded, and held under a
//! `large_responses` permit, taken before the encoding and released only once
//! the body has been sent ([`RpcAdmission::run_large_body`]). Both permits
//! move into the blocking closure ([`run_blocking_carrying`]), so a client
//! that hangs up mid-encoding releases neither while the encoding still runs.
//! The gates are separate, so slow readers of large bodies hold no `jobs` or
//! `blob_reconstructions` permit and cannot starve the recoveries or the
//! reads that need one.
//!
//! Proposals are admitted apart from everything else. Publishing a block, a
//! blinded block or an execution payload envelope (its decode, the parent's
//! state, every check and the envelope's wait for its block) runs under a
//! `publish_jobs` permit, never a `jobs` one, so registry scans, attestation
//! batches and block reads saturating `jobs` can neither delay nor `503` a
//! proposal. The gate is still bounded, with the same queue, so a flood of
//! publishes is refused like any other overload.
//!
//! Validator duty and pool submissions are admitted apart from reads too: the
//! checks of a submitted attestation batch, aggregate, payload attestation,
//! operation or execution payload bid run under a `submission_jobs` permit,
//! never a `jobs` one, so heavy reads saturating `jobs` cannot delay a duty
//! or answer it `503`. Bounded with the same queue and deadline.
//!
//! Validator duties are admitted apart too. Proposer, attester and sync
//! committee duties (which can advance a state or derive every committee of
//! an epoch) run under a `duty_jobs` permit, so a validator client asking for
//! its duties never queues behind registry reads filling `jobs`, and a flood
//! of duty requests is still bounded and refused like the rest.

use std::{
    convert::Infallible,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::body::Bytes;
use axum::{Extension, body::Body};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::ApiError;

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
        if let Ok(permit) = Arc::clone(&self.semaphore).try_acquire_owned() {
            return Ok(permit);
        }
        if self.waiting.fetch_add(1, Ordering::AcqRel) >= self.max_waiting {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            return Err(self.saturated());
        }
        let _waiting = Waiting(Arc::clone(&self.waiting));
        match tokio::time::timeout(self.max_wait, Arc::clone(&self.semaphore).acquire_owned()).await
        {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) | Err(_) => Err(self.saturated()),
        }
    }

    /// Run `work` on the blocking pool under one of this gate's permits,
    /// held until `work` returns, whether or not anyone still waits for it.
    pub(crate) async fn run_blocking<T, F>(&self, work: F) -> Result<T, ApiError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let permit = self.enter().await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|err| {
            tracing::error!(%err, gate = self.name, "A Beacon API blocking task failed");
            ApiError::Internal("the request's work did not complete")
        })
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
    /// committee duties).
    pub(crate) duty_jobs: usize,
    /// Concurrent block, blinded block and execution payload envelope
    /// publishes, from the body's decode to the last check.
    pub(crate) publish_jobs: usize,
    /// Concurrent submission checks: attestations, aggregates, payload
    /// attestations, pool operations and execution payload bids, signature
    /// checks included.
    pub(crate) submission_jobs: usize,
    /// Concurrent event-stream subscribers.
    pub(crate) event_subscribers: usize,
    /// Concurrent blob reconstructions from data columns
    /// (`/eth/v1/beacon/blobs`), each a Reed-Solomon recovery and a
    /// commitment per blob.
    pub(crate) blob_reconstructions: usize,
    /// Response bodies that can run with the registry or a block's data
    /// (whole-registry lists, committees, pending queues, the attestation
    /// pool, header lists, data column sidecars, blobs) held in memory at
    /// once, from the start of their encoding until they have been sent.
    pub(crate) large_responses: usize,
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
            publish_jobs: 2,
            submission_jobs: parallelism.clamp(1, 4),
            event_subscribers: 64,
            blob_reconstructions: 1,
            large_responses: 2,
        }
    }
}

/// Half of `parallelism`, rounded up, between 1 and 6: what each of the API's
/// two read gates (`jobs` and `duty_jobs`) may run at once. Either gate alone
/// leaves half the cores to the chain actor and p2p; both full at once can
/// take every core of a host with twelve or fewer, which needs registry reads
/// and a duty flood together. A single core still serves one of each at a
/// time, and past twelve cores more readers would only contend for the same
/// store.
fn half_the_cores(parallelism: usize) -> usize {
    parallelism.div_ceil(2).clamp(1, 6)
}

/// The most validators a request may name and still have its body encoded
/// without the large-response gate. Past this a list of ids can cover as
/// much of the registry as a request naming none does, so it is gated the
/// same way.
pub(crate) const MAX_IDS_WITHOUT_MEMORY_GATE: usize = 1024;

/// Whether a request naming `ids` validators (none: every one) can answer
/// with a body large enough to go through [`RpcAdmission::run_large_body`].
pub(crate) fn may_cover_registry(ids: usize) -> bool {
    ids == 0 || ids > MAX_IDS_WITHOUT_MEMORY_GATE
}

/// How many requests may queue behind a busy gate.
const MAX_WAITING: usize = 32;
/// How many requests may queue behind the two read gates, `jobs` and
/// `duty_jobs`. Most `jobs` reads (headers, roots, blocks, balances) take
/// milliseconds, so a burst of them drains well inside `MAX_WAIT`, and the
/// queue is deeper than the connections a busy client pool keeps open, so
/// such a burst waits its turn rather than being refused. Slower work (a
/// whole-registry encoding, a duty request that advances a state or derives
/// an epoch's committees) still waits at most `MAX_WAIT` before its `503`.
const MAX_READ_WAITING: usize = 128;
/// How long a queued request waits before it is a `503`.
const MAX_WAIT: Duration = Duration::from_secs(10);
/// How long a queued state export waits: one export can take seconds to
/// produce on a large state.
const MAX_EXPORT_WAIT: Duration = Duration::from_secs(30);

/// Every gate the Beacon API admits work through. One per router, shared by
/// every request it serves.
#[derive(Clone)]
pub(crate) struct RpcAdmission {
    pub(crate) state_reconstructions: Gate,
    pub(crate) state_exports: Gate,
    pub(crate) jobs: Gate,
    pub(crate) duty_jobs: Gate,
    pub(crate) publish_jobs: Gate,
    pub(crate) submission_jobs: Gate,
    pub(crate) event_subscribers: Gate,
    pub(crate) blob_reconstructions: Gate,
    pub(crate) large_responses: Gate,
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
            publish_jobs: Gate::new("publish_jobs", limits.publish_jobs, MAX_WAITING, MAX_WAIT),
            submission_jobs: Gate::new(
                "submission_jobs",
                limits.submission_jobs,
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
        self.run_held_large_body_with(held, work).await
    }

    /// [`Self::run_large_body_with`] under a `large_responses` permit the
    /// caller took itself (`held`), before building what `work` encodes, so
    /// the gate bounds that build as well and a request it refuses allocates
    /// nothing. The encoding runs under a `jobs` permit, both permits travel
    /// with the blocking task, and `held` moves on into the body.
    pub(crate) async fn run_held_large_body_with<M, F>(
        &self,
        held: OwnedSemaphorePermit,
        work: F,
    ) -> Result<(Body, M), ApiError>
    where
        F: FnOnce() -> Result<(Vec<u8>, M), ApiError> + Send + 'static,
        M: Send + 'static,
    {
        let job = self.jobs.enter().await?;
        let (outcome, held) = run_blocking_carrying(self.jobs.name, job, held, work).await?;
        let (bytes, meta) = outcome?;
        Ok((permit_body(bytes, held), meta))
    }

    /// The router's admission, or, for a router built without one (a
    /// handler's own tests), one shared default, so every handler is bounded
    /// either way.
    pub(crate) fn of(extension: Option<Extension<RpcAdmission>>) -> RpcAdmission {
        static FALLBACK: LazyLock<RpcAdmission> =
            LazyLock::new(|| RpcAdmission::new(AdmissionLimits::default()));
        extension
            .map(|Extension(admission)| admission)
            .unwrap_or_else(|| FALLBACK.clone())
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

/// A body that streams `bytes` in chunks and holds `permit` until the last
/// chunk has been taken, so a large response counts against its gate until
/// the connection has accepted it, not only while it was being encoded.
pub(crate) fn permit_body(bytes: Vec<u8>, permit: OwnedSemaphorePermit) -> Body {
    let bytes = Bytes::from(bytes);
    let stream = futures_util::stream::unfold(
        (bytes, 0usize, Some(permit)),
        |(bytes, offset, mut permit)| async move {
            if offset >= bytes.len() {
                // The stream is done: release the permit before ending it.
                permit.take();
                return None;
            }
            let end = (offset + BODY_CHUNK).min(bytes.len());
            let chunk = bytes.slice(offset..end);
            Some((Ok::<_, Infallible>(chunk), (bytes, end, permit)))
        },
    );
    Body::from_stream(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert_eq!(admission.blob_reconstructions.max_waiting, 4);
        assert_eq!(admission.publish_jobs.max_waiting, MAX_WAITING);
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
}
