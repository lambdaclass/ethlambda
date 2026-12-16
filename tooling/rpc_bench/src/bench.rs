//! `bench`: open-loop load against a Beacon API node.
//!
//! - `sweep` steps each target (or `target:variant`) through the rates of its group;
//! - `cold` sends the cold pool's distinct roots, each at most once;
//! - `mix` runs one of the frozen production-shaped mixes at each rate.
//!
//! Every step waits for a synced, non-optimistic node with a fresh head, scrapes the
//! consensus (and optionally execution) client's metrics at its edges and every few
//! seconds in between, and is judged for eligibility (see [`crate::stats`]).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use hdrhistogram::Histogram;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::beacon::{self, BeaconClient, ChainClock};
use crate::cl_metrics::{Isolation, Monitor, MonitorArgs};
use crate::cli::{deadline, parse_duration, parse_rate, unix_now};
use crate::harvest;
use crate::prng::Prng;
use crate::report;
use crate::schedule::{Arrival, Schedule};
use crate::stats::{
    Eligibility, LatencySummary, Outcome, Recorder, Timing, VariantReport, new_histogram,
};
use crate::transport::{Caller, Endpoint, SharedH2, TransportKind, version_name};
use crate::workload::{
    self, Group, MixIdentity, MixWeights, Pool, Profile, StateIdMode, TARGETS, Target, Workload,
    merge_encodings,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Sweep,
    Cold,
    Mix,
}

impl Mode {
    pub fn cache_regime(self) -> &'static str {
        match self {
            Mode::Cold => "cold",
            Mode::Sweep | Mode::Mix => "warm",
        }
    }
}

#[derive(Debug, Clone, clap::Args)]
pub struct BenchArgs {
    #[command(subcommand)]
    pub mode: BenchMode,
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum BenchMode {
    /// Step each target through the rates of its group (warm caches).
    Sweep(SweepArgs),
    /// Send the cold pool's distinct roots, each at most once.
    Cold(ColdArgs),
    /// Run a frozen production-shaped mix at each rate.
    Mix(MixArgs),
}

/// Options shared by every bench mode.
#[derive(Debug, Clone, clap::Args)]
pub struct LoadArgs {
    /// Workload directory written by `harvest`.
    #[arg(long)]
    pub workload: PathBuf,
    /// Beacon API base URL. Also used for health checks and refreshes, whatever the
    /// transport.
    #[arg(long, default_value = "http://127.0.0.1:5052")]
    pub url: String,
    #[arg(long, value_enum, default_value_t = TransportKind::Http1)]
    pub transport: TransportKind,
    /// Connections to open. With HTTP/1.1 each carries one request at a time.
    #[arg(long, default_value_t = 64)]
    pub connections: usize,
    /// Concurrent streams per HTTP/2 connection.
    #[arg(long, default_value_t = 16)]
    pub h2_streams: usize,
    /// Length of each step.
    #[arg(long, value_parser = parse_duration, default_value = "12s")]
    pub duration: Duration,
    #[arg(long, value_enum, default_value_t = Arrival::Constant)]
    pub arrival: Arrival,
    /// Per-request timeout.
    #[arg(long, value_parser = parse_duration, default_value = "30s")]
    pub timeout: Duration,
    /// After a step's schedule ends, how long queued requests may still be sent.
    #[arg(long, value_parser = parse_duration, default_value = "10s")]
    pub drain_timeout: Duration,
    /// Pause between steps.
    #[arg(long, value_parser = parse_duration, default_value = "3s")]
    pub cooldown: Duration,
    #[arg(long, default_value_t = 42)]
    pub seed: u64,
    /// Compare immutable responses with their harvest-time fingerprints; a mismatch is
    /// never a usable response.
    #[arg(long)]
    pub verify_parity: bool,
    /// Leave out requests one implementation offers as an extension (for head-to-head
    /// runs against another node).
    #[arg(long)]
    pub skip_extensions: bool,
    /// A step starts only when the head is at most this old and the node is neither
    /// syncing nor optimistic.
    #[arg(long, value_parser = parse_duration, default_value = "60s")]
    pub max_head_age: Duration,
    /// How long to wait for the node to become healthy before skipping a step.
    #[arg(long, value_parser = parse_duration, default_value = "120s")]
    pub health_wait: Duration,
    /// Skip the rest of a target's rates once a step fails more than this fraction.
    #[arg(long, default_value_t = 0.5)]
    pub max_error_rate: f64,
    /// Quiet window measured before the first step, as an isolation control.
    #[arg(long, value_parser = parse_duration, default_value = "0s")]
    pub idle_window: Duration,
    #[command(flatten)]
    pub monitor: MonitorArgs,
    /// Where to write the JSON report.
    #[arg(long)]
    pub report: PathBuf,
}

#[derive(Debug, Clone, clap::Args)]
pub struct SweepArgs {
    #[command(flatten)]
    pub load: LoadArgs,
    /// Only these targets (comma-separated); `target:variant` sweeps one variant alone.
    #[arg(long, value_delimiter = ',')]
    pub targets: Vec<String>,
    /// Only targets of these groups.
    #[arg(long, value_enum, value_delimiter = ',')]
    pub groups: Vec<Group>,
    /// Rates for every selected target, instead of each group's defaults.
    #[arg(long, value_parser = parse_rate, value_delimiter = ',')]
    pub rates: Vec<f64>,
    /// Unrecorded run at a target's first rate before its steps.
    #[arg(long, value_parser = parse_duration, default_value = "0s")]
    pub warmup: Duration,
    /// Times each rate step is repeated.
    #[arg(long, default_value_t = 1)]
    pub repetitions: u32,
}

#[derive(Debug, Clone, clap::Args)]
pub struct ColdArgs {
    #[command(flatten)]
    pub load: LoadArgs,
    /// Only these cold targets (comma-separated).
    #[arg(long, value_delimiter = ',')]
    pub targets: Vec<String>,
    /// Rates for every cold target, instead of the defaults (20 and 100 req/s for
    /// block-level targets, 0.1, 0.5 and 1 for state-level ones).
    #[arg(long, value_parser = parse_rate, value_delimiter = ',')]
    pub rates: Vec<f64>,
}

#[derive(Debug, Clone, clap::Args)]
pub struct MixArgs {
    #[command(flatten)]
    pub load: LoadArgs,
    #[arg(long, value_enum, default_value_t = Profile::Staking)]
    pub profile: Profile,
    /// Rates instead of the profile's defaults.
    #[arg(long, value_parser = parse_rate, value_delimiter = ',')]
    pub rates: Vec<f64>,
    /// A JSON object of `"target"` or `"target:variant"` to weight, replacing the
    /// profile's frozen weights.
    #[arg(long)]
    pub weights: Option<PathBuf>,
    /// Unrecorded run at the first rate before the steps.
    #[arg(long, value_parser = parse_duration, default_value = "0s")]
    pub warmup: Duration,
    #[arg(long, default_value_t = 1)]
    pub repetitions: u32,
}

/// Cold targets reading a state rather than a block; a block's rewards replay it on its
/// parent's state.
pub const COLD_STATE_TARGETS: &[&str] = &["state_fork", "finality_checkpoints", "block_rewards"];

fn default_cold_rates(target: &str) -> &'static [f64] {
    if COLD_STATE_TARGETS.contains(&target) {
        &[0.1, 0.5, 1.0]
    } else {
        &[20.0, 100.0]
    }
}

/// How load is sent; shared by every step.
pub struct LoadConfig {
    pub endpoint: Arc<Endpoint>,
    pub connections: usize,
    pub h2_streams: usize,
    pub timeout: Duration,
    pub drain_timeout: Duration,
    pub arrival: Arrival,
    pub verify_parity: bool,
    /// Fills clock placeholders at send time.
    pub clock: Option<ChainClock>,
    /// HTTP/2 connections to multiplex on instead of opening new ones.
    pub shared_h2: Option<Vec<SharedH2>>,
}

impl LoadConfig {
    /// Requests that can be in flight at once: one per HTTP/1.1 connection, or
    /// `connections x streams` over HTTP/2. At least one; an error rather than a wrapped
    /// count when the product does not fit.
    pub fn workers(&self) -> Result<usize> {
        let workers = match self.endpoint.kind {
            TransportKind::Http2 => {
                self.connections
                    .checked_mul(self.h2_streams)
                    .with_context(|| {
                        format!(
                            "{} connections x {} streams overflows",
                            self.connections, self.h2_streams
                        )
                    })?
            }
            TransportKind::Http1 => self.connections,
        };
        Ok(workers.max(1))
    }
}

/// Chooses the request for each scheduled slot.
#[derive(Debug, Clone)]
pub enum Picker {
    /// One target, its variants in equal shares.
    Single(usize),
    /// `(pool, variant)` slots with cumulative probabilities.
    Mix(Vec<(usize, usize, f64)>),
    /// The entries `[start, end)` of one pool in order, each sent once; the step ends
    /// when they run out.
    Sequence {
        pool: usize,
        start: usize,
        end: usize,
    },
}

impl Picker {
    pub fn mix(weights: &MixWeights) -> Self {
        let mut cumulative = 0.0;
        let slots = weights
            .slots
            .iter()
            .map(|(pool, variant, p)| {
                cumulative += p;
                (*pool, *variant, cumulative)
            })
            .collect();
        Picker::Mix(slots)
    }

    fn pools(&self) -> Vec<usize> {
        let mut pools: Vec<usize> = match self {
            Picker::Single(pool) | Picker::Sequence { pool, .. } => vec![*pool],
            Picker::Mix(slots) => slots.iter().map(|s| s.0).collect(),
        };
        pools.sort_unstable();
        pools.dedup();
        pools
    }

    /// Returns `(pool, entry)`.
    pub fn pick(&self, pools: &[Pool], rng: &mut Prng) -> Option<(usize, usize)> {
        let (pool_index, variant) = match self {
            Picker::Single(pool_index) => {
                let pool = pools.get(*pool_index)?;
                (*pool_index, rng.index(pool.variants.len()))
            }
            Picker::Mix(slots) => {
                let r = rng.next_f64() * slots.last()?.2;
                let at = slots.partition_point(|s| s.2 <= r).min(slots.len() - 1);
                (slots[at].0, slots[at].1)
            }
            Picker::Sequence { .. } => return self.pick_slot(pools, rng, 0),
        };
        let entries = pools.get(pool_index)?.by_variant.get(variant)?;
        let entry = *rng.pick(entries)?;
        Some((pool_index, entry))
    }

    /// The request for the `slot`-th send of a step. Only a sequence looks at `slot`; it
    /// returns `None` once its entries run out.
    pub fn pick_slot(&self, pools: &[Pool], rng: &mut Prng, slot: usize) -> Option<(usize, usize)> {
        match self {
            Picker::Sequence { pool, start, end } => {
                let entry = start.checked_add(slot)?;
                let end = (*end).min(pools.get(*pool)?.entries.len());
                (entry < end).then_some((*pool, entry))
            }
            _ => self.pick(pools, rng),
        }
    }
}

struct Job {
    pool: usize,
    entry: usize,
    intended: Instant,
}

/// Recorders of one run, indexed `[pool][variant]`; `None` for pools the run skips.
type Recorders = Vec<Option<Vec<Mutex<Recorder>>>>;

pub struct RunOutcome {
    /// Run time: until the last response, and at least the schedule's span.
    pub elapsed_s: f64,
    /// How long the schedule ran: the step duration, or less when a sequence ran out.
    pub span_s: f64,
    /// The window per-second rates are measured over: until the last request was
    /// handed to a connection, and at least the span. A node that keeps up is sent to
    /// on time, so this equals the span however long its answers take; one that falls
    /// behind ties up every worker, requests leave late, and the window grows.
    pub window_s: f64,
    pub recorders: Vec<Option<Vec<Recorder>>>,
    pub scheduler_lag: Histogram<u64>,
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

fn lock(recorder: &Mutex<Recorder>) -> std::sync::MutexGuard<'_, Recorder> {
    // A worker that panicked mid-record leaves counts that are still usable.
    recorder
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Awaits every task of `set` until `deadline`, returning their values. On the first
/// failure, or at the deadline, the tasks still running are cancelled and awaited
/// before the error returns, so no setup outlives it.
pub(crate) async fn join_all_until<T: Send + 'static>(
    mut set: JoinSet<Result<T>>,
    deadline: Instant,
    what: &str,
) -> Result<Vec<T>> {
    let mut done = Vec::with_capacity(set.len());
    let joined = tokio::time::timeout_at(deadline, async {
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(value)) => done.push(value),
                Ok(Err(e)) => return Err(e),
                Err(e) => return Err(anyhow::Error::from(e).context("a setup task failed")),
            }
        }
        Ok(())
    })
    .await;
    let error = match joined {
        Ok(Ok(())) => return Ok(done),
        Ok(Err(e)) => e.context(format!("opening {what}")),
        Err(_) => anyhow!("opening {what} did not finish in time"),
    };
    set.shutdown().await;
    Err(error)
}

/// Opens the connections a run sends on, before its clock starts: all of them within
/// the per-request timeout, or none (the rest are cancelled and the error returned).
pub async fn open_callers(config: &LoadConfig) -> Result<Vec<Caller>> {
    let workers = config.workers()?;
    let deadline = deadline(Instant::now(), config.timeout)?;
    match config.endpoint.kind {
        TransportKind::Http2 => {
            let shared = match &config.shared_h2 {
                Some(shared) if !shared.is_empty() => shared.clone(),
                _ => {
                    let mut connecting = JoinSet::new();
                    for _ in 0..config.connections.max(1) {
                        connecting.spawn(SharedH2::connect(config.endpoint.clone()));
                    }
                    join_all_until(connecting, deadline, "HTTP/2 load connections").await?
                }
            };
            Ok((0..workers)
                .map(|i| {
                    Caller::shared_http2(config.endpoint.clone(), shared[i % shared.len()].clone())
                })
                .collect())
        }
        TransportKind::Http1 => {
            let mut connecting = JoinSet::new();
            for _ in 0..workers {
                let mut caller = Caller::new(config.endpoint.clone());
                connecting.spawn(async move { caller.connect().await.map(|()| caller) });
            }
            join_all_until(connecting, deadline, "load connections").await
        }
    }
}

/// How far ahead of the moment its connections are open a run's schedule starts.
pub(crate) const SCHEDULE_LEAD: Duration = Duration::from_millis(20);

/// The longest the scheduler thread sleeps at once, so a cancelled run stops it within
/// this long however far off its next request is.
const SCHEDULER_SLICE: Duration = Duration::from_millis(50);

/// Sleeps the scheduler thread until `intended`, in slices; `false` once `cancel` is
/// set.
fn sleep_until_or_cancelled(intended: std::time::Instant, cancel: &AtomicBool) -> bool {
    loop {
        if cancel.load(Ordering::Relaxed) {
            return false;
        }
        let now = std::time::Instant::now();
        if intended <= now {
            return true;
        }
        std::thread::sleep((intended - now).min(SCHEDULER_SLICE));
    }
}

/// Sets its flag when dropped: a run whose future is dropped stops its scheduler.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// The pools `picker` sends from, each present and non-empty.
fn check_pools(pools: &[Pool], picker: &Picker) -> Result<Vec<usize>> {
    let used = picker.pools();
    ensure!(!used.is_empty(), "nothing to run");
    for &pool in &used {
        ensure!(
            pools.get(pool).is_some_and(|p| !p.is_empty()),
            "target has no requests"
        );
    }
    Ok(used)
}

/// Runs one open-loop step: `rate` requests/s for `duration`, chosen by `picker`, on
/// connections opened for it.
pub async fn run_open_loop(
    config: &LoadConfig,
    pools: Arc<Vec<Pool>>,
    picker: &Picker,
    rate: f64,
    duration: Duration,
    seed: u64,
) -> Result<RunOutcome> {
    check_pools(&pools, picker)?;
    // Every connection is open before the clock starts.
    let callers = open_callers(config).await?;
    let start = deadline(Instant::now(), SCHEDULE_LEAD)?;
    run_open_loop_at(config, callers, pools, picker, rate, duration, seed, start).await
}

/// [`run_open_loop`] on connections already open, with its schedule starting at
/// `start`, so a caller can line the run up with something else (an event-stream
/// window).
///
/// It returns once every request has been answered, timed out or given up at the drain
/// deadline, and not before the end of its window: `start + duration`, or, for a
/// sequence that ran out of entries, the moment its next request would have been due.
/// A low rate whose last request is answered early still spans the whole window, so the
/// metrics sampled meanwhile and the elapsed time cover what the step claims. On any
/// failure the scheduler and every worker are stopped before the error returns, so no
/// load outlives the call.
#[allow(clippy::too_many_arguments)]
pub async fn run_open_loop_at(
    config: &LoadConfig,
    callers: Vec<Caller>,
    pools: Arc<Vec<Pool>>,
    picker: &Picker,
    rate: f64,
    duration: Duration,
    seed: u64,
    start: Instant,
) -> Result<RunOutcome> {
    let used = check_pools(&pools, picker)?;
    let window_end = deadline(start, duration)?;
    let drain_deadline = deadline(window_end, config.drain_timeout)?;
    let recorders: Arc<Recorders> = Arc::new(
        (0..pools.len())
            .map(|i| {
                used.contains(&i).then(|| {
                    (0..pools[i].variants.len())
                        .map(|_| Mutex::new(Recorder::default()))
                        .collect()
                })
            })
            .collect(),
    );

    let (sender, receiver) = mpsc::unbounded_channel::<Job>();
    let receiver = Arc::new(tokio::sync::Mutex::new(receiver));
    let expected_version = config.endpoint.kind.version();
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel_on_drop = CancelOnDrop(cancel.clone());
    // Dropping the set (an early return, or this future being dropped) aborts every
    // worker still running.
    let mut workers = JoinSet::new();
    for mut caller in callers {
        let receiver = receiver.clone();
        let pools = pools.clone();
        let recorders = recorders.clone();
        let timeout = config.timeout;
        let verify_parity = config.verify_parity;
        let clock = config.clock;
        workers.spawn(async move {
            let mut last_done = start;
            let mut last_sent = start;
            loop {
                let job = receiver.lock().await.recv().await;
                let Some(job) = job else { break };
                let entry = &pools[job.pool].entries[job.entry];
                let Some(recorder) = recorders[job.pool]
                    .as_ref()
                    .and_then(|r| r.get(entry.variant))
                else {
                    continue;
                };
                let sent = Instant::now();
                if sent > drain_deadline {
                    lock(recorder).unfinished(micros(sent - job.intended));
                    continue;
                }
                last_sent = last_sent.max(sent);
                let request = entry.request_now(clock.as_ref());
                match tokio::time::timeout(timeout, caller.call(&request)).await {
                    Ok(Ok(reply)) => {
                        let done = Instant::now();
                        last_done = last_done.max(done);
                        let success = (200..300).contains(&reply.status);
                        let judgement = if !success {
                            None
                        } else if reply.version != expected_version {
                            Some(beacon::Judgement {
                                outcome: Outcome::ProtocolMismatch,
                                detail: format!("answered over {}", version_name(reply.version)),
                            })
                        } else {
                            Some(beacon::judge(
                                &entry.expect,
                                &reply.headers,
                                &reply.body,
                                verify_parity,
                            ))
                        };
                        let outcome = judgement.as_ref().map_or(Outcome::Usable, |j| j.outcome);
                        let timing = Timing {
                            service_us: micros(done - sent),
                            corrected_us: micros(done - job.intended),
                            ttfb_us: micros(reply.ttfb),
                        };
                        lock(recorder).reply(
                            reply.status,
                            outcome,
                            timing,
                            reply.body.len(),
                            || {
                                let what = match &judgement {
                                    Some(j) => j.detail.clone(),
                                    None => beacon::error_summary(&reply.body),
                                };
                                format!(
                                    "{what} ({} {})",
                                    request.method,
                                    beacon::truncate(&request.path, 120)
                                )
                            },
                        );
                    }
                    Ok(Err(error)) => {
                        last_done = last_done.max(Instant::now());
                        lock(recorder).transport_error(|| format!("{error:#}"));
                    }
                    Err(_) => {
                        caller.on_timeout();
                        let now = Instant::now();
                        last_done = last_done.max(now);
                        lock(recorder).timeout(micros(now - job.intended));
                    }
                }
            }
            (last_done, last_sent)
        });
    }

    // The scheduler runs on its own thread and sleeps with the operating system's timer
    // (tens of microseconds) rather than the async runtime's millisecond wheel, which
    // would add up to a millisecond to the corrected latency of every request. When it
    // falls behind it sends every overdue job at once; each keeps its intended time.
    let mut scheduler = {
        let pools = pools.clone();
        let picker = picker.clone();
        let start = start.into_std();
        let arrival = config.arrival;
        let cancel = cancel.clone();
        tokio::task::spawn_blocking(move || {
            let mut rng = Prng::derive(seed, "picker");
            let mut lag = new_histogram();
            let mut scheduled: Vec<Vec<u64>> =
                pools.iter().map(|p| vec![0; p.variants.len()]).collect();
            // Where the schedule ends: its duration, unless a sequence runs out first.
            let mut end = duration;
            for (slot, offset) in Schedule::new(rate, duration, arrival, seed).enumerate() {
                let Some((pool, entry)) = picker.pick_slot(&pools, &mut rng, slot) else {
                    // A sequence ends the step when it has sent every entry once, at the
                    // moment its next request would have been due.
                    if matches!(picker, Picker::Sequence { .. }) {
                        end = offset;
                        break;
                    }
                    bail!("the picker found no request");
                };
                // `offset < duration`, and `start + duration` was checked to fit.
                let intended = start + offset;
                if !sleep_until_or_cancelled(intended, &cancel) {
                    bail!("the run was stopped");
                }
                lag.saturating_record(micros(
                    std::time::Instant::now().saturating_duration_since(intended),
                ));
                scheduled[pool][pools[pool].entries[entry].variant] += 1;
                let job = Job {
                    pool,
                    entry,
                    intended: Instant::from_std(intended),
                };
                if sender.send(job).is_err() {
                    break;
                }
            }
            Ok((lag, scheduled, end))
        })
    };

    // Workers run until the schedule is over and their queue drained, so one that ends
    // with an error while the scheduler still runs failed: the run stops at once.
    let mut finished = Vec::with_capacity(workers.len());
    let scheduler_result = loop {
        tokio::select! {
            result = &mut scheduler => break result,
            Some(joined) = workers.join_next() => match joined {
                Ok(times) => finished.push(times),
                Err(e) => {
                    cancel.store(true, Ordering::Relaxed);
                    let _ = (&mut scheduler).await;
                    workers.shutdown().await;
                    return Err(anyhow::Error::from(e).context("a load worker failed"));
                }
            },
        }
    };
    let (lag, scheduled, end) = match scheduler_result {
        Ok(Ok(scheduled)) => scheduled,
        Ok(Err(e)) => {
            workers.shutdown().await;
            return Err(e);
        }
        Err(e) => {
            workers.shutdown().await;
            return Err(anyhow::Error::from(e).context("the scheduler failed"));
        }
    };
    while let Some(joined) = workers.join_next().await {
        match joined {
            Ok(times) => finished.push(times),
            Err(e) => {
                workers.shutdown().await;
                return Err(anyhow::Error::from(e).context("a load worker failed"));
            }
        }
    }
    // `end <= duration`, so this is at or before the checked `window_end`.
    tokio::time::sleep_until(start + end).await;

    let mut last_done = start;
    let mut last_sent = start;
    for (done, sent) in finished {
        last_done = last_done.max(done);
        last_sent = last_sent.max(sent);
    }
    let span_s = end.as_secs_f64();
    let elapsed_s = last_done
        .saturating_duration_since(start)
        .as_secs_f64()
        .max(span_s);
    let window_s = last_sent
        .saturating_duration_since(start)
        .as_secs_f64()
        .max(span_s);

    let recorders = Arc::try_unwrap(recorders)
        .map_err(|_| anyhow::anyhow!("workers still hold the recorders"))?;
    let recorders = recorders
        .into_iter()
        .enumerate()
        .map(|(pool, per_variant)| {
            per_variant.map(|per_variant| {
                per_variant
                    .into_iter()
                    .enumerate()
                    .map(|(variant, recorder)| {
                        let mut recorder = recorder.into_inner().unwrap_or_else(|p| p.into_inner());
                        recorder.counters.scheduled = scheduled[pool][variant];
                        recorder
                    })
                    .collect()
            })
        })
        .collect();
    Ok(RunOutcome {
        elapsed_s,
        span_s,
        window_s,
        recorders,
        scheduler_lag: lag,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkloadSummary {
    pub dir: String,
    pub harvest_url: String,
    pub head_slot: u64,
    pub finalized_slot: u64,
    pub created_at_unix: u64,
    pub seed: u64,
    /// How the workload's state-level requests name their state.
    #[serde(default = "StateIdMode::legacy")]
    pub state_id_mode: StateIdMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepReport {
    /// Target name, `target:variant`, or `mix:<profile>`.
    pub target: String,
    pub group: Option<Group>,
    /// `json`, `ssz` or `mixed` over the whole step.
    pub encoding: String,
    /// The offered rate.
    pub rate: f64,
    pub repetition: u32,
    pub started_at_unix: u64,
    pub head_slot_at_start: Option<u64>,
    pub head_age_s_at_start: Option<f64>,
    /// Why the step did not run, when it did not.
    pub skipped: Option<String>,
    /// Until the last response.
    pub elapsed_s: f64,
    /// The window the step's rates are measured over (see [`RunOutcome::window_s`]).
    #[serde(default)]
    pub window_s: f64,
    /// Dispatch time minus intended time; high values mean the generator fell behind.
    pub scheduler_lag_us: LatencySummary,
    pub total: Option<VariantReport>,
    /// Per target (mix steps only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<VariantReport>,
    pub variants: Vec<VariantReport>,
    /// The step as a whole: its total's verdict plus anything that breaks the step's
    /// promise (a frozen mix that lost a target).
    pub eligibility: Eligibility,
    pub isolation: Option<Isolation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// The distribution a mix step sent (mix steps only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mix: Option<MixIdentity>,
    /// The part of the cold pool a cold step sent (cold steps only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_slice: Option<ColdSlice>,
}

/// The entries `[start, end)` of a cold pool one step sent, and a digest of those
/// requests: two cold steps compare only when they read the same roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdSlice {
    pub start: usize,
    pub end: usize,
    pub digest: String,
}

impl ColdSlice {
    pub fn of(pool: &Pool, start: usize, end: usize) -> Self {
        let end = end.min(pool.entries.len());
        let start = start.min(end);
        Self {
            start,
            end,
            digest: workload::requests_digest(&pool.entries[start..end]),
        }
    }
}

impl StepReport {
    pub fn skipped(target: &str, group: Option<Group>, rate: f64, reason: String) -> Self {
        Self {
            target: target.to_string(),
            group,
            encoding: String::new(),
            rate,
            repetition: 0,
            started_at_unix: unix_now(),
            head_slot_at_start: None,
            head_age_s_at_start: None,
            eligibility: Eligibility {
                eligible: false,
                reasons: vec![format!("skipped: {reason}")],
            },
            skipped: Some(reason),
            elapsed_s: 0.0,
            window_s: 0.0,
            scheduler_lag_us: LatencySummary::default(),
            total: None,
            targets: Vec::new(),
            variants: Vec::new(),
            isolation: None,
            notes: Vec::new(),
            mix: None,
            cold_slice: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub kind: String,
    pub tool_version: String,
    pub mode: Mode,
    /// `warm` or `cold`.
    pub cache_regime: String,
    /// The workload's corpus hash (the cold pool's for a cold run).
    pub corpus_hash: String,
    pub transport: TransportKind,
    pub target_url: String,
    pub connections: usize,
    pub h2_streams: usize,
    /// Requests that can be in flight at once.
    pub concurrency: usize,
    pub arrival: Arrival,
    pub step_duration_s: f64,
    pub timeout_s: f64,
    /// How long queued requests may still be sent after a step's schedule ends. `None`
    /// in reports written before it was recorded, which therefore never pair.
    #[serde(default)]
    pub drain_timeout_s: Option<f64>,
    pub seed: u64,
    pub verify_parity: bool,
    pub skip_extensions: bool,
    pub profile: Option<Profile>,
    pub started_at_unix: u64,
    pub finished_at_unix: u64,
    pub workload: WorkloadSummary,
    /// Metrics over the quiet control window, if one was measured.
    pub idle: Option<Isolation>,
    /// Metrics over the whole benchmark.
    pub whole_run: Option<Isolation>,
    pub steps: Vec<StepReport>,
    #[serde(default)]
    pub notes: Vec<String>,
    /// How much of each cold pool a cold run used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cold_pools: Vec<ColdPoolUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColdPoolUsage {
    pub target: String,
    /// Requests in the pool; no two read the same root.
    pub entries: usize,
    /// Requests sent from it, each once.
    pub used: usize,
}

/// What a cold run can and cannot promise, written into its report.
pub const COLD_NOTE: &str = "cold run: every request reads a root no other request of the pool \
reads, and none is sent twice. The node had not served them before only if it was started \
after the harvest (which only looks roots up by slot) and served no earlier cold run; the \
operating system's page cache may still hold the data.";

/// The node's state as seen by the health gate.
#[derive(Debug, Clone, Copy)]
pub struct Health {
    pub syncing: bool,
    pub optimistic: bool,
    pub head_slot: u64,
    pub head_age_s: f64,
}

pub async fn health(client: &BeaconClient, clock: &ChainClock) -> Result<Health> {
    let syncing = client.get_json("/eth/v1/node/syncing").await?;
    let data = &syncing["data"];
    let head_slot = beacon::parse_u64(&data["head_slot"]).context("syncing has no head_slot")?;
    let now_ms = crate::cli::unix_now_ms();
    let head_age_s = now_ms.saturating_sub(clock.slot_start_ms(head_slot)) as f64 / 1000.0;
    Ok(Health {
        syncing: data["is_syncing"].as_bool().unwrap_or(true),
        optimistic: data["is_optimistic"].as_bool().unwrap_or(false),
        head_slot,
        head_age_s,
    })
}

/// How often [`wait_healthy`] asks again.
const HEALTH_RECHECK: Duration = Duration::from_secs(1);

/// Waits until the node is synced, not optimistic, and its head is fresh; `Err` with
/// the reason if it does not get there within `wait`. The checks themselves count
/// against `wait`: one the node is slow to answer is cut off at the deadline rather than
/// running out the control client's longer timeout.
pub async fn wait_healthy(
    client: &BeaconClient,
    clock: &ChainClock,
    max_head_age: Duration,
    wait: Duration,
) -> Result<Health, String> {
    let deadline = deadline(Instant::now(), wait).map_err(|e| format!("{e:#}"))?;
    // The last thing the node said, which a check cut off by the deadline must not hide.
    let mut last_answer: Option<String> = None;
    loop {
        let reason = match tokio::time::timeout_at(deadline, health(client, clock)).await {
            Ok(Ok(h))
                if !h.syncing && !h.optimistic && h.head_age_s <= max_head_age.as_secs_f64() =>
            {
                return Ok(h);
            }
            Ok(Ok(h)) if h.syncing => format!("node is syncing (head {})", h.head_slot),
            Ok(Ok(h)) if h.optimistic => format!("node is optimistic (head {})", h.head_slot),
            Ok(Ok(h)) => format!("head {} is {:.0}s old", h.head_slot, h.head_age_s),
            Ok(Err(e)) => format!("health check failed: {e:#}"),
            Err(_) => {
                return Err(last_answer.unwrap_or_else(|| {
                    format!("the node did not answer a health check within {wait:?}")
                }));
            }
        };
        last_answer = Some(reason.clone());
        let now = Instant::now();
        if now >= deadline {
            return Err(reason);
        }
        eprintln!("waiting for the node: {reason}");
        let next = now.checked_add(HEALTH_RECHECK).unwrap_or(deadline);
        tokio::time::sleep_until(next.min(deadline)).await;
    }
}

/// Per-variant and per-target reports of one run.
#[allow(clippy::too_many_arguments)]
pub fn step_report(
    target: &str,
    group: Option<Group>,
    rate: f64,
    started_at_unix: u64,
    health: Option<Health>,
    pools: &[Pool],
    outcome: &RunOutcome,
    isolation: Option<Isolation>,
) -> StepReport {
    let mut total = Recorder::default();
    let mut targets = Vec::new();
    let mut variants = Vec::new();
    let mut encodings = Vec::new();
    let share = |scheduled: u64| {
        if outcome.span_s > 0.0 {
            scheduled as f64 / outcome.span_s
        } else {
            0.0
        }
    };
    for (pool_index, per_variant) in outcome.recorders.iter().enumerate() {
        let Some(per_variant) = per_variant else {
            continue;
        };
        let pool = &pools[pool_index];
        let mut pool_total = Recorder::default();
        let mut pool_encodings = Vec::new();
        for (variant, recorder) in per_variant.iter().enumerate() {
            let encoding = &pool.encodings[variant];
            if recorder.counters.scheduled > 0 {
                pool_encodings.push(encoding.as_str());
                variants.push(recorder.report(
                    &pool.variant_label(variant),
                    encoding,
                    share(recorder.counters.scheduled),
                    outcome.window_s,
                ));
            }
            pool_total.merge(recorder);
        }
        let pool_encoding = merge_encodings(pool_encodings);
        targets.push(pool_total.report(
            &pool.target,
            &pool_encoding,
            share(pool_total.counters.scheduled),
            outcome.window_s,
        ));
        encodings.push(pool_encoding);
        total.merge(&pool_total);
    }
    let encoding = merge_encodings(encodings.iter().map(String::as_str));
    let total = total.report(target, &encoding, rate, outcome.window_s);
    let is_mix = targets.len() > 1;
    StepReport {
        target: target.to_string(),
        group,
        encoding,
        rate,
        repetition: 0,
        started_at_unix,
        head_slot_at_start: health.map(|h| h.head_slot),
        head_age_s_at_start: health.map(|h| h.head_age_s),
        skipped: None,
        elapsed_s: outcome.elapsed_s,
        window_s: outcome.window_s,
        scheduler_lag_us: LatencySummary::of(&outcome.scheduler_lag),
        eligibility: total.eligibility.clone(),
        total: Some(total),
        targets: if is_mix { targets } else { Vec::new() },
        variants,
        isolation,
        notes: Vec::new(),
        mix: None,
        cold_slice: None,
    }
}

/// The seed of one step, from what the step is (its label, the position of its rate in
/// the plan, its repetition) rather than from how many steps ran before it, so a step
/// draws the same schedule whatever was skipped, and a cold run can count its schedule
/// before any load.
pub fn step_seed(seed: u64, label: &str, rate_index: usize, repetition: u32) -> u64 {
    Prng::derive(seed, &format!("step/{label}/{rate_index}/{repetition}")).next_u64()
}

/// Prints a finished step's status line, once nothing will change its verdict.
fn announce(step: &StepReport) {
    eprintln!("{}", report::step_line(step));
}

/// Everything a step needs besides its pools.
struct Runner<'a> {
    load: &'a LoadArgs,
    config: LoadConfig,
    client: BeaconClient,
    monitor: Monitor,
    clock: ChainClock,
}

impl Runner<'_> {
    /// Waits for a synced, non-optimistic node with a fresh head; the skipped step when
    /// it does not get there within `--health-wait`.
    async fn wait_for_node(
        &self,
        target: &str,
        group: Option<Group>,
        rate: f64,
    ) -> Result<Health, StepReport> {
        wait_healthy(
            &self.client,
            &self.clock,
            self.load.max_head_age,
            self.load.health_wait,
        )
        .await
        .map_err(|reason| {
            eprintln!("skipping {target} @ {rate} rps: {reason}");
            StepReport::skipped(target, group, rate, reason)
        })
    }

    /// Measures one step on a node `health` found ready. The step is not printed: its
    /// caller may still change its verdict (see [`announce`]).
    #[allow(clippy::too_many_arguments)]
    async fn measure(
        &self,
        target: &str,
        group: Option<Group>,
        pools: Arc<Vec<Pool>>,
        picker: &Picker,
        rate: f64,
        seed: u64,
        health: Health,
    ) -> StepReport {
        let started_at_unix = unix_now();
        let before = self.monitor.scrape().await;
        let (stop, stopped) = watch::channel(false);
        let sampler = self.monitor.sample_until(stopped);
        let result = run_open_loop(
            &self.config,
            pools.clone(),
            picker,
            rate,
            self.load.duration,
            seed,
        )
        .await;
        let _ = stop.send(true);
        let samples = sampler.await.unwrap_or_default();
        let outcome = match result {
            Ok(outcome) => outcome,
            // Keep the steps measured so far: the report is still written.
            Err(e) => {
                let reason = format!("run failed: {e:#}");
                eprintln!("skipping {target} @ {rate} rps: {reason}");
                return StepReport::skipped(target, group, rate, reason);
            }
        };
        let mut isolation = Monitor::delta(&before, &self.monitor.scrape().await);
        if let Some(isolation) = &mut isolation {
            isolation.samples = samples;
        }
        step_report(
            target,
            group,
            rate,
            started_at_unix,
            Some(health),
            &pools,
            &outcome,
            isolation,
        )
    }

    /// An unrecorded run, to bring caches and connections to steady state.
    async fn warm_up(&self, pools: Arc<Vec<Pool>>, picker: &Picker, rate: f64, warmup: Duration) {
        if warmup.is_zero() {
            return;
        }
        eprintln!("warming up for {warmup:?} at {rate} rps");
        let seed = self.load.seed ^ 0x5741_524D;
        if let Err(e) = run_open_loop(&self.config, pools, picker, rate, warmup, seed).await {
            eprintln!("warm-up failed: {e:#}");
        }
    }

    async fn cooldown(&self) {
        tokio::time::sleep(self.load.cooldown).await;
    }
}

/// Rebuilds the refreshed targets (or the refreshed variant of one) near the current
/// head, or the current finalized state.
async fn refresh(
    client: &BeaconClient,
    workload: &mut Workload,
    names: &[&str],
    skip_extensions: bool,
) -> Result<()> {
    for name in names {
        let mut target = harvest::refresh_target(client, &workload.meta, name).await?;
        if skip_extensions {
            target.requests.retain(|r| !r.extension);
        }
        workload.apply_refresh(target);
    }
    Ok(())
}

/// The pools of one sweep step: `fixed` when the target is not refreshed, else the
/// target (or its `variant`) rebuilt by a refresh now. `Err` is the reason to skip.
async fn sweep_step_pools(
    client: &BeaconClient,
    workload: &mut Workload,
    (name, variant): (&str, Option<&str>),
    fixed: Option<&Arc<Vec<Pool>>>,
    skip_extensions: bool,
) -> Result<Arc<Vec<Pool>>, String> {
    if let Some(pools) = fixed {
        return Ok(pools.clone());
    }
    refresh(client, workload, &[name], skip_extensions)
        .await
        .map_err(|e| format!("refresh failed: {e:#}"))?;
    // A target with stored variants (`committees`) still has requests when its refresh
    // rebuilt nothing; that step would measure the stored ones alone under the same name.
    if !refresh_rebuilt_any(workload, name) {
        return Err("no usable request after refresh".to_string());
    }
    match sweep_pool(workload, name, variant) {
        Ok(Some(pool)) => Ok(Arc::new(vec![pool])),
        Ok(None) => Err("no usable request after refresh".to_string()),
        Err(e) => Err(format!("{e:#}")),
    }
}

/// A mix ready for one step.
pub struct PreparedMix {
    pub pools: Arc<Vec<Pool>>,
    /// The picker and identity of the weights that resolved; `None` when none did.
    pub resolved: Option<(Picker, MixIdentity)>,
    /// Weighted keys with no usable request, left out of `resolved`.
    pub missing: Vec<String>,
    /// The targets rebuilt for this step (their requests name short-lived objects).
    pub refreshed: Vec<String>,
    pub notes: Vec<String>,
}

/// Prepares a mix for one step, the same way for `bench mix` and an event-stream run's
/// background load: rebuilds the refreshed targets `weights` names, builds the pools,
/// and resolves the weights against them. `weights` must have passed
/// [`MixWeights::validated`], so every key is positive and a missing one is a real
/// loss. Keys with no usable request are left out and listed in
/// [`PreparedMix::missing`]; the caller decides what that costs the step (a frozen
/// profile that lost one is no longer the mix it names).
pub async fn prepare_mix(
    client: &BeaconClient,
    workload: &mut Workload,
    weights: &[(String, f64)],
    skip_extensions: bool,
) -> Result<PreparedMix> {
    let mut refreshed: Vec<&str> = weights
        .iter()
        .map(|(key, _)| workload::split_key(key))
        .filter(|(target, variant)| workload.meta.refreshes(target, *variant))
        .map(|(target, _)| target)
        .collect();
    refreshed.sort_unstable();
    refreshed.dedup();
    let mut notes = Vec::new();
    if let Err(e) = refresh(client, workload, &refreshed, skip_extensions).await {
        // Without fresh requests these targets would only measure errors.
        for name in &refreshed {
            workload.apply_refresh(Target::new(name));
        }
        notes.push(format!("refresh failed ({e:#})"));
    }
    let pools: Vec<Pool> = workload
        .targets
        .iter()
        .map(Pool::from_target)
        .collect::<Result<_>>()?;
    let mut usable = Vec::with_capacity(weights.len());
    let mut missing = Vec::new();
    for weight in weights {
        if MixWeights::resolve(std::slice::from_ref(weight), &pools).is_ok() {
            usable.push(weight.clone());
        } else {
            missing.push(weight.0.clone());
        }
    }
    let resolved = if usable.is_empty() {
        None
    } else {
        let mix = MixWeights::resolve(&usable, &pools)?;
        Some((Picker::mix(&mix), mix.identity(&pools)))
    };
    Ok(PreparedMix {
        pools: Arc::new(pools),
        resolved,
        missing,
        refreshed: refreshed.iter().map(|name| name.to_string()).collect(),
        notes,
    })
}

/// Whether the last refresh of `name` left any request of a variant it rebuilds.
fn refresh_rebuilt_any(workload: &Workload, name: &str) -> bool {
    workload.target(name).is_some_and(|target| {
        target
            .requests
            .iter()
            .any(|r| workload.meta.refreshes(name, Some(&r.variant)))
    })
}

fn give_up_reason(step: &StepReport, max_error_rate: f64) -> Option<String> {
    if let Some(reason) = &step.skipped {
        return Some(reason.clone());
    }
    let total = step.total.as_ref()?;
    (total.error_rate > max_error_rate).then(|| {
        format!(
            "previous rate failed {:.0}% of requests",
            total.error_rate * 100.0
        )
    })
}

/// Refuses a node on another chain than the one `workload` was harvested on.
pub async fn check_genesis(client: &BeaconClient, workload: &Workload) -> Result<()> {
    let genesis = client.get_json("/eth/v1/beacon/genesis").await?;
    let root = genesis["data"]["genesis_validators_root"]
        .as_str()
        .unwrap_or_default();
    ensure!(
        !root.is_empty() && root.eq_ignore_ascii_case(&workload.meta.genesis_validators_root),
        "the node's genesis_validators_root is {:?}, but the workload was harvested on {}",
        beacon::truncate(root, 80),
        workload.meta.genesis_validators_root
    );
    Ok(())
}

async fn setup<'a>(load: &'a LoadArgs, workload: &Workload) -> Result<Runner<'a>> {
    ensure!(load.connections > 0, "--connections must be positive");
    ensure!(load.h2_streams > 0, "--h2-streams must be positive");
    // The checks of the health gate count against the wait, so a zero wait could never
    // see a healthy node.
    ensure!(
        !load.health_wait.is_zero(),
        "--health-wait must be positive"
    );
    let client = BeaconClient::new(&load.url, Duration::from_secs(60))?;
    check_genesis(&client, workload).await?;
    let clock = workload.meta.clock;
    let config = LoadConfig {
        endpoint: Arc::new(Endpoint::new(load.transport, &load.url)?),
        connections: load.connections,
        h2_streams: load.h2_streams,
        timeout: load.timeout,
        drain_timeout: load.drain_timeout,
        arrival: load.arrival,
        verify_parity: load.verify_parity,
        clock: Some(clock),
        shared_h2: None,
    };
    config.workers()?;
    let monitor = load.monitor.monitor(client.clone());
    Ok(Runner {
        load,
        config,
        client,
        monitor,
        clock,
    })
}

fn load_workload(dir: &std::path::Path, skip_extensions: bool) -> Result<Workload> {
    let mut workload = Workload::load(dir)?;
    if skip_extensions {
        for target in &mut workload.targets {
            target.requests.retain(|r| !r.extension);
        }
    }
    Ok(workload)
}

/// Sweep units in catalog order: a whole target, or one of its variants when `targets`
/// names `target:variant`.
fn select<'a>(
    targets: &'a [String],
    groups: &[Group],
) -> Result<Vec<(&'static str, Group, Option<&'a str>)>> {
    for wanted in targets {
        let (target, variant) = workload::split_key(wanted);
        ensure!(
            workload::group_of(target).is_some() && variant.is_none_or(|v| !v.is_empty()),
            "unknown target {wanted:?}"
        );
    }
    let mut selected = Vec::new();
    for (name, group) in TARGETS.iter().copied() {
        if !(groups.is_empty() || groups.contains(&group)) {
            continue;
        }
        if targets.is_empty() {
            selected.push((name, group, None));
            continue;
        }
        for wanted in targets {
            let (target, variant) = workload::split_key(wanted);
            if target == name && !selected.contains(&(name, group, variant)) {
                selected.push((name, group, variant));
            }
        }
    }
    Ok(selected)
}

struct Finish {
    mode: Mode,
    corpus_hash: String,
    profile: Option<Profile>,
    started_at_unix: u64,
    idle: Option<Isolation>,
    whole_before: Option<crate::cl_metrics::Scrape>,
    steps: Vec<StepReport>,
    notes: Vec<String>,
    cold_pools: Vec<ColdPoolUsage>,
}

async fn finish(runner: &Runner<'_>, workload: &Workload, finish: Finish) -> Result<BenchReport> {
    let whole_run = Monitor::delta(&finish.whole_before, &runner.monitor.scrape().await);
    let load = runner.load;
    let report = BenchReport {
        kind: "bench".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        mode: finish.mode,
        cache_regime: finish.mode.cache_regime().to_string(),
        corpus_hash: finish.corpus_hash,
        transport: load.transport,
        target_url: runner.config.endpoint.describe().to_string(),
        connections: load.connections,
        h2_streams: load.h2_streams,
        concurrency: runner.config.workers()?,
        arrival: load.arrival,
        step_duration_s: load.duration.as_secs_f64(),
        timeout_s: load.timeout.as_secs_f64(),
        drain_timeout_s: Some(load.drain_timeout.as_secs_f64()),
        seed: load.seed,
        verify_parity: load.verify_parity,
        skip_extensions: load.skip_extensions,
        profile: finish.profile,
        started_at_unix: finish.started_at_unix,
        finished_at_unix: unix_now(),
        workload: WorkloadSummary {
            dir: load.workload.display().to_string(),
            harvest_url: workload.meta.url.clone(),
            head_slot: workload.meta.anchor.head_slot,
            finalized_slot: workload.meta.anchor.finalized_slot,
            created_at_unix: workload.meta.created_at_unix,
            seed: workload.meta.seed,
            state_id_mode: workload.meta.state_id_mode,
        },
        idle: finish.idle,
        whole_run,
        steps: finish.steps,
        notes: finish.notes,
        cold_pools: finish.cold_pools,
    };
    report::write_json(&load.report, &report)?;
    println!("{}", report::bench_markdown(&report));
    eprintln!("report written to {}", load.report.display());
    Ok(report)
}

async fn idle_window(runner: &Runner<'_>) -> Option<Isolation> {
    let window = runner.load.idle_window;
    if window.is_zero() || !runner.monitor.enabled() {
        return None;
    }
    eprintln!("measuring a {window:?} idle control window");
    let before = runner.monitor.scrape().await;
    tokio::time::sleep(window).await;
    Monitor::delta(&before, &runner.monitor.scrape().await)
}

pub async fn run(args: BenchArgs) -> Result<BenchReport> {
    match args.mode {
        BenchMode::Sweep(args) => run_sweep(args).await,
        BenchMode::Cold(args) => run_cold(args).await,
        BenchMode::Mix(args) => run_mix(args).await,
    }
}

/// The pool a sweep sends from: the target, or only one of its variants. `None` when
/// there is nothing to send.
fn sweep_pool(workload: &Workload, name: &str, variant: Option<&str>) -> Result<Option<Pool>> {
    let Some(target) = workload.target(name) else {
        return Ok(None);
    };
    let pool = match variant {
        None => Pool::from_target(target)?,
        Some(variant) => Pool::from_target(&target.only_variant(variant))?,
    };
    Ok((!pool.is_empty()).then_some(pool))
}

pub async fn run_sweep(args: SweepArgs) -> Result<BenchReport> {
    ensure!(args.repetitions > 0, "--repetitions must be positive");
    let load = &args.load;
    let mut workload = load_workload(&load.workload, load.skip_extensions)?;
    let runner = setup(load, &workload).await?;
    let started_at_unix = unix_now();
    let idle = idle_window(&runner).await;
    let whole_before = runner.monitor.scrape().await;
    let selected = select(&args.targets, &args.groups)?;
    let mut steps = Vec::new();
    let mut notes = Vec::new();
    for (name, group, variant) in selected {
        let label = variant.map_or_else(|| name.to_string(), |v| workload::variant_label(name, v));
        // A refreshed target's requests name objects that live a few slots (or, under a
        // symbolic state id, an epoch), so they are rebuilt before every step rather than
        // once per target.
        let refreshed = workload.meta.refreshes(name, variant);
        let fixed_pools = if refreshed {
            None
        } else {
            match sweep_pool(&workload, name, variant)? {
                Some(pool) => Some(Arc::new(vec![pool])),
                None => {
                    notes.push(format!("{label}: no usable request in the workload"));
                    continue;
                }
            }
        };
        let picker = Picker::Single(0);
        let rates: Vec<f64> = if args.rates.is_empty() {
            group.default_rates().to_vec()
        } else {
            args.rates.clone()
        };
        let mut warmed = args.warmup.is_zero();
        let mut give_up: Option<String> = None;
        for (rate_index, &rate) in rates.iter().enumerate() {
            for repetition in 0..args.repetitions {
                let skip = |reason: String| {
                    let mut step = StepReport::skipped(&label, Some(group), rate, reason);
                    step.repetition = repetition;
                    step
                };
                if let Some(reason) = &give_up {
                    steps.push(skip(reason.clone()));
                    continue;
                }
                if !warmed {
                    warmed = true;
                    // Warm up on what the steps send; a refreshed target is rebuilt for it.
                    match sweep_step_pools(
                        &runner.client,
                        &mut workload,
                        (name, variant),
                        fixed_pools.as_ref(),
                        load.skip_extensions,
                    )
                    .await
                    {
                        Ok(pools) => {
                            runner.warm_up(pools, &picker, rates[0], args.warmup).await;
                        }
                        Err(reason) => eprintln!("warm-up skipped: {reason}"),
                    }
                }
                let health = match runner.wait_for_node(&label, Some(group), rate).await {
                    Ok(health) => health,
                    Err(mut step) => {
                        step.repetition = repetition;
                        give_up = give_up_reason(&step, load.max_error_rate);
                        steps.push(step);
                        continue;
                    }
                };
                // Refreshed after the health wait and the warm-up, right before the step,
                // so short-lived requests are fresh when it starts.
                let pools = match sweep_step_pools(
                    &runner.client,
                    &mut workload,
                    (name, variant),
                    fixed_pools.as_ref(),
                    load.skip_extensions,
                )
                .await
                {
                    Ok(pools) => pools,
                    Err(reason) => {
                        eprintln!("skipping {label} @ {rate} rps: {reason}");
                        steps.push(skip(reason));
                        continue;
                    }
                };
                let seed = step_seed(load.seed, &label, rate_index, repetition);
                let mut step = runner
                    .measure(&label, Some(group), pools, &picker, rate, seed, health)
                    .await;
                step.repetition = repetition;
                announce(&step);
                give_up = give_up_reason(&step, load.max_error_rate);
                steps.push(step);
                runner.cooldown().await;
            }
        }
    }
    let corpus_hash = workload.meta.corpus_hash.clone();
    finish(
        &runner,
        &workload,
        Finish {
            mode: Mode::Sweep,
            corpus_hash,
            profile: None,
            started_at_unix,
            idle,
            whole_before,
            steps,
            notes,
            cold_pools: Vec::new(),
        },
    )
    .await
}

pub async fn run_mix(args: MixArgs) -> Result<BenchReport> {
    ensure!(args.repetitions > 0, "--repetitions must be positive");
    let load = &args.load;
    let mut workload = load_workload(&load.workload, load.skip_extensions)?;
    let runner = setup(load, &workload).await?;
    let started_at_unix = unix_now();
    let idle = idle_window(&runner).await;
    let whole_before = runner.monitor.scrape().await;
    let (weights, label, frozen) = match &args.weights {
        Some(path) => (
            MixWeights::parse_file(path)?,
            "mix:custom".to_string(),
            false,
        ),
        None => (
            MixWeights::of_profile(args.profile),
            format!("mix:{}", args.profile.as_str()),
            true,
        ),
    };
    // Checked before any refresh, so a zero-weighted target is never reported missing.
    let weights = MixWeights::validated(weights)?;
    let rates: Vec<f64> = if args.rates.is_empty() {
        args.profile.default_rates().to_vec()
    } else {
        args.rates.clone()
    };
    let mut steps = Vec::new();
    let mut notes = Vec::new();
    let mut warmed = args.warmup.is_zero();
    for (rate_index, &rate) in rates.iter().enumerate() {
        for repetition in 0..args.repetitions {
            if !warmed {
                warmed = true;
                let mix = prepare_mix(
                    &runner.client,
                    &mut workload,
                    &weights,
                    load.skip_extensions,
                )
                .await?;
                match &mix.resolved {
                    Some((picker, _)) => {
                        runner.warm_up(mix.pools, picker, rate, args.warmup).await;
                    }
                    None => eprintln!("warm-up skipped: no mix target has a usable request"),
                }
            }
            let health = match runner.wait_for_node(&label, None, rate).await {
                Ok(health) => health,
                Err(mut step) => {
                    step.repetition = repetition;
                    steps.push(step);
                    continue;
                }
            };
            // Prepared after the health wait and the warm-up, right before the step, so
            // refreshed requests are fresh when it starts.
            let mix = prepare_mix(
                &runner.client,
                &mut workload,
                &weights,
                load.skip_extensions,
            )
            .await?;
            let mut step_notes = mix.notes;
            let Some((picker, identity)) = mix.resolved else {
                let mut step = StepReport::skipped(
                    &label,
                    None,
                    rate,
                    format!(
                        "no mix target has a usable request ({})",
                        mix.missing.join(", ")
                    ),
                );
                step.repetition = repetition;
                // A failed refresh is often why nothing was usable.
                for note in &step_notes {
                    notes.push(format!("{label} @ {rate}: {note}"));
                }
                step.notes = step_notes;
                steps.push(step);
                continue;
            };
            let seed = step_seed(load.seed, &label, rate_index, repetition);
            let mut step = runner
                .measure(&label, None, mix.pools, &picker, rate, seed, health)
                .await;
            step.repetition = repetition;
            step.mix = Some(identity);
            if !mix.missing.is_empty() {
                let reason = format!(
                    "mix targets without a usable request: {}",
                    mix.missing.join(", ")
                );
                if frozen {
                    step.eligibility.eligible = false;
                    step.eligibility.reasons.push(format!("frozen {reason}"));
                }
                step_notes.push(reason);
            }
            for note in &step_notes {
                notes.push(format!("{label} @ {rate}: {note}"));
            }
            step.notes.extend(step_notes);
            announce(&step);
            steps.push(step);
            runner.cooldown().await;
        }
    }
    let corpus_hash = workload.meta.corpus_hash.clone();
    finish(
        &runner,
        &workload,
        Finish {
            mode: Mode::Mix,
            corpus_hash,
            profile: args.weights.is_none().then_some(args.profile),
            started_at_unix,
            idle,
            whole_before,
            steps,
            notes,
            cold_pools: Vec::new(),
        },
    )
    .await
}

pub async fn run_cold(args: ColdArgs) -> Result<BenchReport> {
    let load = &args.load;
    let cold_dir = load.workload.join(workload::COLD_DIR);
    if !cold_dir.join("workload.json").exists() {
        bail!(
            "{} has no cold pool; harvest one with --cold-blocks or --cold-states",
            load.workload.display()
        );
    }
    let cold = load_workload(&cold_dir, load.skip_extensions)?;
    let runner = setup(load, &cold).await?;
    let started_at_unix = unix_now();
    let idle = idle_window(&runner).await;
    let whole_before = runner.monitor.scrape().await;
    let selected = select(&args.targets, &[])?;
    ensure!(
        selected.iter().all(|(_, _, variant)| variant.is_none()),
        "a cold run sends whole targets; drop the :variant from --targets"
    );
    let mut plan = Vec::new();
    for (name, group, _) in &selected {
        if let Some(target) = cold.target(name).filter(|t| !t.requests.is_empty()) {
            let rates = if args.rates.is_empty() {
                default_cold_rates(name).to_vec()
            } else {
                args.rates.clone()
            };
            plan.push((*name, *group, Pool::from_target(target)?, rates));
        }
    }
    ensure!(
        !plan.is_empty(),
        "no selected target has a cold pool (cold targets: {})",
        cold.targets
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    // Steps never reuse a request, so the whole plan must fit before any load. Each
    // step's slice of the pool is fixed now, from the exact schedule it will draw (its
    // seed comes from what the step is, see `step_seed`), so a Poisson step that draws
    // more than its expected count is caught here, and a step the health gate skips
    // leaves its slice unused instead of shifting every later one.
    let mut short = Vec::new();
    let mut planned = Vec::with_capacity(plan.len());
    for (name, group, pool, rates) in plan {
        let mut next = 0usize;
        let mut slices = Vec::with_capacity(rates.len());
        for (rate_index, &rate) in rates.iter().enumerate() {
            let seed = step_seed(load.seed, name, rate_index, 0);
            let left = pool.entries.len().saturating_sub(next);
            // Counted only as far as it matters, however high the rate.
            let drawn = Schedule::new(rate, load.duration, load.arrival, seed)
                .take(left.saturating_add(1))
                .count();
            if drawn > left {
                short.push(format!(
                    "{name}: its steps up to {rate} req/s draw more than its {} requests",
                    pool.entries.len()
                ));
                break;
            }
            slices.push((rate, next, next + drawn));
            next += drawn;
        }
        planned.push((name, group, pool, slices));
    }
    ensure!(
        short.is_empty(),
        "a cold run at these rates for {:?} per step does not fit the pool: {}; harvest a \
         larger cold pool, or lower --rates or --duration",
        load.duration,
        short.join(", ")
    );
    let mut steps = Vec::new();
    let notes = vec![COLD_NOTE.to_string()];
    let mut cold_pools = Vec::new();
    for (name, group, pool, slices) in planned {
        let entries = pool.entries.len();
        let pools = Arc::new(vec![pool]);
        let mut used = 0usize;
        let mut give_up: Option<String> = None;
        for (rate_index, (rate, start, end)) in slices.into_iter().enumerate() {
            if let Some(reason) = &give_up {
                steps.push(StepReport::skipped(name, Some(group), rate, reason.clone()));
                continue;
            }
            let health = match runner.wait_for_node(name, Some(group), rate).await {
                Ok(health) => health,
                Err(step) => {
                    give_up = give_up_reason(&step, load.max_error_rate);
                    steps.push(step);
                    continue;
                }
            };
            let picker = Picker::Sequence {
                pool: 0,
                start,
                end,
            };
            let seed = step_seed(load.seed, name, rate_index, 0);
            let mut step = runner
                .measure(
                    name,
                    Some(group),
                    pools.clone(),
                    &picker,
                    rate,
                    seed,
                    health,
                )
                .await;
            if let Some(total) = &step.total {
                let sent = usize::try_from(total.counters.scheduled).unwrap_or(usize::MAX);
                used = used.saturating_add(sent);
                step.cold_slice = Some(ColdSlice::of(&pools[0], start, start.saturating_add(sent)));
            }
            announce(&step);
            give_up = give_up_reason(&step, load.max_error_rate);
            steps.push(step);
            runner.cooldown().await;
        }
        cold_pools.push(ColdPoolUsage {
            target: name.to_string(),
            entries,
            used,
        });
    }
    let corpus_hash = cold.meta.corpus_hash.clone();
    finish(
        &runner,
        &cold,
        Finish {
            mode: Mode::Cold,
            corpus_hash,
            profile: None,
            started_at_unix,
            idle,
            whole_before,
            steps,
            notes,
            cold_pools,
        },
    )
    .await
}

/// Reports for the comparison and rendering tests.
#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;

    /// A measured step of `target` at `rate`, its total (and every row added later)
    /// eligible as `eligible` says.
    pub(crate) fn step(target: &str, rate: f64, eligible: bool) -> StepReport {
        let mut step = StepReport::skipped(target, None, rate, String::new());
        step.skipped = None;
        step.encoding = "json".to_string();
        step.eligibility = Eligibility {
            eligible,
            reasons: Vec::new(),
        };
        step.total = Some(row(target, eligible));
        step
    }

    pub(crate) fn row(name: &str, eligible: bool) -> VariantReport {
        let mut row = Recorder::default().report(name, "json", 1.0, 1.0);
        row.eligibility = Eligibility {
            eligible,
            reasons: Vec::new(),
        };
        row
    }

    pub(crate) fn report(steps: Vec<StepReport>) -> BenchReport {
        BenchReport {
            kind: "bench".to_string(),
            tool_version: "test".to_string(),
            mode: Mode::Sweep,
            cache_regime: "warm".to_string(),
            corpus_hash: "c".repeat(64),
            transport: TransportKind::Http1,
            target_url: "http://127.0.0.1:5052".to_string(),
            connections: 8,
            h2_streams: 16,
            concurrency: 8,
            arrival: Arrival::Constant,
            step_duration_s: 12.0,
            timeout_s: 30.0,
            drain_timeout_s: Some(10.0),
            seed: 42,
            verify_parity: false,
            skip_extensions: false,
            profile: None,
            started_at_unix: 0,
            finished_at_unix: 0,
            workload: WorkloadSummary {
                dir: String::new(),
                harvest_url: String::new(),
                head_slot: 0,
                finalized_slot: 0,
                created_at_unix: 0,
                seed: 42,
                state_id_mode: StateIdMode::Finalized,
            },
            idle: None,
            whole_run: None,
            steps,
            notes: Vec::new(),
            cold_pools: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::{Expect, Shape};
    use crate::workload::Request;

    fn pool(name: &str, variants: &[&str]) -> Pool {
        let mut target = Target::new(name);
        for variant in variants {
            for i in 0..3 {
                target.requests.push(Request::get(
                    variant,
                    format!("/eth/v1/{name}/{variant}/{i}"),
                    Expect::json(Shape::Object),
                ));
            }
        }
        Pool::from_target(&target).unwrap()
    }

    #[test]
    fn mix_picks_follow_the_weights() {
        let pools = vec![pool("block", &["x", "y"]), pool("genesis", &["default"])];
        let mix = MixWeights {
            slots: vec![(0, 0, 0.1), (0, 1, 0.2), (1, 0, 0.7)],
        };
        let picker = Picker::mix(&mix);
        let mut rng = Prng::new(5);
        let mut counts = [0u32; 3];
        let n = 100_000;
        for _ in 0..n {
            let (pool_index, entry) = picker.pick(&pools, &mut rng).unwrap();
            let variant = pools[pool_index].entries[entry].variant;
            counts[if pool_index == 1 { 2 } else { variant }] += 1;
        }
        for (count, expected) in counts.iter().zip([0.1, 0.2, 0.7]) {
            let share = f64::from(*count) / f64::from(n);
            assert!(
                (share - expected).abs() < 0.01,
                "share {share} vs {expected}"
            );
        }
    }

    #[test]
    fn a_sequence_sends_each_entry_once_in_order() {
        let pools = vec![pool("header", &["x", "y"])];
        let picker = Picker::Sequence {
            pool: 0,
            start: 4,
            end: usize::MAX,
        };
        let mut rng = Prng::new(1);
        let picked: Vec<_> = (0..4)
            .map(|slot| picker.pick_slot(&pools, &mut rng, slot))
            .collect();
        assert_eq!(picked, vec![Some((0, 4)), Some((0, 5)), None, None]);
        // A planned slice ends at its own end, before the pool does.
        let slice = Picker::Sequence {
            pool: 0,
            start: 1,
            end: 3,
        };
        let picked: Vec<_> = (0..3)
            .map(|slot| slice.pick_slot(&pools, &mut rng, slot))
            .collect();
        assert_eq!(picked, vec![Some((0, 1)), Some((0, 2)), None]);
        assert_eq!(picker.pools(), vec![0]);
        // A sequence draws nothing from the generator.
        assert_eq!(rng.next_u64(), Prng::new(1).next_u64());
    }

    #[test]
    fn single_target_splits_variants_evenly_and_replays_by_seed() {
        let pools = vec![pool("block", &["x", "y", "z"])];
        let picker = Picker::Single(0);
        let draw = |seed| {
            let mut rng = Prng::new(seed);
            (0..30_000)
                .map(|_| picker.pick(&pools, &mut rng).unwrap().1)
                .collect::<Vec<_>>()
        };
        let a = draw(1);
        assert_eq!(a, draw(1));
        assert_ne!(a, draw(2));
        for variant in 0..3 {
            let share = a
                .iter()
                .filter(|e| pools[0].entries[**e].variant == variant)
                .count() as f64
                / 30_000.0;
            assert!((share - 1.0 / 3.0).abs() < 0.02, "share {share}");
        }
    }

    /// Sets its flag when dropped: shows a task was cancelled and awaited.
    struct Dropped(Arc<AtomicBool>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn pending_task(set: &mut JoinSet<Result<()>>) -> Arc<AtomicBool> {
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Dropped(dropped.clone());
        set.spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
            Ok(())
        });
        dropped
    }

    #[tokio::test]
    async fn a_failed_or_late_setup_cancels_and_awaits_what_is_still_running() {
        // One task fails: the one still pending is cancelled before the error returns.
        let mut set = JoinSet::new();
        let pending = pending_task(&mut set);
        set.spawn(async { Err(anyhow!("refused")) });
        let far = Instant::now() + Duration::from_secs(30);
        let error = join_all_until(set, far, "test connections")
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("refused"), "{error:#}");
        assert!(pending.load(Ordering::SeqCst));

        // Nothing fails, but the deadline passes.
        let mut set = JoinSet::new();
        let first = pending_task(&mut set);
        let second = pending_task(&mut set);
        set.spawn(async { Ok(()) });
        let soon = Instant::now() + Duration::from_millis(100);
        let error = join_all_until(set, soon, "test connections")
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("did not finish in time"),
            "{error}"
        );
        assert!(first.load(Ordering::SeqCst) && second.load(Ordering::SeqCst));

        // Everything done in time.
        let mut set = JoinSet::new();
        for i in 0..3 {
            set.spawn(async move { Ok(i) });
        }
        let mut done = join_all_until(set, far, "test connections").await.unwrap();
        done.sort_unstable();
        assert_eq!(done, vec![0, 1, 2]);
    }

    #[test]
    fn the_scheduler_stops_when_cancelled_however_far_its_next_request() {
        let cancel = Arc::new(AtomicBool::new(false));
        assert!(sleep_until_or_cancelled(std::time::Instant::now(), &cancel));
        let setter = {
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                cancel.store(true, Ordering::Relaxed);
            })
        };
        let started = std::time::Instant::now();
        let far = started + Duration::from_secs(60);
        assert!(!sleep_until_or_cancelled(far, &cancel));
        assert!(started.elapsed() < Duration::from_secs(2));
        setter.join().unwrap();
        // A dropped run sets the flag.
        let flag = Arc::new(AtomicBool::new(false));
        drop(CancelOnDrop(flag.clone()));
        assert!(flag.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn a_slow_health_check_cannot_outlive_the_wait() {
        // Accepts the connection and never answers; the control client would wait 60 s.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let silent = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let client = BeaconClient::new(&url, Duration::from_secs(60)).unwrap();
        let clock = ChainClock {
            genesis_time: 0,
            slot_duration_ms: 12_000,
            slots_per_epoch: 32,
        };
        let started = Instant::now();
        let reason = wait_healthy(
            &client,
            &clock,
            Duration::from_secs(60),
            Duration::from_millis(300),
        )
        .await
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert!(reason.contains("did not answer"), "{reason}");
        silent.abort();
    }

    #[tokio::test]
    async fn a_scheduler_failure_stops_the_run_and_its_workers() {
        // The kernel accepts the connections; nothing is ever sent on them.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let config = LoadConfig {
            endpoint: Arc::new(Endpoint::new(TransportKind::Http1, &url).unwrap()),
            connections: 4,
            h2_streams: 1,
            timeout: Duration::from_secs(5),
            drain_timeout: Duration::from_secs(5),
            arrival: Arrival::Constant,
            verify_parity: false,
            clock: None,
            shared_h2: None,
        };
        let pools = Arc::new(vec![pool("block", &["x"])]);
        // A slot naming a variant the pool does not have: the first pick fails.
        let picker = Picker::Mix(vec![(0, 7, 1.0)]);
        let started = Instant::now();
        let Err(error) =
            run_open_loop(&config, pools, &picker, 10.0, Duration::from_secs(30), 1).await
        else {
            panic!("a picker that finds nothing fails the run");
        };
        assert!(error.to_string().contains("found no request"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn worker_counts_never_wrap_and_step_seeds_follow_the_step() {
        let config = |kind, connections, h2_streams| LoadConfig {
            endpoint: Arc::new(Endpoint::new(kind, "http://127.0.0.1:5052").unwrap()),
            connections,
            h2_streams,
            timeout: Duration::from_secs(1),
            drain_timeout: Duration::from_secs(1),
            arrival: Arrival::Constant,
            verify_parity: false,
            clock: None,
            shared_h2: None,
        };
        assert_eq!(config(TransportKind::Http2, 8, 16).workers().unwrap(), 128);
        assert!(
            config(TransportKind::Http2, usize::MAX, 2)
                .workers()
                .is_err()
        );
        assert_eq!(
            config(TransportKind::Http1, 8, usize::MAX)
                .workers()
                .unwrap(),
            8
        );
        assert_eq!(config(TransportKind::Http1, 0, 1).workers().unwrap(), 1);

        let seed = step_seed(42, "block", 1, 0);
        assert_eq!(seed, step_seed(42, "block", 1, 0));
        for other in [
            step_seed(43, "block", 1, 0),
            step_seed(42, "header", 1, 0),
            step_seed(42, "block", 2, 0),
            step_seed(42, "block", 1, 1),
        ] {
            assert_ne!(seed, other);
        }
    }

    #[test]
    fn selection_follows_the_catalog_and_rejects_unknown_targets() {
        let targets = vec!["block:ssz".to_string(), "genesis".to_string()];
        let selected = select(&targets, &[]).unwrap();
        assert_eq!(
            selected,
            vec![
                ("genesis", Group::Polling, None),
                ("block", Group::Blocks, Some("ssz"))
            ]
        );
        let polling = select(&[], &[Group::Polling]).unwrap();
        assert_eq!(polling.len(), 3);
        assert!(select(&["nope".to_string()], &[]).is_err());
        assert!(select(&["block:".to_string()], &[]).is_err());
        assert_eq!(default_cold_rates("state_fork"), &[0.1, 0.5, 1.0]);
        assert_eq!(default_cold_rates("block_rewards"), &[0.1, 0.5, 1.0]);
        assert_eq!(default_cold_rates("block"), &[20.0, 100.0]);
    }
}
