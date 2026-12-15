//! In-process latency of the light client and rewards routes, through the
//! whole Beacon API router the node serves, so every layer a request crosses
//! is in what is timed. A sample is one request: handing it to the router,
//! the response, and reading its body to the end (the body is not copied).
//!
//! Ignored by a plain `cargo test`: each is a measurement rather than a check,
//! and wants a release build with nothing else running:
//!
//! ```text
//! cargo test --release -p ethlambda-rpc --lib beacon::benches -- --ignored --nocapture --test-threads=1
//! ```
//!
//! `BENCH_RUNS` (default 30) sets how many runs each measurement repeats, and
//! `BENCH_VALIDATORS` (comma-separated, default `100000`) the registry sizes
//! the rewards and bootstrap measurements build their chain with. Each prints
//! Markdown tables: percentiles over every sample, and the median and standard
//! deviation of the runs' own p99, so one noisy run shows instead of hiding in
//! the pool. The test binary runs on the system allocator, not the node's
//! jemalloc.
//!
//! They still assert what makes the numbers mean what they say: a latest light
//! client hit reads no storage and hands out the published allocation, and
//! concurrent requests for an epoch nobody has computed share one accounting.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Extension, Router,
    body::{Body, Bytes},
    http::{Request, StatusCode, header},
};
use ethlambda_state_transition::beacon::{
    fork_choice::get_forkchoice_store,
    helpers::{
        altair::get_next_sync_committee,
        electra::get_next_sync_committee_indices,
        fulu::initialize_proposer_lookahead,
        test_state::{secret_key_for, with_validators_at},
    },
    light_client::{
        LightClientFinalityUpdate, LightClientHeader, LightClientOptimisticUpdate,
        LightClientUpdate, StateGindices, deneb, floorlog2, zero_branch,
    },
    rewards::{
        EpochRewardSnapshot, compute_attestation_rewards_from_accounting_state,
        compute_block_rewards,
    },
    stf::{ExecutionEngine, OwnedBlockCaches, state_transition},
};
use ethlambda_storage::{
    ForkCheckpoints, StorageBackend, StorageReadView, StorageWriteBatch, Store,
    backend::InMemoryBackend,
    light_client::{EncodedUpdate, LightClientBatch, StoredUpdate, UpdateProvenance},
};
use ethlambda_types::{
    beacon::{
        config::Config,
        containers::{
            BeaconState, SignedBeaconBlock,
            altair::{SyncAggregate, SyncCommittee},
            deneb::ExecutionPayloadHeader,
            electra::{self, BeaconBlockBody},
            shared::BeaconBlockHeader,
        },
        fork::ForkName,
        preset::{epochs_per_sync_committee_period, slots_per_epoch},
        primitives::{BlsPubkey, BlsSignature},
    },
    primitives::{H256, HashTreeRoot as _},
};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

use super::{
    ApiError,
    admission::{Gate, RpcAdmission},
    coalesce::SharedCache,
    rewards::ACCOUNTINGS_COMPUTED,
    submissions::SubmissionLedger,
};
use crate::test_utils::{
    beacon_store_with_config, beacon_store_with_config_on, fulu_signed_block_on,
    phase0_beacon_state,
};

const SSZ: &str = "application/octet-stream";

fn runs() -> usize {
    env_number("BENCH_RUNS").unwrap_or(30)
}

fn env_number(name: &str) -> Option<usize> {
    std::env::var(name).ok().map(|value| {
        value
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("{name}={value} is not a number"))
    })
}

fn validator_counts() -> Vec<usize> {
    std::env::var("BENCH_VALIDATORS")
        .unwrap_or_else(|_| "100000".to_owned())
        .split(',')
        .map(|count| {
            count
                .trim()
                .parse()
                .expect("BENCH_VALIDATORS lists numbers")
        })
        .collect()
}

fn current_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn multi_thread(workers: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .unwrap()
}

// ---------------------------------------------------------------------------
// Samples and their tables
// ---------------------------------------------------------------------------

/// Every sample of one measurement, by run.
#[derive(Default)]
struct Samples {
    runs: Vec<Vec<Duration>>,
}

impl Samples {
    fn run(&mut self) -> &mut Vec<Duration> {
        self.runs.push(Vec::new());
        self.runs.last_mut().unwrap()
    }

    fn all_sorted(&self) -> Vec<Duration> {
        let mut all: Vec<Duration> = self.runs.iter().flatten().copied().collect();
        all.sort_unstable();
        all
    }
}

fn percentile(sorted: &[Duration], quantile: f64) -> Duration {
    let rank = ((sorted.len() - 1) as f64 * quantile).round() as usize;
    sorted[rank]
}

fn micros(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1e6
}

/// A cell in microseconds, or milliseconds past ten of them.
fn time_cell(duration: Duration) -> String {
    let micros = micros(duration);
    if micros >= 10_000.0 {
        format!("{:.1} ms", micros / 1000.0)
    } else {
        format!("{micros:.1} µs")
    }
}

fn print_header(title: &str) {
    println!();
    println!("#### {title}");
    println!();
    println!(
        "| Measurement | Samples | p50 | p95 | p99 | max | mean | p99 per run, median ± sd | Requests/s (one at a time) |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
}

fn print_row(label: &str, samples: &Samples) {
    let all = samples.all_sorted();
    let total: Duration = all.iter().sum();
    let mean = total / all.len() as u32;
    let mut run_p99: Vec<f64> = samples
        .runs
        .iter()
        .filter(|run| !run.is_empty())
        .map(|run| {
            let mut sorted = run.clone();
            sorted.sort_unstable();
            micros(percentile(&sorted, 0.99))
        })
        .collect();
    run_p99.sort_by(f64::total_cmp);
    let median = run_p99[run_p99.len() / 2];
    let average = run_p99.iter().sum::<f64>() / run_p99.len() as f64;
    let deviation = (run_p99
        .iter()
        .map(|p99| (p99 - average).powi(2))
        .sum::<f64>()
        / run_p99.len() as f64)
        .sqrt();
    let per_second = all.len() as f64 / total.as_secs_f64();
    println!(
        "| {label} | {} | {} | {} | {} | {} | {} | {} ± {} | {per_second:.0} |",
        all.len(),
        time_cell(percentile(&all, 0.50)),
        time_cell(percentile(&all, 0.95)),
        time_cell(percentile(&all, 0.99)),
        time_cell(*all.last().unwrap()),
        time_cell(mean),
        time_cell(Duration::from_secs_f64(median / 1e6)),
        time_cell(Duration::from_secs_f64(deviation / 1e6)),
    );
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

fn get(uri: &str, accept: Option<&str>) -> Request<Body> {
    let mut request = Request::get(uri);
    if let Some(accept) = accept {
        request = request.header(header::ACCEPT, accept);
    }
    request.body(Body::empty()).unwrap()
}

fn post(uri: &str, body: String) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap()
}

/// What a response was: its status, how many body bytes it sent, and its
/// first chunk.
struct Sent {
    status: StatusCode,
    bytes: usize,
    first: Option<Bytes>,
}

/// Sends `request` and reads the whole body, chunk by chunk.
async fn send(app: &Router, request: Request<Body>) -> Sent {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let mut body = response.into_body();
    let mut bytes = 0;
    let mut first = None;
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.unwrap().into_data() {
            bytes += data.len();
            first.get_or_insert(data);
        }
    }
    Sent {
        status,
        bytes,
        first,
    }
}

/// Times `count` requests made by `request`, one after the other, each
/// required to answer `200`. Returns the body size of the last.
async fn time_sequential(
    app: &Router,
    count: usize,
    samples: &mut Vec<Duration>,
    mut request: impl FnMut(usize) -> Request<Body>,
) -> usize {
    let mut bytes = 0;
    for index in 0..count {
        let request = request(index);
        let started = Instant::now();
        let sent = send(app, request).await;
        samples.push(started.elapsed());
        assert_eq!(sent.status, StatusCode::OK);
        bytes = sent.bytes;
    }
    bytes
}

/// The router `build_beacon_api_router` builds, with its admission handed back
/// too, so a measurement can start from empty caches whenever it wants.
fn router_with(store: &Store) -> (Router, RpcAdmission) {
    let admission = RpcAdmission::default();
    let router = Router::new()
        .merge(super::routes("bench", "peer".to_owned()))
        .with_state(store.clone())
        .layer(Extension(admission.clone()))
        .layer(Extension(SubmissionLedger::default()));
    (router, admission)
}

/// A backend that counts every use of it.
struct CountingBackend {
    inner: InMemoryBackend,
    uses: AtomicUsize,
}

impl StorageBackend for CountingBackend {
    fn begin_read(
        &self,
    ) -> Result<Box<dyn StorageReadView + '_>, Box<dyn std::error::Error + Send + Sync>> {
        self.uses.fetch_add(1, Ordering::SeqCst);
        self.inner.begin_read()
    }

    fn begin_write(
        &self,
    ) -> Result<Box<dyn StorageWriteBatch + 'static>, Box<dyn std::error::Error + Send + Sync>>
    {
        self.uses.fetch_add(1, Ordering::SeqCst);
        self.inner.begin_write()
    }
}

// ---------------------------------------------------------------------------
// Light client data the size mainnet's is
// ---------------------------------------------------------------------------

/// A fulu header at `slot`, with every field the size mainnet's has.
fn fulu_header(slot: u64) -> LightClientHeader {
    LightClientHeader::Fulu(deneb::LightClientHeader {
        beacon: BeaconBlockHeader {
            slot,
            proposer_index: 1_234_567,
            parent_root: H256::repeat_byte(0x11),
            state_root: H256::repeat_byte(0x22),
            body_root: H256::repeat_byte(0x33),
        },
        execution: ExecutionPayloadHeader {
            block_number: 23_000_000,
            gas_limit: 45_000_000,
            gas_used: 21_000_000,
            timestamp: 1_765_000_000,
            extra_data: vec![0xab; 32].try_into().unwrap(),
            ..ExecutionPayloadHeader::empty()
        },
        execution_branch: zero_branch(),
    })
}

/// A fulu update attested at `slot`: a full sync aggregate, a next sync
/// committee and a finalized header when `full`, as the best update of a
/// period carries them.
fn fulu_update(slot: u64, full: bool) -> LightClientUpdate {
    let gindices = StateGindices::of(ForkName::Fulu);
    let mut aggregate = SyncAggregate::default();
    for bit in 0..aggregate.sync_committee_bits.len() {
        aggregate.sync_committee_bits.set(bit, true).unwrap();
    }
    let next = full.then(|| {
        let branch = vec![H256::repeat_byte(7); floorlog2(gindices.next_sync_committee)];
        (SyncCommittee::empty(), branch)
    });
    let finality = (
        fulu_header(slot - 64),
        vec![H256::repeat_byte(9); floorlog2(gindices.finalized_root)],
    );
    LightClientUpdate::new(fulu_header(slot), next, Some(finality), aggregate, slot + 1).unwrap()
}

/// The JSON body of a latest update, as the collector publishes it.
fn versioned_json(data: &impl serde::Serialize) -> Bytes {
    serde_json::to_vec(&serde_json::json!({ "version": "fulu", "data": data }))
        .unwrap()
        .into()
}

/// The latest finality and optimistic updates, encoded once.
fn latest_updates() -> (Arc<EncodedUpdate>, Arc<EncodedUpdate>) {
    let slot = 13_000_000;
    let update = fulu_update(slot, false);
    let finality = LightClientFinalityUpdate::from(&update);
    let optimistic = LightClientOptimisticUpdate::from(&update);
    let encoded = |json: Bytes, ssz: Vec<u8>, finalized_root| {
        Arc::new(EncodedUpdate {
            fork: ForkName::Fulu,
            json,
            ssz: ssz.into(),
            attested_root: H256::repeat_byte(1),
            finalized_root,
            signature_slot: slot + 1,
            has_supermajority: true,
        })
    };
    (
        encoded(
            versioned_json(&finality),
            finality.to_ssz(),
            Some(H256::repeat_byte(2)),
        ),
        encoded(versioned_json(&optimistic), optimistic.to_ssz(), None),
    )
}

// ---------------------------------------------------------------------------
// The latest updates
// ---------------------------------------------------------------------------

/// `finality_update` and `optimistic_update`, JSON and SSZ, warm: the latest
/// updates are published, and every request hands out their bytes.
#[test]
#[ignore = "a measurement; run in a release build with --ignored --nocapture"]
fn latest_light_client_updates() {
    const PER_RUN: usize = 10_000;
    let runtime = current_thread();
    let backend = Arc::new(CountingBackend {
        inner: InMemoryBackend::new(),
        uses: AtomicUsize::new(0),
    });
    let (store, _) = runtime.block_on(async {
        beacon_store_with_config_on(
            backend.clone(),
            BeaconState::Phase0(phase0_beacon_state(64, H256::ZERO)),
            Config::mainnet(),
        )
    });
    let app = crate::build_beacon_api_router(store.clone(), "bench", "peer".to_owned());
    let (finality, optimistic) = latest_updates();
    store
        .light_client_writer()
        .publish(Some(finality.clone()), Some(optimistic.clone()));
    // The anchor's state writer runs in the background: wait until it is done
    // with storage, so what follows counts the requests' reads alone.
    runtime.block_on(async {
        while store.light_client_collected().is_err() || {
            let before = backend.uses.load(Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
            backend.uses.load(Ordering::SeqCst) != before
        } {}
    });
    let uses_before = backend.uses.load(Ordering::SeqCst);

    let variants = [
        (
            "finality_update, JSON",
            "/eth/v1/beacon/light_client/finality_update",
            None,
            finality.json.clone(),
        ),
        (
            "finality_update, SSZ",
            "/eth/v1/beacon/light_client/finality_update",
            Some(SSZ),
            finality.ssz.clone(),
        ),
        (
            "optimistic_update, JSON",
            "/eth/v1/beacon/light_client/optimistic_update",
            None,
            optimistic.json.clone(),
        ),
        (
            "optimistic_update, SSZ",
            "/eth/v1/beacon/light_client/optimistic_update",
            Some(SSZ),
            optimistic.ssz.clone(),
        ),
    ];
    print_header(&format!(
        "Latest light client updates, warm, one request at a time ({} runs of {PER_RUN})",
        runs()
    ));
    let mut shared = 0;
    let mut sent = 0;
    for (label, uri, accept, published) in &variants {
        let mut samples = Samples::default();
        runtime.block_on(async {
            for _ in 0..2_000 {
                send(&app, get(uri, *accept)).await;
            }
            for _ in 0..runs() {
                let run = samples.run();
                for _ in 0..PER_RUN {
                    let request = get(uri, *accept);
                    let started = Instant::now();
                    let reply = send(&app, request).await;
                    run.push(started.elapsed());
                    assert_eq!(reply.status, StatusCode::OK);
                    let first = reply.first.unwrap();
                    assert_eq!(reply.bytes, published.len());
                    sent += 1;
                    shared += usize::from(first.as_ptr() == published.as_ptr());
                }
            }
        });
        print_row(&format!("{label} ({} B)", published.len()), &samples);
    }
    let reads = backend.uses.load(Ordering::SeqCst) - uses_before;
    println!();
    println!(
        "Storage reads or writes during the requests: {reads}. Responses whose body is the \
         published allocation: {shared} of {sent}."
    );
    assert_eq!(reads, 0, "a latest hit reads no storage");
    assert_eq!(shared, sent, "a latest hit hands out the published bytes");

    // Throughput with many clients at once, on a runtime as wide as the node's.
    let workers = std::thread::available_parallelism().map_or(8, usize::from);
    println!();
    println!("#### Latest light client updates, warm, {workers} worker threads, 256 clients");
    println!();
    println!("| Measurement | Requests | Wall time | Requests/s |");
    println!("|---|---|---|---|");
    let wide = multi_thread(workers);
    for (label, uri, accept, _) in &variants {
        const CLIENTS: usize = 256;
        const EACH: usize = 2_000;
        let started = Instant::now();
        wide.block_on(async {
            let clients: Vec<_> = (0..CLIENTS)
                .map(|_| {
                    let app = app.clone();
                    let uri = uri.to_string();
                    let accept = *accept;
                    tokio::spawn(async move {
                        for _ in 0..EACH {
                            let reply = send(&app, get(&uri, accept)).await;
                            assert_eq!(reply.status, StatusCode::OK);
                        }
                    })
                })
                .collect();
            for client in clients {
                client.await.unwrap();
            }
        });
        let elapsed = started.elapsed();
        let requests = CLIENTS * EACH;
        println!(
            "| {label} | {requests} | {} | {:.0} |",
            time_cell(elapsed),
            requests as f64 / elapsed.as_secs_f64()
        );
    }
}

// ---------------------------------------------------------------------------
// Best updates
// ---------------------------------------------------------------------------

/// `updates` over 1, 32 and 128 periods, JSON and SSZ. Every request reads its
/// rows and encodes them: nothing about a range is cached.
#[test]
#[ignore = "a measurement; run in a release build with --ignored --nocapture"]
fn light_client_update_ranges() {
    let runtime = current_thread();
    let (store, _) = runtime.block_on(async {
        beacon_store_with_config(
            BeaconState::Phase0(phase0_beacon_state(64, H256::ZERO)),
            Config::mainnet(),
        )
    });
    // Mainnet's fulu periods start at 1607.
    let first_period = 1_610;
    let period_slots = epochs_per_sync_committee_period() * slots_per_epoch();
    let mut batch = LightClientBatch::default();
    for period in first_period..first_period + 128 {
        let slot = period * period_slots + 100;
        let update = fulu_update(slot, true);
        let stored = StoredUpdate {
            provenance: UpdateProvenance {
                fork: ForkName::Fulu,
                signature_root: H256::repeat_byte(1),
                attested_root: H256::repeat_byte(2),
                finalized_root: Some(H256::repeat_byte(3)),
                signature_slot: slot + 1,
                attested_slot: slot,
                finalized_slot: slot - 64,
                participants: 512,
                committee_size: 512,
                has_next_sync_committee: true,
            },
            ssz: update.to_ssz(),
        };
        batch.set_best(period, Some(&stored));
    }
    store.light_client_writer().commit(batch).unwrap();
    let app = crate::build_beacon_api_router(store, "bench", "peer".to_owned());

    print_header(&format!(
        "Light client updates by range, mainnet-sized fulu updates ({} runs)",
        runs()
    ));
    for count in [1, 32, 128] {
        for (encoding, accept) in [("JSON", None), ("SSZ", Some(SSZ))] {
            let per_run = (2_000 / count).max(10);
            let uri = format!(
                "/eth/v1/beacon/light_client/updates?start_period={first_period}&count={count}"
            );
            let mut samples = Samples::default();
            let bytes = runtime.block_on(async {
                for _ in 0..per_run / 4 {
                    send(&app, get(&uri, accept)).await;
                }
                let mut bytes = 0;
                for _ in 0..runs() {
                    bytes =
                        time_sequential(&app, per_run, samples.run(), |_| get(&uri, accept)).await;
                }
                bytes
            });
            print_row(
                &format!("{count} period(s), {encoding} ({} KiB)", bytes / 1024),
                &samples,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// A chain the size of a real registry
// ---------------------------------------------------------------------------

/// A fulu chain of `validators` validators: an anchor at slot 62, and a block
/// at 63 whose post-state settles epoch 0. Epoch 0's participation mixes every
/// combination of flags, a tenth of the registry has compounding credentials and
/// a larger balance, and one in a thousand is slashed. Keys are real only where
/// a signature or an aggregate needs them (the sync committee, the proposers):
/// a registry of real keys would take minutes to derive and change nothing
/// measured.
struct LargeChain {
    store: Store,
    config: Config,
    /// The block at 63, its root, and its parent's (the anchor's) post-state.
    block: SignedBeaconBlock,
    root: H256,
    parent_state: BeaconState,
    /// The block's post-state, which settles epoch 0.
    state: BeaconState,
    validators: usize,
    /// The sync committee's members, a seat each.
    sync_members: Vec<u64>,
}

fn real_pubkey(index: u64) -> BlsPubkey {
    BlsPubkey(secret_key_for(index as usize).sk_to_pk().to_bytes())
}

impl LargeChain {
    fn new(validators: usize) -> Self {
        let started = Instant::now();
        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let mut state = with_validators_at(ForkName::Fulu, validators);
        let BeaconState::Fulu(inner) = &mut state else {
            unreachable!("built as fulu")
        };
        inner.slot = 62;
        for index in 0..validators as u64 {
            let validator = state.validator_mut(index).unwrap();
            let mut key = [0u8; 48];
            key[0] = 0x8f;
            key[1..9].copy_from_slice(&index.to_le_bytes());
            validator.pubkey = BlsPubkey(key);
            if index % 10 == 3 {
                validator.withdrawal_credentials.0[0] = 0x02;
                validator.effective_balance = 64_000_000_000;
            }
            if index % 1000 == 7 {
                validator.slashed = true;
            }
            if index % 10 == 3 {
                *state.balance_mut(index).unwrap() = 64_123_456_789;
            }
        }
        for current in [false, true] {
            let mut flags = state.epoch_participation_mut(current).unwrap();
            for index in 0..validators {
                *flags.get_mut(index).unwrap() = (index % 8) as u8;
            }
        }
        state.apply_pending_mutations();

        // Real keys where a signature or an aggregate is checked.
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let members = get_next_sync_committee_indices(&state).unwrap();
        for index in lookahead.iter().chain(&members) {
            state.validator_mut(*index).unwrap().pubkey = real_pubkey(*index);
        }
        let sync_committee = get_next_sync_committee(&state).unwrap();
        let BeaconState::Fulu(inner) = &mut state else {
            unreachable!("built as fulu")
        };
        inner.proposer_lookahead = lookahead.try_into().unwrap();
        inner.current_sync_committee = sync_committee.clone();
        inner.next_sync_committee = sync_committee;

        let body = BeaconBlockBody::empty();
        let slot = state.slot();
        let header = state.latest_block_header_mut();
        header.slot = slot;
        header.body_root = body.hash_tree_root();
        header.state_root = H256::ZERO;
        state.apply_pending_mutations();
        let header = state.latest_block_header().clone();
        let anchor = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: header.slot,
                proposer_index: header.proposer_index,
                parent_root: header.parent_root,
                state_root: state.hash_tree_root(),
                body,
            },
            signature: BlsSignature::default(),
        });
        let mut store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state.clone(),
            anchor,
            &config,
        )
        .unwrap();

        let block = fulu_signed_block_on(&state, 63, &config);
        let mut post = state.clone();
        state_transition(
            &mut post,
            &block,
            true,
            &config,
            &ExecutionEngine::valid(),
            OwnedBlockCaches::default().caches(),
        )
        .unwrap();
        let root = block.message_hash_tree_root();
        store.insert_signed_block(root, block.clone()).unwrap();
        store.insert_state(root, post.clone()).unwrap();
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .unwrap();
        println!();
        println!(
            "Built a fulu chain of {validators} validators in {}.",
            time_cell(started.elapsed())
        );
        Self {
            store,
            config,
            block,
            root,
            parent_state: state,
            state: post,
            validators,
            sync_members: members,
        }
    }

    /// `count` validator indices spread over the registry, as a request body.
    fn indices(&self, count: usize) -> String {
        let step = self.validators / count;
        let ids: Vec<String> = (0..count)
            .map(|position| format!("\"{}\"", position * step + 1))
            .collect();
        format!("[{}]", ids.join(","))
    }

    /// `count` validators named by key, spread over the registry.
    fn pubkeys(&self, count: usize) -> String {
        let step = self.validators / count;
        let ids: Vec<String> = (0..count)
            .map(|position| {
                let index = (position * step + 1) as u64;
                let key = self.state.validator(index).unwrap().pubkey;
                format!("\"0x{}\"", hex::encode(key.0))
            })
            .collect();
        format!("[{}]", ids.join(","))
    }
}

const ATTESTATIONS: &str = "/eth/v1/beacon/rewards/attestations/0";

/// Times one request per run, each on a router of its own: nothing is kept in
/// the reward and bootstrap caches, while the store still holds the states it
/// keeps in memory, as a node's does for the recent blocks clients ask about.
fn time_cold(
    runtime: &tokio::runtime::Runtime,
    store: &Store,
    samples: &mut Samples,
    request: impl Fn() -> Request<Body>,
) -> usize {
    let mut bytes = 0;
    for _ in 0..runs() {
        let (app, _) = router_with(store);
        let run = samples.run();
        bytes = runtime.block_on(time_sequential(&app, 1, run, |_| request()));
    }
    bytes
}

/// The attestation rewards of a settled epoch: the accounting alone, then
/// through the route, cold and warm, for everyone and for a few.
#[test]
#[ignore = "a measurement; run in a release build with --ignored --nocapture"]
fn attestation_rewards() {
    let runtime = current_thread();
    for validators in validator_counts() {
        let chain = runtime.block_on(async { LargeChain::new(validators) });

        print_header(&format!(
            "Attestation rewards, {validators} validators ({} runs)",
            runs()
        ));
        let mut samples = Samples::default();
        let mut heap_bytes = 0;
        for _ in 0..runs() {
            let started = Instant::now();
            let snapshot =
                compute_attestation_rewards_from_accounting_state(&chain.state, &chain.config)
                    .unwrap();
            samples.run().push(started.elapsed());
            heap_bytes = snapshot.heap_bytes();
            assert_eq!(snapshot.validator_count(), validators);
        }
        print_row("`EpochRewardSnapshot` built from the state", &samples);

        let mut samples = Samples::default();
        let bytes = time_cold(&runtime, &chain.store, &mut samples, || {
            post(ATTESTATIONS, "[]".to_owned())
        });
        print_row(
            &format!("everyone, cold ({:.1} MiB)", bytes as f64 / 1048576.0),
            &samples,
        );
        let mut samples = Samples::default();
        time_cold(&runtime, &chain.store, &mut samples, || {
            post(ATTESTATIONS, chain.indices(1))
        });
        print_row("1 index, cold", &samples);

        let (app, _) = router_with(&chain.store);
        let mut samples = Samples::default();
        runtime.block_on(async {
            send(&app, post(ATTESTATIONS, String::new())).await;
            for _ in 0..runs() {
                time_sequential(&app, 20, samples.run(), |_| {
                    post(ATTESTATIONS, String::new())
                })
                .await;
            }
        });
        print_row("everyone, warm (kept `data` bytes)", &samples);
        for count in [1, 64, 512, 1024] {
            let body = chain.indices(count);
            let mut samples = Samples::default();
            runtime.block_on(async {
                for _ in 0..runs() {
                    time_sequential(&app, 100, samples.run(), |_| {
                        post(ATTESTATIONS, body.clone())
                    })
                    .await;
                }
            });
            print_row(&format!("{count} indices, warm"), &samples);
        }
        let body = chain.pubkeys(64);
        let mut samples = Samples::default();
        runtime.block_on(async {
            for _ in 0..runs() {
                time_sequential(&app, 100, samples.run(), |_| {
                    post(ATTESTATIONS, body.clone())
                })
                .await;
            }
        });
        print_row("64 public keys, warm", &samples);
        println!();
        println!(
            "`EpochRewardSnapshot::heap_bytes()` at {validators} validators: {heap_bytes} B \
             ({:.2} MiB, {:.2} B per validator).",
            heap_bytes as f64 / 1048576.0,
            heap_bytes as f64 / validators as f64
        );

        // Every client asking at once for an epoch no one has computed yet.
        let wide = multi_thread(std::thread::available_parallelism().map_or(8, usize::from));
        println!();
        println!("#### Concurrent cold requests for one epoch, {validators} validators");
        println!();
        println!("| Clients | Accountings computed | Wall time | p50 | p99 | max | Statuses |");
        println!("|---|---|---|---|---|---|---|");
        for clients in [1, 8, 32, 128] {
            let (app, _) = router_with(&chain.store);
            let computed_before = ACCOUNTINGS_COMPUTED.load(Ordering::SeqCst);
            let started = Instant::now();
            let replies = wide.block_on(async {
                let tasks: Vec<_> = (0..clients)
                    .map(|client| {
                        let app = app.clone();
                        let body = format!("[\"{}\"]", client * 7 + 1);
                        tokio::spawn(async move {
                            let started = Instant::now();
                            let sent = send(&app, post(ATTESTATIONS, body)).await;
                            (sent.status, started.elapsed())
                        })
                    })
                    .collect();
                let mut replies = Vec::new();
                for task in tasks {
                    replies.push(task.await.unwrap());
                }
                replies
            });
            let wall = started.elapsed();
            let computed = ACCOUNTINGS_COMPUTED.load(Ordering::SeqCst) - computed_before;
            let ok = replies
                .iter()
                .filter(|(status, _)| *status == StatusCode::OK)
                .count();
            let busy = replies
                .iter()
                .filter(|(status, _)| *status == StatusCode::SERVICE_UNAVAILABLE)
                .count();
            let mut latencies: Vec<Duration> = replies.iter().map(|(_, took)| *took).collect();
            latencies.sort_unstable();
            println!(
                "| {clients} | {computed} | {} | {} | {} | {} | {ok} × 200, {busy} × 503 |",
                time_cell(wall),
                time_cell(percentile(&latencies, 0.5)),
                time_cell(percentile(&latencies, 0.99)),
                time_cell(*latencies.last().unwrap()),
            );
            assert_eq!(ok + busy, clients, "a client is answered or told to retry");
            assert!(ok > 0);
            assert_eq!(computed, 1, "{clients} clients share one accounting");
        }
        shared_flight(&wide, &chain);
    }
}

/// The flight the route shares an accounting through, with nothing in front of
/// it: every caller is past admission at once, and each asks for the same
/// epoch no one has computed.
fn shared_flight(runtime: &tokio::runtime::Runtime, chain: &LargeChain) {
    type Accountings = SharedCache<u64, Arc<EpochRewardSnapshot>>;
    println!();
    println!(
        "#### One epoch's accounting asked for at once through `SharedCache`, {} validators",
        chain.validators
    );
    println!();
    println!("| Callers | Accountings computed | Wall time | p50 | p99 | max | Answered |");
    println!("|---|---|---|---|---|---|---|");
    let state = Arc::new(chain.state.clone());
    for callers in [1, 8, 32, 128, 512] {
        let cache: Arc<Accountings> = Arc::new(SharedCache::new(256 << 20, 16));
        let gate = Gate::new("bench", 4, 32, Duration::from_secs(60));
        let computed = Arc::new(AtomicUsize::new(0));
        let started = Instant::now();
        let answers = runtime.block_on(async {
            let tasks: Vec<_> = (0..callers)
                .map(|_| {
                    let cache = Arc::clone(&cache);
                    let gate = gate.clone();
                    let state = Arc::clone(&state);
                    let computed = Arc::clone(&computed);
                    let config = chain.config.clone();
                    tokio::spawn(async move {
                        let started = Instant::now();
                        let compute = move |state: Arc<BeaconState>| {
                            computed.fetch_add(1, Ordering::SeqCst);
                            let snapshot =
                                compute_attestation_rewards_from_accounting_state(&state, &config)
                                    .map_err(|_| ApiError::Internal("accounting failed"))?;
                            let bytes = snapshot.heap_bytes();
                            Ok((Arc::new(snapshot), bytes))
                        };
                        let answer = cache
                            .get_or_compute(
                                &gate,
                                Duration::from_secs(60),
                                0,
                                async move { Ok(state) },
                                compute,
                            )
                            .await;
                        (answer.is_ok(), started.elapsed())
                    })
                })
                .collect();
            let mut answers = Vec::new();
            for task in tasks {
                answers.push(task.await.unwrap());
            }
            answers
        });
        let wall = started.elapsed();
        let answered = answers.iter().filter(|(ok, _)| *ok).count();
        let mut latencies: Vec<Duration> = answers.iter().map(|(_, took)| *took).collect();
        latencies.sort_unstable();
        let computed = computed.load(Ordering::SeqCst);
        println!(
            "| {callers} | {computed} | {} | {} | {} | {} | {answered} of {callers} |",
            time_cell(wall),
            time_cell(percentile(&latencies, 0.5)),
            time_cell(percentile(&latencies, 0.99)),
            time_cell(*latencies.last().unwrap()),
        );
        assert_eq!(computed, 1, "{callers} callers share one accounting");
    }
}

/// Makes the same request each time it is called.
type BuildRequest<'a> = Box<dyn Fn() -> Request<Body> + 'a>;

/// The block and sync committee rewards of one block, and its bootstrap.
#[test]
#[ignore = "a measurement; run in a release build with --ignored --nocapture"]
fn block_and_sync_committee_rewards_and_bootstrap() {
    let runtime = current_thread();
    for validators in validator_counts() {
        let chain = runtime.block_on(async { LargeChain::new(validators) });
        let blocks = format!("/eth/v1/beacon/rewards/blocks/{}", chain.root);
        let sync = format!("/eth/v1/beacon/rewards/sync_committee/{}", chain.root);
        let bootstrap = format!("/eth/v1/beacon/light_client/bootstrap/{}", chain.root);

        print_header(&format!(
            "Block and sync committee rewards and bootstrap, {validators} validators ({} runs)",
            runs()
        ));
        let mut samples = Samples::default();
        for _ in 0..runs() {
            let started = Instant::now();
            compute_block_rewards(&chain.parent_state, &chain.block, &chain.config).unwrap();
            samples.run().push(started.elapsed());
        }
        print_row("block rewards, the replay alone", &samples);

        let mut samples = Samples::default();
        time_cold(&runtime, &chain.store, &mut samples, || get(&blocks, None));
        print_row(
            "block rewards, cold (the first replays, the rest read the kept row)",
            &samples,
        );
        let mut samples = Samples::default();
        time_cold(&runtime, &chain.store, &mut samples, || {
            post(&sync, String::new())
        });
        print_row("sync committee rewards, everyone, cold", &samples);
        let mut samples = Samples::default();
        time_cold(&runtime, &chain.store, &mut samples, || {
            get(&bootstrap, None)
        });
        print_row("bootstrap, JSON, cold", &samples);
        let mut samples = Samples::default();
        time_cold(&runtime, &chain.store, &mut samples, || {
            get(&bootstrap, Some(SSZ))
        });
        print_row("bootstrap, SSZ, cold", &samples);

        let (app, _) = router_with(&chain.store);
        let member_index = chain.sync_members[0];
        let nonmember = (0..validators as u64)
            .find(|index| !chain.sync_members.contains(index))
            .unwrap();
        let sync = sync.as_str();
        let warm: [(&str, BuildRequest<'_>); 6] = [
            ("block rewards, warm", Box::new(|| get(&blocks, None))),
            (
                "sync committee rewards, everyone, warm",
                Box::new(|| post(sync, String::new())),
            ),
            (
                "sync committee rewards, one member, warm",
                Box::new(move || post(sync, format!("[\"{member_index}\"]"))),
            ),
            (
                "sync committee rewards, a nonmember, warm",
                Box::new(move || post(sync, format!("[\"{nonmember}\"]"))),
            ),
            ("bootstrap, JSON, warm", Box::new(|| get(&bootstrap, None))),
            (
                "bootstrap, SSZ, warm",
                Box::new(|| get(&bootstrap, Some(SSZ))),
            ),
        ];
        for (label, request) in &warm {
            let mut samples = Samples::default();
            runtime.block_on(async {
                send(&app, request()).await;
                for _ in 0..runs() {
                    time_sequential(&app, 200, samples.run(), |_| request()).await;
                }
            });
            print_row(label, &samples);
        }
    }
}
