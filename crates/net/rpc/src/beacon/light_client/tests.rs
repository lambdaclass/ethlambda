use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::{Request, StatusCode, header};
use ethlambda_state_transition::beacon::{
    fork_choice::get_forkchoice_store,
    light_client::{LightClientHeader, StateGindices, altair, deneb, floorlog2, zero_branch},
};
use ethlambda_storage::{
    ForkCheckpoints, StorageBackend, StorageReadView, StorageWriteBatch,
    backend::InMemoryBackend,
    light_client::{LightClientBatch, UpdateProvenance},
};
use ethlambda_types::beacon::{
    containers::{
        altair::{SyncAggregate, SyncCommittee},
        deneb::ExecutionPayloadHeader,
        shared::BeaconBlockHeader,
    },
    light_client::split_update_chunks,
    preset::{epochs_per_sync_committee_period, slots_per_epoch},
};
use futures_util::{FutureExt as _, StreamExt as _};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

use super::*;
use crate::{
    beacon::admission::{AdmissionLimits, Gate},
    test_utils::{
        beacon_fixture, beacon_store_with_config, beacon_store_with_config_on, fulu_anchor,
        fulu_signed_block_on, phase0_beacon_state,
    },
};

const SSZ: &str = "application/octet-stream";
const UPDATES: &str = "/eth/v1/beacon/light_client/updates";
const BOOTSTRAP: &str = "/eth/v1/beacon/light_client/bootstrap";
const LATEST: [&str; 2] = [
    "/eth/v1/beacon/light_client/finality_update",
    "/eth/v1/beacon/light_client/optimistic_update",
];

/// Mainnet's, so a digest can be checked against the published ones.
const MAINNET_VALIDATORS_ROOT: &str =
    "4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95";

/// A store of mainnet's chain, holding nothing but an anchor.
fn mainnet_store() -> Store {
    let mut state = phase0_beacon_state(64, H256::ZERO);
    let mut root = [0; 32];
    hex::decode_to_slice(MAINNET_VALIDATORS_ROOT, &mut root).unwrap();
    state.genesis_validators_root = H256(root);
    beacon_store_with_config(BeaconState::Phase0(state), Config::mainnet()).0
}

fn period_start(period: u64) -> u64 {
    period * epochs_per_sync_committee_period() * slots_per_epoch()
}

/// An update attesting a header at `slot`, in the fork mainnet has there.
fn update_at(slot: u64) -> StoredUpdate {
    let config = Config::mainnet();
    let fork = config.fork_at_epoch(compute_epoch_at_slot(slot));
    let beacon = BeaconBlockHeader {
        slot,
        ..Default::default()
    };
    let with_payload = || deneb::LightClientHeader {
        beacon: beacon.clone(),
        execution: ExecutionPayloadHeader::empty(),
        execution_branch: zero_branch(),
    };
    let header = match fork {
        ForkName::Altair => LightClientHeader::Altair(altair::LightClientHeader { beacon }),
        ForkName::Electra => LightClientHeader::Electra(with_payload()),
        ForkName::Fulu => LightClientHeader::Fulu(with_payload()),
        other => unreachable!("no test has an update of {other}"),
    };
    let branch = vec![H256::repeat_byte(7); floorlog2(StateGindices::of(fork).next_sync_committee)];
    let mut aggregate = SyncAggregate::default();
    aggregate.sync_committee_bits.set(3, true).unwrap();
    let update = LightClientUpdate::new(
        header,
        Some((SyncCommittee::empty(), branch)),
        None,
        aggregate,
        slot + 1,
    )
    .unwrap();
    StoredUpdate {
        provenance: UpdateProvenance {
            fork,
            signature_root: H256::repeat_byte(1),
            attested_root: H256::repeat_byte(2),
            finalized_root: None,
            signature_slot: slot + 1,
            attested_slot: slot,
            finalized_slot: 0,
            participants: 1,
            committee_size: 512,
            has_next_sync_committee: true,
        },
        ssz: update.to_ssz(),
    }
}

fn keep_best(store: &Store, periods: impl IntoIterator<Item = (u64, StoredUpdate)>) {
    let mut batch = LightClientBatch::default();
    for (period, update) in periods {
        batch.set_best(period, Some(&update));
    }
    store.light_client_writer().commit(batch).unwrap();
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Reply {
    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }
}

fn request(uri: &str, accept: Option<&str>) -> Request<Body> {
    let mut request = Request::get(uri);
    if let Some(accept) = accept {
        request = request.header(header::ACCEPT, accept);
    }
    request.body(Body::empty()).unwrap()
}

async fn get_with(
    store: &Store,
    admission: &RpcAdmission,
    uri: &str,
    accept: Option<&str>,
) -> Reply {
    let app = routes()
        .with_state(store.clone())
        .layer(Extension(admission.clone()));
    let response = app.oneshot(request(uri, accept)).await.unwrap();
    let (parts, body) = response.into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        // Copied, so the reply holds no memory permit.
        body: body.collect().await.unwrap().to_bytes().to_vec().into(),
    }
}

async fn get(store: &Store, uri: &str, accept: Option<&str>) -> Reply {
    get_with(store, &RpcAdmission::default(), uri, accept).await
}

async fn range(store: &Store, start: u64, count: u64, accept: Option<&str>) -> Reply {
    get(
        store,
        &format!("{UPDATES}?start_period={start}&count={count}"),
        accept,
    )
    .await
}

/// The attested slot and fork digest of each chunk of an SSZ range, and the
/// update inside it, read by its framing alone.
fn chunks(body: &[u8]) -> Vec<([u8; 4], Vec<u8>)> {
    split_update_chunks(body)
        .unwrap()
        .into_iter()
        .map(|(digest, ssz)| (digest, ssz.to_vec()))
        .collect()
}

/// A range answers at most 128 consecutive periods, from the earliest one held
/// anywhere in it to the first one missing, whatever `count` is and wherever it
/// starts; and an SSZ chunk carries the digest of its own epoch.
#[tokio::test]
async fn updates_are_bounded_consecutive_and_overflow_safe() {
    let store = mainnet_store();
    // 200 periods in a row, a gap, and the last period there is. An update's
    // slot says which period it was kept for.
    let altair = |period: u64| update_at(period_start(300) + period % 1000);
    let held = (500..700).chain([800, u64::MAX]);
    keep_best(&store, held.map(|period| (period, altair(period))));
    let slot_of = |period: u64| (period_start(300) + period % 1000).to_string();

    for (start, count, first, answered) in [
        // Far past the first 128 periods of the range asked for.
        (1, 1000, 500, 128),
        (0, u64::MAX, 500, 128),
        (500, 128, 500, 128),
        (500, 129, 500, 128),
        (500, u64::MAX, 500, 128),
        (500, 3, 500, 3),
        (499, 3, 500, 2),
        (650, 1000, 650, 50),
        (700, 1000, 800, 1),
        (801, u64::MAX, u64::MAX, 1),
        (u64::MAX, 1, u64::MAX, 1),
        (u64::MAX, u64::MAX, u64::MAX, 1),
        (1, 499, 0, 0),
        (700, 100, 0, 0),
        (u64::MAX - 1, 1, 0, 0),
        (500, 0, 0, 0),
        (u64::MAX, 0, 0, 0),
    ] {
        let asked = format!("{count} from {start}");
        let json = range(&store, start, count, None).await;
        assert_eq!(json.status, StatusCode::OK, "{asked}");
        assert_eq!(json.header("content-type"), Some(crate::JSON_CONTENT_TYPE));
        let json = json.json();
        let updates = json.as_array().unwrap();
        assert_eq!(updates.len(), answered, "{asked}");
        for (offset, update) in updates.iter().enumerate() {
            let period = first + offset as u64;
            let slot = &update["data"]["attested_header"]["beacon"]["slot"];
            assert_eq!(*slot, slot_of(period), "{asked}");
            assert_eq!(update["version"], "altair");
        }

        let ssz = range(&store, start, count, Some(SSZ)).await;
        assert_eq!(ssz.status, StatusCode::OK, "{asked}");
        assert_eq!(ssz.header("content-type"), Some(SSZ));
        assert_eq!(ssz.header("eth-consensus-version"), None);
        let chunks = chunks(&ssz.body);
        assert_eq!(chunks.len(), answered, "{asked}");
        for (offset, (_, update)) in chunks.iter().enumerate() {
            assert_eq!(*update, altair(first + offset as u64).ssz, "{asked}");
        }
    }
    assert_eq!(range(&store, 500, 0, None).await.body, "[]");
    assert!(range(&store, 500, 0, Some(SSZ)).await.body.is_empty());

    // Mainnet's published digests. Fulu's blob schedule changes them twice
    // without a fork, so the fork version alone (0x82fae541) names none of
    // fulu's: the digest is the attested epoch's.
    let store = mainnet_store();
    let digests = [
        (1606, "ad532ceb", "electra"),
        (1607, "cc2c5cdb", "fulu"),
        (1611, "cc2c5cdb", "fulu"),
        (1612, "cb0d1acc", "fulu"),
        (1636, "cb0d1acc", "fulu"),
        (1637, "8c9f62fe", "fulu"),
    ];
    keep_best(
        &store,
        (1606..=1637).map(|period| (period, update_at(period_start(period)))),
    );
    for (period, digest, fork) in digests {
        let ssz = range(&store, period, 1, Some(SSZ)).await;
        let chunks = chunks(&ssz.body);
        assert_eq!(hex::encode(chunks[0].0), digest, "period {period}");
        assert_eq!(chunks[0].1, update_at(period_start(period)).ssz);
        let json = range(&store, period, 1, None).await.json();
        assert_eq!(json[0]["version"], fork);
    }
}

/// Both parameters are required, once each, as plain decimals.
#[tokio::test]
async fn a_malformed_range_is_a_400() {
    let store = mainnet_store();
    for query in [
        "",
        "?start_period=1",
        "?count=1",
        "?start_period=&count=1",
        "?start_period=1&count=",
        "?start_period=1&count=1&count=1",
        "?start_period=1&start_period=1&count=1",
        "?start_period=-1&count=1",
        "?start_period=%2B1&count=1",
        "?start_period=1&count=-1",
        "?start_period=0x1&count=1",
        "?start_period=1,2&count=1",
        "?start_period=1&count=1.0",
        "?start_period=18446744073709551616&count=1",
        "?start_period=1&count=18446744073709551616",
        "?start_period=one&count=1",
    ] {
        let reply = get(&store, &format!("{UPDATES}{query}"), None).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{query:?}");
        assert_eq!(reply.json()["code"], 400, "{query:?}");
    }
    let refused = get(
        &store,
        &format!("{UPDATES}?start_period=1&count=1"),
        Some("text/html"),
    )
    .await;
    assert_eq!(refused.status, StatusCode::NOT_ACCEPTABLE);
}

/// A row that does not decode is a `500` in either encoding, never bytes
/// passed on as an update, wherever it is in the range.
#[tokio::test]
async fn a_corrupt_update_is_a_500() {
    let store = mainnet_store();
    let mut corrupt = update_at(period_start(1607));
    corrupt.ssz.truncate(100);
    keep_best(
        &store,
        [
            (1606, update_at(period_start(1606))),
            (1607, corrupt),
            (1608, update_at(period_start(1608))),
        ],
    );
    for (start, count) in [(1607, 1), (1606, 3)] {
        for accept in [None, Some(SSZ)] {
            let reply = range(&store, start, count, accept).await;
            let asked = format!("{count} from {start} as {accept:?}");
            assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR, "{asked}");
            assert_eq!(reply.json()["code"], 500, "{asked}");
        }
    }
    // The rows around it are served as they are.
    let ssz = range(&store, 1608, 1, Some(SSZ)).await;
    assert_eq!(ssz.status, StatusCode::OK);
    assert_eq!(chunks(&ssz.body)[0].1, update_at(period_start(1608)).ssz);
}

/// A range is admitted by what it encodes to: a few updates under a job permit
/// alone, a full one of SSZ under the medium gate and of JSON under the large
/// one, each held until the body is dropped.
#[tokio::test]
async fn a_long_range_is_held_under_the_memory_gate_its_size_names() {
    let store = mainnet_store();
    let periods = 1606..1606 + 128;
    keep_best(
        &store,
        periods.map(|period| (period, update_at(period_start(1606)))),
    );
    let full = |name| Gate::new(name, 1, 0, Duration::ZERO);
    let medium_full = RpcAdmission {
        medium_responses: full("medium"),
        ..RpcAdmission::default()
    };
    let _medium = medium_full.medium_responses.try_enter().unwrap();
    let large_full = RpcAdmission {
        large_responses: full("large"),
        ..RpcAdmission::default()
    };
    let _large = large_full.large_responses.try_enter().unwrap();

    let uri = |count| format!("{UPDATES}?start_period=1606&count={count}");
    for (count, accept, medium, large) in [
        (4, None, StatusCode::OK, StatusCode::OK),
        (8, Some(SSZ), StatusCode::OK, StatusCode::OK),
        (
            128,
            Some(SSZ),
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::OK,
        ),
        (128, None, StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let asked = format!("{count} as {accept:?}");
        let reply = get_with(&store, &medium_full, &uri(count), accept).await;
        assert_eq!(reply.status, medium, "{asked}, medium gate full");
        let reply = get_with(&store, &large_full, &uri(count), accept).await;
        assert_eq!(reply.status, large, "{asked}, large gate full");
    }

    let admission = RpcAdmission::new(AdmissionLimits {
        large_responses: 1,
        ..AdmissionLimits::default()
    });
    let app = routes()
        .with_state(store)
        .layer(Extension(admission.clone()));
    let response = app.oneshot(request(&uri(128), None)).await.unwrap();
    assert_eq!(admission.large_responses.available(), 0);
    drop(response);
    assert_eq!(admission.large_responses.available(), 1);
}

/// A backend that runs `fill` right before the snapshot read it is armed for,
/// as a collector writing between two reads of one request would.
#[allow(clippy::type_complexity)]
struct FillingBackend {
    inner: InMemoryBackend,
    snapshots: AtomicUsize,
    fill: std::sync::Mutex<Option<(usize, Box<dyn FnOnce() + Send>)>>,
}

impl FillingBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: InMemoryBackend::new(),
            snapshots: AtomicUsize::new(0),
            fill: std::sync::Mutex::new(None),
        })
    }

    /// Runs `fill` before the `nth` snapshot read from now, the first being 1.
    fn arm(&self, nth: usize, fill: impl FnOnce() + Send + 'static) {
        let at = self.snapshots.load(Ordering::SeqCst) + nth;
        *self.fill.lock().unwrap() = Some((at, Box::new(fill)));
    }

    fn disarm(&self) {
        *self.fill.lock().unwrap() = None;
    }
}

impl StorageBackend for FillingBackend {
    fn begin_read(
        &self,
    ) -> Result<Box<dyn StorageReadView + '_>, Box<dyn std::error::Error + Send + Sync>> {
        self.inner.begin_read()
    }

    fn begin_snapshot_read(
        &self,
    ) -> Result<Box<dyn StorageReadView + '_>, Box<dyn std::error::Error + Send + Sync>> {
        let taken = self.snapshots.fetch_add(1, Ordering::SeqCst) + 1;
        let fill = {
            let mut armed = self.fill.lock().unwrap();
            match armed.take() {
                Some((at, fill)) if at == taken => Some(fill),
                other => {
                    *armed = other;
                    None
                }
            }
        };
        if let Some(fill) = fill {
            fill();
        }
        self.inner.begin_snapshot_read()
    }

    fn begin_write(
        &self,
    ) -> Result<Box<dyn StorageWriteBatch + 'static>, Box<dyn std::error::Error + Send + Sync>>
    {
        self.inner.begin_write()
    }
}

/// A range is sized and loaded off one snapshot, under the gate it fits: a
/// period filled in after it was sized never makes a response carry more than
/// the gate it holds admits. One that grows between two reads moves up a
/// gate, refused when that gate is full.
#[tokio::test]
async fn a_range_filled_in_while_admitted_never_outgrows_its_gate() {
    let backend = FillingBackend::new();
    let mut root = [0; 32];
    hex::decode_to_slice(MAINNET_VALIDATORS_ROOT, &mut root).unwrap();
    let mut state = phase0_beacon_state(64, H256::ZERO);
    state.genesis_validators_root = H256(root);
    let (store, _) = beacon_store_with_config_on(
        backend.clone(),
        BeaconState::Phase0(state),
        Config::mainnet(),
    );
    let first = 1606;
    let update = move |period: u64| (period, update_at(period_start(first)));
    // A run of 3, a gap at `first + 3`, and the rest of 128 after it.
    keep_best(&store, (first..first + 3).map(update));
    keep_best(&store, (first + 4..first + 128).map(update));
    let gap = first + 3;
    let filler = store.clone();
    let fill_gap = move || keep_best(&filler, [update(gap)]);
    let unfill_gap = |store: &Store| {
        let mut batch = LightClientBatch::default();
        batch.set_best(gap, None);
        store.light_client_writer().commit(batch).unwrap();
    };

    let full = |name| Gate::new(name, 1, 0, Duration::ZERO);
    let gates_full = RpcAdmission {
        medium_responses: full("medium"),
        large_responses: full("large"),
        ..RpcAdmission::default()
    };
    let _medium = gates_full.medium_responses.try_enter().unwrap();
    let _large = gates_full.large_responses.try_enter().unwrap();
    let large_full = RpcAdmission {
        large_responses: full("large"),
        ..RpcAdmission::default()
    };
    let _large_only = large_full.large_responses.try_enter().unwrap();
    let uri = format!("{UPDATES}?start_period={first}&count=128");

    // Sized as 3 under a job permit: filled in after that read, the range is
    // still answered with the 3 that read found, never with the 128 a second
    // read would, under no memory gate.
    for accept in [None, Some(SSZ)] {
        backend.arm(2, fill_gap.clone());
        let reply = get_with(&store, &gates_full, &uri, accept).await;
        backend.disarm();
        assert_eq!(reply.status, StatusCode::OK, "{accept:?}");
        assert!(reply.body.len() <= SMALL_RANGE_BYTES, "{accept:?}");
        let answered = match accept {
            None => reply.json().as_array().unwrap().len(),
            Some(_) => chunks(&reply.body).len(),
        };
        assert_eq!(answered, 3, "{accept:?}");
        unfill_gap(&store);
    }

    // Filled in before the first read, it is 128, which no job permit alone
    // admits: SSZ needs the medium gate and JSON the large one.
    for (accept, admission, expected) in [
        (Some(SSZ), &gates_full, StatusCode::SERVICE_UNAVAILABLE),
        (Some(SSZ), &large_full, StatusCode::OK),
        (None, &large_full, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        backend.arm(1, fill_gap.clone());
        let reply = get_with(&store, admission, &uri, accept).await;
        backend.disarm();
        assert_eq!(reply.status, expected, "{accept:?}");
        if expected == StatusCode::OK {
            assert_eq!(chunks(&reply.body).len(), 128);
        }
        unfill_gap(&store);
    }

    // 40 from just past the gap, sized for the medium gate as JSON, then
    // grown to 124 before the medium read: never encoded under the medium
    // gate, it waits for the large one, and is refused while that is full.
    let from = gap + 1;
    let cut = |store: &Store| {
        let mut batch = LightClientBatch::default();
        for period in from + 40..first + 128 {
            batch.set_best(period, None);
        }
        store.light_client_writer().commit(batch).unwrap();
    };
    let grower = store.clone();
    let regrow = move || keep_best(&grower, (from + 40..first + 128).map(update));
    let uri = format!("{UPDATES}?start_period={from}&count=128");
    cut(&store);
    let reply = get_with(&store, &large_full, &uri, None).await;
    assert_eq!(reply.status, StatusCode::OK, "40 fit the medium gate");
    assert_eq!(reply.json().as_array().unwrap().len(), 40);
    for (admission, expected) in [
        (&large_full, StatusCode::SERVICE_UNAVAILABLE),
        (&RpcAdmission::default(), StatusCode::OK),
    ] {
        cut(&store);
        backend.arm(2, regrow.clone());
        let reply = get_with(&store, admission, &uri, None).await;
        backend.disarm();
        assert_eq!(reply.status, expected);
        if expected == StatusCode::OK {
            assert_eq!(reply.json().as_array().unwrap().len(), 124);
        }
    }
}

/// A backend that counts every use of it.
struct CountingBackend {
    inner: InMemoryBackend,
    uses: AtomicUsize,
}

impl CountingBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: InMemoryBackend::new(),
            uses: AtomicUsize::new(0),
        })
    }

    fn uses(&self) -> usize {
        self.uses.load(Ordering::SeqCst)
    }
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

fn encoded(fork: ForkName, name: &str, finalized_root: Option<H256>) -> Arc<EncodedUpdate> {
    Arc::new(EncodedUpdate {
        fork,
        json: format!(r#"{{"version":"{fork}","data":"{name}"}}"#).into(),
        ssz: format!("{name} ssz").into(),
        attested_root: H256::repeat_byte(1),
        finalized_root,
        signature_slot: 9,
        has_supermajority: true,
    })
}

/// Serving a latest update again touches no storage, and serializes and hashes
/// nothing: both routes answer with the very allocation that was published,
/// in either encoding, until another update replaces it. The whole answer is
/// ready the first time it is polled, so it waits for no gate and no other
/// thread, and the work counters of this thread see all it does.
#[tokio::test]
async fn latest_hits_do_no_storage_hashing_or_encoding() {
    let backend = CountingBackend::new();
    let (store, _) = beacon_store_with_config_on(
        backend.clone(),
        BeaconState::Phase0(phase0_beacon_state(64, H256::ZERO)),
        Config::mainnet(),
    );
    // Through the whole router, with every layer a request crosses.
    let app = crate::build_beacon_api_router(store.clone(), "test", "peer".to_owned());
    let finality = encoded(ForkName::Fulu, "finality", Some(H256::ZERO));
    let optimistic = encoded(ForkName::Gloas, "optimistic", None);
    store
        .light_client_writer()
        .publish(Some(finality.clone()), Some(optimistic.clone()));
    // Let the state writer finish with the anchor first.
    while store.light_client_collected().is_err() || {
        let before = backend.uses();
        tokio::time::sleep(Duration::from_millis(20)).await;
        backend.uses() != before
    } {}

    let uses = backend.uses();
    let work = crate::beacon::work::counts();
    for _ in 0..50 {
        for (uri, update) in LATEST.iter().zip([&finality, &optimistic]) {
            for (accept, content_type, bytes) in [
                (None, crate::JSON_CONTENT_TYPE, &update.json),
                (
                    Some("application/json"),
                    crate::JSON_CONTENT_TYPE,
                    &update.json,
                ),
                (Some(SSZ), SSZ, &update.ssz),
            ] {
                let response = app
                    .clone()
                    .oneshot(request(uri, accept))
                    .now_or_never()
                    .expect("ready at once")
                    .unwrap();
                assert_eq!(
                    crate::beacon::work::counts(),
                    work,
                    "nothing serialized or hashed"
                );
                assert_eq!(response.status(), StatusCode::OK);
                let headers = response.headers();
                assert_eq!(headers[header::CONTENT_TYPE], content_type);
                assert_eq!(headers["eth-consensus-version"], update.fork.as_str());
                let mut body = response.into_body().into_data_stream();
                let sent = body.next().await.unwrap().unwrap();
                assert!(body.next().await.is_none(), "sent whole");
                assert_eq!(sent, *bytes);
                assert_eq!(sent.as_ptr(), bytes.as_ptr(), "shared, not copied");
            }
        }
    }
    assert_eq!(backend.uses(), uses, "no read or write of storage");
    assert_eq!(crate::beacon::work::counts(), work);

    let replacement = encoded(ForkName::Gloas, "newer", None);
    store
        .light_client_writer()
        .publish(None, Some(replacement.clone()));
    let response = app.clone().oneshot(request(LATEST[0], None)).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = app.oneshot(request(LATEST[1], None)).await.unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, replacement.json);
}

/// The work counters see what this crate serializes and hashes on the thread
/// that does it, so a path held to doing neither is caught doing either.
#[test]
fn the_work_counters_count() {
    let (store, state, root) = fulu_store();
    let block = store.get_signed_block(&root).unwrap().unwrap();
    let (serialized, hashed) = crate::beacon::work::counts();
    to_json_bytes(&1u8).unwrap();
    derive_bootstrap(root, &state, &block).unwrap();
    assert_eq!(crate::beacon::work::counts(), (serialized + 1, hashed + 1));
}

#[tokio::test]
async fn the_latest_updates_are_a_404_until_there_is_one() {
    let store = beacon_fixture(64).store;
    for uri in LATEST {
        for accept in [None, Some(SSZ)] {
            let reply = get(&store, uri, accept).await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{uri}");
            assert_eq!(reply.json()["code"], 404);
        }
        let reply = get(&store, uri, Some("text/html")).await;
        assert_eq!(reply.status, StatusCode::NOT_ACCEPTABLE, "{uri}");
    }
}

/// A fulu chain of an anchor and nothing else, in a store that can derive its
/// bootstrap.
fn fulu_store() -> (Store, BeaconState, H256) {
    let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
    let (state, block) = fulu_anchor();
    let root = block.message_hash_tree_root();
    let store = get_forkchoice_store(
        Arc::new(InMemoryBackend::new()),
        state.clone(),
        block,
        &config,
    )
    .unwrap();
    (store, state, root)
}

/// A bootstrap is derived from a block's post-state in both encodings, tagged
/// with its fork, and proves what it carries.
#[tokio::test]
async fn a_bootstrap_is_derived_from_the_blocks_own_state() {
    use ethlambda_state_transition::beacon::light_client::initialize_light_client_store;
    let (store, _, root) = fulu_store();
    let uri = format!("{BOOTSTRAP}/0x{root:x}");
    let ssz = get(&store, &uri, Some(SSZ)).await;
    assert_eq!(ssz.status, StatusCode::OK);
    assert_eq!(ssz.header("content-type"), Some(SSZ));
    assert_eq!(ssz.header("eth-consensus-version"), Some("fulu"));
    let bootstrap = LightClientBootstrap::from_ssz(ForkName::Fulu, &ssz.body).unwrap();
    initialize_light_client_store(root, &bootstrap, &store.config())
        .expect("a light client can start from it");

    let json = get(&store, &uri, None).await;
    assert_eq!(json.status, StatusCode::OK);
    assert_eq!(json.header("eth-consensus-version"), Some("fulu"));
    let json = json.json();
    assert_eq!(json["version"], "fulu");
    assert_eq!(json["data"], serde_json::to_value(&bootstrap).unwrap());
    let keys: Vec<_> = json.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["data", "version"], "and nothing else");
}

/// What is kept answers for a block whose state is gone.
#[tokio::test]
async fn a_kept_bootstrap_outlives_its_state() {
    let (store, _, root) = fulu_store();
    let ssz = get(&store, &format!("{BOOTSTRAP}/0x{root:x}"), Some(SSZ))
        .await
        .body;
    // Another store, which has never seen the block.
    let store = beacon_fixture(64).store;
    let uri = format!("{BOOTSTRAP}/0x{root:x}");
    assert_eq!(get(&store, &uri, None).await.status, StatusCode::NOT_FOUND);
    let mut batch = LightClientBatch::default();
    batch.put_bootstrap(
        &root,
        &StoredBootstrap {
            fork: ForkName::Fulu,
            slot: 32,
            ssz: ssz.to_vec(),
        },
    );
    store.light_client_writer().commit(batch).unwrap();
    let kept = get(&store, &uri, Some(SSZ)).await;
    assert_eq!(kept.status, StatusCode::OK);
    assert_eq!(kept.body, ssz);
}

/// A block waiting to be imported, a phase0 block and an unknown one have no
/// bootstrap; a malformed root is another error.
#[tokio::test]
async fn a_bootstrap_needs_an_imported_altair_block() {
    let (mut store, state, _) = fulu_store();
    let config = store.config();
    let child = fulu_signed_block_on(&state, state.slot() + 1, &config);
    let root = child.message_hash_tree_root();
    let uri = format!("{BOOTSTRAP}/0x{root:x}");
    store.insert_pending_block(root, child.clone()).unwrap();
    for accept in [None, Some(SSZ)] {
        let parked = get(&store, &uri, accept).await;
        assert_eq!(parked.status, StatusCode::NOT_FOUND, "still parked");
    }
    // Imported, with its post-state.
    let mut post = state.clone();
    ethlambda_state_transition::beacon::stf::state_transition(
        &mut post,
        &child,
        true,
        &config,
        &ethlambda_state_transition::beacon::stf::ExecutionEngine::valid(),
        ethlambda_state_transition::beacon::stf::OwnedBlockCaches::default().caches(),
    )
    .unwrap();
    store.insert_signed_block(root, child).unwrap();
    store.insert_state(root, post).unwrap();
    store
        .update_checkpoints(ForkCheckpoints::head_only(root))
        .unwrap();
    assert_eq!(get(&store, &uri, None).await.status, StatusCode::OK);

    let phase0 = beacon_fixture(64);
    for root in [phase0.head_root, H256::repeat_byte(9)] {
        let uri = format!("{BOOTSTRAP}/0x{root:x}");
        let reply = get(&phase0.store, &uri, None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
    }
    let digits = "ab".repeat(32);
    for id in [
        "head".to_owned(),
        "64".to_owned(),
        "0x".to_owned(),
        digits.clone(),
        format!("0x{digits}ab"),
        format!("0x{}", "zz".repeat(32)),
    ] {
        let reply = get(&store, &format!("{BOOTSTRAP}/{id}"), None).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{id}");
    }
}

/// Requests for one bootstrap at once derive it once, and it is kept: a later
/// one takes no job permit.
#[tokio::test]
async fn a_burst_for_one_bootstrap_derives_it_once() {
    let (store, _, root) = fulu_store();
    let admission = RpcAdmission::default();
    let burst = (0..32).map(|_| bootstrap(&store, &admission, root));
    let answers = futures_util::future::join_all(burst).await;
    let first = answers[0].as_ref().unwrap();
    for answer in &answers {
        assert!(Arc::ptr_eq(answer.as_ref().unwrap(), first));
    }
    assert_eq!(admission.bootstraps.flights(), 0);
    assert_eq!(admission.bootstraps.bytes(), first.bytes());

    let jobs_full = RpcAdmission {
        jobs: Gate::new("jobs", 1, 0, Duration::ZERO),
        ..admission
    };
    let _job = jobs_full.jobs.try_enter().unwrap();
    assert!(bootstrap(&store, &jobs_full, root).await.is_ok());
    assert!(bootstrap(&store, &jobs_full, H256::ZERO).await.is_err());
}
