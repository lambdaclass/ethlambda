use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use axum::http::{Request, StatusCode, header};
use ethlambda_state_transition::beacon::{
    fork_choice::get_forkchoice_store,
    rewards::compute_sync_committee_rewards,
    stf::{ExecutionEngine, OwnedBlockCaches, state_transition},
};
use ethlambda_storage::{
    ForkCheckpoints, StorageBackend, StorageReadView, StorageWriteBatch, backend::InMemoryBackend,
};
use ethlambda_types::{
    beacon::{config::Config, primitives::ValidatorIndex},
    checkpoint::Checkpoint,
};
use http_body_util::BodyExt as _;
use serde::Serialize;
use tower::ServiceExt as _;

use super::*;
use crate::{
    beacon::admission::Gate,
    test_utils::{beacon_fixture, fulu_anchor, fulu_signed_block_on},
};

const BLOCKS: &str = "/eth/v1/beacon/rewards/blocks";
const ATTESTATIONS: &str = "/eth/v1/beacon/rewards/attestations";
const SYNC_COMMITTEE: &str = "/eth/v1/beacon/rewards/sync_committee";

/// A backend that counts every use of it.
struct CountingBackend {
    inner: InMemoryBackend,
    uses: AtomicUsize,
}

type BackendError = Box<dyn std::error::Error + Send + Sync>;

impl StorageBackend for CountingBackend {
    fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
        self.uses.fetch_add(1, Ordering::SeqCst);
        self.inner.begin_read()
    }

    fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, BackendError> {
        self.uses.fetch_add(1, Ordering::SeqCst);
        self.inner.begin_write()
    }
}

/// A fulu chain of real blocks: an anchor at slot 32 with mixed participation in
/// epoch 0, then blocks at 33, 63 and 64, so epoch 0 is settled and epoch 1 is
/// not.
struct Chain {
    store: Store,
    backend: Arc<CountingBackend>,
    config: Config,
    admission: RpcAdmission,
    /// `(slot, root, post-state)`, the anchor first.
    blocks: Vec<(u64, H256, BeaconState)>,
}

impl Chain {
    fn new() -> Self {
        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let (mut state, _) = fulu_anchor();
        for index in 0..state.validator_count() as u64 {
            // Every combination of the three flags, over the registry.
            *state
                .epoch_participation_mut(false)
                .unwrap()
                .get_mut(index as usize)
                .unwrap() = (index % 8) as u8;
        }
        state.apply_pending_mutations();
        let mut block = fulu_anchor().1;
        let SignedBeaconBlock::Fulu(inner) = &mut block else {
            unreachable!("built as fulu")
        };
        inner.message.state_root = state.compute_state_root();
        let backend = Arc::new(CountingBackend {
            inner: InMemoryBackend::new(),
            uses: AtomicUsize::new(0),
        });
        let root = block.message_hash_tree_root();
        let store = get_forkchoice_store(backend.clone(), state.clone(), block, &config).unwrap();
        let mut chain = Self {
            blocks: vec![(state.slot(), root, state)],
            store,
            backend,
            config,
            admission: RpcAdmission::default(),
        };
        for slot in [33, 63, 64] {
            chain.extend(slot);
        }
        chain
    }

    fn block_on_head(&self, slot: u64) -> (H256, SignedBeaconBlock, BeaconState) {
        let parent = &self.blocks.last().unwrap().2;
        let block = fulu_signed_block_on(parent, slot, &self.config);
        let mut state = parent.clone();
        state_transition(
            &mut state,
            &block,
            true,
            &self.config,
            &ExecutionEngine::valid(),
            OwnedBlockCaches::default().caches(),
        )
        .unwrap();
        (block.message_hash_tree_root(), block, state)
    }

    fn extend(&mut self, slot: u64) {
        let (root, block, state) = self.block_on_head(slot);
        self.store.insert_signed_block(root, block).unwrap();
        self.store.insert_state(root, state.clone()).unwrap();
        self.store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .unwrap();
        self.blocks.push((slot, root, state));
    }

    fn root_at(&self, slot: u64) -> H256 {
        let block = self.blocks.iter().find(|(at, ..)| *at == slot);
        block.unwrap().1
    }

    async fn send(&self, request: Request<Body>) -> Reply {
        send_to(&self.store, &self.admission, request).await
    }

    async fn get(&self, uri: &str) -> Reply {
        self.send(Request::get(uri).body(Body::empty()).unwrap())
            .await
    }

    async fn post(&self, uri: &str, body: &str) -> Reply {
        self.send(post_request(uri, body)).await
    }

    /// The snapshot epoch 0's rewards come from, computed here.
    fn snapshot(&self) -> EpochRewardSnapshot {
        let (_, _, state) = &self.blocks[2];
        assert_eq!(state.slot(), 63);
        compute_attestation_rewards_from_accounting_state(state, &self.config).unwrap()
    }
}

fn post_request(uri: &str, body: &str) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

struct Reply {
    status: StatusCode,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

async fn send_to(store: &Store, admission: &RpcAdmission, request: Request<Body>) -> Reply {
    let app = routes()
        .with_state(store.clone())
        .layer(Extension(admission.clone()));
    let response = app.oneshot(request).await.unwrap();
    Reply {
        status: response.status(),
        // Copied, so the reply holds no memory permit.
        body: response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    }
}

/// The response the specification's schema describes, as serde_json writes it.
#[derive(Serialize)]
struct TypedAttestationRewards {
    ideal_rewards: Vec<TypedIdeal>,
    total_rewards: Vec<TypedTotal>,
}

#[derive(Serialize)]
struct TypedIdeal {
    effective_balance: String,
    #[serde(flatten)]
    components: TypedComponents,
}

#[derive(Serialize)]
struct TypedTotal {
    validator_index: String,
    #[serde(flatten)]
    components: TypedComponents,
}

#[derive(Serialize)]
struct TypedComponents {
    head: String,
    target: String,
    source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    inclusion_delay: Option<String>,
    inactivity: String,
}

impl TypedComponents {
    fn of(components: AttestationRewardComponents) -> Self {
        Self {
            head: components.head.to_string(),
            target: components.target.to_string(),
            source: components.source.to_string(),
            inclusion_delay: components.inclusion_delay.map(|reward| reward.to_string()),
            inactivity: components.inactivity.to_string(),
        }
    }
}

fn typed_total(reward: AttestationReward) -> TypedTotal {
    TypedTotal {
        validator_index: reward.validator_index.to_string(),
        components: TypedComponents::of(reward.components),
    }
}

/// `data` for `snapshot`, with a row for each of `indices` or for everyone.
fn typed_data(snapshot: &EpochRewardSnapshot, indices: Option<&[u64]>) -> String {
    let total_rewards = match indices {
        None => snapshot.rewards().map(typed_total).collect(),
        Some(indices) => indices
            .iter()
            .map(|index| typed_total(snapshot.reward(*index).unwrap()))
            .collect(),
    };
    let ideal_rewards = snapshot
        .ideal_rewards()
        .map(|ideal| TypedIdeal {
            effective_balance: ideal.effective_balance.to_string(),
            components: TypedComponents::of(ideal.components),
        })
        .collect();
    serde_json::to_string(&TypedAttestationRewards {
        ideal_rewards,
        total_rewards,
    })
    .unwrap()
}

fn flagged(finalized: bool, data: &str) -> String {
    format!(r#"{{"execution_optimistic":false,"finalized":{finalized},"data":{data}}}"#)
}

/// A malformed filter is refused before anything is read, and one naming nobody
/// is answered with nobody: the whole registry is only ever the answer to a
/// request that named no id at all.
#[tokio::test]
async fn invalid_filters_never_expand_to_the_registry() {
    let chain = Chain::new();
    let routes = [format!("{ATTESTATIONS}/0"), format!("{SYNC_COMMITTEE}/64")];
    // Let the state writer finish, so a use is a request's.
    loop {
        let before = chain.backend.uses.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(20)).await;
        if chain.backend.uses.load(Ordering::SeqCst) == before {
            break;
        }
    }
    let uses = chain.backend.uses.load(Ordering::SeqCst);
    let key = format!("0x{}", "ab".repeat(48));
    let invalid = [
        r#"["-1"]"#.to_owned(),
        r#"["+1"]"#.to_owned(),
        r#"[""]"#.to_owned(),
        r#"[" 1"]"#.to_owned(),
        r#"["one"]"#.to_owned(),
        r#"["1.5"]"#.to_owned(),
        r#"["18446744073709551616"]"#.to_owned(),
        r#"["0x"]"#.to_owned(),
        r#"["0xab"]"#.to_owned(),
        format!(r#"["{key}ab"]"#),
        r#"["1","-1"]"#.to_owned(),
        r#"["1","2","1"]"#.to_owned(),
        format!(r#"["{key}","{key}"]"#),
        "[1]".to_owned(),
        "[null]".to_owned(),
        "null".to_owned(),
        "{}".to_owned(),
        r#"{"ids":["1"]}"#.to_owned(),
        r#""1""#.to_owned(),
        "[".to_owned(),
        r#"["1"] ["2"]"#.to_owned(),
        // Not JSON's whitespace, so not a blank body asking for everyone.
        "\u{c}".to_owned(),
        "\u{b}".to_owned(),
        " \u{c} ".to_owned(),
        "\u{c}[]".to_owned(),
    ];
    for uri in &routes {
        for body in &invalid {
            let reply = chain.post(uri, body).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{uri} {body}");
            assert_eq!(reply.json()["code"], 400, "{uri} {body}");
        }
    }
    assert_eq!(
        chain.backend.uses.load(Ordering::SeqCst),
        uses,
        "refused before storage was asked anything"
    );
    assert_eq!(chain.admission.rewards.epochs.bytes(), 0);

    let unknown = [
        r#"["64"]"#.to_owned(),
        r#"["18446744073709551615"]"#.to_owned(),
        format!(r#"["{key}"]"#),
        format!(r#"["999","{key}","1000"]"#),
    ];
    for body in &unknown {
        let reply = chain.post(&routes[0], body).await;
        assert_eq!(reply.status, StatusCode::OK, "{body}");
        let json = reply.json();
        assert_eq!(json["data"]["total_rewards"], serde_json::json!([]));
        assert!(!json["data"]["ideal_rewards"].as_array().unwrap().is_empty());

        let reply = chain.post(&routes[1], body).await;
        assert_eq!(reply.status, StatusCode::OK, "{body}");
        assert_eq!(reply.json()["data"], serde_json::json!([]), "{body}");
    }
    assert_eq!(
        chain.admission.rewards.whole_epochs.bytes(),
        0,
        "nobody asked for everyone"
    );

    // Naming no id is asking for everyone, however it is put.
    for body in ["", "[]", " [ ] "] {
        let reply = chain.post(&routes[0], body).await;
        let json = reply.json();
        assert_eq!(
            json["data"]["total_rewards"].as_array().unwrap().len(),
            64,
            "{body:?}"
        );
        let reply = chain.post(&routes[1], body).await;
        assert!(!reply.json()["data"].as_array().unwrap().is_empty());
    }
}

/// Both `POST` routes check what a request accepts and sends before they read
/// its body, and every route answers JSON only.
#[tokio::test]
async fn the_routes_take_and_answer_json_only() {
    let chain = Chain::new();
    for uri in [format!("{ATTESTATIONS}/0"), format!("{SYNC_COMMITTEE}/64")] {
        let request = Request::post(&uri)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from("not json"))
            .unwrap();
        let reply = chain.send(request).await;
        assert_eq!(reply.status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{uri}");
        let request = Request::post(&uri)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::ACCEPT, "application/octet-stream")
            .body(Body::from("not json"))
            .unwrap();
        let reply = chain.send(request).await;
        assert_eq!(reply.status, StatusCode::NOT_ACCEPTABLE, "{uri}");
        // No body and no type is a request for everyone.
        let request = Request::post(&uri).body(Body::empty()).unwrap();
        assert_eq!(chain.send(request).await.status, StatusCode::OK, "{uri}");
    }
    let request = Request::get(format!("{BLOCKS}/64"))
        .header(header::ACCEPT, "application/octet-stream")
        .body(Body::empty())
        .unwrap();
    assert_eq!(chain.send(request).await.status, StatusCode::NOT_ACCEPTABLE);
}

/// The bytes written are the ones serde_json writes for the specification's
/// schema, for everyone and for a filter by index, by key or both, in validator
/// order with each validator once.
#[tokio::test]
async fn attestation_rewards_are_the_accountings_byte_for_byte() {
    let chain = Chain::new();
    let snapshot = chain.snapshot();
    let uri = format!("{ATTESTATIONS}/0");
    let everyone = chain.post(&uri, "").await;
    assert_eq!(everyone.status, StatusCode::OK);
    assert_eq!(
        String::from_utf8(everyone.body).unwrap(),
        flagged(false, &typed_data(&snapshot, None))
    );
    // The flags anchored in epoch 0 pay some and charge others.
    let sources: Vec<i64> = snapshot
        .rewards()
        .map(|row| row.components.source)
        .collect();
    assert!(sources.iter().any(|reward| *reward > 0));
    assert!(sources.iter().any(|reward| *reward < 0));

    let key = |index: u64| {
        let validator = chain.blocks[0].2.validator(index).unwrap();
        format!("\"0x{}\"", hex::encode(validator.pubkey.0))
    };
    for (ids, indices) in [
        (r#"["5"]"#.to_owned(), vec![5]),
        (r#"["7","3","5"]"#.to_owned(), vec![3, 5, 7]),
        (r#"["7","07","007"]"#.to_owned(), vec![7]),
        (format!("[{},{}]", key(9), key(2)), vec![2, 9]),
        (format!("[{},\"9\",\"1\"]", key(9)), vec![1, 9]),
        (r#"["63","64","12"]"#.to_owned(), vec![12, 63]),
    ] {
        let reply = chain.post(&uri, &ids).await;
        assert_eq!(reply.status, StatusCode::OK, "{ids}");
        assert_eq!(
            String::from_utf8(reply.body).unwrap(),
            flagged(false, &typed_data(&snapshot, Some(&indices))),
            "{ids}"
        );
    }
}

/// Phase0's accounting has an `inclusion_delay`, which no later fork's has.
#[test]
fn only_phase0_rows_have_an_inclusion_delay() {
    let components = AttestationRewardComponents {
        source: 1,
        target: -2,
        head: 3,
        inclusion_delay: Some(4),
        inactivity: -5,
    };
    for components in [
        components,
        AttestationRewardComponents {
            inclusion_delay: None,
            ..components
        },
    ] {
        let mut row = b"{\"validator_index\":\"1\"".to_vec();
        push_components(&mut row, &components);
        let typed = serde_json::to_string(&typed_total(AttestationReward {
            validator_index: 1,
            components,
        }))
        .unwrap();
        assert_eq!(String::from_utf8(row).unwrap(), typed);
    }
}

/// An epoch is settled by the last slot of the next one, and no sooner; one no
/// slot number reaches is no different from one to come.
#[tokio::test]
async fn an_epoch_not_settled_or_not_held_is_a_404() {
    let chain = Chain::new();
    let all = |epoch: &str| format!("{ATTESTATIONS}/{epoch}");
    assert_eq!(chain.post(&all("0"), "").await.status, StatusCode::OK);
    for epoch in [
        "1",
        "2",
        "576460752303423486",
        "18446744073709551614",
        "18446744073709551615",
    ] {
        for body in ["", r#"["1"]"#] {
            let reply = chain.post(&all(epoch), body).await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{epoch} {body}");
        }
    }
    for epoch in [
        "-1",
        "+1",
        "head",
        "1.0",
        "0x1",
        "18446744073709551616",
        "%20",
    ] {
        let reply = chain.post(&all(epoch), "").await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{epoch}");
    }
    assert_eq!(accounting_slot(0), Some(63));
    let last = u64::MAX / 32 - 2;
    assert_eq!(accounting_slot(last), Some((last + 2) * 32 - 1));
    assert_eq!(accounting_slot(last + 1), None);
    assert_eq!(accounting_slot(u64::MAX / 32), None);

    // The accounting slot of a chain with no block in it: the state is advanced
    // there from the last one before.
    let mut chain = Chain::new();
    chain.extend(94);
    let before = chain.post(&all("1"), r#"["1"]"#).await;
    assert_eq!(before.status, StatusCode::NOT_FOUND, "slot 95 is to come");
    chain.extend(97);
    assert_eq!(
        chain.post(&all("1"), r#"["1"]"#).await.status,
        StatusCode::OK
    );
}

/// The flags of a response are read for it, and what they qualify is shared: an
/// epoch finalized since it was computed says so without being computed again.
#[tokio::test]
async fn flags_are_read_for_each_response() {
    let mut chain = Chain::new();
    let attestations = format!("{ATTESTATIONS}/0");
    let block = format!("{BLOCKS}/63");
    let committee = format!("{SYNC_COMMITTEE}/63");
    for body in ["", r#"["1"]"#] {
        let reply = chain.post(&attestations, body).await;
        assert_eq!(reply.json()["finalized"], false);
    }
    assert_eq!(chain.get(&block).await.json()["finalized"], false);
    assert_eq!(chain.post(&committee, "").await.json()["finalized"], false);

    let root = chain.root_at(64);
    chain
        .store
        .update_checkpoints(ForkCheckpoints::new(
            root,
            None,
            Some(Checkpoint { root, slot: 64 }),
        ))
        .unwrap();
    // What the finalized block's payload is said of, its ancestors' is too.
    chain.store.insert_beacon_optimistic_root(root, 64);
    // Nothing can be computed again: no job is admitted but for encoding.
    let states = Gate::new("states", 1, 0, Duration::ZERO);
    let _states = states.try_enter().unwrap();
    chain.admission.state_reconstructions = states;
    for body in ["", r#"["1"]"#] {
        let json = chain.post(&attestations, body).await.json();
        assert_eq!(json["finalized"], true);
        assert_eq!(json["execution_optimistic"], true);
    }
    for json in [
        chain.get(&block).await.json(),
        chain.post(&committee, "").await.json(),
    ] {
        assert_eq!(json["finalized"], true);
        assert_eq!(json["execution_optimistic"], true);
    }
}

/// An epoch asked about by many at once, with filters of their own, is
/// accounted for once, and encoded for everyone once.
#[tokio::test]
async fn one_accounting_serves_every_filter() {
    let chain = Chain::new();
    let uri = format!("{ATTESTATIONS}/0");
    let bodies: Vec<String> = (0..24)
        // As many for everyone as the large-response gate and its queue take.
        .map(|index| match index % 6 {
            0 => String::new(),
            _ => format!(r#"["{index}"]"#),
        })
        .collect();
    let replies =
        futures_util::future::join_all(bodies.iter().map(|body| chain.post(&uri, body))).await;
    for reply in &replies {
        assert_eq!(reply.status, StatusCode::OK);
    }
    let rewards = &chain.admission.rewards;
    let one = EpochAccounting::of(&chain.blocks[2].2, &chain.store).unwrap();
    assert_eq!(rewards.epochs.bytes(), one.bytes());
    let data = typed_data(&one.snapshot, None);
    assert_eq!(rewards.whole_epochs.bytes(), data.len());
    assert_eq!(rewards.epochs.flights(), 0);
}

/// A response for everyone holds a large-response permit until it is dropped,
/// although the bytes are the cache's; one for a few validators needs none.
#[tokio::test]
async fn a_whole_epoch_holds_its_memory_permit_until_it_is_dropped() {
    let mut chain = Chain::new();
    chain.admission.large_responses = Gate::new("large", 1, 0, Duration::ZERO);
    let uri = format!("{ATTESTATIONS}/0");
    let app = routes()
        .with_state(chain.store.clone())
        .layer(Extension(chain.admission.clone()));
    for _ in 0..2 {
        let response = app.clone().oneshot(post_request(&uri, "")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(chain.admission.large_responses.available(), 0);
        let refused = chain.post(&uri, "[]").await;
        assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
        let few = chain.post(&uri, r#"["1"]"#).await;
        assert_eq!(few.status, StatusCode::OK);
        drop(response);
        assert_eq!(chain.admission.large_responses.available(), 1);
    }

    // A list past what the medium gate takes goes through the large one.
    let many = |count: u64| {
        let ids: Vec<String> = (0..count).map(|index| format!("\"{index}\"")).collect();
        format!("[{}]", ids.join(","))
    };
    let medium = Gate::new("medium", 1, 0, Duration::ZERO);
    let _medium = medium.try_enter().unwrap();
    chain.admission.medium_responses = medium;
    for (count, status) in [
        (1024, StatusCode::OK),
        (1025, StatusCode::SERVICE_UNAVAILABLE),
        (4096, StatusCode::SERVICE_UNAVAILABLE),
        (4097, StatusCode::OK),
    ] {
        assert_eq!(
            chain.post(&uri, &many(count)).await.status,
            status,
            "{count}"
        );
    }
    let _large = chain.admission.large_responses.try_enter().unwrap();
    let refused = chain.post(&uri, &many(4097)).await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
}

/// A request for everyone dropped while its response is being encoded leaves
/// the large-response permit held until the encoding is done: the encoding
/// runs on to its end on the blocking pool, and what it builds stays admitted
/// for as long as it exists.
#[tokio::test]
async fn a_dropped_whole_epoch_request_holds_its_permit_until_the_encoding_ends() {
    let (entered, entered_rx) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = std::sync::Mutex::new(release_rx);
    let mut chain = Chain::new();
    chain.admission = RpcAdmission {
        large_responses: Gate::new("large", 1, 0, Duration::ZERO),
        rewards: Arc::new(RewardCache {
            before_whole_epoch_encoding: Some(Arc::new(move || {
                entered.send(()).unwrap();
                // Bounded, so a permit let go too early fails the test
                // instead of hanging it.
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(30));
            })),
            ..RewardCache::default()
        }),
        ..RpcAdmission::default()
    };
    let app = routes()
        .with_state(chain.store.clone())
        .layer(Extension(chain.admission.clone()));
    let uri = format!("{ATTESTATIONS}/0");
    let request = tokio::spawn(app.oneshot(post_request(&uri, "")));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while entered_rx.try_recv().is_err() {
        assert!(tokio::time::Instant::now() < deadline, "never encoded");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert_eq!(
        chain.admission.large_responses.available(),
        0,
        "the encoding holds it"
    );
    release.send(()).unwrap();
    while chain.admission.large_responses.available() == 0 {
        assert!(tokio::time::Instant::now() < deadline, "never let go");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The encoding finished, and is kept for the next request.
    assert!(chain.admission.rewards.whole_epochs.bytes() > 0);
}

/// A body of another type is refused on its headers alone, before any of it is
/// read: a `415` however long it is, never the `413` reading it would give.
#[tokio::test]
async fn a_body_of_another_type_is_refused_before_it_is_read() {
    let chain = Chain::new();
    let app = crate::build_beacon_api_router(chain.store.clone(), "test", "peer".to_owned());
    let oversized = vec![b'['; 3 << 20];
    let post = |uri: &str, content_type: &str| {
        Request::post(uri)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(oversized.clone()))
            .unwrap()
    };
    for uri in [format!("{ATTESTATIONS}/0"), format!("{SYNC_COMMITTEE}/64")] {
        for content_type in ["text/plain", "application/octet-stream"] {
            let response = app.clone().oneshot(post(&uri, content_type)).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "{uri} {content_type}"
            );
        }
        // As JSON, the same body is read, and is too long.
        let response = app
            .clone()
            .oneshot(post(&uri, "application/json"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{uri}");
    }
}

/// The body type check is the `POST` handlers' own: a request of another
/// method on their paths is a `405`, whatever type it says its body is, and a
/// `POST` of another type is still refused as one.
#[tokio::test]
async fn another_method_on_a_post_route_is_not_allowed_whatever_its_type() {
    let chain = Chain::new();
    let app = crate::build_beacon_api_router(chain.store.clone(), "test", "peer".to_owned());
    let request = |method: &str, uri: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "text/plain")
            .header(header::ACCEPT, "*/*")
            .body(Body::from("not json"))
            .unwrap()
    };
    for uri in [format!("{ATTESTATIONS}/0"), format!("{SYNC_COMMITTEE}/64")] {
        let response = app.clone().oneshot(request("GET", &uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{uri}");
        let response = app.clone().oneshot(request("POST", &uri)).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{uri}"
        );
    }
}

/// A block's rewards add up, and come from its own replay.
#[tokio::test]
async fn block_rewards_are_the_replays() {
    let chain = Chain::new();
    let (_, root, _) = chain.blocks[2];
    let block = chain.store.get_signed_block(&root).unwrap().unwrap();
    let report = compute_block_rewards(&chain.blocks[1].2, &block, &chain.config).unwrap();
    let expected = format!(
        concat!(
            r#"{{"proposer_index":"{}","total":"{}","attestations":"{}","#,
            r#""sync_aggregate":"{}","proposer_slashings":"0","attester_slashings":"0"}}"#
        ),
        block.proposer_index(),
        report.total().unwrap(),
        report.attestations,
        report.sync_aggregate,
    );
    for id in ["63".to_owned(), format!("0x{root:x}")] {
        let reply = chain.get(&format!("{BLOCKS}/{id}")).await;
        assert_eq!(reply.status, StatusCode::OK, "{id}");
        assert_eq!(
            String::from_utf8(reply.body).unwrap(),
            flagged(false, &expected)
        );
    }

    let mut out = Vec::new();
    let report = BlockRewardReport {
        proposer_index: 7,
        attestations: 1,
        sync_aggregate: 20,
        proposer_slashings: 300,
        attester_slashings: 4000,
    };
    push_block_rewards(&mut out, &report).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(json["total"], "4321");
    let overflowing = BlockRewardReport {
        attestations: u64::MAX,
        ..report
    };
    assert!(push_block_rewards(&mut out, &overflowing).is_err());
}

/// A canonical block's rewards are kept for when its parent's state is not, and
/// those of a block that lost are not.
#[tokio::test]
async fn a_canonical_blocks_rewards_outlive_its_parents_state() {
    let mut chain = Chain::new();
    let root = chain.root_at(63);
    let uri = format!("{BLOCKS}/63");
    assert_eq!(chain.store.block_rewards(&root).unwrap(), None);
    let computed = chain.get(&uri).await;
    assert!(chain.store.block_rewards(&root).unwrap().is_some());

    // Another process, for which the parent's state is out of reach.
    chain.admission = RpcAdmission::default();
    let states = Gate::new("states", 1, 0, Duration::ZERO);
    let _states = states.try_enter().unwrap();
    chain.admission.state_reconstructions = states;
    chain
        .store
        .uncache_state(ethlambda_storage::CacheKey::BlockState(chain.root_at(33)));
    let kept = chain.get(&uri).await;
    assert_eq!(kept.status, StatusCode::OK);
    assert_eq!(kept.body, computed.body);

    // The anchor's parent was never here.
    let mut chain = Chain::new();
    let anchor = chain.get(&format!("{BLOCKS}/32")).await;
    assert_eq!(anchor.status, StatusCode::NOT_FOUND);

    // A sibling of the head: computed, and not kept.
    let (sibling, block, state) = {
        chain.blocks.pop();
        chain.block_on_head(65)
    };
    chain.store.insert_signed_block(sibling, block).unwrap();
    chain.store.insert_state(sibling, state).unwrap();
    let reply = chain.get(&format!("{BLOCKS}/0x{sibling:x}")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["finalized"], false);
    assert_eq!(chain.store.block_rewards(&sibling).unwrap(), None);
}

/// Neither block route answers for another block than the one asked about: an
/// empty slot and a block waiting to be imported are a `404`, and a phase0
/// block a `400`.
#[tokio::test]
async fn the_block_routes_need_the_exact_imported_block() {
    let mut chain = Chain::new();
    let (parked, block, _) = chain.block_on_head(70);
    chain.store.insert_pending_block(parked, block).unwrap();
    let ask = async |store: &Store, id: &str| {
        let admission = RpcAdmission::default();
        let get = Request::get(format!("{BLOCKS}/{id}"))
            .body(Body::empty())
            .unwrap();
        let post = post_request(&format!("{SYNC_COMMITTEE}/{id}"), "");
        [
            send_to(store, &admission, get).await.status,
            send_to(store, &admission, post).await.status,
        ]
    };
    assert_eq!(ask(&chain.store, "head").await, [StatusCode::OK; 2]);
    for id in [
        "40".to_owned(),
        "70".to_owned(),
        "9999".to_owned(),
        format!("0x{parked:x}"),
        format!("0x{}", "ee".repeat(32)),
    ] {
        assert_eq!(
            ask(&chain.store, &id).await,
            [StatusCode::NOT_FOUND; 2],
            "{id}"
        );
    }
    for id in ["latest", "-1", "0xab"] {
        assert_eq!(ask(&chain.store, id).await, [StatusCode::BAD_REQUEST; 2]);
    }
    let phase0 = beacon_fixture(64).store;
    assert_eq!(ask(&phase0, "65").await, [StatusCode::BAD_REQUEST; 2]);
    assert_eq!(ask(&phase0, "66").await, [StatusCode::NOT_FOUND; 2]);
}

fn member(index: ValidatorIndex, reward: i64) -> SyncReward {
    SyncReward {
        pubkey: BlsPubkey([index as u8; 48]),
        reward: SyncCommitteeReward {
            validator_index: index,
            reward,
        },
    }
}

/// A member is asked for by index or key, one whose seats cancel out is listed
/// with zero, and a validator that is not one is left out.
#[test]
fn sync_rewards_list_the_members_asked_for() {
    let rewards = [member(2, 10), member(5, 0), member(9, -30)];
    let key = |index: u8| format!("\"0x{}\"", hex::encode([index; 48]));
    for (ids, listed) in [
        ("[]".to_owned(), vec![("2", "10"), ("5", "0"), ("9", "-30")]),
        (r#"["9","2"]"#.to_owned(), vec![("2", "10"), ("9", "-30")]),
        (r#"["5"]"#.to_owned(), vec![("5", "0")]),
        (format!("[{},\"9\"]", key(9)), vec![("9", "-30")]),
        (format!("[{},{}]", key(5), key(6)), vec![("5", "0")]),
        (r#"["3","4"]"#.to_owned(), vec![]),
    ] {
        let mut out = Vec::new();
        push_sync_rewards(&mut out, &rewards, &Filter::parse(ids.as_bytes()).unwrap());
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let expected: Vec<_> = listed
            .iter()
            .map(
                |(index, reward)| serde_json::json!({ "validator_index": index, "reward": reward }),
            )
            .collect();
        assert_eq!(json, serde_json::Value::from(expected), "{ids}");
    }
}

/// What a block's aggregate paid each member, as the accounting gives it. Nobody
/// signed this one, so every seat is charged for.
#[tokio::test]
async fn sync_committee_rewards_are_the_accountings() {
    let chain = Chain::new();
    let block = chain
        .store
        .get_signed_block(&chain.root_at(63))
        .unwrap()
        .unwrap();
    let expected = compute_sync_committee_rewards(
        &chain.blocks[1].2,
        &block,
        &chain.config,
        &chain.store.pubkey_index_cache(),
    )
    .unwrap();
    let uri = format!("{SYNC_COMMITTEE}/63");
    let json = chain.post(&uri, "").await.json();
    assert_eq!(json["execution_optimistic"], false);
    let rows = json["data"].as_array().unwrap();
    assert_eq!(rows.len(), expected.len());
    for (row, expected) in rows.iter().zip(&expected) {
        assert_eq!(row["validator_index"], expected.validator_index.to_string());
        assert_eq!(row["reward"], expected.reward.to_string());
        assert!(expected.reward < 0);
    }
    let validator = chain.blocks[0]
        .2
        .validator(expected[0].validator_index)
        .unwrap();
    let body = format!("[\"0x{}\"]", hex::encode(validator.pubkey.0));
    let json = chain.post(&uri, &body).await.json();
    assert_eq!(json["data"], serde_json::json!([rows[0]]));
}

/// What an accounting cannot do is told apart from what it should have done.
#[test]
fn accounting_errors_map_to_their_statuses() {
    let status = |err| accounting_failed(H256::ZERO, err).into_response().status();
    assert_eq!(
        status(RewardsError::UnsupportedFork {
            fork: ForkName::Phase0
        }),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        status(RewardsError::UnsupportedFork { fork: ForkName::Pq }),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        status(RewardsError::StatePastBlock {
            state_slot: 2,
            block_slot: 1
        }),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        status(RewardsError::NotAnAccountingState { slot: 1 }),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}
