//! The Beacon API on a PQ chain, end to end over the router the server
//! builds: a PQ genesis with real leanXMSS and leanVRF keys
//! (`pq_test_chain`), on the wall clock, served the way `ethlambda beacon`
//! serves it.
//!
//! What a PQ validator client needs from its beacon node: the PQ keys of
//! `/eth/v1/config/spec`, its duties named by its 40-byte leanXMSS key, a
//! block to sign with its leanVRF reveal and to publish once signed, its vote
//! taken, pooled and packed into the next block, and the head state to read.

use std::sync::Arc;

use axum::{
    Extension, Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use ethlambda_blockchain::{SyncStatusController, metrics::SyncStatus};
use ethlambda_engine::{EngineClient, JwtSecret};
use ethlambda_network_api::RpcToP2PRef;
use ethlambda_state_transition::beacon::{
    builder_market::SharedBuilderMarket,
    helpers::accessors::{CommitteeCache, CommitteeCacheExt as _, get_beacon_proposer_index},
    payload_attestation_pool::SharedPayloadAttestationPool,
    pq_test_chain::{self as chain, Link, Signers},
    sync_committee_pool::SharedSyncCommitteePool,
};
use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    config::Config,
    containers::{BeaconState, SignedBeaconBlock, pq},
    fork::ForkName,
    preset,
    primitives::{HashTreeRoot as _, Slot, ValidatorIndex},
};
use http_body_util::BodyExt as _;
use libssz::{SszDecode as _, SszEncode as _};
use tower::ServiceExt as _;

use crate::beacon::gloas_proposal::PqBlockContents;
use crate::test_utils::RecordingNetwork;

/// Validators in the registry: the core and orbit seat three quarters of
/// them, so some active validator attests nowhere.
fn validators() -> usize {
    2 * preset::slots_per_epoch() as usize
}

fn pq_config() -> Config {
    chain::config(preset::slots_per_epoch(), preset::slots_per_epoch() / 2)
}

/// A PQ genesis two slots behind the wall clock, its store, and the router
/// over it, with what it records instead of gossiping.
struct World {
    config: Config,
    signers: Signers,
    anchor: Link,
    store: Store,
    network: Arc<RecordingNetwork>,
}

impl World {
    fn new() -> Self {
        Self::with_config(pq_config())
    }

    /// A chain EIP-8560 applies to from genesis.
    fn disabling_attester_slashings() -> Self {
        Self::with_config(pq_config().with_attester_slashings_disabled_epoch(0))
    }

    fn with_config(config: Config) -> Self {
        let signers = Signers::new(validators(), 8, 2 * preset::slots_per_epoch());
        let now_ms = now_ms();
        let genesis_time = now_ms / 1000 - 2 * config.slot_duration_ms / 1000;
        let anchor = chain::genesis(&signers, &config, &[]).at_genesis_time(genesis_time);
        let mut store = chain::store(&anchor, &config);
        store.set_time_ms(now_ms).unwrap();
        Self {
            config,
            signers,
            anchor,
            store,
            network: Arc::new(RecordingNetwork::default()),
        }
    }

    /// The Beacon API router `ethlambda beacon` builds, with `engine` as its
    /// execution client.
    fn app(&self, engine: Option<EngineClient>) -> Router {
        let p2p: RpcToP2PRef = self.network.clone();
        crate::build_beacon_api_router(self.store.clone(), "ethlambda/test", "peer".into())
            .layer(Extension(SyncStatusController::new(SyncStatus::Synced)))
            .layer(Extension(p2p))
            .layer(Extension(SharedSyncCommitteePool::default()))
            .layer(Extension(SharedPayloadAttestationPool::default()))
            .layer(Extension(SharedBuilderMarket::default()))
            .layer(Extension(crate::CustodyColumns(Vec::new())))
            .layer(Extension(crate::beacon::validator::FeeRecipients::default()))
            .layer(Extension(engine))
            .layer(Extension(crate::beacon::graffiti::OwnVersion(Arc::new(
                ethlambda_engine::types::ClientVersionV1 {
                    code: "LA".to_string(),
                    name: "ethlambda".to_string(),
                    version: "ethlambda/test".to_string(),
                    commit: "0x3c4d7e8f".to_string(),
                },
            ))))
    }

    fn state(&self) -> &BeaconState {
        &self.anchor.post
    }

    fn attesting_set(&self) -> Vec<ValidatorIndex> {
        (0..validators() as ValidatorIndex)
            .filter(|&index| {
                chain::in_core(self.state(), 0, index) || chain::in_orbit(self.state(), 0, index)
            })
            .collect()
    }

    /// The query string asking for slot `slot`'s block, with its proposer's
    /// leanVRF reveal.
    fn produce_uri(&self, slot: Slot) -> String {
        let advanced = ethlambda_state_transition::beacon::block_production::advance_to_slot(
            self.state(),
            slot,
            &self.config,
        )
        .unwrap();
        let proposer = get_beacon_proposer_index(&advanced).unwrap();
        let reveal = self.signers.vrf_proof(proposer, slot);
        format!(
            "/eth/v3/validator/blocks/{slot}?randao_reveal=0x{}",
            hex::encode(reveal.to_ssz())
        )
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct Reply {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }
}

async fn send(app: &Router, request: Request<Body>) -> Reply {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    Reply {
        status,
        headers,
        body: body.to_vec(),
    }
}

fn get(uri: &str, accept: &str) -> Request<Body> {
    Request::get(uri)
        .header(header::ACCEPT, accept)
        .body(Body::empty())
        .unwrap()
}

fn post_json(uri: &str, fork: Option<&str>, body: serde_json::Value) -> Request<Body> {
    let mut request = Request::post(uri).header(header::CONTENT_TYPE, "application/json");
    if let Some(fork) = fork {
        request = request.header("eth-consensus-version", fork);
    }
    request.body(Body::from(body.to_string())).unwrap()
}

fn hex_of(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes.as_ref()))
}

/// An execution client that builds the payload it is asked for: the
/// requested parent, recipient, randao, timestamp, withdrawals and slot, an
/// empty block otherwise.
async fn fake_engine() -> EngineClient {
    use axum::{Json, routing::post};
    use std::sync::Mutex;

    let requested: Arc<Mutex<Option<serde_json::Value>>> = Arc::default();
    let handler = move |Json(request): Json<serde_json::Value>| {
        let requested = requested.clone();
        async move {
            let result = match request["method"].as_str() {
                Some("engine_forkchoiceUpdatedV4") => {
                    let mut attributes = request["params"][1].clone();
                    attributes["parentHash"] = request["params"][0]["headBlockHash"].clone();
                    *requested.lock().unwrap() = Some(attributes);
                    serde_json::json!({
                        "payloadStatus": { "status": "VALID", "latestValidHash": null },
                        "payloadId": "0x0000000000000001",
                    })
                }
                Some("engine_getPayloadV6") => {
                    let attributes = requested.lock().unwrap().clone().unwrap();
                    serde_json::json!({
                        "executionPayload": {
                            "parentHash": attributes["parentHash"],
                            "feeRecipient": attributes["suggestedFeeRecipient"],
                            "stateRoot": format!("0x{}", "00".repeat(32)),
                            "receiptsRoot": format!("0x{}", "00".repeat(32)),
                            "logsBloom": format!("0x{}", "00".repeat(256)),
                            "prevRandao": attributes["prevRandao"],
                            "blockNumber": "0x1",
                            "gasLimit": attributes["targetGasLimit"],
                            "gasUsed": "0x0",
                            "timestamp": attributes["timestamp"],
                            "extraData": "0x",
                            "baseFeePerGas": "0x7",
                            "blockHash": format!("0x{}", "ee".repeat(32)),
                            "transactions": [],
                            "withdrawals": attributes["withdrawals"],
                            "blobGasUsed": "0x0",
                            "excessBlobGas": "0x0",
                            "blockAccessList": "0xc0",
                            "slotNumber": attributes["slotNumber"],
                        },
                        "blockValue": "0x1",
                        "blobsBundle": { "commitments": [], "proofs": [], "blobs": [] },
                        "shouldOverrideBuilder": false,
                        "executionRequests": [],
                    })
                }
                _ => serde_json::Value::Null,
            };
            Json(serde_json::json!({ "jsonrpc": "2.0", "id": request["id"], "result": result }))
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new().route("/", post(handler));
    tokio::spawn(async move { axum::serve(listener, router).await });
    EngineClient::new(format!("http://{address}"), JwtSecret::new([0x0f; 32])).unwrap()
}

/// Slot `slot`'s block as `produceBlockV3` hands it over, in SSZ.
async fn produce(world: &World, app: &Router, slot: Slot) -> PqBlockContents {
    let reply = send(
        app,
        get(&world.produce_uri(slot), "application/octet-stream"),
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(reply.header("eth-consensus-version"), Some("izar"));
    assert_eq!(reply.header("eth-execution-payload-blinded"), Some("false"));
    assert_eq!(reply.header("eth-execution-payload-included"), Some("true"));
    PqBlockContents::from_ssz_bytes(&reply.body).expect("PQ's BlockContents")
}

#[tokio::test]
async fn the_spec_reports_every_pq_key() {
    let world = World::new();
    let reply = send(
        &world.app(None),
        get("/eth/v1/config/spec", "application/json"),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    let data = &reply.json()["data"];
    let config = &world.config;
    let expected = [
        ("IZAR_FORK_EPOCH", "0".to_string()),
        ("IZAR_FORK_VERSION", hex_of(config.izar_fork_version.0)),
        ("CORE_SIZE", config.core_size.0.to_string()),
        ("CORE_SIZE_MAX", config.core_size_max.0.to_string()),
        (
            "CORE_SIZE_CYCLE_EPOCHS",
            config.core_size_cycle_epochs.0.to_string(),
        ),
        (
            "CORE_SIZE_HOLD_EPOCHS",
            config.core_size_hold_epochs.0.to_string(),
        ),
        ("ORBIT_SIZE", config.orbit_size.0.to_string()),
        (
            "ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR",
            config.activation_churn_limit_quotient_izar.0.to_string(),
        ),
        (
            "CORE_ENTRY_CHURN_LIMIT_QUOTIENT",
            config.core_entry_churn_limit_quotient.0.to_string(),
        ),
        (
            "ATTESTATION_SUBNET_COUNT_IZAR",
            config.attestation_subnet_count_izar.0.to_string(),
        ),
        (
            "SUBNETS_PER_NODE_IZAR",
            config.subnets_per_node_izar.0.to_string(),
        ),
        ("PTC_SIZE_IZAR", preset::ptc_size_izar().to_string()),
        ("ATTESTING_SET_EPOCHS", "3".to_string()),
        (
            "ATTESTING_SET_LIMIT",
            preset::attesting_set_limit().to_string(),
        ),
        ("MAX_ATTESTATIONS_IZAR", "16".to_string()),
        (
            "MAX_ATTESTATION_SIGNATURES_PER_BLOCK",
            preset::max_attestation_signatures_per_block().to_string(),
        ),
        (
            "MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK",
            preset::max_orbit_attestation_signatures_per_block().to_string(),
        ),
        (
            "MAX_LEGACY_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD",
            "64".to_string(),
        ),
        (
            "MAX_VALIDATOR_DEPOSIT_REQUESTS_PER_PAYLOAD",
            "64".to_string(),
        ),
        ("LEGACY_BUILDER_DEPOSIT_REQUEST_TYPE", "0x03".to_string()),
        ("VALIDATOR_DEPOSIT_REQUEST_TYPE", "0x07".to_string()),
        ("MAX_EFFECTIVE_BALANCE_IZAR", "8192000000000".to_string()),
        ("TIMELY_SOURCE_WEIGHT_IZAR", "15".to_string()),
        ("TIMELY_HEAD_WEIGHT_IZAR", "15".to_string()),
    ];
    for (key, value) in expected {
        assert_eq!(data[key], value, "{key}");
    }
    assert_eq!(data["DOMAIN_ORBIT"], "0x12000000");
    // Removed from Izar in consensus-specs v1.7.3 and v1.7.5.
    for removed in [
        "MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK",
        "MAX_ATTESTER_SLASHINGS_IZAR",
        "VOLUNTARY_EXIT_REQUEST_TYPE",
        "SWEEP_THRESHOLD_REQUEST_TYPE",
    ] {
        assert!(data.get(removed).is_none(), "{removed}");
    }
    assert_eq!(
        config.fork_version(ForkName::Pq),
        config.izar_fork_version.0
    );
    // Nothing goes out under a name consensus-specs #6044 took away.
    let stale: Vec<&String> = data
        .as_object()
        .unwrap()
        .keys()
        .filter(|key| key.starts_with("PQ_FORK_") || key.ends_with("_PQ"))
        .collect();
    assert!(stale.is_empty(), "{stale:?}");
}

#[tokio::test]
async fn pq_duties_name_the_attesting_set_by_its_leanxmss_keys() {
    let world = World::new();
    let app = world.app(None);
    let every_index: Vec<String> = (0..validators()).map(|index| index.to_string()).collect();
    let attesting_set = world.attesting_set();
    assert!(
        attesting_set.len() < validators(),
        "someone attests nowhere"
    );

    // Attester duties: one per attesting-set member, none for anyone else,
    // each matching the committee the state draws.
    let reply = send(
        &app,
        post_json(
            "/eth/v1/validator/duties/attester/0",
            None,
            serde_json::json!(every_index),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let json = reply.json();
    let duties = json["data"].as_array().unwrap();
    assert_eq!(duties.len(), attesting_set.len());
    let committees = CommitteeCache::default();
    let epoch_committees = committees.committees(world.state(), 0);
    for duty in duties {
        let index: ValidatorIndex = duty["validator_index"].as_str().unwrap().parse().unwrap();
        assert!(attesting_set.contains(&index));
        assert_eq!(duty["pubkey"], hex_of(world.signers.pubkey(index).0));
        let slot: Slot = duty["slot"].as_str().unwrap().parse().unwrap();
        let committee_index: u64 = duty["committee_index"].as_str().unwrap().parse().unwrap();
        let committee = epoch_committees.committee(slot, committee_index).unwrap();
        let position: usize = duty["validator_committee_index"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(committee[position], index);
    }
    assert_eq!(json["dependent_root"], hex_of(world.anchor.root.0));

    // Proposer duties: the lookahead's, by leanXMSS key.
    let reply = send(
        &app,
        get("/eth/v2/validator/duties/proposer/0", "application/json"),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let json = reply.json();
    let duties = json["data"].as_array().unwrap();
    assert_eq!(duties.len(), preset::slots_per_epoch() as usize);
    let BeaconState::Pq(inner) = world.state() else {
        unreachable!("a PQ genesis")
    };
    for (duty, &proposer) in duties.iter().zip(inner.proposer_lookahead.iter()) {
        assert_eq!(duty["validator_index"], proposer.to_string());
        assert_eq!(duty["pubkey"], hex_of(world.signers.pubkey(proposer).0));
    }

    // PTC duties: PTC_SIZE_IZAR seats a slot, each named by its leanXMSS key.
    let reply = send(
        &app,
        post_json(
            "/eth/v1/validator/duties/ptc/0",
            None,
            serde_json::json!(every_index),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let json = reply.json();
    let duties = json["data"].as_array().unwrap();
    assert!(!duties.is_empty());
    for duty in duties {
        let index: ValidatorIndex = duty["validator_index"].as_str().unwrap().parse().unwrap();
        assert_eq!(duty["pubkey"], hex_of(world.signers.pubkey(index).0));
        let slot: Slot = duty["slot"].as_str().unwrap().parse().unwrap();
        let ptc = ethlambda_state_transition::beacon::helpers::gloas::get_ptc(
            world.state(),
            slot,
            &world.config,
        )
        .unwrap();
        assert_eq!(ptc.len(), preset::ptc_size_izar());
        assert!(ptc.contains(&index));
    }

    // Sync committee duties: PQ has no sync committee.
    let reply = send(
        &app,
        post_json(
            "/eth/v1/validator/duties/sync/0",
            None,
            serde_json::json!(every_index),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    assert_eq!(reply.json()["data"], serde_json::json!([]));
}

#[tokio::test]
async fn a_produced_pq_block_signed_with_leanxmss_is_published() {
    let world = World::new();
    let app = world.app(Some(fake_engine().await));

    let contents = produce(&world, &app, 1).await;
    let block = contents.block;
    assert_eq!(block.slot, 1);
    assert_eq!(block.parent_root, world.anchor.root);
    assert_eq!(
        contents.execution_payload_envelope.beacon_block_root,
        block.hash_tree_root()
    );

    // The client signs it with its leanXMSS key and publishes it. The
    // network double imports nothing, so the answer is `202`: broadcast, not
    // yet in this node's database (`publication::import_status`).
    let signed = chain::sign_block(world.state(), block.clone(), &world.signers);
    let request = Request::post("/eth/v2/beacon/blocks")
        .header("eth-consensus-version", "izar")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(signed.to_ssz()))
        .unwrap();
    let reply = send(&app, request).await;
    assert_eq!(
        reply.status,
        StatusCode::ACCEPTED,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let published = world.network.blocks.lock().unwrap().clone();
    assert_eq!(published, vec![signed]);

    // A signature by another key is refused, and nothing more goes out.
    let mut forged = chain::sign_block(world.state(), block, &world.signers);
    if let SignedBeaconBlock::Pq(inner) = &mut forged {
        inner.message.body.graffiti.0[0] ^= 1;
    }
    let request = Request::post("/eth/v2/beacon/blocks")
        .header("eth-consensus-version", "izar")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(forged.to_ssz()))
        .unwrap();
    let reply = send(&app, request).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(world.network.blocks.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_submitted_pq_vote_is_pooled_published_and_packed() {
    let world = World::new();
    let app = world.app(Some(fake_engine().await));

    let data = chain::attestation_data(world.state(), 0, world.anchor.root);
    let core_voter = world
        .attesting_set()
        .into_iter()
        .find(|&index| chain::in_core(world.state(), 0, index))
        .expect("a core member");
    let votes = chain::single_attestations(world.state(), data, &world.signers, |index| {
        index == core_voter
    });
    assert_eq!(votes.len(), 1);
    let vote = votes[0].clone();

    // A vote whose leanXMSS signature does not verify is refused.
    let mut bad = vote.clone();
    bad.signature.0[100] ^= 1;
    let reply = send(
        &app,
        post_json(
            "/eth/v2/beacon/pool/attestations",
            Some("izar"),
            serde_json::json!([bad]),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        reply.json()["failures"][0]["message"],
        "invalid attestation signature"
    );

    let reply = send(
        &app,
        post_json(
            "/eth/v2/beacon/pool/attestations",
            Some("izar"),
            serde_json::json!([vote]),
        ),
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(
        *world.network.pq_attestations.lock().unwrap(),
        vec![(0, vote.clone())]
    );
    assert_eq!(world.store.single_attestation_pool().len(), 1);

    // The aggregate endpoints have nothing to serve at PQ.
    let reply = send(
        &app,
        get(
            &format!(
                "/eth/v2/validator/aggregate_attestation?attestation_data_root={}&slot=0&committee_index=0",
                hex_of(data.hash_tree_root().0)
            ),
            "application/json",
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);

    // The next block carries it.
    let block = produce(&world, &app, 1).await.block;
    let attestations: Vec<&pq::Attestation> = block.body.attestations.iter().collect();
    assert_eq!(attestations.len(), 1);
    assert_eq!(attestations[0].data, data);
    assert_eq!(attestations[0].signature.len(), 1);
    assert_eq!(attestations[0].signature[0], vote.signature);
}

const POOL: &str = "/eth/v2/beacon/pool/attestations";

/// The votes for the genesis block of every attester of slots 0 and 1: each
/// seats a few of the attesting set.
fn early_votes(world: &World) -> Vec<pq::SingleAttestation> {
    (0..=1)
        .flat_map(|slot| {
            let mut data = chain::attestation_data(world.state(), 0, world.anchor.root);
            data.slot = slot;
            chain::single_attestations(world.state(), data, &world.signers, |_| true)
        })
        .collect()
}

async fn submit(app: &Router, votes: &[&pq::SingleAttestation]) -> Reply {
    send(app, post_json(POOL, Some("izar"), serde_json::json!(votes))).await
}

/// A vote submitted again byte for byte is answered as it was the first
/// time, without being verified again, and published again only while no
/// peer has it. One that differs in its signature alone is verified: a forged
/// signature is refused, one signed again at another leaf is answered as
/// accepted, and the vote held is the one kept and published.
#[tokio::test]
async fn a_pq_vote_submitted_again_is_published_only_until_a_peer_has_it() {
    let world = World::new();
    let app = world.app(None);
    let votes = early_votes(&world);
    let vote = &votes[0];
    let attester = vote.attester_index;
    let published = || world.network.pq_attestations.lock().unwrap().clone();
    let settle = |delivered| {
        world
            .store
            .single_attestation_pool()
            .publish_settled(0, attester, delivered)
    };
    let refusal = |reply: Reply| {
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        reply.json()["failures"][0]["message"]
            .as_str()
            .unwrap()
            .to_string()
    };

    // Twice in one request: verified and published once.
    assert_eq!(submit(&app, &[vote, vote]).await.status, StatusCode::OK);
    assert_eq!(published(), [(0, vote.clone())]);

    // With the publish under way: answered, and not published again.
    assert_eq!(submit(&app, &[vote]).await.status, StatusCode::OK);
    assert_eq!(published().len(), 1);

    // The vote held, under a signature that does not verify: refused,
    // whatever is held.
    let mut forged = vote.clone();
    forged.signature.0[100] ^= 1;
    let message = refusal(submit(&app, &[&forged]).await);
    assert_eq!(message, "invalid attestation signature");
    assert_eq!(published().len(), 1);

    // It reached no peer: the retry publishes the vote that was verified.
    settle(false);
    assert_eq!(submit(&app, &[vote]).await.status, StatusCode::OK);
    assert_eq!(published(), [(0, vote.clone()), (0, vote.clone())]);

    // Signed again at another leaf: verified, taken as the vote held, which
    // is what the retry publishes.
    settle(false);
    let resigned = chain::sign_single(
        world.state(),
        vote.data,
        vote.committee_index,
        attester,
        &world.signers,
    );
    assert_ne!(resigned.signature, vote.signature);
    assert_eq!(submit(&app, &[&resigned]).await.status, StatusCode::OK);
    assert_eq!(published().len(), 3);
    assert_eq!(published()[2], (0, vote.clone()));
    let held = world
        .store
        .single_attestation_pool()
        .get(0, attester)
        .unwrap();
    assert_eq!(held.attestation, *vote);

    // A peer has it: answered, and not published again, but a forged
    // signature is still refused.
    settle(true);
    assert_eq!(submit(&app, &[vote]).await.status, StatusCode::OK);
    assert_eq!(published().len(), 3);
    let message = refusal(submit(&app, &[&forged]).await);
    assert_eq!(message, "invalid attestation signature");

    // Another vote by the same validator for the epoch is refused, well
    // signed or not, and the rest of the batch is taken.
    let mut other = vote.clone();
    other.data.source.root.0[0] ^= 1;
    let reply = submit(&app, &[&other, &votes[1]]).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let failures = reply.json()["failures"].clone();
    assert_eq!(failures.as_array().unwrap().len(), 1);
    assert_eq!(failures[0]["index"], 0);
    let message = failures[0]["message"].as_str().unwrap().to_string();
    assert!(message.contains("already accepted"), "{message}");
    assert_eq!(published().len(), 4);
    assert_eq!(world.store.single_attestation_pool().len(), 2);
}

/// A vote the network actor could not be handed is a failure, and the retry
/// hands it over. The vote is announced on the event stream by the hand-over
/// that got through, and once.
#[tokio::test]
async fn a_pq_vote_whose_hand_over_failed_is_published_by_the_retry() {
    use std::sync::atomic::Ordering;

    let world = World::new();
    let events = ethlambda_blockchain::EventBus::new(8);
    let mut stream = events.subscribe();
    let app = world.app(None).layer(Extension(events));
    let votes = early_votes(&world);
    let network = &world.network;
    network.fail_pq_attestations.store(true, Ordering::Relaxed);
    let reply = submit(&app, &[&votes[0]]).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(stream.try_recv().is_err(), "nothing was handed over");
    network.fail_pq_attestations.store(false, Ordering::Relaxed);
    assert_eq!(submit(&app, &[&votes[0]]).await.status, StatusCode::OK);
    assert_eq!(
        *network.pq_attestations.lock().unwrap(),
        [(0, votes[0].clone())]
    );
    let event = stream.try_recv().expect("the retry announces the vote");
    let ethlambda_blockchain::ChainEvent::PqSingleAttestation(announced) = event else {
        panic!("expected a single_attestation event, got {event:?}");
    };
    assert_eq!(*announced, votes[0]);

    // Owed again, and handed over again: announced already.
    world
        .store
        .single_attestation_pool()
        .publish_settled(0, votes[0].attester_index, false);
    assert_eq!(submit(&app, &[&votes[0]]).await.status, StatusCode::OK);
    assert_eq!(network.pq_attestations.lock().unwrap().len(), 2);
    assert!(stream.try_recv().is_err(), "announced once");
}

/// The pool lists PQ's single votes whole, named as PQ's, narrowed by slot
/// and committee.
#[tokio::test]
async fn the_pool_lists_its_pq_votes() {
    let world = World::new();
    let app = world.app(None);
    let votes = early_votes(&world);
    let list = |query: &str| {
        let request = get(&format!("{POOL}{query}"), "application/json");
        let app = app.clone();
        async move { send(&app, request).await }
    };
    let empty = list("").await;
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(empty.json()["data"], serde_json::json!([]));

    assert!(votes.len() > 1);
    let submitted: Vec<_> = votes.iter().collect();
    assert_eq!(submit(&app, &submitted).await.status, StatusCode::OK);
    let mut expected = votes.clone();
    expected.sort_by_key(|vote| vote.attester_index);

    let reply = list("").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("eth-consensus-version"), Some("izar"));
    let json = reply.json();
    assert_eq!(json["version"], "izar");
    assert_eq!(json["data"], serde_json::json!(expected));

    let one = &expected[0];
    let seated: Vec<_> = expected
        .iter()
        .filter(|vote| {
            (vote.data.slot, vote.committee_index) == (one.data.slot, one.committee_index)
        })
        .collect();
    assert!(seated.len() < expected.len());
    let query = format!(
        "?slot={}&committee_index={}",
        one.data.slot, one.committee_index
    );
    assert_eq!(list(&query).await.json()["data"], serde_json::json!(seated));
    for query in ["?slot=2", "?committee_index=999"] {
        assert_eq!(list(query).await.json()["data"], serde_json::json!([]));
    }
    assert_eq!(list("?slot=now").await.status, StatusCode::BAD_REQUEST);
}

/// A committee subscription without the aggregator role, which a PQ
/// validator client sends for every validator it serves, attaches the
/// validator to this node for its custody count and asks for no subnet.
#[tokio::test]
async fn a_pq_validator_is_attached_by_a_subscription_without_a_role() {
    let world = World::new();
    let attached = ethlambda_network_api::AttachedValidators::default();
    let app = world.app(None).layer(Extension(attached.clone()));
    let outsider = (0..validators() as ValidatorIndex)
        .find(|index| !world.attesting_set().contains(index))
        .expect("a validator outside the attesting set");
    let subscription = serde_json::json!([{
        "validator_index": outsider.to_string(),
        "committee_index": "0",
        "committees_at_slot": "1",
        "slot": (preset::slots_per_epoch() - 1).to_string(),
        "is_aggregator": false,
    }]);
    let uri = "/eth/v1/validator/beacon_committee_subscriptions";
    let reply = send(&app, post_json(uri, None, subscription)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(attached.at(0), [outsider]);
    assert!(world.network.subscriptions.lock().unwrap().is_empty());
}

/// `MetaData` v4 has no `syncnets`, and neither has what the node says of
/// itself at PQ.
#[tokio::test]
async fn the_pq_node_identity_names_no_sync_subnets() {
    let world = World::new();
    let uri = "/eth/v1/node/identity";
    let reply = send(&world.app(None), get(uri, "application/json")).await;
    assert_eq!(reply.status, StatusCode::OK);
    let metadata = reply.json()["data"]["metadata"].clone();
    let fields: Vec<&String> = metadata.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["attnets", "custody_group_count", "seq_number"]);
}

#[tokio::test]
async fn the_pq_head_state_and_registry_are_served() {
    let world = World::new();
    let app = world.app(None);

    let reply = send(
        &app,
        get(
            "/eth/v2/debug/beacon/states/head",
            "application/octet-stream",
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("eth-consensus-version"), Some("izar"));
    let state = BeaconState::from_ssz(ForkName::Pq, &reply.body).expect("a PQ state");
    assert_eq!(state.slot(), world.state().slot());
    assert_eq!(state.validator_count(), validators());

    let reply = send(
        &app,
        get("/eth/v2/debug/beacon/states/head", "application/json"),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("eth-consensus-version"), Some("izar"));
    let json = reply.json();
    assert_eq!(json["version"], "izar");
    assert_eq!(
        json["data"]["validators"][3]["pubkey"],
        hex_of(world.signers.pubkey(3).0)
    );

    // A registry entry by its leanXMSS key, rendered as PQ's validator.
    let pubkey = hex_of(world.signers.pubkey(5).0);
    let reply = send(
        &app,
        get(
            &format!("/eth/v1/beacon/states/head/validators/{pubkey}"),
            "application/json",
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let json = reply.json();
    assert_eq!(json["data"]["index"], "5");
    assert_eq!(json["data"]["validator"]["pubkey"], pubkey);
    assert_eq!(
        json["data"]["validator"]["vrf_root"],
        hex_of(world.signers.vrf_root(5))
    );

    // The head block and its header, PQ's, with its leanXMSS signature.
    let reply = send(&app, get("/eth/v2/beacon/blocks/head", "application/json")).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    assert_eq!(reply.header("eth-consensus-version"), Some("izar"));
    assert_eq!(reply.json()["version"], "izar");
    let reply = send(&app, get("/eth/v1/beacon/headers/head", "application/json")).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let json = reply.json();
    assert_eq!(json["data"]["root"], hex_of(world.anchor.root.0));
    let SignedBeaconBlock::Pq(block) = &world.anchor.block else {
        unreachable!("a PQ genesis")
    };
    assert_eq!(
        json["data"]["header"]["signature"],
        hex_of(block.signature.0)
    );
}

#[tokio::test]
async fn pq_slashings_are_taken_and_bls_only_operations_refused() {
    use ethlambda_state_transition::beacon::helpers::accessors::get_domain;
    use ethlambda_types::beacon::{
        constants::DOMAIN_BEACON_PROPOSER, containers::BeaconBlockHeader,
        operation::BeaconOperation, primitives::Root,
    };

    let world = World::new();
    let app = world.app(None);
    let proposer: ValidatorIndex = 5;
    let domain = get_domain(world.state(), DOMAIN_BEACON_PROPOSER, None);
    let header = |body: u8| {
        let message = BeaconBlockHeader {
            slot: world.state().slot(),
            proposer_index: proposer,
            parent_root: world.anchor.root,
            state_root: Root::ZERO,
            body_root: Root::repeat_byte(body),
        };
        let signature = world
            .signers
            .sign(proposer, message.hash_tree_root(), domain);
        pq::SignedBeaconBlockHeader { message, signature }
    };
    let slashing = pq::ProposerSlashing {
        signed_header_1: header(1),
        signed_header_2: header(2),
    };
    let reply = send(
        &app,
        post_json(
            "/eth/v1/beacon/pool/proposer_slashings",
            None,
            serde_json::json!(slashing),
        ),
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(
        *world.network.operations.lock().unwrap(),
        vec![BeaconOperation::PqProposerSlashing(Box::new(slashing))]
    );
    let reply = send(
        &app,
        get("/eth/v1/beacon/pool/proposer_slashings", "application/json"),
    )
    .await;
    assert_eq!(reply.json()["data"].as_array().map(Vec::len), Some(1));

    // An exit is an execution layer request at PQ, and there are no BLS
    // credentials to change: both pools refuse, and nothing goes out.
    let exit = serde_json::json!({
        "message": { "epoch": "0", "validator_index": "1" },
        "signature": format!("0x{}", "00".repeat(96)),
    });
    let reply = send(
        &app,
        post_json("/eth/v1/beacon/pool/voluntary_exits", None, exit),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let reply = send(
        &app,
        post_json(
            "/eth/v1/beacon/pool/bls_to_execution_changes",
            None,
            serde_json::json!([]),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let reply = send(
        &app,
        post_json(
            "/eth/v1/beacon/pool/sync_committees",
            None,
            serde_json::json!([]),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(world.network.operations.lock().unwrap().len(), 1);
}

/// A PQ chain with attester slashings disabled refuses one POSTed to the pool
/// (consensus-specs #6135). With enforcement off it is checked, published and
/// pooled, and the next produced block carries it.
#[tokio::test]
async fn a_submitted_pq_attester_slashing_is_taken_only_with_enforcement_off() {
    use ethlambda_types::beacon::operation::BeaconOperation;

    let mut world = World::disabling_attester_slashings();
    let state = world.state();
    let data = chain::attestation_data(state, state.slot(), world.anchor.root);
    let slashing = chain::double_vote(state, data, &world.signers, &[2, 5], &[5]);
    let post = |app: Router| {
        let body = serde_json::json!(slashing);
        async move {
            let path = "/eth/v2/beacon/pool/attester_slashings";
            send(&app, post_json(path, Some("izar"), body)).await
        }
    };
    assert!(world.store.enforce_eip_8560(), "on by default");
    let reply = post(world.app(Some(fake_engine().await))).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(world.network.operations.lock().unwrap().is_empty());

    world.store.set_enforce_eip_8560(false);
    let app = world.app(Some(fake_engine().await));
    let reply = post(app.clone()).await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(
        *world.network.operations.lock().unwrap(),
        vec![BeaconOperation::PqAttesterSlashing(Box::new(
            slashing.clone()
        ))]
    );

    let block = produce(&world, &app, 1).await.block;
    let [packed] = &block.body.attester_slashings[..] else {
        panic!("one slashing in the block");
    };
    assert_eq!(*packed, slashing);
}

/// A head still at heze, one epoch before the upgrade, asked for the PQ
/// epoch's duties: the upgrade redraws that epoch's committees, proposers
/// and PTC, so each answer comes from the head advanced across the upgrade,
/// names its validators by their leanXMSS keys, and depends on the last block
/// before the upgrade, which is the head.
#[tokio::test]
async fn duties_for_the_pq_upgrade_epoch_come_from_past_the_upgrade() {
    use ethlambda_state_transition::beacon::{fork_choice::checkpoint_state, heze_test_chain};
    use ethlambda_types::beacon::containers::Checkpoint;

    let spe = preset::slots_per_epoch();
    let signers = Signers::new(heze_test_chain::VALIDATORS, 1, 1);
    let (anchor, config) = chain::heze_anchor(&signers, spe, spe / 2);
    let now_ms = now_ms();
    let genesis_time = now_ms / 1000 - anchor.post.slot() * config.slot_duration_ms / 1000;
    let anchor = anchor.at_genesis_time(genesis_time);
    let mut store = chain::store(&anchor, &config);
    store.set_time_ms(now_ms).unwrap();
    let pq_epoch = config.fork_epoch(ForkName::Pq);
    assert_eq!(anchor.post.fork_name(), ForkName::Heze);
    assert_eq!(
        ethlambda_types::beacon::signing::compute_epoch_at_slot(anchor.post.slot()) + 1,
        pq_epoch
    );
    let world = World {
        config: config.clone(),
        signers,
        anchor,
        store,
        network: Arc::new(RecordingNetwork::default()),
    };
    let app = world.app(None);
    let every_index: Vec<String> = (0..heze_test_chain::VALIDATORS)
        .map(|index| index.to_string())
        .collect();
    let lifted = checkpoint_state(
        &world.store,
        &Checkpoint {
            epoch: pq_epoch,
            root: world.anchor.root,
        },
        &config,
    )
    .unwrap();
    assert_eq!(lifted.fork_name(), ForkName::Pq);

    let reply = send(
        &app,
        post_json(
            &format!("/eth/v1/validator/duties/attester/{pq_epoch}"),
            None,
            serde_json::json!(every_index),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let json = reply.json();
    assert_eq!(json["dependent_root"], hex_of(world.anchor.root.0));
    let duties = json["data"].as_array().unwrap();
    assert_eq!(duties.len(), (spe + spe / 2) as usize, "the attesting set");
    let committees = CommitteeCache::default();
    let epoch_committees = committees.committees(&lifted, pq_epoch);
    for duty in duties {
        let index: ValidatorIndex = duty["validator_index"].as_str().unwrap().parse().unwrap();
        assert!(
            chain::in_core(&lifted, pq_epoch, index) || chain::in_orbit(&lifted, pq_epoch, index)
        );
        assert_eq!(duty["pubkey"], hex_of(world.signers.pubkey(index).0));
        let slot: Slot = duty["slot"].as_str().unwrap().parse().unwrap();
        let committee_index: u64 = duty["committee_index"].as_str().unwrap().parse().unwrap();
        let committee = epoch_committees.committee(slot, committee_index).unwrap();
        assert!(committee.contains(&index));
    }

    let reply = send(
        &app,
        get(
            &format!("/eth/v2/validator/duties/proposer/{pq_epoch}"),
            "application/json",
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let json = reply.json();
    assert_eq!(json["dependent_root"], hex_of(world.anchor.root.0));
    let BeaconState::Pq(inner) = lifted.as_ref() else {
        unreachable!("checked above")
    };
    let duties = json["data"].as_array().unwrap();
    assert_eq!(duties.len(), spe as usize);
    for (duty, &proposer) in duties.iter().zip(inner.proposer_lookahead.iter()) {
        assert_eq!(duty["validator_index"], proposer.to_string());
        assert_eq!(duty["pubkey"], hex_of(world.signers.pubkey(proposer).0));
    }

    // A validator client resolves its leanXMSS keys at the head before it
    // asks for its duties. The heze head holds BLS keys only, so a lookup
    // naming only leanXMSS keys is answered from past the upgrade too, with
    // the records the upgrade gives the validators that registered them.
    let named: Vec<ValidatorIndex> = vec![0, 3, 5];
    let keys: Vec<String> = named
        .iter()
        .map(|&index| hex_of(world.signers.pubkey(index).0))
        .collect();
    let reply = send(
        &app,
        post_json(
            "/eth/v1/beacon/states/head/validators",
            None,
            serde_json::json!({ "ids": keys }),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let json = reply.json();
    let entries = json["data"].as_array().unwrap();
    assert_eq!(entries.len(), named.len());
    for (entry, &index) in entries.iter().zip(&named) {
        assert_eq!(entry["index"], index.to_string());
        assert_eq!(entry["status"], "active_ongoing");
        let validator = &entry["validator"];
        assert_eq!(validator["pubkey"], hex_of(world.signers.pubkey(index).0));
        assert_eq!(
            validator["vrf_root"],
            hex_of(world.signers.vrf_root(index).0)
        );
    }
    // By index, the head's own record: its BLS key.
    let reply = send(
        &app,
        post_json(
            "/eth/v1/beacon/states/head/validators",
            None,
            serde_json::json!({ "ids": ["3"] }),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    let json = reply.json();
    assert_eq!(
        json["data"][0]["validator"]["pubkey"],
        hex_of(world.anchor.post.validator(3).unwrap().pubkey.0)
    );

    // The PTC of a fork epoch is drawn at the fork, so it is not served
    // before the epoch starts.
    let reply = send(
        &app,
        post_json(
            &format!("/eth/v1/validator/duties/ptc/{pq_epoch}"),
            None,
            serde_json::json!(every_index),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
}

/// The upgrade epoch's first slot by the wall clock, the head still the last
/// heze block: a validator client takes an epoch's duties only when its
/// proposer, attester and PTC answers name one dependent root, and the
/// upgrade's first block has no other proposer than one that did. So all
/// three are served, from past the upgrade and under the head's root, and the
/// slot's proposer is handed a PQ block on the heze head.
#[tokio::test]
async fn the_upgrade_slot_serves_every_duty_and_a_pq_block_on_the_heze_head() {
    use ethlambda_state_transition::beacon::heze_test_chain;

    let spe = preset::slots_per_epoch();
    // The upgrade is at epoch 1 or 2, so its first slot is below 2 * spe + 1.
    let signers = Signers::new(heze_test_chain::VALIDATORS, 1, 2 * spe + 1);
    let (anchor, config) = chain::heze_anchor(&signers, spe, spe / 2);
    let pq_epoch = config.fork_epoch(ForkName::Pq);
    let fork_slot = pq_epoch * spe;
    let now_ms = now_ms();
    let genesis_time = now_ms / 1000 - fork_slot * config.slot_duration_ms / 1000;
    let anchor = anchor.at_genesis_time(genesis_time);
    let mut store = chain::store(&anchor, &config);
    store.set_time_ms(now_ms).unwrap();
    assert_eq!(anchor.post.fork_name(), ForkName::Heze);
    let world = World {
        config: config.clone(),
        signers,
        anchor,
        store,
        network: Arc::new(RecordingNetwork::default()),
    };
    let app = world.app(Some(fake_engine().await));
    let every_index: Vec<String> = (0..heze_test_chain::VALIDATORS)
        .map(|index| index.to_string())
        .collect();
    let head_root = hex_of(world.anchor.root.0);

    for path in ["attester", "ptc"] {
        let reply = send(
            &app,
            post_json(
                &format!("/eth/v1/validator/duties/{path}/{pq_epoch}"),
                None,
                serde_json::json!(every_index),
            ),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{path}: {:?}", reply.json());
        let json = reply.json();
        assert_eq!(json["dependent_root"], head_root, "{path}");
        assert!(!json["data"].as_array().unwrap().is_empty(), "{path}");
        for duty in json["data"].as_array().unwrap() {
            let index: ValidatorIndex = duty["validator_index"].as_str().unwrap().parse().unwrap();
            assert_eq!(
                duty["pubkey"],
                hex_of(world.signers.pubkey(index).0),
                "{path}"
            );
        }
    }
    let reply = send(
        &app,
        get(
            &format!("/eth/v2/validator/duties/proposer/{pq_epoch}"),
            "application/json",
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    assert_eq!(reply.json()["dependent_root"], head_root);

    let block = produce(&world, &app, fork_slot).await.block;
    assert_eq!(block.slot, fork_slot);
    assert_eq!(block.parent_root, world.anchor.root);
}
