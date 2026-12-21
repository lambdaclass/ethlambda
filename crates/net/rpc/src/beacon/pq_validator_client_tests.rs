//! `ethlambda validator`'s PQ duties against this node's Beacon API over a
//! real socket, on a chain that is at PQ from genesis, slot after slot until
//! it finalizes.
//!
//! The keys are the client's own: ERC-8519 keystores in eth2-val-tools'
//! `pq-keys` layout, with the trees' caches beside them, discovered and
//! decrypted as `ethlambda validator` does at startup, and registered at
//! genesis by their leanXMSS keys and VRF roots. The client's own PQ duty
//! loop runs on its slot clock: every slot it
//! reveals RANDAO with its leanVRF proof, has the node produce the block,
//! signs it and the self-built payload's envelope with leanXMSS, and the
//! node publishes both; the core and the orbit attest with leanXMSS
//! `SingleAttestation`s, which the next block packs; the payload committee
//! votes. A stand-in for the chain actor imports what the node publishes,
//! and the finality the test asserts is the one the node's API reports.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{Extension, Router};
use ethlambda_blockchain::{SyncStatusController, metrics::SyncStatus};
use ethlambda_crypto::lean_xmss;
use ethlambda_engine::{EngineClient, JwtSecret};
use ethlambda_network_api::RpcToP2PRef;
use ethlambda_state_transition::beacon::{
    builder_market::SharedBuilderMarket,
    fork_choice::{self, DataAvailability, PayloadValidity},
    helpers::accessors::CommitteeCache,
    payload_attestation_pool::SharedPayloadAttestationPool,
    pq_test_chain as chain,
    stf::ExecutionEngine,
    sync_committee_pool::SharedSyncCommitteePool,
};
use ethlambda_storage::{CacheKey, Store};
use ethlambda_types::beacon::{
    config::Config,
    containers::{
        PayloadAttestationMessage, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
        SignedProposerPreferences,
    },
    preset,
    primitives::{
        HashTreeRoot as _, Root, Slot, ValidatorIndex, VrfRoot, XmssPubkey, XmssSignature,
    },
    signing::compute_epoch_at_slot,
};
use ethlambda_validator::{
    beacon_node::{BeaconNodeApi as _, http::HttpBeaconNode},
    keys::ValidatorDefinitions,
    pq::{
        LoadOptions, PqKeyStore,
        duties::PqDutyService,
        test_keys::{KeySpec, write_key_directory},
    },
    proposer_settings::ProposerSettings,
    signing::SigningContext,
    slashing_protection::{SharedProtection, SlashingProtection},
    slot_clock::SlotClock,
};

use crate::test_utils::RecordingNetwork;

/// Two validators per slot of an epoch: the core seats one epoch's worth,
/// the orbit half that, so a quarter of the registry attests nowhere and
/// still proposes.
fn validators() -> u64 {
    2 * preset::slots_per_epoch()
}

/// How long a slot lasts on this chain: long enough for a slot's duties,
/// the node's checks and the stand-in's import to fit in one, so the
/// payload votes, which the node takes only during their own slot, land.
const SLOT_MS: u64 = 1_000;

/// The epoch the node must report finalized: justification starts at the
/// third epoch boundary, and finality follows.
const FINALIZED_EPOCH: u64 = 1;

/// The last slot the client serves if the node has not finalized
/// [`FINALIZED_EPOCH`] by then.
fn last_slot() -> Slot {
    5 * preset::slots_per_epoch()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// An execution client that builds the payload it is asked for, each with a
/// block hash of its own (a hash of its parent and slot).
async fn engine() -> EngineClient {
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
                    let block_hash = {
                        use sha2::Digest as _;
                        let mut hasher = sha2::Sha256::new();
                        hasher.update(attributes["parentHash"].to_string());
                        hasher.update(attributes["slotNumber"].to_string());
                        format!("0x{}", hex::encode(hasher.finalize()))
                    };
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
                            "blockHash": block_hash,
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
                _ => serde_json::json!({
                    "status": "VALID",
                    "latestValidHash": null,
                    "validationError": null,
                }),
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

/// The node: the Beacon API router `ethlambda beacon` builds over `store`,
/// served on an ephemeral port, recording what it would gossip.
async fn serve(store: Store) -> (std::net::SocketAddr, Arc<RecordingNetwork>) {
    let network = Arc::new(RecordingNetwork::default());
    let p2p: RpcToP2PRef = network.clone();
    let router = crate::build_beacon_api_router(store, "ethlambda/test", "peer".into())
        .layer(Extension(SyncStatusController::new(SyncStatus::Synced)))
        .layer(Extension(p2p))
        .layer(Extension(SharedSyncCommitteePool::default()))
        .layer(Extension(SharedPayloadAttestationPool::default()))
        .layer(Extension(SharedBuilderMarket::default()))
        .layer(Extension(crate::CustodyColumns(Vec::new())))
        .layer(Extension(crate::beacon::validator::FeeRecipients::default()))
        .layer(Extension(Some(engine().await)))
        .layer(Extension(crate::beacon::graffiti::OwnVersion(Arc::new(
            ethlambda_engine::types::ClientVersionV1 {
                code: "LA".to_string(),
                name: "ethlambda".to_string(),
                version: "ethlambda/test".to_string(),
                commit: "0x3c4d7e8f".to_string(),
            },
        ))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    (address, network)
}

/// What the chain actor does with what the node publishes, for this test,
/// until `stop`: every block and envelope imported into the node's store as
/// soon as it goes out, in that order, the head computed again, and a head at
/// an epoch's last slot advanced to the next epoch's start
/// ([`precompute_next_epoch`]).
fn importer(
    mut store: Store,
    network: &RecordingNetwork,
    config: &Config,
    stop: &std::sync::atomic::AtomicBool,
) {
    let mut seen = (0, 0);
    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
        if !import_published(&mut store, network, config, &mut seen) {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
    import_published(&mut store, network, config, &mut seen);
}

/// Import what went out since `seen`; whether there was anything.
fn import_published(
    store: &mut Store,
    network: &RecordingNetwork,
    config: &Config,
    seen: &mut (usize, usize),
) -> bool {
    let blocks: Vec<SignedBeaconBlock> = network.blocks.lock().unwrap()[seen.0..].to_vec();
    let blocks_taken = blocks.len();
    seen.0 += blocks_taken;
    for block in blocks {
        chain::tick_to(store, block.slot(), config);
        fork_choice::on_block(
            store,
            block.clone(),
            config,
            &DataAvailability::NotRequired,
            &PayloadValidity::NotRequired,
            &CommitteeCache::default(),
        )
        .unwrap_or_else(|err| panic!("block at {}: {err}", block.slot()));
    }
    let envelopes: Vec<SignedExecutionPayloadEnvelope> = network.envelopes.lock().unwrap()
        [seen.1..]
        .iter()
        .map(|(envelope, _)| envelope.clone())
        .collect();
    let envelopes_taken = envelopes.len();
    seen.1 += envelopes_taken;
    for envelope in envelopes {
        fork_choice::on_execution_payload_envelope(
            store,
            &envelope,
            config,
            &[],
            &ExecutionEngine::valid(),
        )
        .unwrap_or_else(|err| panic!("envelope: {err}"));
    }
    if blocks_taken == 0 && envelopes_taken == 0 {
        return false;
    }
    // The head the chain actor would record next.
    fork_choice::get_head(store, config).expect("a head");
    precompute_next_epoch(store, config);
    true
}

/// The chain actor's epoch precompute (`ethlambda_blockchain`'s
/// `epoch_precompute`), run when an import leaves a head at an epoch's last
/// slot: the head's state advanced to the next epoch's first slot, cached as
/// fork choice's checkpoint state for that epoch and head.
///
/// On a node the next epoch's first block, its production, its publication
/// checks and the next epoch's duties all resume from that entry, so its
/// epoch transition runs between the last slot's block and the boundary, off
/// the proposal's path. Without it the transition would land in that slot's
/// proposal, which a node never runs it in.
fn precompute_next_epoch(store: &Store, config: &Config) {
    let (head_slot, head_root) = store.beacon_head().expect("a head");
    if !(head_slot + 1).is_multiple_of(preset::slots_per_epoch()) {
        return;
    }
    let epoch = compute_epoch_at_slot(head_slot) + 1;
    let key = CacheKey::CheckpointState {
        epoch,
        root: head_root,
    };
    if store.cached_state(key).is_some() {
        return;
    }
    let head_state = store
        .get_state(&head_root)
        .unwrap()
        .expect("the head's state");
    let advanced = fork_choice::advance_to_epoch_start(&head_state, epoch, config)
        .expect("the head advances to the next epoch");
    store.cache_state(key, Arc::new(advanced));
}

async fn sleep_until(time: SystemTime) {
    let wait = time.duration_since(SystemTime::now()).unwrap_or_default();
    tokio::time::sleep(wait).await;
}

/// The node's justified and finalized epochs, as
/// `/eth/v1/beacon/states/head/finality_checkpoints` reports them.
async fn reported_finality(address: std::net::SocketAddr) -> (u64, u64) {
    let url = format!("http://{address}/eth/v1/beacon/states/head/finality_checkpoints");
    let body: serde_json::Value = reqwest::get(url).await.unwrap().json().await.unwrap();
    let epoch = |name: &str| {
        body["data"][name]["epoch"]
            .as_str()
            .and_then(|text| text.parse().ok())
            .unwrap_or_else(|| panic!("{name} in {body}"))
    };
    (epoch("current_justified"), epoch("finalized"))
}

/// Every leanXMSS signature the node published, by validator, with the
/// leaf it was made at.
fn published_leaves(network: &RecordingNetwork) -> BTreeMap<ValidatorIndex, Vec<u64>> {
    let leaf = |signature: &XmssSignature| {
        u64::from(lean_xmss::signature_leaf_index(&signature.0).unwrap())
    };
    let mut leaves: BTreeMap<ValidatorIndex, Vec<u64>> = BTreeMap::new();
    let mut proposer_of: BTreeMap<Root, ValidatorIndex> = BTreeMap::new();
    for block in network.blocks.lock().unwrap().iter() {
        let SignedBeaconBlock::Pq(block) = block else {
            panic!("a PQ chain publishes PQ blocks")
        };
        proposer_of.insert(block.message.hash_tree_root(), block.message.proposer_index);
        leaves
            .entry(block.message.proposer_index)
            .or_default()
            .push(leaf(&block.signature));
    }
    for (envelope, _) in network.envelopes.lock().unwrap().iter() {
        let SignedExecutionPayloadEnvelope::Pq(envelope) = envelope else {
            panic!("a PQ envelope")
        };
        let proposer = proposer_of[&envelope.message.beacon_block_root];
        leaves
            .entry(proposer)
            .or_default()
            .push(leaf(&envelope.signature));
    }
    for (_, vote) in network.pq_attestations.lock().unwrap().iter() {
        leaves
            .entry(vote.attester_index)
            .or_default()
            .push(leaf(&vote.signature));
    }
    for message in network.payload_attestations.lock().unwrap().iter() {
        let PayloadAttestationMessage::Pq(message) = message else {
            panic!("a PQ payload vote")
        };
        leaves
            .entry(message.validator_index)
            .or_default()
            .push(leaf(&message.signature));
    }
    for signed in network.proposer_preferences.lock().unwrap().iter() {
        let SignedProposerPreferences::Pq(signed) = signed else {
            panic!("a PQ proposer preference")
        };
        leaves
            .entry(signed.message.validator_index)
            .or_default()
            .push(leaf(&signed.signature));
    }
    leaves
}

/// Held by a test that keeps up with one-second slots: two of them side by
/// side, each signing for a whole registry, would make each other late.
static REAL_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A validator client on a chain at PQ from genesis, which starts as this is
/// returned, and the node it runs against.
struct World {
    _keys_dir: tempfile::TempDir,
    genesis_keys: Vec<(XmssPubkey, VrfRoot)>,
    config: Config,
    store: Store,
    address: std::net::SocketAddr,
    network: Arc<RecordingNetwork>,
    node: Arc<HttpBeaconNode>,
    keys: Arc<PqKeyStore>,
    protection: SharedProtection,
    service: PqDutyService<HttpBeaconNode>,
    clock: SlotClock,
}

async fn world() -> World {
    // The client's keys, as pq-keys writes them: keystores, passwords, and
    // the key files with both trees' caches.
    let keys_dir = tempfile::tempdir().unwrap();
    let directory = write_key_directory(
        keys_dir.path(),
        &KeySpec::new(validators(), 0..=255, 0..=255),
    );
    let genesis_keys: Vec<_> = directory
        .keys
        .iter()
        .map(|key| (key.pubkey, key.vrf_root))
        .collect();

    // The chain: PQ from genesis, registering those keys.
    let mut config = chain::config(preset::slots_per_epoch(), preset::slots_per_epoch() / 2);
    config.slot_duration_ms = SLOT_MS;
    config.seconds_per_slot = SLOT_MS / 1000;
    let anchor = chain::genesis_with_keys(&genesis_keys, &config, &[]);

    // The client, started as `ethlambda validator` starts: the keystores
    // discovered and decrypted, the keys loaded from their caches and
    // checked against them.
    ValidatorDefinitions::discover_if_absent(&directory.validators_dir, &directory.secrets_dir)
        .unwrap();
    let definitions = ValidatorDefinitions::open(&directory.validators_dir).unwrap();
    let options = LoadOptions {
        validators_dir: directory.validators_dir.clone(),
        key_files_dirs: Vec::new(),
        ..Default::default()
    };
    let keys = PqKeyStore::from_definitions(&definitions, &options).unwrap();
    assert_eq!(keys.len() as u64, validators());
    let root = anchor.post.genesis_validators_root();
    let mut protection =
        SlashingProtection::open(&directory.validators_dir, root, &[], true).unwrap();
    let started = keys
        .bind_leaf_counters(&mut protection, true, None)
        .unwrap();
    assert_eq!(started.len() as u64, validators());

    // Only now does the chain start: what comes before takes as long as the
    // machine is busy, and slots would pass meanwhile. The rest of the client
    // is read off the node.
    let genesis_time = now_ms() / 1000 + 1;
    let anchor = anchor.at_genesis_time(genesis_time);
    let mut store = chain::store(&anchor, &config);
    store.set_time_ms(now_ms()).unwrap();
    let (address, network) = serve(store.clone()).await;
    let node = Arc::new(HttpBeaconNode::new(format!("http://{address}")).unwrap());
    let genesis = node.genesis().await.unwrap();
    assert_eq!(genesis.genesis_validators_root, root);
    let protection = SharedProtection::new(protection);
    let keys = Arc::new(keys);
    let spec = node.spec().await.unwrap();
    assert_eq!(spec.slot_duration_ms, SLOT_MS);
    let context = Arc::new(SigningContext::new(
        spec.clone(),
        genesis.genesis_validators_root,
    ));
    let settings = Arc::new(ProposerSettings::new(
        None::<ethlambda_types::beacon::primitives::Bytes32>,
        Some(ethlambda_types::beacon::primitives::ExecutionAddress::repeat_byte(0x5a)),
    ));
    let service = PqDutyService::new(
        node.clone(),
        keys.clone(),
        context,
        protection.clone(),
        settings,
    );
    let clock = SlotClock::from_config(genesis.genesis_time, &spec);
    World {
        _keys_dir: keys_dir,
        genesis_keys,
        config,
        store,
        address,
        network,
        node,
        keys,
        protection,
        service,
        clock,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_validator_client_runs_a_pq_chain_to_finality_through_this_node() {
    let _alone = REAL_TIME.lock().await;
    let World {
        _keys_dir,
        genesis_keys,
        config,
        store,
        address,
        network,
        node,
        keys,
        protection,
        service,
        clock,
    } = world().await;
    let service = Arc::new(service);

    // Doppelganger protection holds a leanXMSS key by its 48-byte request
    // form; the node is asked for, and answers with, the 40-byte key.
    let request_keys = keys.request_keys();
    let resolved = node.validator_indices(&request_keys).await.unwrap();
    assert_eq!(resolved.len() as u64, validators());
    assert!(
        resolved
            .iter()
            .all(|entry| request_keys.contains(&entry.pubkey) && entry.status == "active_ongoing")
    );

    // The chain actor's stand-in, beside the node as the actor is: the
    // node's envelope endpoint waits for its block to be imported.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let importer = {
        let (store, network, config, stop) =
            (store.clone(), network.clone(), config.clone(), stop.clone());
        std::thread::spawn(move || importer(store, &network, &config, &stop))
    };

    // The client's own PQ duty loop, on its own clock, until the node
    // reports finality: checked after each epoch's first block.
    let shutdown = tokio_util::sync::CancellationToken::new();
    let running = tokio::spawn(
        service
            .clone()
            .run(clock.clone(), shutdown.clone(), |_| true),
    );
    let spe = preset::slots_per_epoch();
    let mut finality = (0, 0);
    let mut served = 0;
    for epoch in 1.. {
        served = epoch * spe;
        assert!(served <= last_slot(), "no finality by slot {served}");
        // A slot into the epoch: its first block is imported by then.
        sleep_until(clock.start_of(served + 1)).await;
        finality = reported_finality(address).await;
        if finality.1 >= FINALIZED_EPOCH {
            break;
        }
    }
    shutdown.cancel();
    running.await.unwrap().unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    importer
        .join()
        .expect("every published block and envelope imports");

    // Every slot was proposed, by the client's validators.
    let proposed: Vec<Slot> = network
        .blocks
        .lock()
        .unwrap()
        .iter()
        .map(SignedBeaconBlock::slot)
        .collect();
    let expected: Vec<Slot> = (1..=proposed.len() as Slot).collect();
    assert_eq!(proposed, expected, "one block per slot, in order");
    assert!(
        proposed.len() as Slot >= served,
        "{} blocks by slot {served}",
        proposed.len()
    );
    let attested = network.pq_attestations.lock().unwrap().len();
    let payload_votes = network.payload_attestations.lock().unwrap().len();
    assert!(
        !network.proposer_preferences.lock().unwrap().is_empty(),
        "no proposer preference was taken"
    );
    assert!(
        network
            .pq_attestations
            .lock()
            .unwrap()
            .iter()
            .all(|(subnet, _)| *subnet == 0),
        "PQ votes go to subnet 0"
    );

    // The node took every vote, packed them into its blocks, and finalized.
    assert!(attested > 0, "no attestation was taken");
    assert!(payload_votes > 0, "no payload vote was taken");
    // A validator outside its epoch's attesting set still proposes.
    let outside_proposals = network
        .blocks
        .lock()
        .unwrap()
        .iter()
        .filter(|block| {
            let SignedBeaconBlock::Pq(block) = block else {
                return false;
            };
            let root = block.message.hash_tree_root();
            let post = store
                .get_state(&root)
                .unwrap()
                .expect("an imported block's state");
            let epoch = compute_epoch_at_slot(block.message.slot);
            let proposer = block.message.proposer_index;
            !chain::in_core(&post, epoch, proposer) && !chain::in_orbit(&post, epoch, proposer)
        })
        .count();
    assert!(
        outside_proposals > 0,
        "no proposal by a validator outside the attesting set"
    );
    let packed: usize = network
        .blocks
        .lock()
        .unwrap()
        .iter()
        .map(|block| match block {
            SignedBeaconBlock::Pq(block) => block.message.body.attestations.len(),
            _ => 0,
        })
        .sum();
    assert!(packed > 0, "no block packed an attestation");
    let (justified, finalized) = finality;
    assert!(
        finalized >= FINALIZED_EPOCH && justified > finalized,
        "justified {justified}, finalized {finalized} by slot {served}"
    );

    // No leaf ever signed twice, and every leaf is one the key's record
    // has counted as used.
    for (validator, mut leaves) in published_leaves(&network) {
        let total = leaves.len();
        leaves.sort_unstable();
        leaves.dedup();
        assert_eq!(leaves.len(), total, "validator {validator} reused a leaf");
        let key = keys.get(&genesis_keys[validator as usize].0).unwrap();
        let next = protection.lock().unwrap().next_leaf(&key.pubkey());
        let next = next.expect("the key's leaves are recorded");
        assert!(
            leaves.iter().all(|&leaf| leaf >= 1 && leaf < next),
            "validator {validator}"
        );
    }
}

#[test]
fn what_a_proposal_measures_on_either_side() {
    let _alone = REAL_TIME.blocking_lock();
    ethlambda_telemetry::pq_events::test_collector::run_alone(
        "beacon::pq_validator_client_tests::a_proposal_is_recorded_by_the_client_and_its_node",
    );
}

/// A proposal as its two processes record it, each its own: the client's duty
/// says no more than the node's answer does, and the node's records have the
/// construction and what became of the block, joined by its root. The client
/// names its duty on both requests and the node names its attempt and
/// publication back, so the records join across the two processes too.
///
/// The node answers 200, naming a publication its network failed for want of
/// a peer; it answers 500 once its network actor is gone; and it fails
/// constructions of its own, on a bad reveal and for a caller that gives up,
/// whose parent and proposer it knew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "installs the process's measurement recorder; `what_a_proposal_measures_on_either_side` runs it"]
async fn a_proposal_is_recorded_by_the_client_and_its_node() {
    use ethlambda_telemetry::pq_events::{
        self, Recorder, Role, Selectors, StartParams,
        test_collector::{self, Collector},
    };
    use libssz::SszEncode as _;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let World {
        _keys_dir,
        genesis_keys,
        config,
        store,
        address,
        network,
        node,
        keys,
        service,
        clock,
        ..
    } = world().await;
    let genesis_time = node.genesis().await.unwrap().genesis_time;
    let genesis_root = store.head().unwrap();
    let (node_records, client_records) = (Collector::start().await, Collector::start().await);
    let params = |role, cl| StartParams {
        genesis_time,
        slot_duration: Duration::from_millis(SLOT_MS),
        slots_per_epoch: preset::slots_per_epoch(),
        ..test_collector::params(
            role,
            Selectors {
                cl,
                cl_attestation: false,
                cl_ptc: false,
                orbit: true,
            },
            [1, 2, 3, 4],
        )
    };
    pq_events::start(node_records.config(&params(Role::BeaconNode, true))).unwrap();
    let client =
        Recorder::start(client_records.config(&params(Role::ValidatorClient, false))).unwrap();
    let service = service.with_recorder(client.clone());
    service.refresh(0).await.unwrap();

    let mut imported = (0, 0);
    let mut importing = store.clone();
    // The node's envelope endpoint waits for its block, so the import runs
    // beside the proposal.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let importer = {
        let (network, config, stop) = (network.clone(), config.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                import_published(&mut importing, &network, &config, &mut imported);
                std::thread::sleep(Duration::from_millis(2));
            }
        })
    };

    // The next three slots, whichever they are by now.
    let taken = clock.slot_at(SystemTime::now()).map_or(1, |slot| slot + 1);
    let (refused, asked) = (taken + 1, taken + 2);
    // Taken by the node, and by no peer.
    sleep_until(clock.start_of(taken)).await;
    let first = service.propose(taken).await.unwrap().expect("a block");
    // Refused, the node's network being gone.
    sleep_until(clock.start_of(refused)).await;
    network.stopped.store(true, Ordering::Relaxed);
    let refusal = service.propose(refused).await;
    refusal.expect_err("the node refuses it");

    // Asked of the node directly.
    sleep_until(clock.start_of(asked)).await;
    let duties: serde_json::Value = reqwest::get(format!(
        "http://{address}/eth/v2/validator/duties/proposer/0"
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    let asked_slot = asked.to_string();
    let proposer: u64 = duties["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|duty| duty["slot"].as_str() == Some(asked_slot.as_str()))
        .and_then(|duty| duty["validator_index"].as_str()?.parse().ok())
        .expect("the slot has a proposer");
    let key = keys.get(&genesis_keys[proposer as usize].0).unwrap();
    let request = |reveal_slot: Slot| {
        let reveal = hex::encode(key.vrf_proof(reveal_slot).unwrap().to_ssz());
        reqwest::Client::new().get(format!(
            "http://{address}/eth/v3/validator/blocks/{asked}?randao_reveal=0x{reveal}"
        ))
    };
    let bad_reveal = request(asked + 1).send().await.unwrap();
    assert_eq!(bad_reveal.status(), 400);
    let given_up = request(asked)
        .timeout(Duration::from_millis(250))
        .send()
        .await;
    assert!(given_up.unwrap_err().is_timeout());
    let built = request(asked).send().await.unwrap();
    assert_eq!(built.status(), 200);
    stop.store(true, Ordering::Relaxed);
    importer.join().unwrap();

    client.close_open_work();
    assert!(client.shutdown(Duration::from_secs(5)).await);
    pq_events::shutdown(Duration::from_secs(5)).await;
    client_records.dump("proposal-vc");
    node_records.dump("proposal-bn");

    let hex_root = |root: Root| format!("0x{}", hex::encode(root.0));
    let said = |value: &serde_json::Value| {
        let text = value.as_str().or_else(|| value["missing"].as_str());
        text.unwrap_or_else(|| panic!("{value}")).to_owned()
    };
    let (node, client_side) = (node_records.records(), client_records.records());
    assert_ne!(node[0].process_id, client_side[0].process_id);
    assert!(node.iter().all(|r| r.process_id == node[0].process_id));
    assert!(
        client_side
            .iter()
            .all(|record| record.process_id == client.process_id())
    );

    // The client's side.
    let closure = |slot: Slot| {
        let closures: Vec<_> = client_side
            .iter()
            .filter(|record| record.event_name == "eth.orbit.duty_completed")
            .filter(|record| record.data["slot"] == slot)
            .collect();
        assert_eq!(closures.len(), 1, "slot {slot}");
        closures[0].data.clone()
    };
    let duty = |slot: Slot| {
        let data = closure(slot);
        (
            [&data["outcome"], &data["reason"], &data["closed"]["cause"]].map(said),
            said(&data["block_root"]),
            said(&data["published_at"]),
        )
    };
    // The node said its network had no peer for the block.
    let (ending, root, published_at) = duty(taken);
    assert_eq!(ending, ["failed", "publication", "resolved"]);
    assert_eq!(root, hex_root(first));
    assert_eq!(published_at, "not_reached");
    let (ending, refused_root, published_at) = duty(refused);
    assert_eq!(ending, ["failed", "publication", "resolved"]);
    assert_eq!(published_at, "not_reached");
    assert!(
        !client_side
            .iter()
            .any(|record| record.data["outcome"] == "published")
    );

    // The node's: what became of each block, by the root the duty names.
    let publications: Vec<(String, [String; 3])> = node
        .iter()
        .filter(|record| record.event_name == "eth.cl.object_publication")
        .filter(|record| record.data["object_kind"] == "beacon_block")
        .map(|record| {
            let result = &record.data["result"];
            (
                said(&record.data["object"]["beacon_block_root"]),
                [&result["stage"], &result["outcome"], &result["reason"]].map(said),
            )
        })
        .collect();
    let failed = |stage: &str, reason: &str| [stage, "failed", reason].map(str::to_owned);
    assert_eq!(
        publications,
        [
            (root.clone(), failed("network", "no_peers")),
            (refused_root.clone(), failed("local", "shutdown")),
        ]
    );
    // The answered duty names the node's publication of its block; the
    // refused one, answered 500, names none.
    let block_publications: Vec<&serde_json::Value> = node
        .iter()
        .filter(|record| record.event_name == "eth.cl.object_publication")
        .filter(|record| record.data["object_kind"] == "beacon_block")
        .map(|record| &record.data["publication"])
        .collect();
    assert_eq!(closure(taken)["cl_publication"], *block_publications[0]);
    assert_eq!(closure(refused)["cl_publication"]["missing"], "not_exposed");
    // Both blocks were built by the node, which publishes them as its own,
    // naming the proposer's duty.
    for record in node
        .iter()
        .filter(|record| record.event_name == "eth.cl.object_publication")
        .filter(|record| record.data["object_kind"] == "beacon_block")
    {
        let object = &record.data["object"];
        let duty = format!(
            "proposer_duty/{}/{}",
            object["slot"], object["proposer_index"]
        );
        assert_eq!(record.data["role"], "originator");
        assert_eq!(
            record.data["origin"],
            serde_json::json!({ "basis": "local_duty", "reference": duty })
        );
    }
    let attempts: Vec<&serde_json::Value> = node
        .iter()
        .filter(|record| record.event_name == "eth.orbit.proposal_attempt")
        .map(|record| &record.data)
        .collect();
    let endings: Vec<[String; 3]> = attempts
        .iter()
        .map(|data| {
            [
                &data["outcome"],
                &data["reason"],
                &data["packing"]["outcome"],
            ]
            .map(said)
        })
        .collect();
    assert_eq!(
        endings,
        [
            ["built", "none", "completed"],
            ["built", "none", "completed"],
            ["failed", "construction", "not_reached"],
            ["cancelled", "other", "not_reached"],
            ["built", "none", "completed"],
        ]
    );
    // Each construction's parent, known from the moment it was chosen: the
    // refused block never left, so the last slot builds on the first's.
    let parents: Vec<String> = attempts
        .iter()
        .map(|data| said(&data["parent_root"]))
        .collect();
    let mut expected = vec![hex_root(first); 5];
    expected[0] = hex_root(genesis_root);
    assert_eq!(parents, expected);
    assert_eq!(said(&attempts[0]["candidate_root"]), root);
    assert_eq!(said(&attempts[1]["candidate_root"]), refused_root);
    for data in &attempts[2..] {
        assert_eq!(data["proposer_index"], proposer);
    }
    // The client's two constructions serve its duties, and its duties name
    // them; the node's own requests named no duty.
    for (attempt, slot) in [(attempts[0], taken), (attempts[1], refused)] {
        let duty = closure(slot);
        assert_eq!(attempt["duty"]["duty"], duty["duty"]);
        assert_eq!(attempt["duty"]["revision"], duty["revision"]);
        assert_eq!(duty["proposal_attempt"], attempt["attempt"]);
    }
    for data in &attempts[2..] {
        assert_eq!(data["duty"]["missing"], "not_exposed");
    }
    for data in [attempts[0], attempts[1], attempts[4]] {
        let packing = &data["packing"];
        // The packer's input is fixed when it reads the vote pool.
        assert!(packing["selection_cut"]["mono_ns"].is_string(), "{packing}");
        assert_eq!(packing["attester_slashing"]["selected"], 0);
        assert!(packing["ordinary_limit"].as_u64().unwrap() > 0);
    }
}

/// The client works out the fork digest its duty records are under from the
/// one spec answer it reads at startup, and it is the digest this node is on:
/// with no blob schedule at all, and with entries ahead. Otherwise the two
/// sides of a proposal would be filed under different forks, or the client
/// would measure nothing.
#[tokio::test]
async fn the_client_reads_this_nodes_fork_digest_off_its_spec() {
    use ethlambda_types::beacon::{config::BlobScheduleEntry, fork_digest::compute_fork_digest};

    let spe = preset::slots_per_epoch();
    let signers = chain::Signers::new(2 * spe as usize, 16, 4);
    let entry = |epoch, max_blobs_per_block| BlobScheduleEntry {
        epoch,
        max_blobs_per_block,
    };
    for schedule in [vec![], vec![entry(2, 15), entry(5, 21)]] {
        let mut config = chain::config(spe, spe / 2);
        config.blob_schedule = schedule.clone().try_into().unwrap();
        config.max_blobs_per_block_electra = 7;
        let anchor = chain::genesis(&signers, &config, &[]);
        let root = anchor.post.genesis_validators_root();
        let (address, _network) = serve(chain::store(&anchor, &config)).await;
        let node = HttpBeaconNode::new(format!("http://{address}")).unwrap();
        let served = node.served_spec().await.unwrap();
        let limits = served.blob_limits.expect("this node serves them");
        let read = limits.applied_to(served.config);
        for epoch in [0, 2, 5] {
            assert_eq!(
                compute_fork_digest(&read, root, epoch),
                compute_fork_digest(&config, root, epoch),
                "epoch {epoch} of {schedule:?}"
            );
        }
    }
}
