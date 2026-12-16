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
use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    config::Config,
    containers::{
        PayloadAttestationMessage, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
        SignedProposerPreferences,
    },
    preset,
    primitives::{HashTreeRoot as _, Root, Slot, ValidatorIndex, XmssSignature},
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
/// soon as it goes out, in that order, and the head computed again.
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
    true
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_validator_client_runs_a_pq_chain_to_finality_through_this_node() {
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

    // The chain: PQ from genesis, registering those keys, starting now.
    let mut config = chain::config(preset::slots_per_epoch(), preset::slots_per_epoch() / 2);
    config.slot_duration_ms = SLOT_MS;
    config.seconds_per_slot = SLOT_MS / 1000;
    let genesis_time = now_ms() / 1000 + 1;
    let anchor =
        chain::genesis_with_keys(&genesis_keys, &config, &[]).at_genesis_time(genesis_time);
    let mut store = chain::store(&anchor, &config);
    store.set_time_ms(now_ms()).unwrap();
    let (address, network) = serve(store.clone()).await;
    let node = Arc::new(HttpBeaconNode::new(format!("http://{address}")).unwrap());

    // The client, started as `ethlambda validator` starts: the keystores
    // discovered and decrypted, the keys loaded from their caches and
    // checked against them, the chain read off the node.
    ValidatorDefinitions::discover_if_absent(&directory.validators_dir, &directory.secrets_dir)
        .unwrap();
    let definitions = ValidatorDefinitions::open(&directory.validators_dir).unwrap();
    let options = LoadOptions {
        validators_dir: directory.validators_dir.clone(),
        key_files_dirs: Vec::new(),
    };
    let keys = PqKeyStore::from_definitions(&definitions, &options).unwrap();
    assert_eq!(keys.len() as u64, validators());
    let genesis = node.genesis().await.unwrap();
    let root = genesis.genesis_validators_root;
    let mut protection =
        SlashingProtection::open(&directory.validators_dir, root, &[], true).unwrap();
    let started = keys
        .bind_leaf_counters(&mut protection, true, None)
        .unwrap();
    assert_eq!(started.len() as u64, validators());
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
    let service = Arc::new(PqDutyService::new(
        node.clone(),
        keys.clone(),
        context,
        protection.clone(),
        settings,
    ));
    let clock = SlotClock::from_config(genesis.genesis_time, &spec);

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
        let next = key.counter().unwrap().next_leaf_index();
        assert!(
            leaves.iter().all(|&leaf| leaf >= 1 && leaf < next),
            "validator {validator}"
        );
        // The slashing-protection record on disk counts them too.
        let watermark = protection
            .lock()
            .unwrap()
            .pq_leaf_watermark(&key.request_key());
        assert_eq!(watermark, Some(next), "validator {validator}");
    }
}
