//! `ethlambda validator`'s own HTTP client, driven against this node's Beacon
//! API over a real socket.
//!
//! The endpoint tests elsewhere check each answer against the spec; this checks
//! the two ends agree on the wire. A field this node names differently from what
//! the client parses, a number left unquoted, or a status the client does not
//! expect would each pass every endpoint test here and still leave the client
//! unable to attest.

use std::sync::Arc;

use axum::Extension;
use ethlambda_blockchain::{SyncStatusController, metrics::SyncStatus};
use ethlambda_network_api::RpcToP2PRef;
use ethlambda_state_transition::beacon::helpers::{
    accessors::{get_domain, get_domain_from_schedule},
    fulu::initialize_proposer_lookahead,
    test_state::{sign_for, with_signing_validators_at},
};
use ethlambda_state_transition::beacon::payload_attestation_pool::SharedPayloadAttestationPool;
use ethlambda_state_transition::beacon::sync_committee_pool::SharedSyncCommitteePool;
use ethlambda_state_transition::beacon::{bls, helpers::test_state::secret_key_for};
use ethlambda_types::{
    beacon::{
        constants::DOMAIN_BEACON_ATTESTER,
        containers::{BeaconState, electra::SingleAttestation},
        fork::ForkName,
        preset,
        primitives::{BlsPubkey, BlsSignature},
        signing::{compute_epoch_at_slot, compute_signing_root, compute_start_slot_at_epoch},
    },
    primitives::HashTreeRoot as _,
};
use ethlambda_validator::{
    Error,
    beacon_node::{
        AggregateKind, BeaconNodeApi, BlockRequest, SignedAggregates,
        dto::{
            CommitteeSubscriptionDto, ProposerPreparationDto, SyncCommitteeSubscriptionDto,
            encode_hex,
        },
        http::HttpBeaconNode,
    },
    exit::{ExitOptions, Outcome, run_with as run_exit},
    keys::ValidatorStore,
    signing::SigningContext,
    sync_committee::{SyncCommitteeService, subnets_of},
};

use ethlambda_storage::Store;
use tokio::sync::RwLock;

use crate::test_utils::{RecordingNetwork, beacon_store_at, idle_engine};

const COUNT: usize = 64;

/// The version this node reports for itself, as `ethlambda beacon` builds it,
/// appended to graffiti when `in_graffiti` says so.
fn own_version(in_graffiti: bool) -> crate::beacon::graffiti::OwnVersion {
    let version = Arc::new(ethlambda_engine::types::ClientVersionV1 {
        code: "LA".to_string(),
        name: "ethlambda".to_string(),
        version: "ethlambda/test".to_string(),
        commit: "0x3c4d7e8f".to_string(),
    });
    crate::beacon::graffiti::OwnVersion {
        version,
        in_graffiti,
    }
}

/// A fulu head state at the first slot of the wall clock's current epoch, with
/// its proposer lookahead filled in, served over HTTP on an ephemeral port,
/// by a node with no execution client.
async fn serve() -> (HttpBeaconNode, BeaconState, Arc<RecordingNetwork>) {
    serve_with_engine(None).await
}

async fn serve_with_engine(
    engine: Option<ethlambda_engine::EngineClient>,
) -> (HttpBeaconNode, BeaconState, Arc<RecordingNetwork>) {
    let (client, state, network, _, _) = serve_at(engine).await;
    (client, state, network)
}

/// [`serve_with_engine`], also handing back the served store, for a test that
/// changes what the node knows while it runs. It is a handle onto the same
/// store the router reads.
async fn serve_with_store(
    engine: Option<ethlambda_engine::EngineClient>,
) -> (HttpBeaconNode, BeaconState, Arc<RecordingNetwork>, Store) {
    let (client, state, network, _, store) = serve_at(engine).await;
    (client, state, network, store)
}

/// [`serve_with_store`], also naming the socket it listens on.
async fn serve_at(
    engine: Option<ethlambda_engine::EngineClient>,
) -> (
    HttpBeaconNode,
    BeaconState,
    Arc<RecordingNetwork>,
    std::net::SocketAddr,
    Store,
) {
    let mut state = with_signing_validators_at(ForkName::Fulu, COUNT);
    let (probe, _) = beacon_store_at(state.clone());
    let wall_epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&probe));
    let lookahead = {
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.slot = compute_start_slot_at_epoch(wall_epoch);
        initialize_proposer_lookahead(&state).unwrap()
    };
    // The builder leaves the sync committee as a placeholder, which
    // `process_sync_aggregate` rejects when a block is built on this state.
    let sync_committee =
        ethlambda_state_transition::beacon::helpers::altair::get_next_sync_committee(&state)
            .unwrap();
    let BeaconState::Fulu(fulu) = &mut state else {
        unreachable!("built as fulu")
    };
    fulu.proposer_lookahead = lookahead.try_into().unwrap();
    fulu.current_sync_committee = sync_committee.clone();
    fulu.next_sync_committee = sync_committee;

    // On a clock where the slot after the head is running, the slot these
    // tests propose for: production refuses a slot that has not started, and
    // the wall clock may still be in the epoch's first slot, the head's own.
    let (mut store, _root) =
        crate::test_utils::beacon_store_at_clock(state.clone(), state.slot() + 1);
    // A block built on this head names the head block's real root as its
    // parent, which the fixture's placeholder anchor block does not have:
    // keep the state under that root too, as a real anchor would be.
    let parent_root = real_head_root(&state);
    store.insert_state(parent_root, state.clone()).unwrap();
    let (client, network, _pool, address) = spawn_server(store.clone(), engine, None).await;
    (client, state, network, address, store)
}

/// The root a block built on `state` names as its parent: its latest block
/// header's, which the fixtures' placeholder anchor block does not have.
fn real_head_root(state: &BeaconState) -> ethlambda_types::primitives::H256 {
    let advanced = ethlambda_state_transition::beacon::block_production::advance_to_slot(
        state,
        state.slot() + 1,
        &ethlambda_types::beacon::config::Config::mainnet(),
    )
    .unwrap();
    advanced.latest_block_header().hash_tree_root()
}

/// Stores a stand-in block under `root` at `slot`, beside the state held there,
/// as a node that holds a block's post-state holds the block: publishing walks
/// the block index from the parent back to the finalized checkpoint (gossip's
/// finalized-ancestry rule), which a state alone gives it no row for.
fn hold_parent_block(store: &mut Store, root: ethlambda_types::primitives::H256, slot: u64) {
    let block =
        crate::test_utils::phase0_beacon_block(slot, ethlambda_types::primitives::H256::ZERO);
    store.insert_signed_block(root, block).unwrap();
}

/// Serve `store` through the router the real server builds, over a socket on an
/// ephemeral port, and connect this crate's client to it. Also hands back the
/// payload attestation pool the router fills and the socket it listens on.
///
/// With a `builder`, it is layered as `lib.rs` does when `--builder` is set,
/// so the builder flow's endpoints see it.
async fn spawn_server(
    store: Store,
    engine: Option<ethlambda_engine::EngineClient>,
    builder: Option<Arc<crate::beacon::builder_flow::Builder>>,
) -> (
    HttpBeaconNode,
    Arc<RecordingNetwork>,
    SharedPayloadAttestationPool,
    std::net::SocketAddr,
) {
    let sync_pool = SharedSyncCommitteePool::default();
    spawn_server_sharing(store, engine, sync_pool, builder, own_version(true)).await
}

/// [`spawn_server`] pooling sync committee messages in `sync_pool`, so a second
/// node over the same head, on a clock a slot later, packs into its block what
/// the first one pooled: block production refuses a slot that has not started,
/// and a sync committee message is accepted only during its own slot.
async fn spawn_server_sharing(
    mut store: Store,
    engine: Option<ethlambda_engine::EngineClient>,
    sync_pool: SharedSyncCommitteePool,
    builder: Option<Arc<crate::beacon::builder_flow::Builder>>,
    own_version: crate::beacon::graffiti::OwnVersion,
) -> (
    HttpBeaconNode,
    Arc<RecordingNetwork>,
    SharedPayloadAttestationPool,
    std::net::SocketAddr,
) {
    // The store's clock, which the aggregate conditions read the current epoch
    // from, as the chain actor's ticks would have set it.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    store.set_time_ms(now_ms).unwrap();
    let network = Arc::new(RecordingNetwork::default());
    let p2p: RpcToP2PRef = network.clone();
    let payload_pool = SharedPayloadAttestationPool::default();
    let router = crate::build_beacon_api_router(store, "ethlambda/test", "peer".into())
        .layer(Extension(SyncStatusController::new(SyncStatus::Synced)))
        .layer(Extension(p2p))
        .layer(Extension(sync_pool))
        .layer(Extension(payload_pool.clone()))
        .layer(Extension(
            ethlambda_state_transition::beacon::builder_market::SharedBuilderMarket::default(),
        ))
        .layer(Extension(crate::CustodyColumns(Vec::new())))
        .layer(Extension(crate::beacon::validator::FeeRecipients::default()))
        .layer(Extension(engine))
        .layer(Extension(own_version));
    let router = match builder {
        Some(builder) => router.layer(Extension(builder)),
        None => router,
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });

    let client = HttpBeaconNode::new(format!("http://{address}")).unwrap();
    (client, network, payload_pool, address)
}

/// The builder configuration a validator client sends with `produceBlockV4`
/// is exactly what this node's decoder reads.
///
/// The client side is the real one: a key's stored configuration resolved
/// against the client's defaults, each entry's `BuilderRequestAuth` signed by
/// its `SigningContext`, the request posted by `HttpBeaconNode`. The node side
/// is `decode_builder_config`, the function `produceBlockV4` decodes its body
/// with. The entries come out whole, usable for the slot, and their
/// authorizations verify under the builder-request-auth domain, which is what
/// a builder checks before it answers.
#[tokio::test]
async fn the_validator_clients_builder_config_is_what_the_node_decodes() {
    use axum::{Router, body::Bytes, http::HeaderMap, routing::post};
    use ethlambda_types::beacon::builder::{BuilderRequestAuth, SignedBuilderRequestAuth};
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::signing::compute_builder_request_auth_domain;
    use ethlambda_validator::builder_config::{
        BuilderConfigBody, BuilderDefaults, StoredBuilderConfig, resolve,
    };

    // The node, reduced to recording what reaches the route.
    let seen: Arc<std::sync::Mutex<Option<(HeaderMap, Bytes)>>> = Arc::default();
    let recorded = seen.clone();
    let router = Router::new().route(
        "/eth/v4/validator/blocks/{slot}",
        post(move |headers: HeaderMap, body: Bytes| {
            let recorded = recorded.clone();
            async move {
                *recorded.lock().unwrap() = Some((headers, body));
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });

    let slot = 12_345;
    let mut keys = ValidatorStore::new();
    let pubkey = keys
        .insert_secret("test", &secret_key_for(0).to_bytes())
        .expect("the test secret is a valid key");
    let keys = RwLock::new(keys);
    let context = SigningContext::new(Config::mainnet(), ethlambda_types::primitives::H256::ZERO);
    let body: BuilderConfigBody = serde_json::from_value(serde_json::json!({
        "min_bid": "9",
        "builders": [
            { "url": "https://User:pw@Builder.Example.com:8443/relay", "max_execution_payment": "5" },
            { "url": "https://[::ffff:192.0.2.1]/", "auth_data": "0xBEEF", "builder_boost_factor": "0" },
        ],
    }))
    .expect("a keymanager body");
    let stored = StoredBuilderConfig::from_body(&body).expect("valid");
    let resolved = resolve(Some(&stored), &BuilderDefaults::default());
    let mut builders = Vec::new();
    for entry in &resolved.builders {
        let message = BuilderRequestAuth {
            data: entry.auth_data.clone().try_into().unwrap(),
            slot,
        };
        let signature = context
            .sign_builder_request_auth(&keys, &pubkey, &message)
            .await
            .expect("signs");
        let auth = SignedBuilderRequestAuth { message, signature };
        builders.push(entry.to_wire(auth).expect("fits the wire bounds"));
    }
    let request = BlockRequest {
        slot,
        fork: ForkName::Gloas,
        proposer_index: 0,
        randao_reveal: BlsSignature::default(),
        graffiti: None,
        builder_boost_factor: Some(resolved.builder_boost_factor),
        builder_min_bid: resolved.min_bid,
        builders: builders.clone(),
    };
    let client = HttpBeaconNode::new(format!("http://{address}")).unwrap();
    // The recording node answers 503; what matters is what it received.
    let _ = client.produce_block(&request).await;

    let (headers, body) = seen.lock().unwrap().clone().expect("the request arrived");
    let decoded = crate::beacon::builder_config::decode_builder_config(&headers, &body)
        .expect("the node decodes the client's body");
    assert_eq!(decoded.min_bid, 9);
    assert_eq!(decoded.builder_boost_factor, 100);
    assert_eq!(decoded.builders.to_vec(), builders);
    assert_eq!(
        crate::beacon::builder_config::usable_entries(&decoded, slot),
        2
    );
    assert_eq!(
        decoded.builders[0].auth.message.data.as_ref(),
        b"builder.example.com",
        "the default auth data, derived from the url's host"
    );
    assert_eq!(
        decoded.builders[1].auth.message.data.as_ref(),
        &[0xbe, 0xef]
    );
    assert_eq!(decoded.builders[1].builder_boost_factor, 0);
    let domain = compute_builder_request_auth_domain(Config::mainnet().genesis_fork_version);
    for entry in decoded.builders.iter() {
        let root = compute_signing_root(entry.auth.message.hash_tree_root(), domain);
        assert!(bls::verify(&pubkey, root, &entry.auth.signature));
    }
}

/// A key store holding the test registry's secret for each of `indices`.
fn keys_for(state: &BeaconState, indices: &[u64]) -> RwLock<ValidatorStore> {
    let mut keys = ValidatorStore::new();
    for &index in indices {
        let pubkey = keys
            .insert_secret("test", &secret_key_for(index as usize).to_bytes())
            .expect("the test secret is a valid key");
        assert_eq!(
            pubkey,
            state.validator(index).unwrap().pubkey,
            "the test registry's key for validator {index}"
        );
    }
    RwLock::new(keys)
}

/// `ethlambda voluntary-exit`, end to end: the client's own lookup of the
/// validator, its signature, and this node's pool endpoint. The fixture's
/// validators are all active since epoch 0 and the wall epoch is far past
/// `SHARD_COMMITTEE_PERIOD`, so the node's gossip rules accept the exit.
#[tokio::test]
async fn the_validator_client_can_exit_a_validator_through_this_node() {
    use ethlambda_types::beacon::{
        containers::shared::{SignedVoluntaryExit, VoluntaryExit},
        operation::BeaconOperation,
    };

    let (client, state, network) = serve().await;
    let pubkey = state.validator(0).unwrap().pubkey;

    let details = client
        .validator(&pubkey)
        .await
        .expect("the node answers")
        .expect("validator 0 is in the state");
    assert_eq!(details.index, 0);
    assert_eq!(details.status, "active_ongoing");
    assert_eq!(
        details.activation_epoch,
        state.validator(0).unwrap().activation_epoch
    );
    assert_eq!(details.exit_epoch, state.validator(0).unwrap().exit_epoch);
    assert!(
        client
            .validator(&BlsPubkey([9; 48]))
            .await
            .expect("a 404 is an answer, not an error")
            .is_none(),
        "a key the chain does not know is None"
    );

    // The whole command, minus the prompt, against this node over the socket.
    let keys = {
        let mut store = ValidatorStore::new();
        store
            .insert_secret("test", &secret_key_for(0).to_bytes())
            .expect("valid key");
        RwLock::new(store)
    };
    let options = ExitOptions {
        no_confirmation: true,
        no_wait: true,
        ..ExitOptions::default()
    };
    let mut no_input = std::io::empty();
    let mut no_input = std::io::BufReader::new(&mut no_input);
    let outcome = run_exit(&client, &keys, pubkey, &options, &mut no_input)
        .await
        .expect("the node accepts the exit");
    assert_eq!(outcome, Outcome::Published { accepted: None });

    let published = network.operations.lock().unwrap().clone();
    let [BeaconOperation::VoluntaryExit(exit)] = published.as_slice() else {
        panic!("expected one published exit, got {published:?}");
    };
    assert_eq!(exit.message.validator_index, 0);
    assert_eq!(exit.message.epoch, compute_epoch_at_slot(state.slot()));

    // A refusal comes back as the node's 400 with its reason, not as a
    // transport failure.
    let forged = SignedVoluntaryExit {
        message: VoluntaryExit {
            epoch: exit.message.epoch,
            validator_index: 1,
        },
        signature: exit.signature,
    };
    let err = client
        .submit_voluntary_exit(&forged)
        .await
        .expect_err("validator 0's signature does not cover validator 1's exit");
    assert!(
        matches!(&err, Error::BeaconNodeStatus { status: 400, body } if body.contains("voluntary exit")),
        "got {err:?}"
    );

    // An exit naming a past epoch is one the chain accepts too: it measures
    // the shard committee period against its own epoch and verifies under
    // the fork it is at, neither of which the exit's epoch moves.
    let pubkey = state.validator(1).unwrap().pubkey;
    let keys = {
        let mut store = ValidatorStore::new();
        store
            .insert_secret("test", &secret_key_for(1).to_bytes())
            .expect("valid key");
        RwLock::new(store)
    };
    let options = ExitOptions {
        epoch: Some(0),
        no_confirmation: true,
        no_wait: true,
        ..ExitOptions::default()
    };
    run_exit(&client, &keys, pubkey, &options, &mut no_input)
        .await
        .expect("the node accepts an exit naming epoch 0");
    let published = network.operations.lock().unwrap().clone();
    let [_, BeaconOperation::VoluntaryExit(exit)] = published.as_slice() else {
        panic!("expected a second published exit, got {published:?}");
    };
    assert_eq!(exit.message.validator_index, 1);
    assert_eq!(exit.message.epoch, 0);
}

/// A network that shortens `SHARD_COMMITTEE_PERIOD`, the way a devnet lets an
/// exit be tried without waiting out mainnet's 256 epochs, is followed: the
/// command measures the validator against the period this node reports. Here
/// the chain is at epoch 2 and the validators activated at epoch 0, so the
/// node's two epochs make them eligible and mainnet's 256 would not.
#[tokio::test]
async fn the_validator_client_follows_this_nodes_shard_committee_period() {
    use ethlambda_types::beacon::operation::BeaconOperation;

    let mut config = fulu_schedule();
    config.shard_committee_period = 2;
    let sync_pool = SharedSyncCommitteePool::default();
    let (client, state, network, _) = serve_fulu_pinned_under(config, None, sync_pool, 0).await;
    assert_eq!(compute_epoch_at_slot(state.slot()), 2);
    assert_eq!(state.validator(0).unwrap().activation_epoch, 0);

    let spec = client.spec().await.expect("the client reads the spec");
    assert_eq!(spec.shard_committee_period, 2);

    let pubkey = state.validator(0).unwrap().pubkey;
    let keys = {
        let mut store = ValidatorStore::new();
        store
            .insert_secret("test", &secret_key_for(0).to_bytes())
            .expect("valid key");
        RwLock::new(store)
    };
    let options = ExitOptions {
        no_confirmation: true,
        no_wait: true,
        ..ExitOptions::default()
    };
    let mut no_input = std::io::empty();
    let mut no_input = std::io::BufReader::new(&mut no_input);
    let outcome = run_exit(&*client, &keys, pubkey, &options, &mut no_input)
        .await
        .expect("the validator is past this node's shard committee period");
    assert_eq!(outcome, Outcome::Published { accepted: None });

    let published = network.operations.lock().unwrap().clone();
    let [BeaconOperation::VoluntaryExit(exit)] = published.as_slice() else {
        panic!("expected one published exit, got {published:?}");
    };
    assert_eq!(exit.message.validator_index, 0);
    assert_eq!(exit.message.epoch, 2);
}

/// One slot of an attester's work, in the order `ethlambda validator` does it.
///
/// The node has an execution client, since it refuses attestation data
/// without one. None of these calls reach it.
#[tokio::test]
async fn the_validator_client_can_attest_through_this_node() {
    let (client, state, network) = serve_with_engine(idle_engine()).await;
    let slot = state.slot();
    let epoch = compute_epoch_at_slot(slot);

    client.genesis().await.expect("genesis");
    client
        .spec()
        .await
        .expect("the client reads this node's spec");
    assert!(
        !client.is_optimistic_or_syncing().await.unwrap(),
        "a synced node with no optimistic block must be signable against"
    );

    let pubkeys: Vec<BlsPubkey> = (0..COUNT as u64)
        .map(|index| state.validator(index).unwrap().pubkey)
        .collect();
    let entries = client.validator_indices(&pubkeys).await.unwrap();
    assert_eq!(entries.len(), COUNT);
    let indices: Vec<u64> = entries.iter().map(|entry| entry.index).collect();

    let proposers = client.proposer_duties(epoch).await.unwrap();
    assert_eq!(proposers.duties.len(), preset::slots_per_epoch() as usize);

    let attesters = client.attester_duties(epoch, &indices).await.unwrap();
    assert_eq!(
        attesters.duties.len(),
        COUNT,
        "everyone attests once per epoch"
    );

    let subscriptions: Vec<CommitteeSubscriptionDto> = attesters
        .duties
        .iter()
        .map(|duty| CommitteeSubscriptionDto {
            validator_index: duty.validator_index,
            committee_index: duty.committee_index,
            committees_at_slot: duty.committees_at_slot,
            slot: duty.slot,
            is_aggregator: false,
        })
        .collect();
    client.subscribe_committees(&subscriptions).await.unwrap();
    let preparation = ProposerPreparationDto {
        validator_index: 0,
        fee_recipient: format!("0x{}", "de".repeat(20)),
    };
    client
        .prepare_beacon_proposer(&[preparation])
        .await
        .unwrap();

    // The attestation data is checked by the client itself before it signs.
    let data = client.attestation_data(slot, ForkName::Fulu).await.unwrap();
    let domain = scheduled_domain(&state, DOMAIN_BEACON_ATTESTER, data.target.epoch);
    let signing_root = compute_signing_root(data.hash_tree_root(), domain);
    let attestations: Vec<SingleAttestation> = attesters
        .duties
        .iter()
        .filter(|duty| duty.slot == slot)
        .map(|duty| SingleAttestation {
            committee_index: duty.committee_index,
            attester_index: duty.validator_index,
            data,
            signature: sign_for(duty.validator_index as usize, signing_root),
        })
        .collect();
    assert!(!attestations.is_empty(), "someone attests at the head slot");

    let accepted = client
        .submit_attestations(&attestations, "fulu")
        .await
        .unwrap();
    assert_eq!(accepted, attestations.len());
    assert_eq!(network.published.lock().unwrap().len(), attestations.len());

    // Aggregation, as an aggregator of the head slot's first committee: the
    // aggregate of what was just submitted, then the signed aggregate back.
    let duty = attesters
        .duties
        .iter()
        .find(|duty| duty.slot == slot)
        .expect("someone attests at the head slot");
    let aggregate = client
        .aggregate_attestation(slot, data.hash_tree_root(), duty.committee_index)
        .await
        .unwrap();
    assert_eq!(aggregate.fork, ForkName::Fulu);
    let voters = attestations
        .iter()
        .filter(|attestation| attestation.committee_index == duty.committee_index)
        .count();
    let AggregateKind::Electra(attestation) = aggregate.attestation else {
        panic!("a fulu slot's aggregate is electra's container");
    };
    let bits = (0..duty.committee_length as usize)
        .filter(|&i| attestation.aggregation_bits.get(i).unwrap())
        .count();
    assert_eq!(bits, voters);

    let signed = signed_aggregate(&state, duty.validator_index, attestation);
    client
        .publish_aggregates(ForkName::Fulu, &SignedAggregates::Electra(vec![signed]))
        .await
        .unwrap();
    assert_eq!(network.aggregates.lock().unwrap().len(), 1);
}

/// A signed aggregate from `aggregator`, as phase0's `validator.md`
/// ("Construct aggregate") builds it. Every member of these small committees
/// is an aggregator, so any member's selection proof selects it.
fn signed_aggregate(
    state: &BeaconState,
    aggregator: u64,
    aggregate: ethlambda_types::beacon::containers::electra::Attestation,
) -> ethlambda_types::beacon::containers::electra::SignedAggregateAndProof {
    use ethlambda_types::beacon::constants::{DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_SELECTION_PROOF};
    use ethlambda_types::beacon::containers::electra::{
        AggregateAndProof, SignedAggregateAndProof,
    };
    let slot = aggregate.data.slot;
    let epoch = compute_epoch_at_slot(slot);
    let selection_domain = scheduled_domain(state, DOMAIN_SELECTION_PROOF, epoch);
    let selection_proof = sign_for(
        aggregator as usize,
        compute_signing_root(slot.hash_tree_root(), selection_domain),
    );
    let message = AggregateAndProof {
        aggregator_index: aggregator,
        aggregate,
        selection_proof,
    };
    let domain = scheduled_domain(state, DOMAIN_AGGREGATE_AND_PROOF, epoch);
    let signature = sign_for(
        aggregator as usize,
        compute_signing_root(message.hash_tree_root(), domain),
    );
    SignedAggregateAndProof { message, signature }
}

/// The domain a validator client signs `domain_type` under at `epoch`: its
/// fork schedule's, which is the node's (`beacon_store_at` serves mainnet's),
/// rather than the test state's placeholder `fork`.
fn scheduled_domain(
    state: &BeaconState,
    domain_type: ethlambda_types::beacon::primitives::DomainType,
    epoch: ethlambda_types::beacon::primitives::Epoch,
) -> ethlambda_types::beacon::primitives::Domain {
    let config = ethlambda_types::beacon::config::Config::mainnet();
    get_domain_from_schedule(&config, state, domain_type, epoch)
}

/// On a head its execution client has not validated, the node refuses to hand
/// out a vote, and the client reads that refusal the way it reads a node still
/// syncing: as one to fail over from, and not as a malformed answer. Both ways
/// of noticing agree, the per-request 503 and `/node/syncing`.
#[tokio::test]
async fn an_optimistic_head_is_one_the_client_will_not_attest_through() {
    let (client, state, _, mut store) = serve_with_store(idle_engine()).await;
    let (_slot, head_root) = store.beacon_head().expect("the anchor is the head");
    store.insert_beacon_optimistic_root(head_root, state.slot());

    let err = client
        .attestation_data(state.slot(), ForkName::Fulu)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::BeaconNodeSyncing), "got {err:?}");
    assert!(err.is_retryable());
    assert!(client.is_optimistic_or_syncing().await.unwrap());

    store.remove_beacon_optimistic_root(head_root);
    client
        .attestation_data(state.slot(), ForkName::Fulu)
        .await
        .expect("a validated head is attested to again");
    assert!(!client.is_optimistic_or_syncing().await.unwrap());
}

/// The proposal check reads this node's `/eth/v1/beacon/headers/{slot}`: the
/// root of the block it holds at a slot, and nothing at a slot without one.
#[tokio::test]
async fn the_client_reads_the_canonical_block_at_a_slot_off_this_node() {
    let (client, _, _, store) = serve_with_store(None).await;
    let (slot, root) = store.beacon_head().expect("the anchor is the head");

    let answer = client.canonical_block_root(slot).await.unwrap();
    assert_eq!(answer, Some(root));
    let answer = client.canonical_block_root(slot + 1).await.unwrap();
    assert_eq!(answer, None, "no block after the anchor");
}

/// Without an execution client to build a payload with, block production
/// answers 503, which the client reads as a node it can fail over from rather
/// than a malformed answer.
#[tokio::test]
async fn block_production_without_an_execution_client_is_retryable() {
    let (client, state, _) = serve().await;
    let request = BlockRequest {
        slot: state.slot() + 1,
        fork: ForkName::Fulu,
        proposer_index: 0,
        randao_reveal: Default::default(),
        graffiti: Default::default(),
        builder_boost_factor: None,
        builder_min_bid: 0,
        builders: Vec::new(),
    };
    let err = client.produce_block(&request).await.unwrap_err();
    assert!(matches!(err, Error::BeaconNodeSyncing), "got {err:?}");
    assert!(err.is_retryable());
}

/// On a head its execution client has not validated the node refuses to build
/// a block, though that client answers a build request, and builds one again
/// once the head is validated.
#[tokio::test]
async fn no_fulu_block_is_produced_on_an_optimistic_head() {
    let mut node_store = None;
    let p = produce_with_pool(0, |store, _state| node_store = Some(store.clone())).await;
    let mut store = node_store.expect("the node's store");
    let (head_slot, head_root) = store.beacon_head().expect("a head");

    store.insert_beacon_optimistic_root(head_root, head_slot);
    let err = p.client.produce_block(&p.request).await.unwrap_err();
    assert!(matches!(err, Error::BeaconNodeSyncing), "got {err:?}");

    store.remove_beacon_optimistic_root(head_root);
    p.client
        .produce_block(&p.request)
        .await
        .expect("a block on a validated head");
}

/// A blob whose every field element is below the BLS modulus: the first byte
/// of each 32-byte element is zero, the rest are `seed`-derived.
fn valid_blob(seed: u8) -> Vec<u8> {
    let mut bytes = vec![0u8; preset::BYTES_PER_BLOB];
    for (i, element) in bytes.chunks_mut(32).enumerate() {
        element[1] = seed;
        element[2] = i as u8;
        element[3] = (i >> 8) as u8;
    }
    bytes
}

/// A stand-in execution client: `forkchoiceUpdated` with attributes answers a
/// payload id, and `getPayload` a payload that extends the requested head with
/// exactly the requested attributes, which is all a real one's payload has to
/// agree with for the block to verify. Answers both generations: V3/V5 for
/// fulu and V4/V6 (`PayloadAttributesV4`, `ExecutionPayloadV4`) for gloas.
///
/// The fulu bundle carries `blob_count` valid blobs with their commitments and
/// cell proofs (flattened blob by blob, as `BlobsBundleV2` does).
pub(super) async fn fake_execution_client(blob_count: usize) -> ethlambda_engine::EngineClient {
    let delay = std::time::Duration::ZERO;
    fake_execution_client_with(blob_count, None, "0x2a", false, delay).await
}

/// [`fake_execution_client`] with no blobs, whose fulu payload pays
/// `block_value` (hex wei) and carries `should_override_builder`.
pub(super) async fn fake_execution_client_paying(
    block_value: &'static str,
    should_override_builder: bool,
) -> ethlambda_engine::EngineClient {
    let delay = std::time::Duration::ZERO;
    fake_execution_client_with(0, None, block_value, should_override_builder, delay).await
}

/// [`fake_execution_client`] with no blobs, holding every `forkchoiceUpdated`
/// answer back for `delay`: an execution client slow to start a build.
pub(super) async fn fake_execution_client_slow_to_build(
    delay: std::time::Duration,
) -> ethlambda_engine::EngineClient {
    fake_execution_client_with(0, None, "0x2a", false, delay).await
}

/// [`fake_execution_client`] whose gloas payloads carry `blob`, with its real
/// commitment and cell proofs, in the blobs bundle.
async fn fake_execution_client_with_blob(blob: Option<Vec<u8>>) -> ethlambda_engine::EngineClient {
    let delay = std::time::Duration::ZERO;
    fake_execution_client_with(0, blob, "0x2a", false, delay).await
}

async fn fake_execution_client_with(
    blob_count: usize,
    blob: Option<Vec<u8>>,
    block_value: &'static str,
    should_override_builder: bool,
    forkchoice_delay: std::time::Duration,
) -> ethlambda_engine::EngineClient {
    fake_execution_client_returning(
        blob_count,
        blob,
        block_value,
        should_override_builder,
        forkchoice_delay,
        Vec::new(),
    )
    .await
}

/// [`fake_execution_client_with`], whose `engine_getPayloadV6` answers with
/// `execution_requests` (each an EIP-7685 element, hex) as the payload's
/// request list.
async fn fake_execution_client_returning(
    blob_count: usize,
    blob: Option<Vec<u8>>,
    block_value: &'static str,
    should_override_builder: bool,
    forkchoice_delay: std::time::Duration,
    execution_requests: Vec<String>,
) -> ethlambda_engine::EngineClient {
    use axum::{Json, routing::post};
    use ethlambda_state_transition::beacon::kzg;
    use std::sync::Mutex;

    let hex_of = |bytes: &[u8]| format!("0x{}", hex::encode(bytes));
    let blobs: Vec<Vec<u8>> = (0..blob_count)
        .map(|seed| valid_blob(seed as u8 + 1))
        .collect();
    let commitments: Vec<String> = blobs
        .iter()
        .map(|blob| hex_of(kzg::blob_to_kzg_commitment(blob).unwrap().as_ref()))
        .collect();
    let proofs: Vec<String> = blobs
        .iter()
        .flat_map(|blob| {
            let (_, proofs) = kzg::compute_cells_and_kzg_proofs(blob).unwrap();
            proofs
                .iter()
                .map(|proof| hex_of(proof.as_ref()))
                .collect::<Vec<_>>()
        })
        .collect();
    let blobs: Vec<String> = blobs.iter().map(|blob| hex_of(blob)).collect();
    let blob_gas_used = format!("0x{:x}", blob_count * 131072);
    let bundle = match &blob {
        None => serde_json::json!({ "commitments": [], "proofs": [], "blobs": [] }),
        Some(blob) => {
            let commitment = kzg::blob_to_kzg_commitment(blob).unwrap();
            let (_, proofs) = kzg::compute_cells_and_kzg_proofs(blob).unwrap();
            serde_json::json!({
                "commitments": [encode_hex(&commitment.0)],
                "proofs": proofs.iter().map(|proof| encode_hex(&proof.0)).collect::<Vec<_>>(),
                "blobs": [encode_hex(blob)],
            })
        }
    };
    let requested: Arc<Mutex<Option<serde_json::Value>>> = Arc::default();
    let handler = move |Json(request): Json<serde_json::Value>| {
        let requested = requested.clone();
        let (commitments, proofs, blobs) = (commitments.clone(), proofs.clone(), blobs.clone());
        let blob_gas_used = blob_gas_used.clone();
        let bundle = bundle.clone();
        let execution_requests = execution_requests.clone();
        async move {
            let payload = |attributes: &serde_json::Value, gas_limit: serde_json::Value| {
                serde_json::json!({
                    "parentHash": attributes["parentHash"],
                    "feeRecipient": attributes["suggestedFeeRecipient"],
                    "stateRoot": format!("0x{}", "00".repeat(32)),
                    "receiptsRoot": format!("0x{}", "00".repeat(32)),
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "prevRandao": attributes["prevRandao"],
                    "blockNumber": "0x1",
                    "gasLimit": gas_limit,
                    "gasUsed": "0x0",
                    "timestamp": attributes["timestamp"],
                    "extraData": "0x",
                    "baseFeePerGas": "0x7",
                    "blockHash": format!("0x{}", "ee".repeat(32)),
                    "transactions": [],
                    "withdrawals": attributes["withdrawals"],
                    "blobGasUsed": "0x0",
                    "excessBlobGas": "0x0",
                })
            };
            let method = request["method"].as_str();
            if let Some("engine_forkchoiceUpdatedV3" | "engine_forkchoiceUpdatedV4") = method {
                tokio::time::sleep(forkchoice_delay).await;
            }
            let result = match method {
                Some("engine_forkchoiceUpdatedV3" | "engine_forkchoiceUpdatedV4") => {
                    let mut attributes = request["params"][1].clone();
                    attributes["parentHash"] = request["params"][0]["headBlockHash"].clone();
                    *requested.lock().unwrap() = Some(attributes);
                    serde_json::json!({
                        "payloadStatus": { "status": "VALID", "latestValidHash": null },
                        "payloadId": "0x0000000000000001",
                    })
                }
                Some("engine_getPayloadV5") => {
                    let attributes = requested.lock().unwrap().clone().unwrap();
                    let mut v5_payload = payload(&attributes, "0x1c9c380".into());
                    v5_payload["blobGasUsed"] = blob_gas_used.clone().into();
                    serde_json::json!({
                        "executionPayload": v5_payload,
                        "blockValue": block_value,
                        "blobsBundle": { "commitments": commitments, "proofs": proofs, "blobs": blobs },
                        "shouldOverrideBuilder": should_override_builder,
                        "executionRequests": [],
                    })
                }
                Some("engine_getPayloadV6") => {
                    let attributes = requested.lock().unwrap().clone().unwrap();
                    let mut execution_payload =
                        payload(&attributes, attributes["targetGasLimit"].clone());
                    execution_payload["blockAccessList"] = "0xc0".into();
                    execution_payload["slotNumber"] = attributes["slotNumber"].clone();
                    execution_payload["blockHash"] = engine_payload_block_hash(
                        &execution_payload,
                        &attributes["parentBeaconBlockRoot"],
                        &execution_requests,
                    )
                    .into();
                    serde_json::json!({
                        "executionPayload": execution_payload,
                        "blockValue": "0x2a",
                        "blobsBundle": bundle,
                        "shouldOverrideBuilder": false,
                        "executionRequests": execution_requests,
                    })
                }
                Some("engine_getClientVersionV1") => serde_json::json!([{
                    "code": "RH",
                    "name": "reth",
                    "version": "v1.0.0",
                    "commit": "0x1a2b5c6d",
                }]),
                _ => serde_json::Value::Null,
            };
            Json(serde_json::json!({ "jsonrpc": "2.0", "id": request["id"], "result": result }))
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = axum::Router::new().route("/", post(handler));
    tokio::spawn(async move { axum::serve(listener, router).await });
    ethlambda_engine::EngineClient::new(
        format!("http://{address}"),
        ethlambda_engine::JwtSecret::new([0x0f; 32]),
    )
    .unwrap()
}

/// The `blockHash` an execution client gives `payload`, an
/// `ExecutionPayloadV4` as engine API JSON: the hash of the header it
/// describes under `parent_beacon_block_root`, with the `executionRequests`
/// it returns alongside (EIP-7685 encoded, as `engine_getPayloadV6` hands
/// them over). The envelope endpoint recomputes it, so a gloas or heze payload
/// this stand-in builds must carry the real one to be published.
fn engine_payload_block_hash(
    payload: &serde_json::Value,
    parent_beacon_block_root: &serde_json::Value,
    execution_requests: &[String],
) -> String {
    use ethlambda_state_transition::beacon::execution_block_hash::compute_execution_block_hash;
    use ethlambda_types::beacon::containers::{bellatrix, capella, gloas};
    use ethlambda_types::beacon::primitives::{H160, Uint256};
    use ethlambda_types::primitives::H256;

    let bytes = |value: &serde_json::Value| {
        hex::decode(value.as_str().unwrap().trim_start_matches("0x")).unwrap()
    };
    let hash = |value: &serde_json::Value| H256(bytes(value).try_into().unwrap());
    let quantity = |value: &serde_json::Value| {
        u64::from_str_radix(value.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    };
    let address = |value: &serde_json::Value| H160(bytes(value).try_into().unwrap());
    let transactions: Vec<gloas::Transaction> = payload["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|transaction| gloas::Transaction::from(bytes(transaction)))
        .collect();
    let withdrawals: Vec<capella::Withdrawal> = payload["withdrawals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|withdrawal| capella::Withdrawal {
            index: quantity(&withdrawal["index"]),
            validator_index: quantity(&withdrawal["validatorIndex"]),
            address: address(&withdrawal["address"]),
            amount: quantity(&withdrawal["amount"]),
        })
        .collect();
    let execution_payload = gloas::ExecutionPayload {
        parent_hash: hash(&payload["parentHash"]),
        fee_recipient: address(&payload["feeRecipient"]),
        state_root: hash(&payload["stateRoot"]),
        receipts_root: hash(&payload["receiptsRoot"]),
        logs_bloom: bellatrix::LogsBloom::try_from(bytes(&payload["logsBloom"])).unwrap(),
        prev_randao: hash(&payload["prevRandao"]),
        block_number: quantity(&payload["blockNumber"]),
        gas_limit: quantity(&payload["gasLimit"]),
        gas_used: quantity(&payload["gasUsed"]),
        timestamp: quantity(&payload["timestamp"]),
        extra_data: bellatrix::ExtraData::try_from(bytes(&payload["extraData"])).unwrap(),
        base_fee_per_gas: Uint256::from_u128(quantity(&payload["baseFeePerGas"]).into()),
        block_hash: H256::ZERO,
        transactions: transactions.try_into().unwrap(),
        withdrawals: withdrawals.try_into().unwrap(),
        blob_gas_used: quantity(&payload["blobGasUsed"]),
        excess_blob_gas: quantity(&payload["excessBlobGas"]),
        block_access_list: bytes(&payload["blockAccessList"]).into(),
        slot_number: quantity(&payload["slotNumber"]),
    };
    let execution_requests: Vec<Vec<u8>> = execution_requests
        .iter()
        .map(|request| hex::decode(request.trim_start_matches("0x")).unwrap())
        .collect();
    let block_hash = compute_execution_block_hash(
        &execution_payload,
        hash(parent_beacon_block_root),
        &execution_requests,
    );
    format!("0x{}", hex::encode(block_hash.0))
}

/// A proposer's slot through this node up to the produced block: the block
/// from this node's execution client (with `blob_count` blobs), and what a
/// validator client needs to sign it.
async fn produce_for_proposer(blob_count: usize) -> Proposal {
    produce_with_pool(blob_count, |_store, _state| {}).await
}

/// [`produce_for_proposer`], after `fill_pool` has put operations into the
/// node's pool.
async fn produce_with_pool(
    blob_count: usize,
    fill_pool: impl FnOnce(&ethlambda_storage::Store, &BeaconState),
) -> Proposal {
    use ethlambda_state_transition::beacon::{
        block_production::advance_to_slot, helpers::accessors::get_beacon_proposer_index,
    };
    use ethlambda_types::beacon::constants::{DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO};

    let (client, state, network, address, mut store) =
        serve_at(Some(fake_execution_client(blob_count).await)).await;
    // The publish endpoints refuse a parent at the finalized slot other than
    // the finalized block, so finalize the root the block names, as a real
    // anchor's checkpoint does. Here only: the vote paths walk the block
    // index, which holds the placeholder anchor.
    let (anchor_root, _) = crate::beacon::validator::head(&store).unwrap();
    let parent_root = real_head_root(&state);
    crate::test_utils::finalize_at(&mut store, anchor_root, parent_root, state.slot());
    hold_parent_block(&mut store, parent_root, state.slot());
    fill_pool(&store, &state);
    let slot = state.slot() + 1;
    let advanced = advance_to_slot(
        &state,
        slot,
        &ethlambda_types::beacon::config::Config::mainnet(),
    )
    .unwrap();
    let proposer = get_beacon_proposer_index(&advanced).unwrap();
    let epoch = compute_epoch_at_slot(slot);
    let randao_domain = get_domain(&advanced, DOMAIN_RANDAO, Some(epoch));
    let randao_reveal = sign_for(
        proposer as usize,
        compute_signing_root(epoch.hash_tree_root(), randao_domain),
    );

    let mut graffiti = [0u8; 32];
    graffiti[..5].copy_from_slice(b"hello");
    let request = BlockRequest {
        slot,
        fork: ForkName::Fulu,
        proposer_index: proposer,
        randao_reveal,
        graffiti: Some(ethlambda_types::primitives::H256(graffiti)),
        builder_boost_factor: None,
        builder_min_bid: 0,
        builders: Vec::new(),
    };
    let produced = client.produce_block(&request).await.unwrap();
    assert_eq!(produced.slot(), slot);
    assert_eq!(produced.proposer_index(), proposer);
    // The proposer's text, then both clients' codes and commits: the
    // execution client's from `engine_getClientVersionV1`, this node's own.
    let mut expected = [0u8; 32];
    expected[..18].copy_from_slice(b"hello RH1a2bLA3c4d");
    assert_eq!(fulu_block(&produced).body.graffiti.0, expected);

    let block_domain = get_domain(&advanced, DOMAIN_BEACON_PROPOSER, Some(epoch));
    let signature = sign_for(
        proposer as usize,
        compute_signing_root(produced.block_root(), block_domain),
    );
    Proposal {
        client,
        network,
        produced,
        signature,
        address,
        slot,
        randao_reveal,
        request,
        store,
    }
}

/// The fulu block inside `produced`; these tests all propose at a fulu slot.
fn fulu_block(
    produced: &ethlambda_validator::beacon_node::block_contents::ProducedBlock,
) -> &ethlambda_types::beacon::containers::electra::BeaconBlock {
    use ethlambda_validator::beacon_node::block_contents::Contents;
    match &produced.contents {
        Contents::WithCellProofs { block, .. } | Contents::WithBlobProofs { block, .. } => block,
        Contents::Gloas { .. } => unreachable!("a fulu proposal"),
        // These tests ask with no `builder_boost_factor`, so no blinded answer.
        Contents::Blinded { .. } => unreachable!("builder proposals are off"),
    }
}

/// What [`produce_for_proposer`] leaves a test to publish or probe with.
struct Proposal {
    client: HttpBeaconNode,
    network: Arc<RecordingNetwork>,
    produced: ethlambda_validator::beacon_node::block_contents::ProducedBlock,
    signature: BlsSignature,
    address: std::net::SocketAddr,
    slot: u64,
    randao_reveal: BlsSignature,
    /// What the block was asked for with, to ask for it again.
    request: BlockRequest,
    /// The served store, for a second node over the same head.
    store: Store,
}

/// A proposer's slot through this node: the block produced from this node's
/// execution client, signed, and published back.
#[tokio::test]
async fn the_validator_client_can_propose_through_this_node() {
    let p = produce_for_proposer(0).await;
    let body = p.produced.into_signed_ssz(p.signature);
    p.client.publish_block(ForkName::Fulu, &body).await.unwrap();
    assert_eq!(p.network.blocks.lock().unwrap().len(), 1);
    assert!(p.network.sidecars.lock().unwrap().is_empty());
}

/// The `Content-Type` of every block production answer [`blobber`] relayed.
type Relayed = Arc<std::sync::Mutex<Vec<String>>>;

/// A stand-in for ethereum-package's blobber (marioevz/blobber v1.1.0's
/// [`validator_proxy/proxy.go`](https://github.com/marioevz/blobber/blob/v1.1.0/validator_proxy/proxy.go),
/// a file of that repository, not this one) in front of the node at `node`: a
/// client for it, and what it relayed.
///
/// Like blobber, it rewrites `Accept` to `application/json` on
/// `produceBlockV3` and hands the node's headers and body back unchanged, but
/// not its status: blobber's `proxyHandler` never writes the upstream status,
/// so every answer it relays there is a 200, a failure included. Every other
/// request passes through as it came, status and all, as blobber's plain
/// reverse proxy passes it.
async fn blobber(node: std::net::SocketAddr) -> (HttpBeaconNode, Relayed) {
    use axum::body::{Body, Bytes};
    use axum::extract::State;
    use axum::http::{HeaderMap, HeaderValue, Method, Uri, header};
    use axum::response::Response;

    let relayed = Relayed::default();
    let state = (reqwest::Client::new(), relayed.clone());
    let forward = move |State((client, relayed)): State<(reqwest::Client, Relayed)>,
                        method: Method,
                        uri: Uri,
                        headers: HeaderMap,
                        body: Bytes| async move {
        let produces = uri.path().starts_with("/eth/v3/validator/blocks/");
        let path = uri.path_and_query().map_or("/", |path| path.as_str());
        // Host and length are the hop's own, set again for the next one.
        let mut forwarded = HeaderMap::new();
        for (name, value) in &headers {
            if name == header::HOST || name == header::CONTENT_LENGTH {
                continue;
            }
            let value = if produces && name == header::ACCEPT {
                HeaderValue::from_static("application/json")
            } else {
                value.clone()
            };
            forwarded.insert(name.clone(), value);
        }
        let answer = client
            .request(method, format!("http://{node}{path}"))
            .headers(forwarded)
            .body(body)
            .send()
            .await
            .unwrap();

        let status = if produces {
            axum::http::StatusCode::OK
        } else {
            answer.status()
        };
        let mut answer_headers = answer.headers().clone();
        answer_headers.remove(header::CONTENT_LENGTH);
        answer_headers.remove(header::TRANSFER_ENCODING);
        if produces {
            let content_type = answer_headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string();
            relayed.lock().unwrap().push(content_type);
        }
        let mut response = Response::new(Body::from(answer.bytes().await.unwrap()));
        *response.status_mut() = status;
        *response.headers_mut() = answer_headers;
        response
    };
    let app = axum::Router::new().fallback(forward).with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    let client = HttpBeaconNode::new(format!("http://{address}")).unwrap();
    (client, relayed)
}

/// Behind blobber, which asks this node for JSON whatever the client asked
/// for, a proposal still goes through. The block decoded from this node's own
/// JSON is the one its SSZ gives, so the root signed over is the block's, and
/// the node takes the signed block and its blobs.
#[tokio::test]
async fn the_validator_client_can_propose_through_blobber() {
    let p = produce_for_proposer(2).await;
    let (through_blobber, relayed) = blobber(p.address).await;

    let produced = through_blobber.produce_block(&p.request).await.unwrap();
    assert_eq!(*relayed.lock().unwrap(), [crate::JSON_CONTENT_TYPE]);
    assert_eq!(produced, p.produced, "JSON and SSZ give one block");

    let body = produced.into_signed_ssz(p.signature);
    through_blobber
        .publish_block(ForkName::Fulu, &body)
        .await
        .unwrap();
    assert_eq!(p.network.blocks.lock().unwrap().len(), 1);
    assert_eq!(
        p.network.sidecars.lock().unwrap().len(),
        preset::NUMBER_OF_COLUMNS
    );
}

/// [`block_production_without_an_execution_client_is_retryable`] behind
/// blobber: the node's 503 reaches the client as a 200 carrying the node's
/// error message, and the client still reads it as a node to fail over from,
/// not as a malformed block.
#[tokio::test]
async fn a_node_failing_block_production_behind_blobber_is_still_syncing() {
    let (_, state, _, address, _) = serve_at(None).await;
    let (through_blobber, relayed) = blobber(address).await;
    let request = BlockRequest {
        slot: state.slot() + 1,
        fork: ForkName::Fulu,
        proposer_index: 0,
        randao_reveal: Default::default(),
        graffiti: Default::default(),
        builder_boost_factor: None,
        builder_min_bid: 0,
        builders: Vec::new(),
    };
    let err = through_blobber.produce_block(&request).await.unwrap_err();
    assert_eq!(*relayed.lock().unwrap(), [crate::JSON_CONTENT_TYPE]);
    assert!(matches!(err, Error::BeaconNodeSyncing), "got {err:?}");
    assert!(err.is_retryable());
}

/// A validator client with no graffiti set sends none, and this node then
/// applies its own default: the two clients' codes and commits alone, with no
/// leading space.
#[tokio::test]
async fn a_block_request_without_graffiti_gets_the_version_suffix_alone() {
    let p = produce_for_proposer(0).await;
    let request = BlockRequest {
        graffiti: None,
        ..p.request.clone()
    };
    let produced = p.client.produce_block(&request).await.unwrap();
    let mut expected = [0u8; 32];
    expected[..12].copy_from_slice(b"RH1a2bLA3c4d");
    assert_eq!(fulu_block(&produced).body.graffiti.0, expected);
}

/// With `--disable-graffiti-client-versions` a block carries the validator
/// client's graffiti as sent, empty included.
#[tokio::test]
async fn an_operator_who_opted_out_gets_the_graffiti_as_sent() {
    let p = produce_for_proposer(0).await;
    let engine = Some(fake_execution_client(0).await);
    let sync_pool = SharedSyncCommitteePool::default();
    let opted_out = own_version(false);
    let (client, ..) =
        spawn_server_sharing(p.store.clone(), engine, sync_pool, None, opted_out).await;
    for graffiti in [p.request.graffiti, None] {
        let request = BlockRequest {
            graffiti,
            ..p.request.clone()
        };
        let produced = client.produce_block(&request).await.unwrap();
        let sent = graffiti.unwrap_or_default();
        assert_eq!(fulu_block(&produced).body.graffiti.0, sent.0);
    }
}

/// A voluntary exit in the node's pool rides in the block it produces. The
/// state sits at the wall clock's epoch, far past `SHARD_COMMITTEE_PERIOD`
/// since every validator is active from epoch 0, so the exit is valid.
#[tokio::test]
async fn a_pooled_exit_is_packed_into_the_produced_block() {
    use ethlambda_state_transition::beacon::helpers::misc::compute_domain;
    use ethlambda_types::beacon::{
        constants::DOMAIN_VOLUNTARY_EXIT, containers::shared, operation::BeaconOperation,
    };

    let mut expected = None;
    let p = produce_with_pool(0, |store, state| {
        let exit = shared::VoluntaryExit {
            epoch: compute_epoch_at_slot(state.slot()),
            validator_index: 5,
        };
        let domain = compute_domain(
            DOMAIN_VOLUNTARY_EXIT,
            store.config().capella_fork_version,
            state.genesis_validators_root(),
        );
        let signed = shared::SignedVoluntaryExit {
            message: exit,
            signature: sign_for(5, compute_signing_root(exit.hash_tree_root(), domain)),
        };
        store
            .operation_pool()
            .insert(BeaconOperation::VoluntaryExit(signed.clone()));
        expected = Some(signed);
    })
    .await;
    assert_eq!(
        fulu_block(&p.produced).body.voluntary_exits.to_vec(),
        vec![expected.unwrap()]
    );
}

#[tokio::test]
async fn the_validator_client_can_propose_a_blob_block_through_this_node() {
    use ethlambda_state_transition::beacon::fork_choice::verify_data_column_sidecar_inclusion_proof;

    let p = produce_for_proposer(2).await;
    assert_eq!(p.produced.blob_count(), 2);
    let body = p.produced.into_signed_ssz(p.signature);
    p.client.publish_block(ForkName::Fulu, &body).await.unwrap();
    assert_eq!(p.network.blocks.lock().unwrap().len(), 1);
    let sidecars = p.network.sidecars.lock().unwrap();
    assert_eq!(sidecars.len(), preset::NUMBER_OF_COLUMNS);
    // Built for a fulu block, so every one is fulu's shape.
    assert!(sidecars.iter().all(|sidecar| match sidecar {
        ethlambda_types::beacon::containers::DataColumnSidecar::Fulu(sidecar) => {
            verify_data_column_sidecar_inclusion_proof(sidecar)
        }
        ethlambda_types::beacon::containers::DataColumnSidecar::Gloas(_) => false,
    }));
}

/// Publishes `body` and asserts a 400 with nothing handed to the network.
async fn assert_publish_refused(p: &Proposal, body: &[u8]) {
    let result = p.client.publish_block(ForkName::Fulu, body).await;
    assert!(
        matches!(result, Err(Error::BeaconNodeStatus { status: 400, .. })),
        "{result:?}"
    );
    assert!(p.network.blocks.lock().unwrap().is_empty());
    assert!(p.network.sidecars.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_published_block_with_a_wrong_cell_proof_is_refused() {
    use crate::beacon::proposal::FuluSignedBlockContents;
    use libssz::{SszDecode as _, SszEncode as _};

    let p = produce_for_proposer(2).await;
    let body = p.produced.clone().into_signed_ssz(p.signature);
    let mut contents = FuluSignedBlockContents::from_ssz_bytes(&body).unwrap();
    contents.kzg_proofs.swap(0, 1);
    assert_publish_refused(&p, &contents.to_ssz()).await;
}

#[tokio::test]
async fn a_published_block_with_a_missing_cell_proof_is_refused() {
    use crate::beacon::proposal::FuluSignedBlockContents;
    use libssz::{SszDecode as _, SszEncode as _};

    let p = produce_for_proposer(2).await;
    let body = p.produced.clone().into_signed_ssz(p.signature);
    let mut contents = FuluSignedBlockContents::from_ssz_bytes(&body).unwrap();
    let mut proofs: Vec<_> = contents.kzg_proofs.iter().cloned().collect();
    proofs.pop();
    contents.kzg_proofs = proofs.try_into().unwrap();
    assert_publish_refused(&p, &contents.to_ssz()).await;
}

#[tokio::test]
async fn a_published_block_on_an_unknown_parent_is_refused() {
    use crate::beacon::proposal::FuluSignedBlockContents;
    use libssz::{SszDecode as _, SszEncode as _};

    let p = produce_for_proposer(0).await;
    let body = p.produced.clone().into_signed_ssz(p.signature);
    let mut contents = FuluSignedBlockContents::from_ssz_bytes(&body).unwrap();
    contents.signed_block.message.parent_root = ethlambda_types::primitives::H256([0xab; 32]);
    assert_publish_refused(&p, &contents.to_ssz()).await;
}

#[tokio::test]
async fn the_json_block_carries_its_blobs_and_cell_proofs_as_hex() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let p = produce_for_proposer(2).await;
    let randao = format!("0x{}", hex::encode(p.randao_reveal.0));
    let request = format!(
        "GET /eth/v3/validator/blocks/{}?randao_reveal={randao} HTTP/1.0\r\n\
         Accept: application/json\r\n\r\n",
        p.slot
    );
    let mut stream = tokio::net::TcpStream::connect(p.address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.0 200"), "{head}");
    let json: serde_json::Value = serde_json::from_str(body).unwrap();
    let data = &json["data"];
    let blobs = data["blobs"].as_array().unwrap();
    let proofs = data["kzg_proofs"].as_array().unwrap();
    assert_eq!(blobs.len(), 2);
    assert_eq!(proofs.len(), 2 * preset::CELLS_PER_EXT_BLOB);
    assert!(
        blobs
            .iter()
            .chain(proofs)
            .all(|value| value.as_str().is_some_and(|text| text.starts_with("0x")))
    );
}

// ---------------------------------------------------------------------------
// Sync committee
// ---------------------------------------------------------------------------

/// A fulu head state at the first slot of epoch 2, its header's root the one
/// the store's head is under, served on a clock pinned to that slot, or
/// `clock_ahead` slots after it, pooling sync committee messages in
/// `sync_pool`.
///
/// Unlike [`serve`] the head root is the root a block built on this state
/// names as its parent, which is the root `process_sync_aggregate` reads back
/// out of the state's `block_roots`: a committee signs over the head, so the two
/// must be the same root for the pooled aggregate to survive
/// `verified_sync_aggregate`. The schedule has fulu from epoch 0 so the state's
/// own `fork` and the client's schedule give one domain.
async fn serve_fulu_pinned(
    engine: Option<ethlambda_engine::EngineClient>,
    sync_pool: SharedSyncCommitteePool,
    clock_ahead: u64,
) -> (
    Arc<HttpBeaconNode>,
    BeaconState,
    Arc<RecordingNetwork>,
    Arc<SigningContext>,
) {
    serve_fulu_pinned_under(fulu_schedule(), engine, sync_pool, clock_ahead).await
}

/// [`serve_fulu_pinned`] under `config`, which must keep [`fulu_schedule`]'s
/// forks, for a test of a network that sets some other key its own way.
async fn serve_fulu_pinned_under(
    config: ethlambda_types::beacon::config::Config,
    engine: Option<ethlambda_engine::EngineClient>,
    sync_pool: SharedSyncCommitteePool,
    clock_ahead: u64,
) -> (
    Arc<HttpBeaconNode>,
    BeaconState,
    Arc<RecordingNetwork>,
    Arc<SigningContext>,
) {
    use ethlambda_types::beacon::containers::shared::Fork;

    let mut state = with_signing_validators_at(ForkName::Fulu, COUNT);
    let slot = compute_start_slot_at_epoch(2);
    {
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.slot = slot;
        fulu.latest_block_header.slot = slot;
        fulu.fork = Fork {
            previous_version: config.fork_version(ForkName::Electra),
            current_version: config.fork_version(ForkName::Fulu),
            epoch: config.fulu_fork_epoch,
        };
    }
    let lookahead = initialize_proposer_lookahead(&state).unwrap();
    let sync_committee =
        ethlambda_state_transition::beacon::helpers::altair::get_next_sync_committee(&state)
            .unwrap();
    let BeaconState::Fulu(fulu) = &mut state else {
        unreachable!("built as fulu")
    };
    fulu.proposer_lookahead = lookahead.try_into().unwrap();
    fulu.current_sync_committee = sync_committee.clone();
    fulu.next_sync_committee = sync_committee;

    // The root slot processing gives the header: its state root filled in.
    let mut header = state.latest_block_header().clone();
    if header.state_root == Default::default() {
        header.state_root = state.hash_tree_root();
    }
    let head_root = header.hash_tree_root();
    let block = crate::test_utils::phase0_beacon_block(slot, Default::default());
    let store = crate::test_utils::beacon_store_with_head_block(
        state.clone(),
        config,
        block,
        head_root,
        slot + clock_ahead,
    );
    let (client, network, _, _) =
        spawn_server_sharing(store, engine, sync_pool, None, own_version(true)).await;
    let genesis = client.genesis().await.expect("genesis");
    let spec = client
        .spec()
        .await
        .expect("the client reads this node's spec");
    let context = Arc::new(SigningContext::new(spec, genesis.genesis_validators_root));
    (Arc::new(client), state, network, context)
}

fn fulu_schedule() -> ethlambda_types::beacon::config::Config {
    ethlambda_types::beacon::config::Config::mainnet().with_fork_epoch(ForkName::Fulu, 0)
}

/// One slot of sync committee work for every validator of the test registry,
/// through the client's own service against the node: duties, subscriptions,
/// messages, then the contributions of whoever the slot selected. Checks what
/// the node published and returns the root the committee signed over.
async fn sync_committee_slot(
    client: &Arc<HttpBeaconNode>,
    state: &BeaconState,
    network: &RecordingNetwork,
    context: Arc<SigningContext>,
    slot: u64,
) -> ethlambda_types::primitives::H256 {
    use ethlambda_types::beacon::constants::{DOMAIN_SYNC_COMMITTEE, SYNC_COMMITTEE_SUBNET_COUNT};
    use std::collections::{BTreeMap, BTreeSet};

    let epoch = compute_epoch_at_slot(slot);
    let indices: Vec<u64> = (0..COUNT as u64).collect();
    let duties = client.sync_duties(epoch, &indices).await.unwrap();
    assert!(!duties.is_empty(), "the registry holds the committee");
    let seats: BTreeSet<u64> = duties
        .iter()
        .flat_map(|duty| duty.validator_sync_committee_indices.iter().copied())
        .collect();
    assert_eq!(
        seats,
        (0..preset::sync_committee_size() as u64).collect(),
        "every seat belongs to a member of the registry"
    );
    let all_subnets: BTreeSet<u64> = (0..SYNC_COMMITTEE_SUBNET_COUNT as u64).collect();

    let period = preset::epochs_per_sync_committee_period();
    let until_epoch = (epoch / period + 1) * period;
    let subscriptions: Vec<SyncCommitteeSubscriptionDto> = duties
        .iter()
        .map(|duty| SyncCommitteeSubscriptionDto {
            validator_index: duty.validator_index,
            sync_committee_indices: duty.validator_sync_committee_indices.clone(),
            until_epoch,
        })
        .collect();
    client
        .subscribe_sync_committees(&subscriptions)
        .await
        .unwrap();
    let joined: BTreeSet<u64> = network
        .sync_subscriptions
        .lock()
        .unwrap()
        .iter()
        .map(|(subnet, _)| *subnet)
        .collect();
    assert_eq!(
        joined, all_subnets,
        "the node joined every subnet asked for"
    );

    let keys = keys_for(state, &indices);
    let service = SyncCommitteeService::new(client.clone(), context);
    let root = service
        .publish_messages(slot, &duties, &keys)
        .await
        .unwrap()
        .expect("a synced node's head is signable");

    // One message per validator, gossiped on exactly the subnets of its seats,
    // and signed under the state's own domain over the head.
    let domain = get_domain(state, DOMAIN_SYNC_COMMITTEE, Some(epoch));
    let signing_root = compute_signing_root(root, domain);
    let published = network.sync_messages.lock().unwrap().clone();
    assert_eq!(published.len(), duties.len());
    let expected: BTreeMap<u64, BTreeSet<u64>> = duties
        .iter()
        .map(|duty| (duty.validator_index, subnets_of(duty)))
        .collect();
    let mut gossiped = BTreeSet::new();
    for (subnets, message) in &published {
        assert_eq!(message.slot, slot);
        assert_eq!(message.beacon_block_root, root);
        let subnets: BTreeSet<u64> = subnets.iter().copied().collect();
        assert_eq!(subnets, expected[&message.validator_index]);
        gossiped.extend(subnets);
        let pubkey = state.validator(message.validator_index).unwrap().pubkey;
        assert!(bls::verify(&pubkey, signing_root, &message.signature));
    }
    assert_eq!(gossiped, all_subnets, "every subnet carried a message");

    // The selected aggregators' contributions: each covers its whole
    // subcommittee, since every member signed, and verifies against it.
    let count = service.aggregate(slot, root, &duties, &keys).await.unwrap();
    assert!(
        count > 0,
        "someone is selected among 64 validators on 4 subnets"
    );
    let contributions = network.sync_contributions.lock().unwrap().clone();
    assert_eq!(contributions.len(), count);
    let (committee, _) = state.sync_committees().unwrap();
    let per_subnet = preset::sync_committee_size() / SYNC_COMMITTEE_SUBNET_COUNT;
    for signed in &contributions {
        let contribution = &signed.message.contribution;
        assert_eq!(contribution.slot, slot);
        assert_eq!(contribution.beacon_block_root, root);
        let first = contribution.subcommittee_index as usize * per_subnet;
        let participants: Vec<BlsPubkey> = (0..per_subnet)
            .filter(|&bit| contribution.aggregation_bits.get(bit).unwrap_or(false))
            .map(|bit| committee.pubkeys[first + bit])
            .collect();
        assert_eq!(participants.len(), per_subnet, "every seat was pooled");
        assert!(bls::eth_fast_aggregate_verify(
            &participants,
            signing_root,
            &contribution.signature
        ));
    }
    root
}

/// Every position set and the signature verifying, as `process_sync_aggregate`
/// holds a block's aggregate to it: run on the state the block builds on.
fn assert_full_sync_aggregate(
    advanced: &BeaconState,
    aggregate: &ethlambda_types::beacon::containers::altair::SyncAggregate,
) {
    let set = (0..preset::sync_committee_size())
        .filter(|&position| aggregate.sync_committee_bits.get(position).unwrap_or(false))
        .count();
    assert_eq!(
        set,
        preset::sync_committee_size(),
        "every member signed the parent"
    );
    let mut state = advanced.clone();
    ethlambda_state_transition::beacon::stf::signatures::SignatureBatch::deferred(|signatures| {
        ethlambda_state_transition::beacon::stf::altair::process_sync_aggregate(
            &mut state,
            aggregate,
            &ethlambda_state_transition::beacon::helpers::accessors::ActiveBalanceCache::default(),
            &ethlambda_state_transition::beacon::helpers::accessors::PubkeyIndexCache::default(),
            signatures,
        )
    })
    .expect("the packed aggregate is well formed and verifies as the state transition checks it");
}

/// A sync committee member's slot through this node: the duties and
/// subscriptions, the messages gossiped and pooled, the contributions of the
/// selected aggregators, and then the next slot's block carrying what the
/// committee signed.
#[tokio::test]
async fn the_validator_client_can_serve_on_the_sync_committee() {
    use ethlambda_state_transition::beacon::{
        block_production::advance_to_slot, helpers::accessors::get_beacon_proposer_index,
    };
    use ethlambda_types::beacon::{
        constants::{DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO},
        containers::SignedBeaconBlock,
    };

    let engine = fake_execution_client(0).await;
    let sync_pool = SharedSyncCommitteePool::default();
    let (client, state, network, context) =
        serve_fulu_pinned(Some(engine.clone()), sync_pool.clone(), 0).await;
    let slot = state.slot();
    let root = sync_committee_slot(&client, &state, &network, context, slot).await;

    // The next slot's block packs what was pooled over the head it builds on.
    // It is asked for once that slot has started: the same head and pool on a
    // clock one slot later.
    let (client, _, network, _) = serve_fulu_pinned(Some(engine), sync_pool, 1).await;
    let next = slot + 1;
    let advanced = advance_to_slot(&state, next, &fulu_schedule()).unwrap();
    let proposer = get_beacon_proposer_index(&advanced).unwrap();
    let epoch = compute_epoch_at_slot(next);
    let randao_domain = get_domain(&advanced, DOMAIN_RANDAO, Some(epoch));
    let randao_reveal = sign_for(
        proposer as usize,
        compute_signing_root(epoch.hash_tree_root(), randao_domain),
    );
    let request = BlockRequest {
        slot: next,
        fork: ForkName::Fulu,
        proposer_index: proposer,
        randao_reveal,
        graffiti: Default::default(),
        builder_boost_factor: None,
        builder_min_bid: 0,
        builders: Vec::new(),
    };
    let produced = client.produce_block(&request).await.unwrap();
    let block_domain = get_domain(&advanced, DOMAIN_BEACON_PROPOSER, Some(epoch));
    let signature = sign_for(
        proposer as usize,
        compute_signing_root(produced.block_root(), block_domain),
    );
    let body = produced.into_signed_ssz(signature);
    client.publish_block(ForkName::Fulu, &body).await.unwrap();

    let blocks = network.blocks.lock().unwrap().clone();
    let SignedBeaconBlock::Fulu(signed) = &blocks[0] else {
        panic!("a fulu slot publishes a fulu block");
    };
    assert_eq!(signed.message.parent_root, root);
    assert_full_sync_aggregate(&advanced, &signed.message.body.sync_aggregate);
}

// ---------------------------------------------------------------------------
// Gloas
// ---------------------------------------------------------------------------

mod gloas {
    use std::time::Duration;

    use super::*;
    use crate::test_utils::{beacon_store_with_head_block, gloas_beacon_block};
    use ethlambda_state_transition::beacon::{
        block_production::advance_to_slot,
        constants::{DOMAIN_BEACON_BUILDER, DOMAIN_BEACON_PROPOSER, DOMAIN_PTC_ATTESTER},
        fork_choice::PayloadStatus,
        gloas_block_production::test_support::{config, parent_state, post_state},
        helpers::{
            accessors::get_beacon_proposer_index,
            gloas::{compute_ptc, get_ptc},
        },
    };
    use ethlambda_types::beacon::{
        constants::BUILDER_INDEX_SELF_BUILD,
        containers::{SignedAggregateAndProof, SignedBeaconBlock, gloas as gloas_containers},
        primitives::Bytes32,
    };
    use ethlambda_validator::{
        beacon_node::dto::{ProposerDutyDto, PtcDutyDto},
        payload_attestation::PayloadAttestationService,
        proposal::ProposalService,
    };

    /// A gloas head state at slot 32 under [`config`] (gloas from epoch 0),
    /// with the proposer lookahead and sync committee a real registry gives it
    /// and every `ptc_window` entry computed, so the committees the node reads
    /// for the previous, current and next epoch are the real ones.
    fn head_state() -> BeaconState {
        let mut state = parent_state();
        let epoch = compute_epoch_at_slot(state.slot());
        let first_slot = compute_start_slot_at_epoch(epoch - 1);
        let cache =
            ethlambda_state_transition::beacon::helpers::accessors::CommitteeCache::default();
        let window: Vec<_> = (first_slot..first_slot + preset::ptc_window_length() as u64)
            .map(|slot| compute_ptc(&state, slot, &cache).unwrap())
            .collect();
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("built as gloas")
        };
        for (index, committee) in window.into_iter().enumerate() {
            inner.ptc_window[index] = committee;
        }
        // The fork the schedule puts the state in, so a signature made from
        // this client's schedule verifies against the state's own domain: the
        // builders leave `fork` zeroed, which no real state has.
        let schedule = config();
        inner.fork = ethlambda_types::beacon::containers::shared::Fork {
            previous_version: schedule.fork_version(ForkName::Fulu),
            current_version: schedule.fork_version(ForkName::Gloas),
            epoch: schedule.gloas_fork_epoch,
        };
        state
    }

    struct Served {
        client: HttpBeaconNode,
        state: BeaconState,
        network: Arc<RecordingNetwork>,
        payload_pool: SharedPayloadAttestationPool,
        store: Store,
        head_root: ethlambda_types::primitives::H256,
        context: Arc<SigningContext>,
    }

    /// The gloas head state served over HTTP, its head block a gloas block of
    /// the state's slot, on a clock where `clock_slot` is running now.
    async fn serve_gloas(
        clock_slot: u64,
        engine: Option<ethlambda_engine::EngineClient>,
    ) -> Served {
        serve_gloas_sharing(clock_slot, engine, SharedSyncCommitteePool::default()).await
    }

    /// [`serve_gloas`] pooling sync committee messages in `sync_pool`; see
    /// [`spawn_server_sharing`].
    async fn serve_gloas_sharing(
        clock_slot: u64,
        engine: Option<ethlambda_engine::EngineClient>,
        sync_pool: SharedSyncCommitteePool,
    ) -> Served {
        let state = head_state();
        let block = gloas_beacon_block(
            state.slot(),
            Default::default(),
            Default::default(),
            Bytes32::repeat_byte(1),
        );
        // The root a block built on this state names as its parent: the
        // state's latest header, its state root filled in as the slot
        // transition does.
        let mut header = state.latest_block_header().clone();
        header.state_root = state.hash_tree_root();
        let head_root = header.hash_tree_root();
        let store =
            beacon_store_with_head_block(state.clone(), config(), block, head_root, clock_slot);
        let (client, network, payload_pool, _address) =
            spawn_server_sharing(store.clone(), engine, sync_pool, None, own_version(true)).await;
        let genesis = client.genesis().await.expect("genesis");
        let spec = client
            .spec()
            .await
            .expect("the client reads this node's spec");
        let context = Arc::new(SigningContext::new(spec, genesis.genesis_validators_root));
        Served {
            client,
            state,
            network,
            payload_pool,
            store,
            head_root,
            context,
        }
    }

    /// One slot of a gloas attester's work: the data comes back without a
    /// committee index and names the payload signal, the gloas header goes out
    /// with the votes, and the aggregate is the gloas container.
    #[tokio::test]
    async fn the_validator_client_can_attest_and_aggregate_at_a_gloas_slot() {
        let Served {
            client,
            state,
            network,
            mut store,
            head_root,
            ..
        } = serve_gloas(32, idle_engine()).await;
        let slot = state.slot();
        let epoch = compute_epoch_at_slot(slot);
        assert_eq!(
            client.spec().await.unwrap().fork_at_epoch(epoch),
            ForkName::Gloas
        );

        let indices: Vec<u64> = (0..COUNT as u64).collect();
        let attesters = client.attester_duties(epoch, &indices).await.unwrap();
        assert_eq!(attesters.duties.len(), COUNT);

        // The attested block is the one of the requested slot: the payload
        // signal is 0.
        let data = client
            .attestation_data(slot, ForkName::Gloas)
            .await
            .unwrap();
        assert_eq!(data.slot, slot);
        assert_eq!(data.index, 0, "a same-slot vote carries no payload signal");
        // A vote for the next slot attests to the head block, now a slot
        // old: its signal is whether fork choice holds that block's payload
        // as full, and the client passes it on unchanged because it is signed.
        let later = client
            .attestation_data(slot + 1, ForkName::Gloas)
            .await
            .unwrap();
        assert_eq!(later.beacon_block_root, head_root);
        assert_eq!(later.index, 0, "no envelope was seen for the head block");
        // Its envelope verified and the execution client agreed: a FULL head
        // on a payload not yet `VALID` is optimistic, and refused.
        store.insert_beacon_block_payload_status(
            head_root,
            slot,
            ethlambda_types::beacon::fork_choice::PayloadStatusEnum::Valid,
        );
        store.set_head_payload_status(head_root, PayloadStatus::Full);
        let later = client
            .attestation_data(slot + 1, ForkName::Gloas)
            .await
            .unwrap();
        assert_eq!(later.index, 1);
        let domain = get_domain(&state, DOMAIN_BEACON_ATTESTER, Some(data.target.epoch));
        let signing_root = compute_signing_root(data.hash_tree_root(), domain);
        let attestations: Vec<SingleAttestation> = attesters
            .duties
            .iter()
            .filter(|duty| duty.slot == slot)
            .map(|duty| SingleAttestation {
                committee_index: duty.committee_index,
                attester_index: duty.validator_index,
                data,
                signature: sign_for(duty.validator_index as usize, signing_root),
            })
            .collect();
        assert!(!attestations.is_empty(), "someone attests at the head slot");

        let accepted = client
            .submit_attestations(&attestations, "gloas")
            .await
            .unwrap();
        assert_eq!(accepted, attestations.len());
        {
            let published = network.published.lock().unwrap();
            assert_eq!(published.len(), attestations.len());
            for (_, attestation) in published.iter() {
                assert_eq!(attestation.data, data);
            }
        }

        // Aggregation, as the first committee's aggregator would.
        let duty = attesters
            .duties
            .iter()
            .find(|duty| duty.slot == slot)
            .expect("someone attests at the head slot");
        let aggregate = client
            .aggregate_attestation(slot, data.hash_tree_root(), duty.committee_index)
            .await
            .unwrap();
        assert_eq!(aggregate.fork, ForkName::Gloas);
        let AggregateKind::Gloas(attestation) = aggregate.attestation else {
            panic!("a gloas slot's aggregate is gloas's container");
        };
        let voters = attestations
            .iter()
            .filter(|attestation| attestation.committee_index == duty.committee_index)
            .count();
        let bits = (0..duty.committee_length as usize)
            .filter(|&i| attestation.aggregation_bits.get(i).unwrap_or(false))
            .count();
        assert_eq!(bits, voters);

        let signed = signed_gloas_aggregate(&state, duty.validator_index, attestation);
        client
            .publish_aggregates(
                ForkName::Gloas,
                &SignedAggregates::Gloas(vec![signed.clone()]),
            )
            .await
            .unwrap();
        let recorded = network.aggregates.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, SignedAggregateAndProof::Gloas(signed));
    }

    /// [`super::signed_aggregate`] for gloas, whose `Attestation` roots
    /// differently: the proof is signed over the gloas container.
    fn signed_gloas_aggregate(
        state: &BeaconState,
        aggregator: u64,
        aggregate: gloas_containers::Attestation,
    ) -> gloas_containers::SignedAggregateAndProof {
        use ethlambda_types::beacon::constants::{
            DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_SELECTION_PROOF,
        };
        let slot = aggregate.data.slot;
        let epoch = compute_epoch_at_slot(slot);
        let selection_domain = get_domain(state, DOMAIN_SELECTION_PROOF, Some(epoch));
        let selection_proof = sign_for(
            aggregator as usize,
            compute_signing_root(slot.hash_tree_root(), selection_domain),
        );
        let message = gloas_containers::AggregateAndProof {
            aggregator_index: aggregator,
            aggregate,
            selection_proof,
        };
        let domain = get_domain(state, DOMAIN_AGGREGATE_AND_PROOF, Some(epoch));
        let signature = sign_for(
            aggregator as usize,
            compute_signing_root(message.hash_tree_root(), domain),
        );
        gloas_containers::SignedAggregateAndProof { message, signature }
    }

    /// The committee's duties are the state's, no vote exists for a slot with
    /// no block, and the client's own votes (signed with its own key store and
    /// fork schedule) are accepted, gossiped and pooled.
    #[tokio::test]
    async fn the_validator_client_can_serve_on_the_payload_timeliness_committee() {
        let Served {
            client,
            state,
            network,
            payload_pool,
            head_root,
            context,
            ..
        } = serve_gloas(32, idle_engine()).await;
        let slot = state.slot();
        let epoch = compute_epoch_at_slot(slot);
        let config = config();

        // The duties are the first seat each validator holds in the epoch's
        // committees.
        let mut expected = std::collections::BTreeMap::new();
        for epoch_slot in compute_start_slot_at_epoch(epoch)..compute_start_slot_at_epoch(epoch + 1)
        {
            for member in get_ptc(&state, epoch_slot, &config).unwrap().iter() {
                expected.entry(*member).or_insert(epoch_slot);
            }
        }
        let indices: Vec<u64> = (0..COUNT as u64).collect();
        let duties = client.ptc_duties(epoch, &indices).await.unwrap();
        let served: std::collections::BTreeMap<u64, u64> = duties
            .duties
            .iter()
            .map(|duty| (duty.validator_index, duty.slot))
            .collect();
        assert_eq!(served, expected);
        for duty in &duties.duties {
            assert_eq!(
                duty.pubkey,
                encode_hex(&state.validator(duty.validator_index).unwrap().pubkey.0)
            );
        }
        // An epoch before gloas has no committee; this schedule has none.
        let next = client.ptc_duties(epoch + 1, &indices).await.unwrap();
        assert!(
            !next.duties.is_empty(),
            "the next epoch's window is readable"
        );

        // No block of the next slot, so no vote to cast; the head's own slot
        // has one, naming the head block.
        assert!(
            client
                .payload_attestation_data(slot + 1)
                .await
                .unwrap()
                .is_none()
        );
        let data = client
            .payload_attestation_data(slot)
            .await
            .unwrap()
            .expect("the head block's slot has data");
        assert_eq!(data.beacon_block_root, head_root);
        assert_eq!(data.slot, slot);
        assert!(!data.payload_present, "no envelope was seen");
        assert!(data.blob_data_available, "the bid commits to no blobs");

        // The real service: members of the slot's committee, signing with the
        // client's own schedule.
        let members: Vec<u64> = duties
            .duties
            .iter()
            .filter(|duty| duty.slot == slot)
            .map(|duty| duty.validator_index)
            .take(3)
            .collect();
        assert!(
            !members.is_empty(),
            "someone sits on the head slot's committee"
        );
        let keys = keys_for(&state, &members);
        let ptc_duties: Vec<PtcDutyDto> = duties
            .duties
            .iter()
            .filter(|duty| members.contains(&duty.validator_index))
            .cloned()
            .collect();
        let service = PayloadAttestationService::new(Arc::new(client), context);
        let accepted = service.attest(slot, &ptc_duties, &keys).await.unwrap();
        assert_eq!(accepted, members.len());

        // Recorded for gossip, pooled, and signed so that it verifies under the
        // state's own DOMAIN_PTC_ATTESTER.
        let recorded = network.payload_attestations.lock().unwrap().clone();
        assert_eq!(recorded.len(), members.len());
        let domain = get_domain(&state, DOMAIN_PTC_ATTESTER, Some(epoch));
        let signing_root = compute_signing_root(data.hash_tree_root(), domain);
        for message in &recorded {
            assert!(members.contains(&message.validator_index));
            assert_eq!(message.data, data);
            let pubkey = state.validator(message.validator_index).unwrap().pubkey;
            assert!(bls::verify(&pubkey, signing_root, &message.signature));
        }
        let pooled = payload_pool.lock().unwrap().all(Some(slot));
        assert_eq!(pooled.len(), members.len());
        for message in &recorded {
            assert!(pooled.contains(message));
        }
    }

    /// Insert the first block the node publishes into `store`, with its
    /// post-state, as the chain actor would on importing it: nothing in this
    /// harness does, and the envelope endpoint waits for the block.
    fn import_published_block(
        mut store: Store,
        network: Arc<RecordingNetwork>,
        parent: BeaconState,
    ) {
        tokio::spawn(async move {
            loop {
                let published = network.blocks.lock().unwrap().first().cloned();
                if let Some(SignedBeaconBlock::Gloas(signed)) = published {
                    let root = signed.message.hash_tree_root();
                    let post = post_state(&parent, &signed.message);
                    store
                        .insert_signed_block(root, SignedBeaconBlock::Gloas(signed))
                        .unwrap();
                    store.insert_state(root, post).unwrap();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }

    /// A proposer's slot at gloas, through `ProposalService`: produceBlockV4
    /// with the payload, the block signed and published, the envelope signed
    /// and published. What the network was handed must verify against the
    /// state, with the proposer's key.
    async fn propose_through_the_service(blob: Option<Vec<u8>>) {
        let engine = fake_execution_client_with_blob(blob.clone()).await;
        let Served {
            client,
            state,
            network,
            store,
            context,
            ..
        } = serve_gloas(33, Some(engine)).await;
        let slot = state.slot() + 1;
        let epoch = compute_epoch_at_slot(slot);
        let advanced = advance_to_slot(&state, slot, &config()).unwrap();
        let proposer = get_beacon_proposer_index(&advanced).unwrap();
        let keys = keys_for(&state, &[proposer]);
        let pubkey = state.validator(proposer).unwrap().pubkey;
        import_published_block(store, network.clone(), advanced.clone());

        let service = ProposalService::new(
            Arc::new(client),
            context,
            Arc::new(
                ethlambda_validator::proposer_settings::ProposerSettings::new(
                    Bytes32::repeat_byte(0xab),
                    None,
                ),
            ),
            ethlambda_validator::slashing_protection::SlashingProtection::in_memory(),
            None,
        );
        let duty = ProposerDutyDto {
            pubkey: encode_hex(&pubkey.0),
            validator_index: proposer,
            slot,
        };
        service
            .propose(slot, &duty, &keys)
            .await
            .expect("the proposal goes through this node");

        // The block: gloas, the proposer's, and signed under the state's
        // proposer domain.
        let blocks = network.blocks.lock().unwrap().clone();
        assert_eq!(blocks.len(), 1);
        let SignedBeaconBlock::Gloas(signed_block) = &blocks[0] else {
            panic!("a gloas slot publishes a gloas block");
        };
        let block = &signed_block.message;
        assert_eq!(block.slot, slot);
        assert_eq!(block.proposer_index, proposer);
        let block_root = block.hash_tree_root();
        let block_domain = get_domain(&advanced, DOMAIN_BEACON_PROPOSER, Some(epoch));
        assert!(bls::verify(
            &pubkey,
            compute_signing_root(block_root, block_domain),
            &signed_block.signature
        ));

        // The envelope: for this block, a self-build, matching the bid it
        // reveals, and signed with the proposer's key under the builder domain.
        let envelopes = network.envelopes.lock().unwrap().clone();
        assert_eq!(envelopes.len(), 1, "the envelope reached the network");
        let (signed_envelope, sidecars) = &envelopes[0];
        let signed_envelope = signed_envelope.as_gloas().expect("a gloas envelope");
        let envelope = &signed_envelope.message;
        let bid = &block.body.signed_execution_payload_bid.message;
        assert_eq!(bid.builder_index, BUILDER_INDEX_SELF_BUILD);
        assert_eq!(envelope.builder_index, BUILDER_INDEX_SELF_BUILD);
        assert_eq!(envelope.beacon_block_root, block_root);
        assert_eq!(envelope.payload.block_hash, bid.block_hash);
        assert_eq!(envelope.payload.parent_hash, bid.parent_block_hash);
        assert_eq!(envelope.payload.gas_limit, bid.gas_limit);
        assert_eq!(envelope.payload.slot_number, slot);
        assert_eq!(
            envelope.execution_requests.hash_tree_root(),
            bid.execution_requests_root
        );
        let builder_domain = get_domain(&advanced, DOMAIN_BEACON_BUILDER, Some(epoch));
        assert!(bls::verify(
            &pubkey,
            compute_signing_root(envelope.hash_tree_root(), builder_domain),
            &signed_envelope.signature
        ));

        // With a blob: the bid commits to it and every column goes out with the
        // envelope (`Eth-Blob-Data-Included: true` carried the blobs).
        match blob {
            None => {
                assert!(bid.blob_kzg_commitments.is_empty());
                assert!(sidecars.is_empty());
            }
            Some(blob) => {
                let expected =
                    ethlambda_state_transition::beacon::kzg::blob_to_kzg_commitment(&blob).unwrap();
                assert_eq!(bid.blob_kzg_commitments.len(), 1);
                assert_eq!(bid.blob_kzg_commitments[0], expected);
                assert_eq!(sidecars.len(), preset::NUMBER_OF_COLUMNS);
            }
        }
    }

    #[tokio::test]
    async fn the_validator_client_can_propose_and_reveal_a_gloas_block() {
        propose_through_the_service(None).await;
    }

    /// The same proposer's slot at heze, end to end: this node's Beacon API
    /// over a heze head, the real validator client, and an execution client
    /// whose payload carries a post-quantum registration request (EIP-8483).
    ///
    /// The block and the envelope come out as heze's containers under the
    /// heze header, signed with the proposer's key over their own roots, and
    /// the envelope carries the request and passes the import-side checks
    /// against the block's post-state.
    #[tokio::test]
    async fn the_validator_client_can_propose_and_reveal_a_heze_block() {
        use ethlambda_state_transition::beacon::heze_test_chain as chain;
        use ethlambda_state_transition::beacon::stf::{self, ExecutionEngine, OwnedBlockCaches};
        use ethlambda_types::beacon::containers::{SignedExecutionPayloadEnvelope, heze};

        let anchor = chain::anchor();
        let schedule = chain::config();
        let state = anchor.state.clone();
        let mut requests = heze::ExecutionRequests::default();
        requests
            .validator_pq_registrations
            .push(chain::registration_request(&state, 0xa4))
            .unwrap();
        let request_list = stf::heze::get_execution_requests_list(&requests)
            .iter()
            .map(|element| encode_hex(element))
            .collect();
        let engine = fake_execution_client_returning(
            0,
            None,
            "0x2a",
            false,
            std::time::Duration::ZERO,
            request_list,
        )
        .await;

        let slot = state.slot() + 1;
        let store = beacon_store_with_head_block(
            state.clone(),
            schedule.clone(),
            anchor.block.clone(),
            anchor.root,
            slot,
        );
        let (client, network, _payload_pool, _address) =
            spawn_server(store.clone(), Some(engine), None).await;
        let genesis = client.genesis().await.expect("genesis");
        let spec = client
            .spec()
            .await
            .expect("the client reads this node's spec");
        assert_eq!(
            spec.fork_at_epoch(compute_epoch_at_slot(slot)),
            ForkName::Heze,
            "the client reads heze off this node's schedule"
        );
        let context = Arc::new(SigningContext::new(spec, genesis.genesis_validators_root));

        let epoch = compute_epoch_at_slot(slot);
        let advanced = advance_to_slot(&state, slot, &schedule).unwrap();
        let proposer = get_beacon_proposer_index(&advanced).unwrap();
        let keys = keys_for(&state, &[proposer]);
        let pubkey = state.validator(proposer).unwrap().pubkey;

        // The chain actor's part: import the block the network is handed, so
        // the envelope's POST finds it.
        tokio::spawn({
            let (mut store, network, parent, schedule) = (
                store.clone(),
                network.clone(),
                advanced.clone(),
                schedule.clone(),
            );
            async move {
                loop {
                    let published = network.blocks.lock().unwrap().first().cloned();
                    if let Some(SignedBeaconBlock::Heze(signed)) = published {
                        let root = signed.message.hash_tree_root();
                        let mut post = parent.clone();
                        stf::heze::process_block_and_verify(
                            &mut post,
                            &signed.message,
                            &schedule,
                            OwnedBlockCaches::default().caches(),
                            Default::default(),
                        )
                        .expect("the published block is valid");
                        post.apply_pending_mutations();
                        store
                            .insert_signed_block(root, SignedBeaconBlock::Heze(signed))
                            .unwrap();
                        store.insert_state(root, post).unwrap();
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        });

        let service = ProposalService::new(
            Arc::new(client),
            context,
            Arc::new(
                ethlambda_validator::proposer_settings::ProposerSettings::new(
                    Bytes32::repeat_byte(0xab),
                    None,
                ),
            ),
            ethlambda_validator::slashing_protection::SlashingProtection::in_memory(),
            None,
        );
        let duty = ProposerDutyDto {
            pubkey: encode_hex(&pubkey.0),
            validator_index: proposer,
            slot,
        };
        service
            .propose(slot, &duty, &keys)
            .await
            .expect("the heze proposal goes through this node");

        // The block: heze's container, the proposer's, signed under the
        // state's proposer domain.
        let blocks = network.blocks.lock().unwrap().clone();
        assert_eq!(blocks.len(), 1);
        let SignedBeaconBlock::Heze(signed_block) = &blocks[0] else {
            panic!("a heze slot publishes a heze block");
        };
        let block = &signed_block.message;
        assert_eq!(block.slot, slot);
        assert_eq!(block.proposer_index, proposer);
        let block_root = block.hash_tree_root();
        let block_domain = get_domain(&advanced, DOMAIN_BEACON_PROPOSER, Some(epoch));
        assert!(bls::verify(
            &pubkey,
            compute_signing_root(block_root, block_domain),
            &signed_block.signature
        ));

        // The envelope: heze's container, carrying the registration request
        // the execution client returned, committed to by the bid.
        let envelopes = network.envelopes.lock().unwrap().clone();
        assert_eq!(envelopes.len(), 1, "the envelope reached the network");
        let (signed_envelope, sidecars) = &envelopes[0];
        assert!(sidecars.is_empty());
        let SignedExecutionPayloadEnvelope::Heze(heze_envelope) = signed_envelope else {
            panic!("a heze block's envelope is heze's container");
        };
        let envelope = &heze_envelope.message;
        let bid = &block.body.signed_execution_payload_bid.message;
        assert_eq!(bid.builder_index, BUILDER_INDEX_SELF_BUILD);
        assert_eq!(envelope.beacon_block_root, block_root);
        assert_eq!(envelope.payload.block_hash, bid.block_hash);
        assert_eq!(envelope.execution_requests, requests);
        assert_eq!(
            envelope.execution_requests.hash_tree_root(),
            bid.execution_requests_root
        );
        let builder_domain = get_domain(&advanced, DOMAIN_BEACON_BUILDER, Some(epoch));
        assert!(bls::verify(
            &pubkey,
            compute_signing_root(envelope.hash_tree_root(), builder_domain),
            &heze_envelope.signature
        ));

        // And it is the envelope an importing node accepts for that block.
        let post = store
            .get_state(&block_root)
            .unwrap()
            .expect("the block was imported");
        stf::gloas::verify_execution_payload_envelope(
            &post,
            signed_envelope,
            &schedule,
            &ExecutionEngine::valid(),
        )
        .expect("the published envelope verifies against the block's post-state");
    }

    #[tokio::test]
    async fn the_validator_client_can_propose_a_gloas_block_with_a_blob() {
        let mut blob = vec![0u8; preset::BYTES_PER_BLOB];
        for (i, element) in blob.chunks_mut(32).enumerate() {
            element[31] = (i % 100) as u8;
        }
        propose_through_the_service(Some(blob)).await;
    }

    /// The gloas counterpart: the same slot of sync committee work, and the
    /// gloas block of the next slot carrying the aggregate.
    #[tokio::test]
    async fn the_validator_client_can_serve_on_the_sync_committee_at_a_gloas_slot() {
        let engine = fake_execution_client(0).await;
        let sync_pool = SharedSyncCommitteePool::default();
        let Served {
            client,
            state,
            network,
            context,
            ..
        } = serve_gloas_sharing(32, Some(engine.clone()), sync_pool.clone()).await;
        let client = Arc::new(client);
        let slot = state.slot();
        let root = sync_committee_slot(&client, &state, &network, context.clone(), slot).await;

        // The next slot's block, asked for once that slot has started: the
        // same head and pool on a clock one slot later.
        let Served {
            client,
            network,
            store,
            context,
            ..
        } = serve_gloas_sharing(33, Some(engine), sync_pool).await;
        let client = Arc::new(client);
        let next = slot + 1;
        let advanced = advance_to_slot(&state, next, &config()).unwrap();
        let proposer = get_beacon_proposer_index(&advanced).unwrap();
        let keys = keys_for(&state, &[proposer]);
        let pubkey = state.validator(proposer).unwrap().pubkey;
        import_published_block(store, network.clone(), advanced.clone());

        let service = ProposalService::new(
            client,
            context,
            Arc::new(
                ethlambda_validator::proposer_settings::ProposerSettings::new(
                    Bytes32::repeat_byte(0xab),
                    None,
                ),
            ),
            ethlambda_validator::slashing_protection::SlashingProtection::in_memory(),
            None,
        );
        let duty = ProposerDutyDto {
            pubkey: encode_hex(&pubkey.0),
            validator_index: proposer,
            slot: next,
        };
        service
            .propose(next, &duty, &keys)
            .await
            .expect("the proposal goes through this node");

        let blocks = network.blocks.lock().unwrap().clone();
        let SignedBeaconBlock::Gloas(signed) = &blocks[0] else {
            panic!("a gloas slot publishes a gloas block");
        };
        assert_eq!(signed.message.parent_root, root);
        assert_full_sync_aggregate(&advanced, &signed.message.body.sync_aggregate);
    }
}

/// The builder flow through this node: the validator client's own
/// registration, `produceBlockV3` with a boost factor, and blinded publish,
/// against this node's routes with a `Builder` layered over a mock relay.
mod builder_flow {
    use super::*;
    use crate::beacon::proposal::test_support::{
        BuilderWorld, ETH, TARGET_GAS_LIMIT, builder_world,
    };
    use ethlambda_state_transition::beacon::helpers::accessors::get_beacon_proposer_index;
    use ethlambda_types::beacon::builder::{
        SignedBlindedBeaconBlock, SignedValidatorRegistrationV1, ValidatorRegistrationV1,
    };
    use ethlambda_types::beacon::primitives::ExecutionAddress;
    use ethlambda_validator::beacon_node::Published;
    use ethlambda_validator::beacon_node::block_contents::Producer;
    use libssz::SszDecode as _;

    /// What a test drives: this node served over a socket, the proposer's key
    /// and the client's signing context.
    struct Harness {
        world: BuilderWorld,
        client: HttpBeaconNode,
        /// Where the node listens, for a client other than `client`.
        address: std::net::SocketAddr,
        proposer: u64,
        keys: RwLock<ValidatorStore>,
        context: SigningContext,
    }

    /// `world`'s store served through the real beacon router, with its
    /// `Builder` layered, behind a socket.
    async fn harness(world: BuilderWorld, engine: ethlambda_engine::EngineClient) -> Harness {
        // A block built on this head names the advanced header's root as its
        // parent, which the fixture's placeholder anchor block does not have:
        // keep the head state under that root too, as `serve_at` does, so the
        // publish finds its parent.
        let mut store = world.store.clone();
        let (anchor_root, head_state) = crate::beacon::validator::head(&store).unwrap();
        let parent_root = world.state.latest_block_header().hash_tree_root();
        store
            .insert_state(parent_root, (*head_state).clone())
            .unwrap();
        // The publish endpoints refuse a parent at the finalized slot other
        // than the finalized block, so finalize the root the block names, as a
        // real anchor's checkpoint does.
        crate::test_utils::finalize_at(&mut store, anchor_root, parent_root, head_state.slot());
        hold_parent_block(&mut store, parent_root, head_state.slot());

        let (client, _network, _pool, address) =
            spawn_server(store, Some(engine), Some(world.builder.clone())).await;

        let proposer = get_beacon_proposer_index(&world.state).unwrap();
        let keys = keys_for(&world.state, &[proposer]);
        let context = SigningContext::new(
            (*world.store.config()).clone(),
            world.state.genesis_validators_root(),
        );
        Harness {
            world,
            client,
            address,
            proposer,
            keys,
            context,
        }
    }

    impl Harness {
        fn pubkey(&self) -> BlsPubkey {
            self.world.state.validator(self.proposer).unwrap().pubkey
        }

        /// The proposer's registration, signed by the client and sent through
        /// this node. The relay checks the signature itself.
        async fn register(&self) -> SignedValidatorRegistrationV1 {
            let message = ValidatorRegistrationV1 {
                fee_recipient: ExecutionAddress::repeat_byte(0x11),
                gas_limit: TARGET_GAS_LIMIT,
                timestamp: 1,
                pubkey: self.pubkey(),
            };
            let signature = self
                .context
                .sign_validator_registration(&self.keys, &message)
                .await
                .unwrap();
            let signed = SignedValidatorRegistrationV1 { message, signature };
            self.client
                .register_validators(std::slice::from_ref(&signed))
                .await
                .expect("the node takes the registration");
            signed
        }

        async fn produce(
            &self,
            builder_boost_factor: Option<u64>,
        ) -> ethlambda_validator::beacon_node::block_contents::ProducedBlock {
            let epoch = compute_epoch_at_slot(self.world.slot);
            // Signed under the head state's own fork rather than through the
            // client's schedule: this world's state is not pinned to carry
            // the schedule's fulu version (see `serve_fulu_pinned`), and the
            // node verifies against the state, as the other proposal tests
            // here do.
            let randao_domain = get_domain(
                &self.world.state,
                ethlambda_types::beacon::constants::DOMAIN_RANDAO,
                Some(epoch),
            );
            let randao_reveal = sign_for(
                self.proposer as usize,
                compute_signing_root(epoch.hash_tree_root(), randao_domain),
            );
            let request = BlockRequest {
                slot: self.world.slot,
                fork: ForkName::Fulu,
                proposer_index: self.proposer,
                randao_reveal,
                graffiti: Some(ethlambda_types::primitives::H256([0; 32])),
                builder_boost_factor,
                builder_min_bid: 0,
                builders: Vec::new(),
            };
            self.client.produce_block(&request).await.unwrap()
        }

        async fn sign(
            &self,
            produced: ethlambda_validator::beacon_node::block_contents::ProducedBlock,
        ) -> Vec<u8> {
            let domain = get_domain(
                &self.world.state,
                ethlambda_types::beacon::constants::DOMAIN_BEACON_PROPOSER,
                Some(compute_epoch_at_slot(self.world.slot)),
            );
            let signature = sign_for(
                self.proposer as usize,
                compute_signing_root(produced.block_root(), domain),
            );
            produced.into_signed_ssz(signature)
        }

        /// Registered, a bid taken at the maximum factor, and the blinded
        /// block signed: the node that produced it and the body to publish.
        async fn signed_blinded(&self) -> (Producer, Vec<u8>) {
            self.register().await;
            self.world.offer(1, |_| {});
            let produced = self.produce(Some(u64::MAX)).await;
            assert!(produced.is_blinded());
            let producer = produced.producer;
            (producer, self.sign(produced).await)
        }

        async fn publish_blinded(
            &self,
            producer: Producer,
            body: &[u8],
        ) -> ethlambda_validator::Result<Published> {
            self.client
                .publish_blinded_block(producer, ForkName::Fulu, body)
                .await
        }
    }

    /// A relay refusing the block is a definite refusal at the client: the
    /// node passes the builder's 400 through.
    #[tokio::test]
    async fn a_relay_refusing_the_blinded_block_is_a_definite_refusal() {
        let world = builder_world(false, SyncStatus::Synced).await;
        world
            .relay
            .answer_submissions_with(axum::http::StatusCode::BAD_REQUEST);
        let engine = fake_execution_client_paying("0x2a", false).await;
        let h = harness(world, engine).await;

        let (producer, body) = h.signed_blinded().await;
        let err = h
            .publish_blinded(producer, &body)
            .await
            .expect_err("the relay refused it");
        assert!(
            matches!(err, Error::BeaconNodeStatus { status: 400, .. }),
            "got {err:?}"
        );
    }

    /// A relay failing without saying whether it published is unconfirmed at
    /// the client, not a missed proposal: the relay may still publish.
    #[tokio::test]
    async fn a_relay_failing_on_the_blinded_block_leaves_it_unconfirmed() {
        let world = builder_world(false, SyncStatus::Synced).await;
        world
            .relay
            .answer_submissions_with(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let engine = fake_execution_client_paying("0x2a", false).await;
        let h = harness(world, engine).await;

        let (producer, body) = h.signed_blinded().await;
        let err = h
            .publish_blinded(producer, &body)
            .await
            .expect_err("the relay did not confirm it");
        assert!(
            matches!(
                err,
                Error::BlindedUnconfirmed {
                    status: Some(500),
                    ..
                }
            ),
            "got {err:?}"
        );
    }

    /// Once the node handed a blinded block to its builder, it refuses a
    /// different block for the slot from the same client, as a second
    /// signature for it would be an equivocation.
    #[tokio::test]
    async fn the_node_refuses_a_second_block_after_a_blinded_one() {
        let world = builder_world(false, SyncStatus::Synced).await;
        let engine = fake_execution_client_paying("0x2a", false).await;
        let h = harness(world, engine).await;

        let (producer, body) = h.signed_blinded().await;
        let published = h.publish_blinded(producer, &body).await.expect("handed");
        // Handed to the builder, but nothing brings the block back over
        // gossip here, so the node has not imported it: a 202.
        assert_eq!(published, Published::BroadcastNotImported);

        let full = h.produce(None).await;
        assert!(!full.is_blinded());
        let full = h.sign(full).await;
        let err = h
            .client
            .publish_block(ForkName::Fulu, &full)
            .await
            .expect_err("the slot is claimed by the blinded block");
        assert!(
            matches!(&err, Error::BeaconNodeStatus { status: 400, body }
                if body.contains("already published a different block")),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn the_validator_client_can_propose_a_builder_block_through_this_node() {
        let world = builder_world(false, SyncStatus::Synced).await;
        let engine = fake_execution_client_paying("0x2a", false).await;
        let h = harness(world, engine).await;

        let registered = h.register().await;
        assert_eq!(h.world.relay.registrations(), [registered]);

        // Worth far less than the local payload (42 wei), so only the maximum
        // factor makes it win: a factor that is dropped or ignored (the node's
        // default is 100) leaves a full block.
        h.world.offer(1, |_| {});
        let produced = h.produce(Some(u64::MAX)).await;
        assert!(
            produced.is_blinded(),
            "the factor must reach the node and take the bid"
        );

        let producer = produced.producer;
        let body = h.sign(produced).await;
        let published = h
            .client
            .publish_blinded_block(producer, ForkName::Fulu, &body)
            .await
            .expect("the node hands the block to its builder");
        // Not imported by the node within its wait: a 202.
        assert_eq!(published, Published::BroadcastNotImported);

        let signed = SignedBlindedBeaconBlock::from_ssz_bytes(&body).unwrap();
        assert_eq!(h.world.relay.blinded_blocks(), [signed]);
    }

    /// [`the_validator_client_can_propose_a_builder_block_through_this_node`]
    /// behind blobber: the blinded block this node answers in JSON decodes
    /// into the one its SSZ gives, and goes to the builder.
    #[tokio::test]
    async fn the_validator_client_can_propose_a_builder_block_through_blobber() {
        let world = builder_world(false, SyncStatus::Synced).await;
        let engine = fake_execution_client_paying("0x2a", false).await;
        let h = harness(world, engine).await;
        h.register().await;
        h.world.offer(1, |_| {});
        let direct = h.produce(Some(u64::MAX)).await;
        assert!(direct.is_blinded());

        let (client, relayed) = blobber(h.address).await;
        let h = Harness { client, ..h };
        let produced = h.produce(Some(u64::MAX)).await;
        assert_eq!(*relayed.lock().unwrap(), [crate::JSON_CONTENT_TYPE]);
        assert_eq!(produced, direct, "JSON and SSZ give one blinded block");

        let producer = produced.producer;
        let body = h.sign(produced).await;
        let published = h
            .publish_blinded(producer, &body)
            .await
            .expect("the node hands the block to its builder");
        // Not imported by the node within its wait: a 202.
        assert_eq!(published, Published::BroadcastNotImported);
        let signed = SignedBlindedBeaconBlock::from_ssz_bytes(&body).unwrap();
        assert_eq!(h.world.relay.blinded_blocks(), [signed]);
    }

    #[tokio::test]
    async fn without_builder_proposals_the_client_gets_a_full_block() {
        let world = builder_world(false, SyncStatus::Synced).await;
        let engine = fake_execution_client_paying("0x2a", false).await;
        let h = harness(world, engine).await;

        // Registered, with a bid worth far more than the local payload: only
        // the factor the client sends (0 for `None`) keeps the block local.
        h.register().await;
        h.world.offer(ETH, |_| {});
        let produced = h.produce(None).await;
        assert!(!produced.is_blinded());
        assert!(h.world.relay.blinded_blocks().is_empty());
        assert_eq!(
            h.world.relay.header_requests().len(),
            1,
            "the node still asks the relay at a factor of 0"
        );
    }

    #[tokio::test]
    async fn a_relay_that_is_down_leaves_a_full_block() {
        let world = builder_world(false, SyncStatus::Synced).await;
        world.relay.answer_headers_with(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "application/json",
            Vec::new(),
            None,
        );
        let engine = fake_execution_client_paying("0x2a", false).await;
        let h = harness(world, engine).await;

        h.register().await;
        h.world.offer(ETH, |_| {});
        let produced = h.produce(Some(100)).await;
        assert!(!produced.is_blinded());
    }
}
