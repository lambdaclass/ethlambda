//! The builder market endpoints and `produceBlockV4`'s bid selection, driven
//! through the real router with a stand-in execution client.
//!
//! Tests that need the gossip rules, `dependent_root_at`, `bid_is_includable`
//! or `assemble_gloas_block_on_bid` exercise those functions as they are
//! implemented in `ethlambda-state-transition`; the ones that only check shapes
//! (headers, status codes, routing, idempotency against a primed market) do not
//! depend on them.

use std::sync::{Arc, Mutex};

use axum::{
    Extension, Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode},
};
use ethlambda_engine::{EngineClient, JwtSecret};
use ethlambda_network_api::RpcToP2PRef;
use ethlambda_state_transition::beacon::{
    block_production::advance_to_slot,
    bls,
    builder_market::SharedBuilderMarket,
    gloas_block_production::test_support::{
        config as chain_config, parent_state, post_state, randao_reveal,
    },
    gossip::proposer_preferences::dependent_root_at,
    helpers::{
        accessors::get_domain,
        fulu::initialize_proposer_lookahead,
        misc::{compute_domain, compute_signing_root},
        test_state::{secret_key_for, sign_for, with_signing_validators_at},
    },
    payload_attestation_pool::SharedPayloadAttestationPool,
    stf::block::RandaoVerification,
    sync_committee_pool::SharedSyncCommitteePool,
    upgrade::upgrade_to_heze,
};
use ethlambda_storage::{
    StorageBackend, StorageReadView, StorageWriteBatch, Store, Table, backend::InMemoryBackend,
};
use ethlambda_types::{
    beacon::{
        config::Config,
        constants::{
            BUILDER_INDEX_SELF_BUILD, DOMAIN_BEACON_BUILDER, DOMAIN_PROPOSER_PREFERENCES,
            FAR_FUTURE_EPOCH, PAYLOAD_BUILDER_VERSION,
        },
        containers::{
            self, BeaconState, Fork, SignedBeaconBlock,
            gloas::{
                BeaconBlock, Builder, ExecutionPayloadBid, ExecutionRequests, ProposerPreferences,
                SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
                SignedProposerPreferences,
            },
            heze,
        },
        fork::ForkName,
        fork_choice::PayloadStatus,
        primitives::{BlsPubkey, BlsSignature, ExecutionAddress, HashTreeRoot as _},
        signing::{compute_epoch_at_slot, compute_start_slot_at_epoch},
    },
    primitives::H256,
};
use http_body_util::BodyExt as _;
use libssz::{SszDecode as _, SszEncode as _};
use tower::ServiceExt as _;

use super::{
    MAX_PARENT_PAYLOAD_WALK, ParentPayloadGasLimit, Prepared, prepare, routes as produce_routes,
};
use crate::{
    CustodyColumns,
    beacon::{bids, proposer_preferences, validator::FeeRecipients},
    test_utils::{RecordingNetwork, beacon_store_with_head_block_on, gloas_beacon_block},
};

/// The slot the block is built for. The head block sits one slot earlier, and
/// the clock is at the head's slot, so this one is the next slot: the one bids
/// and preferences are accepted for. Production runs once this slot has
/// started, on [`World::proposing`]'s clock.
const SLOT: u64 = 33;
const HEAD_SLOT: u64 = SLOT - 1;
const GWEI: u64 = 1_000_000_000;

// ---------------------------------------------------------------------------
// Fake execution client
// ---------------------------------------------------------------------------

/// A stand-in execution client and what it was asked to build.
struct FakeEngine {
    client: EngineClient,
    /// The payload attributes the last `forkchoiceUpdatedV4` carried.
    attributes: Arc<Mutex<Option<serde_json::Value>>>,
}

/// `forkchoiceUpdated` with attributes answers a payload id, and `getPayloadV6`
/// a payload extending the requested head with exactly the requested
/// attributes, worth `block_value_wei`.
async fn fake_engine(block_value_wei: u64, should_override_builder: bool) -> FakeEngine {
    fake_engine_on_build(block_value_wei, should_override_builder, || {}).await
}

/// [`fake_engine`], running `on_build` when asked to start a build, before it
/// answers: what happens on the node while its execution client builds.
async fn fake_engine_on_build(
    block_value_wei: u64,
    should_override_builder: bool,
    on_build: impl Fn() + Send + Sync + 'static,
) -> FakeEngine {
    use axum::{Json, routing::post};

    let attributes: Arc<Mutex<Option<serde_json::Value>>> = Arc::default();
    let recorded = attributes.clone();
    let on_build = Arc::new(on_build);
    let handler = move |Json(request): Json<serde_json::Value>| {
        let recorded = recorded.clone();
        let on_build = on_build.clone();
        async move {
            let result = match request["method"].as_str() {
                Some("engine_forkchoiceUpdatedV4") => {
                    on_build();
                    let mut attributes = request["params"][1].clone();
                    attributes["parentHash"] = request["params"][0]["headBlockHash"].clone();
                    *recorded.lock().unwrap() = Some(attributes);
                    serde_json::json!({
                        "payloadStatus": { "status": "VALID", "latestValidHash": null },
                        "payloadId": "0x0000000000000001",
                    })
                }
                Some("engine_getPayloadV6") => {
                    let attributes = recorded.lock().unwrap().clone().unwrap();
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
                        "blockValue": format!("0x{block_value_wei:x}"),
                        "blobsBundle": { "commitments": [], "proofs": [], "blobs": [] },
                        "shouldOverrideBuilder": should_override_builder,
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
    FakeEngine {
        client: EngineClient::new(format!("http://{address}"), JwtSecret::new([0x0f; 32])).unwrap(),
        attributes,
    }
}

/// An execution client nothing listens for, so every build fails.
fn dead_engine() -> FakeEngine {
    FakeEngine {
        client: EngineClient::new("http://127.0.0.1:1".to_string(), JwtSecret::new([0x0f; 32]))
            .unwrap(),
        attributes: Arc::default(),
    }
}

impl FakeEngine {
    fn requested(&self) -> serde_json::Value {
        self.attributes
            .lock()
            .unwrap()
            .clone()
            .expect("the engine was asked to build")
    }
}

// ---------------------------------------------------------------------------
// The chain
// ---------------------------------------------------------------------------

fn builder_pubkey() -> BlsPubkey {
    BlsPubkey(secret_key_for(1000).sk_to_pk().to_bytes())
}

fn sign_as_builder(root: H256) -> BlsSignature {
    BlsSignature(
        secret_key_for(1000)
            .sign(
                root.as_slice(),
                ethlambda_state_transition::beacon::bls::DST,
                &[],
            )
            .to_bytes(),
    )
}

/// The block at slot 0 whose root the head state names as the dependent root of
/// every slot of the first two epochs.
fn genesis_block() -> SignedBeaconBlock {
    genesis_block_on(&chain_config())
}

/// [`genesis_block`] as `config` schedules its slot.
fn genesis_block_on(config: &Config) -> SignedBeaconBlock {
    block_on(
        config,
        0,
        H256::ZERO,
        H256::ZERO,
        H256::repeat_byte(0x0a),
        0,
    )
}

/// Whether `config` makes a block or envelope at `slot` heze's container.
fn is_heze_slot(config: &Config, slot: u64) -> bool {
    config.fork_at_epoch(compute_epoch_at_slot(slot)) >= ForkName::Heze
}

/// A block at `slot` on `parent_root` whose bid commits to `block_hash` on
/// `parent_block_hash`, at `gas_limit`: heze's container where `config`
/// schedules heze, gloas's before it. The worlds that start before gloas hold
/// gloas blocks too, as they always have: nothing here reads a pre-gloas
/// block's body.
fn block_on(
    config: &Config,
    slot: u64,
    parent_root: H256,
    parent_block_hash: H256,
    block_hash: H256,
    gas_limit: u64,
) -> SignedBeaconBlock {
    let mut block = gloas_beacon_block(slot, parent_root, parent_block_hash, block_hash);
    let SignedBeaconBlock::Gloas(gloas_block) = &mut block else {
        unreachable!("built as gloas")
    };
    let signed_bid = &mut gloas_block.message.body.signed_execution_payload_bid;
    signed_bid.message.gas_limit = gas_limit;
    if !is_heze_slot(config, slot) {
        return block;
    }
    let mut body = heze::BeaconBlockBody::empty();
    body.signed_execution_payload_bid = signed_bid.clone();
    SignedBeaconBlock::Heze(heze::SignedBeaconBlock {
        message: heze::BeaconBlock {
            slot,
            proposer_index: 0,
            parent_root,
            state_root: H256::ZERO,
            body,
        },
        signature: Default::default(),
    })
}

/// An envelope for the block `root` at `slot` revealing the payload
/// `block_hash` at `gas_limit`, as the container of the fork `config`
/// schedules at `slot`: the one the store keeps for that block.
fn envelope_on(
    config: &Config,
    root: H256,
    slot: u64,
    block_hash: H256,
    gas_limit: u64,
) -> containers::SignedExecutionPayloadEnvelope {
    let mut envelope = crate::test_utils::gloas_envelope(root, slot);
    envelope.message.payload.block_hash = block_hash;
    envelope.message.payload.gas_limit = gas_limit;
    if !is_heze_slot(config, slot) {
        return containers::SignedExecutionPayloadEnvelope::Gloas(envelope);
    }
    let message = envelope.message;
    containers::SignedExecutionPayloadEnvelope::Heze(heze::SignedExecutionPayloadEnvelope {
        message: heze::ExecutionPayloadEnvelope {
            payload: message.payload,
            execution_requests: heze::ExecutionRequests::default(),
            builder_index: message.builder_index,
            beacon_block_root: message.beacon_block_root,
            parent_beacon_block_root: message.parent_beacon_block_root,
        },
        signature: envelope.signature,
    })
}

/// The fork schedules bid selection is checked on, each with the head state
/// at [`HEAD_SLOT`] in the fork it schedules there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Schedule {
    /// Gloas from genesis ([`chain_config`]): every block is gloas's.
    Gloas,
    /// Heze from genesis: every block, the genesis one included, is heze's.
    Heze,
    /// Gloas from genesis and heze from the head's epoch: the head block is
    /// heze's and every block below it gloas's, as on a chain that has just
    /// crossed into heze.
    HezeAtTheHead,
}

/// Gloas and heze, each from genesis.
const BOTH_FORKS: [Schedule; 2] = [Schedule::Gloas, Schedule::Heze];

/// [`BOTH_FORKS`] and the heze fork boundary below the head.
const EVERY_SCHEDULE: [Schedule; 3] = [Schedule::Gloas, Schedule::Heze, Schedule::HezeAtTheHead];

impl Schedule {
    fn config(self) -> Config {
        match self {
            Self::Gloas => chain_config(),
            Self::Heze => chain_config().with_fork_epoch(ForkName::Heze, 0),
            Self::HezeAtTheHead => {
                chain_config().with_fork_epoch(ForkName::Heze, compute_epoch_at_slot(HEAD_SLOT))
            }
        }
    }

    /// [`chain_state`] on this schedule: upgraded to heze where the schedule
    /// has heze at the head's epoch, its builder, latest bid and execution
    /// head carried over.
    fn head_state(self) -> BeaconState {
        let config = self.config();
        if self == Self::Gloas {
            return chain_state();
        }
        let mut state = upgrade_to_heze(&chain_state(), &config).expect("a gloas state upgrades");
        if self == Self::Heze {
            // Heze from genesis: the fork record a state of such a chain
            // carries, and block roots naming its heze genesis block.
            let version = config.fork_version(ForkName::Heze);
            *state.fork_mut() = Fork {
                previous_version: version,
                current_version: version,
                epoch: 0,
            };
            let genesis_root = genesis_block_on(&config).message_hash_tree_root();
            let BeaconState::Heze(inner) = &mut state else {
                unreachable!("upgraded to heze")
            };
            inner.block_roots[0] = genesis_root;
        }
        state
    }
}

/// A gloas head state at slot 32 whose registry holds one funded, active
/// builder (index 0, key `secret_key_for(1000)`) and whose block roots name the
/// genesis block.
fn chain_state() -> BeaconState {
    let mut state = parent_state();
    let genesis_root = genesis_block().message_hash_tree_root();
    let BeaconState::Gloas(inner) = &mut state else {
        unreachable!("built as gloas")
    };
    // `is_active_builder` wants the deposit epoch below the finalized one.
    inner.finalized_checkpoint.epoch = 1;
    inner.builders.push(Builder {
        pubkey: builder_pubkey(),
        version: PAYLOAD_BUILDER_VERSION,
        execution_address: ExecutionAddress::ZERO,
        balance: 100_000_000_000,
        deposit_epoch: 0,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    });
    inner.block_roots[0] = genesis_root;
    state
}

/// A gloas chain with a builder and a proposer for [`SLOT`]: shared with
/// `proposer_preferences`'s own tests, which need preferences the gossip
/// rules accept.
pub(crate) struct World {
    /// The fork schedule the store runs on.
    config: Config,
    pub(crate) store: Store,
    state: BeaconState,
    head_root: H256,
    pub(crate) market: SharedBuilderMarket,
    pub(crate) network: Arc<RecordingNetwork>,
    fee_recipients: FeeRecipients,
    /// Off as with `--disable-graffiti-client-versions`.
    graffiti_client_versions: bool,
}

impl World {
    /// The head block at slot 32 on a clock where that slot is running: the
    /// moment bids and preferences for the next slot arrive.
    pub(crate) fn new() -> Self {
        Self::at_clock(HEAD_SLOT)
    }

    /// [`World::new`] on a clock where [`SLOT`] is running: the moment a
    /// validator client asks for its block, since production refuses a slot
    /// that has not started yet.
    fn proposing() -> Self {
        Self::at_clock(SLOT)
    }

    /// [`World::new`] on a clock where [`SLOT`] is running too: a bid for a
    /// slot is ignored until the previous slot's payload attestation deadline
    /// (consensus-specs #5803), which slot 32's first second is before.
    fn bidding() -> Self {
        Self::at_clock(SLOT)
    }

    fn at_clock(clock_slot: u64) -> Self {
        Self::build(chain_config(), chain_state(), clock_slot)
    }

    /// [`World::proposing`] on `schedule`: a block for [`SLOT`] is that
    /// schedule's fork's, and so are the head block and state.
    fn proposing_on(schedule: Schedule) -> Self {
        Self::build(schedule.config(), schedule.head_state(), SLOT)
    }

    /// The fork [`SLOT`]'s block is built in.
    fn slot_fork(&self) -> ForkName {
        self.config.fork_at_epoch(compute_epoch_at_slot(SLOT))
    }

    /// [`World::new`] with fulu before gloas: gloas starts at epoch 1, the one
    /// [`SLOT`] and the head are in, so a preference for [`SLOT`] is for the
    /// first gloas epoch. The head state carries the fork record
    /// `upgrade_to_gloas` leaves at that boundary.
    fn at_the_gloas_fork() -> Self {
        let config = ForkName::ALL
            .into_iter()
            .filter(|&fork| fork < ForkName::Gloas)
            .fold(chain_config(), |config, fork| {
                config.with_fork_epoch(fork, 0)
            })
            .with_fork_epoch(ForkName::Gloas, compute_epoch_at_slot(SLOT));
        let mut state = chain_state();
        *state.fork_mut() = Fork {
            previous_version: config.fork_version(ForkName::Fulu),
            current_version: config.fork_version(ForkName::Gloas),
            epoch: compute_epoch_at_slot(SLOT),
        };
        Self::build(config, state, HEAD_SLOT)
    }

    /// The epoch before gloas, as a node is through all of it: gloas starts at
    /// epoch 2, and the head is a fulu state at slot 32, the first of epoch 1,
    /// whose proposer lookahead already holds epoch 2's proposers. The head
    /// block's parent is the genesis block, slots 1 to 31 having been skipped,
    /// so that is also the block that fixed epoch 2's shuffling (slot 31).
    fn before_the_gloas_fork() -> Self {
        let gloas_epoch = compute_epoch_at_slot(HEAD_SLOT) + 1;
        let config = ForkName::ALL
            .into_iter()
            .filter(|&fork| fork < ForkName::Gloas)
            .fold(chain_config(), |config, fork| {
                config.with_fork_epoch(fork, 0)
            })
            .with_fork_epoch(ForkName::Gloas, gloas_epoch);
        let mut state = with_signing_validators_at(ForkName::Fulu, 64);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let genesis_root = genesis_block().message_hash_tree_root();
        let BeaconState::Fulu(inner) = &mut state else {
            unreachable!("built as fulu")
        };
        assert_eq!(inner.slot, HEAD_SLOT);
        inner.proposer_lookahead = lookahead.try_into().unwrap();
        inner.latest_block_header.slot = inner.slot;
        for slot in 0..HEAD_SLOT as usize {
            inner.block_roots[slot] = genesis_root;
        }
        Self::build(config, state, HEAD_SLOT)
    }

    /// The head block on `state` and `config`, on a clock where `clock_slot`
    /// is running.
    fn build(config: Config, state: BeaconState, clock_slot: u64) -> Self {
        let backend = Arc::new(InMemoryBackend::default());
        Self::build_on(backend, config, state, clock_slot)
    }

    /// [`World::build`] with the store on `backend`.
    fn build_on(
        backend: Arc<dyn StorageBackend>,
        config: Config,
        state: BeaconState,
        clock_slot: u64,
    ) -> Self {
        let genesis = genesis_block_on(&config);
        let genesis_root = genesis.message_hash_tree_root();
        let block = block_on(
            &config,
            state.slot(),
            genesis_root,
            H256::repeat_byte(0x01),
            H256::repeat_byte(0x02),
            0,
        );
        // The root a block built on this state names as its parent.
        let mut header = state.latest_block_header().clone();
        header.state_root = state.hash_tree_root();
        let head_root = header.hash_tree_root();
        let mut store = beacon_store_with_head_block_on(
            backend,
            state.clone(),
            config.clone(),
            block,
            head_root,
            clock_slot,
        );
        store.insert_signed_block(genesis_root, genesis).unwrap();
        store.insert_state(genesis_root, state.clone()).unwrap();
        Self {
            config,
            store,
            state,
            head_root,
            market: SharedBuilderMarket::default(),
            network: Arc::default(),
            fee_recipients: FeeRecipients::default(),
            graffiti_client_versions: true,
        }
    }

    fn app(&self, engine: Option<&FakeEngine>) -> Router {
        let p2p: RpcToP2PRef = self.network.clone();
        produce_routes()
            .merge(bids::routes())
            .merge(proposer_preferences::routes())
            .with_state(self.store.clone())
            .layer(Extension(p2p))
            .layer(Extension(
                proposer_preferences::PreferencesInFlight::default(),
            ))
            .layer(Extension(engine.map(|engine| engine.client.clone())))
            .layer(Extension(ethlambda_blockchain::SyncStatusController::new(
                ethlambda_blockchain::metrics::SyncStatus::Synced,
            )))
            .layer(Extension(SharedPayloadAttestationPool::default()))
            .layer(Extension(SharedSyncCommitteePool::default()))
            .layer(Extension(crate::beacon::graffiti::OwnVersion {
                version: Arc::new(ethlambda_engine::types::ClientVersionV1 {
                    code: "LA".to_string(),
                    name: "ethlambda".to_string(),
                    version: "ethlambda/test".to_string(),
                    commit: "0x3c4d7e8f".to_string(),
                }),
                in_graffiti: self.graffiti_client_versions,
            }))
            .layer(Extension(self.market.clone()))
            .layer(Extension(self.fee_recipients.clone()))
            .layer(Extension(CustodyColumns::default()))
    }

    fn advanced(&self) -> BeaconState {
        advance_to_slot(&self.state, SLOT, &self.config).unwrap()
    }

    /// What `produceBlockV4` reads off the chain for [`SLOT`].
    fn prepared(&self) -> Prepared {
        prepare(
            &self.store,
            &self.market,
            SLOT,
            randao_reveal(&self.advanced()),
            RandaoVerification::Verify,
        )
        .unwrap()
    }

    /// A bid of builder 0 on the parent payload `produceBlockV4` builds on,
    /// signed under the builder domain, at the gas limit the proposer targets.
    fn bid(&self, value: u64, fee_recipient: ExecutionAddress) -> SignedExecutionPayloadBid {
        let gas_limit = self.prepared().inputs.target_gas_limit;
        self.bid_with_gas_limit(value, fee_recipient, gas_limit)
    }

    /// [`World::bid`] at `gas_limit`.
    fn bid_with_gas_limit(
        &self,
        value: u64,
        fee_recipient: ExecutionAddress,
        gas_limit: u64,
    ) -> SignedExecutionPayloadBid {
        let prepared = self.prepared();
        // The requests the builder's payload carries, as the slot's fork's
        // container: the two forks' empty lists have different roots.
        let execution_requests_root = match prepared.state.fork_name() {
            ForkName::Heze => heze::ExecutionRequests::default().hash_tree_root(),
            _ => ExecutionRequests::default().hash_tree_root(),
        };
        let message = ExecutionPayloadBid {
            parent_block_hash: prepared.inputs.head_block_hash,
            parent_block_root: prepared.head_root,
            block_hash: H256::repeat_byte(0xb1),
            prev_randao: prepared.inputs.prev_randao,
            fee_recipient,
            gas_limit,
            builder_index: 0,
            slot: SLOT,
            value,
            execution_payment: 0,
            blob_kzg_commitments: Default::default(),
            execution_requests_root,
        };
        let domain = get_domain(&prepared.state, DOMAIN_BEACON_BUILDER, None);
        let signing_root = compute_signing_root(message.hash_tree_root(), domain);
        SignedExecutionPayloadBid {
            message,
            signature: sign_as_builder(signing_root),
        }
    }

    /// The proposer's preferences for [`SLOT`], signed with its key.
    pub(crate) fn preferences(
        &self,
        fee_recipient: ExecutionAddress,
        gas: u64,
    ) -> SignedProposerPreferences {
        self.preferences_by(self.prepared().proposer, fee_recipient, gas)
    }

    /// Preferences naming `validator`, signed with that validator's key.
    fn preferences_by(
        &self,
        validator: u64,
        fee_recipient: ExecutionAddress,
        gas: u64,
    ) -> SignedProposerPreferences {
        let dependent_root = dependent_root_at(&self.state, self.head_root, SLOT)
            .expect("the head's chain gives the slot a dependent root");
        let message = ProposerPreferences {
            dependent_root,
            proposal_slot: SLOT,
            validator_index: validator,
            fee_recipient,
            target_gas_limit: gas,
        };
        // The proposal epoch's fork version off the schedule, as the spec's
        // `get_signed_proposer_preferences` signs and the gossip rule verifies.
        let domain =
            ethlambda_state_transition::beacon::gossip::proposer_preferences::proposer_preferences_domain(
                &self.config,
                self.state.genesis_validators_root(),
                compute_epoch_at_slot(SLOT),
            );
        let signing_root = compute_signing_root(message.hash_tree_root(), domain);
        SignedProposerPreferences {
            signature: sign_for(validator as usize, signing_root),
            message,
        }
    }

    /// `fee_recipient` as the proposer's, as `prepare_beacon_proposer` names
    /// it: what a bid must pay when no preferences are held.
    fn prepare_proposer(&self, fee_recipient: ExecutionAddress) {
        self.fee_recipients
            .insert(self.prepared().proposer, fee_recipient);
    }

    /// Preferences recorded straight into the market, without the gossip rules.
    fn prime_preferences(&self, fee_recipient: ExecutionAddress, gas: u64) {
        let signed = self.preferences(fee_recipient, gas);
        assert!(self.market.record_preferences(signed, HEAD_SLOT));
    }

    /// `bid` pooled as gossip would have pooled it: a bid passes the gossip
    /// rules only once the payload it extends is known, which is also where
    /// production reads that payload's gas limit from when the chain does not
    /// name it, as none of the stored blocks of [`World::build`] does.
    fn prime_bid(&self, bid: &SignedExecutionPayloadBid) {
        self.reveal_parent_payload();
        assert!(self.market.record_bid(bid.clone()));
    }

    /// The parent payload bids are judged against becomes known to gossip, as
    /// its envelope arriving would make it.
    fn reveal_parent_payload(&self) {
        self.record_parent_payload(30_000_000);
    }

    /// The builder market records a payload under the hash of the one bids
    /// are judged against, at `gas_limit`, as recording any envelope claiming
    /// that hash would: an envelope of the head's fork, for the head block.
    fn record_parent_payload(&self, gas_limit: u64) {
        let prepared = self.prepared();
        let envelope = envelope_on(
            &self.config,
            self.head_root,
            HEAD_SLOT,
            prepared.inputs.head_block_hash,
            gas_limit,
        );
        self.market.record_signed_envelope(&envelope);
    }

    /// [`Self::reveal_parent_payload`], with the payload verified too, as the
    /// gossip rules ask of a bid's parent payload: the envelope of a block at
    /// slot 1, off the head's chain.
    fn verify_parent_payload(&mut self) {
        self.reveal_parent_payload();
        let parent_hash = self.prepared().inputs.head_block_hash;
        let genesis_root = genesis_block_on(&self.config).message_hash_tree_root();
        let revealer = self.block_at(1, genesis_root, H256::ZERO, parent_hash, 30_000_000);
        let root = revealer.message_hash_tree_root();
        self.store.insert_signed_block(root, revealer).unwrap();
        let envelope = envelope_on(&self.config, root, 1, parent_hash, 30_000_000);
        self.store.insert_verified_payload(1, &envelope);
    }

    /// The latest bid of the head state: gloas's and heze's alike.
    fn state_bid(&self) -> ExecutionPayloadBid {
        self.state
            .gloas_family()
            .expect("a gloas or heze head state")
            .latest_execution_payload_bid
            .clone()
    }

    /// A block at `slot` as this world's schedule makes it ([`block_on`]).
    fn block_at(
        &self,
        slot: u64,
        parent_root: H256,
        parent_block_hash: H256,
        block_hash: H256,
        gas_limit: u64,
    ) -> SignedBeaconBlock {
        block_on(
            &self.config,
            slot,
            parent_root,
            parent_block_hash,
            block_hash,
            gas_limit,
        )
    }

    /// [`World::proposing_on`] with the chain behind the head as the head
    /// state says it is: the head block builds on the payload the state's bid
    /// names as its parent, which the block before it committed to and
    /// revealed at [`PARENT_PAYLOAD_GAS_LIMIT`] (its envelope verified and
    /// stored). The head is pinned to its empty branch, so `produceBlockV4`
    /// extends that payload. With `decoy`, a block between the two commits to
    /// that same payload hash, on it, at another gas limit, and reveals
    /// nothing: a bid `process_execution_payload_bid` refuses, so only a store
    /// that holds one anyway shows that the chain's answer is the verified
    /// envelope's.
    fn with_verified_parent_payload(schedule: Schedule, decoy: bool) -> Self {
        Self::with_verified_parent_payload_and_empty_blocks(schedule, decoy, 0).0
    }

    /// [`World::with_verified_parent_payload`] with, below the head, `empty`
    /// more blocks that build on the parent payload and commit to a payload
    /// never revealed, as blocks on an empty branch do. Also the root of the
    /// block that revealed the parent payload.
    fn with_verified_parent_payload_and_empty_blocks(
        schedule: Schedule,
        decoy: bool,
        empty: u64,
    ) -> (Self, H256) {
        let backend = Arc::new(InMemoryBackend::default());
        Self::with_verified_parent_payload_on(backend, schedule, decoy, empty)
    }

    /// [`World::with_verified_parent_payload_and_empty_blocks`] with the store
    /// on `backend`.
    fn with_verified_parent_payload_on(
        backend: Arc<dyn StorageBackend>,
        schedule: Schedule,
        decoy: bool,
        empty: u64,
    ) -> (Self, H256) {
        let mut world = Self::build_on(backend, schedule.config(), schedule.head_state(), SLOT);
        let state_bid = world.state_bid();
        let parent_hash = state_bid.parent_block_hash;

        let genesis_root = genesis_block_on(&world.config).message_hash_tree_root();
        let revealer = world.block_at(
            1,
            genesis_root,
            H256::ZERO,
            parent_hash,
            PARENT_PAYLOAD_GAS_LIMIT,
        );
        let revealer_root = revealer.message_hash_tree_root();
        world
            .store
            .insert_signed_block(revealer_root, revealer)
            .unwrap();
        let envelope = envelope_on(
            &world.config,
            revealer_root,
            1,
            parent_hash,
            PARENT_PAYLOAD_GAS_LIMIT,
        );
        world.store.insert_verified_payload(1, &envelope);
        // And `VALID`, as the chain actor records a verified envelope's
        // verdict: the head builds on this payload, and a head on a payload
        // not yet `VALID` is optimistic, which production refuses to build on.
        world.store.insert_beacon_block_payload_status(
            revealer_root,
            1,
            ethlambda_types::beacon::fork_choice::PayloadStatusEnum::Valid,
        );

        let mut head_parent = revealer_root;
        let mut slot = 1;
        if decoy {
            slot += 1;
            let decoy = world.block_at(slot, head_parent, parent_hash, parent_hash, 31_000_000);
            head_parent = decoy.message_hash_tree_root();
            world.store.insert_signed_block(head_parent, decoy).unwrap();
            // It commits to the parent payload's hash, so the head's flag
            // reads that payload's verdict off it: `VALID` too.
            world.store.insert_beacon_block_payload_status(
                head_parent,
                slot,
                ethlambda_types::beacon::fork_choice::PayloadStatusEnum::Valid,
            );
        }
        for _ in 0..empty {
            slot += 1;
            let block = world.block_at(slot, head_parent, parent_hash, UNREVEALED, 31_000_000);
            head_parent = block.message_hash_tree_root();
            world.store.insert_signed_block(head_parent, block).unwrap();
        }
        assert!(slot < HEAD_SLOT, "the blocks fit below the head");
        let head = world.block_at(
            HEAD_SLOT,
            head_parent,
            parent_hash,
            state_bid.block_hash,
            state_bid.gas_limit,
        );
        world
            .store
            .insert_signed_block(world.head_root, head)
            .unwrap();
        world
            .store
            .set_head_payload_status(world.head_root, PayloadStatus::Empty);
        assert_eq!(world.prepared().inputs.head_block_hash, parent_hash);
        (world, revealer_root)
    }
}

/// The gas limit [`World::with_verified_parent_payload`]'s parent payload was
/// revealed at.
const PARENT_PAYLOAD_GAS_LIMIT: u64 = 30_000_000;

/// The payload a block on an empty branch committed to and never revealed.
const UNREVEALED: H256 = H256::repeat_byte(0x66);

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }
}

async fn send(app: &Router, request: Request<Body>) -> Reply {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    Reply {
        status,
        headers,
        body,
    }
}

fn address(byte: u8) -> ExecutionAddress {
    ExecutionAddress::repeat_byte(byte)
}

// ---------------------------------------------------------------------------
// produceBlockV4
// ---------------------------------------------------------------------------

fn builder_config(min_bid: u64, factor: u64) -> String {
    format!(r#"{{"min_bid":"{min_bid}","builder_boost_factor":"{factor}","builders":[]}}"#)
}

fn produce_request(
    world: &World,
    include_payload: bool,
    config: &str,
    accept_ssz: bool,
) -> Request<Body> {
    let reveal = randao_reveal(&world.advanced());
    let mut request = Request::post(format!(
        "/eth/v4/validator/blocks/{SLOT}?randao_reveal=0x{}&include_payload={include_payload}",
        hex::encode(reveal.0)
    ))
    .header("eth-consensus-version", world.slot_fork().as_str())
    .header("content-type", "application/json");
    if accept_ssz {
        request = request.header("accept", "application/octet-stream");
    }
    request.body(Body::from(config.to_string())).unwrap()
}

async fn produce(
    world: &World,
    engine: Option<&FakeEngine>,
    include_payload: bool,
    config: &str,
) -> Reply {
    send(
        &world.app(engine),
        produce_request(world, include_payload, config, false),
    )
    .await
}

/// A request for [`SLOT`] carrying `reveal` and `flag` (a raw query suffix such
/// as `&skip_randao_verification`), with a self-built bare block wanted back.
fn produce_request_with(reveal: BlsSignature, flag: &str) -> Request<Body> {
    Request::post(format!(
        "/eth/v4/validator/blocks/{SLOT}?randao_reveal=0x{}&include_payload=false{flag}",
        hex::encode(reveal.0)
    ))
    .header("eth-consensus-version", "gloas")
    .header("content-type", "application/json")
    .body(Body::from(builder_config(0, 100)))
    .unwrap()
}

/// The bid the produced block commits to, from a JSON response either way: a
/// bare block, or contents carrying it.
fn produced_block_bid(reply: &Reply) -> ExecutionPayloadBid {
    let data = &reply.json()["data"];
    let block = if data.get("block").is_some() {
        &data["block"]
    } else {
        data
    };
    serde_json::from_value(block["body"]["signed_execution_payload_bid"]["message"].clone())
        .expect("a gloas block carries its bid")
}

fn self_built(reply: &Reply) -> bool {
    produced_block_bid(reply).builder_index == BUILDER_INDEX_SELF_BUILD
}

/// On either fork, a bid paying the proposer's recipient at its target gas
/// limit and worth more than the local payload is the block's, returned bare
/// as the slot's fork's container.
#[tokio::test]
async fn a_bid_worth_more_than_the_local_payload_is_built_on_and_returned_bare() {
    for schedule in BOTH_FORKS {
        let world = World::proposing_on(schedule);
        let fork = world.slot_fork().as_str();
        world.prepare_proposer(address(0xcc));
        let engine = fake_engine(GWEI, false).await;
        let bid = world.bid(5, address(0xcc));
        world.prime_bid(&bid);

        // Factor 100 weights both sides evenly: 5 gwei against 1 gwei.
        let reply = produce(&world, Some(&engine), true, &builder_config(0, 100)).await;

        assert_eq!(
            reply.status,
            StatusCode::OK,
            "{schedule:?}: {}",
            String::from_utf8_lossy(&reply.body)
        );
        assert_eq!(produced_block_bid(&reply), bid.message, "{schedule:?}");
        // `include_payload=true` still comes back bare: the builder reveals.
        let json = reply.json();
        assert_eq!(json["execution_payload_included"], false, "{schedule:?}");
        assert_eq!(json["version"], fork, "{schedule:?}");
        assert!(json["data"].get("execution_payload_envelope").is_none());
        assert_eq!(reply.headers["eth-execution-payload-included"], "false");
        assert_eq!(
            reply.headers["eth-execution-payload-value"],
            (5 * GWEI).to_string().as_str()
        );
        assert_eq!(reply.headers["eth-consensus-block-value"], "0");
        assert_eq!(reply.headers["eth-consensus-version"], fork, "{schedule:?}");
        assert!(reply.headers.get("eth-builder-url").is_none());
    }
}

/// The schedules [`BOTH_FORKS`] names put the slot in the fork they name.
#[test]
fn each_schedule_builds_its_slot_in_its_own_fork() {
    for (schedule, fork) in [
        (Schedule::Gloas, ForkName::Gloas),
        (Schedule::Heze, ForkName::Heze),
        (Schedule::HezeAtTheHead, ForkName::Heze),
    ] {
        let world = World::proposing_on(schedule);
        assert_eq!(world.slot_fork(), fork, "{schedule:?}");
        assert_eq!(world.state.fork_name(), fork, "{schedule:?}");
        assert_eq!(world.prepared().state.fork_name(), fork, "{schedule:?}");
        let head = world.store.get_signed_block(&world.head_root).unwrap();
        assert_eq!(head.unwrap().fork_name(), fork, "{schedule:?}");
    }
}

#[tokio::test]
async fn a_bid_won_block_is_served_as_ssz_too() {
    let world = World::proposing();
    world.prepare_proposer(address(0xcc));
    let engine = fake_engine(GWEI, false).await;
    let bid = world.bid(5, address(0xcc));
    world.prime_bid(&bid);

    let reply = send(
        &world.app(Some(&engine)),
        produce_request(&world, false, &builder_config(0, 100), true),
    )
    .await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers["eth-execution-payload-included"], "false");
    let block = BeaconBlock::from_ssz_bytes(&reply.body).unwrap();
    assert_eq!(block.body.signed_execution_payload_bid, bid);
}

/// A self-built production for [`SLOT`] with a graffiti of its own, so each
/// builds a block of its own, wanted back bare as SSZ. `flag` is a raw query
/// suffix such as `&skip_randao_verification`.
fn graffiti_production(reveal: BlsSignature, flag: &str, graffiti: usize) -> Request<Body> {
    Request::post(format!(
        "/eth/v4/validator/blocks/{SLOT}?randao_reveal=0x{}&include_payload=false&graffiti=0x{:02x}{}{flag}",
        hex::encode(reveal.0),
        graffiti,
        "00".repeat(31)
    ))
    .header("eth-consensus-version", "gloas")
    .header("content-type", "application/json")
    .header("accept", "application/octet-stream")
    .body(Body::from(builder_config(0, 100)))
    .unwrap()
}

fn produced_root(reply: &Reply) -> H256 {
    BeaconBlock::from_ssz_bytes(&reply.body)
        .unwrap()
        .hash_tree_root()
}

/// A gloas block's graffiti names both clients, unless the operator opted out:
/// then it is what the validator client sent.
#[tokio::test]
async fn a_gloas_block_names_the_clients_unless_the_operator_opted_out() {
    for graffiti_client_versions in [true, false] {
        let world = World {
            graffiti_client_versions,
            ..World::proposing()
        };
        let engine = fake_engine(GWEI, false).await;
        let app = world.app(Some(&engine));
        let reveal = randao_reveal(&world.advanced());

        let reply = send(&app, graffiti_production(reveal, "", 0x41)).await;
        assert_eq!(reply.status, StatusCode::OK);
        let block = BeaconBlock::from_ssz_bytes(&reply.body).unwrap();
        let mut sent = [0u8; 32];
        sent[0] = 0x41;
        if graffiti_client_versions {
            assert!(block.body.graffiti.0.starts_with(b"A "));
        } else {
            assert_eq!(block.body.graffiti.0, sent);
        }
    }
}

/// The status `GET .../execution_payload_envelopes/{SLOT}/{root}` answers.
async fn envelope_status(app: &Router, root: H256) -> StatusCode {
    let request = Request::get(format!(
        "/eth/v1/validator/execution_payload_envelopes/{SLOT}/{root:?}"
    ))
    .body(Body::empty())
    .unwrap();
    send(app, request).await.status
}

/// Once verified productions fill the payload cache (replays of the reveal,
/// which anyone can make once the proposer's first block of the epoch is
/// gossiped), another verified one is still a 200 and is cached: it evicts
/// the oldest verified production, and every other one is still served.
#[tokio::test]
async fn a_verified_production_past_the_cache_bound_is_served_and_evicts_the_oldest() {
    let world = World::proposing();
    let engine = fake_engine(GWEI, false).await;
    let app = world.app(Some(&engine));
    let reveal = randao_reveal(&world.advanced());

    let mut roots = Vec::new();
    for i in 0..super::MAX_CACHED_PAYLOADS {
        let reply = send(&app, graffiti_production(reveal, "", i)).await;
        assert_eq!(reply.status, StatusCode::OK, "production {i}");
        roots.push(produced_root(&reply));
    }
    let distinct: std::collections::HashSet<_> = roots.iter().collect();
    assert_eq!(
        distinct.len(),
        roots.len(),
        "every production is a block of its own"
    );

    let past_bound = graffiti_production(reveal, "", super::MAX_CACHED_PAYLOADS);
    let reply = send(&app, past_bound).await;
    assert_eq!(reply.status, StatusCode::OK);
    let newest = produced_root(&reply);
    assert_eq!(envelope_status(&app, newest).await, StatusCode::OK);
    assert_eq!(
        envelope_status(&app, roots[0]).await,
        StatusCode::NOT_FOUND,
        "the oldest made room"
    );
    for root in &roots[1..] {
        assert_eq!(
            envelope_status(&app, *root).await,
            StatusCode::OK,
            "{root:?} is still served"
        );
    }
}

/// Unverified productions (`skip_randao_verification`, which anyone may ask
/// for) filling the payload cache do not keep a proposer whose reveal
/// verifies out, and the ones that follow do not evict its production: they
/// only rotate among themselves.
#[tokio::test]
async fn unverified_productions_cannot_crowd_out_a_verified_one() {
    use ethlambda_state_transition::beacon::bls::G2_POINT_AT_INFINITY;

    let world = World::proposing();
    let engine = fake_engine(GWEI, false).await;
    // One router for every request, so they all share its cache.
    let app = world.app(Some(&engine));
    let infinity = BlsSignature(G2_POINT_AT_INFINITY);
    let skip = "&skip_randao_verification";

    let mut unverified = Vec::new();
    for i in 0..super::MAX_CACHED_PAYLOADS {
        let reply = send(&app, graffiti_production(infinity, skip, i)).await;
        assert_eq!(reply.status, StatusCode::OK, "unverified production {i}");
        unverified.push(produced_root(&reply));
    }

    let reveal = randao_reveal(&world.advanced());
    let reply = send(
        &app,
        graffiti_production(reveal, "", super::MAX_CACHED_PAYLOADS),
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let honest = produced_root(&reply);
    assert_eq!(envelope_status(&app, honest).await, StatusCode::OK);
    assert_eq!(
        envelope_status(&app, unverified[0]).await,
        StatusCode::NOT_FOUND,
        "the oldest unverified production made room"
    );
    assert_eq!(envelope_status(&app, unverified[1]).await, StatusCode::OK);

    // A second flood, every request a block of its own, rotates the first
    // one out entirely and leaves the verified production served.
    let mut flood = Vec::new();
    for i in 1..=super::MAX_CACHED_PAYLOADS {
        let graffiti = super::MAX_CACHED_PAYLOADS + i;
        let reply = send(&app, graffiti_production(infinity, skip, graffiti)).await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "unverified production {graffiti}"
        );
        flood.push(produced_root(&reply));
    }
    assert_eq!(envelope_status(&app, honest).await, StatusCode::OK);
    for root in &unverified {
        assert_eq!(
            envelope_status(&app, *root).await,
            StatusCode::NOT_FOUND,
            "{root:?} was rotated out"
        );
    }
    assert_eq!(
        envelope_status(&app, flood[0]).await,
        StatusCode::NOT_FOUND,
        "the flood's own oldest made room for its last"
    );
    for root in &flood[1..] {
        assert_eq!(envelope_status(&app, *root).await, StatusCode::OK);
    }
}

#[tokio::test]
async fn nothing_is_cached_for_a_bid_block_and_a_self_build_envelope_for_it_is_refused() {
    let world = World::proposing();
    world.prepare_proposer(address(0xcc));
    let engine = fake_engine(GWEI, false).await;
    world.prime_bid(&world.bid(5, address(0xcc)));
    let app = world.app(Some(&engine));
    let reply = send(
        &app,
        produce_request(&world, false, &builder_config(0, 100), true),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    let block = BeaconBlock::from_ssz_bytes(&reply.body).unwrap();
    let root = block.hash_tree_root();

    // No envelope was cached for the block.
    let reply = send(
        &app,
        Request::get(format!(
            "/eth/v1/validator/execution_payload_envelopes/{SLOT}/{root:?}"
        ))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);

    // The block is imported; the proposer's self-build envelope for it names
    // a different builder than the bid, so it is refused.
    let mut store = world.store.clone();
    let post = post_state(&world.advanced(), &block);
    store
        .insert_signed_block(
            root,
            SignedBeaconBlock::Gloas(
                ethlambda_types::beacon::containers::gloas::SignedBeaconBlock {
                    message: block,
                    signature: Default::default(),
                },
            ),
        )
        .unwrap();
    store.insert_state(root, post).unwrap();
    let mut envelope = crate::test_utils::gloas_envelope(root, SLOT);
    envelope.message.builder_index = BUILDER_INDEX_SELF_BUILD;
    let request = Request::post("/eth/v1/beacon/execution_payload_envelopes")
        .header("eth-consensus-version", "gloas")
        .header("eth-blob-data-included", "false")
        .header("content-type", crate::SSZ_CONTENT_TYPE)
        .body(Body::from(SignedExecutionPayloadEnvelope::to_ssz(
            &envelope,
        )))
        .unwrap();
    let reply = send(&app, request).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        reply.json()["message"],
        "the envelope does not fulfill the block's bid"
    );
    assert!(world.network.envelopes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_local_payload_wins_ties_a_zero_factor_a_floor_and_an_override() {
    // (local value in wei, should_override, min_bid in gwei, factor)
    let cases = [
        // 5 gwei each side at factor 100: a tie.
        (5 * GWEI, false, 0, 100),
        // Factor 0 prefers the local payload.
        (1, false, 0, 0),
        // The bid is below the config's floor.
        (1, false, 6, u64::MAX),
        // The engine insists on its own payload.
        (1, true, 0, u64::MAX),
    ];
    for (local_wei, should_override, min_bid, factor) in cases {
        let world = World::proposing();
        world.prepare_proposer(address(0xcc));
        let engine = fake_engine(local_wei, should_override).await;
        world.prime_bid(&world.bid(5, address(0xcc)));

        let reply = produce(
            &world,
            Some(&engine),
            true,
            &builder_config(min_bid, factor),
        )
        .await;

        assert_eq!(
            reply.status,
            StatusCode::OK,
            "{local_wei} {min_bid} {factor}"
        );
        assert!(
            self_built(&reply),
            "{local_wei} {should_override} {min_bid} {factor}"
        );
        assert_eq!(reply.json()["execution_payload_included"], true);
        assert_eq!(reply.headers["eth-execution-payload-included"], "true");
        assert!(
            reply.json()["data"]
                .get("execution_payload_envelope")
                .is_some()
        );
    }
}

#[tokio::test]
async fn a_bid_wins_when_the_local_build_is_below_it_by_one_unit_of_weight() {
    // 1e9 wei is 1 gwei: a tie at factor 100. One wei less and the bid wins.
    for (local_wei, bid_wins) in [(GWEI, false), (GWEI - 1, true)] {
        let world = World::proposing();
        world.prepare_proposer(address(0xcc));
        let engine = fake_engine(local_wei, false).await;
        world.prime_bid(&world.bid(1, address(0xcc)));

        let reply = produce(&world, Some(&engine), false, &builder_config(0, 100)).await;

        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(self_built(&reply), !bid_wins, "{local_wei}");
    }
}

#[tokio::test]
async fn without_an_execution_client_a_viable_bid_is_still_a_503() {
    let world = World::proposing();
    world.prepare_proposer(address(0xcc));
    let bid = world.bid(5, address(0xcc));
    world.prime_bid(&bid);
    // Nothing has validated the chain the block would be built on, whoever
    // brings the payload, and however strongly the request prefers a bid.
    for config in [builder_config(0, 0), builder_config(0, u64::MAX)] {
        let reply = produce(&world, None, true, &config).await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            reply.json()["message"],
            "no execution client configured to build a payload with"
        );
    }

    // The same request on a node with one, which fails to build: the bid is
    // built on.
    let reply = produce(&world, Some(&dead_engine()), true, &builder_config(0, 0)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(produced_block_bid(&reply), bid.message);
}

#[tokio::test]
async fn a_failed_local_build_falls_back_to_a_viable_bid() {
    let world = World::proposing();
    world.prepare_proposer(address(0xcc));
    let engine = dead_engine();
    let reply = produce(&world, Some(&engine), true, &builder_config(0, 0)).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);

    let bid = world.bid(5, address(0xcc));
    world.prime_bid(&bid);
    // Even a factor of 0 takes the bid when there is nothing to prefer.
    let reply = produce(&world, Some(&engine), true, &builder_config(0, 0)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(produced_block_bid(&reply), bid.message);

    // A bid under the floor is not viable.
    let reply = produce(&world, Some(&engine), true, &builder_config(6, 100)).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
}

/// What production answers on an optimistic head.
const OPTIMISTIC_HEAD: &str = "the head's execution payload has not been validated yet";

/// An optimistic node must not propose, on its own payload or a builder's
/// (`optimistic-sync.md`): production refuses an optimistic head with a `503`
/// before it builds or takes a bid. From gloas on the head is the node fork
/// choice picked, so a FULL head is optimistic while its own payload is, and
/// the same block as an EMPTY head is not.
#[tokio::test]
async fn an_optimistic_full_head_is_a_503_even_with_a_pooled_bid() {
    use ethlambda_types::beacon::fork_choice::PayloadStatusEnum;
    let mut world = World::proposing();
    world.prepare_proposer(address(0xcc));
    let bid = world.bid(5, address(0xcc));
    world.prime_bid(&bid);
    world.store.insert_beacon_block_payload_status(
        world.head_root,
        HEAD_SLOT,
        PayloadStatusEnum::Syncing,
    );

    // With no local payload to be had, the bid alone would be built on.
    world
        .store
        .set_head_payload_status(world.head_root, PayloadStatus::Full);
    let reply = produce(&world, Some(&dead_engine()), true, &builder_config(0, 0)).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.json()["message"], OPTIMISTIC_HEAD);

    world
        .store
        .set_head_payload_status(world.head_root, PayloadStatus::Empty);
    let reply = produce(&world, Some(&dead_engine()), true, &builder_config(0, 0)).await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(produced_block_bid(&reply), bid.message);
}

/// An EMPTY head rests on the payload its block builds on: while that
/// payload is not `VALID`, production is a `503`, a pooled bid
/// notwithstanding.
#[tokio::test]
async fn an_empty_head_on_an_unvalidated_parent_payload_is_a_503_even_with_a_pooled_bid() {
    use ethlambda_types::beacon::fork_choice::PayloadStatusEnum;
    for schedule in EVERY_SCHEDULE {
        let backend = Arc::new(InMemoryBackend::default());
        let (mut world, revealer) =
            World::with_verified_parent_payload_on(backend, schedule, false, 0);
        world.prepare_proposer(address(0xcc));
        let bid = world.bid(5, address(0xcc));
        world.prime_bid(&bid);
        let reply = produce(&world, Some(&dead_engine()), true, &builder_config(0, 0)).await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "{schedule:?}: {}",
            String::from_utf8_lossy(&reply.body)
        );
        assert_eq!(produced_block_bid(&reply), bid.message);

        world
            .store
            .insert_beacon_block_payload_status(revealer, 1, PayloadStatusEnum::Syncing);
        let reply = produce(&world, Some(&dead_engine()), true, &builder_config(0, 0)).await;
        assert_eq!(
            reply.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{schedule:?}"
        );
        assert_eq!(reply.json()["message"], OPTIMISTIC_HEAD);
    }
}

/// A FULL head whose own payload is `VALID` is not optimistic, though the
/// verdict on the payload its block builds on lags: that `VALID` vouches for
/// the chain through it. Production goes past the check (here on to the
/// head's envelope, which a FULL head is built on and this world does not
/// hold), where the EMPTY node of the same head is refused.
#[test]
fn a_full_head_whose_own_payload_is_valid_is_not_refused_as_optimistic() {
    use ethlambda_types::beacon::fork_choice::PayloadStatusEnum;
    for schedule in EVERY_SCHEDULE {
        let backend = Arc::new(InMemoryBackend::default());
        let (mut world, revealer) =
            World::with_verified_parent_payload_on(backend, schedule, false, 0);
        let reveal = randao_reveal(&world.advanced());
        world
            .store
            .insert_beacon_block_payload_status(revealer, 1, PayloadStatusEnum::Syncing);
        world.store.insert_beacon_block_payload_status(
            world.head_root,
            HEAD_SLOT,
            PayloadStatusEnum::Valid,
        );
        let refusal = |world: &World| {
            prepare(
                &world.store,
                &world.market,
                SLOT,
                reveal,
                RandaoVerification::Verify,
            )
            .err()
        };
        let optimistic = |refusal: &Option<crate::beacon::ApiError>| {
            matches!(
                refusal,
                Some(crate::beacon::ApiError::ServiceUnavailable(message)) if *message == OPTIMISTIC_HEAD
            )
        };

        world
            .store
            .set_head_payload_status(world.head_root, PayloadStatus::Full);
        let full = refusal(&world);
        assert!(!optimistic(&full), "{schedule:?}: {full:?}");

        world
            .store
            .set_head_payload_status(world.head_root, PayloadStatus::Empty);
        let empty = refusal(&world);
        assert!(optimistic(&empty), "{schedule:?}: {empty:?}");
    }
}

#[tokio::test]
async fn bids_that_do_not_fit_the_slot_are_left_to_the_local_payload() {
    // Each would win on value (factor MAX against a 1 wei local build).
    type Change = fn(&mut ExecutionPayloadBid);
    let mismatches: [(&str, Change); 3] = [
        ("randao", |bid| bid.prev_randao = H256::repeat_byte(0x99)),
        ("parent hash", |bid| {
            bid.parent_block_hash = H256::repeat_byte(0x98)
        }),
        ("parent root", |bid| {
            bid.parent_block_root = H256::repeat_byte(0x97)
        }),
    ];
    for (name, change) in mismatches {
        let world = World::proposing();
        world.prepare_proposer(address(0xcc));
        let engine = fake_engine(1, false).await;
        let mut bid = world.bid(5, address(0xcc));
        change(&mut bid.message);
        // Re-signing is beside the point: the pool is keyed on the fields that
        // changed, and a bid that does not match never reaches a block.
        world.reveal_parent_payload();
        world.market.record_bid(bid);

        let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;

        assert_eq!(reply.status, StatusCode::OK, "{name}");
        assert!(self_built(&reply), "{name}");
    }
}

#[tokio::test]
async fn a_bid_paying_someone_other_than_the_preferred_recipient_is_skipped() {
    for schedule in BOTH_FORKS {
        let world = World::proposing_on(schedule);
        let engine = fake_engine(1, false).await;
        world.prime_preferences(address(0xaa), 30_000_000);
        world.prime_bid(&world.bid(5, address(0xcc)));

        let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;

        assert_eq!(reply.status, StatusCode::OK, "{schedule:?}");
        assert!(self_built(&reply), "{schedule:?}");
    }
}

#[tokio::test]
async fn a_bid_paying_the_preferred_recipient_is_taken() {
    for schedule in BOTH_FORKS {
        let world = World::proposing_on(schedule);
        let engine = fake_engine(1, false).await;
        world.prime_preferences(address(0xaa), 30_000_000);
        let bid = world.bid(5, address(0xaa));
        world.prime_bid(&bid);

        let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;

        assert_eq!(reply.status, StatusCode::OK, "{schedule:?}");
        assert_eq!(produced_block_bid(&reply), bid.message, "{schedule:?}");
    }
}

/// Without preferences, a bid must still pay the proposer's own fee recipient
/// (consensus-specs #5916): here the one `prepare_beacon_proposer` named.
#[tokio::test]
async fn without_preferences_a_bid_must_pay_the_prepared_fee_recipient() {
    for schedule in BOTH_FORKS {
        for (fee_recipient, taken) in [(address(0xcc), false), (address(0xbb), true)] {
            let world = World::proposing_on(schedule);
            let engine = fake_engine(1, false).await;
            world.prepare_proposer(address(0xbb));
            let bid = world.bid(5, fee_recipient);
            world.prime_bid(&bid);

            let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;

            let case = format!("{schedule:?} {fee_recipient:?}");
            assert_eq!(reply.status, StatusCode::OK, "{case}");
            assert_eq!(!self_built(&reply), taken, "{case}");
            if taken {
                assert_eq!(produced_block_bid(&reply), bid.message, "{case}");
            }
        }
    }
}

/// With neither preferences nor a `prepare_beacon_proposer` recipient, the
/// proposer's fee recipient is `--fallback-fee-recipient`'s: the local build
/// is asked to pay it, and a bid must pay it to be taken.
#[tokio::test]
async fn without_preferences_or_a_prepared_recipient_a_bid_must_pay_the_fallback_fee_recipient() {
    for schedule in BOTH_FORKS {
        for (fee_recipient, taken) in [(address(0xcc), false), (address(0xdd), true)] {
            let mut world = World::proposing_on(schedule);
            world.fee_recipients = FeeRecipients::with_fallback(Some(address(0xdd)));
            let engine = fake_engine(1, false).await;
            let bid = world.bid(5, fee_recipient);
            world.prime_bid(&bid);

            let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;

            let case = format!("{schedule:?} {fee_recipient:?}");
            assert_eq!(reply.status, StatusCode::OK, "{case}");
            assert_eq!(
                engine.requested()["suggestedFeeRecipient"],
                format!("0x{}", "dd".repeat(20)),
                "{case}"
            );
            assert_eq!(!self_built(&reply), taken, "{case}");
            if taken {
                assert_eq!(produced_block_bid(&reply), bid.message, "{case}");
            }
        }
    }
}

/// The fee recipient is read once per production: a `prepare_beacon_proposer`
/// call landing while the execution client builds (here, as it is asked to
/// start) moves neither the recipient the local payload pays nor the one bids
/// are held to. A bid paying the recipient the build was asked for is taken,
/// and one paying the newly named recipient is not.
#[tokio::test]
async fn bids_are_held_to_the_fee_recipient_the_local_build_was_asked_to_pay() {
    for schedule in BOTH_FORKS {
        for (fee_recipient, taken) in [(address(0xaa), true), (address(0xbb), false)] {
            let world = World::proposing_on(schedule);
            world.prepare_proposer(address(0xaa));
            let proposer = world.prepared().proposer;
            let fee_recipients = world.fee_recipients.clone();
            let engine = fake_engine_on_build(1, false, move || {
                fee_recipients.insert(proposer, address(0xbb));
            })
            .await;
            let bid = world.bid(5, fee_recipient);
            world.prime_bid(&bid);

            let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;

            let case = format!("{schedule:?} {fee_recipient:?}");
            assert_eq!(reply.status, StatusCode::OK, "{case}");
            assert_eq!(
                world.fee_recipients.prepared(proposer),
                Some(address(0xbb)),
                "{case}"
            );
            assert_eq!(
                engine.requested()["suggestedFeeRecipient"],
                format!("0x{}", "aa".repeat(20)),
                "{case}"
            );
            assert_eq!(!self_built(&reply), taken, "{case}");
            if taken {
                assert_eq!(produced_block_bid(&reply), bid.message, "{case}");
            }
        }
    }
}

/// The gas limit a bid steps from is the parent payload's: with that payload
/// unknown to this node, no bid can be checked against the proposer's target,
/// so none is taken.
#[tokio::test]
async fn no_bid_is_taken_on_a_parent_payload_this_node_does_not_know() {
    for schedule in BOTH_FORKS {
        let world = World::proposing_on(schedule);
        let engine = fake_engine(1, false).await;
        world.prepare_proposer(address(0xcc));
        // Pooled without the parent payload ever being revealed.
        assert!(world.market.record_bid(world.bid(5, address(0xcc))));

        let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;
        assert_eq!(reply.status, StatusCode::OK, "{schedule:?}");
        assert!(self_built(&reply), "{schedule:?}");

        // Revealed, the same bid wins.
        world.reveal_parent_payload();
        let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;
        assert_eq!(reply.status, StatusCode::OK, "{schedule:?}");
        assert!(!self_built(&reply), "{schedule:?}");
    }
}

/// The parent payload's gas limit, by block hash: the chain's when it names
/// the payload, else, when the chain does not hold it, the builder market's
/// record of it, else unknown. On heze too, the advanced state's latest bid
/// names the head's own payload.
#[test]
fn the_parent_gas_limit_comes_from_the_chain_and_the_known_payload_only_without_it() {
    for schedule in BOTH_FORKS {
        let world = World::proposing_on(schedule);
        let mut prepared = world.prepared();
        assert_eq!(
            prepared.state.fork_name(),
            world.slot_fork(),
            "{schedule:?}"
        );
        let state_bid = prepared
            .state
            .gloas_family()
            .expect("a gloas or heze state")
            .latest_execution_payload_bid
            .clone();
        // `chain_state` builds on the empty branch: the payload the build
        // extends is not the one the state's latest bid is for, and no stored
        // block of `World::build` commits to it, so the chain does not name it.
        assert_ne!(prepared.inputs.head_block_hash, state_bid.block_hash);
        assert_eq!(
            prepared.parent_payload_gas_limit,
            ParentPayloadGasLimit::Absent,
            "{schedule:?}"
        );
        assert_eq!(
            super::parent_payload_gas_limit(&world.market, &prepared),
            None,
            "{schedule:?}"
        );
        world.reveal_parent_payload();
        assert_eq!(
            super::parent_payload_gas_limit(&world.market, &prepared),
            Some(30_000_000),
            "{schedule:?}"
        );

        // Built on the head's full payload, the state's latest bid names it,
        // and a market entry recorded under its hash at another gas limit does
        // not replace it.
        prepared.inputs.head_block_hash = state_bid.block_hash;
        prepared.parent_payload_gas_limit = super::verified_parent_payload_gas_limit(
            &world.store,
            &prepared.state,
            prepared.head_root,
            state_bid.block_hash,
        )
        .unwrap();
        assert_eq!(
            prepared.parent_payload_gas_limit,
            ParentPayloadGasLimit::Verified(state_bid.gas_limit),
            "{schedule:?}"
        );
        let poisoned = SharedBuilderMarket::default();
        poisoned.record_signed_envelope(&envelope_on(
            &world.config,
            world.head_root,
            HEAD_SLOT,
            state_bid.block_hash,
            31_000_000,
        ));
        assert_eq!(
            super::parent_payload_gas_limit(&poisoned, &prepared),
            Some(state_bid.gas_limit),
            "{schedule:?}"
        );
    }
}

/// The head's chain names the parent payload on the empty branch: the block
/// whose verified envelope revealed it, passing over a stored block whose bid
/// commits to the same hash but revealed nothing. A state bid for its own
/// parent block hash names no payload, since the hash cannot say which branch
/// the build is on. The state transition refuses both bids; these are the
/// answers for a store or state holding one anyway. Heze blocks, envelopes and
/// states answer as gloas's do, a heze head over gloas blocks included.
#[test]
fn the_chain_names_the_parent_payload_its_verified_envelope_revealed() {
    for schedule in EVERY_SCHEDULE {
        for decoy in [false, true] {
            let case = format!("{schedule:?} {decoy}");
            let world = World::with_verified_parent_payload(schedule, decoy);
            let prepared = world.prepared();
            assert_eq!(
                prepared.parent_payload_gas_limit,
                ParentPayloadGasLimit::Verified(PARENT_PAYLOAD_GAS_LIMIT),
                "{case}"
            );

            let parent_hash = prepared.inputs.head_block_hash;
            let mut state = prepared.state.clone();
            {
                let family = state.gloas_family_mut().expect("a gloas or heze state");
                family.latest_execution_payload_bid.block_hash = parent_hash;
                family.latest_execution_payload_bid.gas_limit = 31_000_000;
            }
            assert_eq!(
                super::verified_parent_payload_gas_limit(
                    &world.store,
                    &state,
                    prepared.head_root,
                    parent_hash
                )
                .unwrap(),
                ParentPayloadGasLimit::Verified(PARENT_PAYLOAD_GAS_LIMIT),
                "{case}"
            );
        }
    }
}

/// A pre-gloas block's own payload is the parent payload when it has the
/// hash: the fulu-to-gloas boundary, where the first gloas blocks build on
/// the last fulu payload. The walk ends at the first pre-gloas block either
/// way, every payload before it being older than its own, whichever fork the
/// head above it is.
#[test]
fn the_chain_names_a_pre_gloas_parent_payload_by_its_own_hash() {
    use ethlambda_types::beacon::containers::electra;
    for schedule in BOTH_FORKS {
        let parent_hash = World::proposing_on(schedule)
            .prepared()
            .inputs
            .head_block_hash;
        for (fulu_hash, named) in [
            (
                parent_hash,
                ParentPayloadGasLimit::Verified(PARENT_PAYLOAD_GAS_LIMIT),
            ),
            (H256::repeat_byte(0x55), ParentPayloadGasLimit::Absent),
        ] {
            let mut world = World::proposing_on(schedule);
            let mut body = electra::BeaconBlockBody::empty();
            body.execution_payload.block_hash = fulu_hash;
            body.execution_payload.gas_limit = PARENT_PAYLOAD_GAS_LIMIT;
            let fulu = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
                message: electra::BeaconBlock {
                    slot: 1,
                    proposer_index: 0,
                    parent_root: H256::ZERO,
                    state_root: H256::ZERO,
                    body,
                },
                signature: Default::default(),
            });
            let fulu_root = fulu.message_hash_tree_root();
            world.store.insert_signed_block(fulu_root, fulu).unwrap();
            // Its payload `VALID`: the empty head's flag reads the fulu
            // block's payload, the latest below it, and production refuses an
            // optimistic head.
            world.store.record_execution_verdict(
                fulu_root,
                ethlambda_storage::beacon_api_index::ExecutionVerdict::Valid,
            );
            let state_bid = world.state_bid();
            let head = world.block_at(
                HEAD_SLOT,
                fulu_root,
                parent_hash,
                state_bid.block_hash,
                state_bid.gas_limit,
            );
            world
                .store
                .insert_signed_block(world.head_root, head)
                .unwrap();
            world
                .store
                .set_head_payload_status(world.head_root, PayloadStatus::Empty);

            assert_eq!(
                world.prepared().parent_payload_gas_limit,
                named,
                "{schedule:?} {fulu_hash:?}"
            );
        }
    }
}

/// A builder market entry recorded under the parent payload's hash at another
/// gas limit (what an envelope claiming that hash used to leave there) cannot
/// move the gas limit bids are checked against off the one the chain names:
/// with the parent at 30M and the target at 30M, a 30M bid is taken, and the
/// step towards that target from a claimed 31M parent is not, with or without
/// a stored block committing to the same hash in between.
#[tokio::test]
async fn a_market_entry_under_the_parent_hash_cannot_move_the_gas_limit_bids_step_from() {
    // `is_gas_limit_target_compatible(31M, _, 30M)` holds only here.
    let step_from_claimed = 31_000_000 - (31_000_000 / 1024 - 1);
    for schedule in EVERY_SCHEDULE {
        for decoy in [false, true] {
            for (gas_limit, taken) in [(30_000_000, true), (step_from_claimed, false)] {
                let case = format!("{schedule:?} {decoy} {gas_limit}");
                let world = World::with_verified_parent_payload(schedule, decoy);
                let engine = fake_engine(1, false).await;
                world.prepare_proposer(address(0xaa));
                world.record_parent_payload(31_000_000);
                assert_eq!(world.prepared().inputs.target_gas_limit, 30_000_000);
                let bid = world.bid_with_gas_limit(5, address(0xaa), gas_limit);
                assert!(world.market.record_bid(bid));

                let reply =
                    produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;

                assert_eq!(reply.status, StatusCode::OK, "{case}");
                assert_eq!(!self_built(&reply), taken, "{case}");
            }
        }
    }
}

/// Blocks that each skipped their payload (the head among them) all build on
/// the payload the block below them revealed, so that is the parent payload,
/// at the gas limit its verified envelope names, however many there are, and
/// a builder market entry under its hash does not replace it.
#[test]
fn the_chain_names_the_parent_payload_below_a_run_of_empty_blocks() {
    for schedule in EVERY_SCHEDULE {
        for empty in [1, 2, 5] {
            let case = format!("{schedule:?} {empty}");
            let (world, _revealer) =
                World::with_verified_parent_payload_and_empty_blocks(schedule, false, empty);
            let prepared = world.prepared();
            assert_eq!(
                prepared.parent_payload_gas_limit,
                ParentPayloadGasLimit::Verified(PARENT_PAYLOAD_GAS_LIMIT),
                "{case}"
            );
            world.record_parent_payload(31_000_000);
            assert_eq!(
                super::parent_payload_gas_limit(&world.market, &prepared),
                Some(PARENT_PAYLOAD_GAS_LIMIT),
                "{case}"
            );
        }
    }
}

/// The walk for the parent payload passes at most [`MAX_PARENT_PAYLOAD_WALK`]
/// blocks: with that many empty blocks above the one that revealed it the
/// chain still names it, and with one more the walk stops short. The gas limit
/// bids step from is then unknown, so no bid is taken: the builder market's
/// entry under the parent hash does not stand in for a payload the chain may
/// still hold. The local build goes ahead.
#[test]
fn the_walk_for_the_parent_payload_stops_at_its_bound_and_no_market_entry_stands_in() {
    for schedule in BOTH_FORKS {
        let (world, revealer_root) =
            World::with_verified_parent_payload_and_empty_blocks(schedule, false, 0);
        let mut prepared = world.prepared();
        let parent_hash = prepared.inputs.head_block_hash;
        world.record_parent_payload(31_000_000);

        // A run of empty blocks on the revealer, its top block standing in for
        // the head.
        let mut store = world.store.clone();
        let mut top = revealer_root;
        let mut run = 0;
        for (run_length, walked, gas_limit) in [
            (
                MAX_PARENT_PAYLOAD_WALK,
                ParentPayloadGasLimit::Verified(PARENT_PAYLOAD_GAS_LIMIT),
                Some(PARENT_PAYLOAD_GAS_LIMIT),
            ),
            (
                MAX_PARENT_PAYLOAD_WALK + 1,
                ParentPayloadGasLimit::WalkLimitReached,
                None,
            ),
        ] {
            while run < run_length {
                run += 1;
                let block =
                    world.block_at(1 + run as u64, top, parent_hash, UNREVEALED, 31_000_000);
                top = block.message_hash_tree_root();
                store.insert_signed_block(top, block).unwrap();
            }
            let case = format!("{schedule:?} {run_length}");
            let answer =
                super::verified_parent_payload_gas_limit(&store, &prepared.state, top, parent_hash)
                    .unwrap();
            assert_eq!(answer, walked, "{case}");
            prepared.parent_payload_gas_limit = answer;
            assert_eq!(
                super::parent_payload_gas_limit(&world.market, &prepared),
                gas_limit,
                "{case}"
            );
        }
    }
}

/// A bid's gas limit must be what the EIP-1559 step from the parent payload's
/// allows towards the proposer's target (consensus-specs #5916).
/// `chain_state`'s parent payload is at 30M, so a 30M target leaves exactly
/// 30M, and 31M is out. `preferences` names where the target comes from: the
/// preferences when held, else the self-build's, the parent bid's.
async fn assert_the_gas_limit_must_meet_the_target(preferences: bool) {
    for schedule in BOTH_FORKS {
        for (gas_limit, taken) in [(31_000_000, false), (30_000_000, true)] {
            let world = World::proposing_on(schedule);
            let engine = fake_engine(1, false).await;
            if preferences {
                world.prime_preferences(address(0xaa), 30_000_000);
            } else {
                world.prepare_proposer(address(0xaa));
            }
            assert_eq!(world.prepared().inputs.target_gas_limit, 30_000_000);
            let bid = world.bid_with_gas_limit(5, address(0xaa), gas_limit);
            world.prime_bid(&bid);

            let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;

            let case = format!("{schedule:?} {gas_limit}");
            assert_eq!(reply.status, StatusCode::OK, "{case}");
            assert_eq!(!self_built(&reply), taken, "{case}");
        }
    }
}

#[tokio::test]
async fn a_bid_whose_gas_limit_misses_the_preferences_target_is_skipped() {
    assert_the_gas_limit_must_meet_the_target(true).await;
}

#[tokio::test]
async fn without_preferences_a_bid_whose_gas_limit_misses_the_parent_gas_limit_is_skipped() {
    assert_the_gas_limit_must_meet_the_target(false).await;
}

/// A proposer whose fee recipient this node does not know (no preferences, no
/// `prepare_beacon_proposer`, no `--fallback-fee-recipient`) takes no bid: the
/// zero address the self-build falls back to is not the proposer's recipient,
/// so no bid can be shown to pay it. Prepared explicitly, the zero address is.
#[tokio::test]
async fn a_proposer_whose_fee_recipient_is_unknown_takes_no_bid() {
    for schedule in BOTH_FORKS {
        for prepared in [false, true] {
            let world = World::proposing_on(schedule);
            let engine = fake_engine(1, false).await;
            if prepared {
                world.prepare_proposer(ExecutionAddress::ZERO);
            }
            world.prime_bid(&world.bid(5, ExecutionAddress::ZERO));

            let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;

            let case = format!("{schedule:?} {prepared}");
            assert_eq!(reply.status, StatusCode::OK, "{case}");
            assert_eq!(self_built(&reply), !prepared, "{case}");
        }
    }
}

#[tokio::test]
async fn the_self_build_takes_its_fee_recipient_and_gas_target_from_the_preferences() {
    for schedule in BOTH_FORKS {
        let world = World::proposing_on(schedule);
        let engine = fake_engine(GWEI, false).await;
        let proposer = world.prepared().proposer;
        world.fee_recipients.insert(proposer, address(0xbb));
        world.prime_preferences(address(0xaa), 31_000_000);

        let reply = produce(&world, Some(&engine), true, &builder_config(0, 0)).await;

        assert_eq!(reply.status, StatusCode::OK, "{schedule:?}");
        let requested = engine.requested();
        assert_eq!(
            requested["suggestedFeeRecipient"],
            format!("0x{}", "aa".repeat(20)),
            "{schedule:?}"
        );
        assert_eq!(
            requested["targetGasLimit"],
            format!("0x{:x}", 31_000_000u64),
            "{schedule:?}"
        );
        // The payload the engine built carries them into the block's bid.
        let bid = produced_block_bid(&reply);
        assert_eq!(bid.fee_recipient, address(0xaa), "{schedule:?}");
        assert_eq!(bid.gas_limit, 31_000_000, "{schedule:?}");
    }
}

#[tokio::test]
async fn without_preferences_the_self_build_falls_back_to_the_prepared_recipient_and_parent_gas() {
    for schedule in BOTH_FORKS {
        let world = World::proposing_on(schedule);
        let engine = fake_engine(GWEI, false).await;
        let proposer = world.prepared().proposer;
        world.fee_recipients.insert(proposer, address(0xbb));

        let reply = produce(&world, Some(&engine), true, &builder_config(0, 0)).await;

        assert_eq!(reply.status, StatusCode::OK, "{schedule:?}");
        let requested = engine.requested();
        assert_eq!(
            requested["suggestedFeeRecipient"],
            format!("0x{}", "bb".repeat(20)),
            "{schedule:?}"
        );
        // The parent bid's gas limit, which is what `chain_state` gives it.
        assert_eq!(
            requested["targetGasLimit"],
            format!("0x{:x}", 30_000_000u64),
            "{schedule:?}"
        );

        // Neither, and no `--fallback-fee-recipient`: the zero address.
        let world = World::proposing_on(schedule);
        let engine = fake_engine(GWEI, false).await;
        let reply = produce(&world, Some(&engine), true, &builder_config(0, 0)).await;
        assert_eq!(reply.status, StatusCode::OK, "{schedule:?}");
        assert!(self_built(&reply), "{schedule:?}");
        assert_eq!(
            engine.requested()["suggestedFeeRecipient"],
            format!("0x{}", "00".repeat(20)),
            "{schedule:?}"
        );
    }
}

#[tokio::test]
async fn preferences_of_another_validator_are_not_the_proposers() {
    let world = World::proposing();
    let engine = fake_engine(GWEI, false).await;
    let proposer = world.prepared().proposer;
    let other = (proposer + 1) % 64;
    let stranger = world.preferences_by(other, address(0xaa), 31_000_000);
    assert!(world.market.record_preferences(stranger, HEAD_SLOT));

    produce(&world, Some(&engine), true, &builder_config(0, 0)).await;

    let requested = engine.requested();
    assert_eq!(
        requested["suggestedFeeRecipient"],
        format!("0x{}", "00".repeat(20))
    );
    assert_eq!(
        requested["targetGasLimit"],
        format!("0x{:x}", 30_000_000u64)
    );
}

#[tokio::test]
async fn the_existing_error_paths_are_unchanged() {
    let world = World::proposing();
    let app = world.app(None);
    // A pre-existing client sends the empty local-preferred config.
    let reply = send(
        &app,
        produce_request(&world, true, &builder_config(0, 0), false),
    )
    .await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    let reply = send(&app, produce_request(&world, true, "not a config", false)).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.json()["message"], "the body is not a BuilderConfig");
}

/// A validator client asks once its slot has started. Ahead of that, here a
/// whole slot early, the slot is refused before the head state is advanced
/// to it, and before the missing execution client is noticed.
#[tokio::test]
async fn a_slot_that_has_not_started_is_refused() {
    let world = World::new();
    let reply = produce(&world, None, false, &builder_config(0, 100)).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.json()["message"], "the slot has not started yet");
}

// ---------------------------------------------------------------------------
// POST execution_payload_bids
// ---------------------------------------------------------------------------

fn bid_request(bid: &SignedExecutionPayloadBid) -> Request<Body> {
    Request::post("/eth/v1/beacon/execution_payload_bids")
        .header("eth-consensus-version", "gloas")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(bid).unwrap()))
        .unwrap()
}

/// A world where a bid of builder 0 passes every rule: the preferences for the
/// slot are cached and the parent payload is verified.
fn world_ready_for_bids() -> World {
    let mut world = World::bidding();
    world.prime_preferences(address(0xaa), 30_000_000);
    world.verify_parent_payload();
    world
}

#[tokio::test]
async fn a_valid_bid_is_pooled_and_published_once() {
    let world = world_ready_for_bids();
    let app = world.app(None);
    let bid = world.bid(5, address(0xaa));

    let reply = send(&app, bid_request(&bid)).await;

    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(*world.network.bids.lock().unwrap(), vec![bid.clone()]);
    assert!(world.market.contains_bid(&bid));

    // An identical resubmission is a success and is not gossiped again.
    let reply = send(&app, bid_request(&bid)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(world.network.bids.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_pooled_bid_resubmitted_is_a_200_without_a_publish() {
    // Needs only the market: the identical bid short-circuits the rules.
    let world = World::new();
    let bid = world.bid(5, address(0xaa));
    world.prime_bid(&bid);

    let reply = send(&world.app(None), bid_request(&bid)).await;

    assert_eq!(reply.status, StatusCode::OK);
    assert!(world.network.bids.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_bid_is_accepted_as_ssz() {
    let world = world_ready_for_bids();
    let bid = world.bid(5, address(0xaa));
    let request = Request::post("/eth/v1/beacon/execution_payload_bids")
        .header("eth-consensus-version", "gloas")
        .header("content-type", crate::SSZ_CONTENT_TYPE)
        .body(Body::from(bid.to_ssz()))
        .unwrap();

    let reply = send(&world.app(None), request).await;

    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(*world.network.bids.lock().unwrap(), vec![bid]);
}

/// #687: a bid whose publish the network actor did not take is never
/// recorded in the market, so the builder's retry is published rather than
/// answered from a record of a bid that never went out.
#[tokio::test]
async fn a_failed_bid_publish_is_never_recorded_and_the_retry_goes_out() {
    let world = world_ready_for_bids();
    let bid = world.bid(5, address(0xaa));
    let app = world.app(None);
    world
        .network
        .fail_publishes
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let reply = send(&app, bid_request(&bid)).await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!world.market.contains_bid(&bid), "never recorded");
    assert_eq!(world.market.bid_count(&bid.message), 0);

    world
        .network
        .fail_publishes
        .store(false, std::sync::atomic::Ordering::Relaxed);
    let reply = send(&app, bid_request(&bid)).await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(*world.network.bids.lock().unwrap(), vec![bid.clone()]);
    assert!(world.market.contains_bid(&bid));
}

/// A failed publish into a full pool changes nothing: the bid it would have
/// outranked is not evicted, no count is taken, the bar is not raised, and
/// the bid is never visible in the market.
#[tokio::test]
async fn a_failed_bid_publish_into_a_full_pool_evicts_and_counts_nothing() {
    use ethlambda_state_transition::beacon::builder_market::MAX_BIDS_PER_PARENT;
    let world = world_ready_for_bids();
    let template = world.bid(1, address(0xaa));
    for builder in 0..MAX_BIDS_PER_PARENT as u64 {
        let mut held = template.clone();
        held.message.builder_index = 1_000 + builder;
        held.message.value = builder + 1;
        world.prime_bid(&held);
    }
    let pooled_before = world.market.bids_for(
        SLOT,
        template.message.parent_block_root,
        template.message.parent_block_hash,
    );
    assert_eq!(pooled_before.len(), MAX_BIDS_PER_PARENT);

    let bid = world.bid(5_000, address(0xaa));
    world
        .network
        .fail_publishes
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let reply = send(&world.app(None), bid_request(&bid)).await;
    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert!(!world.market.contains_bid(&bid));
    assert_eq!(world.market.bid_count(&bid.message), 0);
    assert_eq!(
        world.market.bids_for(
            SLOT,
            template.message.parent_block_root,
            template.message.parent_block_hash,
        ),
        pooled_before,
        "nothing was evicted"
    );
    let mut just_above = template.clone();
    just_above.message.value = MAX_BIDS_PER_PARENT as u64 + 1;
    assert!(
        world.market.check_bid_seen(&just_above.message).is_ok(),
        "the bar was not raised"
    );
}

/// A bid adding a new `(parent, builder)` pair to a slot that already holds
/// as many as the market tracks is refused before it is published: it could
/// never be recorded.
#[tokio::test]
async fn a_bid_for_a_full_slot_is_refused_and_never_published() {
    use ethlambda_state_transition::beacon::builder_market::MAX_SEEN_BID_KEYS_PER_SLOT;
    let world = world_ready_for_bids();
    let template = world.bid(1, address(0xaa));
    for builder in 0..MAX_SEEN_BID_KEYS_PER_SLOT as u64 {
        let mut held = template.clone();
        held.message.builder_index = 1_000 + builder;
        held.message.value = builder + 1;
        world.prime_bid(&held);
    }

    let bid = world.bid(MAX_SEEN_BID_KEYS_PER_SLOT as u64 + 1, address(0xaa));
    let reply = send(&world.app(None), bid_request(&bid)).await;

    assert_eq!(
        reply.status,
        StatusCode::BAD_REQUEST,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert!(
        world.network.bids.lock().unwrap().is_empty(),
        "not published"
    );
    assert!(!world.market.contains_bid(&bid));
}

#[tokio::test]
async fn a_bid_with_a_bad_signature_is_a_400_naming_the_verdict() {
    let world = world_ready_for_bids();
    let mut bid = world.bid(5, address(0xaa));
    bid.signature = BlsSignature::default();

    let reply = send(&world.app(None), bid_request(&bid)).await;

    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.json()["code"], 400);
    assert_eq!(reply.json()["message"], "reject: bad_signature");
    assert!(world.network.bids.lock().unwrap().is_empty());
    assert!(!world.market.contains_bid(&bid));
}

#[tokio::test]
async fn a_bid_for_a_slot_without_preferences_is_a_400() {
    let world = World::bidding();
    world.reveal_parent_payload();
    let bid = world.bid(5, address(0xaa));

    let reply = send(&world.app(None), bid_request(&bid)).await;

    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.json()["message"], "ignore: preferences_unseen");
    assert!(world.network.bids.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_lower_bid_after_a_higher_one_is_refused_and_the_verdict_is_a_400() {
    let world = world_ready_for_bids();
    let app = world.app(None);
    let high = world.bid(9, address(0xaa));
    assert_eq!(send(&app, bid_request(&high)).await.status, StatusCode::OK);
    let mut low = world.bid(5, address(0xaa));
    low.message.builder_index = 0;

    let reply = send(&app, bid_request(&low)).await;

    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(world.network.bids.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_bid_with_a_wrong_header_or_content_type_or_body_is_refused() {
    let world = world_ready_for_bids();
    let app = world.app(None);
    let bid = world.bid(5, address(0xaa));
    let json = serde_json::to_vec(&bid).unwrap();

    let wrong_fork = Request::post("/eth/v1/beacon/execution_payload_bids")
        .header("eth-consensus-version", "fulu")
        .body(Body::from(json.clone()))
        .unwrap();
    assert_eq!(send(&app, wrong_fork).await.status, StatusCode::BAD_REQUEST);

    // The header is required, as the Beacon API specifies.
    let no_fork = Request::post("/eth/v1/beacon/execution_payload_bids")
        .body(Body::from(json.clone()))
        .unwrap();
    assert_eq!(send(&app, no_fork).await.status, StatusCode::BAD_REQUEST);

    let plain = Request::post("/eth/v1/beacon/execution_payload_bids")
        .header("eth-consensus-version", "gloas")
        .header("content-type", "text/plain")
        .body(Body::from(json.clone()))
        .unwrap();
    assert_eq!(
        send(&app, plain).await.status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    let garbage = Request::post("/eth/v1/beacon/execution_payload_bids")
        .header("eth-consensus-version", "gloas")
        .body(Body::from("not a bid"))
        .unwrap();
    assert_eq!(send(&app, garbage).await.status, StatusCode::BAD_REQUEST);
    assert!(world.network.bids.lock().unwrap().is_empty());

    let oversized = Request::post("/eth/v1/beacon/execution_payload_bids")
        .header("eth-consensus-version", "gloas")
        .header("content-type", crate::SSZ_CONTENT_TYPE)
        .body(Body::from(vec![0u8; 196_933]))
        .unwrap();
    assert_eq!(send(&app, oversized).await.status, StatusCode::BAD_REQUEST);

    // With the header the same bid goes out.
    let versioned = Request::post("/eth/v1/beacon/execution_payload_bids")
        .header("eth-consensus-version", "gloas")
        .body(Body::from(json))
        .unwrap();
    assert_eq!(send(&app, versioned).await.status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// POST proposer_preferences
// ---------------------------------------------------------------------------

fn preferences_request(
    preferences: &[SignedProposerPreferences],
    version: Option<&str>,
) -> Request<Body> {
    let mut request = Request::post("/eth/v1/validator/proposer_preferences")
        .header("content-type", "application/json");
    if let Some(version) = version {
        request = request.header("eth-consensus-version", version);
    }
    request
        .body(Body::from(serde_json::to_vec(preferences).unwrap()))
        .unwrap()
}

#[tokio::test]
async fn valid_preferences_are_cached_and_published_once() {
    let world = World::new();
    let app = world.app(None);
    let signed = world.preferences(address(0xaa), 30_000_000);

    let reply = send(
        &app,
        preferences_request(std::slice::from_ref(&signed), Some("gloas")),
    )
    .await;

    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(
        *world.network.proposer_preferences.lock().unwrap(),
        vec![signed.clone()]
    );
    assert_eq!(
        world
            .market
            .preferences(SLOT, signed.message.dependent_root),
        Some(signed.clone())
    );

    // The same again is a success without a second publish.
    let reply = send(&app, preferences_request(&[signed], Some("gloas"))).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(world.network.proposer_preferences.lock().unwrap().len(), 1);
}

/// `serde_json` reading bytes skips a member an entry does not define
/// without checking that it is UTF-8 (RFC 8259, section 8.1). A JSON body is
/// read as text first: valid preferences beside such a member are a JSON
/// `400` that does not quote it, and nothing is cached or published. The same
/// preferences with text in its place go out.
#[tokio::test]
async fn a_preferences_body_that_is_not_utf8_is_refused_and_caches_nothing() {
    let world = World::new();
    let app = world.app(None);
    let signed = world.preferences(address(0xaa), 30_000_000);
    let entry = serde_json::to_string(&signed).unwrap();
    let open = entry
        .strip_suffix('}')
        .expect("signed preferences are a JSON object");
    let request = |payload: &[u8]| {
        let mut body = format!(r#"[{open},"note":""#).into_bytes();
        body.extend_from_slice(payload);
        body.extend_from_slice(br#""}]"#);
        Request::post("/eth/v1/validator/proposer_preferences")
            .header("content-type", "application/json")
            .header("eth-consensus-version", "gloas")
            .body(Body::from(body))
            .unwrap()
    };

    let reply = send(&app, request(b"\xff")).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(!reply.body.contains(&0xff));
    assert_eq!(reply.json()["code"], 400);
    assert_eq!(reply.json()["message"], "invalid request body");
    assert_eq!(
        world
            .market
            .preferences(SLOT, signed.message.dependent_root),
        None
    );
    assert!(
        world
            .network
            .proposer_preferences
            .lock()
            .unwrap()
            .is_empty()
    );

    let reply = send(&app, request(b"text")).await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(
        world
            .market
            .preferences(SLOT, signed.message.dependent_root),
        Some(signed.clone())
    );
    assert_eq!(
        *world.network.proposer_preferences.lock().unwrap(),
        vec![signed]
    );
}

/// `GET /eth/v1/beacon/proposer_preferences` serves what the market holds,
/// filtered by slot and dependent root, in JSON or SSZ.
#[tokio::test]
async fn held_preferences_are_listed_and_filtered() {
    let world = World::new();
    let app = world.app(None);
    let signed = world.preferences(address(0xaa), 30_000_000);
    let reply = send(
        &app,
        preferences_request(std::slice::from_ref(&signed), Some("gloas")),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    // One for a slot the clock has passed, which the market keeps until it
    // next records preferences: not upcoming, so never listed.
    let mut stale = signed.clone();
    stale.message.proposal_slot = HEAD_SLOT - 1;
    assert!(world.market.record_preferences(stale, 0));

    let get = |query: String, accept: &'static str| {
        Request::get(format!("/eth/v1/beacon/proposer_preferences{query}"))
            .header("accept", accept)
            .body(Body::empty())
            .unwrap()
    };
    let json = "application/json";
    let root = format!("0x{}", hex::encode(signed.message.dependent_root.0));

    let reply = send(&app, get(String::new(), json)).await;
    assert_eq!(reply.status, StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body["version"], "gloas");
    assert_eq!(body["data"], serde_json::json!([signed.clone()]));

    let reply = send(
        &app,
        get(format!("?slot={SLOT}&dependent_root={root}"), json),
    )
    .await;
    let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    let reply = send(&app, get(format!("?slot={}", SLOT + 1), json)).await;
    let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    assert!(body["data"].as_array().unwrap().is_empty());

    let reply = send(&app, get(String::new(), "application/octet-stream")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, signed.to_ssz());

    for bad in ["?slot=soon", "?dependent_root=0x1234"] {
        let reply = send(&app, get(bad.to_string(), json)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

/// The validator client's own path for a proposal at `slot`, end to end
/// against `world`'s node: it reads the proposer duty and its v2
/// `dependent_root` from the served duties route, signs with
/// `SigningContext::sign_proposer_preferences`, and posts through
/// `HttpBeaconNode` under the fork of the preference's slot, as
/// `PreferencesService` does. The post succeeding means the route's run of the
/// gossip rules (`validate`) accepted it; this also checks that the market
/// holds it and that it went out. Returns it with the proposer's key.
async fn submit_as_the_validator_client(
    world: &World,
    slot: u64,
) -> (SignedProposerPreferences, BlsPubkey) {
    use ethlambda_blockchain::{SyncStatusController, metrics::SyncStatus};
    use ethlambda_validator::{
        beacon_node::{BeaconNodeApi as _, dto::parse_pubkey, http::HttpBeaconNode},
        keys::ValidatorStore,
        signing::SigningContext,
    };

    let duties_routes = crate::beacon::validator::routes()
        .with_state(world.store.clone())
        .layer(Extension(SyncStatusController::new(SyncStatus::Synced)));
    let router = world.app(None).merge(duties_routes);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    let client = HttpBeaconNode::new(format!("http://{bound}")).unwrap();

    // The duty and the dependent root the way the validator client reads them.
    let proposal_epoch = compute_epoch_at_slot(slot);
    let duties = client
        .proposer_duties_v2(proposal_epoch)
        .await
        .expect("the node serves v2 proposer duties");
    let duty = duties
        .duties
        .iter()
        .find(|duty| duty.slot == slot)
        .expect("the slot has a proposer");
    let proposer = duty.validator_index;
    let message = ProposerPreferences {
        dependent_root: duties.dependent_root,
        proposal_slot: slot,
        validator_index: proposer,
        fee_recipient: address(0xaa),
        target_gas_limit: 30_000_000,
    };

    let mut keys = ValidatorStore::new();
    let pubkey = keys
        .insert_secret("test", &secret_key_for(proposer as usize).to_bytes())
        .expect("the test secret is a valid key");
    assert_eq!(
        pubkey,
        parse_pubkey(&duty.pubkey).expect("the duty names a key"),
        "the test registry's key for the proposer"
    );
    let keys = tokio::sync::RwLock::new(keys);
    let context = SigningContext::new(world.config.clone(), world.state.genesis_validators_root());
    let signature = context
        .sign_proposer_preferences(&keys, &pubkey, &message)
        .await
        .expect("signs");
    let signed = SignedProposerPreferences { message, signature };

    let fork = world.config.fork_at_epoch(proposal_epoch);
    client
        .submit_proposer_preferences(fork, std::slice::from_ref(&signed))
        .await
        .expect("the node accepts what the validator client signed");

    assert_eq!(
        *world.network.proposer_preferences.lock().unwrap(),
        vec![signed.clone()]
    );
    assert_eq!(
        world
            .market
            .preferences(slot, signed.message.dependent_root),
        Some(signed.clone())
    );
    (signed, pubkey)
}

/// The validator client's preference passes this node's gossip rules. That
/// pins the duties route's dependent root as the one the preference must
/// carry, and the JSON the client posts as the one the route decodes. This
/// world has gloas at epoch 0, so no fork boundary is involved; the next test
/// has one.
#[tokio::test]
async fn preferences_signed_by_the_validator_client_pass_this_nodes_gossip_rules() {
    submit_as_the_validator_client(&World::new(), SLOT).await;
}

/// The same across a fulu-to-gloas boundary, for a slot in the first gloas
/// epoch: the one case where the fork of the proposal's epoch (gloas, what
/// consensus-specs since v1.7.0-beta.4 signs and verifies with) and the fork
/// of the epoch before it (fulu, beta.2's gossip rule) differ.
///
/// The signature is also checked against the two domains directly, so the
/// test says which one the client used rather than only that this node
/// accepted it: gloas's version, which consensus-specs since v1.7.0-beta.4
/// and this node's rule demand, and not fulu's, which that rule refuses.
#[tokio::test]
async fn a_first_gloas_epoch_preference_from_the_validator_client_passes_this_nodes_gossip_rules() {
    let world = World::at_the_gloas_fork();
    let proposal_epoch = compute_epoch_at_slot(SLOT);
    assert_eq!(
        world.config.fork_at_epoch(proposal_epoch - 1),
        ForkName::Fulu
    );
    assert_eq!(world.config.fork_at_epoch(proposal_epoch), ForkName::Gloas);

    let (signed, pubkey) = submit_as_the_validator_client(&world, SLOT).await;

    let verifies_under = |fork| {
        let domain = compute_domain(
            DOMAIN_PROPOSER_PREFERENCES,
            world.config.fork_version(fork),
            world.state.genesis_validators_root(),
        );
        let root = compute_signing_root(signed.message.hash_tree_root(), domain);
        bls::verify(&pubkey, root, &signed.signature)
    };
    assert!(verifies_under(ForkName::Gloas), "the proposal epoch's fork");
    assert!(!verifies_under(ForkName::Fulu), "not the epoch before it");
}

/// The same a whole epoch earlier, while this node's head is still fulu: at a
/// real fork every preference for the first gloas epoch is signed and sent in
/// the epoch before it, so the gossip rules run on a fulu head. The duty, the
/// dependent root and the proposer come out of fulu's proposer lookahead, and
/// the preference goes out for the first slot of gloas.
#[tokio::test]
async fn a_first_gloas_epoch_preference_passes_this_nodes_gossip_rules_on_a_fulu_head() {
    let world = World::before_the_gloas_fork();
    assert!(matches!(world.state, BeaconState::Fulu(_)), "a fulu head");
    let gloas_epoch = compute_epoch_at_slot(HEAD_SLOT) + 1;
    assert_eq!(world.config.fork_at_epoch(gloas_epoch - 1), ForkName::Fulu);
    assert_eq!(world.config.fork_at_epoch(gloas_epoch), ForkName::Gloas);

    let first_gloas_slot = compute_start_slot_at_epoch(gloas_epoch);
    let (signed, _) = submit_as_the_validator_client(&world, first_gloas_slot).await;
    assert_eq!(
        signed.message.dependent_root,
        genesis_block().message_hash_tree_root(),
        "the block at slot 31, the genesis one on this chain"
    );
}

#[tokio::test]
async fn cached_preferences_resubmitted_are_a_200_without_a_publish() {
    // Needs only the market: an identical entry stops at the rules' first,
    // `AlreadySeen`, and is then a success.
    let world = World::new();
    let signed = world.preferences(address(0xaa), 30_000_000);
    assert!(world.market.record_preferences(signed.clone(), HEAD_SLOT));

    let reply = send(
        &world.app(None),
        preferences_request(&[signed], Some("gloas")),
    )
    .await;

    assert_eq!(reply.status, StatusCode::OK);
    assert!(
        world
            .network
            .proposer_preferences
            .lock()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn different_preferences_for_a_held_key_fail_with_their_position() {
    let world = World::new();
    let first = world.preferences(address(0xaa), 30_000_000);
    let second = world.preferences(address(0xbb), 30_000_000);

    let reply = send(
        &world.app(None),
        preferences_request(&[first.clone(), second], Some("gloas")),
    )
    .await;

    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let json = reply.json();
    assert_eq!(json["code"], 400);
    assert_eq!(json["failures"].as_array().unwrap().len(), 1);
    assert_eq!(json["failures"][0]["index"], 1);
    assert_eq!(json["failures"][0]["message"], "ignore: already_seen");
    // The first still went out.
    assert_eq!(
        *world.network.proposer_preferences.lock().unwrap(),
        vec![first]
    );
}

#[tokio::test]
async fn preferences_by_the_wrong_proposer_or_signer_fail_and_the_rest_still_go_out() {
    let world = World::new();
    let proposer = world.prepared().proposer;
    let wrong_proposer = world.preferences_by((proposer + 1) % 64, address(0xaa), 30_000_000);
    let mut bad_signature = world.preferences(address(0xaa), 30_000_000);
    bad_signature.signature = BlsSignature::default();
    let good = world.preferences(address(0xcc), 30_000_000);

    let reply = send(
        &world.app(None),
        preferences_request(
            &[wrong_proposer, bad_signature, good.clone()],
            Some("gloas"),
        ),
    )
    .await;

    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let json = reply.json();
    let failures: Vec<(u64, String)> = json["failures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|failure| {
            (
                failure["index"].as_u64().unwrap(),
                failure["message"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        failures,
        vec![
            (0, "reject: wrong_proposer".to_string()),
            (1, "reject: bad_signature".to_string()),
        ]
    );
    assert_eq!(
        *world.network.proposer_preferences.lock().unwrap(),
        vec![good]
    );
}

#[tokio::test]
async fn preferences_are_accepted_as_an_ssz_list_and_the_header_may_be_fulu() {
    let world = World::new();
    let signed = world.preferences(address(0xaa), 30_000_000);
    let request = Request::post("/eth/v1/validator/proposer_preferences")
        .header("content-type", crate::SSZ_CONTENT_TYPE)
        .header("eth-consensus-version", "fulu")
        .body(Body::from(vec![signed.clone()].to_ssz()))
        .unwrap();

    let reply = send(&world.app(None), request).await;

    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(
        *world.network.proposer_preferences.lock().unwrap(),
        vec![signed]
    );
}

#[tokio::test]
async fn preferences_with_a_bad_header_type_body_or_count_are_refused() {
    let world = World::new();
    let app = world.app(None);
    let signed = world.preferences(address(0xaa), 30_000_000);

    for version in ["electra", "nonsense"] {
        let reply = send(
            &app,
            preferences_request(std::slice::from_ref(&signed), Some(version)),
        )
        .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{version}");
    }
    let plain = Request::post("/eth/v1/validator/proposer_preferences")
        .header("content-type", "text/plain")
        .header("eth-consensus-version", "gloas")
        .body(Body::from("[]"))
        .unwrap();
    assert_eq!(
        send(&app, plain).await.status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    let garbage = Request::post("/eth/v1/validator/proposer_preferences")
        .header("eth-consensus-version", "gloas")
        .body(Body::from("not json"))
        .unwrap();
    assert_eq!(send(&app, garbage).await.status, StatusCode::BAD_REQUEST);

    // One over the list bound is refused before any entry is looked at.
    let many =
        vec![signed; ethlambda_state_transition::beacon::preset::proposer_lookahead_length() + 1];
    let reply = send(&app, preferences_request(&many, Some("gloas"))).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(
        world
            .network
            .proposer_preferences
            .lock()
            .unwrap()
            .is_empty()
    );
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

/// Every new route answers something other than a 500 through the layer set
/// the production server applies, `builder_preferences` among them: without
/// its required `Eth-Consensus-Version` it is the endpoint's own 400.
#[tokio::test]
async fn the_new_routes_are_wired_with_the_production_layers() {
    use ethlambda_blockchain::{SyncStatusController, metrics::SyncStatus};

    let world = World::new();
    let router =
        crate::build_beacon_api_router(world.store.clone(), "ethlambda/test", "peer".into())
            .layer(Extension(SyncStatusController::new(SyncStatus::Synced)))
            .layer(Extension::<RpcToP2PRef>(world.network.clone()))
            .layer(Extension(SharedPayloadAttestationPool::default()))
            .layer(Extension(SharedSyncCommitteePool::default()))
            .layer(Extension(crate::beacon::graffiti::OwnVersion {
                version: Arc::new(ethlambda_engine::types::ClientVersionV1 {
                    code: "LA".to_string(),
                    name: "ethlambda".to_string(),
                    version: "ethlambda/test".to_string(),
                    commit: "0x3c4d7e8f".to_string(),
                }),
                in_graffiti: true,
            }))
            .layer(Extension(world.market.clone()))
            .layer(Extension(CustodyColumns::default()))
            .layer(Extension(FeeRecipients::default()))
            .layer(Extension(None::<EngineClient>));

    for (uri, body) in [
        ("/eth/v1/beacon/execution_payload_bids", "{}"),
        ("/eth/v1/validator/proposer_preferences", "[]"),
        ("/eth/v1/beacon/states/head/builders", ""),
    ] {
        let reply = send(&router, Request::post(uri).body(Body::from(body)).unwrap()).await;
        assert_ne!(reply.status, StatusCode::INTERNAL_SERVER_ERROR, "{uri}");
        assert_ne!(reply.status, StatusCode::NOT_FOUND, "{uri}");
    }
    let reply = send(
        &router,
        Request::post("/eth/v1/validator/builder_preferences")
            .body(Body::from("[]"))
            .unwrap(),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_infinity_reveal_is_produced_only_when_the_flag_skips_its_verification() {
    use ethlambda_state_transition::beacon::bls::G2_POINT_AT_INFINITY;

    let world = World::proposing();
    let engine = fake_engine(GWEI, false).await;
    let app = world.app(Some(&engine));
    let infinity = BlsSignature(G2_POINT_AT_INFINITY);

    for flag in ["&skip_randao_verification=", "&skip_randao_verification"] {
        let reply = send(&app, produce_request_with(infinity, flag)).await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "{flag}: {}",
            String::from_utf8_lossy(&reply.body)
        );
        assert_eq!(
            reply.json()["data"]["body"]["randao_reveal"],
            format!("0x{}", hex::encode(G2_POINT_AT_INFINITY)),
            "{flag}"
        );
    }

    // Without the flag the same reveal is the caller's mistake, as before.
    let reply = send(&app, produce_request_with(infinity, "")).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.json()["message"], "invalid randao_reveal");
}

// ---------------------------------------------------------------------------
// Event stream: what the POST endpoints accept is announced
// ---------------------------------------------------------------------------

/// The events a router layered with the bus published, in order, as
/// `{topic, body}`.
fn drained(rx: &mut ethlambda_blockchain::EventReceiver) -> Vec<serde_json::Value> {
    std::iter::from_fn(|| rx.try_recv().ok())
        .map(|event| {
            serde_json::json!({
                "topic": event.topic().as_str(),
                "body": serde_json::to_value(&event).unwrap(),
            })
        })
        .collect()
}

#[tokio::test]
async fn an_accepted_bid_is_announced_once_in_its_version_wrapper() {
    let events = ethlambda_blockchain::EventBus::new(8);
    let mut rx = events.subscribe();
    let world = world_ready_for_bids();
    let app = world.app(None).layer(Extension(events));
    let bid = world.bid(5, address(0xaa));

    let reply = send(&app, bid_request(&bid)).await;
    assert_eq!(reply.status, StatusCode::OK);
    // The identical bid again is answered without a publish, and so without
    // an event.
    let reply = send(&app, bid_request(&bid)).await;
    assert_eq!(reply.status, StatusCode::OK);

    let emitted = drained(&mut rx);
    assert_eq!(emitted.len(), 1, "{emitted:?}");
    assert_eq!(emitted[0]["topic"], "execution_payload_bid");
    assert_eq!(emitted[0]["body"]["version"], "gloas");
    assert_eq!(
        emitted[0]["body"]["data"],
        serde_json::to_value(&bid).unwrap()
    );
}

#[tokio::test]
async fn a_refused_bid_is_not_announced() {
    let events = ethlambda_blockchain::EventBus::new(8);
    let mut rx = events.subscribe();
    let world = world_ready_for_bids();
    let app = world.app(None).layer(Extension(events));
    let mut bid = world.bid(5, address(0xaa));
    bid.signature = BlsSignature::default();

    let reply = send(&app, bid_request(&bid)).await;

    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(drained(&mut rx).is_empty());
}

#[tokio::test]
async fn accepted_preferences_are_announced() {
    let events = ethlambda_blockchain::EventBus::new(8);
    let mut rx = events.subscribe();
    let world = World::new();
    let app = world.app(None).layer(Extension(events));
    let signed = world.preferences(address(0xaa), 30_000_000);

    let reply = send(
        &app,
        preferences_request(std::slice::from_ref(&signed), Some("gloas")),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);

    let emitted = drained(&mut rx);
    assert_eq!(emitted.len(), 1, "{emitted:?}");
    assert_eq!(emitted[0]["topic"], "proposer_preferences");
    assert_eq!(emitted[0]["body"]["version"], "gloas");
    assert_eq!(
        emitted[0]["body"]["data"],
        serde_json::to_value(&signed).unwrap()
    );
}

/// The backend's error type, which the storage crate does not name.
type BackendError = Box<dyn std::error::Error + Send + Sync>;

/// An in-memory backend whose reads of one block's row in one table fail once
/// armed, as a RocksDB read of a damaged file would. The keys of both tables
/// the parent payload walk reads end in the block's root.
#[derive(Default)]
struct FailingReads {
    inner: InMemoryBackend,
    failing: Mutex<Option<(Table, H256)>>,
}

struct FailingView<'a> {
    inner: Box<dyn StorageReadView + 'a>,
    failing: Option<(Table, H256)>,
}

impl StorageBackend for FailingReads {
    fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
        Ok(Box::new(FailingView {
            inner: self.inner.begin_read()?,
            failing: *self.failing.lock().unwrap(),
        }))
    }

    fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, BackendError> {
        self.inner.begin_write()
    }
}

impl StorageReadView for FailingView<'_> {
    fn read(
        &self,
        table: Table,
        key: &[u8],
        read_fn: &mut dyn FnMut(&[u8]) -> Result<(), BackendError>,
    ) -> Result<bool, BackendError> {
        let failing = self
            .failing
            .is_some_and(|(failing, root)| failing == table && key.ends_with(root.as_slice()));
        if failing {
            return Err("the row is unreadable".into());
        }
        self.inner.read(table, key, read_fn)
    }

    fn prefix_iterator(
        &self,
        table: Table,
        prefix: &[u8],
    ) -> Result<
        Box<dyn Iterator<Item = Result<ethlambda_storage::StorageEntry, BackendError>> + '_>,
        BackendError,
    > {
        self.inner.prefix_iterator(table, prefix)
    }

    fn first_at_or_after(
        &self,
        table: Table,
        key: &[u8],
    ) -> Result<Option<ethlambda_storage::StorageEntry>, BackendError> {
        self.inner.first_at_or_after(table, key)
    }
}

/// A block or envelope on the head's chain that the store fails to read is an
/// error, not a payload the chain does not hold: the walk reports it, and
/// `prepare` records it as [`ParentPayloadGasLimit::ReadError`] rather than
/// fail production. The parent payload's gas limit is then unknown, the
/// builder market's entry under the parent hash included, since the payload
/// may still be on the chain. Here the block that revealed the parent payload,
/// and then its verified envelope, cannot be read.
#[test]
fn a_failed_read_on_the_heads_chain_leaves_the_gas_limit_unknown_and_never_falls_back_to_the_market()
 {
    for (schedule, table) in EVERY_SCHEDULE.into_iter().flat_map(|schedule| {
        [Table::BlockHeaders, Table::ExecutionPayloadEnvelopes].map(|table| (schedule, table))
    }) {
        let backend = Arc::new(FailingReads::default());
        let (world, revealer_root) =
            World::with_verified_parent_payload_on(backend.clone(), schedule, false, 1);
        let prepared = world.prepared();
        let parent_hash = prepared.inputs.head_block_hash;
        world.record_parent_payload(31_000_000);
        assert_eq!(
            world
                .market
                .known_payload(parent_hash)
                .map(|known| known.gas_limit),
            Some(31_000_000),
            "{schedule:?} {table:?}"
        );
        assert_eq!(
            super::parent_payload_gas_limit(&world.market, &prepared),
            Some(PARENT_PAYLOAD_GAS_LIMIT),
            "{schedule:?} {table:?}"
        );

        *backend.failing.lock().unwrap() = Some((table, revealer_root));

        let walked = super::verified_parent_payload_gas_limit(
            &world.store,
            &prepared.state,
            prepared.head_root,
            parent_hash,
        );
        assert!(walked.is_err(), "{schedule:?} {table:?}: {walked:?}");
        // `World::prepared` unwraps: `prepare` does not fail on the error.
        let prepared = world.prepared();
        assert_eq!(
            prepared.parent_payload_gas_limit,
            ParentPayloadGasLimit::ReadError,
            "{schedule:?} {table:?}"
        );
        assert_eq!(
            super::parent_payload_gas_limit(&world.market, &prepared),
            None,
            "{schedule:?} {table:?}"
        );
    }
}

/// A failed read on the head's chain costs the slot its external bids, not
/// its block: a bid that wins while the chain reads is not taken once the
/// block that revealed the parent payload, or its verified envelope, cannot be
/// read, though the builder market holds the parent payload at a gas limit the
/// bid steps from, and the local payload is built and returned instead.
#[tokio::test]
async fn a_failed_read_on_the_heads_chain_takes_no_bid_and_still_builds_locally() {
    for (schedule, table) in EVERY_SCHEDULE.into_iter().flat_map(|schedule| {
        [Table::BlockHeaders, Table::ExecutionPayloadEnvelopes].map(|table| (schedule, table))
    }) {
        let backend = Arc::new(FailingReads::default());
        let (world, revealer_root) =
            World::with_verified_parent_payload_on(backend.clone(), schedule, false, 1);
        let engine = fake_engine(1, false).await;
        world.prepare_proposer(address(0xaa));
        world.reveal_parent_payload();
        assert!(world.market.record_bid(world.bid(5, address(0xaa))));

        let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;
        assert_eq!(reply.status, StatusCode::OK, "{schedule:?} {table:?}");
        assert!(!self_built(&reply), "{schedule:?} {table:?}");

        *backend.failing.lock().unwrap() = Some((table, revealer_root));

        let reply = produce(&world, Some(&engine), true, &builder_config(0, u64::MAX)).await;
        assert_eq!(reply.status, StatusCode::OK, "{schedule:?} {table:?}");
        assert!(self_built(&reply), "{schedule:?} {table:?}");
    }
}
