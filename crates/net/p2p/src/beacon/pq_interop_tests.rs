//! Two nodes on a PQ chain, over the wire: each a P2P actor built and
//! spawned the way `ethlambda beacon` builds and spawns it, on the PQ fork's
//! digest and topics, with a chain actor stand-in that imports what its
//! node's gossip validation accepts into that node's own store.
//!
//! One node holds a chain of signed PQ blocks (leanXMSS proposer signatures,
//! leanVRF reveals, attestations carrying one leanXMSS signature per
//! attester) and publishes it block by block; the other follows over gossip
//! alone, through the block topic's rules. Then single attestations go out on
//! `beacon_attestation_0`, PQ's one attestation subnet, and the follower
//! accepts and pools every one. Both end on the same head, justified and
//! finalized checkpoints, having exchanged their PQ metadata (MetaData v4).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ethlambda_network_api::{
    AggregateArrival, BlockAnnouncement, BlockArrival, BlockSource, InitBlockChain,
    P2PToBlockChain, ToRpcToP2PRef,
};
use ethlambda_state_transition::beacon::builder_market::SharedBuilderMarket;
use ethlambda_state_transition::beacon::fork_choice::{self, DataAvailability, PayloadValidity};
use ethlambda_state_transition::beacon::helpers::accessors::CommitteeCache;
use ethlambda_state_transition::beacon::payload_attestation_pool::SharedPayloadAttestationPool;
use ethlambda_state_transition::beacon::pq_test_chain::{self as chain, Link, Signers};
use ethlambda_state_transition::beacon::sync_committee_pool::SharedSyncCommitteePool;
use ethlambda_storage::Store;
use ethlambda_types::attestation::{SignedAggregatedAttestation, SignedAttestation};
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::containers::{
    DataColumnSidecar, PayloadAttestationMessage, SignedAggregateAndProof, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope, pq,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::fork_digest::compute_fork_digest;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{Root, ValidatorIndex};
use libp2p::identity::{Keypair, secp256k1};
use spawned_concurrency::error::ActorError;
use spawned_concurrency::tasks::ActorRef;

use crate::beacon::swarm::BeaconWireConfig;
use crate::{Bootnode, P2P, P2PServer, SwarmConfig, WireConfig, build_swarm};

/// What a node's chain actor stand-in was handed, and the store it imports
/// into.
struct ChainStandIn {
    store: Mutex<Store>,
    config: Config,
    /// Each block's root and how it arrived.
    blocks: Mutex<Vec<(Root, BlockSource)>>,
    votes: Mutex<Vec<pq::SingleAttestation>>,
}

impl ChainStandIn {
    fn new(store: Store, config: Config) -> Self {
        Self {
            store: Mutex::new(store),
            config,
            blocks: Mutex::default(),
            votes: Mutex::default(),
        }
    }

    /// Import `block`, as the chain actor would: a block it already holds
    /// is left as it is, and the head is computed again.
    fn import(&self, block: SignedBeaconBlock) {
        let mut store = self.store.lock().unwrap();
        let root = block.message_hash_tree_root();
        if store.block_entry(&root).is_some() {
            return;
        }
        chain::tick_to(&mut store, block.slot(), &self.config);
        fork_choice::on_block(
            &mut store,
            block,
            &self.config,
            &DataAvailability::NotRequired,
            &PayloadValidity::NotRequired,
            &CommitteeCache::default(),
        )
        .unwrap_or_else(|err| panic!("a block gossip accepted imports: {err}"));
        fork_choice::get_head(&mut store, &self.config).expect("a head");
    }
}

impl P2PToBlockChain for ChainStandIn {
    fn new_block(
        &self,
        block: SignedBeaconBlock,
        source: BlockSource,
        _arrival: BlockArrival,
        _announcement: BlockAnnouncement,
    ) -> Result<(), ActorError> {
        let root = block.message_hash_tree_root();
        self.import(block);
        self.blocks.lock().unwrap().push((root, source));
        Ok(())
    }
    fn new_attestation(&self, _attestation: SignedAttestation) -> Result<(), ActorError> {
        Ok(())
    }
    fn new_aggregated_attestation(
        &self,
        _attestation: SignedAggregatedAttestation,
    ) -> Result<(), ActorError> {
        Ok(())
    }
    fn new_data_column_sidecars(
        &self,
        _sidecars: Vec<DataColumnSidecar>,
    ) -> Result<(), ActorError> {
        Ok(())
    }
    fn data_column_sidecars_awaiting_parent(
        &self,
        _sidecars: Vec<DataColumnSidecar>,
    ) -> Result<(), ActorError> {
        Ok(())
    }
    fn new_beacon_aggregate(
        &self,
        _aggregate: Box<SignedAggregateAndProof>,
        _attesting_indices: Vec<ValidatorIndex>,
        _arrival: AggregateArrival,
    ) -> Result<(), ActorError> {
        Ok(())
    }
    fn new_pq_attestation(
        &self,
        attestation: Box<pq::SingleAttestation>,
    ) -> Result<(), ActorError> {
        self.votes.lock().unwrap().push(*attestation);
        Ok(())
    }
    fn new_execution_payload_envelope(
        &self,
        _envelope: Box<SignedExecutionPayloadEnvelope>,
        _arrival: BlockArrival,
    ) -> Result<(), ActorError> {
        Ok(())
    }
    fn new_payload_attestation_message(
        &self,
        _message: PayloadAttestationMessage,
        _arrival: BlockArrival,
    ) -> Result<(), ActorError> {
        Ok(())
    }
    fn new_proposer_preferences(&self, _proposal_slot: u64) -> Result<(), ActorError> {
        Ok(())
    }
}

struct Node {
    p2p: P2P,
    store: Store,
    chain: Arc<ChainStandIn>,
}

/// A port both a TCP listener and a UDP socket can bind on loopback, for a
/// node listening on QUIC and TCP at once.
fn free_port() -> u16 {
    loop {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn node_key(byte: u8) -> Vec<u8> {
    vec![byte; 32]
}

/// The node with key `key_byte`, listening on `port`, as a bootnode.
fn bootnode(key_byte: u8, port: u16) -> Bootnode {
    let secret = secp256k1::SecretKey::try_from_bytes(node_key(key_byte)).unwrap();
    Bootnode {
        ip: std::net::Ipv4Addr::LOCALHOST.into(),
        quic_port: Some(port),
        tcp_port: Some(port),
        udp_port: None,
        public_key: Keypair::from(secp256k1::Keypair::from(secret)).public(),
    }
}

/// A node on `anchor`'s chain, spawned as `ethlambda beacon` spawns its P2P
/// actor, with no discovery: it dials `bootnodes` alone.
async fn spawn_node(
    key_byte: u8,
    port: u16,
    bootnodes: Vec<Bootnode>,
    anchor: &Link,
    config: &Config,
) -> Node {
    let genesis_validators_root = anchor.post.genesis_validators_root();
    let built = build_swarm(SwarmConfig {
        node_key: node_key(key_byte),
        bootnodes,
        listening_socket: (std::net::Ipv4Addr::LOCALHOST, port).into(),
        target_peers: crate::discovery::DEFAULT_DISCOVERY_TARGET_PEERS,
        agent_version: "ethlambda/test",
        wire: WireConfig::Beacon(Box::new(BeaconWireConfig {
            fork_digest: compute_fork_digest(config, genesis_validators_root, 0),
            fork: ForkName::Pq,
            genesis_time: anchor.post.genesis_time(),
            config: config.clone(),
            genesis_validators_root,
            custody_columns: Vec::new(),
            custody_group_count: ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT,
            custody_since_slot: 0,
            attached_validators: Default::default(),
            attestation_subnets: Vec::new(),
        })),
    })
    .expect("a PQ swarm builds");
    let store = chain::store(anchor, config);
    let p2p = P2P::spawn(
        built,
        store.clone(),
        HashMap::new(),
        None,
        SharedPayloadAttestationPool::default(),
        SharedBuilderMarket::default(),
        SharedSyncCommitteePool::default(),
        None,
    )
    .await
    .expect("the P2P actor spawns");
    let chain = Arc::new(ChainStandIn::new(store.clone(), config.clone()));
    let actor: &ActorRef<P2PServer> = p2p.actor_ref();
    actor
        .recipient::<InitBlockChain>()
        .send(InitBlockChain {
            blockchain: chain.clone(),
        })
        .expect("the P2P actor takes its chain actor");
    Node { p2p, store, chain }
}

/// Wait for `done`, failing with `what` after `limit`.
async fn wait_for(what: &str, limit: Duration, done: impl Fn() -> bool) {
    let deadline = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// How many MetaData v4 response chunks this process has read or written so
/// far.
fn metadata_v4_chunks() -> u64 {
    crate::metrics::reqresp_response_chunks("beacon_metadata_v4")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_follow_one_pq_chain_over_gossip_to_the_same_finality() {
    let spe = preset::slots_per_epoch();
    let config = chain::config(spe, spe / 2);
    let validators = 2 * spe as usize;
    let end = 4 * spe;
    let signers = Signers::new(validators, 32, end + 8);
    // The chain's last slot is the wall clock's, so its votes are current.
    let slot_seconds = config.slot_duration_ms / 1000;
    let now = ethlambda_types::time::unix_now_ms() / 1000;
    let genesis_time = now - end * slot_seconds - 1;
    let anchor = chain::genesis(&signers, &config, &[]).at_genesis_time(genesis_time);
    let links = chain::build_chain(
        Link {
            block: anchor.block.clone(),
            root: anchor.root,
            post: anchor.post.clone(),
        },
        end,
        &signers,
        &config,
        |state, epoch, index| {
            chain::in_core(state, epoch, index) || chain::in_orbit(state, epoch, index)
        },
    );
    assert_eq!(links.len() as u64, end + 1);

    let metadata_before = metadata_v4_chunks();
    // The publisher listens; the follower dials it.
    let port = free_port();
    let publisher = spawn_node(1, port, Vec::new(), &anchor, &config).await;
    let follower = spawn_node(2, free_port(), vec![bootnode(1, port)], &anchor, &config).await;
    let peers = (publisher.p2p.peer_table(), follower.p2p.peer_table());
    wait_for("the two nodes to connect", Duration::from_secs(20), || {
        !peers.0.is_empty() && !peers.1.is_empty()
    })
    .await;
    // Each node asks the other for its metadata once connected, and a node
    // on PQ's wire asks for v4. The count is the whole process's, so a
    // codec test running beside this one can move it too: the nodes' own
    // metadata below and the connection staying up say the rest.
    wait_for("a MetaData v4 exchange", Duration::from_secs(20), || {
        metadata_v4_chunks() > metadata_before
    })
    .await;
    // Both nodes' own metadata are PQ's: subnet 0 only, no sync committees.
    for node in [&publisher, &follower] {
        let metadata = node
            .p2p
            .local_metadata()
            .expect("a beacon node's metadata")
            .get();
        let set: u32 = metadata.attnets.iter().map(|byte| byte.count_ones()).sum();
        assert_eq!((metadata.attnets[0] & 1, set), (1, 1), "{metadata:?}");
        assert!(
            metadata.syncnets.iter().all(|byte| *byte == 0),
            "{metadata:?}"
        );
    }
    // Long enough for the gossipsub meshes to form on the PQ topics.
    tokio::time::sleep(Duration::from_secs(3)).await;

    // The publisher imports each block, as its chain actor would, and
    // gossips it; the follower validates and imports it before the next.
    let gossip = publisher.p2p.actor_ref().to_rpc_to_p2p_ref();
    for link in &links[1..] {
        publisher.chain.import(link.block.clone());
        gossip
            .publish_beacon_block(link.block.clone(), Vec::new())
            .expect("the P2P actor takes the block");
        let follower_store = follower.store.clone();
        let root = link.root;
        wait_for(
            &format!("the follower to import slot {}", link.block.slot()),
            Duration::from_secs(20),
            move || follower_store.block_entry(&root).is_some(),
        )
        .await;
    }
    let gossiped = follower
        .chain
        .blocks
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, source)| matches!(source, BlockSource::Gossip))
        .count();
    // Each block was out before the next one was published, so the follower
    // never fell behind far enough to sync: every block came over gossip.
    assert_eq!(
        gossiped,
        links.len() - 1,
        "blocks the follower took from gossip"
    );

    // The last slot's votes, on PQ's one attestation subnet.
    let last = links.last().unwrap();
    let data = chain::attestation_data(&last.post, end, last.root);
    let votes = chain::single_attestations(&last.post, data, &signers, |_| true);
    assert!(!votes.is_empty());
    for vote in &votes {
        gossip
            .publish_pq_attestation(0, Box::new(vote.clone()))
            .expect("the P2P actor takes the vote");
    }
    let follower_chain = follower.chain.clone();
    let expected = votes.len();
    wait_for(
        "the follower to accept every vote",
        Duration::from_secs(20),
        move || follower_chain.votes.lock().unwrap().len() == expected,
    )
    .await;
    let mut received = follower.chain.votes.lock().unwrap().clone();
    received.sort_by_key(|vote| vote.attester_index);
    let mut sent = votes.clone();
    sent.sort_by_key(|vote| vote.attester_index);
    assert_eq!(received, sent);
    assert_eq!(follower.store.single_attestation_pool().len(), votes.len());

    // One chain, one view of it.
    let view = |store: &Store| {
        (
            store.beacon_head(),
            store.beacon_justified_checkpoint(),
            store.beacon_finalized_checkpoint(),
        )
    };
    assert_eq!(view(&publisher.store), view(&follower.store));
    assert_eq!(
        follower.store.beacon_head().map(|(_, root)| root),
        Some(last.root)
    );
    let finalized = follower.store.beacon_finalized_checkpoint();
    assert!(finalized.epoch >= 1, "finalized {finalized:?}");
    assert_eq!(finalized, last.post.finalized_checkpoint());
}
