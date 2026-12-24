mod banner;
mod beacon;
mod benchmark;
mod checkpoint_sync;
mod cli;
mod command;
mod era;
mod fd_limit;
mod keygen;
mod network;
mod shutdown;
mod slashing_protection;
mod validator;
mod version;
mod voluntary_exit;

// Jemalloc causes programs to deadlock during process startup under Shadow.
// See https://github.com/shadow/shadow/issues/3763. Build the Shadow binary
// with `--no-default-features --features shadow-integration` to drop the
// (default) `jemalloc` feature and thus the `tikv-jemallocator` dependency.
#[cfg(all(feature = "jemalloc", feature = "shadow-integration"))]
compile_error!(
    "the `jemalloc` feature is incompatible with `shadow-integration`; \
     build the Shadow binary with `--no-default-features --features shadow-integration`"
);

#[cfg(all(not(target_env = "msvc"), feature = "jemalloc"))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(all(not(target_env = "msvc"), feature = "jemalloc"))]
#[allow(non_upper_case_globals)]
#[unsafe(export_name = "malloc_conf")]
static malloc_conf: &[u8] = b"prof:true,prof_active:true,lg_prof_sample:19\0";

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};
use tokio_util::sync::CancellationToken;

use cli::{Network, Options};
use command::Command;
use shutdown::ShutdownSignals;

use ethlambda_blockchain::block_builder::ProposerConfig;
use ethlambda_blockchain::key_manager::{KeyRole, ValidatorKeyPair};
use ethlambda_crypto::signature::ValidatorSecretKey;
use ethlambda_engine::{EngineClient, JwtSecret};
use ethlambda_network_api::{
    BlockArrival, InitBlockChain, InitP2P, ToBlockChainToP2PRef, ToP2PToBlockChainRef,
    ToRpcToP2PRef,
};
use ethlambda_p2p::{
    Bootnode, LeanWireConfig, P2P, PeerId, SwarmConfig, WireConfig,
    attestation_subscription_subnets, build_swarm, discovery::DiscoverySpawnConfig, parse_bootnode,
    parse_enrs,
};
use ethlambda_state_transition::beacon::error::Error as BeaconError;
use ethlambda_state_transition::beacon::fork_choice;
use ethlambda_types::primitives::{H256, HashTreeRoot as _};
use ethlambda_types::{
    aggregator::AggregatorController,
    beacon::config::Config,
    beacon::containers::{
        BeaconState, SignedBeaconBlock, altair, bellatrix, capella, deneb, electra, gloas, phase0,
    },
    beacon::fork::ForkName,
    beacon::primitives::{Epoch, ExecutionAddress},
    beacon::signing::compute_epoch_at_slot,
    genesis::{GenesisConfig, verify_state_genesis},
    state::{State, ValidatorPubkeyBytes},
};
use eyre::WrapErr;
use serde::Deserialize;
use tracing::{error, info, warn};
use tracing_subscriber::{EnvFilter, Layer, Registry, layer::SubscriberExt};

use ethlambda_blockchain::{BlockChain, BlockChainConfig, EventBus, SyncStatusController};
use ethlambda_rpc::RpcConfig;
use ethlambda_storage::{
    Chain, MAX_RESUMABLE_DB_STATE_AGE, StorageBackend, Store, WeakSubjectivityRows,
    backend::RocksDBBackend,
};

fn main() -> eyre::Result<()> {
    match command::parse() {
        // Both node sub-commands are one startup path with a different
        // `Network`. The sub-command is only how the choice is spelled on the
        // command line.
        Command::Node(options) => {
            init_node_logging()?;
            run_node(options.into())
        }
        Command::Beacon(options) => {
            init_node_logging()?;
            run_node(options.into())
        }
        // The benchmark is synchronous, CPU-bound work, so it runs on this
        // thread and the tokio runtime is never started — rather than parking
        // a worker thread for the whole run.
        Command::Benchmark(options) => {
            init_benchmark_logging()?;
            benchmark::run(options)
        }
        // Synchronous and CPU-bound like the benchmark; only the downloads
        // start a runtime of their own.
        Command::ReplayEra(options) => {
            init_info_stderr_logging()?;
            era::run(options)
        }
        Command::Validator(options) => {
            init_node_logging()?;
            validator::run(options)
        }
        // A one-shot command whose stdout may carry a pre-signed exit, so its
        // logs go to stderr like keygen's.
        Command::VoluntaryExit(options) => {
            init_info_stderr_logging()?;
            voluntary_exit::run(options)
        }
        // Offline file work: no runtime, and stdout left alone.
        Command::SlashingProtection(options) => {
            init_info_stderr_logging()?;
            slashing_protection::run(options)
        }
        // Key generation is synchronous, CPU-bound work whose product is files,
        // so it runs on this thread too and leaves stdout alone.
        Command::Keygen(options) => {
            init_info_stderr_logging()?;
            keygen::run(options)
        }
    }
}

/// The level the node logs at when `RUST_LOG` says nothing.
const NODE_LOG_LEVEL: &str = "info";

/// gossipsub's warnings are dropped; only its errors show.
///
/// gossipsub warns once per heartbeat for every peer whose send queue is full,
/// and each line lists every IHAVE id it dropped: a screenful per slow peer on
/// a beacon node. The drop is already counted in the peer's failed-message
/// tally and charged to its score, and the crate's other warnings are
/// per-peer protocol violations (bad signatures, substream limits) that the
/// scoring handles too, so none of them is an operator's concern.
const GOSSIPSUB_LOG_CAP: &str = "libp2p_gossipsub=error";

/// Node logging: [`NODE_LOG_LEVEL`] and [`GOSSIPSUB_LOG_CAP`], amended by
/// `RUST_LOG`, on stdout.
fn init_node_logging() -> eyre::Result<()> {
    let rust_log = std::env::var(EnvFilter::DEFAULT_ENV).ok();
    let subscriber = Registry::default()
        .with(tracing_subscriber::fmt::layer().with_filter(node_log_filter(rust_log.as_deref())));
    tracing::subscriber::set_global_default(subscriber)
        .wrap_err("failed to set global tracing subscriber")
}

/// The node's log filter: [`GOSSIPSUB_LOG_CAP`], then the `RUST_LOG`
/// directives when there are any, else [`NODE_LOG_LEVEL`].
///
/// A `RUST_LOG` directive on a target the defaults name replaces the default
/// (`libp2p_gossipsub=warn` brings the warnings back), one on any other target
/// adds to them, and `RUST_LOG` keeps replacing the `info` floor the way
/// `from_env_lossy` always let it: `RUST_LOG=ethlambda_p2p=debug` alone still
/// shows nothing else. `EnvFilter` only falls back to a default level when it
/// was given no directive at all, which is why the floor is spelled out here
/// rather than passed as the default directive. A bare `RUST_LOG=debug` leaves
/// the cap in place, since the more specific directive wins; name the crate to
/// see its chatter.
fn node_log_filter(rust_log: Option<&str>) -> EnvFilter {
    let directives = match rust_log.map(str::trim).filter(|value| !value.is_empty()) {
        Some(rust_log) => format!("{GOSSIPSUB_LOG_CAP},{rust_log}"),
        None => format!("{NODE_LOG_LEVEL},{GOSSIPSUB_LOG_CAP}"),
    };
    EnvFilter::builder().parse_lossy(directives)
}

/// Benchmark logging: WARN and above, on stderr, so that the report owns stdout
/// and stays pipe-clean for `--format json | jq`.
fn init_benchmark_logging() -> eyre::Result<()> {
    let filter = EnvFilter::builder()
        .with_default_directive(tracing::Level::WARN.into())
        .from_env_lossy();
    let subscriber = Registry::default().with(
        tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_filter(filter),
    );
    tracing::subscriber::set_global_default(subscriber)
        .wrap_err("failed to set global tracing subscriber")
}

/// Keygen and era-replay logging: INFO and above, on stderr. Key generation takes minutes for a
/// large validator set, so progress has to be visible; stderr keeps stdout free
/// for a machine-readable summary to claim later.
fn init_info_stderr_logging() -> eyre::Result<()> {
    let filter = EnvFilter::builder()
        .with_default_directive(tracing::Level::INFO.into())
        .from_env_lossy();
    let subscriber = Registry::default().with(
        tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_filter(filter),
    );
    tracing::subscriber::set_global_default(subscriber)
        .wrap_err("failed to set global tracing subscriber")
}

/// A node that has started, whichever chain it follows.
///
/// What [`wait_for_shutdown`] needs to stop, and all [`run_node`] has left to
/// assemble once the chain-specific half is done.
struct RunningNode {
    p2p: P2P,
    /// The chain actor, on both lean and mainnet: the beacon follower runs one
    /// too, so there is always exactly one to stop and join. `run_node`
    /// spawns and wires it before building this struct, which is what keeps
    /// this a plain `BlockChain` rather than an `Option` describing a state
    /// the node never reaches.
    blockchain: BlockChain,
    /// The HTTP server task. Returns once `shutdown` is cancelled.
    http: tokio::task::JoinHandle<()>,
    /// Cancelled by [`wait_for_shutdown`] to stop `http`.
    shutdown: CancellationToken,
}

/// What one chain claims to serve, in the entries its ENR publishes and its
/// discv5 admission filter judges peers by.
///
/// Split out of [`DiscoverySpawnConfig`] because the other eight fields there
/// are the node key, the ports, the bootnodes and the peer target: operator
/// input, filled in the same way on either chain (the bootnodes are resolved
/// per chain, but before the chain match). Writing the whole config in each arm
/// meant typing those eight out twice, where the compiler could not tell if the
/// two copies drifted.
struct DiscoveryWireEntries {
    subscription_subnets: HashSet<u64>,
    attestation_committee_count: u64,
    fork_id: ethlambda_types::enr::EnrForkId,
    next_fork_digest: Option<ethlambda_types::beacon::primitives::ForkDigest>,
    custody_group_count: Option<u64>,
}

/// What [`ChainSetup::chain`] hands `run_node` to spawn this chain's actor.
///
/// Lean carries validator keys and duty configuration because
/// [`BlockChain::spawn`] needs both; beacon carries its custody columns and
/// the data-availability enforcement flag, the two values
/// [`BlockChain::spawn_beacon`] needs beyond the store, the sync-status
/// controller and the event bus that `run_node` already owns outside this
/// struct.
enum ChainActor {
    /// The lean node's chain actor: its validator keys and duty configuration.
    Lean(HashMap<u64, ValidatorKeyPair>, BlockChainConfig),
    /// The beacon follower's chain actor. No validator keys and no validator
    /// duties, but it does need the columns this node samples, which
    /// `BlockChain::spawn_beacon` uses to decide when a fulu block has its
    /// data.
    Beacon {
        custody_columns: Vec<u64>,
        /// The execution client to validate payloads against, `None` when
        /// `--execution-endpoint` was not given.
        engine: Option<EngineClient>,
        safe_slots_to_import_optimistically: u64,
        /// `--always-prepare-payload`.
        always_prepare_payload: bool,
        /// The checkpoint-sync URLs to ask for a gloas anchor's execution
        /// payload envelope; empty when there is nothing to ask.
        anchor_envelope_urls: Vec<String>,
        /// This start's custody set, recorded in the data directory just
        /// before the chain actor spawns (see `StartupCustody::record`).
        custody_record: ethlambda_storage::CustodyRecord,
    },
}

/// What one chain's own setup produces, and everything [`run_node`] needs from
/// it to put a node on the wire.
///
/// A data bag, not an abstraction: the `match` that fills it stays inline in
/// `run_node`, because moving it into a method of its own would relocate the
/// branch rather than remove it. The fields are exactly the values the two
/// chains cannot share, in the order the code below consumes them.
struct ChainSetup {
    /// The wire-specific half of the swarm configuration: topics, protocol set,
    /// `seen_ttl`, identify version, connection limits.
    wire: WireConfig,
    /// The ENR entries that describe the wire above: the only part of the discv5
    /// configuration the two chains disagree about. Everything else in
    /// [`DiscoverySpawnConfig`] is operator-supplied, the bootnodes included
    /// (resolved per chain above the match), so it is filled in once, below
    /// the match.
    discovery: DiscoveryWireEntries,
    /// Backs the req/resp handlers on both chains. Both start from the
    /// checkpoint anchor `fetch_initial_state`/`fetch_initial_beacon_state`
    /// resumed from disk or checkpoint-synced, and both then have a
    /// `BlockChain` actor (`spawn`/`spawn_beacon`) driving it forward: lean
    /// through validator duties, mainnet as a duty-free follower running fork
    /// choice on imported blocks.
    store: Store,
    /// PeerId to node name, for logs. Empty on mainnet, which has no roster.
    node_names: HashMap<PeerId, String>,
    /// What to spawn this chain's actor with: lean's validator keys and duty
    /// configuration, or beacon's custody columns and data-availability flag.
    chain: ChainActor,
}

/// Boot the node, on whichever chain [`Options::network`] names.
///
/// One startup path, in the order it has to happen: validate the port, register
/// the metrics, say what is running, raise the file-descriptor limit, resolve
/// the node key, then the one `match` where the two chains differ, then the
/// swarm, the discv5 server and the HTTP server, then the chain actor, which are
/// the same either way. Both chains end up with a spawned, wired-up
/// `BlockChain`, so `wait_for_shutdown` stops and joins one on either network.
///
/// `Network::Lean` runs the full consensus node: a `BlockChain` actor with
/// validator duties, a RocksDB store, checkpoint sync and the `/lean/v0` API.
/// `Network::Mainnet` runs a beacon follower on whichever network `--network`
/// resolved to (mainnet by default): it derives that network's fork digest,
/// joins discv5, subscribes to the global gossip topics, resolves the
/// checkpoint anchor `fetch_initial_beacon_state` at startup, then hands the
/// resulting store to a `BlockChain` actor spawned with `spawn_beacon`, which
/// imports blocks through fork choice with no validator keys and no duties.
/// The `/lean/v0` API is served off the store on both chains, so one HTTP call
/// site serves both, but its endpoints still read metadata keys and state
/// variants a beacon store does not carry, so they do not yet answer for a
/// beacon directory; fixing that is its own change.
//
// Shadow single-steps execution in a discrete-event simulation, so the default
// multi-threaded runtime's worker threads add only scheduling noise, never
// parallelism. Use a single-threaded runtime under Shadow. This is an
// optimization, not a correctness requirement.
#[cfg_attr(not(feature = "shadow-integration"), tokio::main)]
#[cfg_attr(feature = "shadow-integration", tokio::main(flavor = "current_thread"))]
async fn run_node(options: Options) -> eyre::Result<()> {
    // Before any side effect, so a port collision aborts ahead of the metrics
    // registry, the fd limit and the data directory.
    options.validate_ports()?;

    let Options { common, network } = options;
    // Read before the chain match below moves `network`.
    let discovery_enabled = network.discovery_enabled();
    let lean_node_id = match &network {
        Network::Lean(lean) => Some(lean.node_id.clone()),
        Network::Mainnet { .. } => None,
    };
    let telemetry_url = common.telemetry_clickhouse_url;
    let telemetry_client_name = common.telemetry_client_name;

    #[cfg(feature = "shadow-integration")]
    if let Network::Lean(lean) = &network {
        init_shadow_cost(&lean.shadow);
    }

    // Compiles the aggregation bytecode and fixes the prover's allocator. Ahead of the
    // test-driver branch below, which verifies signatures, and of every consensus path.
    // Lean-only: the beacon chain signs with BLS and never reaches leanVM.
    if let Network::Lean(lean) = &network {
        info!(
            arena = lean.prover_arena,
            "Initializing leanVM prover and verifier"
        );
        ethlambda_crypto::init_leanvm(lean.prover_arena);
    }

    // Initialize metrics
    ethlambda_blockchain::metrics::init();
    ethlambda_p2p::metrics::init();
    ethlambda_state_transition::metrics::init();
    ethlambda_storage::metrics::init();
    ethlambda_blockchain::metrics::set_node_info("ethlambda", version::client_version());
    ethlambda_blockchain::metrics::set_node_start_time();

    let rpc_config = RpcConfig {
        http_address: common.http_address,
        api_port: common.api_port,
        metrics_port: common.metrics_port,
        version: version::client_version(),
    };

    println!("\n{}", banner::for_locale());

    info!(version = version::client_version(), "Starting ethlambda");

    // Raise the soft open-file-descriptor limit to the hard limit. RocksDB
    // keeps an unbounded table cache (`set_max_open_files(-1)`), so on
    // containerized hosts with the default ulimit of 1024 the store
    // eventually panics with `EMFILE`. Fail fast at startup rather than
    // stall days later when the cache outgrows the limit.
    fd_limit::raise_fd_limit().wrap_err("failed to raise RLIMIT_NOFILE")?;

    // Hive lean spec-asset suites boot the client with
    // HIVE_LEAN_TEST_DRIVER=1 so it skips the consensus/p2p stack and
    // exposes only the `/lean/v0/test_driver/...` endpoints driven by the
    // simulator. Detected here before any config / key / genesis loading
    // so the driver run doesn't touch --node-key, --custom-network-config-dir,
    // or any other consensus prerequisite the hive shim doesn't bother to
    // provision. Lean-only: the endpoints it serves are lean's, and it must
    // still precede the key resolution below.
    if matches!(network, Network::Lean(_)) && ethlambda_rpc::test_driver::test_driver_enabled() {
        info!("HIVE_LEAN_TEST_DRIVER detected; booting in test-driver mode");
        return run_test_driver(rpc_config).await;
    }

    #[cfg(all(not(target_env = "msvc"), feature = "jemalloc"))]
    info!("Using jemalloc allocator with heap profiling enabled");
    #[cfg(any(target_env = "msvc", not(feature = "jemalloc")))]
    info!("Using system allocator");

    let p2p_socket = SocketAddr::new(IpAddr::from([0, 0, 0, 0]), common.gossipsub_port);
    // Discovery binds the swarm's address. Named once because two readers must
    // agree on it: the discv5 socket below, and `beacon`'s bootnode parser,
    // which refuses an entry a socket bound here could never reach.
    let discovery_ip = p2p_socket.ip();

    // The network and the bootnodes, each resolved once, here, for the swarm
    // and discv5 below. The network comes first: `beacon`'s `--bootnodes`
    // entries are added to its own list, and loading a directory decodes a
    // multi-megabyte genesis state, so it must not run twice for one process.
    // `--bootnodes` means a different thing on each chain: a file of ENRs on
    // `node`, a list added to the network's own on `beacon`. `network` is
    // matched by reference so it is still available, below, to be matched by
    // value into `ChainSetup`.
    let (network_source, bootnodes) = match &network {
        Network::Lean(lean) => (None, lean_bootnodes(lean.bootnodes.as_deref())?),
        Network::Mainnet { mainnet, .. } => {
            // Resolving selects the preset. A preset value read above this
            // line would pass unnoticed on mainnet and fail on a minimal
            // network, so it is refused on both.
            ethlambda_types::beacon::preset::Preset::require_unread()?;
            let spec = network::NetworkSpec::parse(&mainnet.network)?;
            let source = network::NetworkSource::resolve(&spec)?;
            let bootnodes = beacon_bootnodes(&mainnet.bootnodes, source.bootnodes(), discovery_ip)?;
            (Some(source), bootnodes)
        }
    };

    // Shared, runtime-mutable aggregator flag, seeded from the CLI flag only
    // `node` takes: mainnet has no aggregation duty. Threaded into both the
    // blockchain actor, which reads it on every tick, and the API server, whose
    // admin endpoints can flip it at runtime.
    let aggregator = AggregatorController::new(match &network {
        Network::Lean(lean) => lean.is_aggregator,
        Network::Mainnet { .. } => false,
    });

    // A malformed URL fails here, at startup, rather than at the first
    // proposal; an unreachable builder only warns, since it may come up
    // after this node does.
    let builder = match &network {
        Network::Lean(_) => None,
        Network::Mainnet { mainnet, .. } => mainnet
            .builder
            .as_deref()
            .map(|url| {
                ethlambda_rpc::BuilderClient::with_redirects(
                    url,
                    std::time::Duration::from_millis(mainnet.builder_header_timeout),
                    version::client_version(),
                    mainnet.builder_follow_redirects,
                )
            })
            .transpose()?,
    };
    let fallback_fee_recipient = match &network {
        Network::Lean(_) => None,
        Network::Mainnet { mainnet, .. } => mainnet.fallback_fee_recipient,
    };
    // Accepted, like the validator client's `--suggested-fee-recipient`, but
    // said loudly: a proposal that falls back to it logs only at debug, so
    // this is the one place the burned fees are mentioned.
    if fallback_fee_recipient == Some(ExecutionAddress::ZERO) {
        error!(
            "--fallback-fee-recipient is the zero address. Every locally built payload \
             for a proposer no validator client named a fee recipient for burns its fees."
        );
    }
    let allow_private_builder_urls = match &network {
        Network::Lean(_) => false,
        Network::Mainnet { mainnet, .. } => mainnet.allow_private_builder_urls,
    };
    if allow_private_builder_urls {
        warn!(
            "--allow-private-builder-urls: builder_preferences may forward to loopback, private \
             and link-local addresses; meant for devnets only"
        );
    }
    let builder_fallback = match &network {
        Network::Lean(_) => ethlambda_rpc::FallbackThresholds::DEFAULT,
        Network::Mainnet { mainnet, .. } => ethlambda_rpc::FallbackThresholds {
            skips: mainnet.builder_fallback_skips,
            skips_per_epoch: mainnet.builder_fallback_skips_per_epoch,
            epochs_since_finalization: mainnet.builder_fallback_epochs_since_finalization,
        },
    };
    // A one-off probe, for the log only: nothing waits on it or reads its
    // answer, and every later call to the builder is tried on its own.
    if let Some(builder) = builder.clone() {
        tokio::spawn(async move {
            let _ = builder
                .status()
                .await
                .inspect(|()| info!("Builder is up"))
                .inspect_err(|err| {
                    warn!(%err, "Builder did not answer the startup status check; each call to it is still tried")
                });
        });
    }

    // Shared, runtime-readable sync status. The blockchain actor writes it each
    // tick (alongside the `lean_node_sync_status` metric); the RPC
    // `/lean/v0/node/syncing` endpoint reads it. Seeded to Idle, matching the
    // metric's startup value.
    let sync_status = SyncStatusController::default();

    // Chain-event bus: the blockchain actor is the sole publisher; each SSE
    // client (`GET /lean/v0/events`) subscribes its own receiver through the
    // clone handed to the RPC server below. With no subscribers attached, the
    // receiver-count guard in `emit` makes every emission a no-op.
    let events = EventBus::default();

    // Both chains keep a RocksDB directory now, so this is resolved once
    // rather than in each arm. Opening it before the match also means a bad
    // `--data-dir` fails before any network configuration is derived.
    let data_dir =
        std::path::absolute(&common.data_dir).unwrap_or_else(|_| common.data_dir.clone());
    info!(data_dir = %data_dir.display(), "Initializing DB");
    std::fs::create_dir_all(&data_dir)
        .wrap_err_with(|| format!("failed to create data directory {}", data_dir.display()))?;
    let backend = Arc::new(
        RocksDBBackend::open(&data_dir)
            .map_err(|err| eyre::eyre!("{err}"))
            .wrap_err_with(|| format!("failed to open RocksDB at {}", data_dir.display()))?,
    );

    // Resolved after the DB open rather than before it, because a generated
    // key is stored in `data_dir`: RocksDB's lock on that directory is what
    // stops two processes started on it from both generating a key and racing
    // to store theirs.
    let node_p2p_key = resolve_node_key(common.node_key.as_deref(), &data_dir)?;

    let clean_checkpoint_urls = checkpoint_sync::clean_urls(&common.checkpoint_sync_url);

    // The validators a validator client names to the Beacon API, read by the
    // p2p layer's validator custody once an epoch. Beacon only; a lean node
    // never fills it.
    let attached_validators = ethlambda_network_api::AttachedValidators::default();

    // The one place the two chains diverge. Everything above is shared setup;
    // everything below is shared startup and, in `wait_for_shutdown`, shared
    // teardown.
    let setup = match network {
        // The full lean consensus node: a chain actor with validator duties, a
        // RocksDB store, checkpoint sync and the `/lean/v0` API.
        Network::Lean(lean) => {
            let config_path = lean.genesis;
            let validators_path = lean.validators;
            let validator_config = lean.validator_config;
            let validator_keys_dir = lean.hash_sig_keys_dir;

            let config_yaml = std::fs::read_to_string(&config_path).wrap_err_with(|| {
                format!(
                    "failed to read genesis config from {}",
                    config_path.display()
                )
            })?;
            let genesis_config: GenesisConfig = serde_yaml_ng::from_str(&config_yaml)
                .wrap_err_with(|| {
                    format!(
                        "failed to parse genesis config from {}",
                        config_path.display()
                    )
                })?;

            info!(
                genesis_time = genesis_config.genesis_time,
                milliseconds_per_slot = genesis_config.milliseconds_per_slot,
                validator_count = genesis_config.genesis_validators.len(),
                "Loaded genesis configuration"
            );

            let validator_config_file = read_validator_config_file(&validator_config)?;
            let node_names = load_node_names(&validator_config_file);

            // Resolve attestation_committee_count: CLI flag > validator-config.yaml > 1.
            // The CLI path is bounded by clap's `range(1..)`; enforce the same lower
            // bound here so a YAML value of 0 cannot bypass it.
            let attestation_committee_count = lean
                .attestation_committee_count
                .or(validator_config_file.config.attestation_committee_count)
                .unwrap_or(1);
            eyre::ensure!(
                attestation_committee_count >= 1,
                "attestation_committee_count must be >= 1 (got {attestation_committee_count})"
            );
            info!(
                attestation_committee_count,
                "Loaded attestation committee count"
            );
            // Checked here rather than in clap: the committee count is only known once
            // the CLI flag and the validator config have both been consulted.
            validate_aggregate_subnet_ids(
                lean.aggregate_subnet_ids.as_deref(),
                attestation_committee_count,
            )?;
            ethlambda_blockchain::metrics::set_attestation_committee_count(
                attestation_committee_count,
            );

            let validator_keys =
                read_validator_keys(&validators_path, &validator_keys_dir, &lean.node_id)
                    .wrap_err("failed to load validator keys")?;

            let store =
                fetch_initial_state(&clean_checkpoint_urls, &genesis_config, backend.clone())
                    .await
                    .inspect_err(|err| error!(%err, "Failed to initialize state"))?;

            let validator_ids: Vec<u64> = validator_keys.keys().copied().collect();

            // Attestation subnets this node subscribes to, computed once and shared by
            // the P2P swarm (to open gossip subscriptions) and the blockchain actor
            // (to size the early-aggregation threshold), so both agree on which subnets
            // feed this node's gossip groups. Subscriptions are fixed at startup and
            // are not re-evaluated when the aggregator role is toggled at runtime; see
            // the hot-standby note on SwarmConfig.
            let subscribed_subnets = attestation_subscription_subnets(
                &validator_ids,
                attestation_committee_count,
                lean.is_aggregator,
                lean.aggregate_subnet_ids.as_deref(),
            );

            let aggregation_duty_subnet = resolve_aggregation_duty_subnet(
                lean.aggregate_subnet_ids.as_deref(),
                &subscribed_subnets,
            );
            info!(
                aggregation_duty_subnet,
                assigned = lean.aggregate_subnet_ids.is_some(),
                "Resolved aggregation duty subnet"
            );
            if lean.skip_redundant_aggregation && lean.aggregate_subnet_ids.is_none() {
                warn!(
                    aggregation_duty_subnet,
                    "--skip-redundant-aggregation is set but the duty subnet was derived, not assigned: \
                     every co-located aggregator whose validators span all subnets derives the same duty \
                     subnet, so they will sit out in lockstep in the same slot instead of taking turns, \
                     and the widest level gets no producer at all in most slots. Give each aggregator a \
                     distinct first --aggregate-subnet-ids value to fix this."
                );
            }

            let blockchain_config = BlockChainConfig {
                aggregator: aggregator.clone(),
                sync_status_controller: sync_status.clone(),
                attestation_committee_count,
                gate_duties: !lean.disable_duty_sync_gate,
                subscribed_subnets: subscribed_subnets.clone(),
                aggregation_duty_subnet,
                skip_redundant_aggregation: lean.skip_redundant_aggregation,
                proposer_config: ProposerConfig {
                    enable_proposer_aggregation: lean.enable_proposer_aggregation,
                    max_attestations_per_block: lean.max_attestations_per_block,
                },
            };

            ChainSetup {
                wire: WireConfig::Lean(LeanWireConfig {
                    validator_ids,
                    attestation_committee_count,
                    subscription_subnets: subscribed_subnets.clone(),
                    milliseconds_per_slot: genesis_config.milliseconds_per_slot,
                }),
                discovery: DiscoveryWireEntries {
                    subscription_subnets: subscribed_subnets,
                    attestation_committee_count,
                    fork_id: ethlambda_types::enr::EnrForkId::local(),
                    next_fork_digest: None,
                    custody_group_count: None,
                },
                store,
                node_names,
                chain: ChainActor::Lean(validator_keys, blockchain_config),
            }
        }
        // The Ethereum Beacon Chain follower: the wire plus a duty-free chain
        // actor (`ChainActor::Beacon`, filled in below) that imports blocks
        // through fork choice. Every network parameter is derived rather than
        // configured, from the resolved network's genesis values: the fork
        // digest depends on the epoch, which depends on genesis time. See
        // `crate::beacon`.
        Network::Mainnet { mainnet, execution } => {
            let source = network_source
                .expect("network_source is Some whenever network is Network::Mainnet");

            info!(
                network = %source.name(),
                gossipsub_port = common.gossipsub_port,
                http_address = %common.http_address,
                metrics_port = common.metrics_port,
                discovery_port = common.discovery.port,
                advertise_ip = ?common.discovery.advertise_ip,
                "Resolved network configuration"
            );

            // The node id is the discovery one, so what this node custodies is
            // what any peer computes for it from its ENR: `spawn_discovery`
            // derives its own copy from the same `node_p2p_key` bytes below, by
            // the same computation, so the two cannot disagree about this
            // node's identity.
            let node_id = beacon::beacon_node_id(&node_p2p_key)?;

            // The anchored beacon store. `P2PServer` holds it for the lean
            // handlers, and the two beacon block handlers read it too: it is
            // what `beacon_blocks_by_{range,root}/2` are answered from.
            //
            // Opened before the wire parameters are derived because the
            // custody count comes partly from it: the highest count the
            // attached validators have required, recorded by an earlier run.
            let mut store = fetch_initial_beacon_state(
                &clean_checkpoint_urls,
                backend.clone(),
                &source,
                mainnet.weak_subjectivity_checkpoint,
            )
            .await
            .inspect_err(|err| error!(%err, "Failed to initialize state"))?;
            // EIP-8560 enforcement, a per-run policy the store does not
            // persist. Set here, on the store fresh from initialization or
            // resume, before any clone of it goes to the p2p, chain or RPC
            // actors, each of which keeps its own copy of the setting.
            store.set_enforce_eip_8560(!mainnet.disable_eip_8560);
            if mainnet.disable_eip_8560 {
                warn!(
                    "EIP-8560 enforcement is disabled (--disable-eip-8560): from \
                     GLOAS_FORK_EPOCH this node imports and relays blocks carrying \
                     attester slashings, relays attester slashings on their own and \
                     packs them into the blocks it produces"
                );
            }
            let custody = beacon::startup_custody(&store, mainnet.effective_custody_group_count())
                .wrap_err("failed to settle the custody set from the data directory")?;

            let params =
                beacon::wire_params(&source, node_id, custody, attached_validators.clone())?;

            // Cloned ahead of the move into `WireConfig::Beacon` below: the
            // chain actor needs its own copy to gate fulu import on, the same
            // columns the wire config uses to size custody group
            // advertisements and req/resp serving.
            let custody_columns = params.wire.custody_columns.clone();

            // Cloned ahead of the same move, for the ENR entry below: the
            // record has to advertise exactly the subnets the swarm subscribes
            // to, and both readings come from this one computation.
            let attestation_subnets: HashSet<u64> =
                params.wire.attestation_subnets.iter().copied().collect();

            let engine = match &execution {
                None => {
                    warn!(
                        "No execution client configured (--execution-endpoint): beacon blocks \
                         import without payload validation, and validator duties are refused"
                    );
                    None
                }
                Some(options) => {
                    let secret = JwtSecret::from_file(&options.jwt_secret)
                        .map_err(|err| eyre::eyre!("reading --execution-jwt-secret: {err}"))?;
                    let client = EngineClient::new(options.endpoint.clone(), secret)
                        .map_err(|err| eyre::eyre!("building the engine client: {err}"))?;
                    info!(endpoint = %options.endpoint, "Execution client configured");
                    Some(client)
                }
            };
            if let Some(client) = &engine {
                // A handshake failure is not a reason to refuse to run: the
                // execution client may simply be starting up, and every call
                // that matters has its own retry ladder.
                let gloas_scheduled = store.config().gloas_fork_epoch
                    != ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH;
                let _ = client
                    .handshake(&version::engine_client_version(), gloas_scheduled)
                    .await
                    .inspect_err(|err| warn!(%err, "Engine API handshake failed"));
            }

            ChainSetup {
                wire: WireConfig::Beacon(Box::new(params.wire)),
                discovery: DiscoveryWireEntries {
                    // The backbone subnets this node's id selects, so the ENR's
                    // `attnets` names what the gossip subscription actually
                    // holds. Both come from `wire_params`' one computation
                    // rather than from two, which is what keeps a peer's
                    // reading of this record true of the node behind it.
                    subscription_subnets: attestation_subnets,
                    attestation_committee_count:
                        ethlambda_p2p::beacon::constants::ATTESTATION_SUBNET_COUNT,
                    fork_id: params.fork_id,
                    next_fork_digest: params.next_fork_digest,
                    // The count the custody set was computed for, which
                    // `MetaData` v3 also starts at. A runtime raise moves both:
                    // the record follows `MetaData` as soon as it rises.
                    custody_group_count: Some(custody.group_count),
                },
                store,
                node_names: HashMap::new(),
                // A beacon follower has no validator keys and no duties, but
                // it does import blocks through fork choice, so it gets the
                // `Beacon` chain actor below.
                chain: ChainActor::Beacon {
                    custody_columns,
                    engine,
                    safe_slots_to_import_optimistically: mainnet
                        .safe_slots_to_import_optimistically,
                    always_prepare_payload: mainnet.always_prepare_payload,
                    anchor_envelope_urls: clean_checkpoint_urls.clone(),
                    custody_record: custody.record(),
                },
            }
        }
    };

    // The operator-supplied half of the discv5 configuration, which the chain
    // match does not vary (the bootnodes were resolved per chain above it).
    // Built before `build_swarm` because that moves the node key and the
    // bootnode list. `None` on a lean node without `--discovery.enable`,
    // which then peers from the bootnode list alone.
    let discovery = discovery_enabled.then(|| DiscoverySpawnConfig {
        node_key: node_p2p_key.clone(),
        bind_ip: discovery_ip,
        discovery_port: common.discovery.port,
        // Advertised as both the `quic` and `tcp` entries: TCP and UDP are
        // separate namespaces, so `build_swarm` binds both from this one number.
        p2p_port: p2p_socket.port(),
        bootnodes: bootnodes.clone(),
        advertise_ip: common.discovery.advertise_ip,
        target_peers: common.discovery.target_peers,
        subscription_subnets: setup.discovery.subscription_subnets,
        attestation_committee_count: setup.discovery.attestation_committee_count,
        fork_id: setup.discovery.fork_id,
        next_fork_digest: setup.discovery.next_fork_digest,
        custody_group_count: setup.discovery.custody_group_count,
    });

    let built = build_swarm(SwarmConfig {
        node_key: node_p2p_key,
        bootnodes,
        listening_socket: p2p_socket,
        // The same number `discovery` above carries to the dial loop: on beacon
        // the connection limits are derived from it, so the swarm refuses what
        // the loop has stopped asking for.
        target_peers: common.discovery.target_peers,
        wire: setup.wire,
        agent_version: version::client_version(),
    })
    .wrap_err("failed to build swarm")?;

    // Captured before `built` is moved into the P2P actor; the RPC
    // `/lean/v0/node/identity` endpoint reports it.
    let local_peer_id = built.local_peer_id.to_string();

    // `P2P::spawn` starts the discv5 server from this and owns the resulting
    // handle.
    // Filled by gossip and the Beacon API's payload attestation endpoint, read
    // by block production and `GET .../pool/payload_attestations`.
    let payload_attestation_pool =
        ethlambda_state_transition::beacon::payload_attestation_pool::SharedPayloadAttestationPool::default();
    // Bids, proposer preferences and known payloads: filled by gossip and the
    // Beacon API's bid and preferences endpoints, read by block production.
    let builder_market =
        ethlambda_state_transition::beacon::builder_market::SharedBuilderMarket::default();
    // Filled by gossip and the Beacon API's sync committee endpoints, read by
    // block production and the contribution endpoint.
    let sync_committee_pool =
        ethlambda_state_transition::beacon::sync_committee_pool::SharedSyncCommitteePool::default();
    // Filled by `prepare_beacon_proposer` and builder registrations, read by
    // block production and by the chain actor's `payload_attributes` event.
    let fee_recipients = ethlambda_blockchain::FeeRecipients::with_fallback(fallback_fee_recipient);
    // Before the P2P actor starts, so its first column rows are not lost.
    if let Some(url) = telemetry_url {
        let url = url.into_inner();
        let config = setup.store.config();
        let grid = config.time_grid();
        let (client_name, network_name) = telemetry_names(
            lean_node_id.as_deref(),
            telemetry_client_name,
            setup.store.chain(),
            config.config_name.as_str(),
            grid.genesis_time_ms() / 1000,
        );
        if sends_credentials_in_clear(&url) {
            warn!(
                host = url.host_str(),
                "The ClickHouse URL carries credentials over plain http to a host that is not \
                 loopback; they cross the network unencrypted. Use https, or a loopback address"
            );
        }
        // Only the host and port: the URL may carry credentials.
        info!(
            %client_name,
            %network_name,
            host = url.host_str(),
            port = url.port_or_known_default(),
            "Writing block telemetry to ClickHouse"
        );
        ethlambda_telemetry::install(ethlambda_telemetry::TelemetryConfig {
            url,
            client_name,
            network_name,
            clock: ethlambda_telemetry::SlotClock::new(
                grid.genesis_time_ms(),
                grid.milliseconds_per_slot,
            ),
        });
    }
    let p2p = P2P::spawn(
        built,
        setup.store.clone(),
        setup.node_names,
        discovery,
        payload_attestation_pool.clone(),
        builder_market.clone(),
        sync_committee_pool.clone(),
        Some(Arc::new(events.clone())),
    )
    .await
    .wrap_err("failed to start the P2P layer")?;

    let shutdown = CancellationToken::new();
    let rpc_shutdown = shutdown.clone();
    let rpc_store = setup.store.clone();
    let rpc_aggregator = aggregator.clone();
    let rpc_sync_status = sync_status.clone();
    let rpc_events = events.clone();
    let rpc_builder_market = builder_market.clone();
    let rpc_fee_recipients = fee_recipients.clone();
    // The payload builds the chain actor starts ahead of their slots, which
    // block production collects.
    let prepared_payloads = ethlambda_blockchain::PreparedPayloads::default();
    let rpc_prepared_payloads = prepared_payloads.clone();
    let rpc_p2p = p2p.actor_ref().to_rpc_to_p2p_ref();
    let rpc_custody_columns = match &setup.chain {
        ChainActor::Beacon {
            custody_columns, ..
        } => ethlambda_rpc::CustodyColumns(custody_columns.clone()),
        ChainActor::Lean(..) => ethlambda_rpc::CustodyColumns::default(),
    };
    // Read through discovery's own copy of the record, so the ENR and the
    // addresses it advertises follow it when discv5's IP voting re-signs it.
    // No record, and no addresses, without discovery.
    let rpc_record = p2p
        .local_enr()
        .map(|local_enr| ethlambda_rpc::RecordSource::new(move || local_enr.advertised()))
        .unwrap_or_default();
    let rpc_identity = ethlambda_rpc::BeaconIdentity {
        record: rpc_record,
        metadata: p2p.local_metadata(),
        peers: Some(p2p.peer_table()),
    };
    // Block production builds its payloads with the same execution client the
    // chain actor validates them with.
    let rpc_engine = match &setup.chain {
        ChainActor::Beacon { engine, .. } => engine.clone(),
        ChainActor::Lean(..) => None,
    };

    // Which HTTP surface this node serves follows from the store's own chain
    // tag rather than from the sub-command, so the two can never disagree.
    // A beacon node served `/lean/v0` until now, off a store those handlers
    // cannot read: they reach for lean state variants and metadata keys a
    // beacon directory never carries, so calling one panicked that request.
    let serves_beacon_api = setup.store.chain() == ethlambda_storage::Chain::Beacon;

    let http = tokio::spawn(async move {
        let served = if serves_beacon_api {
            ethlambda_rpc::start_beacon_rpc_server(
                rpc_config,
                rpc_store,
                rpc_sync_status,
                ethlambda_rpc::BeaconApiHandles {
                    p2p: rpc_p2p,
                    payload_attestation_pool: payload_attestation_pool.clone(),
                    builder_market: rpc_builder_market,
                    sync_committee_pool: sync_committee_pool.clone(),
                    fee_recipients: rpc_fee_recipients,
                    attached_validators,
                    prepared_payloads: rpc_prepared_payloads,
                    custody_columns: rpc_custody_columns,
                    engine: rpc_engine,
                    events: rpc_events,
                    client_version: version::engine_client_version(),
                    identity: rpc_identity,
                    builder,
                    builder_fallback,
                    allow_private_builder_urls,
                },
                local_peer_id,
                rpc_shutdown,
            )
            .await
        } else {
            ethlambda_rpc::start_rpc_server(
                rpc_config,
                rpc_store,
                rpc_aggregator,
                rpc_sync_status,
                local_peer_id,
                rpc_events,
                rpc_shutdown,
            )
            .await
        };
        let _ = served.inspect_err(|err| error!(%err, "RPC server failed"));
    });

    let mut anchor_envelope_fetch: Option<(Vec<String>, H256)> = None;
    let blockchain = match setup.chain {
        ChainActor::Lean(validator_keys, config) => {
            BlockChain::spawn(setup.store, validator_keys, config, events)
        }
        ChainActor::Beacon {
            custody_columns,
            engine,
            safe_slots_to_import_optimistically,
            always_prepare_payload,
            anchor_envelope_urls,
            custody_record,
        } => {
            check_custody_set(&custody_columns)?;
            // The last fallible step is behind us and the chain actor, the
            // only importer of blocks and columns, starts next: from here on
            // this start holds its custody set, so the next start compares
            // against it. A start that failed earlier recorded nothing, so
            // it cannot move the next one's `earliest_available_slot`.
            setup.store.set_custody_record(custody_record);
            anchor_envelope_fetch = missing_anchor_envelope_root(&setup.store)
                .filter(|_| !anchor_envelope_urls.is_empty())
                .map(|root| (anchor_envelope_urls, root));
            BlockChain::spawn_beacon(
                setup.store,
                sync_status,
                events,
                custody_columns,
                engine,
                safe_slots_to_import_optimistically,
                ethlambda_blockchain::PayloadPreparation {
                    fee_recipients,
                    builder_market,
                    always_prepare: always_prepare_payload,
                    prepared_payloads,
                },
            )
        }
    };

    let p2p_ref = p2p.actor_ref();
    let p2p_to_block_chain = p2p_ref.to_block_chain_to_p2p_ref();

    // Wire actors together via protocol refs
    blockchain
        .actor_ref()
        .recipient::<InitP2P>()
        .send(InitP2P {
            p2p: p2p_to_block_chain,
        })
        .inspect_err(|err| error!(%err, "Failed to send InitP2P — actors not wired"))?;

    p2p_ref
        .recipient::<InitBlockChain>()
        .send(InitBlockChain {
            blockchain: blockchain.actor_ref().to_p2p_to_block_chain_ref(),
        })
        .inspect_err(|err| error!(%err, "Failed to send InitBlockChain — actors not wired"))?;

    // After both `Init*` sends, so the actor has its p2p handle when an
    // envelope parks waiting for columns. Off the startup path: the fetch is best-effort and a slow peer must not
    // delay the node. The envelope goes through the same chain-actor entry a
    // gossiped one does, so the bid check, the column check and the
    // verification all apply to it.
    if let Some((urls, anchor_root)) = anchor_envelope_fetch {
        let chain = blockchain.actor_ref().to_p2p_to_block_chain_ref();
        tokio::spawn(async move {
            if let Some(envelope) = checkpoint_sync::fetch_anchor_envelope(&urls, anchor_root).await
            {
                let _ = chain
                    .new_execution_payload_envelope(Box::new(envelope), BlockArrival::now())
                    .inspect_err(|err| warn!(%err, "Failed to hand over the anchor's envelope"));
            }
        });
    }

    wait_for_shutdown(RunningNode {
        p2p,
        blockchain,
        http,
        shutdown,
    })
    .await;
    Ok(())
}

/// `(meta_client_name, meta_network_name)` for the telemetry rows.
///
/// An explicit `--telemetry.client-name` wins. Otherwise a lean node uses its
/// `--node-id` (devnets run several nodes per host) and a beacon node
/// `ethlambda@<hostname>`. The hostname is read only on that last path, so a
/// node with telemetry off never asks. A loaded `--network` directory may have
/// no `CONFIG_NAME`, hence the beacon fallback.
///
/// A lean network has no name of its own, so it is `lean-<genesis time>`:
/// two devnets, or one devnet reset with a new genesis, writing to one table
/// stay apart, and every node of one devnet agrees on the name.
fn telemetry_names(
    lean_node_id: Option<&str>,
    explicit: Option<String>,
    chain: ethlambda_storage::Chain,
    config_name: &str,
    genesis_time_secs: u64,
) -> (String, String) {
    let client_name = explicit.unwrap_or_else(|| match lean_node_id {
        Some(node_id) => node_id.to_owned(),
        None => format!("ethlambda@{}", hostname()),
    });
    let network_name = match chain {
        ethlambda_storage::Chain::Lean => format!("lean-{genesis_time_secs}"),
        ethlambda_storage::Chain::Beacon if config_name.is_empty() => "unknown".to_owned(),
        ethlambda_storage::Chain::Beacon => config_name.to_owned(),
    };
    (client_name, network_name)
}

/// `url` sends a username or password as basic auth, unencrypted, to a host
/// that is not this machine.
fn sends_credentials_in_clear(url: &reqwest::Url) -> bool {
    let has_credentials = !url.username().is_empty() || url.password().is_some();
    // An IPv6 host comes back bracketed.
    let host = url.host_str().unwrap_or_default();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    has_credentials && url.scheme() == "http" && !loopback
}

/// This machine's hostname, for the default telemetry client name.
fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is valid for writes of `buf.len()` bytes, and
    // `gethostname` writes at most that many. It may leave no NUL when the
    // name fills the buffer; the `position` fallback below handles that.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        warn!("gethostname failed; telemetry client name falls back to \"unknown\"");
        return "unknown".to_owned();
    }
    let len = buf.iter().position(|&byte| byte == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

/// The root of the anchor block when it is a gloas block whose execution
/// payload envelope the store does not hold.
///
/// The anchor is the finalized block. A node that checkpoint-synced onto a
/// gloas block has the block and state but not the payload its children may
/// build on; asking the checkpoint source for it saves waiting for a FULL
/// child to make the by-root request fetch it.
fn missing_anchor_envelope_root(store: &Store) -> Option<H256> {
    let root = store.latest_finalized().ok()?.root;
    let block = store.get_signed_block(&root).ok()??;
    // Gloas or any later fork (lean sorts last, and is not a beacon fork).
    let fork = block.fork_name();
    if fork < ForkName::Gloas || fork == ForkName::Lean {
        return None;
    }
    let held = store.get_execution_payload_envelope(&root).ok()?.is_some();
    (!held).then_some(root)
}

/// Reject a beacon node with no custody set before it spawns.
///
/// `data_availability_for` used to refuse this per block. It cannot any more:
/// the replay benchmark is a legitimate caller with an empty set, and the
/// actor cannot tell the two apart. A node can, here, once, at startup.
fn check_custody_set(custody_columns: &[u64]) -> eyre::Result<()> {
    eyre::ensure!(
        !custody_columns.is_empty(),
        "beacon node computed an empty custody set; it would treat every fulu \
         block as available without checking a column"
    );
    Ok(())
}

/// How long shutdown waits for the last telemetry rows to reach ClickHouse:
/// one request's timeout plus a margin, so a reachable server gets them and an
/// unreachable one does not hold the exit up for long.
const TELEMETRY_FLUSH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(12);

/// Wait for ctrl-c or SIGTERM, then stop and join whatever is running.
///
/// A 2nd, 3rd and 4th signal, ctrl-c or SIGTERM in any mix, escalate to
/// `std::process::exit(1)` rather than leaving shutdown stuck on an actor that
/// hangs in `stop()`/`join()` (see [`ShutdownSignals::force_exit_on_repeats`]).
///
/// Both signals are listened for before `Node initialized` is logged, so a
/// signal sent once that line is out is never lost or fatal. One sent earlier,
/// during startup, still has its default action: see the `shutdown` module.
///
/// Shared by both chains. Mainnet used to park on `pending()` here, so a
/// follower killed mid-write left recovery to do; it now tears down the same
/// way the lean node does.
async fn wait_for_shutdown(node: RunningNode) {
    let mut signals = ShutdownSignals::listen();
    info!("Node initialized");

    // 1st ctrl+c or SIGTERM: start graceful shutdown
    let signal = signals.recv().await;
    info!(
        signal,
        "Shutdown signal received, stopping actors and servers..."
    );

    signals.force_exit_on_repeats();

    let blockchain_ref = node.blockchain.actor_ref().clone();
    let p2p_ref = node.p2p.actor_ref().clone();

    blockchain_ref.context().stop();
    p2p_ref.context().stop();
    node.shutdown.cancel();

    blockchain_ref.join().await;
    p2p_ref.join().await;
    let _ = node.http.await;

    // After the actors, which are the only telemetry emitters.
    ethlambda_telemetry::shutdown(TELEMETRY_FLUSH_TIMEOUT).await;

    info!("Shutdown complete");
}

/// `node`'s bootnodes: the ENRs in its `--bootnodes` file, if one was given.
///
/// A lean network's ENRs are per-deployment, so there is no list to default to
/// and an absent flag means this node reaches peers only through discv5, which
/// a lean node runs only with `--discovery.enable`, or by being dialed. That
/// case warns, and so does a file that yields no usable ENR, because a node
/// that then finds nobody is islanded and otherwise looks healthy. A file that
/// was named and cannot be read is an error, so a typo does not look like "no
/// peers".
fn lean_bootnodes(file: Option<&Path>) -> eyre::Result<Vec<Bootnode>> {
    match file {
        Some(path) => {
            let bootnodes = parse_enrs(read_bootnode_strings(path)?);
            // `parse_enrs` words its own warning for the list, since `beacon`
            // adds to its result; here the file is the node's whole list.
            if bootnodes.is_empty() {
                warn!(
                    file = %path.display(),
                    "The --bootnodes file gave no usable bootnode: starting with no bootnodes."
                );
            }
            Ok(bootnodes)
        }
        None => {
            warn!(
                "No --bootnodes file supplied: starting with no bootnodes. This node can \
                 only find peers via discv5 (--discovery.enable) or by being dialed."
            );
            Ok(Vec::new())
        }
    }
}

/// `beacon`'s bootnodes: its `--bootnodes` entries, then the resolved
/// network's own list.
///
/// Additive, as Lighthouse's `--boot-nodes` is, so naming one extra peer never
/// costs the node the network's published seeds. The two halves fail
/// differently on purpose. A command-line entry was typed to reach that peer,
/// so one that does not parse aborts startup rather than leave the node on a
/// list it was not given; the network's list keeps [`parse_enrs`]' rule and
/// skips a bad entry with a warning. Duplicates are left for `build_swarm`,
/// which merges bootnodes by peer id.
///
/// `discovery_ip` is the address discovery binds, which [`parse_bootnode`]
/// checks each command-line entry against.
///
/// Logs the two counts once: the network's half can shrink silently through
/// skipped entries, and the line is what shows how much of the list the
/// command line contributed. Warns when the result is empty, which leaves
/// discv5 with no seed.
fn beacon_bootnodes(
    cli_entries: &[String],
    network_entries: Vec<String>,
    discovery_ip: IpAddr,
) -> eyre::Result<Vec<Bootnode>> {
    let mut bootnodes = Vec::new();
    // A blank entry is skipped here, where `parse_bootnode` would refuse it:
    // `--bootnodes ""` and a trailing comma both leave one, and mean
    // "nothing".
    for entry in cli_entries.iter().map(|entry| entry.trim()) {
        if entry.is_empty() {
            continue;
        }
        // `allow_hyphen_values` lets a value-less `--bootnodes` take the next
        // flag as its value. No ENR starts with `--`, so this is that flag,
        // not a bootnode. An ENR is an RLP list whose payload is over 55 bytes
        // (the signature alone is 64) and at most 300, so its first byte is
        // 0xf8 or 0xf9. In base64 that byte's top six bits (111110) make the
        // first character `-`, and its low two bits (00 or 01) put the second
        // character in A-Z or a-f, never `-`.
        if entry.starts_with("--") {
            eyre::bail!(
                "--bootnodes was given no value: it took the flag \"{entry}\" as its value"
            );
        }
        let bootnode = parse_bootnode(entry, discovery_ip).map_err(|reason| {
            // `--bootnodes` named a file on `beacon` until it became a list,
            // and launch scripts still pass one. Checked only after a parse
            // failure, so no entry that parses is ever read from disk. A
            // bootnode file's usual extensions count too, so a path that does
            // not exist (a typo, or a file the launcher stopped writing) gets
            // the same hint rather than a decoding error.
            let path = Path::new(entry);
            let file_like = path.is_file()
                || matches!(
                    path.extension().and_then(|ext| ext.to_str()),
                    Some("yaml" | "yml" | "txt")
                );
            if file_like {
                eyre::eyre!(
                    "--bootnodes entry \"{entry}\" looks like a file: beacon --bootnodes \
                     now takes a comma-separated list of ENRs and multiaddrs, not a file. \
                     Pass the records themselves, joined with commas, without a YAML \
                     list's \"- \" markers or any comments. They are added to the \
                     network's own bootnodes, not put in their place; a network loaded \
                     from a directory can list them in its bootstrap_nodes.yaml instead"
                )
            } else {
                eyre::eyre!("invalid --bootnodes entry \"{entry}\": {reason}")
            }
        })?;
        bootnodes.push(bootnode);
    }
    let from_command_line = bootnodes.len();

    let from_network = parse_enrs(network_entries);
    info!(
        from_command_line,
        from_network = from_network.len(),
        "Resolved bootnodes"
    );
    bootnodes.extend(from_network);
    // `parse_enrs` warns about its own list only, and only when that list
    // named entries; a network directory with no bootnode file names none.
    if bootnodes.is_empty() {
        warn!(
            "No bootnodes: neither --bootnodes nor the network's own list gave one. \
             discv5 has no seed, so this node finds peers only when one reaches it first."
        );
    }
    Ok(bootnodes)
}

/// Read a bootnode file into one ENR string per entry.
///
/// Reads `node`'s `--bootnodes` file and a loaded network directory's
/// `bootstrap_nodes.yaml`/`.txt` (`network::dir`); each result goes to
/// [`parse_enrs`], which skips an unusable record with a warning rather than
/// failing startup, and warns again if that leaves the list empty. `beacon`'s
/// own `--bootnodes` is a list, not a file, and never comes through here.
///
/// YAML first, then a line-oriented fallback. The two sub-commands arrived
/// with different readers: `node` required a strict YAML sequence, `beacon`
/// used a tolerant line parser so that a list pasted from a chat message or a
/// comment left in the file would still work. Trying YAML first makes the
/// merged reader a true superset of both, which a line parser alone is not: a
/// quoted (`"enr:..."`) or flow-style (`["enr:...", ...]`) sequence is valid
/// YAML that `node` accepted before, and a line parser would hand its quotes
/// and brackets on to `parse_enrs`.
///
/// The fallback is not an error path. Anything YAML rejects, a bare list with
/// no `- ` markers or a stray `#` comment in a file that is otherwise a flow
/// sequence, is exactly what the tolerant reader exists for.
fn read_bootnode_strings(path: &Path) -> eyre::Result<Vec<String>> {
    let contents = std::fs::read_to_string(path)
        .wrap_err_with(|| format!("failed to read bootnodes from {}", path.display()))?;
    Ok(parse_bootnode_strings(&contents))
}

/// [`read_bootnode_strings`] without the file: also what a built-in network's
/// embedded `bootstrap_nodes.yaml` is read through, so a file on disk and a
/// file in the binary cannot be parsed two different ways.
fn parse_bootnode_strings(contents: &str) -> Vec<String> {
    if let Ok(entries) = serde_yaml_ng::from_str::<Vec<String>>(contents) {
        return entries;
    }

    contents
        .lines()
        .map(|line| line.trim().trim_start_matches("- ").trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.to_string())
        .collect()
}

/// Apply the Shadow-simulator sim-cost / fake-XMSS configuration from the CLI.
///
/// Compiled only under the `shadow-integration` feature. Call once at startup,
/// before any consensus/aggregation work, so the fake-proof and sim-cost hooks
/// are installed before the first signing or aggregation path runs.
#[cfg(feature = "shadow-integration")]
fn init_shadow_cost(shadow: &cli::ShadowOptions) {
    info!(
        fake = shadow.shadow_xmss_fake,
        aggregate_rate = ?shadow.shadow_xmss_aggregate_signatures_rate,
        verify_rate = ?shadow.shadow_xmss_verify_aggregated_signatures_rate,
        merge_rate = ?shadow.shadow_xmss_merge_rate,
        fake_proof_size = shadow.shadow_xmss_fake_proof_size,
        "Applying Shadow XMSS sim-cost / fake-XMSS config"
    );
    ethlambda_crypto::shadow_cost::init(
        shadow.shadow_xmss_fake,
        shadow.shadow_xmss_aggregate_signatures_rate,
        shadow.shadow_xmss_verify_aggregated_signatures_rate,
        shadow.shadow_xmss_merge_rate,
        shadow.shadow_xmss_fake_proof_size as usize,
    );
}

/// Boot the binary in Hive test-driver mode.
///
/// Skips every consensus/p2p subsystem and just exposes the
/// `/lean/v0/test_driver/...` HTTP endpoints over the configured API port.
/// The driver-mode store is seeded with an empty in-memory state and is
/// replaced on every `fork_choice/init` request from the simulator.
async fn run_test_driver(rpc_config: RpcConfig) -> eyre::Result<()> {
    use tokio::sync::RwLock;

    // Before `Test-driver RPC ready`, so a signal sent once that line is out
    // is never lost or fatal; `tests/shutdown.rs` relies on it.
    let mut signals = ShutdownSignals::listen();

    let driver: ethlambda_rpc::test_driver::DriverState =
        Arc::new(RwLock::new(ethlambda_rpc::test_driver::empty_driver_store()));

    let shutdown_token = CancellationToken::new();
    let rpc_shutdown = shutdown_token.clone();

    let rpc_handle = tokio::spawn(async move {
        if let Err(err) =
            ethlambda_rpc::start_test_driver_rpc_server(rpc_config, driver, rpc_shutdown).await
        {
            error!(%err, "Test-driver RPC server failed");
        }
    });

    info!("Test-driver RPC ready");

    let signal = signals.recv().await;
    info!(
        signal,
        "Shutdown signal received, stopping test-driver RPC..."
    );
    signals.force_exit_on_repeats();
    shutdown_token.cancel();
    let _ = rpc_handle.await;
    info!("Shutdown complete");

    Ok(())
}

/// Subset of `validator-config.yaml` consumed by ethlambda.
///
/// The `config` block is a network-wide settings bag shared across clients;
/// only fields ethlambda actually reads are deserialized. The `validators`
/// list feeds the node-name registry passed to `P2P::spawn`.
#[derive(Debug, Deserialize)]
struct ValidatorConfigFile {
    #[serde(default)]
    config: ValidatorConfigBlock,
    validators: Vec<ValidatorConfigEntry>,
}

#[derive(Debug, Default, Deserialize)]
struct ValidatorConfigBlock {
    #[serde(default)]
    attestation_committee_count: Option<u64>,
}

fn deserialize_secp256k1_privkey<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;
    let s = String::deserialize(deserializer)?;
    let hex_str = s.strip_prefix("0x").unwrap_or(&s);
    let bytes =
        hex::decode(hex_str).map_err(|_| D::Error::custom("privkey: invalid hex string"))?;
    bytes.try_into().map_err(|b: Vec<u8>| {
        D::Error::custom(format!("privkey: expected 32 bytes, got {}", b.len()))
    })
}

#[derive(Debug, Deserialize)]
struct ValidatorConfigEntry {
    name: String,
    #[serde(deserialize_with = "deserialize_secp256k1_privkey")]
    privkey: [u8; 32],
}

fn read_validator_config_file(path: impl AsRef<Path>) -> eyre::Result<ValidatorConfigFile> {
    let path = path.as_ref();
    let yaml = std::fs::read_to_string(path).wrap_err_with(|| {
        format!(
            "failed to read validator config file from {}",
            path.display()
        )
    })?;
    serde_yaml_ng::from_str(&yaml).wrap_err_with(|| {
        format!(
            "failed to parse validator config file from {}",
            path.display()
        )
    })
}

fn load_node_names(file: &ValidatorConfigFile) -> HashMap<PeerId, String> {
    let names_and_privkeys = file
        .validators
        .iter()
        .map(|v| (v.name.clone(), v.privkey))
        .collect();

    ethlambda_p2p::derive_peer_ids(names_and_privkeys)
}

/// One entry in `annotated_validators.yaml` as emitted by `lean-quickstart`'s
/// genesis generator.
///
/// Each validator appears twice in the file under its node name: once with the
/// attester key and once with the proposer key. The role is determined by the
/// `_attester_` / `_proposer_` substring in `privkey_file`.
#[derive(Debug, Deserialize, Clone)]
struct AnnotatedValidator {
    index: u64,
    /// Parsed for hex-format validation only; not currently cross-checked
    /// against the loaded secret key's derived public key.
    #[serde(rename = "pubkey_hex", deserialize_with = "deser_pubkey_hex")]
    _pubkey_hex: ValidatorPubkeyBytes,
    privkey_file: PathBuf,
}

pub fn deser_pubkey_hex<'de, D>(d: D) -> Result<ValidatorPubkeyBytes, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;

    let value = String::deserialize(d)?;
    let pubkey: ValidatorPubkeyBytes = hex::decode(&value)
        .map_err(|_| D::Error::custom("ValidatorPubkey value is not valid hex"))?
        .try_into()
        .map_err(|_| {
            D::Error::custom(format!(
                "ValidatorPubkey length != {}",
                ethlambda_types::state::PUBLIC_KEY_SIZE
            ))
        })?;
    Ok(pubkey)
}

/// Classify a privkey file as attestation or proposal based on the filename.
///
/// Matches zeam's (`pkgs/cli/src/node.zig:540`) and lantern's
/// (`client_keys.c:606`) routing, which lets all three clients share the
/// `lean-quickstart` generator output unchanged.
fn classify_role(file: &Path) -> Result<KeyRole, String> {
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("non-utf8 filename '{}'", file.display()))?;
    let is_attester = name.contains("attester");
    let is_proposer = name.contains("proposer");
    match (is_attester, is_proposer) {
        (true, false) => Ok(KeyRole::Attestation),
        (false, true) => Ok(KeyRole::Proposal),
        (false, false) => Err(format!(
            "filename '{name}' must contain 'attester' or 'proposer'"
        )),
        (true, true) => Err(format!(
            "filename '{name}' contains both 'attester' and 'proposer'; ambiguous"
        )),
    }
}

#[derive(Default)]
struct RoleSlots {
    attestation: Option<PathBuf>,
    proposal: Option<PathBuf>,
}

fn read_validator_keys(
    validators_path: impl AsRef<Path>,
    validator_keys_dir: impl AsRef<Path>,
    node_id: &str,
) -> eyre::Result<HashMap<u64, ValidatorKeyPair>> {
    let validators_path = validators_path.as_ref();
    let validator_keys_dir = validator_keys_dir.as_ref();
    let validators_yaml = std::fs::read_to_string(validators_path).wrap_err_with(|| {
        format!(
            "failed to read validators file from {}",
            validators_path.display()
        )
    })?;
    let validator_infos: BTreeMap<String, Vec<AnnotatedValidator>> =
        serde_yaml_ng::from_str(&validators_yaml).wrap_err_with(|| {
            format!(
                "failed to parse validators file from {}",
                validators_path.display()
            )
        })?;

    let validator_vec = validator_infos
        .get(node_id)
        .ok_or_else(|| eyre::eyre!("node ID '{node_id}' not found in validators config"))?;

    let resolve_path = |file: &Path| -> PathBuf {
        if file.is_absolute() {
            file.to_path_buf()
        } else {
            validator_keys_dir.join(file)
        }
    };

    // Group entries per validator index, routing each to its role slot.
    let mut grouped: BTreeMap<u64, RoleSlots> = BTreeMap::new();
    for entry in validator_vec {
        let role = classify_role(&entry.privkey_file).map_err(eyre::Report::msg)?;
        let path = resolve_path(&entry.privkey_file);
        let slots = grouped.entry(entry.index).or_default();
        let target = match role {
            KeyRole::Attestation => &mut slots.attestation,
            KeyRole::Proposal => &mut slots.proposal,
        };
        if target.is_some() {
            eyre::bail!("validator {}: duplicate {role:?} entry", entry.index);
        }
        *target = Some(path);
    }

    let load_key = |path: &Path, purpose: &str| -> eyre::Result<ValidatorSecretKey> {
        let bytes = std::fs::read(path)
            .wrap_err_with(|| format!("failed to read {purpose} key file {}", path.display()))?;
        ValidatorSecretKey::from_bytes(&bytes)
            .map_err(|err| eyre::eyre!("failed to parse {purpose} key {}: {err:?}", path.display()))
    };

    let mut validator_keys = HashMap::new();
    for (idx, slots) in grouped {
        let att_path = slots
            .attestation
            .ok_or_else(|| eyre::eyre!("validator {idx}: missing attester entry"))?;
        let prop_path = slots
            .proposal
            .ok_or_else(|| eyre::eyre!("validator {idx}: missing proposer entry"))?;

        info!(
            %node_id,
            index = idx,
            attestation_key = ?att_path,
            proposal_key = ?prop_path,
            "Loading validator key pair"
        );

        let attestation_key = load_key(&att_path, "attestation")?;
        let proposal_key = load_key(&prop_path, "proposal")?;

        validator_keys.insert(
            idx,
            ValidatorKeyPair {
                attestation_key,
                proposal_key,
            },
        );
    }

    info!(
        %node_id,
        count = validator_keys.len(),
        "Loaded validator key pairs"
    );

    Ok(validator_keys)
}

fn read_hex_file_bytes(path: impl AsRef<Path>) -> eyre::Result<Vec<u8>> {
    let path = path.as_ref();
    let file_content = std::fs::read_to_string(path)
        .wrap_err_with(|| format!("failed to read hex file from {}", path.display()))?;
    let hex_string = file_content.trim().trim_start_matches("0x");
    hex::decode(hex_string)
        .wrap_err_with(|| format!("failed to decode hex file from {}", path.display()))
}

/// Name of the file, inside `--data-dir`, holding the node key generated when
/// `--node-key` is absent.
const STORED_NODE_KEY_FILE: &str = "node.key";

/// Resolve a sub-command's node key: read `--node-key` if given, otherwise the
/// key stored in `data_dir`, generating and storing one first if the directory
/// has none yet.
///
/// Shared by both sub-commands, since `--node-key` is optional on both. A
/// supplied `--node-key` is only read; nothing is written. Without one, the
/// identity is kept beside the chain data it belongs to, so it survives a
/// restart: a lean node keeps its `PeerId`, and with it its place in every
/// peer's scoring and in any ENR its neighbours cached, and a `beacon` node
/// keeps its custody columns, which are a function of this same node id, so
/// the sidecars already on disk stay the ones it advertises and serves.
/// Wiping the data directory resets the identity together with that data.
///
/// The stored file is hex, the format `--node-key` reads, so it can be passed
/// as `--node-key` to another run. It is written at mode `0600` on unix
/// through [`ethlambda_validator::secure_fs::write_private_no_symlink`], and
/// through a `.tmp` sibling renamed into place, so an interrupted first start
/// leaves no partial key behind and a symlink planted at the `.tmp` path is
/// refused rather than followed. A stored file that fails to load is an
/// error, never a cue to generate a replacement, since that would silently
/// discard an identity that was working; the error says that deleting the
/// file is how to ask for a new one.
fn resolve_node_key(node_key_path: Option<&Path>, data_dir: &Path) -> eyre::Result<Vec<u8>> {
    if let Some(path) = node_key_path {
        let key = read_node_key(path)
            .wrap_err_with(|| format!("failed to load node key from {}", path.display()))?;
        info!(path = %path.display(), "Loaded the node key from --node-key");
        return Ok(key);
    }

    let stored = data_dir.join(STORED_NODE_KEY_FILE);
    let exists = stored
        .try_exists()
        .wrap_err_with(|| format!("failed to look for a node key at {}", stored.display()))?;
    if exists {
        let key = read_node_key(&stored).wrap_err_with(|| {
            format!(
                "failed to load the node key stored at {}; deleting the file makes the next \
                 start generate a new one, which gives this node a new identity",
                stored.display()
            )
        })?;
        info!(path = %stored.display(), "Loaded the node key stored in the data directory");
        return Ok(key);
    }

    let generated = secp256k1::SecretKey::new(&mut secp256k1::rand::rngs::OsRng).secret_bytes();
    let contents = format!("{}\n", hex::encode(generated));
    let temporary = data_dir.join(format!("{STORED_NODE_KEY_FILE}.tmp"));
    ethlambda_validator::secure_fs::write_private_no_symlink(&temporary, contents)
        .and_then(|()| std::fs::rename(&temporary, &stored))
        .wrap_err_with(|| format!("failed to store a node key at {}", stored.display()))?;
    info!(
        path = %stored.display(),
        "No --node-key supplied: generated a node key and stored it in the data directory"
    );
    Ok(generated.to_vec())
}

/// Read a hex node key file, refusing bytes that are not a valid secp256k1
/// secret key here rather than leaving `build_swarm` to panic on them.
fn read_node_key(path: &Path) -> eyre::Result<Vec<u8>> {
    let key = read_hex_file_bytes(path)?;
    secp256k1::SecretKey::from_slice(&key)
        .wrap_err("the file does not hold a valid secp256k1 secret key")?;
    Ok(key)
}

/// Fetch the initial state for the node.
///
/// State already on disk wins: a previous run's DB is resumed from whenever it
/// exists and belongs to this network, whether or not `checkpoint_urls` is
/// supplied. `checkpoint_urls` is the fallback for when there is nothing
/// resumable on disk, or when what is there has fallen too far behind the
/// current slot to be worth catching up over P2P
/// ([`MAX_RESUMABLE_DB_STATE_AGE`]).
///
/// With no resumable DB state, a non-empty `checkpoint_urls` performs checkpoint
/// sync by downloading and verifying the finalized state AND signed block from a
/// peer. URLs are tried in order: the first peer that succeeds wins, and
/// failures fall over to the next URL. Startup only aborts if every URL fails.
/// An empty `checkpoint_urls` creates a genesis state from the local genesis
/// configuration.
///
/// Aborting when every URL fails is deliberate, and applies even when a stale
/// resumable DB is in hand: an operator who configured a checkpoint URL asked
/// for a specific anchor, so an unreachable one is a misconfiguration to
/// surface at boot rather than paper over by silently starting a node that is
/// hours behind. Dropping the flag is the way to say "resume whatever is on
/// disk"; that path never aborts.
///
/// Fetching the matching signed block lets the local store serve a valid
/// anchor via the `BlocksByRoot` req-resp protocol; without it, peers
/// requesting the anchor would receive a synthetic block whose hash differs
/// from `latest_finalized.root` and would score-penalize us.
///
/// # Arguments
///
/// * `checkpoint_urls` - Zero or more base URLs of peer API servers
/// * `genesis` - Genesis configuration (for genesis_time verification and genesis state creation)
/// * `backend` - Storage backend for Store creation
///
/// # Returns
///
/// `Ok(Store)` on success, or `Err(CheckpointSyncError)` if checkpoint sync fails.
/// Genesis path is infallible and always returns `Ok`.
async fn fetch_initial_state(
    checkpoint_urls: &[String],
    genesis: &GenesisConfig,
    backend: Arc<dyn StorageBackend>,
) -> Result<Store, checkpoint_sync::CheckpointSyncError> {
    let validators = genesis.validators();

    // Prefer resuming from on-disk state to avoid re-downloading what we
    // already have. Tried before the checkpoint-sync and genesis paths so that
    // a restart without `--checkpoint-sync-url` keeps the chain instead of
    // writing a slot-0 anchor over it.
    //
    // `from_db_state` loads without judging, so the identity check is here:
    // the wrong chain or the wrong genesis aborts startup rather than being
    // built on top of.
    'resume: {
        if let Some(mut store) = Store::from_db_state(backend.clone())? {
            if store.chain() != Chain::Lean {
                return Err(checkpoint_sync::CheckpointSyncError::WrongChain {
                    expected: Chain::Lean,
                    found: store.chain(),
                });
            }

            // The slot duration is deliberately absent from the SSZ state, so the
            // state check below cannot see it: compare the persisted config's time
            // grid. A data directory built at another cadence indexes its blocks
            // against a different time grid, which makes it as foreign as another
            // genesis.
            let persisted_grid = store.config().time_grid();
            genesis
                .verify_time_config(&persisted_grid)
                .inspect_err(|err| {
                    error!(
                        %err,
                        db_genesis_time = persisted_grid.genesis_time,
                        db_milliseconds_per_slot = persisted_grid.milliseconds_per_slot,
                        expected_genesis_time = genesis.genesis_time,
                        expected_milliseconds_per_slot = genesis.milliseconds_per_slot,
                        "Persisted DB was built on a different time grid; refusing to reuse this data directory"
                    )
                })?;

            // Justified and finalized must both have a persisted state before
            // anything else is trusted: `repair_head` below assumes it, and a
            // directory that fails this check needs a fresh anchor, not a
            // storage-layer repair (see `Store::verify_anchor_states`'s doc).
            // Treated exactly like a stale DB below: fall back to checkpoint
            // sync if a URL is configured (`break 'resume` does that, the same
            // way falling out of this `match` without returning does further
            // down), otherwise fail naming the remedy.
            let state = match store.verify_anchor_states() {
                Ok(state) => state,
                Err(err @ ethlambda_storage::Error::AnchorStateLost { checkpoint }) => {
                    if checkpoint_urls.is_empty() {
                        error!(?checkpoint, %err, "Anchor checkpoint's state is missing");
                        return Err(err.into());
                    }
                    warn!(
                        ?checkpoint,
                        "Anchor checkpoint's state is missing; checkpoint sync"
                    );
                    break 'resume;
                }
                Err(err) => return Err(err.into()),
            };

            genesis.verify_state(&state).inspect_err(|err| {
                error!(
                    %err,
                    db_genesis_time = state.genesis_time(),
                    expected_genesis_time = genesis.genesis_time,
                    expected_validators = genesis.genesis_validators.len(),
                    "Persisted DB belongs to a different network; refusing to reuse this data directory"
                )
            })?;

            // The only mutation on this path, and only reached once both
            // checks above have passed; see `Store::from_db_state`'s doc.
            // `repair_head` can raise the same `AnchorStateLost` its own doc
            // lists as one of its three outcomes (the walk reaching at or
            // below finalized), so it gets the same fallback rather than a
            // bare `?`: a node with a checkpoint-sync URL configured should
            // resync, not abort, in exactly the situation this repair exists
            // for.
            match store.repair_head() {
                Ok(()) => {}
                Err(err @ ethlambda_storage::Error::AnchorStateLost { checkpoint }) => {
                    if checkpoint_urls.is_empty() {
                        error!(?checkpoint, %err, "Anchor checkpoint's state is missing");
                        return Err(err.into());
                    }
                    warn!(
                        ?checkpoint,
                        "Anchor checkpoint's state is missing; checkpoint sync"
                    );
                    break 'resume;
                }
                Err(err) => return Err(err.into()),
            }

            let now_ms = SystemTime::UNIX_EPOCH
                .elapsed()
                .expect("already past the unix epoch")
                .as_millis() as u64;
            let current_slot =
                now_ms.saturating_sub(genesis.genesis_time * 1000) / genesis.milliseconds_per_slot;
            let head_slot = store.head_slot();
            let gap = current_slot.saturating_sub(head_slot);
            if gap <= MAX_RESUMABLE_DB_STATE_AGE {
                info!(head_slot, current_slot, gap, "Resuming from existing DB");
                return Ok(store);
            }
            // No checkpoint URL was configured, so just run the node
            // against the data directory it was given: that is the setup
            // asked for, and there is no anchor to switch to. The warning
            // is the point of this arm, since the DB is known to be stale
            // and range sync may not be able to close a gap this large:
            // peers prune block signatures past `SIGNATURE_PRUNING_RANGE`,
            // so beyond that horizon they cannot serve the history the
            // node is missing.
            if checkpoint_urls.is_empty() {
                warn!(head_slot, current_slot, gap, "DB is stale; resuming anyway");
                return Ok(store);
            }
            warn!(head_slot, current_slot, gap, "DB is stale; checkpoint sync");
        }
    }

    if checkpoint_urls.is_empty() {
        info!("No checkpoint sync URL provided, initializing from genesis state");
        let genesis_state = State::from_genesis(genesis.genesis_time, validators);
        return Ok(Store::from_anchor_state(
            backend,
            genesis_state,
            genesis.milliseconds_per_slot,
        ));
    }

    // Checkpoint sync path: try URLs in order, fail over to the next on error.
    info!(?checkpoint_urls, "Starting checkpoint sync");

    let (state, signed_block) = checkpoint_sync::fetch_anchor_with_retry(
        checkpoint_urls,
        genesis.genesis_time,
        genesis.genesis_validators_root(),
    )
    .await?;

    info!(
        slot = state.slot,
        validators = state.validators.len(),
        finalized_slot = state.latest_finalized.slot,
        anchor_block_slot = signed_block.message.slot,
        "Checkpoint sync complete"
    );

    // Initialize the store from state + anchor block body, then persist the
    // signatures so we can serve the anchor on BlocksByRoot. `insert_signed_block`
    // overlaps with what `get_forkchoice_store` already wrote, but it's
    // idempotent and the only path that also stores `BlockProof`.
    let anchor_root = signed_block.message.header().hash_tree_root();
    let mut store = Store::get_forkchoice_store(
        backend,
        state,
        signed_block.message.clone(),
        genesis.milliseconds_per_slot,
    )
    .inspect_err(|err| error!(%err, "Failed to initialize store from anchor state and block"))
    .map_err(|_| checkpoint_sync::CheckpointSyncError::AnchorPairingMismatch)?;
    store
        .insert_signed_block(anchor_root, SignedBeaconBlock::Lean(signed_block))
        .inspect_err(|err| error!(%err, "Failed to insert anchor signed block into store"))
        .map_err(|_| checkpoint_sync::CheckpointSyncError::StoreInsertSignedBlock)?;
    Ok(store)
}

/// Name the first configuration field that disagrees with the persisted one
/// in a way this directory's contents rule out.
///
/// A changed fork epoch leaves genesis time and the validators root untouched,
/// so `verify_state_genesis` cannot see it, while putting this node on a
/// different chain from its peers at that epoch. Comparing the whole struct
/// catches it, and naming the field is what makes the failure actionable:
/// Lighthouse reports the same situation as an SSZ decode error whose own
/// message admits it is guessing between a wrong network and a corrupt
/// database.
///
/// The fork schedule is compared against what the directory holds rather
/// than for equality, because scheduling a fork is an edit to exactly these
/// fields, made after every existing node initialized its directory. A fork's
/// version and epoch may change as long as this directory has processed
/// nothing of that fork under either schedule, so both the stored and the
/// supplied epoch must lie past `processed_through`, the latest epoch this
/// directory holds a block or state of. That accepts a fork scheduled ahead
/// of the chain (unset before, set now) or moved while still ahead of it. It
/// refuses one moved onto or off epochs already processed, since those were
/// validated under the other schedule. `blob_schedule` follows the same rule:
/// its entries up to `processed_through` must match.
fn first_config_difference(
    persisted: &Config,
    supplied: &Config,
    processed_through: Epoch,
) -> Option<String> {
    macro_rules! compare {
        ($($field:ident),+ $(,)?) => {
            $(
                if persisted.$field != supplied.$field {
                    return Some(format!(
                        "{}: directory has {:?}, config file says {:?}",
                        stringify!($field), persisted.$field, supplied.$field
                    ));
                }
            )+
        };
    }

    // Every field of `Config`, named once, with no `..`: adding a field there
    // is a compile error here until it is triaged into `compare!` below or
    // bound to `_` with a comment saying why it is operator tuning rather
    // than chain identity. This binds nothing useful (`compare!` reads
    // `persisted`/`supplied` directly); it exists purely to force that
    // choice.
    let Config {
        // Identity. `preset_base` is compared below: `select_preset` and the
        // directory's preset byte already pin the active preset, and this
        // also pins the stored string, which `/eth/v1/config/spec` reports, to
        // the file's. `config_name` is only a label with no consensus effect,
        // so the caller warns about a changed one rather than refusing it:
        // renaming a devnet must not cost its nodes their data directories.
        preset_base: _,
        config_name: _,

        // Genesis construction: read only while building a genesis state
        // from Eth1 deposit history, never again once one exists. Not chain
        // identity for a directory that already has a state.
        min_genesis_active_validator_count: _,
        min_genesis_time: _,
        genesis_delay: _,
        // Comes from the genesis state, not the config file;
        // `verify_state_genesis` already covers it.
        genesis_time: _,

        // Fork scheduling: compared per fork below, against what this
        // directory has processed. Changes which fork a block signs under and
        // when, so a mismatch on a processed epoch silently forks this node
        // from its peers.
        genesis_fork_version: _,
        altair_fork_version: _,
        altair_fork_epoch: _,
        bellatrix_fork_version: _,
        bellatrix_fork_epoch: _,
        capella_fork_version: _,
        capella_fork_epoch: _,
        deneb_fork_version: _,
        deneb_fork_epoch: _,
        electra_fork_version: _,
        electra_fork_epoch: _,
        fulu_fork_version: _,
        fulu_fork_epoch: _,
        gloas_fork_version: _,
        gloas_fork_epoch: _,

        // Time parameters: `seconds_per_slot`/`slot_duration_ms` (compared
        // below) move every slot boundary. The rest are operator-visible
        // timing preferences (reorg cutoffs, sync-message windows) that do
        // not change which block is valid.
        seconds_per_slot: _,
        slot_duration_ms: _,
        seconds_per_eth1_block: _,
        // Compared below: bounds how many validators may enter the
        // exit/activation queue and when a proposer/exiting validator is
        // eligible, both state-transition rules.
        min_validator_withdrawability_delay: _,
        shard_committee_period: _,
        eth1_follow_distance: _,
        attestation_due_bps: _,
        aggregate_due_bps: _,
        proposer_reorg_cutoff_bps: _,
        sync_message_due_bps: _,
        contribution_due_bps: _,
        attestation_due_bps_gloas: _,
        aggregate_due_bps_gloas: _,
        sync_message_due_bps_gloas: _,
        contribution_due_bps_gloas: _,
        payload_due_bps: _,
        payload_attestation_due_bps: _,
        // Compared below, alongside `min_validator_withdrawability_delay`:
        // the builder-registry counterpart, also a state-transition rule.
        min_builder_withdrawability_delay: _,

        // Validator cycle: compared below. Churn and inactivity-leak
        // parameters change which exits, activations and inactivity scores a
        // block may legally carry.
        inactivity_score_bias: _,
        inactivity_score_recovery_rate: _,
        ejection_balance: _,
        min_per_epoch_churn_limit: _,
        churn_limit_quotient: _,
        max_per_epoch_activation_churn_limit: _,
        min_per_epoch_churn_limit_electra: _,
        max_per_epoch_activation_exit_churn_limit: _,
        churn_limit_quotient_gloas: _,
        max_per_epoch_activation_churn_limit_gloas: _,

        // Fork choice: weighting/timing knobs a node applies to its own view
        // of the chain. They change which head a node *prefers*, not which
        // block is valid, so two nodes running different values still agree
        // on validity.
        proposer_score_boost: _,
        reorg_head_weight_threshold: _,
        reorg_parent_weight_threshold: _,
        reorg_max_epochs_since_finalization: _,

        // Transition (bellatrix): these only judge the merge transition block
        // (`validate_merge_block`), and every shipped network is past its
        // merge. Sepolia's file does set the `TERMINAL_BLOCK_HASH` override
        // its merge used, but no block a node imports today is checked
        // against it. Not worth chain-identity treatment for the same reason
        // the fork-choice group above is not.
        terminal_total_difficulty: _,
        terminal_block_hash: _,
        terminal_block_hash_activation_epoch: _,

        // Blob limits: compared below, `blob_schedule` only up to the epochs
        // this directory has processed. Bound how many blobs a block may
        // legally carry.
        max_blobs_per_block_deneb: _,
        max_blobs_per_block_electra: _,
        blob_schedule: _,

        // Networking: describe the wire, not the state transition. A
        // config.yaml carries them only so `/eth/v1/config/spec` can echo
        // them back; nothing here changes which block is valid.
        attestation_propagation_slot_range: _,
        attestation_subnet_count: _,
        attestation_subnet_extra_bits: _,
        blob_sidecar_subnet_count: _,
        blob_sidecar_subnet_count_electra: _,
        data_column_sidecar_subnet_count: _,
        epochs_per_subnet_subscription: _,
        max_payload_size: _,
        max_request_blocks: _,
        max_request_blocks_deneb: _,
        max_request_payloads: _,
        maximum_gossip_clock_disparity: _,
        message_domain_invalid_snappy: _,
        message_domain_valid_snappy: _,
        min_epochs_for_blob_sidecars_requests: _,
        min_epochs_for_data_column_sidecars_requests: _,
        min_transaction_gas: _,
        subnets_per_node: _,

        // Deposit contract: compared below. Never read by the state
        // transition itself (a deposit is processed from the block, not the
        // contract), but kept as a network fingerprint: two networks sharing
        // every consensus parameter while watching different Eth1 contracts
        // are still different networks.
        deposit_chain_id: _,
        deposit_network_id: _,
        deposit_contract_address: _,

        // PeerDAS custody: describes what this node samples/custodies, an
        // operator/wire choice, not a state-transition rule. Validator
        // custody reads `balance_per_additional_custody_group` and
        // `validator_custody_requirement` off the running config, so a changed
        // value applies to the next requirement it computes; the count already
        // recorded in the directory stands either way, since it never falls.
        balance_per_additional_custody_group: _,
        custody_requirement: _,
        number_of_custody_groups: _,
        samples_per_slot: _,
        validator_custody_requirement: _,

        // Compared below: electra's Gwei-denominated consolidation churn
        // limit, alongside the other churn fields above.
        consolidation_churn_limit_quotient: _,

        // Networking (added after an incomplete initial key list): the same
        // wire-description reasoning as the networking group above.
        attestation_subnet_prefix_bits: _,
        max_request_blob_sidecars: _,
        max_request_blob_sidecars_electra: _,
        max_request_data_column_sidecars: _,
        min_epochs_for_block_requests: _,

        // Advisory, a validator client's default gas limit: the specification
        // says it adds no validity rule, so the file's always wins, written
        // over the stored config by the caller. In a directory that predates its
        // row, `persisted` already holds the file's
        // (`Store::fill_missing_config_keys`).
        gas_limit_schedule: _,
    } = persisted;

    compare!(preset_base);

    for fork in ForkName::ALL {
        let (stored_epoch, supplied_epoch) =
            (persisted.fork_epoch(fork), supplied.fork_epoch(fork));
        let (stored_version, supplied_version) =
            (persisted.fork_version(fork), supplied.fork_version(fork));
        if stored_epoch == supplied_epoch && stored_version == supplied_version {
            continue;
        }
        // Ahead of everything processed under both schedules, so nothing
        // stored was validated under either one's view of this fork.
        if stored_epoch.min(supplied_epoch) > processed_through {
            continue;
        }
        let (field, stored, supplied) = if stored_epoch != supplied_epoch {
            let field = format!("{fork}_fork_epoch");
            (field, stored_epoch.to_string(), supplied_epoch.to_string())
        } else {
            // Phase0's version is the only one not named after its fork.
            let field = match fork {
                ForkName::Phase0 => "genesis_fork_version".to_string(),
                _ => format!("{fork}_fork_version"),
            };
            (
                field,
                format!("{stored_version:?}"),
                format!("{supplied_version:?}"),
            )
        };
        return Some(format!(
            "{field}: directory has {stored}, config file says {supplied}, \
             and this directory has processed through epoch {processed_through}"
        ));
    }

    let processed_blob_entries = |config: &Config| -> Vec<_> {
        config
            .blob_schedule
            .iter()
            .filter(|entry| entry.epoch <= processed_through)
            .copied()
            .collect()
    };
    let (stored_entries, supplied_entries) = (
        processed_blob_entries(persisted),
        processed_blob_entries(supplied),
    );
    if stored_entries != supplied_entries {
        return Some(format!(
            "blob_schedule through epoch {processed_through}: directory has \
             {stored_entries:?}, config file says {supplied_entries:?}"
        ));
    }

    compare!(
        seconds_per_slot,
        slot_duration_ms,
        min_validator_withdrawability_delay,
        min_builder_withdrawability_delay,
        shard_committee_period,
        inactivity_score_bias,
        inactivity_score_recovery_rate,
        ejection_balance,
        min_per_epoch_churn_limit,
        churn_limit_quotient,
        max_per_epoch_activation_churn_limit,
        min_per_epoch_churn_limit_electra,
        max_per_epoch_activation_exit_churn_limit,
        churn_limit_quotient_gloas,
        max_per_epoch_activation_churn_limit_gloas,
        consolidation_churn_limit_quotient,
        max_blobs_per_block_deneb,
        max_blobs_per_block_electra,
        deposit_chain_id,
        deposit_network_id,
        deposit_contract_address,
    );
    None
}

/// Refuses an anchor state in `fork` if this node cannot follow that fork.
///
/// Every fork is followed today, gloas included, so this lets every anchor
/// through. A gloas anchor starts with no payload known (`payloads` is empty
/// in `fork_choice::get_forkchoice_store`), so its head is EMPTY and the
/// first FULL child is held until the actor fetches the parent's envelope.
/// The guard stays for the next fork the node cannot follow: checked ahead of
/// any store construction, on both anchor sources (a loaded network's genesis
/// state and a checkpoint provider's finalized state), so a rejected anchor
/// writes nothing to the data directory.
///
/// Keeps the refusal distinguishable from a peer serving a mismatched anchor
/// pair: reporting both as `AnchorPairingMismatch` would tell an operator to
/// look for a bad peer when the real answer is "wait for this build to support
/// the fork".
fn refuse_unfollowable_fork(fork: ForkName) -> Result<(), checkpoint_sync::CheckpointSyncError> {
    if fork.is_followed() {
        Ok(())
    } else {
        Err(checkpoint_sync::CheckpointSyncError::UnsupportedFork { fork })
    }
}

/// Fetch the initial state for a beacon node.
///
/// The beacon twin of [`fetch_initial_state`], with the same precedence: a
/// resumable directory wins over a download, and a download wins over a
/// directory that has fallen too far behind
/// ([`MAX_RESUMABLE_DB_STATE_AGE`]).
///
/// One row differs, and only partly. Lean initializes from its genesis config
/// when there is neither a DB nor a URL; beacon does the same for a
/// [`network::NetworkSource::Loaded`] network, since a freshly started devnet
/// has no checkpoint provider at slot 0 and this is the only way to join one.
/// A built-in network still aborts: this node imports nothing at startup, so
/// it would park at slot 0 while claiming to follow a chain that has been live
/// for years (and no built-in network carries a genesis state at all; see
/// [`network::built_in`]). See [`genesis_anchor_block`] for the block this
/// pairs with the genesis state to build that anchor.
///
/// Staleness reuses [`MAX_RESUMABLE_DB_STATE_AGE`], which is expressed in
/// slots: 90 minutes at beacon's 12-second slots against 30 at lean's four.
/// Worth revisiting when block import lands and the cost of a gap becomes
/// real. It gives a directory up for a download only without
/// `weak_subjectivity_checkpoint`: under one, checkpoint sync takes that
/// checkpoint's own state alone, which a provider may no longer serve once it
/// has finalized further, while the directory was held to the checkpoint all
/// along. So a pinned node resumes however long it was stopped, and catches up
/// over p2p.
///
/// A checkpoint sync anchor is also held to weak subjectivity at the wall
/// clock (`checkpoint_sync::WeakSubjectivityCheck`): refused when it is ahead of
/// it or past its own weak subjectivity period, and, with
/// `weak_subjectivity_checkpoint` (`--weak-subjectivity-checkpoint`), when
/// it is not that checkpoint's own state, which then finalizes it. Every
/// other start is held to that checkpoint too: a resumed directory must not
/// contradict it (`checkpoint_sync::verify_resumed_weak_subjectivity`), nor
/// a genesis anchor at epoch 0
/// (`checkpoint_sync::verify_genesis_weak_subjectivity`), and one that has
/// not finalized it yet keeps it on the store, where fork choice holds block
/// import and the head to it until finality reaches its epoch.
async fn fetch_initial_beacon_state(
    checkpoint_urls: &[String],
    backend: Arc<dyn StorageBackend>,
    source: &network::NetworkSource,
    weak_subjectivity_checkpoint: Option<ethlambda_types::beacon::containers::shared::Checkpoint>,
) -> Result<Store, checkpoint_sync::CheckpointSyncError> {
    let config = source.config().clone();
    let genesis = source.genesis();

    'resume: {
        // Opened without writing: whatever the open would write is committed
        // with the rest of the resume below, once nothing is left to refuse
        // it.
        if let Some((mut store, deferred)) = Store::from_db_state_deferred(backend.clone())? {
            if store.chain() != Chain::Beacon {
                return Err(checkpoint_sync::CheckpointSyncError::WrongChain {
                    expected: Chain::Beacon,
                    found: store.chain(),
                });
            }

            // Justified and finalized must both have a persisted state before
            // anything else is trusted: `repair_head` below assumes it, and a
            // directory that fails this check needs a fresh anchor, not a
            // storage-layer repair (see `Store::verify_anchor_states`'s doc).
            // Treated exactly like a stale DB below: fall back to checkpoint
            // sync if a URL is configured (`break 'resume` does that, the same
            // way falling out of this `match` without returning does further
            // down), otherwise fail naming the remedy.
            let state = match store.verify_anchor_states() {
                Ok(state) => state,
                Err(err @ ethlambda_storage::Error::AnchorStateLost { checkpoint }) => {
                    if checkpoint_urls.is_empty() {
                        error!(?checkpoint, %err, "Anchor checkpoint's state is missing");
                        return Err(err.into());
                    }
                    warn!(
                        ?checkpoint,
                        "Anchor checkpoint's state is missing; checkpoint sync"
                    );
                    break 'resume;
                }
                Err(err) => return Err(err.into()),
            };

            verify_state_genesis(
                &state,
                genesis.genesis_time,
                genesis.genesis_validators_root,
            )
            .inspect_err(|err| {
                error!(
                    %err,
                    db_genesis_time = state.genesis_time(),
                    expected_genesis_time = genesis.genesis_time,
                    "Persisted DB belongs to a different network; refusing to reuse this data directory"
                )
            })?;

            // The latest epoch anything here was processed at. Every imported
            // block is in `LiveChain`, and the finalized state can sit past
            // its own block: a checkpoint-sync anchor advanced through empty
            // slots.
            let processed_slot = store
                .max_live_chain_slot()?
                .unwrap_or_default()
                .max(state.slot());
            let processed_through = compute_epoch_at_slot(processed_slot);

            // A config key this directory predates has no stored value to
            // compare, so it is added from the config file rather than
            // refused; `Store::commit_resumed_state` below writes it.
            let (persisted, added) = store.fill_missing_config_keys(&config)?;
            if let Some(difference) =
                first_config_difference(&persisted, &config, processed_through)
            {
                error!(%difference, "Persisted config disagrees with the network config");
                return Err(checkpoint_sync::CheckpointSyncError::ConfigChanged { difference });
            }
            // Only once the resume is accepted: a refused one adds nothing.
            for key in &added {
                info!(
                    key,
                    "Config key this data directory predates; adding the config file's"
                );
            }
            // Not a chain value, so not refused (see `first_config_difference`).
            if persisted.config_name != config.config_name {
                warn!(
                    stored = %persisted.config_name,
                    supplied = %config.config_name,
                    "CONFIG_NAME differs from the one this data directory was initialized with; \
                     resuming under the config file's"
                );
            }
            for fork in ForkName::ALL {
                let (stored_epoch, supplied_epoch) =
                    (persisted.fork_epoch(fork), config.fork_epoch(fork));
                if stored_epoch != supplied_epoch
                    || persisted.fork_version(fork) != config.fork_version(fork)
                {
                    info!(
                        %fork,
                        stored_epoch,
                        supplied_epoch,
                        processed_through,
                        "Fork rescheduled ahead of this directory; following the config file"
                    );
                }
            }
            // Whatever differs now is a value this directory does not
            // contradict, so the config file wins: the node runs on the
            // persisted config, and keeping the stored one would leave it on
            // the old fork schedule. A key added above has no row yet, which
            // is written with the rest of the config. Written below, once
            // nothing is left to refuse the resume.
            let replaces_config = persisted != config || !added.is_empty();

            // The head repair is planned here and written below with the
            // config, once nothing is left to refuse the resume, so a refused
            // start leaves the directory as it found it. Only reached once
            // both checks above have passed; see `Store::from_db_state`'s
            // doc. A recorded head whose block row is gone has no state
            // either (a state is found through its block's slot), and the
            // plan leaves it as it found it (see "A head with no block at
            // all" on `repair_head`'s doc), so the planned head's block is
            // read below and a missing one fails the start as
            // `UnexpectedMissingBlockHeader`, with nothing written.
            //
            // Planning can raise the same `AnchorStateLost` `repair_head`'s
            // doc lists as one of its three outcomes (the walk reaching at or
            // below finalized), so it gets the same fallback rather than a
            // bare `?`: a node with a checkpoint-sync URL configured should
            // resync, not abort, in exactly the situation this repair exists
            // for.
            let repair_plan = match store.plan_head_repair() {
                Ok(plan) => plan,
                Err(err @ ethlambda_storage::Error::AnchorStateLost { checkpoint }) => {
                    if checkpoint_urls.is_empty() {
                        error!(?checkpoint, %err, "Anchor checkpoint's state is missing");
                        return Err(err.into());
                    }
                    warn!(
                        ?checkpoint,
                        "Anchor checkpoint's state is missing; checkpoint sync"
                    );
                    break 'resume;
                }
                Err(err) => return Err(err.into()),
            };

            let now = SystemTime::UNIX_EPOCH
                .elapsed()
                .map_err(|_| checkpoint_sync::CheckpointSyncError::ClockBeforeUnixEpoch)?
                .as_secs();
            let current_slot = now.saturating_sub(genesis.genesis_time) / config.seconds_per_slot;
            let head_root = repair_plan.head();
            let head_slot = store
                .try_block_row_verified(&head_root)?
                .ok_or(ethlambda_storage::Error::UnexpectedMissingBlockHeader(
                    head_root,
                ))?
                .slot;
            let gap = current_slot.saturating_sub(head_slot);

            if gap <= MAX_RESUMABLE_DB_STATE_AGE {
                info!(head_slot, current_slot, gap, "Resuming from existing DB");
            } else if checkpoint_urls.is_empty() {
                warn!(head_slot, current_slot, gap, "DB is stale; resuming anyway");
            } else if weak_subjectivity_checkpoint.is_some() {
                // The provider's finalized state is another checkpoint's by
                // now, and it may not serve the pinned one's; this directory
                // is judged against the pin below.
                warn!(
                    head_slot,
                    current_slot,
                    gap,
                    "DB is stale; resuming it anyway rather than checkpoint syncing, to keep \
                     the weak subjectivity checkpoint it is held to"
                );
            } else {
                warn!(head_slot, current_slot, gap, "DB is stale; checkpoint sync");
                break 'resume;
            }

            // What the running node reads next, on every tick and as it settles
            // its custody set, and what it cannot report a damaged row of: read
            // back here, pinned or not, so that such a row fails the start with
            // nothing written instead. The justified state stays cached for the
            // first head computation, which weighs votes by it.
            store.verify_fork_choice_metadata()?;
            let pinned = weak_subjectivity_checkpoint.is_some();
            let justified = store.try_beacon_justified_checkpoint()?.root;
            let justified_state = resumed_state(&store, justified, pinned)?;
            let mut block_index = store.try_block_index()?;
            store.try_validator_custody_count()?;
            store.custody_record()?;

            // Judged on the directory the planned repair leaves, before
            // anything is written: a refusal returns here with the recorded
            // head, `LiveChain`, the canonical slot index and the stored
            // config as they were.
            let (held_head, weak_subjectivity) = match weak_subjectivity_checkpoint {
                Some(trusted) => {
                    for root in repair_plan.dropped_roots() {
                        block_index.remove(&root);
                    }
                    let (head, rows) = hold_resumed_to_weak_subjectivity(
                        &mut store,
                        trusted,
                        &config,
                        (head_slot, head_root),
                        &block_index,
                    )?;
                    (Some(head), rows)
                }
                None => Default::default(),
            };

            // Accepted: the config, the rows the open deferred, the head repair,
            // the head the resume runs on and the rows the judgement found
            // missing go to disk in one batch. The
            // canonical index change that head needs is found first, so a
            // block row missing from it fails the start with nothing written.
            let head = held_head.map_or(repair_plan.head(), |head| head.root);
            // The head's state is read, checked and cached before anything is
            // written, so a state row that does not decode, one that is not
            // the head's, or a diff whose snapshot is gone (which `has_state`,
            // and so the plan, counts as a state), fails the start with the
            // directory as it was, and gossip validation can check a
            // parentless block's signature from the first message on; see
            // `Store::cache_head_state`, which does the same for the recorded
            // head.
            let state = if head == justified {
                justified_state
            } else {
                resumed_state(&store, head, pinned)?
            };
            store.cache_state(ethlambda_storage::CacheKey::BlockState(head), state);
            let replacement = replaces_config.then(|| config.clone());
            store.commit_resumed_state(
                deferred,
                replacement,
                repair_plan,
                head,
                weak_subjectivity,
            )?;
            if let Some(head) = held_head {
                // Recorded as `fork_choice::get_head_with_index` records a head.
                store.set_head_payload_status(head.root, head.payload_status);
            }
            return Ok(store);
        }
    }

    // A loaded network carries its own genesis state, which is a legitimate
    // anchor: a fresh devnet has no checkpoint provider at slot 0, so this is
    // the only way to join one. A built-in network still refuses, because
    // every one is a live chain and this follower would sit at slot 0
    // claiming to follow it.
    if checkpoint_urls.is_empty() {
        let network::NetworkSource::Loaded(loaded) = source else {
            return Err(checkpoint_sync::CheckpointSyncError::BeaconGenesisSync);
        };

        let state = loaded.genesis_state.as_ref().clone();
        refuse_unfollowable_fork(state.fork_name())
            .inspect_err(|err| error!(%err, "Cannot anchor at this network's genesis state"))?;
        let block = genesis_anchor_block(&state);
        info!(
            genesis_time = genesis.genesis_time,
            fork = state.fork_name().as_str(),
            "No checkpoint URL and no resumable directory: anchoring at this network's genesis"
        );
        // Judged before the store is written, so a refused start leaves the
        // data directory as it found it.
        let hold = match weak_subjectivity_checkpoint {
            Some(trusted) => {
                let hold = checkpoint_sync::verify_genesis_weak_subjectivity(&state, &trusted)
                    .inspect_err(|err| {
                        error!(%err, "--weak-subjectivity-checkpoint is refused at this network's genesis")
                    })?;
                Some((trusted, hold))
            }
            None => None,
        };
        fork_choice::verify_effective_balances(&state)
            .map_err(checkpoint_sync::CheckpointSyncError::ImpossibleBalances)?;
        let mut store = fork_choice::get_forkchoice_store(backend, state, block, &config)
            .inspect_err(|err| error!(%err, "Failed to initialize store from the genesis state"))
            .map_err(anchor_store_error)?;
        if let Some((trusted, hold)) = hold {
            hold_to_weak_subjectivity(&mut store, trusted, hold);
        }
        return Ok(store);
    }

    info!(?checkpoint_urls, "Starting beacon checkpoint sync");

    let (state, block) = checkpoint_sync::fetch_beacon_anchor_with_retry(
        checkpoint_urls,
        &config,
        weak_subjectivity_checkpoint,
        genesis.genesis_time,
        genesis.genesis_validators_root,
    )
    .await?;

    info!(
        slot = state.slot(),
        fork = %state.fork_name(),
        validators = state.validator_count(),
        finalized_epoch = state.finalized_checkpoint().epoch,
        anchor_block_slot = block.slot(),
        "Beacon checkpoint sync complete"
    );

    refuse_unfollowable_fork(state.fork_name())
        .inspect_err(|err| error!(%err, "Cannot anchor at the checkpoint provider's state"))?;
    fork_choice::get_forkchoice_store(backend, state, block, &config)
        .inspect_err(|err| error!(%err, "Failed to initialize store from anchor state and block"))
        .map_err(anchor_store_error)
}

/// What a beacon anchor the store could not be built at is reported as: a data
/// directory that refused the write, and a time that does not fit the store's
/// clock, apart from a pair that does not match.
fn anchor_store_error(err: BeaconError) -> checkpoint_sync::CheckpointSyncError {
    use checkpoint_sync::CheckpointSyncError;
    match err {
        BeaconError::Storage(source) => CheckpointSyncError::AnchorWrite(source),
        BeaconError::ArithmeticOverflow(expr) => CheckpointSyncError::AnchorClockOverflow(expr),
        _ => CheckpointSyncError::AnchorPairingMismatch,
    }
}

/// The post-state of the block `root`, which a resumed directory's fork choice
/// starts from, once it is the one that block commits to
/// (`fork_choice::verify_post_state`) and holds balances votes can be weighed
/// by (`fork_choice::verify_effective_balances`).
///
/// A state row can decode and be neither. Read so, before the resume writes
/// anything, such a row fails the start with the directory as it was, where a
/// node running on it would import nothing its peers accept, or never find a
/// head.
///
/// A state past its block's slot is refused, since nothing would then say its
/// bytes are the block's, but for the one state that is legitimately there:
/// the anchor's, of a directory checkpoint synced past an empty slot
/// ([`is_anchor_state`]). `pinned` refuses that one too, with the error the weak
/// subjectivity checkpoint's judgement has for it
/// (`CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot`).
fn resumed_state(
    store: &Store,
    root: H256,
    pinned: bool,
) -> Result<Arc<BeaconState>, checkpoint_sync::CheckpointSyncError> {
    let state = store
        .get_state(&root)?
        .ok_or(ethlambda_storage::Error::UnexpectedMissingState(root))?;
    let block_slot = state.latest_block_header().slot;
    let advanced_anchor = state.slot() > block_slot && is_anchor_state(store, root, &state)?;
    if advanced_anchor && pinned {
        return Err(
            checkpoint_sync::CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot {
                epoch: compute_epoch_at_slot(state.slot()),
                boundary_slot: state.slot(),
                block_slot,
            },
        );
    }
    fork_choice::verify_post_state(root, &state, advanced_anchor)
        .and_then(|()| fork_choice::verify_effective_balances(&state))
        .map_err(|err| ethlambda_storage::Error::CorruptState {
            root,
            reason: err.to_string(),
        })?;
    Ok(state)
}

/// Whether `state`, stored for the block `root`, is at the slot of the anchor
/// state `store`'s chain starts from, and `root` is the anchor block. A
/// directory written before that block was recorded goes by the slot alone:
/// every block after the anchor is past it.
fn is_anchor_state(
    store: &Store,
    root: H256,
    state: &BeaconState,
) -> Result<bool, ethlambda_storage::Error> {
    let anchor = store.anchor_provenance()?;
    Ok(
        state.slot() == store.anchor_slot()
            && anchor.is_none_or(|anchor| anchor.block_root == root),
    )
}

/// `--weak-subjectivity-checkpoint` against a data directory being resumed
/// (`checkpoint_sync::verify_resumed_weak_subjectivity`), and
/// held on `store` when the directory has not finalized it yet
/// ([`hold_to_weak_subjectivity`]). A resume whose directory contradicts the
/// checkpoint, cannot judge it, or was checkpoint synced from an anchor
/// state no checkpoint root commits to, fails, and does not fall back to
/// checkpoint sync, since the directory it would run on is the one that
/// failed.
///
/// The head is then computed again (at the directory's own clock) before
/// anything reads it: the persisted one is whatever the last run recorded,
/// which a stop between a finality write and the next head computation can
/// leave on a branch off the finalized block, and the checkpoint judges the
/// finalized chain, not that head. It is returned for the caller to record
/// only once [`resumed_head`] finds it one the node can serve. A fork choice
/// left with no such head fails the start too.
///
/// Writes nothing to the directory: `head` and `block_index` are the ones
/// the caller's planned head repair leaves (`Store::plan_head_repair`), which
/// the caller writes, with the head and the rows returned here, only once this
/// accepts the directory. The checkpoint itself is held in memory only, and
/// the next resume judges the directory from the start again; the rows are
/// ones an older build's directory lacks.
fn hold_resumed_to_weak_subjectivity(
    store: &mut Store,
    trusted: ethlambda_types::beacon::containers::shared::Checkpoint,
    config: &Config,
    head: (u64, H256),
    block_index: &HashMap<H256, (u64, H256)>,
) -> Result<(fork_choice::ForkChoiceNode, WeakSubjectivityRows), checkpoint_sync::CheckpointSyncError>
{
    let started = std::time::Instant::now();
    let mut judged =
        checkpoint_sync::verify_resumed_weak_subjectivity(store, &trusted, head, block_index)
            .inspect_err(
                |err| error!(%err, "--weak-subjectivity-checkpoint is not confirmed by this data directory"),
            )?;
    info!(
        elapsed = ?started.elapsed(),
        "Judged this data directory against --weak-subjectivity-checkpoint"
    );
    hold_to_weak_subjectivity(store, trusted, judged.hold);
    let head = resumed_head(store, config, block_index, trusted.epoch, &mut judged.rows)
        .inspect_err(
            |err| error!(%err, "--weak-subjectivity-checkpoint leaves this data directory no head"),
        )?;
    Ok((head, judged.rows))
}

/// The head fork choice finds for a resumed directory held to the weak
/// subjectivity checkpoint at `checkpoint_epoch`, recorded nowhere yet, once
/// it is on the finalized block's chain and its block reads back whole. The
/// caller reads its post-state ([`resumed_state`]).
///
/// Fork choice alone does not say so. With no viable leaf it falls back to
/// the justified root, and it goes by `index`, a table that can hold a block
/// on another parent than its own. So the head's chain is walked down to the
/// finalized block again through the blocks themselves
/// (`checkpoint_sync::verify_resumed_head`). Headers that had no row of their
/// own on the way are added to `rows`.
fn resumed_head(
    store: &Store,
    config: &Config,
    index: &HashMap<H256, (u64, H256)>,
    checkpoint_epoch: u64,
    rows: &mut WeakSubjectivityRows,
) -> Result<fork_choice::ForkChoiceNode, checkpoint_sync::CheckpointSyncError> {
    let head = fork_choice::get_head_node_with_index(store, config, index).map_err(|err| {
        checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
            checkpoint_epoch,
            reason: format!("fork choice finds no head for this data directory: {err}"),
        }
    })?;
    checkpoint_sync::verify_resumed_head(store, head.root, checkpoint_epoch, index, rows)?;
    store.try_block_row_verified(&head.root)?.ok_or(
        ethlambda_storage::Error::UnexpectedMissingBlockHeader(head.root),
    )?;
    Ok(head)
}

/// Holds `store` to `trusted` as `hold` says: a checkpoint the anchor has
/// finalized needs nothing more, and one it has not is kept on the store,
/// where fork choice refuses every block and head off its chain until
/// finality reaches its epoch (`Store::set_weak_subjectivity_checkpoint`).
fn hold_to_weak_subjectivity(
    store: &mut Store,
    trusted: ethlambda_types::beacon::containers::shared::Checkpoint,
    hold: checkpoint_sync::WeakSubjectivityHold,
) {
    let epoch = trusted.epoch;
    let root = ethlambda_types::ShortRoot(&trusted.root.0);
    match hold {
        checkpoint_sync::WeakSubjectivityHold::Finalized => {
            info!(epoch, %root, "Weak subjectivity checkpoint is finalized in this chain");
        }
        checkpoint_sync::WeakSubjectivityHold::UntilFinalized => {
            store.set_weak_subjectivity_checkpoint(trusted);
            info!(
                epoch,
                %root,
                "Weak subjectivity checkpoint not finalized yet; fork choice is held to it until it is"
            );
        }
    }
}

/// The block the specification pairs with a genesis anchor state.
///
/// `get_forkchoice_store` wants the block that produced the anchor state. At
/// genesis no such block exists, so the specification substitutes an empty
/// block carrying the genesis state root. The state's own
/// `latest_block_header` already describes that block with a zeroed state
/// root, so filling the root in and rebuilding the body is the whole
/// construction.
///
/// The body has to be rebuilt rather than read off the state, because the
/// state does not carry one: `latest_block_header.body_root` is only ever a
/// merkle root, never the body itself. `state.fork_name()`'s empty body is
/// what that root already commits to (see `BeaconBlockBody::empty` on each
/// fork whose body cannot derive `Default`, in `ethlambda-types`), so
/// rebuilding it here and letting `get_forkchoice_store` check the header
/// hash is what proves this reconstruction matches what the state actually
/// describes, rather than assuming it.
fn genesis_anchor_block(state: &BeaconState) -> SignedBeaconBlock {
    let header = state.latest_block_header();
    let slot = header.slot;
    let proposer_index = header.proposer_index;
    let parent_root = header.parent_root;
    let state_root = state.hash_tree_root();

    match state.fork_name() {
        ForkName::Phase0 => SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot,
                proposer_index,
                parent_root,
                state_root,
                body: phase0::BeaconBlockBody::default(),
            },
            signature: Default::default(),
        }),
        ForkName::Altair => SignedBeaconBlock::Altair(altair::SignedBeaconBlock {
            message: altair::BeaconBlock {
                slot,
                proposer_index,
                parent_root,
                state_root,
                body: altair::BeaconBlockBody::default(),
            },
            signature: Default::default(),
        }),
        ForkName::Bellatrix => SignedBeaconBlock::Bellatrix(bellatrix::SignedBeaconBlock {
            message: bellatrix::BeaconBlock {
                slot,
                proposer_index,
                parent_root,
                state_root,
                body: bellatrix::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        }),
        ForkName::Capella => SignedBeaconBlock::Capella(capella::SignedBeaconBlock {
            message: capella::BeaconBlock {
                slot,
                proposer_index,
                parent_root,
                state_root,
                body: capella::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        }),
        ForkName::Deneb => SignedBeaconBlock::Deneb(deneb::SignedBeaconBlock {
            message: deneb::BeaconBlock {
                slot,
                proposer_index,
                parent_root,
                state_root,
                body: deneb::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        }),
        ForkName::Electra => SignedBeaconBlock::Electra(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index,
                parent_root,
                state_root,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        }),
        // Fulu's block is byte-for-byte electra's; see `SignedBeaconBlock::Fulu`'s
        // own doc comment for why it wraps `electra::SignedBeaconBlock` instead
        // of a fork-specific type.
        ForkName::Fulu => SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index,
                parent_root,
                state_root,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        }),
        ForkName::Gloas => SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                proposer_index,
                parent_root,
                state_root,
                body: gloas::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        }),
        // Never reached: this is only called on a network's own genesis
        // state, and every `NetworkSource` decodes a beacon fork there
        // (`NetworkDir::load` resolves the fork from `Config::fork_at_epoch`,
        // which only ever names a `ForkName::ALL` member).
        ForkName::Lean => {
            unreachable!("a beacon network's genesis state is never ForkName::Lean")
        }
    }
}

/// Reject an `--aggregate-subnet-ids` value that names no subnet.
///
/// The flag feeds two consumers that read an out-of-range value differently:
/// the P2P swarm subscribes to the raw id (`attestation_subscription_subnets`
/// passes it through), while the aggregation window reduces it modulo the
/// committee count. `--attestation-committee-count 4 --aggregate-subnet-ids 5`
/// therefore subscribes to a topic no validator publishes on and aggregates as
/// duty subnet 1, which the node does not listen to, with the startup log
/// showing 5 either way. Refusing to start is the only reading of that
/// configuration that cannot silently mean something else.
fn validate_aggregate_subnet_ids(
    assigned_subnet_ids: Option<&[u64]>,
    attestation_committee_count: u64,
) -> eyre::Result<()> {
    let out_of_range = assigned_subnet_ids
        .unwrap_or_default()
        .iter()
        .find(|&&id| id >= attestation_committee_count);
    match out_of_range {
        None => Ok(()),
        Some(id) => Err(eyre::eyre!(
            "--aggregate-subnet-ids value {id} is not a subnet: ids must be below \
             attestation_committee_count ({attestation_committee_count})"
        )),
    }
}

/// The subnet this node is responsible for when scoring recursive aggregation.
///
/// Operators assign it explicitly via --aggregate-subnet-ids so co-located
/// aggregators land on different subnets and merge different proofs. Without
/// an assignment, fall back to the lowest subnet this node already listens
/// on: `min` rather than an arbitrary pick because `HashSet` iteration order
/// is not stable and the duty subnet must be.
fn resolve_aggregation_duty_subnet(
    assigned_subnet_ids: Option<&[u64]>,
    subscribed_subnets: &HashSet<u64>,
) -> u64 {
    assigned_subnet_ids
        .and_then(|ids| ids.first().copied())
        .or_else(|| subscribed_subnets.iter().copied().min())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::{Command, try_parse_from};
    use ethlambda_storage::ForkCheckpoints;
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_types::beacon::config::BlobScheduleEntry;
    use ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH;
    use ethlambda_types::block::{Block, BlockBody, MultiMessageAggregate, SignedBlock};
    use ethlambda_types::checkpoint::Checkpoint;
    use ethlambda_types::constants::DEFAULT_MILLISECONDS_PER_SLOT;
    use ethlambda_types::genesis::GenesisValidatorEntry;
    use ethlambda_types::state::PUBLIC_KEY_SIZE;

    /// Each fault sends the operator somewhere else, so each keeps its own
    /// error and what it said: the disk, the network's times, the peer.
    #[test]
    fn anchor_store_error_tells_a_write_a_clock_and_a_pairing_apart() {
        use checkpoint_sync::CheckpointSyncError;

        let write = anchor_store_error(BeaconError::Storage("the disk is full".into()));
        assert!(matches!(&write, CheckpointSyncError::AnchorWrite(_)));
        assert!(write.to_string().ends_with("the disk is full"), "{write}");

        let clock = anchor_store_error(BeaconError::ArithmeticOverflow("store.time"));
        assert!(matches!(
            &clock,
            CheckpointSyncError::AnchorClockOverflow("store.time")
        ));
        assert_eq!(
            clock.to_string(),
            "anchor clock overflows milliseconds: store.time"
        );

        assert!(matches!(
            anchor_store_error(BeaconError::SpecAssert("the header names the block")),
            CheckpointSyncError::AnchorPairingMismatch
        ));
    }

    #[test]
    fn an_explicit_telemetry_name_wins() {
        let (client, network) = telemetry_names(
            Some("node-1"),
            Some("mine".to_owned()),
            ethlambda_storage::Chain::Lean,
            "",
            1_770_407_233,
        );
        assert_eq!(
            (client.as_str(), network.as_str()),
            ("mine", "lean-1770407233")
        );
    }

    #[test]
    fn a_lean_node_is_named_by_its_node_id() {
        let (client, network) =
            telemetry_names(Some("node-1"), None, ethlambda_storage::Chain::Lean, "", 7);
        assert_eq!((client.as_str(), network.as_str()), ("node-1", "lean-7"));
    }

    #[test]
    fn a_beacon_node_is_named_by_host_and_config() {
        let (client, network) =
            telemetry_names(None, None, ethlambda_storage::Chain::Beacon, "mainnet", 0);
        assert!(client.starts_with("ethlambda@"), "{client}");
        assert_eq!(network, "mainnet");
    }

    #[test]
    fn credentials_in_clear_are_flagged_only_off_loopback_over_http() {
        let flagged = |raw: &str| sends_credentials_in_clear(&raw.parse().unwrap());
        assert!(flagged("http://u:p@10.0.0.5:8123/"));
        assert!(flagged("http://u@clickhouse.example:8123/"));
        assert!(!flagged("https://u:p@clickhouse.example:8443/"));
        assert!(!flagged("http://u:p@127.0.0.1:8123/"));
        assert!(!flagged("http://u:p@[::1]:8123/"));
        assert!(!flagged("http://u:p@localhost:8123/"));
        assert!(!flagged("http://10.0.0.5:8123/"));
    }

    #[test]
    fn a_beacon_network_without_a_config_name_is_unknown() {
        let (_, network) = telemetry_names(None, None, ethlambda_storage::Chain::Beacon, "", 0);
        assert_eq!(network, "unknown");
    }

    /// Emits one event per (target, level) of interest under a subscriber
    /// built from `node_log_filter(rust_log)` and returns what got written.
    fn logged_with(rust_log: Option<&str>) -> String {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Sink(Arc<Mutex<Vec<u8>>>);

        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("sink lock").extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = Registry::default().with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .with_filter(node_log_filter(rust_log)),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "libp2p_gossipsub::behaviour", "gossipsub-warn");
            tracing::error!(target: "libp2p_gossipsub::behaviour", "gossipsub-error");
            tracing::info!(target: "ethlambda_p2p", "p2p-info");
            tracing::debug!(target: "ethlambda_p2p", "p2p-debug");
        });
        let bytes = sink.0.lock().expect("sink lock").clone();
        String::from_utf8(bytes).expect("log output is UTF-8")
    }

    /// With no `RUST_LOG`, the node logs at INFO except for gossipsub's
    /// warnings, which are the send-queue-full flood; its errors still show.
    #[test]
    fn node_logging_drops_gossipsub_warnings_by_default() {
        let out = logged_with(None);
        assert!(out.contains("p2p-info"), "INFO floor missing: {out}");
        assert!(
            out.contains("gossipsub-error"),
            "gossipsub errors must survive: {out}"
        );
        assert!(
            !out.contains("gossipsub-warn"),
            "gossipsub warnings leaked: {out}"
        );
        assert!(
            !out.contains("p2p-debug"),
            "DEBUG leaked at the INFO floor: {out}"
        );
    }

    /// A `RUST_LOG` directive on the capped target replaces the cap, while
    /// its other directives are honored as before.
    #[test]
    fn rust_log_lifts_the_gossipsub_cap_and_keeps_its_other_directives() {
        let out = logged_with(Some("info,libp2p_gossipsub=warn,ethlambda_p2p=debug"));
        assert!(out.contains("gossipsub-warn"), "cap not lifted: {out}");
        assert!(out.contains("p2p-debug"), "other directive dropped: {out}");
    }

    /// `RUST_LOG` without an `info` of its own replaces the floor, as
    /// `from_env_lossy` always did, and the cap stays in place.
    #[test]
    fn rust_log_without_a_floor_still_replaces_it() {
        let out = logged_with(Some("ethlambda_p2p=debug"));
        assert!(out.contains("p2p-debug"), "{out}");
        assert!(!out.contains("gossipsub-warn"), "cap lost: {out}");
    }

    /// The duty subnet is the first explicitly assigned subnet, so an operator
    /// can place co-located aggregators on different subnets deliberately.
    #[test]
    fn duty_subnet_prefers_the_first_assigned_id() {
        let subscribed = HashSet::from([0u64, 1, 2, 3]);
        assert_eq!(
            resolve_aggregation_duty_subnet(Some(&[3, 1]), &subscribed),
            3,
            "the first assigned id wins, not the lowest"
        );
    }

    /// With no assignment, the lowest subscribed subnet is used, which is
    /// stable across restarts unlike an arbitrary pick from the set.
    #[test]
    fn duty_subnet_falls_back_to_the_lowest_subscribed() {
        let subscribed = HashSet::from([5u64, 2]);
        assert_eq!(resolve_aggregation_duty_subnet(None, &subscribed), 2);
    }

    /// A node with nothing assigned and nothing subscribed still needs an
    /// answer; subnet 0 always exists.
    #[test]
    fn duty_subnet_defaults_to_zero_with_nothing_to_go_on() {
        assert_eq!(resolve_aggregation_duty_subnet(None, &HashSet::new()), 0);
    }

    /// An empty list is no assignment at all, so the subscription fallback
    /// still applies rather than the last-resort zero.
    #[test]
    fn duty_subnet_treats_an_empty_assignment_as_no_assignment() {
        assert_eq!(
            resolve_aggregation_duty_subnet(Some(&[]), &HashSet::from([4u64])),
            4
        );
    }

    /// An id at or above the committee count names a topic no validator
    /// publishes on, and would be reduced to a different subnet by the
    /// aggregation window, so the node refuses it rather than running with
    /// its subscriptions and its duty subnet disagreeing.
    #[test]
    fn an_out_of_range_aggregate_subnet_id_is_rejected() {
        let err = validate_aggregate_subnet_ids(Some(&[5]), 4)
            .expect_err("subnet 5 does not exist at committee count 4");
        let message = err.to_string();
        assert!(message.contains('5'), "names the offending id: {message}");
        assert!(message.contains('4'), "names the bound: {message}");
    }

    /// The check covers every id, not just the first: only the first becomes
    /// the duty subnet, but all of them become gossip subscriptions.
    #[test]
    fn an_out_of_range_aggregate_subnet_id_is_rejected_past_the_first() {
        assert!(validate_aggregate_subnet_ids(Some(&[0, 9]), 4).is_err());
    }

    /// The bound is exclusive: subnets run 0..committee_count.
    #[test]
    fn in_range_aggregate_subnet_ids_are_accepted() {
        assert!(validate_aggregate_subnet_ids(Some(&[0, 3]), 4).is_ok());
        assert!(
            validate_aggregate_subnet_ids(Some(&[0]), 1).is_ok(),
            "subnet 0 is the only subnet at a committee count of 1"
        );
    }

    /// Nothing assigned is nothing to validate; the duty subnet is then
    /// derived from subscriptions, which are already in range by construction.
    #[test]
    fn an_unset_or_empty_assignment_passes_validation() {
        assert!(validate_aggregate_subnet_ids(None, 4).is_ok());
        assert!(validate_aggregate_subnet_ids(Some(&[]), 4).is_ok());
    }

    /// Gloas is followed: the envelopes and payload attestations a gloas chain
    /// needs are delivered, so no fork is refused as an anchor.
    #[test]
    fn startup_accepts_an_anchor_at_every_beacon_fork() {
        for fork in ForkName::ALL {
            assert!(
                refuse_unfollowable_fork(fork).is_ok(),
                "{fork} must be followable"
            );
        }
    }

    /// Validator-config snippet matching `lean-quickstart`'s ansible-devnet
    /// where networks share a non-default committee count.
    const VC_WITH_COMMITTEE_COUNT: &str = r#"
shuffle: roundrobin
deployment_mode: ansible
config:
  activeEpoch: 18
  keyType: "hash-sig"
  attestation_committee_count: 2
validators:
  - name: "ethlambda_0"
    privkey: "299550529a79bc2dce003747c52fb0639465c893e00b0440ac66144d625e066a"
    enrFields:
      ip: "127.0.0.1"
      quic: 9001
    metricsPort: 9095
    apiPort: 5055
    subnet: 0
    isAggregator: false
    count: 1
"#;

    /// Local-devnet snippet without the optional field — committee count is
    /// expected to fall back to the binary default.
    const VC_WITHOUT_COMMITTEE_COUNT: &str = r#"
shuffle: roundrobin
deployment_mode: local
config:
  activeEpoch: 18
  keyType: "hash-sig"
validators:
  - name: "ethlambda_0"
    privkey: "299550529a79bc2dce003747c52fb0639465c893e00b0440ac66144d625e066a"
    enrFields:
      ip: "127.0.0.1"
      quic: 9001
    metricsPort: 8087
    apiPort: 5055
    isAggregator: false
    count: 1
"#;

    #[test]
    fn parses_committee_count_when_present() {
        let file: ValidatorConfigFile = serde_yaml_ng::from_str(VC_WITH_COMMITTEE_COUNT).unwrap();
        assert_eq!(file.config.attestation_committee_count, Some(2));
        assert_eq!(file.validators.len(), 1);
        assert_eq!(file.validators[0].name, "ethlambda_0");
    }

    #[test]
    fn defaults_to_none_when_field_absent() {
        let file: ValidatorConfigFile =
            serde_yaml_ng::from_str(VC_WITHOUT_COMMITTEE_COUNT).unwrap();
        assert_eq!(file.config.attestation_committee_count, None);
    }

    #[test]
    fn cli_overrides_file_value() {
        let file: ValidatorConfigFile = serde_yaml_ng::from_str(VC_WITH_COMMITTEE_COUNT).unwrap();
        let cli_override: Option<u64> = Some(5);
        let resolved = cli_override
            .or(file.config.attestation_committee_count)
            .unwrap_or(1);
        assert_eq!(resolved, 5);
    }

    #[test]
    fn falls_back_to_file_when_cli_absent() {
        let file: ValidatorConfigFile = serde_yaml_ng::from_str(VC_WITH_COMMITTEE_COUNT).unwrap();
        let cli_override: Option<u64> = None;
        let resolved = cli_override
            .or(file.config.attestation_committee_count)
            .unwrap_or(1);
        assert_eq!(resolved, 2);
    }

    #[test]
    fn falls_back_to_default_when_neither_set() {
        let file: ValidatorConfigFile =
            serde_yaml_ng::from_str(VC_WITHOUT_COMMITTEE_COUNT).unwrap();
        let cli_override: Option<u64> = None;
        let resolved = cli_override
            .or(file.config.attestation_committee_count)
            .unwrap_or(1);
        assert_eq!(resolved, 1);
    }

    #[test]
    fn a_beacon_node_refuses_an_empty_custody_set() {
        // The per-block fence moved here. A node that reached the actor with
        // no custody set would treat every fulu block as available without
        // ever checking a column.
        let err = check_custody_set(&[]).expect_err("an empty set must not start a node");
        assert!(
            err.to_string().contains("custody"),
            "the error names what is wrong: {err}"
        );

        check_custody_set(&[0, 1, 2]).expect("a real custody set starts a node");
    }

    /// Slot of the anchor seeded into the test DB. Any non-zero slot works: a
    /// genesis re-initialization always anchors at slot 0, so a non-zero head
    /// slot is what distinguishes "resumed from disk" from "started over".
    const SEEDED_HEAD_SLOT: u64 = 12;

    /// Loopback port 1 refuses connections immediately, so the checkpoint-sync
    /// path fails fast and deterministically without reaching the network.
    const UNREACHABLE_CHECKPOINT_URL: &str = "http://127.0.0.1:1";

    fn now_secs() -> u64 {
        SystemTime::UNIX_EPOCH
            .elapsed()
            .expect("already past the unix epoch")
            .as_secs()
    }

    /// A `genesis_time` placing the current slot exactly `gap` slots ahead of
    /// [`SEEDED_HEAD_SLOT`], so a test picks which side of
    /// [`MAX_RESUMABLE_DB_STATE_AGE`] the seeded DB lands on.
    ///
    /// `current_slot` is derived from the wall clock inside
    /// [`fetch_initial_state`], so `genesis_time` is the only knob and no clock
    /// injection is needed. Sub-second truncation here only ever *shortens* the
    /// elapsed time, and a whole slot of it would have to pass between this
    /// call and the read inside the function to shift the gap.
    fn genesis_time_for_gap(gap: u64) -> u64 {
        let seconds_per_slot = DEFAULT_MILLISECONDS_PER_SLOT / 1_000;
        now_secs() - (SEEDED_HEAD_SLOT + gap) * seconds_per_slot
    }

    /// Single-validator genesis config. The pubkeys are placeholders; none of
    /// the paths under test verify signatures.
    fn test_genesis(genesis_time: u64) -> GenesisConfig {
        GenesisConfig {
            genesis_time,
            milliseconds_per_slot: DEFAULT_MILLISECONDS_PER_SLOT,
            genesis_validators: vec![GenesisValidatorEntry {
                attestation_pubkey: [1u8; PUBLIC_KEY_SIZE],
                proposal_pubkey: [2u8; PUBLIC_KEY_SIZE],
            }],
        }
    }

    /// Write an anchor at [`SEEDED_HEAD_SLOT`] into `backend`, standing in for a
    /// previous run's persisted chain state.
    fn seed_db(backend: Arc<dyn StorageBackend>, genesis: &GenesisConfig) {
        let mut anchor = State::from_genesis(genesis.genesis_time, genesis.validators());
        anchor.slot = SEEDED_HEAD_SLOT;
        anchor.latest_block_header.slot = SEEDED_HEAD_SLOT;
        Store::from_anchor_state(backend, anchor, DEFAULT_MILLISECONDS_PER_SLOT);
    }

    #[tokio::test]
    async fn initializes_from_genesis_when_db_is_empty() {
        let genesis = test_genesis(now_secs());
        let backend = Arc::new(InMemoryBackend::default());

        let store = fetch_initial_state(&[], &genesis, backend).await.unwrap();

        assert_eq!(store.head_slot(), 0);
    }

    #[tokio::test]
    async fn resumes_from_fresh_db_without_checkpoint_url() {
        let genesis = test_genesis(genesis_time_for_gap(MAX_RESUMABLE_DB_STATE_AGE / 2));
        let backend = Arc::new(InMemoryBackend::default());
        seed_db(backend.clone(), &genesis);

        let store = fetch_initial_state(&[], &genesis, backend).await.unwrap();

        assert_eq!(store.head_slot(), SEEDED_HEAD_SLOT);
    }

    /// With no checkpoint URL to fall back to, resuming a stale DB beats
    /// clobbering it with a slot-0 genesis anchor: P2P forward-sync can close
    /// the gap, a genesis re-init cannot.
    #[tokio::test]
    async fn resumes_from_stale_db_without_checkpoint_url() {
        let genesis = test_genesis(genesis_time_for_gap(MAX_RESUMABLE_DB_STATE_AGE + 100));
        let backend = Arc::new(InMemoryBackend::default());
        seed_db(backend.clone(), &genesis);

        let store = fetch_initial_state(&[], &genesis, backend).await.unwrap();

        assert_eq!(store.head_slot(), SEEDED_HEAD_SLOT);
    }

    /// A DB inside the resume window wins over a checkpoint URL: the store
    /// comes back even though the URL is unreachable, so nothing was dialed.
    ///
    /// This and [`falls_through_to_checkpoint_sync_when_db_is_stale`] are what
    /// pin the [`MAX_RESUMABLE_DB_STATE_AGE`] comparison. The no-URL tests
    /// cannot: both of their branches return the same store, so inverting the
    /// threshold leaves them green. The gap is exactly the window bound here,
    /// so an off-by-one to `<` also fails this test.
    #[tokio::test(start_paused = true)]
    async fn resumes_from_fresh_db_with_checkpoint_url() {
        let genesis = test_genesis(genesis_time_for_gap(MAX_RESUMABLE_DB_STATE_AGE));
        let backend = Arc::new(InMemoryBackend::default());
        seed_db(backend.clone(), &genesis);

        let urls = [UNREACHABLE_CHECKPOINT_URL.to_string()];
        let store = fetch_initial_state(&urls, &genesis, backend).await.unwrap();

        assert_eq!(store.head_slot(), SEEDED_HEAD_SLOT);
    }

    /// Past the resume window a checkpoint URL takes over, so an unreachable
    /// one surfaces as a startup error rather than a silent stale resume.
    ///
    /// Paused time collapses the `CHECKPOINT_RETRY_BACKOFF` sleeps between
    /// attempts; the connection refusal itself is immediate.
    #[tokio::test(start_paused = true)]
    async fn falls_through_to_checkpoint_sync_when_db_is_stale() {
        let genesis = test_genesis(genesis_time_for_gap(MAX_RESUMABLE_DB_STATE_AGE + 1));
        let backend = Arc::new(InMemoryBackend::default());
        seed_db(backend.clone(), &genesis);

        let urls = [UNREACHABLE_CHECKPOINT_URL.to_string()];
        // `Store` is not `Debug`, so unwrap the error by pattern rather than
        // with `expect_err`.
        let Err(err) = fetch_initial_state(&urls, &genesis, backend).await else {
            panic!("unreachable checkpoint URL must abort startup");
        };

        assert!(
            matches!(err, checkpoint_sync::CheckpointSyncError::Http(_)),
            "expected a transport error, got {err:?}"
        );
    }

    /// A minimal signed lean block, the same shape the storage crate's own
    /// tests use: empty body, no proof content, only the fields the diff
    /// chain and the fork-choice walk actually read.
    fn signed_block(slot: u64, proposer_index: u64, parent_root: H256) -> SignedBlock {
        SignedBlock {
            message: Block {
                slot,
                proposer_index,
                parent_root,
                // Any root but zero, which no block with a state commits to.
                state_root: H256([1; 32]),
                body: BlockBody::default(),
            },
            proof: MultiMessageAggregate::default(),
        }
    }

    /// A child of `parent` at `slot`, inheriting its `config` and
    /// `validators` rather than building an unrelated one:
    /// `StateDiff` omits both, trusting they never change from parent to
    /// child.
    fn child_state(parent: &State, slot: u64, parent_root: H256) -> State {
        let mut hbh = parent.historical_block_hashes.to_vec();
        hbh.push(parent_root);
        let mut child = parent.clone();
        child.slot = slot;
        child.latest_block_header = ethlambda_types::block::BlockHeader {
            slot,
            proposer_index: 0,
            parent_root,
            state_root: H256::ZERO,
            body_root: H256::ZERO,
        };
        child.historical_block_hashes = hbh.try_into().expect("within limit");
        child
    }

    /// `repair_head` itself can raise `AnchorStateLost` (its own doc lists
    /// the walk reaching at or below finalized as one of its three
    /// outcomes), a separate path from the `verify_anchor_states` pre-check
    /// covered by [`falls_through_to_checkpoint_sync_when_db_is_stale`] and
    /// its siblings. This pins that it gets the same fallback rather than a
    /// bare `?`: an unreachable checkpoint URL surfaces as a transport
    /// error, proving checkpoint sync was actually attempted, not skipped in
    /// favor of aborting.
    #[tokio::test(start_paused = true)]
    async fn falls_through_to_checkpoint_sync_when_repair_head_loses_the_anchor() {
        let genesis = test_genesis(now_secs());
        let backend = Arc::new(InMemoryBackend::default());

        let mut anchor = State::from_genesis(genesis.genesis_time, genesis.validators());
        anchor.slot = SEEDED_HEAD_SLOT;
        anchor.latest_block_header.slot = SEEDED_HEAD_SLOT;
        let mut store = Store::from_anchor_state(
            backend.clone(),
            anchor.clone(),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let r0 = store.head().expect("head root");

        // A real, state-backed block one slot ahead, made both the justified
        // and the finalized checkpoint: `verify_anchor_states` must pass for
        // the flow to reach `repair_head` at all.
        let finalized_slot = SEEDED_HEAD_SLOT + 1;
        let finalized_block = signed_block(finalized_slot, 0, r0);
        let r1 = finalized_block.message.hash_tree_root();
        store
            .insert_signed_block(r1, SignedBeaconBlock::Lean(finalized_block))
            .expect("insert finalized block");
        store
            .insert_state(
                r1,
                BeaconState::Lean(child_state(&anchor, finalized_slot, r0)),
            )
            .expect("insert finalized state");
        let finalized_checkpoint = Checkpoint {
            root: r1,
            slot: finalized_slot,
        };
        store
            .update_checkpoints(ForkCheckpoints::new(
                r1,
                Some(finalized_checkpoint),
                Some(finalized_checkpoint),
            ))
            .expect("advance justified and finalized");

        // A sibling of the finalized block, same slot and parent, distinguished
        // only by proposer index so its root differs, with no state ever
        // inserted for it. Its parent is the anchor, not `r1`, so
        // `repair_head`'s walk steps straight from here to the anchor's own
        // slot without ever reaching `r1`; see its doc's finalized-slot bound.
        let sibling_block = signed_block(finalized_slot, 1, r0);
        let sibling_root = sibling_block.message.hash_tree_root();
        store
            .insert_signed_block(sibling_root, SignedBeaconBlock::Lean(sibling_block))
            .expect("insert sibling block");
        store
            .update_checkpoints(ForkCheckpoints::head_only(sibling_root))
            .expect("move head to the stateless sibling");

        drop(store);

        let urls = [UNREACHABLE_CHECKPOINT_URL.to_string()];
        // `Store` is not `Debug`, so unwrap the error by pattern rather than
        // with `expect_err`.
        let Err(err) = fetch_initial_state(&urls, &genesis, backend).await else {
            panic!("an unreachable checkpoint URL must abort startup, not silently resume");
        };
        assert!(
            matches!(err, checkpoint_sync::CheckpointSyncError::Http(_)),
            "expected checkpoint sync to actually be attempted (a transport error), got {err:?}"
        );
    }

    /// A DB from another network aborts startup rather than being re-anchored:
    /// writing genesis on top would leave the foreign blocks in place, and
    /// slot-indexed reads would serve them to peers.
    #[tokio::test]
    async fn fails_when_db_genesis_time_differs() {
        let seeded_genesis = test_genesis(now_secs());
        let backend = Arc::new(InMemoryBackend::default());
        seed_db(backend.clone(), &seeded_genesis);

        let other_genesis = test_genesis(seeded_genesis.genesis_time + 1);
        // `Store` is not `Debug`, so unwrap the error by pattern.
        let Err(err) = fetch_initial_state(&[], &other_genesis, backend.clone()).await else {
            panic!("a foreign DB must not be silently re-anchored");
        };

        assert!(
            matches!(err, checkpoint_sync::CheckpointSyncError::Genesis(_)),
            "unexpected error: {err}"
        );
        // The foreign chain is left untouched, not overwritten with a new anchor.
        let store = Store::from_db_state(backend)
            .expect("original DB still loads")
            .expect("store exists");
        assert_eq!(store.head_slot(), SEEDED_HEAD_SLOT);
    }

    /// Same genesis time, different validator registry: the case the previous
    /// `genesis_time`-only check could not see.
    #[tokio::test]
    async fn fails_when_db_validator_set_differs() {
        let genesis_time = now_secs();
        let seeded_genesis = test_genesis(genesis_time);
        let backend = Arc::new(InMemoryBackend::default());
        seed_db(backend.clone(), &seeded_genesis);

        let mut other_genesis = test_genesis(genesis_time);
        other_genesis.genesis_validators[0].attestation_pubkey = [9u8; PUBLIC_KEY_SIZE];
        let Err(err) = fetch_initial_state(&[], &other_genesis, backend).await else {
            panic!("a foreign validator set must not be silently re-anchored");
        };

        assert!(
            matches!(err, checkpoint_sync::CheckpointSyncError::Genesis(_)),
            "unexpected error: {err}"
        );
    }

    /// A lean node must refuse a beacon-tagged data directory outright rather
    /// than building lean rows on top of it: doing so would leave the beacon
    /// chain's blocks in place, still reachable through the slot-indexed reads
    /// that serve `BlocksByRange`, so peers would be served the wrong chain.
    #[tokio::test]
    async fn fails_when_db_holds_a_beacon_chain() {
        use ethlambda_types::beacon::config::Config;
        use ethlambda_types::beacon::containers::Checkpoint as BeaconCheckpoint;

        let backend = Arc::new(InMemoryBackend::default());
        // Non-zero root, the way the storage crate's own tests build a beacon
        // anchor: a zero root would trip `UnanchoredDirectory` before the
        // chain-tag check this test targets ever ran.
        let anchor = BeaconCheckpoint {
            epoch: 0,
            root: H256::from([1u8; 32]),
        };
        Store::init_beacon(
            backend.clone(),
            now_secs(),
            Config::mainnet(),
            anchor.root,
            Store::beacon_checkpoint_as_stored(anchor),
            0,
        );

        let genesis = test_genesis(now_secs());
        let Err(err) = fetch_initial_state(&[], &genesis, backend).await else {
            panic!("a beacon data directory must not be opened as lean");
        };

        assert!(
            matches!(
                err,
                checkpoint_sync::CheckpointSyncError::WrongChain {
                    expected: Chain::Lean,
                    found: Chain::Beacon,
                }
            ),
            "unexpected error: {err}"
        );
    }

    /// Beacon has no genesis-sync path on the built-in network: with nothing
    /// on disk and no URL, there is no anchor to start from and startup says
    /// so rather than parking a node at slot 0 claiming to follow mainnet.
    #[tokio::test]
    async fn beacon_without_a_db_or_a_url_aborts() {
        let backend = Arc::new(InMemoryBackend::default());
        let source = network::NetworkSource::built_in_mainnet().unwrap();

        // `Store` is not `Debug`, so unwrap the error by pattern rather than
        // with `expect_err`.
        let Err(err) = fetch_initial_beacon_state(&[], backend, &source, None).await else {
            panic!("no anchor is available");
        };

        assert!(matches!(
            err,
            checkpoint_sync::CheckpointSyncError::BeaconGenesisSync
        ));
    }

    /// A lean directory is not a beacon one. Loading it would write beacon
    /// rows over a lean chain's tables, and the slot-indexed reads behind
    /// `BlocksByRange` would serve its blocks to beacon peers.
    #[tokio::test]
    async fn beacon_refuses_a_lean_data_directory() {
        let genesis = test_genesis(now_secs());
        let backend = Arc::new(InMemoryBackend::default());
        seed_db(backend.clone(), &genesis);
        let source = network::NetworkSource::built_in_mainnet().unwrap();

        let urls = [UNREACHABLE_CHECKPOINT_URL.to_string()];
        // `Store` is not `Debug`, so unwrap the error by pattern rather than
        // with `expect_err`.
        let Err(err) = fetch_initial_beacon_state(&urls, backend, &source, None).await else {
            panic!("a lean directory is not resumable as beacon");
        };

        assert!(matches!(
            err,
            checkpoint_sync::CheckpointSyncError::WrongChain {
                expected: Chain::Beacon,
                found: Chain::Lean,
            }
        ));
    }

    /// A fresh devnet has no checkpoint provider at slot 0, so a loaded
    /// network anchors at its own `genesis.ssz` instead of refusing.
    #[tokio::test]
    async fn a_loaded_network_anchors_at_genesis_without_a_checkpoint_url() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/networks/devnet/config.yaml"),
            dir.path().join("config.yaml"),
        )
        .unwrap();
        let state = beacon::mainnet_genesis_state().unwrap();
        std::fs::write(dir.path().join("genesis.ssz"), state.to_ssz()).unwrap();

        let loaded = network::dir::NetworkDir::load(dir.path()).unwrap();
        let source = network::NetworkSource::Loaded(Box::new(loaded));
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());

        let store = fetch_initial_beacon_state(&[], backend, &source, None)
            .await
            .expect("a loaded network anchors at its own genesis");
        assert_eq!(store.chain(), Chain::Beacon);
        let (head_slot, _) = store
            .beacon_head()
            .expect("an anchored directory has a head");
        assert_eq!(head_slot, 0, "a genesis anchor is at slot 0");
    }

    /// A loaded network directory whose genesis is `state`, with the devnet
    /// fixture's `config.yaml`.
    fn loaded_genesis_network(
        state: &ethlambda_types::beacon::containers::BeaconState,
    ) -> (tempfile::TempDir, network::NetworkSource) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/networks/devnet/config.yaml"),
            dir.path().join("config.yaml"),
        )
        .unwrap();
        std::fs::write(dir.path().join("genesis.ssz"), state.to_ssz()).unwrap();
        let loaded = network::dir::NetworkDir::load(dir.path()).unwrap();
        (dir, network::NetworkSource::Loaded(Box::new(loaded)))
    }

    fn weak_subjectivity_checkpoint(
        epoch: u64,
        root: H256,
    ) -> Option<ethlambda_types::beacon::containers::shared::Checkpoint> {
        Some(ethlambda_types::beacon::containers::shared::Checkpoint { epoch, root })
    }

    /// At a genesis anchor, `--weak-subjectivity-checkpoint` at epoch 0 must
    /// be the genesis block, which genesis finalizes, so nothing more is
    /// held; a later one is synced up to, kept on the store for fork choice
    /// to hold the chain to. Another root at epoch 0, or an epoch whose first
    /// slot is past `u64::MAX`, stops the node before anything is written to
    /// its data directory.
    #[tokio::test]
    async fn a_genesis_anchor_is_held_to_the_weak_subjectivity_checkpoint() {
        let (_dir, source) = loaded_genesis_network(&beacon::mainnet_genesis_state().unwrap());
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let Ok(unchecked) = fetch_initial_beacon_state(&[], backend, &source, None).await else {
            panic!("a loaded network anchors at its own genesis");
        };
        let genesis_root = unchecked.beacon_finalized_checkpoint().root;
        assert_eq!(unchecked.weak_subjectivity_checkpoint(), None);
        drop(unchecked);

        let wrong = H256::repeat_byte(0x5a);
        for (trusted, held) in [
            (weak_subjectivity_checkpoint(0, genesis_root), None),
            (
                weak_subjectivity_checkpoint(1, genesis_root),
                weak_subjectivity_checkpoint(1, genesis_root),
            ),
            (
                weak_subjectivity_checkpoint(5, wrong),
                weak_subjectivity_checkpoint(5, wrong),
            ),
        ] {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let Ok(store) = fetch_initial_beacon_state(&[], backend, &source, trusted).await else {
                panic!("{trusted:?} holds from genesis");
            };
            assert_eq!(store.beacon_finalized_checkpoint().root, genesis_root);
            assert_eq!(store.weak_subjectivity_checkpoint(), held, "{trusted:?}");
        }

        for (trusted, conflict) in [
            (weak_subjectivity_checkpoint(0, wrong), true),
            (weak_subjectivity_checkpoint(u64::MAX, genesis_root), false),
        ] {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let Err(err) = fetch_initial_beacon_state(&[], backend.clone(), &source, trusted).await
            else {
                panic!("{trusted:?} is refused at genesis");
            };
            if conflict {
                assert!(
                    matches!(
                        err,
                        checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointConflict {
                            epoch: 0,
                            ..
                        }
                    ),
                    "{err}"
                );
            } else {
                assert!(
                    matches!(
                        err,
                        checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                            checkpoint_epoch: u64::MAX,
                            ..
                        }
                    ),
                    "{err}"
                );
            }
            assert!(
                Store::from_db_state(backend).unwrap().is_none(),
                "a refused start writes nothing"
            );
        }
    }

    /// A resumed directory is held to `--weak-subjectivity-checkpoint`,
    /// recent or stale alike: the genesis block it finalized confirms itself
    /// with nothing more to hold, another root there stops the node, and a
    /// checkpoint past its head is kept on the store for fork choice to hold
    /// the chain to as it syncs up, unless an unrealized checkpoint the
    /// directory holds already names another block there. The recent
    /// network's genesis is now; the stale one's is mainnet's own, years
    /// back, resumed for want of a checkpoint URL.
    #[tokio::test]
    async fn a_resumed_directory_is_held_to_the_weak_subjectivity_checkpoint() {
        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        for (label, state) in [("recent", recent), ("stale", stale)] {
            let (_dir, source) = loaded_genesis_network(&state);
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let Ok(first) = fetch_initial_beacon_state(&[], backend.clone(), &source, None).await
            else {
                panic!("{label}: first run anchors");
            };
            let genesis_root = first.beacon_finalized_checkpoint().root;
            drop(first);

            for (trusted, held) in [
                (weak_subjectivity_checkpoint(0, genesis_root), None),
                (
                    weak_subjectivity_checkpoint(1, genesis_root),
                    weak_subjectivity_checkpoint(1, genesis_root),
                ),
            ] {
                let Ok(resumed) =
                    fetch_initial_beacon_state(&[], backend.clone(), &source, trusted).await
                else {
                    panic!("{label}: {trusted:?} holds over this directory");
                };
                assert_eq!(
                    resumed.weak_subjectivity_checkpoint(),
                    held,
                    "{label}: {trusted:?}"
                );
            }

            // An unrealized justified or finalized checkpoint the directory's
            // blocks pulled up, which the next epoch's tick would realize, is
            // held to the checkpoint too: here one at epoch 1 whose block
            // there is the genesis block, against a checkpoint naming another.
            let genesis = weak_subjectivity_checkpoint(0, genesis_root).unwrap();
            let pulled_up = weak_subjectivity_checkpoint(1, genesis_root).unwrap();
            for (unrealized_justified, unrealized_finalized) in [
                (pulled_up, genesis),
                (genesis, pulled_up),
                (genesis, genesis),
            ] {
                let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                store.set_beacon_unrealized_checkpoints(
                    Some(unrealized_justified),
                    Some(unrealized_finalized),
                );
                drop(store);
                let other = weak_subjectivity_checkpoint(1, H256::repeat_byte(0x5b));
                let verdict =
                    fetch_initial_beacon_state(&[], backend.clone(), &source, other).await;
                if unrealized_justified == genesis && unrealized_finalized == genesis {
                    assert!(verdict.is_ok(), "{label}: nothing at epoch 1 yet");
                    continue;
                }
                let Err(err) = verdict else {
                    panic!("{label}: an unrealized checkpoint off {other:?} must stop the node");
                };
                assert!(
                    matches!(
                        err,
                        checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointConflict {
                            epoch: 1,
                            found,
                            ..
                        } if found == genesis_root
                    ),
                    "{label}: {err}"
                );
            }

            for (trusted, conflict) in [
                (
                    weak_subjectivity_checkpoint(0, H256::repeat_byte(0x5a)),
                    true,
                ),
                (weak_subjectivity_checkpoint(u64::MAX, genesis_root), false),
            ] {
                let Err(err) =
                    fetch_initial_beacon_state(&[], backend.clone(), &source, trusted).await
                else {
                    panic!("{label}: {trusted:?} must stop the node");
                };
                if conflict {
                    assert!(
                        matches!(
                            err,
                            checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointConflict {
                                epoch: 0,
                                ..
                            }
                        ),
                        "{label}: {err}"
                    );
                } else {
                    assert!(
                        matches!(
                            err,
                            checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                                checkpoint_epoch: u64::MAX,
                                ..
                            }
                        ),
                        "{label}: {err}"
                    );
                }
            }
        }
    }

    /// The data directory a stop between a finality write and the next head
    /// computation leaves, anchored at `genesis_state` under `config`:
    /// justified and finalized at epoch 1 by `f`, at its first slot, on the
    /// chain `genesis -> d -> f -> c`, while the recorded head `h` is on a
    /// branch `genesis -> g -> h` that holds `g` where that chain holds `d`
    /// and `f`. Its clock is at `h`'s slot. The blocks are unsigned, and each
    /// one's state is the genesis state moved to its slot with that block as
    /// its latest header: a resume and fork choice read neither signatures
    /// nor transitions. Returns the backend and the roots `[f, c, d, h]`.
    fn directory_with_its_head_off_finality(
        genesis_state: &BeaconState,
        config: &Config,
    ) -> (Arc<dyn StorageBackend>, [H256; 4]) {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = fork_choice::get_forkchoice_store(
            backend.clone(),
            genesis_state.clone(),
            genesis_anchor_block(genesis_state),
            config,
        )
        .expect("a genesis anchor");
        let genesis_root = store.beacon_finalized_checkpoint().root;
        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let mut add = |slot: u64, parent_root: H256, graffiti: u8| {
            add_unsigned_block(&mut store, genesis_state, slot, parent_root, graffiti)
        };
        let d = add(spe - 1, genesis_root, 0xd);
        let f = add(spe, d, 0xf);
        let c = add(spe + 1, f, 0xc);
        let g = add(spe - 1, genesis_root, 0x9);
        let h = add(spe + 2, g, 0x8);
        let finalized = Store::beacon_checkpoint_as_stored(
            weak_subjectivity_checkpoint(1, f).expect("a checkpoint"),
        );
        store
            .update_checkpoints(ForkCheckpoints::new(h, Some(finalized), Some(finalized)))
            .expect("record h as the head with f finalized");
        let clock = genesis_state.genesis_time() + (spe + 2) * config.seconds_per_slot;
        store.set_time_ms(clock * 1000).expect("set the clock");
        drop(store);
        (backend, [f, c, d, h])
    }

    /// The genesis state moved to `slot`, with a block there on `parent_root`,
    /// of a body of root `body_root`, as its latest header, and its root: the
    /// post-state an unsigned block commits to, with that root in its header as
    /// an import stores one.
    fn moved_post_state(
        genesis_state: &BeaconState,
        slot: u64,
        parent_root: H256,
        body_root: H256,
    ) -> (H256, BeaconState) {
        let mut state = genesis_state.clone();
        *state.slot_mut() = slot;
        *state.latest_block_header_mut() = ethlambda_types::beacon::containers::BeaconBlockHeader {
            slot,
            proposer_index: 0,
            parent_root,
            state_root: H256::ZERO,
            body_root,
        };
        let state_root = state.hash_tree_root();
        state.latest_block_header_mut().state_root = state_root;
        (state_root, state)
    }

    /// Adds to `store` an unsigned phase0 block at `slot` on `parent_root`,
    /// told apart from its siblings by `graffiti`, with the genesis state
    /// moved to its slot, its latest header that block's, as its post-state.
    /// Returns the block's root.
    fn add_unsigned_block(
        store: &mut Store,
        genesis_state: &BeaconState,
        slot: u64,
        parent_root: H256,
        graffiti: u8,
    ) -> H256 {
        let body = phase0::BeaconBlockBody {
            graffiti: H256::repeat_byte(graffiti),
            ..Default::default()
        };
        let (state_root, state) =
            moved_post_state(genesis_state, slot, parent_root, body.hash_tree_root());
        let block = SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root,
                body,
            },
            signature: Default::default(),
        });
        let root = block.message_hash_tree_root();
        store
            .insert_signed_block(root, block)
            .expect("insert block");
        store.insert_state(root, state).expect("insert state");
        root
    }

    /// A resume held to `--weak-subjectivity-checkpoint` computes its head
    /// again before it returns, recent or stale alike: the head a stop left
    /// on a branch off the finalized block is never served. Whether the
    /// checkpoint is the finalized one or a later one fork choice is held to,
    /// the start returns `f`'s child `c` as its head, with the canonical
    /// index on `c`'s chain and `c`'s state, not `h`'s, cached for gossip.
    /// Without the flag the recorded head is resumed as it was. A directory
    /// whose fork choice finds no head at all (here the finalized block's own
    /// fork choice row gone) fails the held start.
    #[tokio::test]
    async fn a_held_resume_computes_its_head_again() {
        use ethlambda_storage::{CacheKey, Table};

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        for (label, genesis_state) in [("recent", recent), ("stale", stale)] {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let config = source.config().clone();

            let (backend, [_, _, _, h]) =
                directory_with_its_head_off_finality(&genesis_state, &config);
            let Ok(unheld) = fetch_initial_beacon_state(&[], backend, &source, None).await else {
                panic!("{label}: resumes without the flag");
            };
            assert_eq!(unheld.beacon_head(), Some((spe + 2, h)), "{label}");
            drop(unheld);

            for later in [false, true] {
                let (backend, [f, c, d, h]) =
                    directory_with_its_head_off_finality(&genesis_state, &config);
                let trusted = if later {
                    weak_subjectivity_checkpoint(2, H256::repeat_byte(0x5c))
                } else {
                    weak_subjectivity_checkpoint(1, f)
                };
                let Ok(store) = fetch_initial_beacon_state(&[], backend, &source, trusted).await
                else {
                    panic!("{label}: {trusted:?} resumes");
                };
                assert_eq!(
                    store.weak_subjectivity_checkpoint(),
                    trusted.filter(|_| later),
                    "{label}: {trusted:?}"
                );
                assert_eq!(
                    store.beacon_head(),
                    Some((spe + 1, c)),
                    "{label}: {trusted:?}"
                );
                for (slot, root) in [
                    (spe - 1, Some(d)),
                    (spe, Some(f)),
                    (spe + 1, Some(c)),
                    (spe + 2, None),
                ] {
                    assert_eq!(
                        store.canonical_root_at_slot(slot).unwrap(),
                        root,
                        "{label}: {trusted:?}, slot {slot}"
                    );
                }
                assert!(store.cached_state(CacheKey::BlockState(c)).is_some());
                assert!(
                    store.cached_state(CacheKey::BlockState(h)).is_none(),
                    "{label}: {trusted:?}"
                );
            }

            let (backend, [f, ..]) = directory_with_its_head_off_finality(&genesis_state, &config);
            let mut row = spe.to_be_bytes().to_vec();
            row.extend_from_slice(&f.0);
            let mut batch = backend.begin_write().unwrap();
            batch.delete_batch(Table::LiveChain, vec![row]).unwrap();
            batch.commit().unwrap();
            let trusted = weak_subjectivity_checkpoint(1, f);
            let Err(err) = fetch_initial_beacon_state(&[], backend, &source, trusted).await else {
                panic!("{label}: no head, so the held start fails");
            };
            assert!(
                matches!(
                    &err,
                    checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                        checkpoint_epoch: 1,
                        reason,
                    } if reason.contains("fork choice")
                ),
                "{label}: {err}"
            );
        }
    }

    /// Finality past the checkpoint does not say where fork choice goes next.
    /// It falls back to the justified root when no leaf is viable, and the next
    /// epoch's tick moves it to the unrealized checkpoints, with nothing left
    /// by then to hold either to the finalized block's chain. Here
    /// `directory_with_its_head_off_finality` gains `s`, a block at `f`'s slot
    /// on `d`, which finality's pruning keeps, as its justified, unrealized
    /// justified or unrealized finalized checkpoint at epoch 1, whose block is
    /// `f`. Held to the finalized checkpoint, to an earlier one on its chain or
    /// to a later one, the start fails, recent or stale alike, with nothing
    /// written.
    #[tokio::test]
    async fn a_held_resume_refuses_a_checkpoint_off_the_finalized_chain() {
        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let config = source.config().clone();
            for checkpoint in ["justified", "unrealized justified", "unrealized finalized"] {
                for pin in ["finalized", "earlier", "later"] {
                    let case = format!("{label}: {checkpoint}, pinned to the {pin} one");
                    let (backend, [f, _, d, h]) =
                        directory_with_its_head_off_finality(&genesis_state, &config);
                    let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                    let (_, genesis_root) = store.try_block_entry(&d).unwrap().unwrap();
                    let s = add_unsigned_block(&mut store, &genesis_state, spe, d, 0x5);
                    let off = weak_subjectivity_checkpoint(1, s);
                    match checkpoint {
                        "justified" => {
                            let justified =
                                Store::beacon_checkpoint_as_stored(off.expect("a checkpoint"));
                            store
                                .update_checkpoints(ForkCheckpoints::new(h, Some(justified), None))
                                .expect("record s as justified");
                            assert_eq!(
                                fork_choice::get_head_node(&store, &config).unwrap().root,
                                s,
                                "{case}: no viable leaf, so fork choice falls back to s"
                            );
                        }
                        "unrealized justified" => {
                            store.set_beacon_unrealized_checkpoints(off, None);
                        }
                        _ => store.set_beacon_unrealized_checkpoints(None, off),
                    }
                    drop(store);

                    let trusted = match pin {
                        "finalized" => weak_subjectivity_checkpoint(1, f),
                        "earlier" => weak_subjectivity_checkpoint(0, genesis_root),
                        _ => weak_subjectivity_checkpoint(2, H256::repeat_byte(0x5c)),
                    };
                    let err = refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
                    assert!(
                        matches!(
                            &err,
                            checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                                reason,
                                ..
                            } if reason.contains("checkpoint")
                                && reason.contains("is not on the chain of the finalized block")
                        ),
                        "{case}: {err}"
                    );
                }
            }
        }
    }

    /// Fork choice picks its head by the block index, a table of its own, and
    /// one link there can be well formed and not be the block's. Here
    /// `directory_with_its_head_off_finality`'s index has the recorded head `h`
    /// on `f`'s child `c`, where `h` itself names `g`, off the finalized chain:
    /// fork choice picks `h`, and by the index `f` is its block at the finalized
    /// epoch. Its own header says otherwise, and a start held to the finalized
    /// checkpoint or to a later one fails, recent or stale alike, with nothing
    /// written.
    #[tokio::test]
    async fn a_held_resume_refuses_a_head_its_index_alone_puts_on_the_finalized_chain() {
        use ethlambda_storage::Table;

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let config = source.config().clone();
            for later in [false, true] {
                let case = format!("{label}: pinned to a later checkpoint {later}");
                let (backend, [f, c, _, h]) =
                    directory_with_its_head_off_finality(&genesis_state, &config);
                let mut key = (spe + 2).to_be_bytes().to_vec();
                key.extend_from_slice(&h.0);
                damage_row(&backend, Table::LiveChain, &key, Some(c.0.to_vec()));
                let store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                let index = store.try_block_index().expect("every row is well formed");
                let head = fork_choice::get_head_node_with_index(&store, &config, &index);
                assert_eq!(head.expect("a head").root, h, "{case}");
                let by_the_index = fork_choice::get_checkpoint_block(&index, h, 1);
                assert_eq!(by_the_index.expect("indexed"), f, "{case}");
                drop(store);

                let trusted = if later {
                    weak_subjectivity_checkpoint(2, H256::repeat_byte(0x5c))
                } else {
                    weak_subjectivity_checkpoint(1, f)
                };
                let err = refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
                assert!(
                    matches!(
                        &err,
                        checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                            reason,
                            ..
                        } if reason.contains("block index does not hold block")
                    ),
                    "{case}: {err}"
                );
            }
        }
    }

    /// An import admits its block to fork choice before its state is stored, so
    /// a hard stop can leave a child of the recorded head, or a leaf of another
    /// branch, that fork choice would pick with no state to run on. Here
    /// `directory_with_its_head_off_finality`'s clock moves into epoch 2, where
    /// fork choice goes by a leaf's pulled-up justification without reading its
    /// state, and `f`'s child `c`, the head it picks, loses its state rows,
    /// while the recorded head `h` and `f`, justified and finalized, keep
    /// theirs. The start takes `c` out of fork choice in the one batch it writes
    /// and runs, on `f` when held to the finalized checkpoint or a later one, on
    /// `h` when not, recent or stale alike, and so does the start after it. A
    /// state that is there and does not decode is damage, not a stop, and still
    /// fails the held start; so does `f`'s own gone.
    #[tokio::test]
    async fn a_resume_recovers_from_a_child_whose_state_was_never_stored() {
        use ethlambda_storage::Table;

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let config = source.config().clone();
            let directory = || {
                let (backend, roots) =
                    directory_with_its_head_off_finality(&genesis_state, &config);
                let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                let clock = genesis_state.genesis_time() + (2 * spe + 1) * config.seconds_per_slot;
                store.set_time_ms(clock * 1000).expect("set the clock");
                drop(store);
                (backend, roots)
            };
            for pin in ["none", "finalized", "later"] {
                let case = format!("{label}: {pin}");
                let (backend, [f, c, _, h]) = directory();
                lose_state(&backend, spe + 1, c);
                let store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                assert!(!store.has_state(&c).unwrap(), "{case}: c's state is gone");
                assert!(store.has_state(&h).unwrap(), "{case}: h keeps its state");
                assert_eq!(
                    fork_choice::get_head_node(&store, &config).unwrap().root,
                    c,
                    "{case}: fork choice still picks c"
                );
                drop(store);

                let (trusted, head) = match pin {
                    "none" => (None, (spe + 2, h)),
                    "finalized" => (weak_subjectivity_checkpoint(1, f), (spe, f)),
                    _ => {
                        let later = weak_subjectivity_checkpoint(2, H256::repeat_byte(0x5c));
                        (later, (spe, f))
                    }
                };
                for (start, batches) in [("first", 1), ("second", 0)] {
                    let counted = CountedWrites::wrap(&backend);
                    let store =
                        match fetch_initial_beacon_state(&[], counted.clone(), &source, trusted)
                            .await
                        {
                            Ok(store) => store,
                            Err(err) => panic!("{case}: {start}: resumes: {err}"),
                        };
                    assert_eq!(counted.batches(), batches, "{case}: {start}");
                    assert_eq!(store.beacon_head(), Some(head), "{case}: {start}");
                    assert!(!store.block_index().contains_key(&c), "{case}: {start}");
                    assert_eq!(
                        fork_choice::get_head_node(&store, &config).unwrap().root,
                        f,
                        "{case}: {start}: no stateless leaf is left to pick"
                    );
                }
            }

            let (backend, [f, c, ..]) = directory();
            let mut key = (spe + 1).to_be_bytes().to_vec();
            key.extend_from_slice(&c.0);
            damage_row(&backend, Table::StateDiffs, &key, Some(vec![0xab, 0xcd]));
            let trusted = weak_subjectivity_checkpoint(1, f);
            let case = format!("{label}: c's state does not decode");
            let err = refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
            assert!(
                matches!(
                    &err,
                    checkpoint_sync::CheckpointSyncError::DbState(err) if is_corrupt_state(err, c)
                ),
                "{case}: {err}"
            );

            let (backend, [f, ..]) = directory();
            lose_state(&backend, spe, f);
            let trusted = weak_subjectivity_checkpoint(1, f);
            let case = format!("{label}: f's state is gone");
            let err = refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
            assert!(
                matches!(
                    &err,
                    checkpoint_sync::CheckpointSyncError::DbState(
                        ethlambda_storage::Error::AnchorStateLost { checkpoint }
                    ) if checkpoint.root == f
                ),
                "{case}: {err}"
            );
        }
    }

    /// [`loaded_genesis_network`] with its config file's `CONFIG_NAME` set to
    /// `name`: a label a resume writes over the stored config rather than
    /// refusing.
    fn renamed_genesis_network(
        state: &ethlambda_types::beacon::containers::BeaconState,
        name: &str,
    ) -> (tempfile::TempDir, network::NetworkSource) {
        let fixture = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/networks/devnet/config.yaml"),
        )
        .unwrap();
        let renamed = fixture.replace(
            "CONFIG_NAME: 'ethlambda-devnet'",
            &format!("CONFIG_NAME: '{name}'"),
        );
        assert_ne!(renamed, fixture, "the fixture names its network");
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.yaml"), renamed).unwrap();
        std::fs::write(dir.path().join("genesis.ssz"), state.to_ssz()).unwrap();
        let loaded = network::dir::NetworkDir::load(dir.path()).unwrap();
        (dir, network::NetworkSource::Loaded(Box::new(loaded)))
    }

    /// Deletes the state rows of the block `root` at `slot`, as a hard stop
    /// before the state writer stored them leaves them.
    fn lose_state(backend: &Arc<dyn StorageBackend>, slot: u64, root: H256) {
        use ethlambda_storage::Table;

        let mut key = slot.to_be_bytes().to_vec();
        key.extend_from_slice(&root.0);
        let mut batch = backend.begin_write().unwrap();
        batch
            .delete_batch(Table::States, vec![key.clone()])
            .unwrap();
        batch.delete_batch(Table::StateDiffs, vec![key]).unwrap();
        batch.commit().unwrap();
    }

    /// The `Metadata` row saying how far a beacon directory's parked blocks
    /// have parked-proposer rows. A directory an older build wrote has none.
    const PENDING_PROPOSER_TRACKED: &[u8] = b"beacon_api/v1/pending_proposer_tracked";

    /// The raw [`PENDING_PROPOSER_TRACKED`] row, read off the backend rather
    /// than through a `Store`, since `Store::from_db_state` writes it to a
    /// directory that lacks it.
    fn tracking_row(backend: &Arc<dyn StorageBackend>) -> Option<Vec<u8>> {
        use ethlambda_storage::Table;

        let view = backend.begin_read().unwrap();
        view.get(Table::Metadata, PENDING_PROPOSER_TRACKED).unwrap()
    }

    /// Deletes the [`PENDING_PROPOSER_TRACKED`] row, leaving the directory as
    /// an older build wrote it.
    fn forget_tracking_row(backend: &Arc<dyn StorageBackend>) {
        use ethlambda_storage::Table;

        let mut batch = backend.begin_write().unwrap();
        batch
            .delete_batch(Table::Metadata, vec![PENDING_PROPOSER_TRACKED.to_vec()])
            .unwrap();
        batch.commit().unwrap();
        assert_eq!(tracking_row(backend), None);
    }

    /// Every row of every table, to tell a start that wrote nothing.
    fn every_row(
        backend: &Arc<dyn StorageBackend>,
    ) -> Vec<(ethlambda_storage::Table, ethlambda_storage::StorageEntry)> {
        let view = backend.begin_read().unwrap();
        ethlambda_storage::ALL_TABLES
            .into_iter()
            .flat_map(|table| {
                view.prefix_iterator(table, &[])
                    .unwrap()
                    .map(|entry| (table, entry.unwrap()))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// A held resume judges the directory its head repair would leave before
    /// writing anything, and a refusal writes nothing. Here
    /// `directory_with_its_head_off_finality`'s recorded head `h` loses its
    /// state rows while its parent `g` keeps its own, so the repair would
    /// rewind the head to `g` and drop `h` from fork choice, and the config
    /// file renames the network, which an accepted resume writes over the
    /// stored config. Refused for a checkpoint other than the finalized
    /// block at its epoch, for a justified checkpoint off the finalized chain
    /// (`s`, at epoch 1) and for a head whose state does not decode (`c`, its
    /// diff cut short, the clock in epoch 2), recent or stale alike,
    /// the start leaves `h` recorded, in fork choice and in the canonical
    /// slot index, and the stored config's name as it was. The directory is
    /// an older build's, with no parked block tracking row, which a refused
    /// start does not write either.
    #[tokio::test]
    async fn a_refused_held_resume_writes_neither_its_head_repair_nor_its_config() {
        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        for (label, genesis_state) in [("recent", recent), ("stale", stale)] {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let (_renamed_dir, renamed) = renamed_genesis_network(&genesis_state, "renamed");
            let config = source.config().clone();
            assert_ne!(renamed.config().config_name, config.config_name);
            for refusal in ["conflict", "off the chain", "damaged head"] {
                let (backend, [f, c, d, h]) =
                    directory_with_its_head_off_finality(&genesis_state, &config);
                let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                let trusted = match refusal {
                    "conflict" => weak_subjectivity_checkpoint(1, H256::repeat_byte(0x5a)),
                    "off the chain" => {
                        let s = add_unsigned_block(&mut store, &genesis_state, spe, d, 0x5);
                        let justified = Store::beacon_checkpoint_as_stored(
                            weak_subjectivity_checkpoint(1, s).expect("a checkpoint"),
                        );
                        store
                            .update_checkpoints(ForkCheckpoints::new(h, Some(justified), None))
                            .expect("record s as justified");
                        weak_subjectivity_checkpoint(1, f)
                    }
                    _ => {
                        let clock =
                            genesis_state.genesis_time() + (2 * spe + 1) * config.seconds_per_slot;
                        store.set_time_ms(clock * 1000).expect("set the clock");
                        weak_subjectivity_checkpoint(2, H256::repeat_byte(0x5c))
                    }
                };
                let (_, g) = store.try_block_entry(&h).unwrap().unwrap();
                drop(store);
                lose_state(&backend, spe + 2, h);
                if refusal == "damaged head" {
                    let mut key = (spe + 1).to_be_bytes().to_vec();
                    key.extend_from_slice(&c.0);
                    let cut = Some(vec![0xab, 0xcd]);
                    damage_row(&backend, ethlambda_storage::Table::StateDiffs, &key, cut);
                }

                let store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                assert!(!store.has_state(&h).unwrap(), "{label}: h's state is gone");
                assert!(store.has_state(&g).unwrap(), "{label}: g keeps its state");
                let plan = store.plan_head_repair().unwrap();
                assert_eq!(plan.head(), g, "{label}: the repair rewinds h to g");
                assert_eq!(plan.dropped_roots().collect::<Vec<_>>(), [h], "{label}");
                drop(store);
                forget_tracking_row(&backend);

                let Err(err) =
                    fetch_initial_beacon_state(&[], backend.clone(), &renamed, trusted).await
                else {
                    panic!("{label}: {refusal}: the start is refused");
                };
                let expected = match refusal {
                    "conflict" => matches!(
                        err,
                        checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointConflict {
                            epoch: 1,
                            ..
                        }
                    ),
                    "off the chain" => matches!(
                        &err,
                        checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                            reason,
                            ..
                        } if reason.contains("is not on the chain of the finalized block")
                    ),
                    _ => matches!(
                        &err,
                        checkpoint_sync::CheckpointSyncError::DbState(err)
                            if is_corrupt_state(err, c)
                    ),
                };
                assert!(expected, "{label}: {refusal}: {err}");
                assert_eq!(
                    tracking_row(&backend),
                    None,
                    "{label}: {refusal}: the older build's directory is not marked"
                );

                let reopened = Store::from_db_state(backend).unwrap().unwrap();
                assert_eq!(
                    reopened.beacon_head(),
                    Some((spe + 2, h)),
                    "{label}: {refusal}: the head is not rewound"
                );
                assert_eq!(
                    reopened.canonical_root_at_slot(spe + 2).unwrap(),
                    Some(h),
                    "{label}: {refusal}: h keeps its canonical slot row"
                );
                assert!(
                    reopened.block_index().contains_key(&h),
                    "{label}: {refusal}: h stays in fork choice"
                );
                assert_eq!(
                    reopened.config().config_name,
                    config.config_name,
                    "{label}: {refusal}: the stored config is not replaced"
                );
            }
        }
    }

    /// An accepted resume writes its head repair, held or not, recent or
    /// stale alike. Here `directory_with_its_head_off_finality` gains `t`, a
    /// child of `f`'s child `c`, recorded as the head with its state rows
    /// gone, which fork choice still picks while its `LiveChain` row stands
    /// (the clock in epoch 2). The repair rewinds the head to `c` and drops
    /// `t` from fork choice. Held to the finalized checkpoint or to a later
    /// one, fork choice runs on the directory the repair leaves and finds
    /// `c` too, where on the unrepaired one it finds the stateless `t`. The
    /// returned and the reopened store both have `c` as their head, in the
    /// canonical slot index too, no `t` in fork choice, and the renamed
    /// config. The directory is an older build's, with no parked block
    /// tracking row, and the resume writes one through the slot after the
    /// head it found recorded, `t`'s.
    #[tokio::test]
    async fn an_accepted_resume_writes_its_head_repair() {
        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        for (label, genesis_state) in [("recent", recent), ("stale", stale)] {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let (_renamed_dir, renamed) = renamed_genesis_network(&genesis_state, "renamed");
            let config = source.config().clone();
            for pin in ["none", "finalized", "later"] {
                let (backend, [f, c, _, _]) =
                    directory_with_its_head_off_finality(&genesis_state, &config);
                let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                let t = add_unsigned_block(&mut store, &genesis_state, spe + 2, c, 0x7);
                store
                    .update_checkpoints(ForkCheckpoints::head_only(t))
                    .expect("record t as the head");
                let clock = genesis_state.genesis_time() + (2 * spe + 1) * config.seconds_per_slot;
                store.set_time_ms(clock * 1000).expect("set the clock");
                drop(store);
                lose_state(&backend, spe + 2, t);

                let store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                assert!(!store.has_state(&t).unwrap(), "{label}: t's state is gone");
                assert!(store.has_state(&c).unwrap(), "{label}: c keeps its state");
                assert_eq!(
                    fork_choice::get_head_node(&store, &config).unwrap().root,
                    t,
                    "{label}: unrepaired, fork choice picks t"
                );
                let plan = store.plan_head_repair().unwrap();
                assert_eq!(plan.head(), c, "{label}: the repair rewinds t to c");
                assert_eq!(plan.dropped_roots().collect::<Vec<_>>(), [t], "{label}");
                drop(store);
                forget_tracking_row(&backend);

                let trusted = match pin {
                    "none" => None,
                    "finalized" => weak_subjectivity_checkpoint(1, f),
                    _ => weak_subjectivity_checkpoint(2, H256::repeat_byte(0x5c)),
                };
                let store =
                    match fetch_initial_beacon_state(&[], backend.clone(), &renamed, trusted).await
                    {
                        Ok(store) => store,
                        Err(err) => panic!("{label}: {pin}: resumes: {err}"),
                    };
                assert_eq!(store.beacon_head(), Some((spe + 1, c)), "{label}: {pin}");
                assert!(!store.block_index().contains_key(&t), "{label}: {pin}");
                assert_eq!(
                    fork_choice::get_head_node(&store, &config).unwrap().root,
                    c,
                    "{label}: {pin}: the recorded head is fork choice's"
                );
                drop(store);
                assert_eq!(
                    tracking_row(&backend),
                    Some((spe + 3).to_be_bytes().to_vec()),
                    "{label}: {pin}: the older build's directory is marked through t's slot plus one"
                );

                let reopened = Store::from_db_state(backend).unwrap().unwrap();
                assert_eq!(reopened.beacon_head(), Some((spe + 1, c)), "{label}: {pin}");
                assert_eq!(
                    reopened.canonical_root_at_slot(spe + 1).unwrap(),
                    Some(c),
                    "{label}: {pin}"
                );
                assert_eq!(
                    reopened.canonical_root_at_slot(spe + 2).unwrap(),
                    None,
                    "{label}: {pin}"
                );
                assert!(
                    !reopened.block_index().contains_key(&t),
                    "{label}: {pin}: t is out of fork choice"
                );
                assert_eq!(
                    reopened.config().config_name,
                    renamed.config().config_name,
                    "{label}: {pin}: the renamed config is written"
                );
            }
        }
    }

    /// An accepted resume finds the canonical index change its head needs
    /// before it writes anything, so a block row missing from that walk fails
    /// the start with nothing written. Here `directory_with_its_head_off_finality`
    /// gains `x`, a child of the recorded head `h`, recorded as the head with
    /// its state rows gone (the clock in epoch 2), so the repair rewinds the
    /// head to `h` and drops `x`. `h`'s parent `g` loses its block row, which
    /// neither the repair, the checkpoint's judge nor fork choice reads. The
    /// directory is an older build's, with no parked block tracking row, and
    /// the config file renames the network. Held to the finalized checkpoint
    /// or to a later one, fork choice picks `c`, which has its state and is
    /// on the finalized chain, but the index change from `x` to `c` walks
    /// `h`'s branch down through `g`: the start fails naming `g`, recent or
    /// stale alike, and every row of every table is as it was.
    #[tokio::test]
    async fn a_resume_whose_head_does_not_connect_writes_nothing() {
        use ethlambda_storage::Table;

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        for (label, genesis_state) in [("recent", recent), ("stale", stale)] {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let (_renamed_dir, renamed) = renamed_genesis_network(&genesis_state, "renamed");
            let config = source.config().clone();
            for pin in ["finalized", "later"] {
                let (backend, [f, _, _, h]) =
                    directory_with_its_head_off_finality(&genesis_state, &config);
                let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                let (_, g) = store.try_block_entry(&h).unwrap().unwrap();
                let x = add_unsigned_block(&mut store, &genesis_state, spe + 3, h, 0x6);
                store
                    .update_checkpoints(ForkCheckpoints::head_only(x))
                    .expect("record x as the head");
                let clock = genesis_state.genesis_time() + (2 * spe + 1) * config.seconds_per_slot;
                store.set_time_ms(clock * 1000).expect("set the clock");
                drop(store);
                lose_state(&backend, spe + 3, x);

                let store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                let plan = store.plan_head_repair().unwrap();
                assert_eq!(plan.head(), h, "{label}: the repair rewinds x to h");
                assert_eq!(plan.dropped_roots().collect::<Vec<_>>(), [x], "{label}");
                drop(store);
                let mut batch = backend.begin_write().unwrap();
                batch
                    .delete_batch(Table::BlockHeaders, vec![g.0.to_vec()])
                    .unwrap();
                batch.commit().unwrap();
                forget_tracking_row(&backend);
                let before = every_row(&backend);

                let trusted = match pin {
                    "finalized" => weak_subjectivity_checkpoint(1, f),
                    _ => weak_subjectivity_checkpoint(2, H256::repeat_byte(0x5c)),
                };
                let Err(err) =
                    fetch_initial_beacon_state(&[], backend.clone(), &renamed, trusted).await
                else {
                    panic!("{label}: {pin}: g's block row is missing");
                };
                assert!(
                    matches!(
                        err,
                        checkpoint_sync::CheckpointSyncError::DbState(
                            ethlambda_storage::Error::UnexpectedMissingBlockHeader(root)
                        ) if root == g
                    ),
                    "{label}: {pin}: {err}"
                );
                assert!(
                    every_row(&backend) == before,
                    "{label}: {pin}: the failed start writes nothing"
                );
                assert_eq!(tracking_row(&backend), None, "{label}: {pin}");

                // Reopened without writing, so the rows read are the start's.
                let (reopened, _) = Store::from_db_state_deferred(backend.clone())
                    .unwrap()
                    .unwrap();
                assert_eq!(reopened.beacon_head(), Some((spe + 3, x)), "{label}: {pin}");
                assert_eq!(
                    reopened.canonical_root_at_slot(spe + 3).unwrap(),
                    Some(x),
                    "{label}: {pin}"
                );
                assert!(reopened.block_index().contains_key(&x), "{label}: {pin}");
                assert_eq!(
                    reopened.config().config_name,
                    config.config_name,
                    "{label}: {pin}: the stored config is not replaced"
                );
                drop(reopened);
                assert!(every_row(&backend) == before, "{label}: {pin}");
            }
        }
    }

    /// `inner`, counting the write batches begun on it, to tell a start that
    /// opened none.
    struct CountedWrites {
        inner: Arc<dyn StorageBackend>,
        batches: std::sync::atomic::AtomicUsize,
    }

    impl CountedWrites {
        fn wrap(inner: &Arc<dyn StorageBackend>) -> Arc<Self> {
            Arc::new(Self {
                inner: inner.clone(),
                batches: Default::default(),
            })
        }

        fn batches(&self) -> usize {
            self.batches.load(std::sync::atomic::Ordering::Acquire)
        }
    }

    impl StorageBackend for CountedWrites {
        fn begin_read(
            &self,
        ) -> Result<
            Box<dyn ethlambda_storage::StorageReadView + '_>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            self.inner.begin_read()
        }

        fn begin_write(
            &self,
        ) -> Result<
            Box<dyn ethlambda_storage::StorageWriteBatch + 'static>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            self.batches
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.inner.begin_write()
        }
    }

    /// Whether `err` is `root`'s stored state failing to decode, as
    /// `Store::get_state` reports it.
    fn is_corrupt_state(err: &ethlambda_storage::Error, root: H256) -> bool {
        use ethlambda_storage::Error;

        let Error::StateRebuild(inner) = err else {
            return false;
        };
        matches!(**inner, Error::CorruptState { root: corrupt, .. } if corrupt == root)
    }

    /// A resume reads the state of the head it runs on before it writes
    /// anything, so a state row that does not decode fails the start with
    /// nothing written. Here `directory_with_its_head_off_finality` gains `x`,
    /// a child of the recorded head `h`, recorded as the head with its state
    /// rows gone, so the repair rewinds the head to `h` and drops `x`, and
    /// `h`'s state rows hold bytes that do not decode, which neither the
    /// anchor checks nor the repair read. The directory is an older build's,
    /// with no parked block tracking row, the config file renames the network
    /// and no checkpoint is pinned, so an accepted resume would write the
    /// tracking row, the config, the repair and the head. The start fails
    /// naming `h`'s state, recent or stale alike, opens no write batch, and
    /// every row of every table is as it was.
    #[tokio::test]
    async fn a_resume_whose_head_state_does_not_decode_writes_nothing() {
        use ethlambda_storage::Table;

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        for (label, genesis_state) in [("recent", recent), ("stale", stale)] {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let (_renamed_dir, renamed) = renamed_genesis_network(&genesis_state, "renamed");
            let config = source.config().clone();
            let (backend, [_, _, _, h]) =
                directory_with_its_head_off_finality(&genesis_state, &config);
            let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
            let x = add_unsigned_block(&mut store, &genesis_state, spe + 3, h, 0x6);
            store
                .update_checkpoints(ForkCheckpoints::head_only(x))
                .expect("record x as the head");
            drop(store);
            lose_state(&backend, spe + 3, x);

            let mut key = (spe + 2).to_be_bytes().to_vec();
            key.extend_from_slice(&h.0);
            let view = backend.begin_read().unwrap();
            let rows: Vec<Table> = [Table::States, Table::StateDiffs]
                .into_iter()
                .filter(|&table| view.contains(table, &key).unwrap())
                .collect();
            drop(view);
            assert!(!rows.is_empty(), "{label}: h has a state row");
            let mut batch = backend.begin_write().unwrap();
            for table in rows {
                let garbage = vec![(key.clone(), vec![0xff; 3])];
                batch.put_batch(table, garbage).unwrap();
            }
            batch.commit().unwrap();
            forget_tracking_row(&backend);

            // Opened without writing, so the rows the start reads are these.
            let (store, _) = Store::from_db_state_deferred(backend.clone())
                .unwrap()
                .unwrap();
            assert!(store.has_state(&h).unwrap(), "{label}: h's rows stand");
            assert!(
                store
                    .get_state(&h)
                    .err()
                    .is_some_and(|err| is_corrupt_state(&err, h)),
                "{label}: h's state does not decode"
            );
            let plan = store.plan_head_repair().unwrap();
            assert_eq!(plan.head(), h, "{label}: the repair rewinds x to h");
            assert_eq!(plan.dropped_roots().collect::<Vec<_>>(), [x], "{label}");
            drop(store);
            let before = every_row(&backend);
            let counted = CountedWrites::wrap(&backend);

            let Err(err) = fetch_initial_beacon_state(&[], counted.clone(), &renamed, None).await
            else {
                panic!("{label}: h's state does not decode");
            };
            assert!(
                matches!(
                    &err,
                    checkpoint_sync::CheckpointSyncError::DbState(err) if is_corrupt_state(err, h)
                ),
                "{label}: {err}"
            );
            assert_eq!(counted.batches(), 0, "{label}: no write batch is opened");
            assert!(
                every_row(&backend) == before,
                "{label}: the failed start writes nothing"
            );
            assert_eq!(tracking_row(&backend), None, "{label}");
        }
    }

    /// A recorded head whose block row is gone fails the start, rather than
    /// panicking, before anything is written. Here
    /// `directory_with_its_head_off_finality`'s recorded head `h`, off the
    /// chain of `f`, which is justified and finalized and keeps its rows,
    /// loses its block row. That hides its state rows too, which are found
    /// through its block's slot, so the head repair leaves `h` as it found
    /// it. The config file renames the network. Pinned to the finalized
    /// checkpoint or not, recent or stale alike, the start fails naming `h`,
    /// opens no write batch, and every row of every table is as it was.
    #[tokio::test]
    async fn a_resume_whose_recorded_head_has_no_block_row_writes_nothing() {
        use ethlambda_storage::Table;

        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        for (label, genesis_state) in [("recent", recent), ("stale", stale)] {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let (_renamed_dir, renamed) = renamed_genesis_network(&genesis_state, "renamed");
            let config = source.config().clone();
            for pin in ["none", "finalized"] {
                let (backend, [f, _, _, h]) =
                    directory_with_its_head_off_finality(&genesis_state, &config);
                let mut batch = backend.begin_write().unwrap();
                batch
                    .delete_batch(Table::BlockHeaders, vec![h.0.to_vec()])
                    .unwrap();
                batch.commit().unwrap();

                // Opened without writing, so the rows the start reads are these.
                let (store, _) = Store::from_db_state_deferred(backend.clone())
                    .unwrap()
                    .unwrap();
                assert_eq!(store.head().unwrap(), h, "{label}: h is recorded");
                assert_eq!(store.try_block_entry(&h).unwrap(), None, "{label}");
                assert_eq!(
                    store.plan_head_repair().unwrap().head(),
                    h,
                    "{label}: the repair leaves h as it found it"
                );
                drop(store);
                let before = every_row(&backend);
                let counted = CountedWrites::wrap(&backend);

                let trusted = match pin {
                    "none" => None,
                    _ => weak_subjectivity_checkpoint(1, f),
                };
                let Err(err) =
                    fetch_initial_beacon_state(&[], counted.clone(), &renamed, trusted).await
                else {
                    panic!("{label}: {pin}: h's block row is missing");
                };
                assert!(
                    matches!(
                        err,
                        checkpoint_sync::CheckpointSyncError::DbState(
                            ethlambda_storage::Error::UnexpectedMissingBlockHeader(root)
                        ) if root == h
                    ),
                    "{label}: {pin}: {err}"
                );
                assert_eq!(
                    counted.batches(),
                    0,
                    "{label}: {pin}: no write batch is opened"
                );
                assert!(
                    every_row(&backend) == before,
                    "{label}: {pin}: the failed start writes nothing"
                );
            }
        }
    }

    /// `directory_with_its_head_off_finality` with `x`, a child of the
    /// recorded head `h` one slot later, recorded as the head. `h` is the
    /// first block of its snapshot interval on its branch, so its state is a
    /// snapshot, and `x`'s is a diff against it. The directory is an older
    /// build's, with no parked block tracking row. Returns the backend and the
    /// roots `h` and `x`, at `slots_per_epoch() + 2` and `+ 3`.
    fn directory_with_a_diff_for_its_head(
        genesis_state: &BeaconState,
        config: &Config,
    ) -> (Arc<dyn StorageBackend>, H256, H256) {
        use ethlambda_storage::Table;

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let (backend, [_, _, _, h]) = directory_with_its_head_off_finality(genesis_state, config);
        let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
        let x = add_unsigned_block(&mut store, genesis_state, spe + 3, h, 0x6);
        store
            .update_checkpoints(ForkCheckpoints::head_only(x))
            .expect("record x as the head");
        drop(store);
        forget_tracking_row(&backend);

        let view = backend.begin_read().unwrap();
        let rows = |slot: u64, root: H256| {
            let mut key = slot.to_be_bytes().to_vec();
            key.extend_from_slice(&root.0);
            [Table::States, Table::StateDiffs].map(|table| view.contains(table, &key).unwrap())
        };
        assert_eq!(rows(spe + 2, h), [true, false], "h's state is a snapshot");
        assert_eq!(rows(spe + 3, x), [false, true], "x's state is a diff");
        drop(view);
        (backend, h, x)
    }

    /// A resume reads the state of the head it runs on, not only its rows,
    /// before it writes anything, so a diff whose snapshot is gone fails the
    /// start with nothing written. Here `directory_with_a_diff_for_its_head`
    /// loses `h`'s snapshot, which the head `x`'s diff is against: `has_state`
    /// finds `x`'s diff row without reading it, so the head repair keeps `x`,
    /// and `get_state` finds no state for it. The config file renames the
    /// network and no checkpoint is pinned, so an accepted resume would write
    /// the tracking row and the config. The start fails naming `x`'s state,
    /// recent or stale alike, opens no write batch, and every row of every
    /// table is as it was.
    #[tokio::test]
    async fn a_resume_whose_head_diff_lost_its_snapshot_writes_nothing() {
        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        for (label, genesis_state) in [("recent", recent), ("stale", stale)] {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let (_renamed_dir, renamed) = renamed_genesis_network(&genesis_state, "renamed");
            let config = source.config().clone();
            let (backend, h, x) = directory_with_a_diff_for_its_head(&genesis_state, &config);
            lose_state(&backend, spe + 2, h);

            // Opened without writing, so the rows the start reads are these.
            let (store, _) = Store::from_db_state_deferred(backend.clone())
                .unwrap()
                .unwrap();
            assert!(store.has_state(&x).unwrap(), "{label}: x's diff stands");
            assert!(
                store.get_state(&x).unwrap().is_none(),
                "{label}: x's state is not there to read"
            );
            let plan = store.plan_head_repair().unwrap();
            assert_eq!(plan.head(), x, "{label}: the repair keeps x");
            assert_eq!(plan.dropped_roots().count(), 0, "{label}");
            drop(store);
            let before = every_row(&backend);
            let counted = CountedWrites::wrap(&backend);

            let Err(err) = fetch_initial_beacon_state(&[], counted.clone(), &renamed, None).await
            else {
                panic!("{label}: x's state is missing");
            };
            assert!(
                matches!(
                    err,
                    checkpoint_sync::CheckpointSyncError::DbState(
                        ethlambda_storage::Error::UnexpectedMissingState(root)
                    ) if root == x
                ),
                "{label}: {err}"
            );
            assert_eq!(counted.batches(), 0, "{label}: no write batch is opened");
            assert!(
                every_row(&backend) == before,
                "{label}: the failed start writes nothing"
            );
            assert_eq!(tracking_row(&backend), None, "{label}");
        }
    }

    /// A head whose diff row is too short to hold its own frame header, as a
    /// row cut short at rest is, fails the start as a corrupt state, rather
    /// than panicking, before anything is written. Here
    /// `directory_with_a_diff_for_its_head`'s head `x` has its diff row
    /// overwritten with two bytes, which `has_state`, and so the head repair,
    /// read no further than the row's presence, so the repair keeps `x`. The
    /// config file renames the network and no checkpoint is pinned, so an
    /// accepted resume would write the tracking row and the config. The start
    /// fails naming `x`'s state, recent or stale alike, opens no write batch,
    /// and every row of every table is as it was.
    #[tokio::test]
    async fn a_resume_whose_head_diff_is_truncated_writes_nothing() {
        use ethlambda_storage::Table;

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        for (label, genesis_state) in [("recent", recent), ("stale", stale)] {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let (_renamed_dir, renamed) = renamed_genesis_network(&genesis_state, "renamed");
            let config = source.config().clone();
            let (backend, _, x) = directory_with_a_diff_for_its_head(&genesis_state, &config);
            let mut key = (spe + 3).to_be_bytes().to_vec();
            key.extend_from_slice(&x.0);
            let truncated = vec![(key, vec![0xab, 0xcd])];
            let mut batch = backend.begin_write().unwrap();
            batch.put_batch(Table::StateDiffs, truncated).unwrap();
            batch.commit().unwrap();

            // Opened without writing, so the rows the start reads are these.
            let (store, _) = Store::from_db_state_deferred(backend.clone())
                .unwrap()
                .unwrap();
            assert!(store.has_state(&x).unwrap(), "{label}: x's diff row stands");
            assert!(
                store
                    .get_state(&x)
                    .err()
                    .is_some_and(|err| is_corrupt_state(&err, x)),
                "{label}: x's diff row does not unframe"
            );
            assert_eq!(
                store.plan_head_repair().unwrap().head(),
                x,
                "{label}: the repair keeps x"
            );
            drop(store);
            let before = every_row(&backend);
            let counted = CountedWrites::wrap(&backend);

            let Err(err) = fetch_initial_beacon_state(&[], counted.clone(), &renamed, None).await
            else {
                panic!("{label}: x's diff row is truncated");
            };
            assert!(
                matches!(
                    &err,
                    checkpoint_sync::CheckpointSyncError::DbState(err) if is_corrupt_state(err, x)
                ),
                "{label}: {err}"
            );
            assert_eq!(counted.batches(), 0, "{label}: no write batch is opened");
            assert!(
                every_row(&backend) == before,
                "{label}: the failed start writes nothing"
            );
            assert_eq!(tracking_row(&backend), None, "{label}");
        }
    }

    /// A held resume runs fork choice before it writes anything, and a state
    /// fork choice reads that does not read back fails the start, rather than
    /// panicking, with nothing written. Here one row of
    /// `directory_with_its_head_off_finality` is cut to two bytes: the diff of
    /// `c`, the leaf on the chain of the justified `f`, whose state fork choice
    /// reads for its voting source since `c` is in the clock's epoch, which
    /// fails the start since fork choice then has no head; or the snapshot of
    /// `f`, which fork choice would read first, for the justified balances, but
    /// which the anchor check reads before it, failing the start as `f`'s
    /// corrupt state. Neither is the recorded head `h`, whose state the repair
    /// keeps. The config file renames the network and the finalized
    /// checkpoint is pinned, so an accepted resume would write the tracking
    /// row and the config. The start fails, recent or stale alike, opens no
    /// write batch, and every row of every table is as it was.
    #[tokio::test]
    async fn a_held_resume_whose_fork_choice_state_is_truncated_writes_nothing() {
        use ethlambda_storage::Table;

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        for (label, genesis_state) in [("recent", recent), ("stale", stale)] {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let (_renamed_dir, renamed) = renamed_genesis_network(&genesis_state, "renamed");
            let config = source.config().clone();
            for truncated in ["leaf c", "justified f"] {
                let (backend, [f, c, _, h]) =
                    directory_with_its_head_off_finality(&genesis_state, &config);
                forget_tracking_row(&backend);
                let (slot, root, table) = match truncated {
                    "leaf c" => (spe + 1, c, Table::StateDiffs),
                    _ => (spe, f, Table::States),
                };
                let mut key = slot.to_be_bytes().to_vec();
                key.extend_from_slice(&root.0);
                let view = backend.begin_read().unwrap();
                assert!(
                    view.contains(table, &key).unwrap(),
                    "{label}: {truncated}: the row to cut is in {table:?}"
                );
                drop(view);
                let cut = vec![(key, vec![0xab, 0xcd])];
                let mut batch = backend.begin_write().unwrap();
                batch.put_batch(table, cut).unwrap();
                batch.commit().unwrap();

                // Opened without writing, so the rows the start reads are these.
                let (store, _) = Store::from_db_state_deferred(backend.clone())
                    .unwrap()
                    .unwrap();
                assert!(
                    store
                        .get_state(&root)
                        .err()
                        .is_some_and(|err| is_corrupt_state(&err, root)),
                    "{label}: {truncated}: the cut row does not read back"
                );
                assert!(
                    store.get_state(&h).unwrap().is_some(),
                    "{label}: {truncated}: h's state reads back"
                );
                assert_eq!(
                    store.plan_head_repair().unwrap().head(),
                    h,
                    "{label}: {truncated}: the repair keeps h"
                );
                drop(store);
                let before = every_row(&backend);
                let counted = CountedWrites::wrap(&backend);

                let trusted = weak_subjectivity_checkpoint(1, f);
                let Err(err) =
                    fetch_initial_beacon_state(&[], counted.clone(), &renamed, trusted).await
                else {
                    panic!("{label}: {truncated}: the start is refused");
                };
                let expected = match truncated {
                    "leaf c" => matches!(
                        &err,
                        checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                            checkpoint_epoch: 1,
                            reason,
                        } if reason.contains("fork choice finds no head")
                            && reason.contains("reads back")
                    ),
                    _ => matches!(
                        &err,
                        checkpoint_sync::CheckpointSyncError::DbState(err) if is_corrupt_state(err, f)
                    ),
                };
                assert!(expected, "{label}: {truncated}: {err}");
                assert_eq!(
                    counted.batches(),
                    0,
                    "{label}: {truncated}: no write batch is opened"
                );
                assert!(
                    every_row(&backend) == before,
                    "{label}: {truncated}: the failed start writes nothing"
                );
                assert_eq!(tracking_row(&backend), None, "{label}: {truncated}");
            }
        }
    }

    /// `inner`, with every `LiveChain` scan handing out a failed read before
    /// the table's rows, as a damaged directory's iterator can.
    struct LiveChainScanFails {
        inner: Arc<dyn StorageBackend>,
    }

    struct LiveChainScanFailsView<'a> {
        inner: Box<dyn ethlambda_storage::StorageReadView + 'a>,
    }

    impl StorageBackend for LiveChainScanFails {
        fn begin_read(
            &self,
        ) -> Result<
            Box<dyn ethlambda_storage::StorageReadView + '_>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            Ok(Box::new(LiveChainScanFailsView {
                inner: self.inner.begin_read()?,
            }))
        }

        fn begin_write(
            &self,
        ) -> Result<
            Box<dyn ethlambda_storage::StorageWriteBatch + 'static>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            self.inner.begin_write()
        }
    }

    impl ethlambda_storage::StorageReadView for LiveChainScanFailsView<'_> {
        fn read(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> Result<(), Box<dyn std::error::Error + Send + Sync>>,
        ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
            self.inner.read(table, key, read_fn)
        }

        fn prefix_iterator(
            &self,
            table: ethlambda_storage::Table,
            prefix: &[u8],
        ) -> Result<
            Box<
                dyn Iterator<
                        Item = Result<
                            ethlambda_storage::StorageEntry,
                            Box<dyn std::error::Error + Send + Sync>,
                        >,
                    > + '_,
            >,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            let rows = self.inner.prefix_iterator(table, prefix)?;
            if table != ethlambda_storage::Table::LiveChain {
                return Ok(rows);
            }
            let failed = Err("the live chain row does not read".into());
            Ok(Box::new(std::iter::once(failed).chain(rows)))
        }

        fn first_at_or_after(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
        ) -> Result<Option<ethlambda_storage::StorageEntry>, Box<dyn std::error::Error + Send + Sync>>
        {
            self.inner.first_at_or_after(table, key)
        }
    }

    /// A held resume reads the block index from `LiveChain` before it judges
    /// the checkpoint, and a row there that does not read fails the start,
    /// rather than panicking or being left out of the index, with nothing
    /// written. Here `directory_with_its_head_off_finality`'s row for `c`
    /// holds a parent root one byte short, which only the index reads, or is
    /// keyed one byte short, or the backend fails a scan of the table: the
    /// open reads the keys first, restoring the window fork choice reads,
    /// and fails on those two. The config file renames the network and the
    /// finalized checkpoint is pinned, so an accepted resume would write the
    /// tracking row and the config. The start fails, recent or stale alike,
    /// opens no write batch, and every row of every table is as it was.
    #[tokio::test]
    async fn a_held_resume_whose_live_chain_does_not_read_writes_nothing() {
        use ethlambda_storage::{Error, Table};

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        for (label, genesis_state) in [("recent", recent), ("stale", stale)] {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let (_renamed_dir, renamed) = renamed_genesis_network(&genesis_state, "renamed");
            let config = source.config().clone();
            for damage in ["parent", "key", "read"] {
                let (backend, [f, c, _, _]) =
                    directory_with_its_head_off_finality(&genesis_state, &config);
                forget_tracking_row(&backend);
                let mut row = (spe + 1).to_be_bytes().to_vec();
                row.extend_from_slice(&c.0);
                let view = backend.begin_read().unwrap();
                assert!(
                    view.contains(Table::LiveChain, &row).unwrap(),
                    "{label}: {damage}: c has a row to damage"
                );
                drop(view);
                let mut batch = backend.begin_write().unwrap();
                match damage {
                    "parent" => batch
                        .put_batch(Table::LiveChain, vec![(row, vec![0xab; 31])])
                        .unwrap(),
                    "key" => batch
                        .put_batch(Table::LiveChain, vec![(row[..39].to_vec(), c.0.to_vec())])
                        .unwrap(),
                    _ => {}
                }
                batch.commit().unwrap();
                let before = every_row(&backend);
                let counted = CountedWrites::wrap(&backend);
                let started_on: Arc<dyn StorageBackend> = match damage {
                    "read" => Arc::new(LiveChainScanFails {
                        inner: counted.clone(),
                    }),
                    _ => counted.clone(),
                };

                let trusted = weak_subjectivity_checkpoint(1, f);
                let Err(err) = fetch_initial_beacon_state(&[], started_on, &renamed, trusted).await
                else {
                    panic!("{label}: {damage}: the start is refused");
                };
                let expected = match damage {
                    "read" => matches!(
                        &err,
                        checkpoint_sync::CheckpointSyncError::DbState(Error::Storage(_))
                    ),
                    _ => matches!(
                        &err,
                        checkpoint_sync::CheckpointSyncError::DbState(Error::CorruptIndex(_))
                    ),
                };
                assert!(expected, "{label}: {damage}: {err}");
                assert_eq!(
                    counted.batches(),
                    0,
                    "{label}: {damage}: no write batch is opened"
                );
                assert!(
                    every_row(&backend) == before,
                    "{label}: {damage}: the failed start writes nothing"
                );
                assert_eq!(tracking_row(&backend), None, "{label}: {damage}");
            }
        }
    }

    /// Starts on `backend`, a directory of `genesis_state`'s network an older
    /// build wrote (no parked block tracking row), with the config file
    /// renaming the network, so that an accepted resume would write both. The
    /// start must fail, open no write batch and leave every row as it was.
    /// Returns what it failed with. `starts_on` is `backend` as the start sees
    /// it, given the counted one to wrap.
    async fn refused_start(
        backend: &Arc<dyn StorageBackend>,
        genesis_state: &BeaconState,
        trusted: Option<ethlambda_types::beacon::containers::shared::Checkpoint>,
        case: &str,
        starts_on: impl FnOnce(Arc<CountedWrites>) -> Arc<dyn StorageBackend>,
    ) -> checkpoint_sync::CheckpointSyncError {
        forget_tracking_row(backend);
        let (_dir, renamed) = renamed_genesis_network(genesis_state, "renamed");
        let before = every_row(backend);
        let counted = CountedWrites::wrap(backend);
        let started = starts_on(counted.clone());
        let Err(err) = fetch_initial_beacon_state(&[], started, &renamed, trusted).await else {
            panic!("{case}: the start is refused");
        };
        assert_eq!(counted.batches(), 0, "{case}: no write batch is opened");
        assert!(
            every_row(backend) == before,
            "{case}: the failed start writes nothing"
        );
        assert_eq!(tracking_row(backend), None, "{case}");
        err
    }

    /// The mainnet genesis state as a recent and as a stale network's.
    fn recent_and_stale_genesis() -> [(&'static str, BeaconState); 2] {
        let stale = beacon::mainnet_genesis_state().unwrap();
        let mut recent = stale.clone();
        *recent.genesis_time_mut() = now_secs();
        [("recent", recent), ("stale", stale)]
    }

    /// Writes `value` over a row of `table` that is there, or deletes it for
    /// `None`.
    fn damage_row(
        backend: &Arc<dyn StorageBackend>,
        table: ethlambda_storage::Table,
        key: &[u8],
        value: Option<Vec<u8>>,
    ) {
        assert!(
            backend.begin_read().unwrap().contains(table, key).unwrap(),
            "{table:?} has the row to damage"
        );
        let mut batch = backend.begin_write().unwrap();
        match value {
            Some(value) => batch.put_batch(table, vec![(key.to_vec(), value)]).unwrap(),
            None => batch.delete_batch(table, vec![key.to_vec()]).unwrap(),
        }
        batch.commit().unwrap();
    }

    /// The store clock, the head and the checkpoints, realized and unrealized,
    /// are rows the running node reads on every tick, most through a reader with
    /// no way to report a damaged one. One that does not decode, or is gone, fails the start naming
    /// it, rather than panicking the resume or the first tick after it, with
    /// nothing written: pinned to the finalized checkpoint or not, recent or
    /// stale alike.
    #[tokio::test]
    async fn a_resume_whose_clock_or_checkpoints_do_not_read_writes_nothing() {
        use ethlambda_storage::{Error, Table};

        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            for row in [
                "time",
                "head",
                "latest_justified",
                "latest_finalized",
                "beacon_unrealized_justified",
                "beacon_unrealized_finalized",
            ] {
                for value in [Some(vec![0xab, 0xcd]), None] {
                    for pinned in [true, false] {
                        let case = format!("{label}: {row}: {value:?}: pinned {pinned}");
                        let (backend, [f, ..]) =
                            directory_with_its_head_off_finality(&genesis_state, source.config());
                        let missing = value.is_none();
                        damage_row(&backend, Table::Metadata, row.as_bytes(), value.clone());
                        let trusted = weak_subjectivity_checkpoint(1, f).filter(|_| pinned);
                        let err =
                            refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
                        let checkpoint_sync::CheckpointSyncError::DbState(err) = &err else {
                            panic!("{case}: {err}");
                        };
                        match err {
                            Error::MissingMetadata(named) if missing => assert_eq!(*named, row),
                            Error::CorruptMetadata(named) if !missing => assert_eq!(*named, row),
                            _ => panic!("{case}: {err}"),
                        }
                    }
                }
            }
        }
    }

    /// `inner`, with every read transaction failing to begin.
    struct ReadsFail {
        inner: Arc<dyn StorageBackend>,
    }

    impl StorageBackend for ReadsFail {
        fn begin_read(
            &self,
        ) -> Result<
            Box<dyn ethlambda_storage::StorageReadView + '_>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            Err("the backend refuses reads".into())
        }

        fn begin_write(
            &self,
        ) -> Result<
            Box<dyn ethlambda_storage::StorageWriteBatch + 'static>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            self.inner.begin_write()
        }
    }

    /// Opening the directory is the first thing a start does, before there is
    /// a store to judge. An anchor slot, a config or a chain tag that does not
    /// decode, one of them that is gone, and a backend that fails the first read
    /// each fail the start with an error, with nothing written, pinned or not,
    /// recent or stale alike. A directory that lost its config is not taken for
    /// a new one, which would have the network's genesis written over its chain.
    #[tokio::test]
    async fn a_resume_that_cannot_open_its_directory_writes_nothing() {
        use ethlambda_storage::{Error, Table};

        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            for (row, value) in [
                ("anchor_slot", Some(vec![0xab, 0xcd])),
                ("anchor_slot", None),
                ("config", Some(vec![0xab, 0xcd])),
                ("config", None),
                ("chain", Some(vec![0xab, 0xcd])),
                ("chain", None),
                ("the first read", None),
            ] {
                for pinned in [true, false] {
                    let case = format!("{label}: {row}: {value:?}: pinned {pinned}");
                    let (backend, [f, ..]) =
                        directory_with_its_head_off_finality(&genesis_state, source.config());
                    let trusted = weak_subjectivity_checkpoint(1, f).filter(|_| pinned);
                    let read_fails = row == "the first read";
                    let missing = value.is_none();
                    if !read_fails {
                        damage_row(&backend, Table::Metadata, row.as_bytes(), value.clone());
                    }
                    let err = refused_start(&backend, &genesis_state, trusted, &case, |inner| {
                        if read_fails {
                            Arc::new(ReadsFail { inner })
                        } else {
                            inner
                        }
                    })
                    .await;
                    let checkpoint_sync::CheckpointSyncError::DbState(err) = &err else {
                        panic!("{case}: {err}");
                    };
                    match err {
                        Error::Storage(_) if read_fails => {}
                        Error::MissingMetadata(named) if missing => assert_eq!(*named, row),
                        Error::CorruptMetadata(named) if !missing => assert_eq!(*named, row),
                        _ => panic!("{case}: {err}"),
                    }
                }
            }
        }
    }

    /// The first head computation after a start walks the block index and
    /// weighs votes by the justified state, and startup settles the custody set
    /// from rows of its own. A `LiveChain` row whose parent does not decode or
    /// is its own block, which a walk would never leave, a justified state that
    /// is not the finalized one and does not decode, and a custody row that does
    /// not decode, counts more groups than the network has or none, or has lost
    /// its other half each fail the start with nothing written, pinned to the
    /// finalized checkpoint or not, recent or stale alike.
    #[tokio::test]
    async fn a_resume_the_node_could_not_run_on_writes_nothing() {
        use ethlambda_storage::{CustodyRecord, Error, Table};

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            for damage in [
                "parent cut",
                "own parent",
                "justified state",
                "custody count",
                "custody count past the network's",
                "custody record",
                "custody record past the network's",
                "custody record of no group",
                "half a custody record",
            ] {
                // Without a pin first: that start runs no fork choice, so one
                // that wrongly takes the damage fails here at once, where the
                // pinned one would walk a loop.
                for pinned in [false, true] {
                    let case = format!("{label}: {damage}: pinned {pinned}");
                    let (backend, [f, c, _, h]) =
                        directory_with_its_head_off_finality(&genesis_state, source.config());
                    let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                    let justified = Store::beacon_checkpoint_as_stored(
                        weak_subjectivity_checkpoint(2, c).expect("a checkpoint"),
                    );
                    store
                        .update_checkpoints(ForkCheckpoints::new(h, Some(justified), None))
                        .expect("record c as justified");
                    store.raise_validator_custody_count(8);
                    store.set_custody_record(CustodyRecord {
                        group_count: 8,
                        since_slot: 0,
                    });
                    drop(store);
                    let mut key = (spe + 1).to_be_bytes().to_vec();
                    key.extend_from_slice(&c.0);
                    let cut = Some(vec![0xab, 0xcd]);
                    let count = |groups: u64| Some(groups.to_le_bytes().to_vec());
                    let past = ethlambda_types::beacon::constants::NUMBER_OF_CUSTODY_GROUPS + 1;
                    let count_row = b"validator_custody_count".to_vec();
                    let record_row = b"custodied_group_count".to_vec();
                    let (table, key, value) = match damage {
                        "parent cut" => (Table::LiveChain, key, cut),
                        "own parent" => (Table::LiveChain, key, Some(c.0.to_vec())),
                        "justified state" => (Table::StateDiffs, key, cut),
                        "custody count" => (Table::Metadata, count_row, cut),
                        "custody count past the network's" => {
                            (Table::Metadata, count_row, count(past))
                        }
                        "custody record" => (Table::Metadata, record_row, cut),
                        "custody record past the network's" => {
                            (Table::Metadata, record_row, count(past))
                        }
                        "custody record of no group" => (Table::Metadata, record_row, count(0)),
                        _ => (Table::Metadata, b"custody_since_slot".to_vec(), None),
                    };
                    damage_row(&backend, table, &key, value);
                    let trusted = weak_subjectivity_checkpoint(1, f).filter(|_| pinned);
                    let err = refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
                    let checkpoint_sync::CheckpointSyncError::DbState(err) = &err else {
                        panic!("{case}: {err}");
                    };
                    let named = match damage {
                        "parent cut" | "own parent" => matches!(err, Error::CorruptIndex(_)),
                        "justified state" => is_corrupt_state(err, c),
                        "half a custody record" => {
                            matches!(err, Error::MissingMetadata("custody_since_slot"))
                        }
                        _ => matches!(err, Error::CorruptMetadata(_)),
                    };
                    assert!(named, "{case}: {err}");
                }
            }
        }
    }

    /// A row can decode and hold another block than its key names. Every block
    /// a pinned start judges its directory by is hashed, by its header, so one
    /// stored under another's root fails it naming that root, however well it
    /// would fit the chain: here `g`'s, at `d`'s slot on `d`'s parent, in `d`'s
    /// place on the way from the finalized `f` down to the pinned genesis block.
    /// So does `g` itself in `d`'s place, in a directory an older build wrote,
    /// with no row for `d`'s header. The whole block of a head a start would run
    /// on is hashed besides: the recorded one, pinned or not, and `c`, which a
    /// pinned start finds. With nothing written, recent or stale alike.
    #[tokio::test]
    async fn a_resume_over_a_misplaced_block_writes_nothing() {
        use ethlambda_storage::{Error, Table};

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            for (misplaced, pinned) in [
                ("header on the way", true),
                ("block on the way, no header row", true),
                ("recorded head", true),
                ("recorded head", false),
                ("resumed head", true),
            ] {
                let case = format!("{label}: {misplaced}: pinned {pinned}");
                let (backend, [f, c, d, h]) =
                    directory_with_its_head_off_finality(&genesis_state, source.config());
                let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                let (_, g) = store.try_block_entry(&h).unwrap().unwrap();
                let (_, genesis_root) = store.try_block_entry(&d).unwrap().unwrap();
                let (root, other) = match misplaced {
                    "recorded head" => {
                        let twin = add_unsigned_block(&mut store, &genesis_state, spe + 2, g, 0x99);
                        (h, twin)
                    }
                    "resumed head" => {
                        // Not on `f`, or it would be a leaf to pick over `c`.
                        let twin = add_unsigned_block(&mut store, &genesis_state, spe + 1, g, 0x99);
                        (c, twin)
                    }
                    _ => (d, g),
                };
                drop(store);
                let table = match misplaced {
                    "header on the way" => Table::BeaconBlockHeaders,
                    _ => Table::BlockHeaders,
                };
                if misplaced == "block on the way, no header row" {
                    damage_row(&backend, Table::BeaconBlockHeaders, &root.0, None);
                }
                let row = backend.begin_read().unwrap().get(table, &other.0).unwrap();
                damage_row(&backend, table, &root.0, row);
                let trusted = weak_subjectivity_checkpoint(0, genesis_root).filter(|_| pinned);
                let err = refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
                assert!(
                    matches!(
                        err,
                        checkpoint_sync::CheckpointSyncError::DbState(Error::CorruptBlock(named))
                            if named == root
                    ),
                    "{case}: {err}"
                );
                assert_ne!(root, f, "{case}");
            }
        }
    }

    /// A state row can decode and not be the state its block committed to, by a
    /// single balance, or can be the block's own and hold a balance no
    /// transition leaves. The states a start's fork choice goes on from, the
    /// justified one and the head's, are held to both, pinned or not, recent or
    /// stale alike: one that fails either fails the start naming it, with
    /// nothing written.
    #[tokio::test]
    async fn a_resume_whose_state_is_not_its_blocks_writes_nothing() {
        use ethlambda_storage::Error;

        let is_corrupt = |err: &checkpoint_sync::CheckpointSyncError, root: H256, why: &str| {
            matches!(
                err,
                checkpoint_sync::CheckpointSyncError::DbState(Error::CorruptState {
                    root: named,
                    reason,
                }) if *named == root && reason.contains(why)
            )
        };
        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            for (which, pinned) in [
                ("justified", true),
                ("justified", false),
                ("head", true),
                ("head", false),
            ] {
                let case = format!("{label}: {which}: pinned {pinned}");
                let (backend, [f, c, _, h]) =
                    directory_with_its_head_off_finality(&genesis_state, source.config());
                let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                let justified = Store::beacon_checkpoint_as_stored(
                    weak_subjectivity_checkpoint(1, f).expect("a checkpoint"),
                );
                store
                    .update_checkpoints(ForkCheckpoints::new(h, Some(justified), None))
                    .expect("f is justified");
                // The head a pinned start computes is c; the recorded one is h.
                let root = match (which, pinned) {
                    ("justified", _) => f,
                    (_, true) => c,
                    (_, false) => h,
                };
                let mut richer = (*store.get_state(&root).unwrap().unwrap()).clone();
                *richer.balance_mut(0).expect("validator 0") += 1;
                store.insert_state(root, richer).unwrap();
                drop(store);
                let trusted = weak_subjectivity_checkpoint(1, f).filter(|_| pinned);
                let err = refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
                assert!(is_corrupt(&err, root, "hash_tree_root"), "{case}: {err}");
            }

            let mut impossible = genesis_state.clone();
            impossible.validator_mut(3).unwrap().effective_balance = 33_000_000_000;
            impossible.apply_pending_mutations();
            for pinned in [true, false] {
                let case = format!("{label}: impossible balance: pinned {pinned}");
                let (backend, [f, ..]) =
                    directory_with_its_head_off_finality(&impossible, source.config());
                let trusted = weak_subjectivity_checkpoint(1, f).filter(|_| pinned);
                let err = refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
                assert!(is_corrupt(&err, f, "effective_balance"), "{case}: {err}");
            }
            let (_dir, source) = loaded_genesis_network(&impossible);
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let Err(err) = fetch_initial_beacon_state(&[], backend.clone(), &source, None).await
            else {
                panic!("{label}: no node starts from such a genesis");
            };
            assert!(
                matches!(
                    err,
                    checkpoint_sync::CheckpointSyncError::ImpossibleBalances(_)
                ),
                "{label}: {err}"
            );
            assert!(every_row(&backend).is_empty(), "{label}");
        }
    }

    /// The state root in a header stands for the state it is in only in the
    /// block's own slot. So a damaged state, here one balance richer, whose slot
    /// was moved past its block's keeps a header that still hashes to the
    /// block's root and says nothing of the damage. The justified state or the
    /// head's in that shape fails the start as another block's would, pinned or
    /// not, recent or stale alike, with nothing written.
    ///
    /// The anchor state of a directory checkpoint synced past an empty slot is
    /// legitimately in it, and the one state that is: such a directory resumes
    /// without a checkpoint, whether or not it records its anchor block, and
    /// not under one.
    #[tokio::test]
    async fn a_resume_whose_state_is_past_its_blocks_slot_writes_nothing() {
        use ethlambda_storage::{Error, Table};

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            for (which, pinned) in [
                ("justified", true),
                ("justified", false),
                ("head", true),
                ("head", false),
            ] {
                let case = format!("{label}: {which}: pinned {pinned}");
                let (backend, [f, c, _, h]) =
                    directory_with_its_head_off_finality(&genesis_state, source.config());
                // The head a pinned start computes is c; the recorded one is h.
                let root = match (which, pinned) {
                    ("justified", _) => f,
                    (_, true) => c,
                    (_, false) => h,
                };
                let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                let mut bumped = (*store.get_state(&root).unwrap().unwrap()).clone();
                *bumped.balance_mut(0).expect("validator 0") += 1;
                *bumped.slot_mut() += 1;
                assert_eq!(
                    bumped.latest_block_header().hash_tree_root(),
                    root,
                    "{case}"
                );
                store.insert_state(root, bumped).unwrap();
                drop(store);
                let trusted = weak_subjectivity_checkpoint(1, f).filter(|_| pinned);
                let err = refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
                assert!(
                    matches!(
                        &err,
                        checkpoint_sync::CheckpointSyncError::DbState(Error::CorruptState {
                            root: named,
                            reason,
                        }) if *named == root && reason.contains("state.slot")
                    ),
                    "{case}: {err}"
                );
            }

            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let body = phase0::BeaconBlockBody::default();
            let parent_root = H256::repeat_byte(0x77);
            let slot = 2 * spe - 1;
            let (state_root, mut state) =
                moved_post_state(&genesis_state, slot, parent_root, body.hash_tree_root());
            *state.slot_mut() += 1;
            let anchor = SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
                message: phase0::BeaconBlock {
                    slot,
                    proposer_index: 0,
                    parent_root,
                    state_root,
                    body,
                },
                signature: Default::default(),
            });
            let root = anchor.message_hash_tree_root();
            let anchored =
                fork_choice::get_forkchoice_store(backend.clone(), state, anchor, source.config());
            drop(anchored.expect("an anchor past its block's slot"));
            for recorded in [true, false] {
                let case = format!("{label}: advanced anchor, recorded {recorded}");
                if !recorded {
                    damage_row(&backend, Table::Metadata, b"anchor_provenance", None);
                }
                match fetch_initial_beacon_state(&[], backend.clone(), &source, None).await {
                    Ok(store) => assert_eq!(store.beacon_head(), Some((slot, root)), "{case}"),
                    Err(err) => panic!("{case}: resumes without a checkpoint: {err}"),
                }
                let skipped = |err: &checkpoint_sync::CheckpointSyncError| {
                    matches!(
                        err,
                        checkpoint_sync::CheckpointSyncError::WeakSubjectivitySkippedBoundarySlot {
                            epoch: 2,
                            boundary_slot,
                            block_slot,
                        } if (*boundary_slot, *block_slot) == (2 * spe, slot)
                    )
                };
                let store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                assert!(resumed_state(&store, root, false).is_ok(), "{case}");
                let state = resumed_state(&store, root, true).map(|_| ());
                assert!(state.as_ref().is_err_and(skipped), "{case}: {state:?}");
                drop(store);
                let pinned = weak_subjectivity_checkpoint(2, root);
                let refused =
                    fetch_initial_beacon_state(&[], backend.clone(), &source, pinned).await;
                assert!(
                    refused.map(|_| ()).as_ref().is_err_and(skipped),
                    "{case}: no checkpoint vouches for it"
                );
            }
        }
    }

    /// An unrealized checkpoint is kept by its epoch, and a damaged row can hold
    /// one no slot is in, which the next epoch's tick would compute the first
    /// slot of. It fails the start, with nothing written, pinned or not.
    #[tokio::test]
    async fn a_resume_whose_checkpoint_epoch_has_no_first_slot_writes_nothing() {
        let epoch = u64::MAX / 2;
        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            for (which, pinned) in [
                ("justified", true),
                ("justified", false),
                ("finalized", true),
                ("finalized", false),
            ] {
                let case = format!("{label}: unrealized {which}: pinned {pinned}");
                let (backend, [f, ..]) =
                    directory_with_its_head_off_finality(&genesis_state, source.config());
                let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                let damaged = weak_subjectivity_checkpoint(epoch, f);
                store.set_beacon_unrealized_checkpoints(
                    damaged.filter(|_| which == "justified"),
                    damaged.filter(|_| which == "finalized"),
                );
                drop(store);
                let trusted = weak_subjectivity_checkpoint(1, f).filter(|_| pinned);
                let err = refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
                assert!(
                    matches!(
                        err,
                        checkpoint_sync::CheckpointSyncError::DbState(
                            ethlambda_storage::Error::CheckpointEpochOutOfRange { epoch: named }
                        ) if named == epoch
                    ),
                    "{case}: {err}"
                );
            }
        }
    }

    /// Pinned below its finality, a directory is walked down to the pin at every
    /// start, by its blocks' headers. One an older build wrote has no rows for
    /// them: its first pinned start reads the whole blocks, here failing when
    /// `d`, between the two, does not read, and writes the headers it worked
    /// out. The next one reads those, with `d`'s block unreadable, and writes
    /// nothing. It takes nothing on the first one's word: with `d`'s header
    /// another block's, or `d` gone altogether, it is refused. A directory
    /// written before its anchor block was recorded has it recorded by its first
    /// pinned start too.
    #[tokio::test]
    async fn a_pinned_resume_writes_the_headers_an_older_build_did_not() {
        use ethlambda_storage::{AnchorProvenance, Table};

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            let (backend, [f, c, d, h]) =
                directory_with_its_head_off_finality(&genesis_state, source.config());
            let store = Store::from_db_state(backend.clone()).unwrap().unwrap();
            let (_, genesis_root) = store.try_block_entry(&d).unwrap().unwrap();
            let (_, g) = store.try_block_entry(&h).unwrap().unwrap();
            drop(store);
            let header_row = |root: H256| {
                let view = backend.begin_read().unwrap();
                view.get(Table::BeaconBlockHeaders, &root.0).unwrap()
            };
            let walked = [c, f, d, genesis_root];
            let (whole, other) = (walked.map(header_row), header_row(g));
            for root in walked.into_iter().chain([g, h]) {
                damage_row(&backend, Table::BeaconBlockHeaders, &root.0, None);
            }
            let trusted = weak_subjectivity_checkpoint(0, genesis_root);

            let without_d = || {
                CountedWrites::wrap(
                    &(Arc::new(BlockReadFails {
                        inner: backend.clone(),
                        root: d,
                    }) as Arc<dyn StorageBackend>),
                )
            };
            let first = fetch_initial_beacon_state(&[], without_d(), &source, trusted).await;
            assert!(first.is_err(), "{label}: the first start reads d's block");
            assert_eq!(walked.map(header_row), [const { None }; 4], "{label}");
            let counted = CountedWrites::wrap(&backend);
            let first = fetch_initial_beacon_state(&[], counted.clone(), &source, trusted).await;
            assert!(first.is_ok(), "{label}: genesis is on the finalized chain");
            drop(first);
            assert_eq!(counted.batches(), 1, "{label}: one batch");
            assert_eq!(walked.map(header_row), whole, "{label}");
            assert_eq!([g, h].map(header_row), [None, None], "{label}: not walked");

            let counted = without_d();
            match fetch_initial_beacon_state(&[], counted.clone(), &source, trusted).await {
                Ok(second) => assert_eq!(second.weak_subjectivity_checkpoint(), None),
                Err(err) => panic!("{label}: the second start reads d's header: {err}"),
            }
            assert_eq!(counted.batches(), 0, "{label}: nothing new to write");

            damage_row(&backend, Table::BeaconBlockHeaders, &d.0, other);
            let misled = fetch_initial_beacon_state(&[], backend.clone(), &source, trusted).await;
            assert!(
                matches!(
                    misled.map(|_| ()),
                    Err(checkpoint_sync::CheckpointSyncError::DbState(
                        ethlambda_storage::Error::CorruptBlock(named)
                    )) if named == d
                ),
                "{label}: hashed again"
            );
            damage_row(&backend, Table::BeaconBlockHeaders, &d.0, None);
            damage_row(&backend, Table::BlockHeaders, &d.0, None);
            let cut = fetch_initial_beacon_state(&[], backend.clone(), &source, trusted).await;
            assert!(cut.is_err(), "{label}: walked again");

            // Checkpoint synced at epoch 2's first slot by an older build.
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let body = phase0::BeaconBlockBody::default();
            let (state_root, state) = moved_post_state(
                &genesis_state,
                2 * spe,
                H256::repeat_byte(0x77),
                body.hash_tree_root(),
            );
            let anchor = SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
                message: phase0::BeaconBlock {
                    slot: 2 * spe,
                    proposer_index: 0,
                    parent_root: H256::repeat_byte(0x77),
                    state_root,
                    body,
                },
                signature: Default::default(),
            });
            let block_root = anchor.message_hash_tree_root();
            let anchored =
                fork_choice::get_forkchoice_store(backend.clone(), state, anchor, source.config());
            drop(anchored.expect("an anchor pair"));
            damage_row(&backend, Table::Metadata, b"anchor_provenance", None);
            let trusted = weak_subjectivity_checkpoint(2, block_root);
            for start in ["first", "second"] {
                let Ok(store) =
                    fetch_initial_beacon_state(&[], backend.clone(), &source, trusted).await
                else {
                    panic!("{label}: {start}: the anchor is the checkpoint");
                };
                assert_eq!(
                    store.anchor_provenance().unwrap(),
                    Some(AnchorProvenance {
                        block_root,
                        block_slot: 2 * spe,
                    }),
                    "{label}: {start}"
                );
            }
        }
    }

    /// A directory too far behind to be resumed for its own sake gives way to
    /// checkpoint sync where a provider is configured, but not under a weak
    /// subjectivity checkpoint, whose own state is the only one checkpoint sync
    /// would take: the directory holds the checkpoint, and is resumed whatever
    /// its age, with no request made. One that contradicts the checkpoint is
    /// refused, not synced over. One whose anchor state is gone has nothing to
    /// resume, and is synced again.
    #[tokio::test(start_paused = true)]
    async fn a_stale_directory_under_a_checkpoint_resumes_beside_a_provider() {
        let stale = beacon::mainnet_genesis_state().unwrap();
        let (_dir, source) = loaded_genesis_network(&stale);
        let urls = [UNREACHABLE_CHECKPOINT_URL.to_string()];
        let directory = || directory_with_its_head_off_finality(&stale, source.config());
        let spe = ethlambda_types::beacon::preset::slots_per_epoch();

        let (backend, [f, c, ..]) = directory();
        let trusted = weak_subjectivity_checkpoint(1, f);
        let store = match fetch_initial_beacon_state(&urls, backend, &source, trusted).await {
            Ok(store) => store,
            Err(err) => panic!("the directory holds the checkpoint: {err}"),
        };
        assert_eq!(store.beacon_head(), Some((spe + 1, c)));
        assert_eq!(store.beacon_finalized_checkpoint(), trusted.unwrap());
        drop(store);

        let (backend, _) = directory();
        let other = weak_subjectivity_checkpoint(1, H256::repeat_byte(0x5a));
        let before = every_row(&backend);
        let refused = fetch_initial_beacon_state(&urls, backend.clone(), &source, other).await;
        assert!(matches!(
            refused.map(|_| ()),
            Err(checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointConflict { .. })
        ));
        assert!(every_row(&backend) == before, "nothing is written");

        let (unpinned, _) = directory();
        let (lost, [f, ..]) = directory();
        lose_state(&lost, spe, f);
        for (case, backend, trusted) in [
            ("no checkpoint", unpinned, None),
            ("no anchor state", lost, weak_subjectivity_checkpoint(1, f)),
        ] {
            let synced = fetch_initial_beacon_state(&urls, backend, &source, trusted).await;
            assert!(
                matches!(
                    synced.map(|_| ()),
                    Err(checkpoint_sync::CheckpointSyncError::Http(_))
                ),
                "{case}: the provider is asked"
            );
        }
    }

    /// `inner`, with every read of the block row `root` failing.
    struct BlockReadFails {
        inner: Arc<dyn StorageBackend>,
        root: H256,
    }

    struct BlockReadFailsView<'a> {
        inner: Box<dyn ethlambda_storage::StorageReadView + 'a>,
        root: H256,
    }

    impl StorageBackend for BlockReadFails {
        fn begin_read(
            &self,
        ) -> Result<
            Box<dyn ethlambda_storage::StorageReadView + '_>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            Ok(Box::new(BlockReadFailsView {
                inner: self.inner.begin_read()?,
                root: self.root,
            }))
        }

        fn begin_write(
            &self,
        ) -> Result<
            Box<dyn ethlambda_storage::StorageWriteBatch + 'static>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            self.inner.begin_write()
        }
    }

    impl ethlambda_storage::StorageReadView for BlockReadFailsView<'_> {
        fn read(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> Result<(), Box<dyn std::error::Error + Send + Sync>>,
        ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
            if table == ethlambda_storage::Table::BlockHeaders && key == self.root.0 {
                return Err("the block row does not read".into());
            }
            self.inner.read(table, key, read_fn)
        }

        fn prefix_iterator(
            &self,
            table: ethlambda_storage::Table,
            prefix: &[u8],
        ) -> Result<
            Box<
                dyn Iterator<
                        Item = Result<
                            ethlambda_storage::StorageEntry,
                            Box<dyn std::error::Error + Send + Sync>,
                        >,
                    > + '_,
            >,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            self.inner.prefix_iterator(table, prefix)
        }

        fn first_at_or_after(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
        ) -> Result<Option<ethlambda_storage::StorageEntry>, Box<dyn std::error::Error + Send + Sync>>
        {
            self.inner.first_at_or_after(table, key)
        }
    }

    /// A resume walks block rows twice before it writes: down from a recorded
    /// head whose state was lost, to repair it, and down both branches to
    /// where the recorded head's meets the resumed head's, to move the
    /// canonical index. A row on either walk that names its slot but does not
    /// decode, or that the backend fails to read, fails the start, rather than
    /// panicking, with nothing written. The repair's is `x`, a child of the
    /// recorded head `h` recorded in its place with its state and its
    /// `LiveChain` row gone, so that nothing reads its block before the repair
    /// does. The index's is `g`, `h`'s parent, below the finalized block: only
    /// a start pinned to the finalized checkpoint, which moves the head off
    /// `h`, walks to it.
    #[tokio::test]
    async fn a_resume_whose_walks_meet_a_damaged_block_row_writes_nothing() {
        use ethlambda_storage::{Error, Table};

        /// The fork tag, the signed block's offset and signature, and the
        /// block's slot, with a few bytes more.
        const NAMES_ITS_SLOT: usize = 120;

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            for walk in ["repair", "repair, pinned", "index", "index, failed read"] {
                let case = format!("{label}: {walk}");
                let (backend, [f, _, _, h]) =
                    directory_with_its_head_off_finality(&genesis_state, source.config());
                let mut store = Store::from_db_state(backend.clone()).unwrap().unwrap();
                let (_, g) = store.try_block_entry(&h).unwrap().unwrap();
                let damaged = if walk.starts_with("repair") {
                    let x = add_unsigned_block(&mut store, &genesis_state, spe + 3, h, 0x6);
                    store
                        .update_checkpoints(ForkCheckpoints::head_only(x))
                        .expect("record x as the head");
                    drop(store);
                    lose_state(&backend, spe + 3, x);
                    let mut key = (spe + 3).to_be_bytes().to_vec();
                    key.extend_from_slice(&x.0);
                    damage_row(&backend, Table::LiveChain, &key, None);
                    x
                } else {
                    drop(store);
                    g
                };
                let read_fails = walk == "index, failed read";
                if !read_fails {
                    let view = backend.begin_read().unwrap();
                    let row = view.get(Table::BlockHeaders, &damaged.0).unwrap().unwrap();
                    drop(view);
                    let cut = Some(row[..NAMES_ITS_SLOT].to_vec());
                    damage_row(&backend, Table::BlockHeaders, &damaged.0, cut);
                }
                let trusted = weak_subjectivity_checkpoint(1, f).filter(|_| walk != "repair");
                let err = refused_start(&backend, &genesis_state, trusted, &case, |inner| {
                    if read_fails {
                        Arc::new(BlockReadFails {
                            inner,
                            root: damaged,
                        })
                    } else {
                        inner
                    }
                })
                .await;
                let checkpoint_sync::CheckpointSyncError::DbState(err) = &err else {
                    panic!("{case}: {err}");
                };
                match err {
                    Error::Storage(_) if read_fails => {}
                    Error::CorruptBlock(root) if !read_fails => assert_eq!(*root, damaged),
                    _ => panic!("{case}: {err}"),
                }
            }
        }
    }

    /// A beacon directory holds no lean row, and no beacon reader has an
    /// answer for one. A whole lean block under the lean tag, at `c`, which
    /// fork choice's live window names, or a whole lean state, at the
    /// finalized `f`, is a corrupt row that fails the start, rather than
    /// panicking, with nothing written, pinned or not, recent or stale alike.
    #[tokio::test]
    async fn a_resume_over_a_lean_row_writes_nothing() {
        use ethlambda_storage::{Error, Table};

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let lean_tagged = |ssz: Vec<u8>| [vec![ForkName::Lean.selector()], ssz].concat();
        for (label, genesis_state) in recent_and_stale_genesis() {
            let (_dir, source) = loaded_genesis_network(&genesis_state);
            for lean in ["block c", "state f"] {
                for pinned in [true, false] {
                    let case = format!("{label}: {lean}: pinned {pinned}");
                    let (backend, [f, c, _, _]) =
                        directory_with_its_head_off_finality(&genesis_state, source.config());
                    if lean == "block c" {
                        let block = SignedBlock {
                            message: Block {
                                slot: spe + 1,
                                proposer_index: 0,
                                parent_root: f,
                                state_root: H256::ZERO,
                                body: BlockBody::default(),
                            },
                            proof: Default::default(),
                        };
                        let row = Some(lean_tagged(SignedBeaconBlock::Lean(block).to_ssz()));
                        damage_row(&backend, Table::BlockHeaders, &c.0, row);
                    } else {
                        let mut key = spe.to_be_bytes().to_vec();
                        key.extend_from_slice(&f.0);
                        let state = BeaconState::Lean(State::from_genesis(7, vec![]));
                        let row = Some(lean_tagged(state.to_ssz()));
                        damage_row(&backend, Table::States, &key, row);
                    }
                    let trusted = weak_subjectivity_checkpoint(1, f).filter(|_| pinned);
                    let err = refused_start(&backend, &genesis_state, trusted, &case, |b| b).await;
                    let checkpoint_sync::CheckpointSyncError::DbState(err) = &err else {
                        panic!("{case}: {err}");
                    };
                    let named = match lean {
                        "block c" => matches!(err, Error::CorruptBlock(root) if *root == c),
                        _ => is_corrupt_state(err, f) && err.to_string().contains("a lean state"),
                    };
                    assert!(named, "{case}: {err}");
                }
            }
        }
    }

    /// Adds to `store` an unsigned gloas block at `slot` on `parent_root`,
    /// told apart from its siblings by `graffiti`, with `genesis_state`, a
    /// gloas one, moved to its slot, its latest header that block's, as its
    /// post-state, as [`add_unsigned_block`] adds a phase0 one. Returns the
    /// block's root.
    fn add_unsigned_gloas_block(
        store: &mut Store,
        genesis_state: &BeaconState,
        slot: u64,
        parent_root: H256,
        graffiti: u8,
    ) -> H256 {
        let body = gloas::BeaconBlockBody {
            graffiti: H256::repeat_byte(graffiti),
            ..gloas::BeaconBlockBody::empty()
        };
        let (state_root, state) =
            moved_post_state(genesis_state, slot, parent_root, body.hash_tree_root());
        let block = SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root,
                body,
            },
            signature: Default::default(),
        });
        let root = block.message_hash_tree_root();
        store
            .insert_signed_block(root, block)
            .expect("insert block");
        store.insert_state(root, state).expect("insert state");
        root
    }

    /// A held resume runs fork choice before it writes anything, and under
    /// the gloas rules fork choice derives each block's payload link from
    /// the block and, for a gloas block, its parent, both read cold after a
    /// restart. A block row it reads that does not decode fails the start,
    /// rather than panicking, with nothing written. On a network that is
    /// gloas from genesis, `f`, finalized and justified at epoch 1 at its
    /// first slot, has a parent `p` the slot before and a child `c` the slot
    /// after, and is the recorded head. `p`'s row is cut to two bytes: below
    /// the finalized block, nothing the start reads before fork choice reads
    /// it, and fork choice reads it to derive `f`'s link, failing with no
    /// head. Or `c`'s row is: the open reads it first, restoring the window
    /// fork choice reads, and fails naming it. The config file renames the
    /// network and the finalized checkpoint is pinned, so an accepted resume
    /// would write the tracking row and the config. The start fails, opens
    /// no write batch, and every row of every table is as it was.
    #[tokio::test]
    async fn a_held_resume_whose_gloas_block_row_does_not_decode_writes_nothing() {
        use ethlambda_storage::{Error, Table};

        let spe = ethlambda_types::beacon::preset::slots_per_epoch();
        let (_dir, source, genesis_state) = gloas_genesis_network("ethlambda-devnet");
        let (_renamed_dir, renamed, _) = gloas_genesis_network("renamed");
        let config = source.config().clone();
        for cut in ["parent p", "child c"] {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let mut store = fork_choice::get_forkchoice_store(
                backend.clone(),
                genesis_state.clone(),
                genesis_anchor_block(&genesis_state),
                &config,
            )
            .expect("a gloas genesis anchor");
            let genesis_root = store.beacon_finalized_checkpoint().root;
            let mut add = |slot: u64, parent_root: H256, graffiti: u8| {
                add_unsigned_gloas_block(&mut store, &genesis_state, slot, parent_root, graffiti)
            };
            let p = add(spe - 1, genesis_root, 0x9);
            let f = add(spe, p, 0xf);
            let c = add(spe + 1, f, 0xc);
            let finalized = Store::beacon_checkpoint_as_stored(
                weak_subjectivity_checkpoint(1, f).expect("a checkpoint"),
            );
            store
                .update_checkpoints(ForkCheckpoints::new(f, Some(finalized), Some(finalized)))
                .expect("record f as the head, finalized");
            let clock = genesis_state.genesis_time() + (spe + 1) * config.seconds_per_slot;
            store.set_time_ms(clock * 1000).expect("set the clock");
            drop(store);
            forget_tracking_row(&backend);

            let root = match cut {
                "parent p" => p,
                _ => c,
            };
            let mut batch = backend.begin_write().unwrap();
            batch
                .put_batch(
                    Table::BlockHeaders,
                    vec![(root.0.to_vec(), vec![0xab, 0xcd])],
                )
                .unwrap();
            batch.commit().unwrap();
            let before = every_row(&backend);
            let counted = CountedWrites::wrap(&backend);

            let trusted = weak_subjectivity_checkpoint(1, f);
            let Err(err) =
                fetch_initial_beacon_state(&[], counted.clone(), &renamed, trusted).await
            else {
                panic!("{cut}: the start is refused");
            };
            let expected = match cut {
                "parent p" => matches!(
                    &err,
                    checkpoint_sync::CheckpointSyncError::WeakSubjectivityCheckpointUnconfirmed {
                        checkpoint_epoch: 1,
                        reason,
                    } if reason.contains("fork choice finds no head")
                        && reason.contains("store.blocks[root] reads back")
                ),
                _ => matches!(
                    &err,
                    checkpoint_sync::CheckpointSyncError::DbState(Error::CorruptBlock(corrupt))
                        if *corrupt == c
                ),
            };
            assert!(expected, "{cut}: {err}");
            assert_eq!(counted.batches(), 0, "{cut}: no write batch is opened");
            assert!(
                every_row(&backend) == before,
                "{cut}: the failed start writes nothing"
            );
            assert_eq!(tracking_row(&backend), None, "{cut}");
        }
    }

    /// A loaded network can schedule gloas at epoch 0, which makes its own
    /// genesis state a gloas one. That is a legitimate anchor now that gloas
    /// is followed: the store is built, at the genesis slot.
    #[tokio::test]
    async fn a_gloas_genesis_becomes_an_anchor() {
        let (_dir, source, _) = gloas_genesis_network("ethlambda-devnet");
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());

        let store = fetch_initial_beacon_state(&[], backend, &source, None)
            .await
            .expect("a gloas genesis anchors");
        let (head_slot, _) = store
            .beacon_head()
            .expect("an anchored directory has a head");
        assert_eq!(head_slot, 0, "a genesis anchor is at slot 0");
    }

    /// A loaded network named `name` that schedules every fork from altair
    /// on, gloas included, at epoch 0, with its genesis state: mainnet's,
    /// upgraded to gloas.
    fn gloas_genesis_network(
        name: &str,
    ) -> (tempfile::TempDir, network::NetworkSource, BeaconState) {
        use ethlambda_state_transition::beacon::config::Config;
        use ethlambda_state_transition::beacon::upgrade::upgrade_state;

        // Every fork from altair on scheduled at epoch 0, in the file and in
        // the config the genesis state is upgraded with.
        let scheduled = [
            ForkName::Altair,
            ForkName::Bellatrix,
            ForkName::Capella,
            ForkName::Deneb,
            ForkName::Electra,
            ForkName::Fulu,
            ForkName::Gloas,
        ];
        let fixture = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/networks/devnet/config.yaml"),
        )
        .unwrap();
        let config_text: String = fixture
            .lines()
            .map(|line| {
                match scheduled.iter().find(|fork| {
                    let key = format!("{}_FORK_EPOCH:", fork.as_str().to_uppercase());
                    line.starts_with(&key)
                }) {
                    Some(fork) => format!("{}_FORK_EPOCH: 0", fork.as_str().to_uppercase()),
                    None => line.to_string(),
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            .replace(
                "CONFIG_NAME: 'ethlambda-devnet'",
                &format!("CONFIG_NAME: '{name}'"),
            );

        let mut config = Config::mainnet();
        let mut state = beacon::mainnet_genesis_state().unwrap();
        for fork in scheduled {
            config = config.with_fork_epoch(fork, 0);
            state = upgrade_state(&state, fork, &config).unwrap();
        }
        assert_eq!(state.fork_name(), ForkName::Gloas);
        // A real gloas genesis commits to gloas's empty body; the upgrade
        // chain above leaves phase0's in the header.
        state.latest_block_header_mut().body_root =
            gloas::BeaconBlockBody::empty().hash_tree_root();

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.yaml"), config_text).unwrap();
        std::fs::write(dir.path().join("genesis.ssz"), state.to_ssz()).unwrap();
        let loaded = network::dir::NetworkDir::load(dir.path()).unwrap();
        (dir, network::NetworkSource::Loaded(Box::new(loaded)), state)
    }

    /// A changed fork epoch leaves genesis time and the validators root
    /// untouched, so `verify_state_genesis` cannot see it, while putting this
    /// node on a different chain from its peers from that epoch on. Resuming
    /// must compare the persisted config too, and name the field that moved,
    /// when the move lands on an epoch the directory has already processed.
    #[tokio::test]
    async fn a_resume_with_an_edited_config_names_the_field_that_changed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/networks/devnet/config.yaml"),
            dir.path().join("config.yaml"),
        )
        .unwrap();
        let state = beacon::mainnet_genesis_state().unwrap();
        std::fs::write(dir.path().join("genesis.ssz"), state.to_ssz()).unwrap();

        let loaded = network::dir::NetworkDir::load(dir.path()).unwrap();
        let source = network::NetworkSource::Loaded(Box::new(loaded));
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());

        // Anchor once, so the directory is resumable.
        fetch_initial_beacon_state(&[], backend.clone(), &source, None)
            .await
            .expect("first run anchors");

        // Now resume with altair moved onto genesis, which this directory has
        // processed as phase0. Genesis time and validators root are
        // untouched, so the existing check cannot see this.
        let mut edited = network::dir::NetworkDir::load(dir.path()).unwrap();
        edited.config.altair_fork_epoch = 0;
        let tampered = network::NetworkSource::Loaded(Box::new(edited));

        // `Store` is not `Debug`, so unwrap the error by pattern rather than
        // with `unwrap_err`.
        let Err(err) = fetch_initial_beacon_state(&[], backend, &tampered, None).await else {
            panic!("an edited config must not be silently resumed");
        };
        let message = format!("{err}");
        assert!(
            message.contains("altair_fork_epoch"),
            "the error should name the field that changed: {message}"
        );
    }

    /// How a network schedules a fork: every existing node initialized its
    /// directory with the fork unset, and the config file now sets it ahead
    /// of the chain. That resumes, and the node goes on to run on the new
    /// schedule, which means the persisted config has to change with it.
    #[tokio::test]
    async fn a_resume_follows_a_fork_scheduled_ahead_of_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/networks/devnet/config.yaml"),
            dir.path().join("config.yaml"),
        )
        .unwrap();
        let state = beacon::mainnet_genesis_state().unwrap();
        std::fs::write(dir.path().join("genesis.ssz"), state.to_ssz()).unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());

        // First run: fulu not scheduled yet.
        let mut unscheduled = network::dir::NetworkDir::load(dir.path()).unwrap();
        let fulu_fork_epoch = unscheduled.config.fulu_fork_epoch;
        unscheduled.config.fulu_fork_epoch = FAR_FUTURE_EPOCH;
        let source = network::NetworkSource::Loaded(Box::new(unscheduled));
        fetch_initial_beacon_state(&[], backend.clone(), &source, None)
            .await
            .expect("first run anchors");

        // Second run: the file schedules it, far past the genesis anchor.
        let scheduled = network::dir::NetworkDir::load(dir.path()).unwrap();
        let source = network::NetworkSource::Loaded(Box::new(scheduled));
        let Ok(store) = fetch_initial_beacon_state(&[], backend.clone(), &source, None).await
        else {
            panic!("a fork scheduled ahead of the directory must resume");
        };
        assert_eq!(store.config().fulu_fork_epoch, fulu_fork_epoch);

        let reopened = Store::from_db_state(backend)
            .expect("reopen")
            .expect("populated directory");
        assert_eq!(
            reopened.config().fulu_fork_epoch,
            fulu_fork_epoch,
            "the new schedule must be persisted, not only served"
        );
    }

    /// `GAS_LIMIT_SCHEDULE` is stored in a `Metadata` row of its own:
    /// - a fresh directory writes it, so a reopened one carries the schedule
    ///   with no config file involved;
    /// - a directory that predates the row (written by an older build;
    ///   simulated here by deleting the row) still resumes, with the key added
    ///   from the config file and written, and the `config` row unchanged;
    /// - a changed schedule in the file is followed and stored.
    #[tokio::test]
    async fn the_gas_limit_schedule_is_stored_and_added_to_a_directory_that_predates_it() {
        use ethlambda_storage::Table;
        use ethlambda_types::beacon::config::GasLimitScheduleEntry;

        // The schedule's row, as `ethlambda_storage`'s `CONFIG_ROWS` names it.
        const SCHEDULE_ROW: &[u8] = b"config_gas_limit_schedule";
        let row = |backend: &Arc<dyn StorageBackend>, key: &[u8]| {
            backend
                .begin_read()
                .unwrap()
                .get(Table::Metadata, key)
                .unwrap()
        };

        let dir = tempfile::tempdir().unwrap();
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/networks/devnet/config.yaml"),
            dir.path().join("config.yaml"),
        )
        .unwrap();
        let state = beacon::mainnet_genesis_state().unwrap();
        std::fs::write(dir.path().join("genesis.ssz"), state.to_ssz()).unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());

        // The devnet's file carries an empty schedule; give the loaded config
        // one, as a file that schedules a gas limit would.
        let first = GasLimitScheduleEntry {
            epoch: 100,
            gas_limit: 200_000_000,
        };
        let load = |entries: Vec<GasLimitScheduleEntry>| {
            let mut loaded = network::dir::NetworkDir::load(dir.path()).unwrap();
            loaded.config.gas_limit_schedule = entries.into();
            network::NetworkSource::Loaded(Box::new(loaded))
        };

        let Ok(fresh) =
            fetch_initial_beacon_state(&[], backend.clone(), &load(vec![first]), None).await
        else {
            panic!("first run anchors");
        };
        assert_eq!(fresh.config().gas_limit_schedule.entries(), [first]);
        drop(fresh);

        let stored = Store::from_db_state(backend.clone())
            .expect("reopen")
            .expect("populated directory");
        assert_eq!(
            stored.config().gas_limit_schedule.entries(),
            [first],
            "the schedule is read back from its row"
        );
        drop(stored);

        // A directory written before the row existed.
        assert!(
            row(&backend, SCHEDULE_ROW).is_some(),
            "the fresh run wrote it"
        );
        let config_row = row(&backend, b"config").expect("config row");
        let mut batch = backend.begin_write().unwrap();
        batch
            .delete_batch(Table::Metadata, vec![SCHEDULE_ROW.to_vec()])
            .unwrap();
        batch.commit().unwrap();
        let predating = Store::from_db_state(backend.clone())
            .expect("a directory without the row loads")
            .expect("populated directory");
        assert!(predating.config().gas_limit_schedule.is_empty());
        drop(predating);

        let Ok(resumed) =
            fetch_initial_beacon_state(&[], backend.clone(), &load(vec![first]), None).await
        else {
            panic!("a directory that predates the key resumes");
        };
        assert_eq!(resumed.config().gas_limit_schedule.entries(), [first]);
        drop(resumed);
        assert!(
            row(&backend, SCHEDULE_ROW).is_some(),
            "the resume writes the key it added"
        );
        assert_eq!(
            row(&backend, b"config").expect("config row"),
            config_row,
            "the config row is left as it was"
        );

        // The file schedules another entry.
        let second = GasLimitScheduleEntry {
            epoch: 200,
            gas_limit: 300_000_000,
        };
        let Ok(followed) =
            fetch_initial_beacon_state(&[], backend.clone(), &load(vec![first, second]), None)
                .await
        else {
            panic!("a changed schedule resumes");
        };
        assert_eq!(
            followed.config().gas_limit_schedule.entries(),
            [first, second]
        );
        drop(followed);
        let reopened = Store::from_db_state(backend)
            .expect("reopen")
            .expect("populated directory");
        assert_eq!(
            reopened.config().gas_limit_schedule.entries(),
            [first, second],
            "the changed schedule is stored"
        );
    }

    /// `churn_limit_quotient` is one of the state-transition fields the
    /// original field list omitted entirely: a directory with a different
    /// churn quotient from its config file accepted a different set of
    /// exits/activations as valid on each side, silently. Representative of
    /// the whole group `first_config_difference` was missing.
    #[test]
    fn a_changed_churn_limit_quotient_is_now_caught() {
        let persisted = Config::mainnet();
        let mut supplied = Config::mainnet();
        supplied.churn_limit_quotient += 1;

        let difference = first_config_difference(&persisted, &supplied, 0)
            .expect("a changed churn_limit_quotient must be caught");
        assert!(
            difference.contains("churn_limit_quotient"),
            "the error should name the field that changed: {difference}"
        );
    }

    /// A changed `PRESET_BASE` is refused, and the error shows both names as
    /// text. A changed `CONFIG_NAME` is a label with no consensus effect, so it
    /// resumes (the caller only warns), unless a chain value changed with it.
    #[test]
    fn a_changed_preset_name_is_caught_but_a_changed_config_name_is_not() {
        let persisted = Config::mainnet();

        let mut other_preset = Config::mainnet();
        other_preset.preset_base = "minimal".try_into().unwrap();
        let difference = first_config_difference(&persisted, &other_preset, 0)
            .expect("a changed PRESET_BASE must be caught");
        assert_eq!(
            difference,
            r#"preset_base: directory has "mainnet", config file says "minimal""#
        );

        // Processed through altair's epoch, so moving it is a chain change.
        let processed_through = persisted.altair_fork_epoch;
        let mut renamed = Config::mainnet();
        renamed.config_name = "devnet-2".try_into().unwrap();
        assert_eq!(
            first_config_difference(&persisted, &renamed, processed_through),
            None
        );

        renamed.altair_fork_epoch += 1;
        let difference = first_config_difference(&persisted, &renamed, processed_through)
            .expect("a rename must not hide a changed chain value");
        assert!(
            difference.starts_with("altair_fork_epoch:"),
            "got {difference}"
        );
    }

    /// A fork's schedule may change while neither the stored nor the supplied
    /// epoch has been processed, which covers both scheduling an unset fork
    /// and moving one that is still ahead.
    #[test]
    fn a_fork_schedule_may_change_only_ahead_of_what_was_processed() {
        let mut persisted = Config::mainnet();
        persisted.fulu_fork_epoch = FAR_FUTURE_EPOCH;
        let mut supplied = Config::mainnet();
        supplied.fulu_fork_epoch = 500_000;
        supplied.fulu_fork_version = [0xaa, 0, 0, 0];

        // Unset, then scheduled ahead of the chain, version included.
        assert_eq!(
            first_config_difference(&persisted, &supplied, 499_999),
            None
        );
        // Once that epoch has been processed, the stored schedule is what it
        // was processed under.
        let difference = first_config_difference(&persisted, &supplied, 500_000)
            .expect("a fork scheduled onto a processed epoch must be caught");
        assert!(
            difference.starts_with("fulu_fork_epoch:"),
            "got {difference}"
        );

        // Moved while still ahead under both schedules.
        persisted.fulu_fork_epoch = 600_000;
        assert_eq!(
            first_config_difference(&persisted, &supplied, 499_999),
            None
        );
        // Moved later, off an epoch already processed as fulu.
        assert!(first_config_difference(&supplied, &persisted, 550_000).is_some());

        // A version change alone follows the same rule.
        let mut reversioned = Config::mainnet();
        reversioned.fulu_fork_version = [0xaa, 0, 0, 0];
        let ahead_of_fulu = Config::mainnet().fulu_fork_epoch - 1;
        assert_eq!(
            first_config_difference(&Config::mainnet(), &reversioned, ahead_of_fulu),
            None
        );
        let difference =
            first_config_difference(&Config::mainnet(), &reversioned, ahead_of_fulu + 1)
                .expect("a processed fork's version must be caught");
        assert!(
            difference.starts_with("fulu_fork_version:"),
            "got {difference}"
        );

        // Phase0 is always processed, so its version can never change.
        let mut regenesis = Config::mainnet();
        regenesis.genesis_fork_version = [0xaa, 0, 0, 0];
        let difference = first_config_difference(&Config::mainnet(), &regenesis, 0)
            .expect("genesis_fork_version must be caught");
        assert!(
            difference.starts_with("genesis_fork_version:"),
            "got {difference}"
        );
    }

    /// `BLOB_SCHEDULE` gets the same treatment as the fork schedule: an
    /// entry may be added ahead of the chain, not onto a processed epoch.
    #[test]
    fn a_blob_schedule_entry_may_be_added_only_ahead_of_what_was_processed() {
        let persisted = Config::mainnet();
        let mut entries: Vec<_> = persisted.blob_schedule.iter().copied().collect();
        entries.push(BlobScheduleEntry {
            epoch: 500_000,
            max_blobs_per_block: 48,
        });
        let mut supplied = Config::mainnet();
        supplied.blob_schedule = entries.try_into().unwrap();

        assert_eq!(
            first_config_difference(&persisted, &supplied, 499_999),
            None
        );
        let difference = first_config_difference(&persisted, &supplied, 500_000)
            .expect("an entry on a processed epoch must be caught");
        assert!(difference.starts_with("blob_schedule"), "got {difference}");
    }

    /// Every built-in network is a live chain, and this follower imports
    /// nothing at startup, so anchoring at genesis would park it at slot 0
    /// while claiming to follow it. That refusal is
    /// deliberate and must survive; no built-in network carries a genesis
    /// state to anchor at in the first place.
    #[tokio::test]
    async fn the_built_in_network_still_requires_a_checkpoint_url() {
        for built_in in network::BuiltInNetwork::ALL {
            let spec = network::NetworkSpec::BuiltIn(built_in);
            let source = network::NetworkSource::resolve(&spec).unwrap();
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            // `Store` is not `Debug`, so unwrap the error by pattern rather
            // than with `unwrap_err`.
            let Err(err) = fetch_initial_beacon_state(&[], backend, &source, None).await else {
                panic!("{} must not anchor at its own genesis", built_in.name());
            };
            assert!(
                format!("{err}").contains("checkpoint"),
                "{}: the error should point at --checkpoint-sync-url: {err}",
                built_in.name()
            );
        }
    }

    /// Pins the one invariant `get_forkchoice_store` actually checks: the
    /// anchor block's message must hash to the same root as the anchor
    /// state's own `latest_block_header`, once that header's placeholder
    /// zero `state_root` is filled in the same way `get_forkchoice_store`
    /// fills it.
    #[test]
    fn a_genesis_anchor_block_hashes_to_the_states_own_header() {
        let state = beacon::mainnet_genesis_state().unwrap();
        let block = genesis_anchor_block(&state);

        let mut header = state.latest_block_header().clone();
        header.state_root = state.hash_tree_root();

        assert_eq!(block.message_hash_tree_root(), header.hash_tree_root());
    }

    /// The same invariant, pinned at every fork: `BeaconBlockBody::empty()`
    /// (or, pre-bellatrix, `Default`) is only exercised above through
    /// mainnet's own genesis, which is phase0, so the four hand-written
    /// `empty()` impls (bellatrix, capella, deneb, electra; fulu reuses
    /// electra's block) had no coverage at all.
    ///
    /// Mainnet's genesis is the only real genesis state this binary carries,
    /// and it is phase0, so a later fork's state is manufactured by chaining
    /// the real `upgrade_state` functions. Those clone `latest_block_header`
    /// verbatim (an upgrade is not a block import), so the header inherited
    /// from genesis still names phase0's empty-body root; it is re-stamped
    /// to each new fork's own empty body below, exactly as a genesis
    /// generator targeting that fork directly would have to.
    ///
    /// Chains all the way through gloas: `upgrade_state` handles every fork
    /// from altair to gloas, so this loop exercises `genesis_anchor_block`'s
    /// gloas arm the same way it does every earlier fork's.
    #[test]
    fn a_genesis_anchor_block_hashes_to_the_states_own_header_at_every_fork() {
        let config = Config::mainnet();
        let mut state = beacon::mainnet_genesis_state().unwrap();

        for fork in ForkName::ALL {
            if fork != ForkName::Phase0 {
                state = ethlambda_state_transition::beacon::upgrade::upgrade_state(
                    &state, fork, &config,
                )
                .unwrap_or_else(|err| panic!("upgrade to {fork:?} failed: {err}"));
            }

            let empty_body_root = match fork {
                ForkName::Phase0 => phase0::BeaconBlockBody::default().hash_tree_root(),
                ForkName::Altair => altair::BeaconBlockBody::default().hash_tree_root(),
                ForkName::Bellatrix => bellatrix::BeaconBlockBody::empty().hash_tree_root(),
                ForkName::Capella => capella::BeaconBlockBody::empty().hash_tree_root(),
                ForkName::Deneb => deneb::BeaconBlockBody::empty().hash_tree_root(),
                ForkName::Electra | ForkName::Fulu => {
                    electra::BeaconBlockBody::empty().hash_tree_root()
                }
                ForkName::Gloas => gloas::BeaconBlockBody::empty().hash_tree_root(),
                ForkName::Lean => unreachable!("ForkName::ALL excludes Lean"),
            };
            state.latest_block_header_mut().body_root = empty_body_root;

            let block = genesis_anchor_block(&state);
            let mut header = state.latest_block_header().clone();
            header.state_root = state.hash_tree_root();

            assert_eq!(
                block.message_hash_tree_root(),
                header.hash_tree_root(),
                "invariant broke at fork {fork:?}"
            );
        }
    }

    #[test]
    fn a_supplied_node_key_is_read_verbatim_and_nothing_is_stored() {
        // A `PeerId` is a pure function of the key bytes (see
        // `ethlambda_p2p::derive_peer_ids`), so two calls returning the same
        // bytes for the same file is exactly what "the same PeerId across two
        // runs" comes down to, without pulling libp2p's key derivation into
        // this crate's tests.
        let keys = tempfile::tempdir().expect("temp dir");
        let data_dir = tempfile::tempdir().expect("temp dir");
        let path = keys.path().join("supplied.key");
        std::fs::write(&path, "01".repeat(32)).expect("temp key file writes");

        let first = resolve_node_key(Some(&path), data_dir.path()).expect("reads the key");
        let second = resolve_node_key(Some(&path), data_dir.path()).expect("reads the key");

        assert_eq!(first, vec![0x01; 32]);
        assert_eq!(first, second);
        let entries = std::fs::read_dir(data_dir.path()).expect("data dir reads");
        assert_eq!(
            entries.count(),
            0,
            "a supplied key must not be copied anywhere"
        );
    }

    #[test]
    fn a_missing_node_key_is_generated_once_and_reloaded_from_the_data_dir() {
        let data_dir = tempfile::tempdir().expect("temp dir");

        let generated = resolve_node_key(None, data_dir.path()).expect("generates a key");
        // "Accepted": the bytes are a valid secp256k1 secret key, the same
        // check `build_swarm` performs before deriving the swarm identity.
        secp256k1::SecretKey::from_slice(&generated)
            .expect("generated key is a valid secp256k1 secret key");

        let reloaded = resolve_node_key(None, data_dir.path()).expect("reloads the key");
        assert_eq!(generated, reloaded, "a restart must keep the identity");

        // The stored file is in `--node-key`'s own format, so an operator can
        // hand it to another run as that flag.
        let stored = data_dir.path().join(STORED_NODE_KEY_FILE);
        let other_data_dir = tempfile::tempdir().expect("temp dir");
        let as_flag = resolve_node_key(Some(&stored), other_data_dir.path())
            .expect("the stored file reads as --node-key");
        assert_eq!(generated, as_flag);
        assert!(
            !data_dir.path().join("node.key.tmp").exists(),
            "the temporary sibling is renamed into place"
        );

        let elsewhere = resolve_node_key(None, other_data_dir.path()).expect("generates a key");
        assert_ne!(
            generated, elsewhere,
            "two data directories must not share a key"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_generated_node_key_is_stored_at_mode_0600() {
        use std::os::unix::fs::PermissionsExt as _;

        let data_dir = tempfile::tempdir().expect("temp dir");
        resolve_node_key(None, data_dir.path()).expect("generates a key");

        let mode = std::fs::metadata(data_dir.path().join(STORED_NODE_KEY_FILE))
            .expect("the key is stored")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "got {mode:o}");
    }

    #[test]
    fn a_stored_node_key_that_fails_to_load_is_an_error_not_a_new_key() {
        let data_dir = tempfile::tempdir().expect("temp dir");
        let stored = data_dir.path().join(STORED_NODE_KEY_FILE);

        // Not hex, then hex of the wrong length: neither may be replaced,
        // since that would silently change the node's identity.
        for contents in ["not hex", "0102"] {
            std::fs::write(&stored, contents).expect("writes");
            let err = resolve_node_key(None, data_dir.path()).expect_err("must refuse the file");
            assert!(err.to_string().contains(STORED_NODE_KEY_FILE), "{err:#}");
            assert!(err.to_string().contains("deleting the file"), "{err:#}");
            assert_eq!(std::fs::read_to_string(&stored).unwrap(), contents);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_at_the_temporary_node_key_path_is_not_followed() {
        let data_dir = tempfile::tempdir().expect("temp dir");
        let elsewhere = tempfile::tempdir().expect("temp dir");
        let target = elsewhere.path().join("target");
        std::fs::write(&target, "untouched").expect("writes target");
        let temporary = data_dir.path().join(format!("{STORED_NODE_KEY_FILE}.tmp"));
        std::os::unix::fs::symlink(&target, &temporary).expect("symlinks");

        let err = resolve_node_key(None, data_dir.path()).expect_err("must refuse the symlink");
        let io = err
            .root_cause()
            .downcast_ref::<std::io::Error>()
            .expect("an I/O error");
        assert_eq!(io.raw_os_error(), Some(libc::ELOOP), "{err:#}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
        assert!(!data_dir.path().join(STORED_NODE_KEY_FILE).exists());
    }

    /// The key is stored in the RocksDB directory itself, after the DB is
    /// opened, so RocksDB must tolerate a file it did not write there when
    /// the directory is opened again.
    #[test]
    fn rocksdb_reopens_a_data_dir_holding_a_stored_node_key() {
        let data_dir = tempfile::tempdir().expect("temp dir");
        let backend = RocksDBBackend::open(data_dir.path()).expect("opens a fresh DB");
        let generated = resolve_node_key(None, data_dir.path()).expect("generates a key");
        drop(backend);

        let _backend = RocksDBBackend::open(data_dir.path()).expect("reopens with the key present");
        let reloaded = resolve_node_key(None, data_dir.path()).expect("reloads the key");
        assert_eq!(generated, reloaded);
    }

    /// Write `contents` to a scratch file and read it back as a bootnode list.
    fn read_bootnodes_from(label: &str, contents: &str) -> Vec<String> {
        let nanos = SystemTime::UNIX_EPOCH
            .elapsed()
            .expect("already past the unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("ethlambda-test-enrs-{label}-{nanos}.yaml"));
        std::fs::write(&path, contents).expect("temp bootnode file writes");
        let entries = read_bootnode_strings(&path).expect("bootnode file reads");
        let _ = std::fs::remove_file(&path);
        entries
    }

    /// The shapes `node` accepted before the two readers merged. A line parser
    /// alone would hand the quotes and brackets on to `parse_enrs`, which is
    /// why YAML is tried first.
    #[test]
    fn the_bootnode_reader_still_accepts_every_yaml_shape() {
        assert_eq!(
            read_bootnodes_from("block", "- enr:aaa\n- enr:bbb\n"),
            ["enr:aaa", "enr:bbb"]
        );
        assert_eq!(
            read_bootnodes_from("quoted", "- \"enr:aaa\"\n- 'enr:bbb'\n"),
            ["enr:aaa", "enr:bbb"]
        );
        assert_eq!(
            read_bootnodes_from("flow", "[\"enr:aaa\", \"enr:bbb\"]\n"),
            ["enr:aaa", "enr:bbb"]
        );
    }

    /// The shapes only `beacon`'s tolerant reader accepted. These are not YAML
    /// sequences, so they reach the line-oriented fallback.
    #[test]
    fn the_bootnode_reader_still_accepts_a_bare_or_commented_list() {
        assert_eq!(
            read_bootnodes_from("bare", "enr:aaa\nenr:bbb\n"),
            ["enr:aaa", "enr:bbb"]
        );
        assert_eq!(
            read_bootnodes_from("comments", "# peers\n- enr:aaa\n\n  # aside\nenr:bbb\n"),
            ["enr:aaa", "enr:bbb"]
        );
    }

    #[test]
    fn an_empty_bootnode_file_yields_no_entries() {
        assert!(read_bootnodes_from("empty", "").is_empty());
        assert!(read_bootnodes_from("blank", "\n\n  \n").is_empty());
    }

    #[test]
    fn an_unreadable_bootnode_file_is_an_error_but_an_absent_one_is_not() {
        // The flag is optional on `node`, so no flag is not an error, just no
        // bootnodes (warned about in `lean_bootnodes`). A path that was
        // supplied and cannot be read is still a hard failure: the operator
        // named a file, so a typo must not look like "no peers".
        assert!(
            lean_bootnodes(None)
                .expect("no flag is not an error")
                .is_empty()
        );
        let missing = std::env::temp_dir().join("ethlambda-test-enrs-does-not-exist.yaml");
        assert!(read_bootnode_strings(&missing).is_err());
        assert!(lean_bootnodes(Some(&missing)).is_err());
    }

    /// A real ENR (`ethlambda-p2p`'s `parse_enrs_extracts_ip_port_and_public_key`
    /// record: localhost, `quic` 9001), standing in for one typed on the
    /// command line.
    const LOCALHOST_ENR: &str = "enr:-IW4QGGifTt9ypyMtChDISUNX3z4z5iPdiEPOmBoILvnDuWIKbWVmKXxZERPnw0piQyaBNCENFEPoIi-vxsnsrBig9MBgmlkgnY0gmlwhH8AAAGEcXVpY4IjKYlzZWNwMjU2azGhAhMMnGF1rmIPQ9tWgqfkNmvsG-aIyc9EJU5JFo3Tegys";

    /// The address `run_node` binds discovery to.
    const IPV4_DISCOVERY: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);

    fn peer_ids(bootnodes: &[Bootnode]) -> Vec<PeerId> {
        bootnodes.iter().map(Bootnode::peer_id).collect()
    }

    /// A secp256k1 peer id from a fixed secret, so a test can write a
    /// multiaddr bootnode and recognize it in the result.
    fn seeded_peer_id(seed: u8) -> PeerId {
        let keys = HashMap::from([(String::new(), [seed; 32])]);
        ethlambda_p2p::derive_peer_ids(keys)
            .into_keys()
            .next()
            .expect("a valid secp256k1 secret")
    }

    /// Why `beacon_bootnodes` refuses `cli_entries`, panicking if it accepts
    /// them.
    fn beacon_bootnodes_refusal(cli_entries: &[&str]) -> String {
        let entries: Vec<String> = cli_entries.iter().map(|entry| entry.to_string()).collect();
        let err = beacon_bootnodes(&entries, Vec::new(), IPV4_DISCOVERY)
            .expect_err("the entries must be refused");
        format!("{err:#}")
    }

    /// Additive, as Lighthouse's `--boot-nodes` is: the command line's entries
    /// come first, in the order given, and the network's whole list follows.
    #[test]
    fn beacon_bootnodes_puts_the_command_line_first_and_keeps_the_network_list() {
        let tcp_peer = seeded_peer_id(1);
        let udp_peer = seeded_peer_id(2);
        let cli_entries = [
            format!("/ip4/203.0.113.7/tcp/9000/p2p/{tcp_peer}"),
            LOCALHOST_ENR.to_string(),
            format!("/ip4/203.0.113.8/udp/9000/p2p/{udp_peer}"),
        ];
        let network_entries = network::NetworkSource::built_in_mainnet()
            .unwrap()
            .bootnodes();
        let network_peers = peer_ids(&parse_enrs(network_entries.clone()));
        assert!(!network_peers.is_empty());

        let bootnodes = beacon_bootnodes(&cli_entries, network_entries, IPV4_DISCOVERY)
            .expect("every entry is valid");

        let enr_peer = parse_bootnode(LOCALHOST_ENR, IPV4_DISCOVERY)
            .unwrap()
            .peer_id();
        let mut expected = vec![tcp_peer, enr_peer, udp_peer];
        expected.extend(network_peers);
        assert_eq!(peer_ids(&bootnodes), expected);
    }

    /// `--bootnodes ""` and a trailing comma reach `beacon_bootnodes` as empty
    /// entries, and a list split on commas may leave spaces around each one.
    #[test]
    fn beacon_bootnodes_skips_empty_and_blank_entries() {
        let peer = seeded_peer_id(3);
        let cli_entries = [
            String::new(),
            "   ".to_string(),
            format!(" /ip4/203.0.113.7/tcp/9000/p2p/{peer} "),
            String::new(),
        ];

        let bootnodes = beacon_bootnodes(&cli_entries, Vec::new(), IPV4_DISCOVERY)
            .expect("blank entries are skipped");

        assert_eq!(peer_ids(&bootnodes), [peer]);
    }

    /// A typed entry that does not parse fails startup, naming the entry and
    /// the parser's reason, even when the entries around it are fine.
    #[test]
    fn a_malformed_beacon_bootnode_is_a_startup_error_naming_it() {
        let peer = seeded_peer_id(4);
        let valid = format!("/ip4/203.0.113.7/tcp/9000/p2p/{peer}");
        for (entry, reason) in [
            ("1.2.3.4:9000", "neither a multiaddr"),
            ("/ip4/1.2.3.4/tcp/9000", "missing /p2p"),
            ("enr:not-a-record", "invalid ENR"),
        ] {
            let refusal = beacon_bootnodes_refusal(&[&valid, entry]);
            assert!(refusal.contains(&format!("\"{entry}\"")), "{refusal}");
            assert!(refusal.contains(reason), "{refusal}");
            assert!(!refusal.contains("not a file"), "{refusal}");
        }
    }

    /// `allow_hyphen_values` lets a value-less `--bootnodes` (an unset variable
    /// in a launch script) take the next flag as its value. The error must name
    /// the missing value, not report the flag as a malformed ENR.
    #[test]
    fn a_bootnode_flag_with_no_value_is_refused_as_such() {
        let refusal = beacon_bootnodes_refusal(&["--builder-follow-redirects"]);
        assert!(refusal.contains("was given no value"), "{refusal}");
        assert!(refusal.contains("--builder-follow-redirects"), "{refusal}");
    }

    /// `beacon --bootnodes` used to name a file, and launchers still pass one
    /// (kurtosis: `--bootnodes=/tmp/ethlambda-bootnodes.txt`). That fails as a
    /// multiaddr, but the error has to say why the flag changed rather than
    /// report a multiaddr syntax error.
    #[test]
    fn a_bootnode_file_on_beacon_is_refused_with_a_hint() {
        let file = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(file.path(), format!("- {LOCALHOST_ENR}\n")).expect("writes");
        let path = file.path().to_str().expect("utf-8 temp path");

        let refusal = beacon_bootnodes_refusal(&[path]);

        assert!(refusal.contains(path), "{refusal}");
        assert!(
            refusal.contains("now takes a comma-separated list of ENRs and multiaddrs, not a file"),
            "{refusal}"
        );
        assert!(refusal.contains("joined with commas"), "{refusal}");
        // The file above is a YAML list; joining its lines as they are would
        // keep the markers and fail again, as an ENR.
        assert!(refusal.contains("\"- \" markers"), "{refusal}");
    }

    /// A launcher whose bootnode file is missing (a typo, or a file it stopped
    /// writing) passes a path that is not a file at all. Its extension still
    /// earns the hint, rather than an ENR or multiaddr decoding error.
    #[test]
    fn a_missing_bootnode_file_on_beacon_gets_the_same_hint() {
        for path in ["/no/such/dir/bootnodes.yaml", "bootnodes.txt"] {
            let refusal = beacon_bootnodes_refusal(&[path]);
            assert!(refusal.contains(path), "{refusal}");
            assert!(refusal.contains("not a file"), "{refusal}");
        }
    }

    /// The network's own list keeps `parse_enrs`' rule: a bad entry there is
    /// skipped with a warning, since the operator did not type it.
    #[test]
    fn a_bad_network_bootnode_is_skipped_not_refused() {
        let good = network::NetworkSource::built_in_mainnet()
            .unwrap()
            .bootnodes()
            .remove(0);
        let good_peer = parse_bootnode(&good, IPV4_DISCOVERY).unwrap().peer_id();
        let network_entries = vec!["enr:not-a-record".to_string(), good];

        let bootnodes = beacon_bootnodes(&[], network_entries, IPV4_DISCOVERY)
            .expect("a bad network entry is not an error");

        assert_eq!(peer_ids(&bootnodes), [good_peer]);
    }

    /// The two chains read an absent flag in opposite directions, so an arm
    /// that starts answering like the other one is a silent peering change:
    /// mainnet with no seeds cannot bootstrap, and a lean node handed mainnet's
    /// ENRs dials peers that will reject it.
    #[test]
    fn an_absent_bootnode_flag_falls_back_per_chain() {
        let argv = [
            "ethlambda",
            "node",
            "--genesis",
            "config.yaml",
            "--validators",
            "validators.yaml",
            "--validator-config",
            "validator-config.yaml",
            "--hash-sig-keys-dir",
            "keys",
            "--node-id",
            "ethlambda_0",
        ];
        let Command::Node(node) = try_parse_from(argv).expect("`node` parses") else {
            panic!("`node` must resolve to the node sub-command");
        };
        let Network::Lean(lean) = Options::from(node).network else {
            panic!("`node` must carry the lean network");
        };
        assert!(
            lean_bootnodes(lean.bootnodes.as_deref())
                .unwrap()
                .is_empty()
        );

        let network_entries = network::NetworkSource::built_in_mainnet()
            .unwrap()
            .bootnodes();
        let fallback = beacon_bootnodes(&[], network_entries.clone(), IPV4_DISCOVERY).unwrap();
        assert!(!fallback.is_empty());
        assert_eq!(peer_ids(&fallback), peer_ids(&parse_enrs(network_entries)));
    }
}

#[cfg(test)]
mod anchor_envelope_root_tests {
    use super::*;
    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::gloas;
    use ethlambda_types::checkpoint::Checkpoint;

    fn anchored_at(block: SignedBeaconBlock) -> (Store, H256, u64) {
        let slot = block.slot();
        let root = block.message_hash_tree_root();
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            1_606_824_023,
            Config::mainnet(),
            root,
            Checkpoint { root, slot },
            slot,
        );
        store.insert_signed_block(root, block).expect("insert");
        (store, root, slot)
    }

    fn gloas_block(slot: u64) -> SignedBeaconBlock {
        SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: H256::ZERO,
                state_root: H256::ZERO,
                body: Default::default(),
            },
            signature: Default::default(),
        })
    }

    #[test]
    fn a_gloas_anchor_without_its_envelope_is_asked_about() {
        let (store, root, _) = anchored_at(gloas_block(64));
        assert_eq!(missing_anchor_envelope_root(&store), Some(root));
    }

    #[test]
    fn a_gloas_anchor_that_holds_its_envelope_is_not() {
        let (mut store, root, slot) = anchored_at(gloas_block(64));
        let mut envelope = test_envelope();
        envelope.message.beacon_block_root = root;
        store.insert_verified_payload(slot, &envelope);
        assert_eq!(missing_anchor_envelope_root(&store), None);
    }

    #[test]
    fn a_pre_gloas_anchor_has_no_envelope_to_ask_for() {
        let block = SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot: 64,
                proposer_index: 0,
                parent_root: H256::ZERO,
                state_root: H256::ZERO,
                body: phase0::BeaconBlockBody::default(),
            },
            signature: Default::default(),
        });
        let (store, _, _) = anchored_at(block);
        assert_eq!(missing_anchor_envelope_root(&store), None);
    }

    fn test_envelope() -> gloas::SignedExecutionPayloadEnvelope {
        let payload = gloas::ExecutionPayload {
            parent_hash: Default::default(),
            fee_recipient: Default::default(),
            state_root: Default::default(),
            receipts_root: Default::default(),
            logs_bloom: vec![0u8; ethlambda_types::beacon::preset::BYTES_PER_LOGS_BLOOM]
                .try_into()
                .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
            prev_randao: Default::default(),
            block_number: 7,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Default::default(),
            block_hash: Default::default(),
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: 0,
        };
        gloas::SignedExecutionPayloadEnvelope {
            message: gloas::ExecutionPayloadEnvelope {
                payload,
                execution_requests: Default::default(),
                builder_index: 3,
                beacon_block_root: H256::ZERO,
                parent_beacon_block_root: H256::ZERO,
            },
            signature: Default::default(),
        }
    }
}
