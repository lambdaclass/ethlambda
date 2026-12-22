//! Command-line interface for the ethlambda binary.

use ethlambda_p2p::discovery::DEFAULT_DISCOVERY_TARGET_PEERS;
use ethlambda_types::beacon::constants::SAFE_SLOTS_TO_IMPORT_OPTIMISTICALLY;
use ethlambda_types::beacon::primitives::ExecutionAddress;
use std::net::IpAddr;
use std::path::PathBuf;

/// The ClickHouse endpoint, wrapped so the options' derived `Debug` cannot
/// print its credentials: `reqwest::Url`'s own `Debug` includes the password
/// and the query.
#[derive(Clone)]
pub(crate) struct ClickHouseUrl(reqwest::Url);

impl ClickHouseUrl {
    pub(crate) fn into_inner(self) -> reqwest::Url {
        self.0
    }
}

impl std::fmt::Debug for ClickHouseUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClickHouseUrl")
            .field("scheme", &self.0.scheme())
            .field("host", &self.0.host_str())
            .field("port", &self.0.port_or_known_default())
            .finish()
    }
}

/// Parses `--telemetry.clickhouse-url`.
///
/// A plain `value_parser` function would leave clap to print
/// `invalid value '<raw>'` around its message, and the value may carry a
/// password. A `TypedValueParser` builds the whole `clap::Error` itself, so
/// the raw value never reaches the output.
#[derive(Clone)]
struct ClickHouseUrlParser;

impl clap::builder::TypedValueParser for ClickHouseUrlParser {
    type Value = ClickHouseUrl;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<ClickHouseUrl, clap::Error> {
        let reject = |why: &str| {
            let flag = arg.map_or_else(String::new, |arg| arg.to_string());
            cmd.clone().error(
                clap::error::ErrorKind::ValueValidation,
                format!(
                    "invalid {flag} (or ETHLAMBDA_TELEMETRY_CLICKHOUSE_URL): {why} \
                     (the value is not shown, it may hold a password)"
                ),
            )
        };
        let raw = value.to_str().ok_or_else(|| reject("not valid UTF-8"))?;
        let url = reqwest::Url::parse(raw).map_err(|_| reject("not a valid URL"))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(reject(
                "only http and https are supported (ClickHouse's HTTP interface, usually port 8123)",
            ));
        }
        Ok(ClickHouseUrl(url))
    }
}

/// Flags every sub-command takes, with the same meaning on each.
///
/// `--node-key` and `--checkpoint-sync-url` used to be declared once per
/// sub-command because each was required on one and optional on the other, and
/// a flattened struct has one requiredness. They are optional on both now,
/// which is what lets one declaration serve both: each sub-command decides what
/// an absent value means, and says so on the field below.
///
/// `--bootnodes` is not here: it names a file on `node` and is a list on
/// `beacon`, so each chain declares its own ([`LeanOptions::bootnodes`],
/// [`MainnetOptions::bootnodes`]).
///
/// The `--discovery.*` tuning flags are here too, in one [`DiscoveryConfig`],
/// and mean the same thing on both whenever discv5 runs: on
/// [`DEFAULT_DISCOVERY_PORT`] unless `--discovery.port` says otherwise. Whether
/// it runs is not a common flag: always on `beacon`, and on `node` only with
/// `--discovery.enable` ([`LeanOptions::discovery_enable`]). See
/// [`Options::validate_ports`].
///
/// `--node-id` is still not here: it exists only on `node`.
#[derive(Debug, clap::Args)]
pub(crate) struct CommonOptions {
    /// Port for the libp2p listeners: UDP for QUIC and TCP for the noise+yamux
    /// fallback, both on this same number.
    ///
    /// TCP and UDP are separate namespaces, so one number names both. It must
    /// still differ from every other port the node binds: `--discovery.port`
    /// (also UDP), and `--api-port`/`--metrics-port` (also TCP).
    ///
    /// Defaults one above the discv5 port, since both are UDP sockets and
    /// cannot share a port.
    #[arg(long, default_value = "9001")]
    pub(crate) gossipsub_port: u16,
    #[arg(long, default_value = "127.0.0.1")]
    pub(crate) http_address: IpAddr,
    #[arg(long, default_value = "5052")]
    pub(crate) api_port: u16,
    #[arg(long, default_value = "5054")]
    pub(crate) metrics_port: u16,
    /// Directory for RocksDB storage
    #[arg(long, default_value = "./data")]
    pub(crate) data_dir: PathBuf,
    /// Hex file holding the secp256k1 key that is this node's libp2p and
    /// discv5 identity.
    ///
    /// Optional on both sub-commands. When omitted, the key stored in
    /// `--data-dir` as `node.key` is used, and on the directory's first start
    /// one is generated and stored there (hex, mode `0600`), so the PeerId
    /// and ENR stay the same across restarts until the directory is wiped.
    #[arg(long)]
    pub(crate) node_key: Option<PathBuf>,
    /// Base URL(s) of the peer API servers to take a checkpoint from, e.g.
    /// `http://peer:5052`.
    ///
    /// Multiple URLs may be supplied for redundancy, either comma-separated
    /// (`--checkpoint-sync-url u1,u2`) or by repeating the flag
    /// (`--checkpoint-sync-url u1 --checkpoint-sync-url u2`). URLs are tried
    /// in order; the first one that succeeds is used and any failures fall
    /// over to the next. Startup only aborts if every URL fails.
    ///
    /// On `node` this reads each peer's `/lean/v0/states/finalized` and
    /// `/lean/v0/blocks/finalized`, and is a fallback rather than a
    /// precedence: state already in the data directory always wins, so these
    /// URLs are only used when there is no resumable state on disk (or it has
    /// fallen too far behind the current slot). With neither resumable state
    /// nor URLs, the node starts from genesis. For backward compatibility a
    /// URL ending in `/lean/v0/states/finalized` is accepted and the trailing
    /// path is stripped.
    ///
    /// On `beacon` this reads each peer's standard Beacon API,
    /// `/eth/v2/debug/beacon/states/finalized` and `/eth/v2/beacon/blocks/{slot}`,
    /// with the same resumable-directory precedence `node` uses, plus one more
    /// fallback below it. A network loaded with `--network` (a directory of
    /// published files) anchors at its own `genesis.ssz` when there is
    /// neither a resumable directory nor a URL, since a freshly started devnet
    /// has no checkpoint provider at slot 0 and this is the only way to join
    /// one. The built-in networks (`mainnet`, `sepolia`, `hoodi`,
    /// `plataberget`) still refuse that fallback: each is a live chain, and
    /// this follower imports nothing at startup, so anchoring there would park
    /// it at slot 0 while claiming to follow it. With neither a resumable
    /// directory, a URL, nor a loaded network's genesis, startup aborts.
    #[arg(long, value_delimiter = ',')]
    pub(crate) checkpoint_sync_url: Vec<String>,
    /// ClickHouse HTTP endpoint that per-block telemetry rows are written to
    /// (Silver's `block_events` table), e.g. `http://127.0.0.1:8123`.
    ///
    /// Off when unset. Credentials go in the URL (`http://user:pass@host:8123`)
    /// and are sent as basic auth; a `?database=` parameter passes through.
    /// A URL with a password is better passed through the environment
    /// variable, since any local user can read a process's command line.
    /// See `docs/telemetry.md`.
    #[arg(
        long = "telemetry.clickhouse-url",
        env = "ETHLAMBDA_TELEMETRY_CLICKHOUSE_URL",
        hide_env_values = true,
        value_parser = ClickHouseUrlParser
    )]
    pub(crate) telemetry_clickhouse_url: Option<ClickHouseUrl>,
    /// `meta_client_name` on every telemetry row.
    ///
    /// Defaults to `--node-id` on `node`, since devnets run several nodes per
    /// host, and to `ethlambda@<hostname>` on `beacon`, which keeps its rows
    /// apart from another client writing the same table from the same host.
    #[arg(long = "telemetry.client-name", requires = "telemetry_clickhouse_url")]
    pub(crate) telemetry_client_name: Option<String>,
    #[command(flatten)]
    pub(crate) discovery: DiscoveryConfig,
}

/// Which chain this process follows, and the flags only that chain takes.
///
/// Lean's payload lives in the variant rather than beside it: `--genesis` and
/// the validator flags mean nothing to a beacon follower, so holding them in
/// one flat struct would make them `Option` and leave `run_node` unwrapping
/// what the tag promised was there.
#[derive(Debug)]
pub(crate) enum Network {
    /// The lean consensus chain this repo implements: `ethlambda node`.
    Lean(Box<LeanOptions>),
    /// The Ethereum Beacon Chain: `ethlambda beacon`.
    ///
    /// Carries this chain's own flags and `execution`, the execution client
    /// its payloads are validated against. Everything else it needs is a
    /// common flag.
    Mainnet {
        mainnet: MainnetOptions,
        execution: Execution,
    },
}

/// Which execution client a beacon node validates payloads against.
#[derive(Debug)]
pub(crate) enum Execution {
    /// None: blocks import without any payload validation. Only a build
    /// without `include-ethrex` can run this way, since that build's
    /// fallback for an absent endpoint is the embedded client.
    #[cfg(not(feature = "include-ethrex"))]
    None,
    /// A separate process, reached over its authenticated Engine API port.
    External(ExecutionOptions),
    /// ethrex, started in this process from the `--ethrex.*` flags.
    #[cfg(feature = "include-ethrex")]
    Embedded(Box<ethlambda_ethrex::EthrexArgs>),
}

/// The execution client pairing, present only when both flags were supplied.
///
/// A struct rather than two `Option`s on the variant, so "endpoint without
/// secret" cannot be represented past this point: `From<BeaconOptions>` is
/// where the pair is checked, once.
#[derive(Debug)]
pub(crate) struct ExecutionOptions {
    pub(crate) endpoint: String,
    pub(crate) jwt_secret: PathBuf,
}

/// Everything [`crate::run_node`] needs, for either chain.
///
/// One entry point takes this, so the startup steps that are not
/// chain-specific happen once and in one order: metrics registration, the
/// version banner, the file-descriptor limit, the node key, the HTTP server
/// and the shutdown sequence.
#[derive(Debug)]
pub(crate) struct Options {
    pub(crate) common: CommonOptions,
    pub(crate) network: Network,
}

impl Network {
    /// Whether this chain runs discv5.
    ///
    /// Always on `beacon`, which never had the choice: published mainnet
    /// bootnode ENRs carry no `quic` entry, so a crawl is its only way to reach
    /// a peer. Opt-in on `node`, behind `--discovery.enable`: nothing else on
    /// a lean network speaks discv5 yet, so a crawl there finds only other
    /// ethlambda nodes, and every co-located devnet node would otherwise bind
    /// the same default UDP port.
    pub(crate) fn discovery_enabled(&self) -> bool {
        match self {
            Network::Lean(lean) => lean.discovery_enable,
            Network::Mainnet { .. } => true,
        }
    }
}

impl Options {
    /// Reject port assignments that cannot all bind, before anything binds.
    ///
    /// Called once at the top of `run_node`, for either chain, so a port that
    /// cannot work aborts before the metrics registry, the file-descriptor
    /// limit and the data directory are touched. Here rather than on
    /// [`CommonOptions`] because half the rules depend on whether discv5 runs,
    /// which is a chain's own answer.
    pub(crate) fn validate_ports(&self) -> eyre::Result<()> {
        self.common.validate_ports(self.network.discovery_enabled())
    }
}

impl From<NodeOptions> for Options {
    fn from(options: NodeOptions) -> Self {
        Options {
            common: options.common,
            network: Network::Lean(Box::new(options.lean)),
        }
    }
}

impl From<BeaconOptions> for Options {
    fn from(options: BeaconOptions) -> Self {
        let execution = match (options.execution_endpoint, options.execution_jwt_secret) {
            (Some(endpoint), Some(jwt_secret)) => Execution::External(ExecutionOptions {
                endpoint,
                jwt_secret,
            }),
            #[cfg(not(feature = "include-ethrex"))]
            (None, None) => Execution::None,
            #[cfg(feature = "include-ethrex")]
            (None, None) => Execution::Embedded(Box::new(options.ethrex)),
            // Unreachable: `requires` on each of the two flags is what rules a
            // half-configured Engine API out, so the parser answers a mismatch
            // with a usage error long before this conversion runs.
            // `cli::tests::execution_flags_come_as_a_pair` pins that.
            _ => unreachable!(
                "clap's `requires` rejects --execution-endpoint without \
                 --execution-jwt-secret, and the reverse"
            ),
        };

        Options {
            common: options.common,
            network: Network::Mainnet {
                mainnet: options.mainnet,
                execution,
            },
        }
    }
}

/// The `node` sub-command's argv: the common flags plus lean's own.
///
/// The `node` sub-command owns the top-level `Parser` attributes, so this is a
/// plain `Args`: see `crate::command`. It exists to be parsed and then
/// converted into [`Options`]; nothing reads it directly.
#[derive(Debug, clap::Args)]
pub(crate) struct NodeOptions {
    #[command(flatten)]
    pub(crate) common: CommonOptions,
    #[command(flatten)]
    pub(crate) lean: LeanOptions,
}

/// The `beacon` sub-command's argv: the common flags plus this chain's own.
///
/// Mirrors [`NodeOptions`], which is the point: a flag that means nothing to
/// the other chain lives in that chain's struct, so neither `run_node` arm has
/// to unwrap an `Option` the tag already promised was there. Beyond
/// [`MainnetOptions`], it carries the execution client pairing
/// (`--execution-endpoint` and `--execution-jwt-secret`, which are given
/// together or not at all), whose checked form is what `Network::Mainnet`
/// holds.
#[derive(Debug, clap::Args)]
pub(crate) struct BeaconOptions {
    #[command(flatten)]
    pub(crate) common: CommonOptions,
    #[command(flatten)]
    pub(crate) mainnet: MainnetOptions,

    /// Base URL of the execution client's Engine API endpoint, e.g.
    /// `http://127.0.0.1:8551`.
    ///
    /// Paired with `--execution-jwt-secret`: supplying one without the other is
    /// a usage error, since an Engine API endpoint always requires
    /// authentication. With neither, a build with `include-ethrex` starts its
    /// embedded ethrex, and any other build imports blocks without asking any
    /// execution client about their payloads, which is what it did before this
    /// flag existed.
    #[arg(long, requires = "execution_jwt_secret")]
    // The `--ethrex.*` flags configure the embedded client, which an endpoint
    // replaces, so giving both is a usage error rather than flags silently
    // ignored. `EthrexArgs` is the group clap derives from that struct, which
    // counts as present only for a flag given explicitly, not a default.
    #[cfg_attr(feature = "include-ethrex", arg(conflicts_with = "EthrexArgs"))]
    pub(crate) execution_endpoint: Option<String>,

    /// File holding the 32-byte hex JWT secret shared with the execution
    /// client.
    #[arg(long, requires = "execution_endpoint")]
    pub(crate) execution_jwt_secret: Option<PathBuf>,

    /// The embedded ethrex's flags, read only when no `--execution-endpoint`
    /// is given.
    #[cfg(feature = "include-ethrex")]
    #[command(flatten)]
    pub(crate) ethrex: ethlambda_ethrex::EthrexArgs,
}

/// Flags only the beacon chain takes.
#[derive(Debug, clap::Args)]
pub(crate) struct MainnetOptions {
    /// How many custody groups this node custodies, advertised as the ENR's
    /// `cgc` and `MetaData`'s `custody_group_count`, and used to size its own
    /// custody set.
    ///
    /// A floor rather than the whole answer: with validators attached, fulu's
    /// validator custody can require more. The node records the highest count
    /// its validators have required in the data directory and starts at the
    /// larger of that and this flag (see `beacon::startup_custody`).
    ///
    /// Raising it makes this node useful to more peers and costs it storage and
    /// bandwidth in proportion: a node at `NUMBER_OF_CUSTODY_GROUPS` is a
    /// supernode, custodying every column. Lowering it is not possible below
    /// `CUSTODY_REQUIREMENT`, which the specification makes the floor every
    /// node must meet.
    ///
    /// Note this is not the number of columns custodied. That is
    /// `sampling_size`, the larger of this and `SAMPLES_PER_SLOT`, so the
    /// default of `CUSTODY_REQUIREMENT` still custodies `SAMPLES_PER_SLOT`
    /// columns; the two only coincide once this is raised past that floor.
    ///
    /// Changing it changes which columns this node custodies, so sidecars
    /// already on disk belong to the old set. Nothing is corrupted by that,
    /// and nothing backfills the difference: a start that holds more groups
    /// than the data directory did reports the slot after the highest block it
    /// had stored as `Status`'s `earliest_available_slot`, and refuses column
    /// ranges that start below it.
    #[arg(
        long = "custody-group-count",
        default_value_t = ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT,
        value_parser = clap::value_parser!(u64).range(
            ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT
                ..=ethlambda_types::beacon::constants::NUMBER_OF_CUSTODY_GROUPS
        ),
    )]
    pub(crate) custody_group_count: u64,

    /// Run as a supernode: custody every custody group
    /// (`NUMBER_OF_CUSTODY_GROUPS`), so every column of every block.
    ///
    /// The same as `--custody-group-count 128`, which it cannot be combined
    /// with: the node subscribes to all 128 `data_column_sidecar` subnets,
    /// advertises `cgc=128` in its ENR and `MetaData`, and stores and serves
    /// every column. A node custodying every column, whichever way it got
    /// there (this flag, the count, or its validators raising it), also
    /// rebuilds a block's missing columns once it holds half of them and
    /// publishes the rebuilt ones, as fulu's "Reconstruction and
    /// cross-seeding" asks of it. It costs storage and bandwidth in
    /// proportion: every column of every block within the retention window.
    #[arg(long, conflicts_with = "custody_group_count")]
    pub(crate) supernode: bool,

    /// How far behind the wall clock a block must be before it may be imported
    /// optimistically on age alone.
    ///
    /// `optimistic-sync.md` requires this to be operator-configurable, for
    /// manual recovery from a poisoned fork choice store. It only ever gates a
    /// merge transition block, which a mainnet follower anchored past the merge
    /// never sees.
    #[arg(long, default_value_t = SAFE_SLOTS_TO_IMPORT_OPTIMISTICALLY)]
    pub(crate) safe_slots_to_import_optimistically: u64,

    /// Publish the `payload_attributes` event for every slot, not only for
    /// proposers a validator client registered through
    /// `prepare_beacon_proposer`.
    ///
    /// For an external block builder reading this node's event stream (the
    /// way ethereum-package's buildoor does), which builds for every
    /// proposer. Lighthouse's `--always-prepare-payload`. With
    /// `--execution-endpoint`, it also has the execution client start a
    /// payload build for every slot, a third of a slot ahead, whether or not
    /// anything is subscribed to `/eth/v1/events`. For a proposer no
    /// validator client registered, that build pays the fee recipient of the
    /// proposer's signed preferences on gloas, else `--fallback-fee-recipient`,
    /// else the zero address.
    #[arg(long)]
    pub(crate) always_prepare_payload: bool,

    /// Turn off EIP-8560 enforcement (temporarily disable attester
    /// slashings), which is on by default.
    ///
    /// With enforcement on, from `GLOAS_FORK_EPOCH` until `IZAR_FORK_EPOCH`
    /// this node refuses a block carrying an attester slashing (on import, as
    /// gossip's `REJECT`, and on `POST /eth/v2/beacon/blocks`), ignores
    /// attester slashings on their own (gossip and the Beacon API pool) and
    /// packs none into the blocks it produces. With this flag the node behaves as if it did not implement
    /// EIP-8560, including for blocks it refused while it was on. Not
    /// persisted: it holds for this run only.
    #[arg(long)]
    pub(crate) disable_eip_8560: bool,

    /// Execution address a locally built payload pays when no validator
    /// client has named a fee recipient for the proposer (through
    /// `prepare_beacon_proposer` or a builder registration), and, on gloas,
    /// the proposer's signed preferences name none either. 20 bytes of hex,
    /// with or without `0x`.
    ///
    /// Without it such a payload pays the zero address, and the priority
    /// fees are lost. Lighthouse's beacon-node `--suggested-fee-recipient`.
    /// It never makes the node prepare payload attributes for a proposer no
    /// validator client registered: that is still `--always-prepare-payload`.
    #[arg(long, value_name = "ADDRESS", value_parser = parse_execution_address)]
    pub(crate) fallback_fee_recipient: Option<ExecutionAddress>,

    /// Which network to follow: a built-in name (`mainnet`, `sepolia`,
    /// `hoodi` or `plataberget`), or a path to a directory of published
    /// network files.
    ///
    /// A value containing a slash is always read as a directory, so `mainnet`
    /// names the built-in network and `./mainnet` names a directory. The
    /// directory must hold `config.yaml` and `genesis.ssz`, and may hold
    /// `bootstrap_nodes.yaml` or `bootstrap_nodes.txt`; this is the layout
    /// `eth-clients` publishes and kurtosis mounts at `/network-configs`.
    #[arg(long, default_value = crate::network::DEFAULT_NETWORK)]
    pub(crate) network: String,

    /// Extra bootnodes: ENRs (with or without `enr:`) and
    /// `/ip4|ip6/<ip>/<transport>/p2p/<peer-id>` multiaddrs, comma-separated;
    /// the flag may be repeated.
    ///
    /// Added to the resolved network's own bootnode list, never replacing it,
    /// as Lighthouse's `--boot-nodes` is. Unlike Lighthouse, a multiaddr must
    /// end in `/p2p/<peer-id>` and DNS multiaddrs are refused. Unlike an entry
    /// in the network's list, a bad one here is a startup error, and a file
    /// path is no longer accepted. See `docs/cli.md#bootnodes-on-beacon`.
    //
    // `allow_hyphen_values` because an ENR written without its `enr:` prefix
    // can start with `-`, which clap would otherwise read as a flag. Each
    // occurrence takes one value, so a list never swallows the flag after it,
    // but a `--bootnodes` given no value (an unset variable in a launch
    // script) takes the next flag as its value; `beacon_bootnodes` refuses
    // such an entry by name.
    #[arg(
        long,
        value_name = "ENR/MULTIADDR LIST",
        value_delimiter = ',',
        allow_hyphen_values = true
    )]
    pub(crate) bootnodes: Vec<String>,

    /// Base URL of a builder API endpoint, normally MEV-Boost (for example
    /// `http://127.0.0.1:18550`) or a relay directly. Without it every block
    /// is built locally, and `register_validator` answers 500 so a validator
    /// client configured for a builder hears that it has none (the fee
    /// recipients it names are still recorded).
    #[arg(long, value_parser = parse_builder_url)]
    pub(crate) builder: Option<String>,

    /// Follow the builder's 307 and 308 redirects, up to ten per call and
    /// never from https to http. A 301, 302 or 303 is not followed even then:
    /// following one resends a POST as a GET without its body.
    ///
    /// Off by default, so registrations and signed blocks go only to the URL
    /// `--builder` names. A redirect not followed fails the call, with an
    /// error naming where it pointed.
    #[arg(long, requires = "builder")]
    pub(crate) builder_follow_redirects: bool,

    /// How long block production waits for the builder's bid, in
    /// milliseconds. Also sent to the builder as `X-Timeout-Ms`, so it can
    /// hold its answer for as long as this node will wait.
    #[arg(
        long,
        default_value_t = 1000,
        requires = "builder",
        value_parser = clap::value_parser!(u64).range(1..),
    )]
    pub(crate) builder_header_timeout: u64,

    /// Build locally, skipping the builder, after more than this many
    /// consecutive empty slots right before the proposal (the circuit breaker).
    #[arg(long, default_value_t = ethlambda_rpc::FallbackThresholds::DEFAULT.skips, requires = "builder")]
    pub(crate) builder_fallback_skips: u64,

    /// Build locally after more than this many empty slots in the epoch's
    /// worth of slots before the proposal.
    #[arg(long, default_value_t = ethlambda_rpc::FallbackThresholds::DEFAULT.skips_per_epoch, requires = "builder")]
    pub(crate) builder_fallback_skips_per_epoch: u64,

    /// Build locally when the proposal is more than this many epochs past the
    /// finalized checkpoint.
    #[arg(long, default_value_t = ethlambda_rpc::FallbackThresholds::DEFAULT.epochs_since_finalization, requires = "builder")]
    pub(crate) builder_fallback_epochs_since_finalization: u64,

    /// Let `POST /eth/v1/validator/builder_preferences` forward to builders
    /// whose addresses are not publicly routable: loopback, private (RFC 1918,
    /// IPv6 unique-local), link-local (where cloud metadata services sit),
    /// shared (CGNAT), documentation and other reserved ranges.
    ///
    /// Off by default: the builder URLs come from the request, so without the
    /// check a caller could have this node open connections into its own
    /// network. For a devnet whose builders sit on private addresses. Every
    /// other guard (http or https only, no credentials, no redirects, no
    /// proxy, the time and size limits) holds either way.
    #[arg(long)]
    pub(crate) allow_private_builder_urls: bool,

    /// The measurement events' flags. Boxed: they are rarely set, and keep
    /// `Network`'s variants close in size.
    #[command(flatten)]
    pub(crate) measurement: Box<MeasurementOptions>,
}

impl MainnetOptions {
    /// The custody group count the operator asked for: every group with
    /// `--supernode`, else `--custody-group-count`. A floor, like the flag
    /// itself: the validators attached to the node can raise it (see
    /// `beacon::startup_custody`).
    pub(crate) fn effective_custody_group_count(&self) -> u64 {
        if self.supernode {
            ethlambda_types::beacon::constants::NUMBER_OF_CUSTODY_GROUPS
        } else {
            self.custody_group_count
        }
    }
}

/// The `eth.telemetry/0.6` measurement events' flags (`ethlambda beacon`).
#[derive(Debug, clap::Args)]
pub(crate) struct MeasurementOptions {
    /// Measurement events to export over OTLP Logs (`eth.telemetry/0.6`): a
    /// comma-separated list of `cl` (block and envelope timing),
    /// `cl-attestation` (individual attestation timing and subnet history),
    /// `cl-ptc` (PTC vote timing) and `orbit` (Orbit packing and block
    /// signature verification), with no whitespace. Configured through the standard `OTEL_*` variables
    /// (`OTEL_EXPORTER_OTLP_LOGS_*`, `OTEL_RESOURCE_ATTRIBUTES` with
    /// `eth.node.id`, `OTEL_SERVICE_NAME`). See `docs/telemetry.md`.
    #[arg(long, value_parser = ethlambda_telemetry::pq_events::beacon_selectors)]
    pub(crate) telemetry_events: Option<String>,

    /// The slot positions within an epoch whose individual attestations
    /// `cl-attestation` measures: comma-separated zero-based decimal
    /// positions, each below the network's slots per epoch. Every slot when
    /// omitted. Requires `--telemetry-events` to select `cl-attestation`.
    #[arg(long, requires = "telemetry_events", value_parser = parse_slot_positions)]
    pub(crate) telemetry_attestation_slots: Option<SlotPositions>,

    /// The slot positions within an epoch whose PTC votes `cl-ptc` measures:
    /// comma-separated zero-based decimal positions, each below the network's
    /// slots per epoch. Every slot when omitted. Requires `--telemetry-events`
    /// to select `cl-ptc`.
    #[arg(long, requires = "telemetry_events", value_parser = parse_slot_positions)]
    pub(crate) telemetry_ptc_slots: Option<SlotPositions>,
}

/// A slot sampling flag's positions (`--telemetry-attestation-slots`,
/// `--telemetry-ptc-slots`), sorted, each once. Held in a newtype so clap
/// reads the flag as one comma-separated value rather than as a repeatable
/// list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SlotPositions(pub(crate) Vec<u64>);

fn parse_slot_positions(value: &str) -> Result<SlotPositions, String> {
    ethlambda_telemetry::pq_events::votes::parse_slot_positions(value).map(SlotPositions)
}

/// `--builder`'s value, refused while the flags are parsed unless it is an
/// http or https URL: the same check the builder client makes, so the error
/// names the flag instead of surfacing at startup.
fn parse_builder_url(value: &str) -> Result<String, String> {
    ethlambda_rpc::BuilderClient::check_url(value)
        .map(|()| value.to_owned())
        .map_err(|err| err.to_string())
}

/// An execution address: 20 bytes of hex, with or without the `0x` prefix.
/// Refused while the flags are parsed, so a typo stops the node at startup
/// rather than surfacing at its first proposal.
fn parse_execution_address(value: &str) -> Result<ExecutionAddress, String> {
    let digits = value.strip_prefix("0x").unwrap_or(value);
    let bytes = hex::decode(digits).map_err(|err| format!("not hex: {err}"))?;
    let bytes: [u8; 20] = bytes
        .try_into()
        .map_err(|got: Vec<u8>| format!("{} bytes, expected 20", got.len()))?;
    Ok(ExecutionAddress::from(bytes))
}

/// Flags only the lean chain takes.
#[derive(Debug, clap::Args)]
pub(crate) struct LeanOptions {
    /// Path to the chain genesis config (e.g., config.yaml).
    #[arg(long)]
    pub(crate) genesis: PathBuf,
    /// Path to the validator registry (e.g., annotated_validators.yaml).
    #[arg(long)]
    pub(crate) validators: PathBuf,
    /// Path to validator-config.yaml (validator name registry for metrics labels).
    #[arg(long)]
    pub(crate) validator_config: PathBuf,
    /// Directory containing per-validator XMSS keys (e.g., hash-sig-keys/).
    #[arg(long)]
    pub(crate) hash_sig_keys_dir: PathBuf,
    /// The node ID to look up in annotated_validators.yaml (e.g., "ethlambda_0")
    #[arg(long)]
    pub(crate) node_id: String,
    /// Path to a bootnode list: ENRs, one per YAML entry.
    ///
    /// Optional. A lean network has no built-in list, so without it the node
    /// starts with no bootnodes and reaches peers only through discv5, if
    /// that is enabled, or by being dialed.
    #[arg(long)]
    pub(crate) bootnodes: Option<PathBuf>,
    /// Whether this node acts as a committee aggregator.
    ///
    /// Seeds the initial value of the live aggregator flag shared by the
    /// blockchain actor and the admin API. The flag can be toggled at
    /// runtime via `POST /lean/v0/admin/aggregator`. Runtime toggles do
    /// NOT persist across restarts and do NOT update gossip subnet
    /// subscriptions, which are frozen at startup — standby aggregators
    /// should boot with this flag enabled to establish subscriptions, then
    /// use the admin endpoint to rotate duties (hot-standby model).
    #[arg(long, default_value = "false")]
    pub(crate) is_aggregator: bool,
    /// Run discv5 peer discovery.
    ///
    /// Off by default, so the node peers from `--bootnodes` alone and binds no
    /// discovery socket: nothing else on a lean network speaks discv5 yet, and
    /// co-located devnet nodes would otherwise all claim the default
    /// `--discovery.port`. Without it the other `--discovery.*` flags are
    /// accepted and ignored. `beacon` has no such flag, since discovery is
    /// always on there.
    #[arg(long = "discovery.enable", default_value = "false")]
    pub(crate) discovery_enable: bool,
    /// Number of attestation committees (subnets) per slot.
    ///
    /// If unset, falls back to `config.attestation_committee_count` from
    /// `validator-config.yaml` in the network config dir, or `1` if that
    /// field is also absent.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) attestation_committee_count: Option<u64>,
    /// Subnet IDs this aggregator should subscribe to (comma-separated).
    /// Requires --is-aggregator. Defaults to the subnets of the node's validators.
    /// Every ID must be below --attestation-committee-count; the node refuses to
    /// start otherwise, since a higher ID names a topic no validator publishes on.
    ///
    /// The first ID is also this node's aggregation duty subnet: where its
    /// aggregation window starts, and what --skip-redundant-aggregation
    /// rotates ownership over. Order matters, so give co-located aggregators
    /// different first IDs. Unset, the duty subnet falls back to the lowest
    /// subscribed subnet, which is the same value on every node whose
    /// validators span all subnets.
    #[arg(long, value_delimiter = ',', requires = "is_aggregator")]
    pub(crate) aggregate_subnet_ids: Option<Vec<u64>>,
    /// Sit out aggregation candidates whose level another duty subnet owns
    /// this slot. Requires --is-aggregator.
    ///
    /// By default every aggregator merges proofs for a window of subnets
    /// starting at its duty subnet, and windows belonging to neighbouring duty
    /// subnets overlap, so some prover work is duplicated. With this flag an
    /// aggregator skips a candidate whose width it does not own in the current
    /// slot and spends that job on the next-best attestation data instead. The
    /// owner rotates with the slot, so no node is permanently the one sitting
    /// out, and the narrowest width is owned by everyone, so a candidate whose
    /// pool holds nothing on this node's subnet, which is the raw-signature
    /// case, is never skipped.
    ///
    /// Worth enabling when leanVM prover CPU is the bottleneck on co-located
    /// aggregators.
    ///
    /// Deployment precondition: give every subnet below
    /// --attestation-committee-count an aggregator holding it as its duty
    /// subnet. Ownership is `duty_subnet % width == slot % width`, so on a
    /// sparser placement a width can have no owner at all while every
    /// configured node is healthy. With duty subnets {0, 2} at committee count
    /// 4, nothing owns width 4 in an odd slot, and since this flag also
    /// disables the full-width fallback, that merge level is simply dropped
    /// for the slot. The narrower levels still run and the next slot rotates to
    /// a different owner, but the loss is structural, not just the cost of a
    /// node that is down or late.
    #[arg(long, default_value = "false", requires = "is_aggregator")]
    pub(crate) skip_redundant_aggregation: bool,
    /// Disable the sync-gate's suppression of validator duties.
    ///
    /// By default a node that judges itself to be syncing (local head lagging
    /// wall clock while the network still progresses) skips block proposal,
    /// attestation production, and aggregate re-derivation. With this flag the
    /// sync state is still tracked and exported via `lean_node_sync_status`,
    /// but it no longer suppresses any duty: the gate becomes observe-only.
    #[arg(long, default_value = "false")]
    pub(crate) disable_duty_sync_gate: bool,
    /// Enable proposer-side aggregation of attestation proofs when building a
    /// block.
    ///
    /// A block may carry at most one entry per `AttestationData`, so the
    /// proposer must collapse same-data proofs either way. When set,
    /// `build_block` merges them via recursive single-message aggregation into a single
    /// union-coverage proof per data (leanSpec #510), maximizing voter coverage
    /// at the cost of a leanVM aggregation per duplicated data entry. When unset
    /// (the default), it instead keeps only the single best-coverage proof per
    /// data and drops the rest, skipping the leanVM work at the cost of lower
    /// coverage.
    #[arg(long, default_value = "false")]
    pub(crate) enable_proposer_aggregation: bool,
    /// Prove on leanVM's bump arena instead of the system allocator.
    ///
    /// Buys proving throughput with memory: the arena's slabs stay faulted in
    /// across proofs (a phase reset abandons their contents, it does not return
    /// the pages), and on Linux it also stops glibc trimming its own heap. RSS
    /// therefore ratchets up to the process's allocation high-water mark and
    /// stays there for the lifetime of the node. Off by default so a long-lived
    /// node keeps bounded memory; worth enabling on hosts with memory to spare
    /// where proving latency is the constraint.
    ///
    /// Read once at startup: the allocator is fixed before the first proof.
    #[arg(long, default_value = "false")]
    pub(crate) prover_arena: bool,
    /// Maximum number of distinct attestations to pack when building a block.
    ///
    /// Bounds how many distinct `AttestationData` entries the proposer includes
    /// in a block it builds. This is a proposer-side self-limit only: it does
    /// NOT change the consensus cap for accepting blocks from peers, which
    /// stays at `MAX_ATTESTATIONS_DATA`. Values above `MAX_ATTESTATIONS_DATA`
    /// are clamped to it, since a block carrying more would be rejected by
    /// `on_block`.
    #[arg(long, default_value = "3")]
    pub(crate) max_attestations_per_block: usize,
    /// Shadow-simulator sim-cost + fake-XMSS flags (only under the
    /// `shadow-integration` feature).
    #[cfg(feature = "shadow-integration")]
    #[command(flatten)]
    pub(crate) shadow: ShadowOptions,
}

/// The discv5 peer-discovery flags, taken by both chains and meaning the same
/// thing on each whenever discv5 runs.
///
/// The on switch is not here: see [`Network::discovery_enabled`]. `beacon`
/// always runs discovery and so has no switch at all, and a single flattened
/// struct can carry only one default, so `--discovery.enable` lives in
/// [`LeanOptions`].
#[derive(Debug, clap::Args)]
pub(crate) struct DiscoveryConfig {
    /// UDP port for the discv5 socket. Must differ from `--gossipsub-port`:
    /// both bind UDP and cannot share a port.
    #[arg(long = "discovery.port", default_value_t = DEFAULT_DISCOVERY_PORT)]
    pub(crate) port: u16,
    /// IP address to advertise in the ENR.
    ///
    /// Unset, a restart starts from the address in the last ENR this node
    /// served, kept in the data directory, and a first start from the bind
    /// address, which is the wildcard `0.0.0.0` and is not dialable as
    /// published. An unspecified address given here (`0.0.0.0`, `::`) counts
    /// as unset. Set this to the address peers should reach this node on:
    /// `127.0.0.1` for a local devnet, or the host's public address. An
    /// address set here is kept: discv5's PONG-based IP voting replaces only
    /// the default, or an unspecified address given here.
    #[arg(long = "discovery.advertise-ip")]
    pub(crate) advertise_ip: Option<IpAddr>,
    /// How many peers this node holds.
    ///
    /// The dial loop stops above it and resumes as soon as the connected count
    /// drops back below, and it is also what the swarm's own connection limits
    /// are derived from: the ceiling itself, the share of it inbound demand may
    /// hold, and the rest, reserved for peers this node dials. One number, so a
    /// reservation the swarm does not keep is never one the dial loop chases.
    /// `node` holds at most 512 whatever this says, with or without discovery.
    /// See `beacon::swarm::max_connections` and
    /// `admission_limits::lean_max_connections`.
    ///
    /// 0 therefore means "hold no peers", dialing none and admitting none, not
    /// "serve without dialing". Discv5's own lookup pacing is unaffected either
    /// way: the loop keeps ticking and the crawl keeps running.
    #[arg(long = "discovery.target-peers", default_value_t = DEFAULT_DISCOVERY_TARGET_PEERS)]
    pub(crate) target_peers: usize,
}

/// The discv5 port a node running discovery binds when `--discovery.port` is
/// absent.
///
/// A fixed number rather than one derived from `--gossipsub-port`: devnet
/// configuration has passed this pair explicitly since discv5 landed, and
/// changing what an absent flag means would move a running network's socket.
pub(crate) const DEFAULT_DISCOVERY_PORT: u16 = 9000;

impl CommonOptions {
    /// The rules behind [`Options::validate_ports`], given whether discv5 runs.
    ///
    /// There are two clashes to catch, on two protocols. `--discovery.port` and
    /// `--gossipsub-port` are both UDP, which matters only while discovery
    /// binds its socket. `--gossipsub-port` also binds TCP for the noise+yamux
    /// listener, which puts it in the same namespace as the HTTP servers:
    /// sharing that number with `--api-port` was legal while the swarm bound
    /// UDP only, and is now a real collision. Without these checks either
    /// surfaces at bind time as an opaque `EADDRINUSE` on whichever socket
    /// loses the race.
    ///
    /// Every comparison skips `0`, which is not a port but a request for one:
    /// two `0` binds always land on different OS-assigned ports and can never
    /// collide. Rejecting a pair of them would refuse the setup that exists to
    /// avoid collisions, which test harnesses and several-nodes-per-host runs
    /// rely on. With discovery on, `--gossipsub-port 0` is rejected on its own
    /// grounds instead, so the UDP comparison never sees one.
    fn validate_ports(&self, discovery_enabled: bool) -> eyre::Result<()> {
        let gossipsub_port = self.gossipsub_port;
        if discovery_enabled {
            // The ENR names this port. Port 0 asks the OS to pick, so the two
            // listeners land on different real ports and the record advertises
            // neither of them: a peer reading it finds nothing dialable.
            if gossipsub_port == 0 {
                eyre::bail!(
                    "--gossipsub-port 0 cannot be used while discv5 runs: it \
                     publishes an ENR naming that port, which no peer can dial"
                );
            }
            let discovery_port = self.discovery.port;
            if discovery_port == gossipsub_port {
                eyre::bail!(
                    "--discovery.port ({discovery_port}) must differ from \
                     --gossipsub-port ({gossipsub_port}): both bind UDP and \
                     cannot share a port"
                );
            }
        }
        for (flag, port) in [
            ("--api-port", self.api_port),
            ("--metrics-port", self.metrics_port),
        ] {
            if gossipsub_port != 0 && port == gossipsub_port {
                eyre::bail!(
                    "{flag} ({port}) must differ from --gossipsub-port \
                     ({gossipsub_port}): the libp2p swarm binds TCP on that \
                     port as well as UDP"
                );
            }
        }
        Ok(())
    }

    /// Reject an embedded ethrex socket that collides with one of this node's
    /// own, or with another of ethrex's, before either binds.
    ///
    /// Separate from [`Self::validate_ports`] because ethrex's ports are only
    /// known once its flags resolve, which needs the data directory and the
    /// network. Port `0` is skipped for the reason given there. `p2p_ip` is
    /// the address the swarm and discv5 bind (`run_node`'s `p2p_socket`);
    /// the API and metrics servers bind `--http-address`. Two sockets on one
    /// port clash only where their addresses can overlap (see
    /// [`addresses_may_overlap`]), so ethrex's JSON-RPC server may share the
    /// API's port on a different loopback address.
    #[cfg(feature = "include-ethrex")]
    pub(crate) fn validate_embedded_ports(
        &self,
        discovery_enabled: bool,
        p2p_ip: IpAddr,
        ethrex: &ethlambda_ethrex::EthrexConfig,
    ) -> eyre::Result<()> {
        use ethlambda_ethrex::Listener;
        let ours = |flag, ip, port| Listener {
            flag,
            ip: Some(ip),
            port,
        };
        let ours_tcp = [
            ours("--gossipsub-port", p2p_ip, self.gossipsub_port),
            ours("--api-port", self.http_address, self.api_port),
            ours("--metrics-port", self.http_address, self.metrics_port),
        ];
        let mut ours_udp = vec![ours("--gossipsub-port", p2p_ip, self.gossipsub_port)];
        if discovery_enabled {
            ours_udp.push(ours("--discovery.port", p2p_ip, self.discovery.port));
        }
        check_no_clash("TCP", &ours_tcp, &ethrex.tcp_listeners())?;
        check_no_clash("UDP", &ours_udp, &ethrex.udp_listeners())
    }
}

/// Fails on the first of `theirs` that shares a non-zero port, at an address
/// that may overlap, with any of `ours` or with an earlier entry of `theirs`.
#[cfg(feature = "include-ethrex")]
fn check_no_clash(
    protocol: &str,
    ours: &[ethlambda_ethrex::Listener],
    theirs: &[ethlambda_ethrex::Listener],
) -> eyre::Result<()> {
    for (index, their) in theirs.iter().enumerate() {
        if their.port == 0 {
            continue;
        }
        let mut earlier = ours.iter().chain(&theirs[..index]);
        let clash = earlier
            .find(|other| other.port == their.port && addresses_may_overlap(other.ip, their.ip));
        if let Some(other) = clash {
            let (flag, port) = (their.flag, their.port);
            eyre::bail!(
                "{flag} ({port}) must differ from {}, or the two must bind addresses \
                 that do not overlap: both bind {protocol} at {} and {}",
                other.flag,
                bind_address(other.ip),
                bind_address(their.ip),
            );
        }
    }
    Ok(())
}

/// Whether sockets bound at `a` and `b` on one port can collide: the same
/// address, a wildcard that covers the other, or an address not known in
/// advance (`None`), which could be either.
///
/// `::` covers IPv4 as well, as a dual-stack socket does by default;
/// `0.0.0.0` covers IPv4 only. An IPv4-mapped IPv6 address is the IPv4
/// address it maps.
#[cfg(feature = "include-ethrex")]
fn addresses_may_overlap(a: Option<IpAddr>, b: Option<IpAddr>) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return true;
    };
    let (a, b) = (a.to_canonical(), b.to_canonical());
    let covers = |wildcard: IpAddr, other: IpAddr| match wildcard {
        IpAddr::V6(ip) => ip.is_unspecified(),
        IpAddr::V4(ip) => ip.is_unspecified() && other.is_ipv4(),
    };
    a == b || covers(a, b) || covers(b, a)
}

/// A bind address for an error message.
#[cfg(feature = "include-ethrex")]
fn bind_address(ip: Option<IpAddr>) -> String {
    ip.map_or_else(
        || "an address ethrex picks".to_string(),
        |ip| ip.to_string(),
    )
}

/// Shadow-simulator sim-cost + fake-XMSS flags. Compiled only under the
/// `shadow-integration` feature.
#[cfg(feature = "shadow-integration")]
#[derive(Debug, clap::Args)]
pub(crate) struct ShadowOptions {
    /// Shadow sim only: replace the XMSS aggregation prover/verifier with a
    /// deterministic stub (no leanVM proving/verifying). Off by default.
    #[arg(long, default_value = "false")]
    pub(crate) shadow_xmss_fake: bool,

    /// Shadow sim only: signatures aggregated per second. Injects a sleep of
    /// n/rate seconds into aggregation so its CPU cost shows up on Shadow's
    /// virtual clock. Unset or <= 0 disables.
    #[arg(long)]
    pub(crate) shadow_xmss_aggregate_signatures_rate: Option<f64>,

    /// Shadow sim only: signatures verified per aggregate per second; injects
    /// a sleep of n/rate seconds into verification. Unset or <= 0 disables.
    #[arg(long)]
    pub(crate) shadow_xmss_verify_aggregated_signatures_rate: Option<f64>,

    /// Shadow sim only: Type-1 components merged into a Type-2 per second;
    /// injects a sleep of n/rate seconds into the proposal Type-2 merge.
    /// Unset or <= 0 disables.
    #[arg(long)]
    pub(crate) shadow_xmss_merge_rate: Option<f64>,

    /// Shadow sim only: byte length of each fake stub proof. Defaults to 32
    /// KiB; capped at the 512 KiB on-wire proof limit.
    #[arg(
        long,
        default_value_t = ethlambda_crypto::shadow_cost::DEFAULT_FAKE_PROOF_SIZE as u64,
        value_parser = clap::value_parser!(u64).range(1..=524_288)
    )]
    pub(crate) shadow_xmss_fake_proof_size: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::{Command, try_parse_from};

    /// The smallest argv that satisfies every required `node` flag, with no
    /// subcommand: exactly the shape every existing caller uses.
    fn base_args() -> Vec<&'static str> {
        vec![
            "ethlambda",
            "--genesis",
            "config.yaml",
            "--validators",
            "validators.yaml",
            "--bootnodes",
            "nodes.yaml",
            "--validator-config",
            "validator-config.yaml",
            "--hash-sig-keys-dir",
            "keys",
            "--node-key",
            "node.key",
            "--node-id",
            "ethlambda_0",
        ]
    }

    /// The required flags, so a test can vary only what it cares about.
    fn parse(extra: &[&str]) -> NodeOptions {
        let mut argv = base_args();
        argv.extend_from_slice(extra);
        parse_node(argv)
    }

    /// Parse a bare-flag argv exactly the way `main` does, through the real
    /// dispatch: `NodeOptions` is a `clap::Args` group, not a parser of its own.
    fn parse_node(args: Vec<&str>) -> NodeOptions {
        match try_parse_from(args).expect("node options parse") {
            Command::Node(options) => options,
            other => panic!("bare flags must resolve to the node subcommand, got {other:?}"),
        }
    }

    /// Validate a `node` argv's ports the way `run_node` does: through
    /// [`Options`], so the chain's own answer on discovery decides which rules
    /// apply.
    fn node_ports(extra: &[&str]) -> eyre::Result<()> {
        Options::from(parse(extra)).validate_ports()
    }

    /// [`node_ports`] for a `beacon` argv.
    fn beacon_ports(args: Vec<&str>) -> eyre::Result<()> {
        Options::from(parse_beacon(args)).validate_ports()
    }

    #[test]
    fn discovery_is_opt_in_on_node_and_always_on_on_beacon() {
        assert!(!Options::from(parse(&[])).network.discovery_enabled());
        assert!(
            Options::from(parse(&["--discovery.enable"]))
                .network
                .discovery_enabled()
        );
        assert!(
            Options::from(parse_beacon(beacon_args()))
                .network
                .discovery_enabled()
        );
    }

    /// `beacon` cannot turn discovery off, so it has no switch to accept: the
    /// flag is a lean one and is a usage error here, not silently ignored.
    #[test]
    fn beacon_has_no_discovery_enable_flag() {
        let mut args = beacon_args();
        args.push("--discovery.enable");
        let err = try_parse_from(args).expect_err("--discovery.enable is lean-only");
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    /// The two defaults have to work together wherever discovery runs: a
    /// default discovery port equal to the default gossip port would make every
    /// out-of-the-box `beacon` run, and every `node --discovery.enable` one,
    /// fail the collision check.
    #[test]
    fn the_default_ports_do_not_collide_on_either_chain() {
        let node = parse(&["--discovery.enable"]);
        assert_eq!(node.common.discovery.port, DEFAULT_DISCOVERY_PORT);
        assert_ne!(DEFAULT_DISCOVERY_PORT, node.common.gossipsub_port);
        assert!(node_ports(&["--discovery.enable"]).is_ok());

        let beacon = parse_beacon(beacon_args());
        assert_eq!(beacon.common.discovery.port, DEFAULT_DISCOVERY_PORT);
        assert_ne!(DEFAULT_DISCOVERY_PORT, beacon.common.gossipsub_port);
        assert!(beacon_ports(beacon_args()).is_ok());
    }

    /// Both sockets are UDP, so a clash cannot be left to bind time, where it
    /// surfaces as an opaque `EADDRINUSE` on whichever one loses the race.
    #[test]
    fn a_discovery_port_equal_to_the_gossipsub_port_is_rejected() {
        // Reached from either direction: move the gossip port onto the
        // discovery default, or the discovery port onto the gossip default.
        assert!(node_ports(&["--discovery.enable", "--gossipsub-port", "9000"]).is_err());
        let mut args = beacon_args();
        args.extend(["--discovery.port", "9001"]);
        assert!(beacon_ports(args).is_err());
    }

    /// Without discovery nothing binds `--discovery.port`, so it cannot clash
    /// with anything. This is what lets co-located devnet nodes share a host
    /// without each passing its own `--discovery.port`.
    #[test]
    fn without_discovery_the_discovery_port_is_not_checked() {
        assert!(node_ports(&["--gossipsub-port", "9000"]).is_ok());
    }

    #[test]
    fn an_explicit_discovery_port_wins_on_both_chains() {
        let node = parse(&["--discovery.enable", "--discovery.port", "9100"]);
        assert_eq!(node.common.discovery.port, 9100);
        assert!(node_ports(&["--discovery.enable", "--discovery.port", "9100"]).is_ok());

        let mut args = beacon_args();
        args.extend(["--discovery.port", "9100"]);
        let beacon = parse_beacon(args.clone());
        assert_eq!(beacon.common.discovery.port, 9100);
        assert!(beacon_ports(args).is_ok());
    }

    /// Unlike the UDP clash above, this one has nothing to do with discovery:
    /// the swarm binds TCP either way, so an HTTP port sharing the number
    /// always loses one of the two listeners.
    #[test]
    fn an_http_port_sharing_the_gossipsub_port_is_rejected() {
        // A port no default claims, so only the flag under test collides and
        // the message can be checked for naming it.
        const SHARED: &str = "9100";

        for discovery in [&[][..], &["--discovery.enable"][..]] {
            for flag in ["--api-port", "--metrics-port"] {
                let mut args = vec!["--gossipsub-port", SHARED, flag, SHARED];
                args.extend_from_slice(discovery);
                let err =
                    node_ports(&args).expect_err("a TCP clash with an HTTP port must be rejected");
                assert!(
                    err.to_string().contains(flag),
                    "the message must name the offending flag, got: {err}"
                );
            }
        }
    }

    /// `--api-port` and `--metrics-port` sharing one number is supported (the
    /// RPC crate merges the routers onto a single listener), so the TCP check
    /// must not sweep that up.
    #[test]
    fn api_and_metrics_may_share_a_port() {
        assert!(node_ports(&["--api-port", "5052", "--metrics-port", "5052"]).is_ok());
    }

    /// Port 0 leaves the two listeners on different OS-assigned ports, so the
    /// one number the ENR publishes describes neither. Harmful only where an
    /// ENR is published, which is wherever discovery runs.
    #[test]
    fn gossipsub_port_zero_is_rejected_while_discovery_runs() {
        let mut args = beacon_args();
        args.extend(["--gossipsub-port", "0"]);
        for result in [
            node_ports(&["--discovery.enable", "--gossipsub-port", "0"]),
            beacon_ports(args),
        ] {
            let err = result.expect_err("gossipsub port 0 cannot be published in an ENR");
            assert!(
                !err.to_string().contains("must differ"),
                "0 must be rejected on its own grounds, not as a clash, got: {err}"
            );
        }
    }

    /// Without discovery no ENR is published, so an OS-picked gossip port has
    /// no record to contradict.
    #[test]
    fn gossipsub_port_zero_is_accepted_without_discovery() {
        assert!(node_ports(&["--gossipsub-port", "0"]).is_ok());
    }

    /// Two `0`s are two OS-assigned ports, so the TCP equality checks must not
    /// read them as a clash: an HTTP port asking the OS to pick is a supported
    /// configuration. With discovery on, `--gossipsub-port 0` still fails, but
    /// on the ENR grounds above rather than as a collision that is not there.
    #[test]
    fn port_zero_never_counts_as_a_clash() {
        for flag in ["--api-port", "--metrics-port"] {
            assert!(
                node_ports(&["--gossipsub-port", "0", flag, "0"]).is_ok(),
                "0 == 0 must not be reported as a clash"
            );
            let err = node_ports(&["--discovery.enable", "--gossipsub-port", "0", flag, "0"])
                .expect_err("gossipsub port 0 stays invalid while discv5 runs");
            assert!(
                !err.to_string().contains("must differ"),
                "0 == 0 must not be reported as a clash, got: {err}"
            );
        }
        assert!(
            node_ports(&["--api-port", "0", "--metrics-port", "0"]).is_ok(),
            "HTTP ports asking the OS to pick must be accepted"
        );
    }

    #[test]
    fn bare_flags_parse_as_the_node_subcommand() {
        let options = parse_node(base_args());
        assert_eq!(options.lean.genesis, PathBuf::from("config.yaml"));
        assert_eq!(options.lean.node_id, "ethlambda_0");
        assert_eq!(options.common.api_port, 5052);
    }

    #[test]
    fn an_explicit_node_subcommand_parses_the_same_flags() {
        let mut args = vec!["ethlambda", "node"];
        args.extend(base_args().into_iter().skip(1));
        let Command::Node(options) = try_parse_from(args).expect("`node` parses") else {
            panic!("`node` must resolve to the node subcommand");
        };
        assert_eq!(options.lean.genesis, PathBuf::from("config.yaml"));
        assert_eq!(options.lean.node_id, "ethlambda_0");
    }

    #[test]
    fn the_beacon_subcommand_parses() {
        let Command::Beacon(options) = try_parse_from([
            "ethlambda",
            "beacon",
            "--node-key",
            "node.key",
            "--checkpoint-sync-url",
            "https://checkpointz.example",
        ])
        .expect("`beacon` parses") else {
            panic!("`beacon` must resolve to the beacon subcommand");
        };
        assert_eq!(
            options.common.checkpoint_sync_url,
            ["https://checkpointz.example"]
        );
        assert_eq!(options.common.node_key, Some(PathBuf::from("node.key")));
        // No flag given, so the built-in mainnet ENR list applies alone.
        assert!(options.mainnet.bootnodes.is_empty());
    }

    /// Drop `flag` and the value after it from an argv.
    fn without(args: &[&'static str], flag: &str) -> Vec<&'static str> {
        let at = args
            .iter()
            .position(|arg| *arg == flag)
            .unwrap_or_else(|| panic!("{flag} is in the argv"));
        let mut args = args.to_vec();
        args.drain(at..=at + 1);
        args
    }

    /// The flags that moved into [`CommonOptions`] are optional on both
    /// sub-commands, and so is each chain's own `--bootnodes`, so clap accepts
    /// an argv carrying none of them. What an absent value *means* is each
    /// sub-command's own decision, made at startup in `main`; the two tests
    /// after this one pin the answers that are not simply "carry on with
    /// nothing".
    #[test]
    fn the_shared_flags_are_optional_on_both_sub_commands() {
        let node = parse_node(without(&without(&base_args(), "--node-key"), "--bootnodes"));
        assert_eq!(node.common.node_key, None);
        assert_eq!(node.lean.bootnodes, None);
        assert!(node.common.checkpoint_sync_url.is_empty());

        let beacon = parse_beacon(vec!["ethlambda", "beacon"]);
        assert_eq!(beacon.common.node_key, None);
        assert!(beacon.mainnet.bootnodes.is_empty());
        assert!(beacon.common.checkpoint_sync_url.is_empty());
    }

    /// Commas split one occurrence and repeated occurrences add up, in order.
    /// The trailing `--network` is the point: `allow_hyphen_values` must not
    /// let a list swallow the flag after it.
    #[test]
    fn beacon_bootnodes_combines_commas_and_repeats_in_order() {
        let mut args = beacon_args();
        args.extend([
            "--bootnodes",
            "enr:a,/ip4/1.2.3.4/tcp/9000/p2p/b",
            "--bootnodes",
            "enr:c",
            "--network",
            "sepolia",
        ]);
        let beacon = parse_beacon(args);
        assert_eq!(
            beacon.mainnet.bootnodes,
            ["enr:a", "/ip4/1.2.3.4/tcp/9000/p2p/b", "enr:c"]
        );
        assert_eq!(beacon.mainnet.network, "sepolia");
    }

    /// An ENR written without its `enr:` prefix can start with `-`, which clap
    /// would read as a flag without `allow_hyphen_values`.
    #[test]
    fn beacon_bootnodes_accepts_a_prefixless_enr_starting_with_a_hyphen() {
        let enr = "-IW4QGGifTt9ypyMtChDISUNX3z4z5iPdiEPOmBoILvnDuWIKbWVmKXxZERPnw0piQyaBNCENFEPoIi-vxsnsrBig9MBgmlkgnY0gmlwhH8AAAGEcXVpY4IjKYlzZWNwMjU2azGhAhMMnGF1rmIPQ9tWgqfkNmvsG-aIyc9EJU5JFo3Tegys";
        let mut args = beacon_args();
        args.extend(["--bootnodes", enr]);
        assert_eq!(parse_beacon(args).mainnet.bootnodes, [enr]);
    }

    /// An empty value and a trailing comma parse, and refusing them is not
    /// clap's job: any empty entry they leave is skipped at startup
    /// (`main::beacon_bootnodes`). Neither assertion pins how many empty
    /// entries clap leaves (none or one), since startup handles both.
    #[test]
    fn beacon_bootnodes_parses_an_empty_value_and_a_trailing_comma() {
        let mut args = beacon_args();
        args.extend(["--bootnodes", ""]);
        assert!(
            parse_beacon(args)
                .mainnet
                .bootnodes
                .iter()
                .all(String::is_empty)
        );

        let mut args = beacon_args();
        args.extend(["--bootnodes", "enr:a,"]);
        let bootnodes = parse_beacon(args).mainnet.bootnodes;
        assert_eq!(bootnodes.first().map(String::as_str), Some("enr:a"));
        assert!(bootnodes[1..].iter().all(String::is_empty), "{bootnodes:?}");
    }

    #[test]
    fn beacon_needs_no_checkpoint_sync_url() {
        // `--checkpoint-sync-url` was once `required = true` here, because the
        // fork digest every gossip topic and the ENR are keyed on came from a
        // Beacon API. It comes from the genesis state built into the binary
        // now, so a bare `beacon` is a complete invocation.
        let options = parse_beacon(vec!["ethlambda", "beacon"]);
        assert!(options.common.checkpoint_sync_url.is_empty());
    }

    #[test]
    fn beacon_accepts_a_checkpoint_sync_url() {
        // Declared once for both sub-commands, so `beacon` parses it the same
        // way `node` does; it is now how a beacon follower gets its anchor.
        let options = parse_beacon(vec![
            "ethlambda",
            "beacon",
            "--checkpoint-sync-url",
            "https://checkpointz.example",
        ]);
        assert_eq!(
            options.common.checkpoint_sync_url,
            ["https://checkpointz.example"]
        );
    }

    #[test]
    fn an_absent_node_key_parses_on_both_sub_commands() {
        // Both use a key stored in `--data-dir` instead, generating it on
        // the first start (`main`'s `resolve_node_key`), so neither rejects
        // the argv. On `node` that is a behavior change: `--node-key` used to
        // be required there.
        assert_eq!(
            parse_node(without(&base_args(), "--node-key"))
                .common
                .node_key,
            None
        );
        assert_eq!(
            parse_beacon(vec![
                "ethlambda",
                "beacon",
                "--checkpoint-sync-url",
                "https://checkpointz.example",
            ])
            .common
            .node_key,
            None
        );
    }

    #[test]
    fn beacon_rejects_lean_only_flags() {
        let result = try_parse_from([
            "ethlambda",
            "beacon",
            "--node-key",
            "node.key",
            "--checkpoint-sync-url",
            "https://checkpointz.example",
            "--genesis",
            "config.yaml",
        ]);
        assert!(
            result.is_err(),
            "--genesis is a lean flag and must not parse under beacon"
        );
    }

    #[test]
    fn lean_still_requires_its_own_flags() {
        // The subcommand split is what makes this a clap error rather than a
        // hand-written check over Option fields.
        let result = try_parse_from(["ethlambda", "lean", "--node-key", "node.key"]);
        assert!(
            result.is_err(),
            "lean must still require --genesis and the rest"
        );
    }

    #[test]
    fn the_command_tree_is_well_formed() {
        // clap's own assertions: duplicate argument ids, dangling `requires`
        // targets, defaults that conflict with a value parser. Flattening one
        // struct into two subcommands is exactly the shape that trips them.
        use clap::CommandFactory;
        crate::command::Cli::command().debug_assert();
    }

    /// The smallest argv that satisfies every required `beacon` flag.
    fn beacon_args() -> Vec<&'static str> {
        vec![
            "ethlambda",
            "beacon",
            "--node-key",
            "node.key",
            "--checkpoint-sync-url",
            "https://checkpointz.example",
        ]
    }

    fn parse_beacon(args: Vec<&str>) -> BeaconOptions {
        match try_parse_from(args).expect("beacon argv parses") {
            Command::Beacon(options) => options,
            other => panic!("the beacon argv must resolve to the beacon subcommand, got {other:?}"),
        }
    }

    #[test]
    fn the_fallback_fee_recipient_is_optional_and_read_with_or_without_0x() {
        assert_eq!(
            parse_beacon(beacon_args()).mainnet.fallback_fee_recipient,
            None
        );
        let expected = Some(ExecutionAddress::repeat_byte(0xab));
        let unprefixed = "ab".repeat(20);
        let prefixed = format!("0x{unprefixed}");
        for value in [prefixed.as_str(), unprefixed.as_str()] {
            let mut args = beacon_args();
            args.extend(["--fallback-fee-recipient", value]);
            assert_eq!(parse_beacon(args).mainnet.fallback_fee_recipient, expected);
        }
    }

    /// EIP-8560 enforcement is on unless the operator turns it off.
    #[test]
    fn eip_8560_is_enforced_unless_disabled() {
        assert!(!parse_beacon(beacon_args()).mainnet.disable_eip_8560);
        let mut args = beacon_args();
        args.push("--disable-eip-8560");
        assert!(parse_beacon(args).mainnet.disable_eip_8560);
    }

    /// EIP-8560 is a Beacon Chain rule, so the flag is beacon-only.
    #[test]
    fn node_has_no_disable_eip_8560_flag() {
        let mut args = base_args();
        args.push("--disable-eip-8560");
        let err = try_parse_from(args).expect_err("--disable-eip-8560 is beacon-only");
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    /// A malformed address stops the node at startup, not at its first
    /// proposal.
    #[test]
    fn a_malformed_fallback_fee_recipient_is_a_usage_error() {
        for value in ["0xabab", "0xzz", ""] {
            let mut args = beacon_args();
            args.extend(["--fallback-fee-recipient", value]);
            let err = try_parse_from(args).expect_err("a malformed address is refused");
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        }
    }

    /// Lean nodes build no execution payloads, so the flag is beacon-only.
    #[test]
    fn node_has_no_fallback_fee_recipient_flag() {
        let mut args = base_args();
        args.extend(["--fallback-fee-recipient", "0x"]);
        let err = try_parse_from(args).expect_err("--fallback-fee-recipient is beacon-only");
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    /// A client name alone configures nothing, so it is a usage error rather
    /// than a flag silently ignored.
    ///
    /// The first half is skipped when the URL variable is exported: clap reads
    /// the environment itself, has no per-parse override, and `set_var` is
    /// unsafe and racy across tests, so the flag would be satisfied by it.
    #[test]
    fn telemetry_events_are_parsed_once_with_the_beacon_selectors() {
        let with = |extra: &[&str]| {
            let mut args = beacon_args();
            args.extend_from_slice(extra);
            try_parse_from(args)
        };
        let events = |extra: &[&str]| match with(extra).expect("parses") {
            Command::Beacon(options) => options.mainnet.measurement.telemetry_events,
            other => panic!("not beacon: {other:?}"),
        };
        assert_eq!(events(&[]), None);
        assert_eq!(events(&["--telemetry-events=cl"]).as_deref(), Some("cl"));
        assert_eq!(
            events(&["--telemetry-events", "orbit,cl-attestation,cl"]).as_deref(),
            Some("cl,cl-attestation,orbit")
        );
        assert_eq!(
            events(&["--telemetry-events=cl,orbit,cl-ptc,cl-attestation"]).as_deref(),
            Some("cl,cl-attestation,cl-ptc,orbit")
        );
        // Repeated selectors are idempotent.
        assert_eq!(
            events(&["--telemetry-events=cl,orbit,cl"]).as_deref(),
            Some("cl,orbit")
        );
        for bad in [
            vec!["--telemetry-events=cl", "--telemetry-events=orbit"],
            vec!["--telemetry-events="],
            vec!["--telemetry-events=cl,"],
            vec!["--telemetry-events=,cl"],
            vec!["--telemetry-events=cl, orbit"],
            vec!["--telemetry-events= cl"],
            vec!["--telemetry-events=*"],
            vec!["--telemetry-events=pq"],
            vec!["--telemetry-events=wap"],
            vec!["--telemetry-events=bandwidth"],
            vec!["--telemetry-events=CL"],
        ] {
            assert!(with(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn telemetry_attestation_slots_are_parsed_once_and_need_the_events_flag() {
        let with = |extra: &[&str]| {
            let mut args = beacon_args();
            args.extend_from_slice(extra);
            try_parse_from(args)
        };
        let slots = |extra: &[&str]| match with(extra).expect("parses") {
            Command::Beacon(options) => options.mainnet.measurement.telemetry_attestation_slots,
            other => panic!("not beacon: {other:?}"),
        };
        assert_eq!(
            slots(&[
                "--telemetry-events=cl-attestation",
                "--telemetry-attestation-slots=24,04,16,8"
            ]),
            Some(SlotPositions(vec![4, 8, 16, 24]))
        );
        for bad in [
            // No events flag at all.
            vec!["--telemetry-attestation-slots=1"],
            vec![
                "--telemetry-events=cl-attestation",
                "--telemetry-attestation-slots=1",
                "--telemetry-attestation-slots=2",
            ],
            vec![
                "--telemetry-events=cl-attestation",
                "--telemetry-attestation-slots=",
            ],
            vec![
                "--telemetry-events=cl-attestation",
                "--telemetry-attestation-slots=1,,2",
            ],
            vec![
                "--telemetry-events=cl-attestation",
                "--telemetry-attestation-slots=1,01",
            ],
            vec![
                "--telemetry-events=cl-attestation",
                "--telemetry-attestation-slots=+1",
            ],
            vec![
                "--telemetry-events=cl-attestation",
                "--telemetry-attestation-slots= 1",
            ],
            vec![
                "--telemetry-events=cl-attestation",
                "--telemetry-attestation-slots=100",
            ],
        ] {
            assert!(with(&bad).is_err(), "{bad:?}");
        }
        // With the events flag but without cl-attestation, and outside the
        // epoch: both refused at startup, where the selectors and the preset
        // are known (see `measurement::requested` and `Sampling::new`).
        assert!(with(&["--telemetry-events=cl", "--telemetry-attestation-slots=1"]).is_ok());
    }

    #[test]
    fn telemetry_ptc_slots_are_parsed_once_and_need_the_events_flag() {
        let with = |extra: &[&str]| {
            let mut args = beacon_args();
            args.extend_from_slice(extra);
            try_parse_from(args)
        };
        let slots = |extra: &[&str]| match with(extra).expect("parses") {
            Command::Beacon(options) => options.mainnet.measurement.telemetry_ptc_slots,
            other => panic!("not beacon: {other:?}"),
        };
        assert_eq!(
            slots(&[
                "--telemetry-events=cl-ptc",
                "--telemetry-ptc-slots=26,06,18,10"
            ]),
            Some(SlotPositions(vec![6, 10, 18, 26]))
        );
        assert_eq!(slots(&["--telemetry-events=cl-ptc"]), None);
        for bad in [
            // No events flag at all.
            vec!["--telemetry-ptc-slots=1"],
            vec![
                "--telemetry-events=cl-ptc",
                "--telemetry-ptc-slots=1",
                "--telemetry-ptc-slots=2",
            ],
            vec!["--telemetry-events=cl-ptc", "--telemetry-ptc-slots="],
            vec!["--telemetry-events=cl-ptc", "--telemetry-ptc-slots=1,,2"],
            vec!["--telemetry-events=cl-ptc", "--telemetry-ptc-slots=1,01"],
            vec!["--telemetry-events=cl-ptc", "--telemetry-ptc-slots=-1"],
            vec!["--telemetry-events=cl-ptc", "--telemetry-ptc-slots=100"],
        ] {
            assert!(with(&bad).is_err(), "{bad:?}");
        }
        // The two profiles' lists are independent and may overlap.
        let both = with(&[
            "--telemetry-events=cl-attestation,cl-ptc",
            "--telemetry-attestation-slots=4,8",
            "--telemetry-ptc-slots=4,6",
        ])
        .expect("parses");
        let Command::Beacon(options) = both else {
            panic!("not beacon");
        };
        let measurement = options.mainnet.measurement;
        assert_eq!(
            measurement.telemetry_attestation_slots,
            Some(SlotPositions(vec![4, 8]))
        );
        assert_eq!(
            measurement.telemetry_ptc_slots,
            Some(SlotPositions(vec![4, 6]))
        );
    }

    #[test]
    fn the_telemetry_client_name_needs_a_clickhouse_url() {
        if std::env::var_os("ETHLAMBDA_TELEMETRY_CLICKHOUSE_URL").is_none() {
            let mut args = beacon_args();
            args.extend(["--telemetry.client-name", "x"]);
            let err = try_parse_from(args).expect_err("a client name needs a URL");
            assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        }

        let mut args = beacon_args();
        args.extend([
            "--telemetry.clickhouse-url",
            "http://u:p@127.0.0.1:8123/?database=default",
            "--telemetry.client-name",
            "x",
        ]);
        let beacon = parse_beacon(args);
        let url = beacon
            .common
            .telemetry_clickhouse_url
            .expect("the URL parses")
            .into_inner();
        assert_eq!(url.username(), "u");
        assert_eq!(beacon.common.telemetry_client_name.as_deref(), Some("x"));
    }

    /// `reqwest::Url`'s `Debug` prints the password, and the options derive
    /// `Debug`.
    #[test]
    fn the_clickhouse_url_keeps_its_credentials_out_of_debug() {
        let mut args = beacon_args();
        args.extend([
            "--telemetry.clickhouse-url",
            "http://user:hunter2@clickhouse.example:8123/?database=secret_db",
        ]);
        let beacon = parse_beacon(args);
        let debug = format!("{beacon:?}");
        for secret in ["hunter2", "user:", "secret_db"] {
            assert!(!debug.contains(secret), "Debug leaked {secret}: {debug}");
        }
        assert!(debug.contains("clickhouse.example"));
    }

    /// Only the HTTP interface is spoken, so another scheme is a startup
    /// error rather than endless insert failures, and the message does not
    /// echo the value, which may hold a password.
    #[test]
    fn the_clickhouse_url_must_be_http_and_errors_do_not_echo_it() {
        for raw in [
            "tcp://user:hunter2@127.0.0.1:9000",
            "http://user:hunter2@host:notaport",
        ] {
            let mut args = beacon_args();
            args.extend(["--telemetry.clickhouse-url", raw]);
            let err = try_parse_from(args).expect_err("must be refused");
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
            let shown = err.to_string();
            assert!(
                !shown.contains("hunter2"),
                "error echoed the value: {shown}"
            );
        }
        let mut args = beacon_args();
        args.extend(["--telemetry.clickhouse-url", "https://127.0.0.1:8443"]);
        parse_beacon(args);
    }

    /// The invariant `From<BeaconOptions>`'s `unreachable!` rests on. Each
    /// flag `requires` the other, so a half-configured Engine API is a usage
    /// error out of the parser rather than a panic several frames later.
    ///
    /// Replaces `an_endpoint_without_a_secret_is_refused`, which pinned that
    /// panic. Same invariant, checked one layer earlier and over both halves
    /// rather than one.
    #[test]
    fn execution_flags_come_as_a_pair() {
        for half in [
            vec!["--execution-endpoint", "http://127.0.0.1:8551"],
            vec!["--execution-jwt-secret", "jwt.hex"],
        ] {
            let mut args = beacon_args();
            args.extend_from_slice(&half);
            let err = try_parse_from(args).expect_err("one half alone must not parse");
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::MissingRequiredArgument,
                "a missing pair is a usage error, not a panic: {err}"
            );
        }

        let mut args = beacon_args();
        args.extend_from_slice(&[
            "--execution-endpoint",
            "http://127.0.0.1:8551",
            "--execution-jwt-secret",
            "jwt.hex",
        ]);
        let beacon = parse_beacon(args);
        assert!(beacon.execution_endpoint.is_some());
        assert!(beacon.execution_jwt_secret.is_some());
    }

    /// An endpoint replaces the embedded client, so a flag that configures the
    /// embedded one alongside it is refused rather than ignored. The pair
    /// alone still parses (above), defaulted `--ethrex.http-addr` and all.
    #[cfg(feature = "include-ethrex")]
    #[test]
    fn ethrex_flags_conflict_with_an_execution_endpoint() {
        let mut args = beacon_args();
        args.extend_from_slice(&[
            "--execution-endpoint",
            "http://127.0.0.1:8551",
            "--execution-jwt-secret",
            "jwt.hex",
            "--ethrex.http-port",
            "8545",
        ]);
        let err = try_parse_from(args).expect_err("--ethrex.* with an endpoint must not parse");
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "an embedded-client flag beside an endpoint is a usage error: {err}"
        );
    }

    #[test]
    fn the_execution_flags_are_absent_by_default() {
        let beacon = parse_beacon(beacon_args());

        assert!(beacon.execution_endpoint.is_none());
        assert!(beacon.execution_jwt_secret.is_none());
        assert_eq!(
            beacon.mainnet.safe_slots_to_import_optimistically,
            SAFE_SLOTS_TO_IMPORT_OPTIMISTICALLY
        );
    }

    #[test]
    fn the_builder_is_off_by_default() {
        let beacon = parse_beacon(beacon_args());

        assert_eq!(beacon.mainnet.builder, None);
        assert_eq!(beacon.mainnet.builder_header_timeout, 1000);
    }

    #[test]
    fn the_builder_flags_parse() {
        let mut args = beacon_args();
        args.extend([
            "--builder",
            "http://127.0.0.1:18550",
            "--builder-header-timeout",
            "750",
        ]);

        let options: Options = parse_beacon(args).into();

        match options.network {
            Network::Mainnet { mainnet, .. } => {
                assert_eq!(mainnet.builder.as_deref(), Some("http://127.0.0.1:18550"));
                assert_eq!(mainnet.builder_header_timeout, 750);
            }
            other => panic!("expected the mainnet network, got {other:?}"),
        }
    }

    #[test]
    fn the_fallback_flags_parse_and_default_to_lighthouses() {
        let beacon = parse_beacon(beacon_args());
        assert_eq!(beacon.mainnet.builder_fallback_skips, 3);
        assert_eq!(beacon.mainnet.builder_fallback_skips_per_epoch, 8);
        assert_eq!(beacon.mainnet.builder_fallback_epochs_since_finalization, 3);

        let mut args = beacon_args();
        args.extend([
            "--builder",
            "http://127.0.0.1:18550",
            "--builder-fallback-skips",
            "5",
            "--builder-fallback-skips-per-epoch",
            "12",
            "--builder-fallback-epochs-since-finalization",
            "2",
        ]);
        let beacon = parse_beacon(args);
        assert_eq!(beacon.mainnet.builder_fallback_skips, 5);
        assert_eq!(beacon.mainnet.builder_fallback_skips_per_epoch, 12);
        assert_eq!(beacon.mainnet.builder_fallback_epochs_since_finalization, 2);
    }

    /// `--allow-private-builder-urls` is off unless given, needs no
    /// `--builder` (the builders it concerns come from requests), and is a
    /// beacon flag: `node` refuses it.
    #[test]
    fn private_builder_urls_are_refused_unless_allowed() {
        assert!(
            !parse_beacon(beacon_args())
                .mainnet
                .allow_private_builder_urls
        );

        let mut args = beacon_args();
        args.push("--allow-private-builder-urls");
        assert!(parse_beacon(args).mainnet.allow_private_builder_urls);

        let mut lean = base_args();
        lean.push("--allow-private-builder-urls");
        let err = try_parse_from(lean).expect_err("a beacon-only flag");
        assert!(
            err.to_string().contains("--allow-private-builder-urls"),
            "{err}"
        );
    }

    #[test]
    fn each_fallback_flag_needs_a_builder() {
        for flag in [
            "--builder-fallback-skips",
            "--builder-fallback-skips-per-epoch",
            "--builder-fallback-epochs-since-finalization",
        ] {
            let mut args = beacon_args();
            args.extend([flag, "5"]);
            try_parse_from(args).expect_err(flag);
        }
    }

    #[test]
    fn a_bad_fallback_value_is_refused() {
        for flag in [
            "--builder-fallback-skips",
            "--builder-fallback-skips-per-epoch",
            "--builder-fallback-epochs-since-finalization",
        ] {
            for value in ["-1", "many"] {
                let mut args = beacon_args();
                args.extend(["--builder", "http://127.0.0.1:18550", flag, value]);
                try_parse_from(args).expect_err(flag);
            }
        }
    }

    #[test]
    fn a_zero_header_timeout_is_refused() {
        let mut args = beacon_args();
        args.extend([
            "--builder",
            "http://127.0.0.1:18550",
            "--builder-header-timeout",
            "0",
        ]);

        try_parse_from(args).expect_err("a zero timeout must not parse");
    }

    #[test]
    fn a_header_timeout_needs_a_builder() {
        let mut args = beacon_args();
        args.extend(["--builder-header-timeout", "750"]);

        try_parse_from(args).expect_err("a timeout without a builder must not parse");
    }

    #[test]
    fn a_builder_url_is_checked_while_parsing() {
        for bad in ["not a url", "localhost:18550"] {
            let mut args = beacon_args();
            args.extend(["--builder", bad]);

            let err = try_parse_from(args).expect_err("a bad builder url must not parse");

            assert!(err.to_string().contains("--builder"), "{err}");
        }
    }

    #[test]
    fn redirects_are_off_unless_asked_for() {
        let mut args = beacon_args();
        args.extend(["--builder", "http://127.0.0.1:18550"]);
        assert!(!parse_beacon(args).mainnet.builder_follow_redirects);

        let mut args = beacon_args();
        args.extend([
            "--builder",
            "http://127.0.0.1:18550",
            "--builder-follow-redirects",
        ]);
        assert!(parse_beacon(args).mainnet.builder_follow_redirects);
    }

    #[test]
    fn following_redirects_needs_a_builder() {
        let mut args = beacon_args();
        args.push("--builder-follow-redirects");

        try_parse_from(args).expect_err("following redirects without a builder must not parse");
    }

    #[test]
    fn both_execution_flags_together_pair_into_one_value() {
        let mut args = beacon_args();
        args.extend([
            "--execution-endpoint",
            "http://127.0.0.1:8551",
            "--execution-jwt-secret",
            "jwt.hex",
        ]);

        let options: Options = parse_beacon(args).into();

        match options.network {
            Network::Mainnet {
                execution: Execution::External(execution),
                ..
            } => {
                assert_eq!(execution.endpoint, "http://127.0.0.1:8551");
                assert_eq!(execution.jwt_secret, PathBuf::from("jwt.hex"));
            }
            other => panic!("expected a paired execution client, got {other:?}"),
        }
    }

    /// Without an endpoint, what a beacon node falls back to depends on the
    /// build: the embedded ethrex where it is compiled in, no execution
    /// client otherwise.
    #[test]
    fn no_endpoint_falls_back_to_the_build_default() {
        let options: Options = parse_beacon(beacon_args()).into();

        let Network::Mainnet { execution, .. } = options.network else {
            panic!("the beacon argv must resolve to the beacon chain");
        };
        #[cfg(feature = "include-ethrex")]
        assert!(matches!(execution, Execution::Embedded(_)), "{execution:?}");
        #[cfg(not(feature = "include-ethrex"))]
        assert!(matches!(execution, Execution::None), "{execution:?}");
    }

    #[cfg(feature = "include-ethrex")]
    #[test]
    fn ethrex_flags_parse_on_the_beacon_command() {
        let mut args = beacon_args();
        args.extend(["--ethrex.http-port", "8545", "--ethrex.syncmode", "full"]);

        let beacon = parse_beacon(args);
        assert_eq!(beacon.ethrex.http_port, Some(8545));
        assert!(beacon.ethrex.syncmode.is_some());
    }

    #[cfg(feature = "include-ethrex")]
    #[test]
    fn an_embedded_port_clashing_with_ours_is_refused() {
        let mut args = beacon_args();
        args.extend(["--ethrex.http-port", "5052"]);
        let beacon = parse_beacon(args);
        let config = beacon
            .ethrex
            .resolve(std::path::Path::new("/data"), "mainnet")
            .expect("mainnet resolves");

        let err = beacon
            .common
            .validate_embedded_ports(true, SWARM_IP, &config)
            .expect_err("--ethrex.http-port 5052 is the default --api-port");
        assert!(err.to_string().contains("--api-port"), "{err}");
    }

    #[cfg(feature = "include-ethrex")]
    #[test]
    fn embedded_ports_clashing_with_each_other_are_refused() {
        let mut args = beacon_args();
        args.extend(["--ethrex.http-port", "30303"]);
        let beacon = parse_beacon(args);
        let config = beacon
            .ethrex
            .resolve(std::path::Path::new("/data"), "mainnet")
            .expect("mainnet resolves");

        let err = beacon
            .common
            .validate_embedded_ports(true, SWARM_IP, &config)
            .expect_err("--ethrex.http-port 30303 is ethrex's default p2p port");
        assert!(err.to_string().contains("--ethrex.p2p-port"), "{err}");
    }

    /// The address `run_node` binds the swarm and discv5 at.
    #[cfg(feature = "include-ethrex")]
    const SWARM_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);

    #[cfg(feature = "include-ethrex")]
    fn resolve_ethrex(beacon: &BeaconOptions) -> ethlambda_ethrex::EthrexConfig {
        beacon
            .ethrex
            .resolve(std::path::Path::new("/data"), "mainnet")
            .expect("mainnet resolves")
    }

    #[cfg(feature = "include-ethrex")]
    #[test]
    fn one_port_on_two_distinct_addresses_is_no_clash() {
        let mut args = beacon_args();
        args.extend([
            "--http-address",
            "127.0.0.1",
            "--ethrex.http-addr",
            "127.0.0.2",
            "--ethrex.http-port",
            "5052",
        ]);
        let beacon = parse_beacon(args);

        beacon
            .common
            .validate_embedded_ports(true, SWARM_IP, &resolve_ethrex(&beacon))
            .expect("127.0.0.1:5052 and 127.0.0.2:5052 are different sockets");
    }

    #[cfg(feature = "include-ethrex")]
    #[test]
    fn a_wildcard_on_either_side_still_clashes() {
        for (ours, theirs) in [("0.0.0.0", "127.0.0.2"), ("127.0.0.1", "0.0.0.0")] {
            let mut args = beacon_args();
            args.extend([
                "--http-address",
                ours,
                "--ethrex.http-addr",
                theirs,
                "--ethrex.http-port",
                "5052",
            ]);
            let beacon = parse_beacon(args);

            let err = beacon
                .common
                .validate_embedded_ports(true, SWARM_IP, &resolve_ethrex(&beacon))
                .expect_err("a wildcard bind covers the other address");
            assert!(
                err.to_string().contains("--api-port"),
                "{ours} {theirs}: {err}"
            );
        }
    }

    #[cfg(feature = "include-ethrex")]
    #[test]
    fn which_bind_addresses_overlap() {
        let ip = |text: &str| Some(text.parse::<IpAddr>().unwrap());

        assert!(addresses_may_overlap(ip("127.0.0.1"), ip("127.0.0.1")));
        assert!(!addresses_may_overlap(ip("127.0.0.1"), ip("127.0.0.2")));
        assert!(addresses_may_overlap(ip("0.0.0.0"), ip("10.0.0.1")));
        assert!(!addresses_may_overlap(ip("0.0.0.0"), ip("::1")));
        assert!(addresses_may_overlap(ip("::"), ip("127.0.0.1")));
        assert!(addresses_may_overlap(ip("::"), ip("0.0.0.0")));
        assert!(addresses_may_overlap(
            ip("::ffff:127.0.0.1"),
            ip("127.0.0.1")
        ));
        assert!(addresses_may_overlap(None, ip("127.0.0.1")));
    }

    #[cfg(feature = "include-ethrex")]
    #[test]
    fn default_embedded_ports_do_not_clash() {
        let beacon = parse_beacon(beacon_args());
        let config = beacon
            .ethrex
            .resolve(std::path::Path::new("/data"), "mainnet")
            .expect("mainnet resolves");

        beacon
            .common
            .validate_embedded_ports(true, SWARM_IP, &config)
            .expect("defaults are disjoint");
    }
}
