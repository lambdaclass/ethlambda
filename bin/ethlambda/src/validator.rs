//! `ethlambda validator`: the beacon-chain validator client.
//!
//! It talks to a beacon node over the standard REST Beacon API, so it runs
//! against any conformant node. The one thing it takes from the rest of this
//! binary is `--network`'s resolution, the same `network` module `ethlambda
//! beacon` resolves its own `--network` with.

use std::path::PathBuf;

use ethlambda_types::beacon::primitives::{Bytes32, ExecutionAddress, H160};
use ethlambda_validator::beacon_node::Genesis;
use ethlambda_validator::beacon_node::fallback::BroadcastTopic;
use ethlambda_validator::chain_check::{ChainId, ExpectedNetwork};
use ethlambda_validator::graffiti_file::GraffitiFile;
use ethlambda_validator::proposer_settings::{GRAFFITI_BYTES, graffiti_from_text};
use ethlambda_validator::{BuilderProposals, ValidatorConfig};
use eyre::WrapErr as _;
use tokio::sync::oneshot;
use tracing::info;

use crate::network::{NetworkSource, NetworkSpec};
use crate::shutdown::ShutdownSignals;

/// An execution address is exactly this wide.
const ADDRESS_BYTES: usize = 20;

#[derive(Debug, clap::Args)]
pub(crate) struct ValidatorOptions {
    /// Base URL(s) of the beacon node's HTTP API (e.g. http://localhost:5052).
    ///
    /// Several may be supplied, comma-separated or by repeating the flag. Each
    /// is asked whether it is syncing once a slot and ranked by the answer
    /// (synced, then optimistic or with its execution client offline, then
    /// syncing or more than 8 slots behind, then failing), the order given
    /// breaking ties, and the first that answers is used, so the order is a
    /// preference, not a load-balancing policy.
    #[arg(long, value_delimiter = ',', required = true)]
    pub(crate) beacon_nodes: Vec<String>,

    /// The network every beacon node must be on: a built-in name (`mainnet`,
    /// `sepolia`, `hoodi`, `plataberget`) or a path to a directory of
    /// published network files, as `ethlambda beacon --network` takes.
    ///
    /// Optional, with no default. Without it the client runs on the chain of
    /// the first beacon node that answers. With it, a node whose preset,
    /// genesis, slot duration or genesis fork version differs from the
    /// network's is never used. Startup fails once every configured node has
    /// answered and none is on the network, and waits while one has not
    /// answered. A directory is resolved whole, as for `beacon`: its
    /// `genesis.ssz` is decoded and its bootnodes file read.
    ///
    /// The fork schedule still comes from the beacon nodes. One that differs
    /// from this network's config is warned about once an epoch, never
    /// refused, so a fork the network schedules or moves needs the beacon
    /// nodes upgraded for the client to follow it. Nor does it pick which
    /// node the client starts from: this binary's copy of the network's
    /// config may be the stale side.
    #[arg(long)]
    pub(crate) network: Option<String>,

    /// Signed messages to send to every beacon node at once rather than to
    /// the first that accepts them, comma-separated: `attestations`
    /// (attestations, aggregates, payload attestations), `blocks` (blocks
    /// and envelopes; never a blinded block), `sync-committee` (messages and
    /// contributions), `subscriptions` (always sent to every node, accepted
    /// for Lighthouse compatibility), `none` (also accepted for Lighthouse
    /// compatibility, changing nothing). None by default.
    #[arg(long, value_delimiter = ',')]
    pub(crate) broadcast: Vec<BroadcastTopic>,

    /// Directory holding the EIP-2335 keystores, the ERC-8519 (leanXMSS)
    /// keystores and `validator_definitions.yml`. Without that file,
    /// keystores in the Lighthouse layout (`<0xpubkey>/voting-keystore.json`,
    /// password in `--secrets-dir/<0xpubkey>`) and leanXMSS keystores in the
    /// flat Teku layout (`<0xpubkey>.json`, password in
    /// `--secrets-dir/<0xpubkey>.txt`) are discovered and the file is written.
    #[arg(long)]
    pub(crate) validators_dir: PathBuf,

    /// Directory holding one password file per keystore.
    #[arg(long)]
    pub(crate) secrets_dir: PathBuf,

    /// Directory holding eth2-val-tools' `pq-keys` key files for the
    /// leanXMSS keys (`<fingerprint>-<chain>-validator.{json,bin,xmss,vrf}`):
    /// the ranges the keys were built over and their tree caches, which load
    /// a key without building it. Repeatable, searched in order before
    /// `--validators-dir`, its parent and each keystore's own directories.
    /// A key whose files are found nowhere is built over every leaf and
    /// slot, which takes hours.
    #[arg(long)]
    pub(crate) pq_key_files_dir: Vec<PathBuf>,

    /// URL (read by HTTP range requests) or path of a file of precomputed
    /// leanXMSS tree caches, one record per account at `account * size`, as
    /// eth2-val-tools' `.xmss` file lays them out: ethereum-package's
    /// `xmss_cache_url`. A key whose key files hold no cache loads from its
    /// record instead of being built, when the file's range is the one its
    /// key files name. A record is checked against the seed and the public
    /// key as a key file's is; one that does not load is built around.
    #[arg(long)]
    pub(crate) xmss_cache_url: Option<String>,

    /// URL (read by HTTP range requests) or path of a file of precomputed VRF
    /// roots and caches, one record per account, as eth2-val-tools' `.vrf`
    /// file lays them out: ethereum-package's `vrf_state_url`. A key whose
    /// key files hold no VRF cache loads its tree from its record, and key
    /// files that name no VRF slots (`pq-keys --vrf=false`, as
    /// ethereum-package runs it) take the file's range: without this flag
    /// such a key is refused, since the range its registered VRF root is over
    /// is not known.
    #[arg(long)]
    pub(crate) vrf_state_url: Option<String>,

    /// Bind address for the metrics and keymanager servers.
    #[arg(long, default_value = "127.0.0.1")]
    pub(crate) http_address: std::net::IpAddr,

    /// Port for the keymanager API. Only bound with `--enable-keymanager`.
    #[arg(long, default_value = "5062")]
    pub(crate) keymanager_port: u16,

    /// File holding the keymanager API's bearer token, read in place of
    /// `api-token.txt` in `--validators-dir`. Only read with
    /// `--enable-keymanager`; set without it, startup warns.
    ///
    /// Never written or created: a missing file, or one holding fewer than 16
    /// characters once trimmed or a character an `Authorization` header
    /// cannot carry (anything but visible ASCII, spaces and tabs), stops the
    /// client at startup rather than being replaced with a generated token.
    #[arg(long)]
    pub(crate) keymanager_token_file: Option<PathBuf>,

    /// Port for the Prometheus metrics server.
    #[arg(long, default_value = "5064")]
    pub(crate) metrics_port: u16,

    /// Text to put in the graffiti field of every block this client proposes,
    /// unless the keymanager API gives a validator its own. Cannot be given
    /// with `--graffiti-file`, as in Lighthouse.
    ///
    /// At most 32 bytes once encoded as UTF-8, right-padded with zeros.
    /// Consensus never reads it.
    ///
    /// Unset by default, and then a block request carries no graffiti and the
    /// beacon node applies its own default. An ethlambda beacon node appends
    /// its own and its execution client's codes and commits to whatever the
    /// graffiti is, and an absent one is empty there, so the block still names
    /// both clients; other beacon nodes apply their own policy.
    #[arg(long)]
    pub(crate) graffiti: Option<String>,

    /// A file of per-validator graffiti, read again before every proposal:
    /// `default: <text>` and `<0xpubkey>: <text>` lines, Lighthouse's format.
    ///
    /// Read ahead of the keymanager API's per-validator graffiti: the file's
    /// line for a validator wins, then its `default` line, then the
    /// validator's own. Cannot be given with `--graffiti`, as in Lighthouse. A
    /// file that does not parse refuses startup; once running, a bad read logs
    /// a warning and the validator's own graffiti applies, else none.
    #[arg(long, conflicts_with = "graffiti")]
    pub(crate) graffiti_file: Option<PathBuf>,

    /// Execution address to receive block rewards from blocks this client
    /// proposes, as `0x`-prefixed hex, for every validator the keymanager API
    /// gives no address of its own.
    ///
    /// Optional, and it should not be. Without it the beacon node picks an
    /// address of its own, which will not be yours, and every block this client
    /// proposes pays its execution-layer rewards there. It stays optional
    /// because a client running only attester duties has no use for it, and
    /// startup warns loudly when it is absent.
    #[arg(long)]
    pub(crate) suggested_fee_recipient: Option<String>,

    /// The gas limit every validator targets, unless the keymanager API gives
    /// it its own.
    ///
    /// Before gloas it goes into builder registrations (with
    /// `--builder-proposals`). From gloas it goes into the proposer
    /// preferences, published for every proposal, and the beacon node builds
    /// this client's own payloads toward it too.
    ///
    /// Without it, the gas limit is the one the network's `GAS_LIMIT_SCHEDULE`
    /// (read off the beacon node's `/eth/v1/config/spec`) names for the
    /// proposal's epoch, and 60000000 for an epoch it names none, or when the
    /// node does not serve the key.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) gas_limit: Option<u64>,

    /// Serve the keymanager API: keystores, remote keys, plus each validator's
    /// own fee recipient, graffiti and gas limit.
    ///
    /// Off by default because it mutates key material. It binds to
    /// `--http-address` with bearer-token auth; a deployment that exposes it
    /// beyond localhost must front it with TLS.
    #[arg(long, default_value = "false")]
    pub(crate) enable_keymanager: bool,

    /// Base URL of a Web3Signer remote signer (e.g. https://signer:9000),
    /// the default for remote keys imported through the keymanager API's
    /// `POST /eth/v1/remotekeys` without a `url` of their own.
    ///
    /// Optional: a remote key may name its own signer in that request or in
    /// `validator_definitions.yml`, and local keystores never need one.
    #[arg(long)]
    pub(crate) web3signer_url: Option<String>,

    /// Propose builder blocks before gloas: register each validator with the
    /// beacon node's builder and accept a blinded block when the builder's bid
    /// wins. Requires a beacon node started with a builder (ethlambda:
    /// `--builder`). The registrations and blinded blocks are fulu and earlier
    /// only. From gloas the builder market works through proposer
    /// preferences and p2p bids, and those compete with the local payload
    /// with or without this flag (see `--builder-boost-factor`).
    #[arg(long, default_value = "false")]
    pub(crate) builder_proposals: bool,

    /// How a builder's bid is weighed against the local payload: the local
    /// payload wins iff `local >= factor * bid / 100`. 100 compares them as
    /// they are; 0 prefers the local payload unless it cannot be built.
    ///
    /// From gloas it weighs the pooled p2p bids in `produceBlockV4`, with or
    /// without `--builder-proposals`. Before gloas it is sent only with
    /// `--builder-proposals`; without it the factor is 0.
    #[arg(
        long,
        default_value = "100",
        conflicts_with_all = ["prefer_builder_proposals", "self_build_only"]
    )]
    pub(crate) builder_boost_factor: u64,

    /// Take the builder's block whenever there is a valid bid: this client
    /// sends `builder_boost_factor = u64::MAX`. The beacon node still keeps
    /// its local payload when its execution client sets
    /// `shouldOverrideBuilder`. From gloas with or without
    /// `--builder-proposals`; before gloas only with it.
    #[arg(long, default_value = "false", conflicts_with = "self_build_only")]
    pub(crate) prefer_builder_proposals: bool,

    /// The smallest builder bid, in gwei, a gloas block may be built on: the
    /// beacon node takes no p2p bid whose value plus execution payment is
    /// below it, however the boost factor weighs it.
    ///
    /// Sent as `produceBlockV4`'s `min_bid`, so gloas only. A bid floor
    /// matters most with `--prefer-builder-proposals`, which otherwise takes
    /// a 1-gwei bid over the local payload. `0` sets no floor.
    ///
    /// Taken with or without `--builder-proposals`, as the boost factor is.
    #[arg(long, default_value_t = 0, conflicts_with = "self_build_only")]
    pub(crate) builder_min_bid: u64,

    /// Never sign a block built on a builder's payload. From gloas each block
    /// request asks for no bid (factor 0, `min_bid` `2^64 - 1`), and a block
    /// whose bid names a builder anyway is refused before slashing protection
    /// records the slot. When the beacon node cannot build the payload
    /// itself, the slot is missed rather than built on a bid. Lodestar's
    /// `executiononly`.
    ///
    /// Before gloas nothing changes: a builder's payload comes only as a
    /// blinded block, which this client refuses without
    /// `--builder-proposals`. Conflicts with every flag that lets a builder
    /// in: `--builder-proposals`, the factor, the preference and
    /// `--builder-min-bid`.
    #[arg(long, default_value = "false", conflicts_with = "builder_proposals")]
    pub(crate) self_build_only: bool,

    /// Register every loaded key that has no slashing-protection record,
    /// instead of refusing to start.
    ///
    /// DANGEROUS. Use it only for keys that are brand new, or that have signed
    /// nothing anywhere for at least two epochs. A key is registered as never
    /// having signed, so nothing here stops it from signing again what it
    /// signed elsewhere a moment ago; and two idle epochs rule out a double
    /// vote, not a surround of an older vote, which only the key's own history
    /// can. Keys that already have a record keep it, so the flag never lowers
    /// one; remove it once the keys are registered.
    #[arg(long, default_value = "false")]
    pub(crate) init_slashing_protection: bool,

    /// The first leaf no leanXMSS signature was made at yet, for the leaf
    /// records `--init-slashing-protection` starts.
    ///
    /// Without it a new record starts at the leaf after the first of the
    /// key's range, the first being where eth2-val-tools signs a
    /// registration's proof of possession. Give it when that proof was signed
    /// at a later leaf, or the key signed under another client: a leaf that
    /// signs two messages exposes the key. One value for every key whose
    /// record is started, so it must be past the highest leaf any of them
    /// used. Refused before the second leaf of a key's range and after one
    /// past its last.
    ///
    /// Also what takes on a key whose slashing-protection history holds blocks
    /// or attestations but no leaf watermark, as another client's interchange
    /// leaves it: both of its records then start here, which must be at or
    /// past its leaf record's next leaf. A key whose records agree keeps them.
    #[arg(long, requires = "init_slashing_protection")]
    pub(crate) pq_first_unused_leaf: Option<u64>,

    /// Load leanXMSS keys whose ERC-8519 keystore records fewer than all
    /// `2^32` leaves or VRF slots (`xmss_log_lifetime`, `vrf_log_lifetime`).
    ///
    /// For development networks, whose keys are shortened to be quick to
    /// make. Without it such a keystore is refused, and with it one for
    /// mainnet, Hoodi, Sepolia or Holesky still is. Keystores of the earlier
    /// ERC-8519 formats record no range, and load without it.
    #[arg(long, default_value = "false")]
    pub(crate) allow_devnet_pruning: bool,

    /// Doppelganger protection: sign no attestation or block for a validator
    /// until the beacon node has seen it stay silent for a full epoch, and
    /// stop if it sees one of them act meanwhile, since that is another
    /// client running the same key.
    ///
    /// Applies at every start and to every key the keymanager API imports.
    /// The price is two to three epochs of missed attestations each time; at
    /// genesis keys sign at once. Needs a beacon node serving
    /// `/eth/v1/validator/liveness`.
    #[arg(long, default_value = "false")]
    pub(crate) enable_doppelganger_protection: bool,

    /// Distributed validator mode, for keys that are shares behind
    /// middleware such as Obol Charon: whether a validator aggregates
    /// attestations or sync committee contributions is decided by the
    /// combined selection proofs the middleware returns, not by this
    /// client's own. `--beacon-nodes` must then point at the middleware.
    ///
    /// Refused with `--enable-doppelganger-protection`: the cluster's other
    /// operators keep the validator live, so the check would stop this client.
    #[arg(
        long,
        default_value = "false",
        conflicts_with = "enable_doppelganger_protection"
    )]
    pub(crate) distributed: bool,

    /// Stop when the chain reports one of the loaded validators slashed, and
    /// exit with code 3, which a supervisor should be told not to restart on
    /// (systemd: `RestartPreventExitStatus=3`).
    ///
    /// Without it a slashed key is logged at error, counted in
    /// `ethlambda_validator_validators_slashed` and given no more proposer,
    /// attester or attestation aggregation duties (its sync committee and
    /// payload timeliness committee duties go on; a leanXMSS key gets no duty
    /// at all), while the other keys go on. A slashing usually means the setup
    /// is broken (a key running in a second place, slashing protection
    /// bypassed, a leaked key), and the keys that share it are next: do not
    /// restart until the cause is found.
    #[arg(long, default_value = "false")]
    pub(crate) shut_down_when_slashed: bool,
    /// Read no beacon node's event stream: every attestation and sync
    /// committee message waits for its offset into the slot, and every
    /// payload timeliness committee vote for its deadline, even when the
    /// slot's block or payload has already arrived.
    ///
    /// On by default, the stream lets those duties go out as soon as the
    /// block (or the payload) does. Off is for a beacon node whose stream is
    /// broken, or a proxy in front of it that holds events back.
    #[arg(long, default_value = "false")]
    pub(crate) disable_event_stream: bool,
    /// Measurement events to export over OTLP Logs (`eth.telemetry/0.6`):
    /// `orbit`, this client's PQ proposal duties. Configured through the
    /// standard `OTEL_*` variables (`OTEL_EXPORTER_OTLP_LOGS_*`,
    /// `OTEL_RESOURCE_ATTRIBUTES` with `eth.node.id`, `OTEL_SERVICE_NAME`).
    /// See `docs/telemetry.md`.
    #[arg(long, value_parser = ethlambda_telemetry::pq_events::validator_selectors)]
    pub(crate) telemetry_events: Option<String>,
}

impl ValidatorOptions {
    /// The graffiti bytes, `None` when the flag is absent, or an error naming
    /// the limit if the text is too long.
    ///
    /// Truncating instead would be worse than refusing: the operator asked for
    /// a string, and a silently clipped one appears in every block they
    /// propose, where they are least likely to be looking for it.
    ///
    /// Measured in bytes rather than characters, because that is what the field
    /// holds. A 32-character string of anything outside ASCII does not fit, and
    /// saying so in bytes is the only way the message helps.
    pub(crate) fn graffiti(&self) -> eyre::Result<Option<Bytes32>> {
        let Some(text) = &self.graffiti else {
            return Ok(None);
        };
        let graffiti = graffiti_from_text(text).ok_or_else(|| {
            eyre::eyre!(
                "--graffiti is {} bytes encoded as UTF-8; the field holds {GRAFFITI_BYTES}",
                text.len()
            )
        })?;
        Ok(Some(graffiti))
    }

    /// The configured fee recipient, or `None` if the operator named none.
    ///
    /// Rejected here rather than at first use: a malformed address is a startup
    /// mistake, and finding out about it when a proposal duty finally arrives,
    /// possibly days later, is the worst possible time.
    pub(crate) fn suggested_fee_recipient(&self) -> eyre::Result<Option<ExecutionAddress>> {
        let Some(text) = &self.suggested_fee_recipient else {
            return Ok(None);
        };
        let digits = text.strip_prefix("0x").unwrap_or(text);
        let bytes = hex::decode(digits)
            .map_err(|err| eyre::eyre!("--suggested-fee-recipient is not hex: {err}"))?;
        let bytes: [u8; ADDRESS_BYTES] = bytes.try_into().map_err(|got: Vec<u8>| {
            eyre::eyre!(
                "--suggested-fee-recipient is {} bytes, expected {ADDRESS_BYTES}",
                got.len()
            )
        })?;
        Ok(Some(H160(bytes)))
    }

    /// The builder configuration these flags describe, or `None` when builder
    /// proposals are off.
    pub(crate) fn builder(&self) -> Option<BuilderProposals> {
        self.builder_proposals.then_some(BuilderProposals {
            boost_factor: self.boost_factor(),
        })
    }

    /// The boost factor these flags describe: `u64::MAX` with
    /// `--prefer-builder-proposals`, `--builder-boost-factor` otherwise (100
    /// unless given). Before gloas it is sent only with builder proposals;
    /// from gloas, with or without them.
    ///
    /// `--prefer-builder-proposals` wins over the factor by construction:
    /// clap refuses the two together, so at most one is ever set.
    pub(crate) fn boost_factor(&self) -> u64 {
        if self.prefer_builder_proposals {
            u64::MAX
        } else {
            self.builder_boost_factor
        }
    }

    /// Resolve `--network`, or `None` when it is absent.
    ///
    /// Must run before anything reads a preset value: resolving selects the
    /// network's preset, as it does for `ethlambda beacon`, and the client
    /// later refuses to start if a read froze one first
    /// (`require_unread_preset`).
    pub(crate) fn network(&self) -> eyre::Result<Option<ExpectedNetwork>> {
        let Some(value) = &self.network else {
            return Ok(None);
        };
        let spec = NetworkSpec::parse(value)?;
        let source = NetworkSource::resolve(&spec)
            .wrap_err_with(|| format!("failed to resolve --network {value}"))?;
        let genesis = source.genesis();
        // A directory's `config.yaml` may omit `CONFIG_NAME`; the flag's value
        // then names the network in logs and errors instead of nothing.
        let name = match source.name() {
            "" => value.clone(),
            name => name.to_string(),
        };
        Ok(Some(ExpectedNetwork {
            name,
            chain: ChainId {
                genesis: Genesis {
                    genesis_time: genesis.genesis_time,
                    genesis_validators_root: genesis.genesis_validators_root,
                },
                config: source.config().clone(),
                blob_limits: None,
            },
        }))
    }

    /// Reject a port clash before anything binds, the way the node's own
    /// options do.
    pub(crate) fn validate_ports(&self) -> eyre::Result<()> {
        if self.enable_keymanager && self.keymanager_port == self.metrics_port {
            eyre::bail!(
                "--keymanager-port and --metrics-port are both {}; they must differ",
                self.keymanager_port
            );
        }
        Ok(())
    }
}

/// Run the client until it stops, and exit with the code its reason has, when
/// it has one of its own.
///
/// Only a slashed key under `--shut-down-when-slashed` has one (see
/// [`exit_code`]). Any other failure is returned, for `main` to report and
/// exit with 1, as every sub-command's is.
pub(crate) fn run(options: ValidatorOptions) -> eyre::Result<()> {
    let stopped = run_on_own_runtime(options);
    if let Err(err) = &stopped
        && let Some(code) = exit_code(err)
    {
        // Reported as `main` would report it, since `exit` never returns to
        // `main`. The runtime is already shut down by now.
        eprintln!("Error: {err:?}");
        std::process::exit(code);
    }
    stopped
}

/// The exit code `err` stops the process with, when it has one other than
/// the 1 every failure exits with: [`ethlambda_validator::slashed::EXIT_CODE`]
/// for a slashed key under `--shut-down-when-slashed`.
fn exit_code(err: &eyre::Report) -> Option<i32> {
    let slashed = matches!(
        err.downcast_ref::<ethlambda_validator::Error>(),
        Some(ethlambda_validator::Error::ValidatorSlashed { .. })
    );
    slashed.then_some(ethlambda_validator::slashed::EXIT_CODE)
}

/// Boot its own tokio runtime and run until the process is stopped.
///
/// `main` stays synchronous, the same way it does for the `node` sub-command:
/// each sub-command picks its own concurrency model rather than being forced
/// onto one runtime shared with the others.
///
/// SIGINT and SIGTERM are listened for from the first line on
/// ([`listen_for_stop`]). During startup either one ends the process at once;
/// from then on it stops the client cleanly (see `ethlambda_validator::run`),
/// and three more end it at once, as they end the node
/// ([`ShutdownSignals::force_exit_on_repeats`]).
///
/// The runtime is built here rather than by `#[tokio::main]` so its teardown
/// is bounded (see [`RUNTIME_SHUTDOWN`]).
fn run_on_own_runtime(options: ValidatorOptions) -> eyre::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .wrap_err("failed to start the tokio runtime")?;
    let ran = runtime.block_on(run_client(options));
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN);
    ran
}

/// How long the runtime's teardown waits for what is still running on its
/// threads once the client has returned.
///
/// Dropping the runtime would wait with no limit: for a worker still in a
/// keymanager import's synchronous decryption after the client's own drain
/// gave up on it, or for a slashing-protection write stuck on a slow disk.
/// Neither signal could end the process meanwhile. Their handlers stay
/// installed for the life of the process, and the tasks that read them, the
/// repeat counter among them, go with the runtime. What still runs here, the
/// client has already given up on (see `ethlambda_validator::run`). A record
/// write cut here leaves the previous file, since the new one is renamed into
/// place, and that write takes milliseconds when the disk answers.
const RUNTIME_SHUTDOWN: std::time::Duration = std::time::Duration::from_secs(2);

/// [`run_on_own_runtime`]'s body, on the runtime it builds.
async fn run_client(options: ValidatorOptions) -> eyre::Result<()> {
    // First, so that no point of startup leaves a signal its default action,
    // which for a container's PID 1 is to be ignored.
    let stop = listen_for_stop();
    options.validate_ports()?;
    // The same raise `run_node` makes, and for a like reason: with remote
    // keys every signing request in flight is a socket (capped per signer,
    // see `Web3Signer`), next to the beacon nodes', the metrics server's and
    // the keymanager's. On a default soft limit `connect` starts failing
    // with `EMFILE` once several signers are busy at once, and every
    // signature those requests were for fails with it.
    crate::fd_limit::raise_fd_limit().wrap_err("failed to raise RLIMIT_NOFILE")?;
    let network = options.network()?;
    let graffiti = options.graffiti()?;
    // Checked before anything starts; started once the beacon node names the
    // chain (`ethlambda_validator::run`).
    let measurement = crate::measurement::requested(
        ethlambda_telemetry::pq_events::Role::ValidatorClient,
        options.telemetry_events.as_deref(),
        None,
    )
    .map_err(|err| eyre::eyre!(err))?
    .map(measurement_start);
    // Read once here, so a file every proposal would skip refuses startup,
    // and one read more slowly than a proposal waits for is warned about.
    let graffiti_file = options
        .graffiti_file
        .as_deref()
        .map(GraffitiFile::open)
        .transpose()?;
    let suggested_fee_recipient = options.suggested_fee_recipient()?;
    let builder = options.builder();
    let gloas_boost_factor = options.boost_factor();
    let config = ValidatorConfig {
        beacon_nodes: options.beacon_nodes,
        graffiti,
        graffiti_file,
        suggested_fee_recipient,
        validators_dir: options.validators_dir,
        secrets_dir: options.secrets_dir,
        metrics: std::net::SocketAddr::new(options.http_address, options.metrics_port),
        keymanager: options
            .enable_keymanager
            .then(|| std::net::SocketAddr::new(options.http_address, options.keymanager_port)),
        keymanager_token_file: options.keymanager_token_file,
        web3signer_url: options.web3signer_url,
        gas_limit: options.gas_limit,
        builder,
        builder_min_bid: options.builder_min_bid,
        gloas_boost_factor,
        self_build_only: options.self_build_only,
        init_slashing_protection: options.init_slashing_protection,
        pq_first_unused_leaf: options.pq_first_unused_leaf,
        pq_allow_pruned: options.allow_devnet_pruning,
        pq_key_files_dirs: options.pq_key_files_dir,
        pq_xmss_cache_url: options.xmss_cache_url,
        pq_vrf_state_url: options.vrf_state_url,
        doppelganger_protection: options.enable_doppelganger_protection,
        network,
        broadcast: options.broadcast.into_iter().collect(),
        distributed: options.distributed,
        shut_down_when_slashed: options.shut_down_when_slashed,
        event_stream: !options.disable_event_stream,
        measurement,
    };
    let ran = ethlambda_validator::run(config, || stop.start()).await;
    // After the client's own drain, which closed the duties it served: what
    // is still open closes as interrupted, and the exporter drains.
    ethlambda_telemetry::pq_events::shutdown(MEASUREMENT_FLUSH_TIMEOUT).await;
    ran.map_err(Into::into)
}

/// How long the measurement exporter may take to drain at shutdown.
const MEASUREMENT_FLUSH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The hooks `ethlambda_validator::run` calls: the start once its beacon
/// node has named the chain, and the schedule change each time it adopts
/// another fork schedule.
fn measurement_start(
    requested: crate::measurement::Requested,
) -> ethlambda_validator::MeasurementStart {
    let requested = std::sync::Mutex::new(Some(requested));
    let start = std::sync::Arc::new(move |chain: &ethlambda_validator::MeasurementChain<'_>| {
        let Some(requested) = requested
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        else {
            return Ok(());
        };
        let Some(config) = measured_config(chain) else {
            // Every record names the fork digest it is under. One worked out
            // from other limits would be another chain's, so nothing is
            // measured, and the duties start as they would have.
            tracing::warn!(
                "The beacon node serves no readable BLOB_SCHEDULE and MAX_BLOBS_PER_BLOCK_ELECTRA, \
                 which the fork digest of --telemetry-events is computed from: exporting no event"
            );
            crate::measurement::unmeasured_duties();
            return Ok(());
        };
        let measured = crate::measurement::Chain {
            config: &config,
            genesis_validators_root: chain.genesis_validators_root,
        };
        crate::measurement::start(
            requested,
            &measured,
            false,
            crate::version::client_version(),
        )
    });
    let schedule_changed =
        std::sync::Arc::new(|chain: &ethlambda_validator::MeasurementChain<'_>| {
            // Without the blob limits nothing was started, so nothing follows.
            if let Some(config) = measured_config(chain) {
                crate::measurement::schedule_changed(&crate::measurement::Chain {
                    config: &config,
                    genesis_validators_root: chain.genesis_validators_root,
                });
            }
        });
    ethlambda_validator::MeasurementStart {
        start,
        schedule_changed,
    }
}

/// The chain's configuration with the beacon node's blob limits and the
/// genesis time in place, which its fork digests are computed from. `None`
/// without the limits.
fn measured_config(
    chain: &ethlambda_validator::MeasurementChain<'_>,
) -> Option<ethlambda_types::beacon::config::Config> {
    let mut config = chain.blob_limits?.applied_to(chain.config.clone());
    config.genesis_time = chain.genesis_time;
    Some(config)
}

/// Listen for SIGINT and SIGTERM from here on, and return what makes the
/// `stop` argument of `ethlambda_validator::run`.
///
/// A task of its own waits for the first signal. What it does with it
/// depends on whether the client's startup is done, which the client marks
/// by calling `stop` (see [`Handoff`]):
///
/// - During startup, it ends the process at once, with exit code 0. Nothing
///   needs draining yet: no duty has run, so nothing is signed, and the
///   keymanager has taken no request; the client is still decrypting its
///   keystores or first asking its beacon node for the chain. Ending there
///   is what the signal's default action did outside a container, and still
///   does for the node until it has started (see the `shutdown` module). As
///   a container's PID 1, where the default action is to ignore the signal,
///   it is what lets `docker stop` work during startup.
/// - After, it hands the signal to the future `stop` returned: the client
///   finishes the work in flight and returns `Ok(())`. Three more signals end
///   the process with exit code 1
///   ([`ShutdownSignals::force_exit_on_repeats`]).
///
/// The task ends the process itself, rather than `run_client` racing startup
/// against the signal: startup decrypts the keystores inline, so the client
/// polls nothing until that is done. The task runs meanwhile on a worker
/// thread of this multi-threaded runtime, since the client blocks only the
/// main one.
fn listen_for_stop() -> Start {
    let mut signals = ShutdownSignals::listen();
    let (start, handoff) = Handoff::new();
    tokio::spawn(async move {
        if let Some(signal) = handoff.route(signals.recv()).await {
            info!(signal, "Shutdown signal received during startup; exiting");
            std::process::exit(0);
        }
        signals.force_exit_on_repeats();
    });
    start
}

/// The client's side of the handoff: what it calls once startup is done.
struct Start {
    mark_started: oneshot::Sender<()>,
    signal: oneshot::Receiver<&'static str>,
}

impl Start {
    /// Mark startup done, so a signal from now on stops the client rather
    /// than ending the process, and return the future the signal resolves.
    fn start(self) -> impl Future<Output = &'static str> {
        let Self {
            mark_started,
            signal,
        } = self;
        let _ = mark_started.send(());
        async move {
            match signal.await {
                Ok(signal) => signal,
                // The listener is gone without handing one on: it ended the
                // process, or the runtime is shutting down.
                Err(_) => std::future::pending().await,
            }
        }
    }
}

/// The signal listener's side of the handoff.
struct Handoff {
    /// Resolves once the client calls [`Start::start`], or drops its
    /// [`Start`] uncalled, which it does when it stops before startup is
    /// done.
    started: oneshot::Receiver<()>,
    /// Where a signal goes once startup is done.
    stop: oneshot::Sender<&'static str>,
}

impl Handoff {
    /// The client's side of the handoff and the listener's.
    fn new() -> (Start, Self) {
        let (mark_started, started) = oneshot::channel();
        let (stop, signal) = oneshot::channel();
        let start = Start {
            mark_started,
            signal,
        };
        (start, Self { started, stop })
    }

    /// Wait for `signal`, and return it if the client's startup is not done,
    /// for the caller to end the process. Once it is, the signal is handed to
    /// the client instead, and `None` is returned.
    ///
    /// A client that dropped its [`Start`] uncalled counts as started: it is
    /// already stopping on an error. Such a signal goes nowhere and is only
    /// logged.
    async fn route(self, signal: impl Future<Output = &'static str>) -> Option<&'static str> {
        let Self { started, stop } = self;
        let mut signal = std::pin::pin!(signal);
        tokio::select! {
            // A start and a signal seen in the same poll count as a start:
            // startup is done by now, so the signal is the client's to
            // drain.
            biased;
            _ = started => {}
            signal = &mut signal => return Some(signal),
        }
        let signal = signal.await;
        let _ = stop.send(signal).inspect_err(|_| {
            info!(
                signal,
                "Shutdown signal received while the client is already stopping"
            )
        });
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(graffiti: &str) -> ValidatorOptions {
        ValidatorOptions {
            beacon_nodes: vec!["http://localhost:5052".to_string()],
            network: None,
            broadcast: Vec::new(),
            validators_dir: PathBuf::from("/tmp/validators"),
            secrets_dir: PathBuf::from("/tmp/secrets"),
            pq_key_files_dir: Vec::new(),
            xmss_cache_url: None,
            vrf_state_url: None,
            http_address: "127.0.0.1".parse().expect("valid address"),
            keymanager_port: 5062,
            keymanager_token_file: None,
            metrics_port: 5064,
            graffiti: Some(graffiti.to_string()),
            graffiti_file: None,
            suggested_fee_recipient: None,
            gas_limit: None,
            enable_keymanager: false,
            web3signer_url: None,
            builder_proposals: false,
            builder_boost_factor: 100,
            prefer_builder_proposals: false,
            builder_min_bid: 0,
            self_build_only: false,
            init_slashing_protection: false,
            pq_first_unused_leaf: None,
            allow_devnet_pruning: false,
            enable_doppelganger_protection: false,
            distributed: false,
            shut_down_when_slashed: false,
            disable_event_stream: false,
            telemetry_events: None,
        }
    }

    /// Parse a command line the way the binary does, so `requires` and
    /// `conflicts_with` are exercised rather than assumed.
    fn parse(extra: &[&str]) -> Result<ValidatorOptions, clap::Error> {
        use clap::Parser as _;

        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            options: ValidatorOptions,
        }
        let base = [
            "ethlambda",
            "--beacon-nodes",
            "http://localhost:5052",
            "--validators-dir",
            "/tmp/v",
            "--secrets-dir",
            "/tmp/s",
        ];
        Cli::try_parse_from(base.iter().chain(extra)).map(|cli| cli.options)
    }

    #[test]
    fn telemetry_events_take_orbit_once() {
        let parsed = parse(&["--telemetry-events", "orbit"]).unwrap();
        assert_eq!(parsed.telemetry_events.as_deref(), Some("orbit"));
        assert_eq!(
            parse(&["--telemetry-events=orbit,orbit"])
                .unwrap()
                .telemetry_events
                .as_deref(),
            Some("orbit")
        );
        assert!(parse(&[]).unwrap().telemetry_events.is_none());
        // Given twice, empty, with whitespace, a wildcard, or a profile this
        // client does not implement: refused before startup.
        for bad in [
            vec!["--telemetry-events=orbit", "--telemetry-events=orbit"],
            vec!["--telemetry-events="],
            vec!["--telemetry-events= orbit"],
            vec!["--telemetry-events=orbit,"],
            vec!["--telemetry-events=*"],
            vec!["--telemetry-events=cl"],
            vec!["--telemetry-events=cl-attestation"],
            vec!["--telemetry-events=cl-ptc"],
            vec!["--telemetry-events=pq"],
            vec!["--telemetry-events=ORBIT"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
        // The vote slot options are the beacon node's.
        assert!(parse(&["--telemetry-attestation-slots=1"]).is_err());
        assert!(parse(&["--telemetry-ptc-slots=1"]).is_err());
    }

    /// The fork digest every record is under comes from the beacon node's blob
    /// limits. Without them the client starts all the same, measuring nothing
    /// and saying so on its own metrics, and asks the node nothing more.
    #[test]
    fn without_the_nodes_blob_limits_no_duty_is_measured() {
        use ethlambda_telemetry::pq_events::{ExportSettings, Protocol, Role, orbit};

        let settings = || {
            let endpoint = "http://127.0.0.1:4317";
            let (node, service) = ("node-a", "ethlambda-vc");
            Ok(ExportSettings::new(endpoint, Protocol::Grpc, node, service))
        };
        let requested = crate::measurement::requested_with(
            Role::ValidatorClient,
            Some("orbit"),
            None,
            settings,
        )
        .unwrap()
        .unwrap();
        let start = measurement_start(requested);
        let started = (start.start)(&ethlambda_validator::MeasurementChain {
            config: &ethlambda_types::beacon::config::Config::active(),
            genesis_time: 0,
            genesis_validators_root: Default::default(),
            blob_limits: None,
        });
        assert_eq!(started, Ok(()));
        assert!(orbit::installed().is_none());
        let metrics = ethlambda_metrics::gather_default_metrics().unwrap();
        for event in ["eth.orbit.duty_scheduled", "eth.orbit.duty_completed"] {
            let series = format!(
                "pq_measurement_observation_losses_total{{event=\"{event}\",reason=\"other\"}} 1"
            );
            assert!(metrics.contains(&series), "{series}");
        }
    }

    /// A signal before the client calls `stop`, so during startup, is
    /// returned for the listener to end the process with, and the client
    /// never hears of it.
    #[tokio::test(start_paused = true)]
    async fn a_signal_during_startup_ends_the_process_instead_of_reaching_the_client() {
        let (start, handoff) = Handoff::new();
        let routed = handoff.route(async { "SIGTERM" }).await;
        assert_eq!(routed, Some("SIGTERM"), "the listener ends the process");
        let heard = tokio::time::timeout(std::time::Duration::from_secs(60), start.start()).await;
        assert!(heard.is_err(), "the client never hears of that signal");
    }

    /// Once the client has called `stop`, which it does when startup is
    /// done, a signal is handed to it to drain, rather than ending the
    /// process.
    #[tokio::test]
    async fn a_signal_once_startup_is_done_is_handed_to_the_client() {
        let (start, handoff) = Handoff::new();
        let (send_signal, signal) = oneshot::channel();
        let signal = async move { signal.await.expect("one is sent") };
        let routed = tokio::spawn(handoff.route(signal));
        let stop = start.start();
        // Sent before the listener has run, so it sees the start and the
        // signal together, which count as a start.
        send_signal.send("SIGINT").expect("the listener waits");
        assert_eq!(stop.await, "SIGINT");
        assert_eq!(routed.await.expect("the listener ends"), None);
    }

    /// A client that drops `stop` uncalled is stopping on an error during
    /// startup, so a signal then does not end the process with exit code 0
    /// in its place.
    #[tokio::test]
    async fn a_signal_once_the_client_dropped_stop_uncalled_does_not_end_the_process() {
        let (start, handoff) = Handoff::new();
        drop(start);
        assert_eq!(handoff.route(async { "SIGTERM" }).await, None);
    }

    /// Unset unless given, so the network's schedule can supply the default.
    #[test]
    fn the_gas_limit_is_unset_by_default_and_takes_any_positive_value() {
        assert_eq!(parse(&[]).expect("parses").gas_limit, None);
        let options = parse(&["--gas-limit", "200000000"]).expect("parses");
        assert_eq!(options.gas_limit, Some(200_000_000));
        parse(&["--gas-limit", "0"]).expect_err("a zero gas limit is a mistake");
    }

    /// From gloas the gas limit is published whether or not builder proposals
    /// are on, so it does not require them.
    #[test]
    fn the_gas_limit_does_not_need_builder_proposals() {
        parse(&["--gas-limit", "30000000"]).expect("parses alone");
    }

    /// Absent, the client takes its chain from the beacon nodes alone, as it
    /// did before the flag existed.
    #[test]
    fn the_network_is_optional() {
        let options = parse(&[]).expect("parses");
        assert_eq!(options.network, None);
        assert_eq!(options.network().expect("nothing to resolve"), None);

        let options = parse(&["--network", "hoodi"]).expect("parses");
        assert_eq!(options.network.as_deref(), Some("hoodi"));
    }

    /// A built-in network resolves to the genesis values and config the
    /// beacon node runs it on, so the two are compared like for like.
    #[test]
    fn a_built_in_network_resolves_to_its_genesis_and_config() {
        let mut options = options("");
        options.network = Some("hoodi".to_string());
        let network = options
            .network()
            .expect("hoodi resolves")
            .expect("a network was named");

        assert_eq!(network.name, "hoodi");
        assert_eq!(network.chain.genesis.genesis_time, 1_742_213_400);
        assert_eq!(
            hex::encode(network.chain.genesis.genesis_validators_root.0),
            "212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f"
        );
        assert_eq!(network.chain.config.preset_base.as_str(), "mainnet");
        assert_eq!(network.chain.config.slot_duration_ms, 12_000);
        assert_eq!(
            network.chain.config.genesis_fork_version,
            [0x10, 0, 0x09, 0x10]
        );
    }

    /// A network directory resolves to its own genesis state and config, and
    /// is named by its `CONFIG_NAME`.
    #[test]
    fn a_network_directory_resolves_to_its_genesis_and_config() {
        let dir = crate::network::dir::tests::complete_dir();
        let mut options = options("");
        options.network = Some(dir.path().display().to_string());
        let network = options
            .network()
            .expect("the directory resolves")
            .expect("a network was named");

        let state = crate::beacon::mainnet_genesis_state().expect("fixture state");
        assert_eq!(network.name, "ethlambda-devnet");
        assert_eq!(network.chain.genesis.genesis_time, state.genesis_time());
        assert_eq!(
            network.chain.genesis.genesis_validators_root,
            state.genesis_validators_root()
        );
        assert_eq!(network.chain.config.preset_base.as_str(), "mainnet");
    }

    /// A directory whose `config.yaml` has no `CONFIG_NAME` is named by the
    /// flag's value, so logs and errors still say which network it is.
    #[test]
    fn a_network_directory_without_a_config_name_is_named_by_its_path() {
        let dir = crate::network::dir::tests::complete_dir();
        let config = dir.path().join("config.yaml");
        let text = std::fs::read_to_string(&config).expect("fixture config");
        let unnamed: String = text
            .lines()
            .filter(|line| !line.starts_with("CONFIG_NAME:"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_ne!(unnamed.len(), text.len(), "the fixture names itself");
        std::fs::write(&config, unnamed).expect("rewrite config");

        let value = dir.path().display().to_string();
        let mut options = options("");
        options.network = Some(value.clone());
        let network = options
            .network()
            .expect("the directory resolves")
            .expect("a network was named");
        assert_eq!(network.name, value);
    }

    #[test]
    fn an_unknown_network_name_is_refused_at_startup() {
        let mut options = options("");
        options.network = Some("hodi".to_string());
        let err = options.network().expect_err("no such network");
        assert!(err.to_string().contains("unknown network"), "{err}");
    }

    /// Without the flag the token stays in `--validators-dir`. With it the path
    /// is taken as given, and, like `--keymanager-port`, accepted without
    /// `--enable-keymanager`, which is what decides whether it is read.
    #[test]
    fn the_keymanager_token_file_is_optional_and_taken_as_given() {
        assert_eq!(parse(&[]).expect("parses").keymanager_token_file, None);

        let flags = [
            "--enable-keymanager",
            "--keymanager-token-file",
            "/tmp/keymanager.txt",
        ];
        let options = parse(&flags).expect("parses");
        let expected = PathBuf::from("/tmp/keymanager.txt");
        assert_eq!(options.keymanager_token_file, Some(expected));

        parse(&flags[1..]).expect("parses without --enable-keymanager");
    }

    #[test]
    fn builder_proposals_are_off_by_default() {
        assert_eq!(parse(&[]).expect("parses").builder(), None);
    }

    /// Opt-in, as in Lighthouse and Prysm: it costs every start two to three
    /// epochs of attestations.
    #[test]
    fn doppelganger_protection_is_off_unless_asked_for() {
        assert!(!parse(&[]).expect("parses").enable_doppelganger_protection);
        let options = parse(&["--enable-doppelganger-protection"]).expect("parses");
        assert!(options.enable_doppelganger_protection);
    }

    /// Opt-in, as in every other client, and refused with doppelganger
    /// protection, which the cluster's other operators would trip.
    #[test]
    fn distributed_mode_is_off_unless_asked_for_and_excludes_doppelganger_protection() {
        assert!(!parse(&[]).expect("parses").distributed);
        assert!(parse(&["--distributed"]).expect("parses").distributed);
        assert!(parse(&["--distributed", "--enable-doppelganger-protection"]).is_err());
    }

    #[test]
    fn shortened_keys_are_refused_unless_asked_for() {
        assert!(!parse(&[]).expect("parses").allow_devnet_pruning);
        let options = parse(&["--allow-devnet-pruning"]).expect("parses");
        assert!(options.allow_devnet_pruning);
    }

    /// A first unused leaf says where a leaf record starts, so it means
    /// nothing without the flag that starts one.
    #[test]
    fn a_first_unused_leaf_is_only_taken_with_the_flag_that_starts_a_record() {
        assert_eq!(parse(&[]).expect("parses").pq_first_unused_leaf, None);
        let options =
            parse(&["--init-slashing-protection", "--pq-first-unused-leaf", "42"]).expect("parses");
        assert_eq!(options.pq_first_unused_leaf, Some(42));
        let err = parse(&["--pq-first-unused-leaf", "42"]).expect_err("refused");
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    /// Opt-in, as Teku's `--shut-down-when-validator-slashed-enabled` is:
    /// without it a slashed key stops proposing and attesting and the others
    /// go on.
    #[test]
    fn stopping_when_slashed_is_off_unless_asked_for() {
        assert!(!parse(&[]).expect("parses").shut_down_when_slashed);
        let options = parse(&["--shut-down-when-slashed"]).expect("parses");
        assert!(options.shut_down_when_slashed);
    }

    /// The stop `--shut-down-when-slashed` makes exits with its own code, the
    /// one `--help` and `docs/cli.md` name, and no other failure does: a
    /// supervisor told not to restart on it must still restart on those.
    #[test]
    fn a_slashed_stop_exits_with_its_own_code() {
        use ethlambda_validator::Error;
        use ethlambda_validator::slashed::EXIT_CODE;

        assert_eq!(EXIT_CODE, 3, "--help and docs/cli.md name 3");
        let slashed = eyre::Report::from(Error::ValidatorSlashed {
            validators: vec![22],
        });
        assert_eq!(exit_code(&slashed), Some(EXIT_CODE));

        let detected = eyre::Report::from(Error::DoppelgangerDetected {
            validators: vec![22],
        });
        assert_eq!(exit_code(&detected), None);
        assert_eq!(exit_code(&eyre::eyre!("any other failure")), None);
    }

    /// Nothing is broadcast unless asked for, as in Lighthouse; topics are
    /// comma-separated or repeated, and an unknown one is refused at startup.
    #[test]
    fn broadcast_topics_are_off_unless_named() {
        use ethlambda_validator::beacon_node::fallback::Broadcast;

        let topics =
            |options: ValidatorOptions| -> Broadcast { options.broadcast.into_iter().collect() };
        assert_eq!(topics(parse(&[]).expect("parses")), Broadcast::default());
        let options = parse(&[
            "--broadcast",
            "attestations,blocks",
            "--broadcast",
            "sync-committee",
        ])
        .expect("parses");
        assert_eq!(
            topics(options),
            Broadcast {
                attestations: true,
                blocks: true,
                sync_committee: true,
            }
        );
        let options = parse(&["--broadcast", "subscriptions"]).expect("parses");
        assert_eq!(topics(options), Broadcast::default());
        let options = parse(&["--broadcast", "none"]).expect("parses");
        assert_eq!(topics(options), Broadcast::default());
        parse(&["--broadcast", "everything"]).expect_err("not a topic");
    }

    #[test]
    fn builder_proposals_default_to_a_factor_of_100() {
        let options = parse(&["--builder-proposals"]).expect("parses");
        assert_eq!(
            options.builder(),
            Some(BuilderProposals { boost_factor: 100 })
        );
    }

    #[test]
    fn an_explicit_factor_is_used() {
        let options =
            parse(&["--builder-proposals", "--builder-boost-factor", "250"]).expect("parses");
        assert_eq!(
            options.builder(),
            Some(BuilderProposals { boost_factor: 250 })
        );
    }

    #[test]
    fn preferring_the_builder_sends_the_maximum_factor() {
        let options =
            parse(&["--builder-proposals", "--prefer-builder-proposals"]).expect("parses");
        assert_eq!(
            options.builder(),
            Some(BuilderProposals {
                boost_factor: u64::MAX,
            })
        );
    }

    /// From gloas, with no builder flag at all, p2p bids compete at par: a
    /// factor of 100 and no floor, as Lighthouse, Teku and Nimbus send.
    #[test]
    fn by_default_gloas_bids_compete_at_par() {
        let options = parse(&[]).expect("parses");
        assert_eq!(options.boost_factor(), 100);
        assert_eq!(options.builder_min_bid, 0);
        assert!(!options.self_build_only);
        assert_eq!(options.builder(), None);
    }

    /// The factor and the preference no longer need builder proposals: from
    /// gloas they weigh p2p bids without them. Builder proposals stay off.
    #[test]
    fn the_factor_and_the_preference_apply_at_gloas_without_builder_proposals() {
        let options = parse(&["--builder-boost-factor", "250"]).expect("parses");
        assert_eq!(options.boost_factor(), 250);
        assert_eq!(options.builder(), None);
        let options = parse(&["--prefer-builder-proposals"]).expect("parses");
        assert_eq!(options.boost_factor(), u64::MAX);
        assert_eq!(options.builder(), None);
    }

    #[test]
    fn self_build_only_is_off_by_default_and_taken_alone() {
        assert!(!parse(&[]).expect("parses").self_build_only);
        assert!(
            parse(&["--self-build-only"])
                .expect("parses")
                .self_build_only
        );
    }

    /// A self-build-only client takes no builder's payload, so every flag
    /// that would let one in is refused beside it.
    #[test]
    fn self_build_only_conflicts_with_every_flag_that_lets_a_builder_in() {
        for flags in [
            &["--builder-proposals"][..],
            &["--builder-boost-factor", "0"],
            &["--prefer-builder-proposals"],
            &["--builder-min-bid", "1"],
        ] {
            let line: Vec<&str> = flags.iter().copied().chain(["--self-build-only"]).collect();
            parse(&line).expect_err("the two say different things");
        }
    }

    /// The floor travels with either way of weighing bids, in gwei as given,
    /// and without builder proposals too: from gloas pooled bids compete
    /// without them, and the floor applies to those bids.
    #[test]
    fn a_min_bid_is_taken_with_or_without_builder_proposals() {
        let options =
            parse(&["--builder-proposals", "--builder-min-bid", "1000000"]).expect("parses");
        assert_eq!(options.builder_min_bid, 1_000_000);
        assert_eq!(
            options.builder(),
            Some(BuilderProposals { boost_factor: 100 })
        );
        let options = parse(&[
            "--builder-proposals",
            "--prefer-builder-proposals",
            "--builder-min-bid",
            "5",
        ])
        .expect("parses");
        assert_eq!(options.builder_min_bid, 5);
        assert_eq!(
            options.builder(),
            Some(BuilderProposals {
                boost_factor: u64::MAX
            })
        );
        let options = parse(&["--builder-min-bid", "1000000"]).expect("parses");
        assert_eq!(options.builder_min_bid, 1_000_000);
        assert_eq!(options.builder(), None);
    }

    #[test]
    fn the_factor_and_the_preference_conflict() {
        parse(&[
            "--builder-proposals",
            "--builder-boost-factor",
            "250",
            "--prefer-builder-proposals",
        ])
        .expect_err("the two say different things");
    }

    /// No flag is no graffiti, so the beacon node's own default applies; an
    /// empty one is a graffiti chosen to be empty.
    #[test]
    fn the_graffiti_is_unset_by_default_and_an_empty_one_is_zeros() {
        assert_eq!(parse(&[]).expect("parses").graffiti().expect("valid"), None);
        let bytes = options("").graffiti().expect("valid");
        assert_eq!(bytes, Some(Bytes32::ZERO));
    }

    /// Refused together, as Lighthouse refuses them: beside a file,
    /// `--graffiti` would apply only to a validator the file has no line for
    /// and no `default` line covers, or when a read of the file fails.
    #[test]
    fn a_graffiti_file_conflicts_with_the_graffiti_flag() {
        let options = parse(&["--graffiti-file", "/tmp/g.txt"]).expect("parses");
        assert_eq!(options.graffiti_file, Some(PathBuf::from("/tmp/g.txt")));
        assert_eq!(parse(&[]).expect("parses").graffiti_file, None);
        parse(&["--graffiti", "fallback", "--graffiti-file", "/tmp/g.txt"])
            .expect_err("the two conflict");
    }

    #[test]
    fn graffiti_text_is_right_padded_with_zeros() {
        let bytes = options("hello").graffiti().expect("valid").expect("set");
        assert_eq!(&bytes.0[..5], b"hello");
        assert!(
            bytes.0[5..].iter().all(|byte| *byte == 0),
            "the rest of the field must be zero"
        );
    }

    #[test]
    fn graffiti_of_exactly_the_field_width_is_accepted() {
        let text = "a".repeat(GRAFFITI_BYTES);
        let bytes = options(&text).graffiti().expect("32 bytes fits exactly");
        assert_eq!(bytes.expect("set").0, text.as_bytes());
    }

    #[test]
    fn graffiti_one_byte_too_long_is_refused_rather_than_truncated() {
        let text = "a".repeat(GRAFFITI_BYTES + 1);
        let err = options(&text)
            .graffiti()
            .expect_err("a clipped graffiti in every block is worse than a refusal at startup");
        assert!(
            err.to_string().contains("33 bytes"),
            "the message must say how long the input actually was, got {err}"
        );
    }

    fn with_fee_recipient(text: &str) -> ValidatorOptions {
        ValidatorOptions {
            suggested_fee_recipient: Some(text.to_string()),
            ..options("")
        }
    }

    #[test]
    fn no_fee_recipient_flag_means_none() {
        assert_eq!(
            options("").suggested_fee_recipient().expect("valid"),
            None,
            "an absent flag is not an error; startup warns instead"
        );
    }

    #[test]
    fn a_fee_recipient_is_read_with_or_without_the_hex_prefix() {
        let expected = H160([0xab; ADDRESS_BYTES]);
        let prefixed = format!("0x{}", "ab".repeat(ADDRESS_BYTES));
        assert_eq!(
            with_fee_recipient(&prefixed)
                .suggested_fee_recipient()
                .expect("valid"),
            Some(expected)
        );
        assert_eq!(
            with_fee_recipient(&"ab".repeat(ADDRESS_BYTES))
                .suggested_fee_recipient()
                .expect("valid"),
            Some(expected)
        );
    }

    /// A truncated or over-long address is refused at startup rather than at
    /// first use. A proposal duty can be days away, which is the worst moment
    /// to discover a typo in a flag.
    #[test]
    fn a_fee_recipient_of_the_wrong_length_is_refused_at_startup() {
        let err = with_fee_recipient("0xabab")
            .suggested_fee_recipient()
            .expect_err("two bytes is not an address");
        assert!(err.to_string().contains("2 bytes"), "got {err}");
    }

    #[test]
    fn a_fee_recipient_that_is_not_hex_is_refused() {
        let err = with_fee_recipient("0xzz")
            .suggested_fee_recipient()
            .expect_err("not hex");
        assert!(err.to_string().contains("not hex"), "got {err}");
    }

    /// The limit is bytes, not characters. Thirty-two multi-byte characters
    /// look like they fit and do not, and an operator told "32 characters"
    /// would have no way to work out why.
    #[test]
    fn a_multibyte_string_is_measured_in_bytes() {
        let text = "\u{00e9}".repeat(17); // 17 characters, 34 bytes.
        assert_eq!(text.chars().count(), 17);
        assert!(text.len() > GRAFFITI_BYTES);
        let err = options(&text)
            .graffiti()
            .expect_err("34 bytes does not fit");
        assert!(
            err.to_string().contains("34 bytes"),
            "the message must count bytes, not characters, got {err}"
        );
    }
}
