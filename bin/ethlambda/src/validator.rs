//! `ethlambda validator`: the beacon-chain validator client.
//!
//! It talks to a beacon node over the standard REST Beacon API and depends on
//! nothing else in this binary, so it runs against any conformant node.

use std::path::PathBuf;

use ethlambda_crypto::pq_keys::PqRole;
use ethlambda_types::beacon::primitives::{Bytes32, ExecutionAddress, H160};
use ethlambda_validator::proposer_settings::{GRAFFITI_BYTES, graffiti_from_text};
use ethlambda_validator::{BuilderProposals, PqMnemonicConfig, ValidatorConfig};
use eyre::WrapErr as _;

use crate::shutdown::ShutdownSignals;

/// An execution address is exactly this wide.
const ADDRESS_BYTES: usize = 20;

#[derive(Debug, clap::Args)]
pub(crate) struct ValidatorOptions {
    /// Base URL(s) of the beacon node's HTTP API (e.g. http://localhost:5052).
    ///
    /// Several may be supplied, comma-separated or by repeating the flag. They
    /// are tried in order and the first that answers is used, so the order is
    /// a preference, not a load-balancing policy.
    #[arg(long, value_delimiter = ',', required = true)]
    pub(crate) beacon_nodes: Vec<String>,

    /// Directory holding the EIP-2335 keystores and `validator_definitions.yml`.
    /// Without that file, keystores in the Lighthouse layout
    /// (`<0xpubkey>/voting-keystore.json`, password in
    /// `--secrets-dir/<0xpubkey>`) are discovered and the file is written.
    #[arg(long)]
    pub(crate) validators_dir: PathBuf,

    /// Directory holding one password file per keystore. Defaults to
    /// `<validators-dir>/secrets` when omitted (e.g. when PQ seeds come from
    /// `--pq-mnemonic` or `--pq-seeds-file`).
    #[arg(long)]
    pub(crate) secrets_dir: Option<PathBuf>,

    /// Bind address for the metrics and keymanager servers.
    #[arg(long, default_value = "127.0.0.1")]
    pub(crate) http_address: std::net::IpAddr,

    /// Port for the keymanager API. Only bound with `--enable-keymanager`.
    #[arg(long, default_value = "5062")]
    pub(crate) keymanager_port: u16,

    /// Port for the Prometheus metrics server.
    #[arg(long, default_value = "5064")]
    pub(crate) metrics_port: u16,

    /// Text to put in the graffiti field of every block this client proposes,
    /// unless the keymanager API gives a validator its own.
    ///
    /// At most 32 bytes once encoded as UTF-8, right-padded with zeros.
    /// Consensus never reads it.
    ///
    /// Empty by default. An ethlambda beacon node appends its own and its
    /// execution client's codes and commits to whatever this is, so an empty
    /// graffiti still names both clients; other beacon nodes apply their own
    /// policy.
    #[arg(long, default_value = "")]
    pub(crate) graffiti: String,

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

    /// Propose builder blocks: register each validator with the beacon node's
    /// builder and accept a blinded block when the builder's bid wins. Requires
    /// a beacon node started with a builder (ethlambda: `--builder`). The
    /// registrations and blinded blocks are fulu and earlier only. From gloas
    /// the builder market works through proposer preferences, which are
    /// published with or without this flag; there it only sets the boost
    /// factor that weighs p2p bids in `produceBlockV4`. Without it the factor
    /// is 0, the local payload unless it cannot be built: a node whose
    /// execution client fails at the slot may still build on a p2p bid, and
    /// that block is signed.
    #[arg(long, default_value = "false")]
    pub(crate) builder_proposals: bool,

    /// How a builder's bid is weighed against the local payload: the local
    /// payload wins iff `local >= factor * bid / 100`. 100 compares them as
    /// they are; 0 prefers the local payload unless it cannot be built.
    #[arg(
        long,
        default_value = "100",
        requires = "builder_proposals",
        conflicts_with = "prefer_builder_proposals"
    )]
    pub(crate) builder_boost_factor: u64,

    /// Take the builder's block whenever there is a valid bid: this client
    /// sends `builder_boost_factor = u64::MAX`. The beacon node still keeps
    /// its local payload when its execution client sets
    /// `shouldOverrideBuilder`.
    #[arg(long, default_value = "false", requires = "builder_proposals")]
    pub(crate) prefer_builder_proposals: bool,

    /// The smallest builder bid, in gwei, a gloas block may be built on: the
    /// beacon node takes no p2p bid whose value plus execution payment is
    /// below it, however the boost factor weighs it.
    ///
    /// Sent as `produceBlockV4`'s `min_bid`, so gloas only. A bid floor
    /// matters most with `--prefer-builder-proposals`, which otherwise takes
    /// a 1-gwei bid over the local payload. `0` sets no floor.
    ///
    /// Taken with or without `--builder-proposals`: without it, a node whose
    /// execution client fails at the slot may still build on a pooled bid,
    /// and this is the floor that bid must clear.
    #[arg(long, default_value_t = 0)]
    pub(crate) builder_min_bid: u64,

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

    /// Doppelganger protection: sign no attestation or block (at PQ, no
    /// message at all) for a validator until the beacon node has seen it stay
    /// silent for a full epoch, and stop if it sees one of them act
    /// meanwhile, since that is another client running the same key.
    ///
    /// Applies at every start and to every key the keymanager API imports.
    /// The price is two to three epochs of missed attestations each time; at
    /// genesis keys sign at once. Needs a beacon node serving
    /// `/eth/v1/validator/liveness`.
    #[arg(long, default_value = "false")]
    pub(crate) enable_doppelganger_protection: bool,

    /// Where to read the validators' precomputed VRF tree states from, on a
    /// network that schedules the PQ fork: an HTTP(S) URL or a file path, of
    /// 1028-byte records indexed by validator index (ethereum-package's
    /// `vrf_state_url`).
    ///
    /// Each record is checked against the validator's own VRF seed, and a key
    /// whose record is missing or does not match hashes its tree in full
    /// instead, which takes minutes per key. A tree read either way is kept
    /// under the validators directory, so this is read once per key.
    #[arg(long)]
    pub(crate) vrf_state_url: Option<String>,

    /// Where to read the validators' precomputed leanXMSS keys from, on a
    /// network that schedules the PQ fork: an HTTP(S) URL or a file path, of
    /// 14696-byte records indexed by validator index (ethereum-package's
    /// `xmss_cache_url`, leanVM's `cache_to_bytes`).
    ///
    /// A key's index is found in the beacon node's registry by its public
    /// parameter, and its record is checked against the key's own seed and
    /// registered public key. A key whose record is missing or does not match,
    /// or every key when the registry or the file cannot be read, is built
    /// instead, about 2.4 s per key across the cores.
    #[arg(long)]
    pub(crate) xmss_cache_url: Option<String>,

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

    /// BIP-39 mnemonic to derive ERC-8517 post-quantum account seeds from on
    /// a PQ network (`m/5326/3600/<chain_id>/<role>/<account>`). Requires
    /// `--pq-account-max`.
    #[arg(
        long,
        env = "ETHLAMBDA_PQ_MNEMONIC",
        hide_env_values = true,
        requires = "pq_account_max"
    )]
    pub(crate) pq_mnemonic: Option<String>,

    /// Optional BIP-39 passphrase for `--pq-mnemonic`.
    #[arg(
        long,
        default_value = "",
        env = "ETHLAMBDA_PQ_PASSPHRASE",
        hide_env_values = true,
        requires = "pq_mnemonic"
    )]
    pub(crate) pq_passphrase: String,

    /// Explicit ERC-8517 `chain_id` (`1 <= chain_id < 2^31`) for
    /// `--pq-mnemonic`. Defaults to the beacon node's `DEPOSIT_CHAIN_ID`.
    #[arg(
        long,
        requires = "pq_mnemonic",
        value_parser = clap::value_parser!(u64).range(1..(1 << 31))
    )]
    pub(crate) pq_chain_id: Option<u64>,

    /// ERC-8517 role for `--pq-mnemonic`: `validator` (`0`) or `builder` (`1`).
    #[arg(long, default_value = "validator", requires = "pq_mnemonic")]
    pub(crate) pq_role: PqRole,

    /// Minimum ERC-8517 account index (inclusive) for `--pq-mnemonic`.
    #[arg(
        long,
        default_value_t = 0,
        requires = "pq_mnemonic",
        value_parser = clap::value_parser!(u64).range(0..(1 << 31))
    )]
    pub(crate) pq_account_min: u64,

    /// Maximum ERC-8517 account index (exclusive) for `--pq-mnemonic`.
    #[arg(
        long,
        requires = "pq_mnemonic",
        value_parser = clap::value_parser!(u64).range(0..=(1 << 31))
    )]
    pub(crate) pq_account_max: Option<u64>,

    /// File of ERC-8517 post-quantum account seeds (`eth2-val-tools pq-seeds`
    /// JSON lines / JSON list, or one `0x`-prefixed 32-byte hex seed per line).
    #[arg(long)]
    pub(crate) pq_seeds_file: Option<PathBuf>,

    /// Comma-separated telemetry event families to export over OTLP Logs
    /// (`pq` in `eth.telemetry/0.6`). Configured via standard `OTEL_*`
    /// environment variables (`OTEL_EXPORTER_OTLP_LOGS_*`,
    /// `OTEL_RESOURCE_ATTRIBUTES` with `eth.node.id`, `OTEL_SERVICE_NAME`).
    #[arg(long, value_parser = ethlambda_telemetry::pq_events::event_families)]
    pub(crate) telemetry_events: Option<String>,
}

impl ValidatorOptions {
    /// The graffiti bytes, or an error naming the limit if the text is too
    /// long.
    ///
    /// Truncating instead would be worse than refusing: the operator asked for
    /// a string, and a silently clipped one appears in every block they
    /// propose, where they are least likely to be looking for it.
    ///
    /// Measured in bytes rather than characters, because that is what the field
    /// holds. A 32-character string of anything outside ASCII does not fit, and
    /// saying so in bytes is the only way the message helps.
    pub(crate) fn graffiti(&self) -> eyre::Result<Bytes32> {
        graffiti_from_text(&self.graffiti).ok_or_else(|| {
            eyre::eyre!(
                "--graffiti is {} bytes encoded as UTF-8; the field holds {GRAFFITI_BYTES}",
                self.graffiti.len()
            )
        })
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
    ///
    /// `--prefer-builder-proposals` wins over the factor by construction:
    /// clap refuses the two together, so at most one is ever set.
    pub(crate) fn builder(&self) -> Option<BuilderProposals> {
        self.builder_proposals.then_some(BuilderProposals {
            boost_factor: if self.prefer_builder_proposals {
                u64::MAX
            } else {
                self.builder_boost_factor
            },
        })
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

/// Boot its own tokio runtime and run until the process is stopped.
///
/// `main` stays synchronous, the same way it does for the `node` sub-command:
/// each sub-command picks its own concurrency model rather than being forced
/// onto one runtime shared with the others.
///
/// SIGINT or SIGTERM, once the duties have started, stops the client cleanly
/// (see `ethlambda_validator::run`). Three more signals then end it at once,
/// as they end the node ([`ShutdownSignals::force_exit_on_repeats`]).
#[tokio::main]
pub(crate) async fn run(options: ValidatorOptions) -> eyre::Result<()> {
    options.validate_ports()?;
    // The same raise `run_node` makes, and for a like reason: with remote
    // keys every signing request in flight is a socket (capped per signer,
    // see `Web3Signer`), next to the beacon nodes', the metrics server's and
    // the keymanager's. On a default soft limit `connect` starts failing
    // with `EMFILE` once several signers are busy at once, and every
    // signature those requests were for fails with it.
    crate::fd_limit::raise_fd_limit().wrap_err("failed to raise RLIMIT_NOFILE")?;
    let graffiti = options.graffiti()?;
    let suggested_fee_recipient = options.suggested_fee_recipient()?;
    let builder = options.builder();
    // Lazy: nothing listens until `run` first polls this, once its duties
    // start. Until then both signals keep their default action, as they do
    // for the node until it has started (see the `shutdown` module).
    let stop = async {
        let mut signals = ShutdownSignals::listen();
        let signal = signals.recv().await;
        signals.force_exit_on_repeats();
        signal
    };
    let pq_mnemonic = match (&options.pq_mnemonic, options.pq_account_max) {
        (Some(mnemonic), Some(account_max)) => {
            if options.pq_account_min > account_max {
                eyre::bail!(
                    "--pq-account-min ({}) must not exceed --pq-account-max ({account_max})",
                    options.pq_account_min
                );
            }
            Some(PqMnemonicConfig::new(
                mnemonic.clone(),
                options.pq_passphrase,
                options.pq_chain_id,
                options.pq_role,
                options.pq_account_min,
                account_max,
            ))
        }
        _ => None,
    };
    let secrets_dir = options
        .secrets_dir
        .unwrap_or_else(|| options.validators_dir.join("secrets"));
    let config = ValidatorConfig {
        beacon_nodes: options.beacon_nodes,
        graffiti,
        suggested_fee_recipient,
        validators_dir: options.validators_dir,
        secrets_dir,
        metrics: std::net::SocketAddr::new(options.http_address, options.metrics_port),
        keymanager: options
            .enable_keymanager
            .then(|| std::net::SocketAddr::new(options.http_address, options.keymanager_port)),
        web3signer_url: options.web3signer_url,
        gas_limit: options.gas_limit,
        builder,
        builder_min_bid: options.builder_min_bid,
        init_slashing_protection: options.init_slashing_protection,
        doppelganger_protection: options.enable_doppelganger_protection,
        vrf_state_url: options.vrf_state_url,
        xmss_cache_url: options.xmss_cache_url,
        event_stream: !options.disable_event_stream,
        pq_mnemonic,
        pq_seeds_file: options.pq_seeds_file,
        telemetry_events: options.telemetry_events,
        client_commit: crate::version::GIT_COMMIT.to_string(),
    };
    ethlambda_validator::run(config, stop)
        .await
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(graffiti: &str) -> ValidatorOptions {
        ValidatorOptions {
            beacon_nodes: vec!["http://localhost:5052".to_string()],
            validators_dir: PathBuf::from("/tmp/validators"),
            secrets_dir: Some(PathBuf::from("/tmp/secrets")),
            http_address: "127.0.0.1".parse().expect("valid address"),
            keymanager_port: 5062,
            metrics_port: 5064,
            graffiti: graffiti.to_string(),
            suggested_fee_recipient: None,
            gas_limit: None,
            enable_keymanager: false,
            web3signer_url: None,
            builder_proposals: false,
            builder_boost_factor: 100,
            prefer_builder_proposals: false,
            builder_min_bid: 0,
            init_slashing_protection: false,
            enable_doppelganger_protection: false,
            vrf_state_url: None,
            xmss_cache_url: None,
            disable_event_stream: false,
            pq_mnemonic: None,
            pq_passphrase: String::new(),
            pq_chain_id: None,
            pq_role: PqRole::Validator,
            pq_account_min: 0,
            pq_account_max: None,
            pq_seeds_file: None,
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

    #[test]
    fn the_factor_and_the_preference_need_builder_proposals() {
        parse(&["--builder-boost-factor", "250"])
            .expect_err("a factor with builder proposals off is a mistake");
        parse(&["--prefer-builder-proposals"])
            .expect_err("a preference with builder proposals off is a mistake");
    }

    /// The floor travels with either way of weighing bids, in gwei as given,
    /// and without builder proposals too: a node whose local build fails may
    /// still build on a pooled bid, which the floor then applies to.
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

    #[test]
    fn the_default_graffiti_is_empty() {
        let bytes = options("").graffiti().expect("valid");
        assert_eq!(bytes, Bytes32::ZERO);
    }

    #[test]
    fn graffiti_text_is_right_padded_with_zeros() {
        let bytes = options("hello").graffiti().expect("valid");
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
        assert_eq!(bytes.0, text.as_bytes());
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

    #[test]
    fn telemetry_events_accepts_pq_once_and_rejects_unknown_or_duplicate_flags() {
        let ok = parse(&["--telemetry-events=pq"]).expect("pq is valid");
        assert_eq!(ok.telemetry_events.as_deref(), Some("pq"));
        assert!(parse(&["--telemetry-events=pq,pq"]).is_ok());
        assert!(parse(&["--telemetry-events=unknown"]).is_err());
        assert!(parse(&["--telemetry-events="]).is_err());
        assert!(parse(&["--telemetry-events=pq", "--telemetry-events=pq"]).is_err());
    }
}
