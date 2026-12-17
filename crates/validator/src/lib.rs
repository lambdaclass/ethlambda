//! A beacon-chain validator client.
//!
//! It holds BLS keys, learns its duties from a beacon node over the standard
//! REST Beacon API, and signs and submits what those duties call for:
//! attestations, the blocks its validators are scheduled to propose, and the
//! aggregates they are selected to publish. It is beacon-node-agnostic:
//! everything it knows about the chain arrives through the `BeaconNodeApi`
//! trait, so it runs against any conformant node.
//!
//! # Slashing protection
//!
//! Every block and attestation is checked against a durable, per-validator
//! record before it is signed, and the record is on disk before the signature
//! exists. The record keeps EIP-3076's minimal watermarks, lives next to the
//! keys, names the chain it belongs to, and is locked to one process. See
//! [`crate::slashing_protection`] for the rule and its guarantees, and
//! [`docs/spec_deviations.md`] for where the minimal rule is stricter than the
//! specification.
//!
//! [`docs/spec_deviations.md`]: https://github.com/lambdaclass/ethlambda/blob/main/docs/spec_deviations.md
//!
//! History moves in and out as EIP-3076 interchange files: through the
//! keymanager API's `POST` and `DELETE /eth/v1/keystores`, and offline through
//! `ethlambda slashing-protection`. A key imported with no history is
//! registered as never having signed before it is loaded.

pub mod aggregation;
pub mod aggregation_selection;
pub mod attestation;
pub mod beacon_node;
pub mod chain_check;
pub mod client_health;
pub mod clock_check;
pub mod distributed;
pub mod doppelganger;
pub mod duties;
pub mod error;
pub mod exit;
pub mod graffiti_file;
pub mod head_monitor;
pub mod http_api;
pub(crate) mod in_flight;
pub mod keys;
pub mod metrics;
pub mod payload_attestation;
pub mod performance;
pub mod pq;
pub mod preferences;
pub mod proposal;
pub mod proposer_settings;
pub mod registration;
#[cfg(test)]
mod scale_tests;
pub mod secure_fs;
pub mod shared_config;
pub mod signing;
pub mod slashed;
pub mod slashing_protection;
pub mod slot_clock;
pub mod subscriptions;
pub mod sync_committee;
#[cfg(test)]
mod test_support;

pub use error::{Error, Result};

/// Run this process on the preset the beacon node reports, before anything
/// reads one.
///
/// A validator client runs on the node's `/eth/v1/config/spec`, `PRESET_BASE`
/// included, even with `--network`: the network it names is only compared
/// against (see [`chain_check::ExpectedNetwork`]). Resolving that network
/// selects its preset first, and the reference node is then one on it, so
/// this selects the same preset again. Every container this client decodes, builds or signs is bounded
/// by that preset (a sync committee's bits, an attestation's committee bits,
/// the slots in an epoch), so it is selected here, right after the spec is
/// fetched and before any duty runs.
pub fn adopt_preset(spec: &ethlambda_types::beacon::config::Config) -> Result<()> {
    use ethlambda_types::beacon::preset::Preset;

    let name = spec.preset_base.as_str();
    let preset: Preset = name.parse().map_err(|_| {
        Error::Preset(format!(
            "PRESET_BASE: {name:?} names no preset this client has values for"
        ))
    })?;
    Preset::select(preset).map_err(|err| Error::Preset(err.to_string()))
}

/// Refuse to go on when something in this process read a preset value before
/// the beacon node's was adopted.
///
/// [`adopt_preset`] accepts the preset already in force, so against a mainnet
/// node such a read goes unnoticed and only a minimal one fails. The two
/// commands that own their process call this first, so the ordering bug fails
/// against every node. Kept out of `adopt_preset` itself, which tests sharing
/// one process also reach.
pub(crate) fn require_unread_preset() -> Result<()> {
    ethlambda_types::beacon::preset::Preset::require_unread()
        .map_err(|err| Error::Preset(err.to_string()))
}

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use ethlambda_types::beacon::constants::XMSS_PUBKEY_SIZE;
use ethlambda_types::beacon::primitives::{
    BlsPubkey, Bytes32, ExecutionAddress, ValidatorIndex,
};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, error, info, warn};

use crate::aggregation::AggregationService;
use crate::attestation::AttestationService;
use crate::beacon_node::dto::ProposerPreparationDto;
use crate::beacon_node::fallback::FallbackBeaconNode;
use crate::beacon_node::http::HttpBeaconNode;
use crate::beacon_node::{BeaconNodeApi, ValidatorEntry};
use crate::chain_check::ChainId;
use crate::duties::{DutiesService, ProposerDutiesVersion};
use crate::head_monitor::DutyTriggers;
use crate::in_flight::InFlight;
use crate::keys::ValidatorStore;
use crate::payload_attestation::PayloadAttestationService;
use crate::preferences::PreferencesService;
use crate::proposal::{BlindedOutcome, ProposalService, Proposed};
use crate::proposer_settings::ProposerSettings;
use crate::registration::RegistrationService;
use crate::shared_config::SharedConfig;
use crate::signing::SigningContext;
use crate::slot_clock::SlotClock;
use crate::sync_committee::SyncCommitteeService;

/// Everything the client is configured with at startup.
#[derive(Debug, Clone)]
pub struct ValidatorConfig {
    pub beacon_nodes: Vec<String>,
    pub validators_dir: PathBuf,
    pub secrets_dir: PathBuf,
    pub metrics: std::net::SocketAddr,
    /// The graffiti every validator proposes with unless the graffiti file or
    /// the keymanager API gives it its own. Consensus never reads it. An
    /// ethlambda beacon node appends both clients' versions to it; other nodes
    /// follow their own policy. `None` sends no graffiti, so the beacon node
    /// applies its own default.
    pub graffiti: Option<Bytes32>,
    /// `--graffiti-file`, read before every proposal ahead of every other
    /// graffiti source. See [`graffiti_file`].
    pub graffiti_file: Option<graffiti_file::GraffitiFile>,
    /// Where execution-layer block rewards should be paid, for every validator
    /// the keymanager API gives no address of its own.
    ///
    /// `None` when the operator named no address, in which case the beacon node
    /// picks one for those validators, and it will not be the operator's.
    pub suggested_fee_recipient: Option<ExecutionAddress>,
    /// Bind address for the keymanager API. `None` when `--enable-keymanager`
    /// was not passed, in which case it is never spawned.
    pub keymanager: Option<std::net::SocketAddr>,
    /// `--keymanager-token-file`: the file the keymanager API's bearer token
    /// is read from, never written. `None` reads, or on first start generates,
    /// [`http_api::API_TOKEN_FILE`] in `validators_dir`.
    pub keymanager_token_file: Option<PathBuf>,
    /// `--web3signer-url`: the remote signer a key imported through
    /// `POST /eth/v1/remotekeys` without a `url` of its own is assigned to.
    /// Keys the definitions file already names a signer for need no default.
    pub web3signer_url: Option<String>,
    /// The gas limit every validator targets unless the keymanager API gives
    /// it its own: its builder registrations' before gloas, and its proposer
    /// preferences' from gloas, which is what the node's own payload is built
    /// toward. `None` when `--gas-limit` was not given: the network's
    /// `GAS_LIMIT_SCHEDULE` then names it per epoch, and
    /// [`proposer_settings::DEFAULT_GAS_LIMIT`] where it names none.
    pub gas_limit: Option<u64>,
    /// Builder proposals, or `None` when `--builder-proposals` is off.
    pub builder: Option<BuilderProposals>,
    /// The smallest p2p bid, in gwei, a gloas block may be built on
    /// (`produceBlockV4`'s `min_bid`). `0` takes any bid that wins on value.
    ///
    /// Not part of [`BuilderProposals`]: gloas requests carry it with or
    /// without them.
    pub builder_min_bid: u64,
    /// The `builder_boost_factor` every gloas block request carries, with or
    /// without builder proposals: `--builder-boost-factor` (default 100), or
    /// `u64::MAX` with `--prefer-builder-proposals`.
    pub gloas_boost_factor: u64,
    /// `--self-build-only`: from gloas, ask for no bid and sign no block built
    /// on one. See [`ProposalService::with_self_build_only`].
    pub self_build_only: bool,
    /// Register keys that have no slashing-protection record as never having
    /// signed, instead of refusing to start. See
    /// [`slashing_protection::SlashingProtection::open`].
    pub init_slashing_protection: bool,
    /// Where precomputed VRF tree states are read from on a network that
    /// schedules PQ (an HTTP(S) URL or a file path), so a key's tree need
    /// not be hashed in full (`load_vrf_states`, [`pq::adopt_vrf_state`]).
    pub vrf_state_url: Option<String>,
    /// Withhold every key's attestations and blocks, and at PQ all its
    /// leanXMSS signatures, until the beacon network has seen it stay silent
    /// for a full epoch, and stop if it does not. See [`doppelganger`].
    pub doppelganger_protection: bool,
    /// The network `--network` names, or `None` to run on whichever chain the
    /// first beacon node to answer is on. See [`chain_check::ExpectedNetwork`].
    pub network: Option<chain_check::ExpectedNetwork>,
    /// `--broadcast`: the signed messages sent to every beacon node rather
    /// than the first that accepts them. See [`beacon_node::fallback`].
    pub broadcast: beacon_node::fallback::Broadcast,
    /// The keys are shares of distributed validators, behind middleware
    /// that combines their signatures: aggregation is decided by the
    /// combined selection proofs it returns. See [`distributed`]. Refused
    /// together with [`Self::doppelganger_protection`]; see
    /// [`refuse_conflicting_modes`].
    pub distributed: bool,

    /// Stop the client when the chain reports a loaded key slashed, rather
    /// than only dropping that key's proposer, attester and attestation
    /// aggregation duties. See [`slashed`].
    pub shut_down_when_slashed: bool,
    /// Read the beacon nodes' event streams, so attestations and sync
    /// committee messages go out when the slot's block arrives and payload
    /// votes when its payload does, rather than only at their deadlines. See
    /// [`head_monitor`].
    pub event_stream: bool,

    /// Where precomputed leanXMSS keys are read from on a network that
    /// schedules PQ (an HTTP(S) URL or a file path, ethereum-package's
    /// `xmss_cache_url`), so a key loads instead of being built. See
    /// [`load_xmss_cache`].
    pub xmss_cache_url: Option<String>,

    /// Optional ERC-8517 mnemonic + account-range derivation for PQ validators
    /// or builders (`--pq-mnemonic`).
    pub pq_mnemonic: Option<PqMnemonicConfig>,

    /// Optional file of ERC-8517 account seeds (`eth2-val-tools pq-seeds` JSON
    /// lines / JSON list, or `0x`-hex lines) for PQ validators or builders
    /// (`--pq-seeds-file`).
    pub pq_seeds_file: Option<PathBuf>,

    /// Optional comma-separated telemetry event families (`--telemetry-events`,
    /// `pq` in `eth.telemetry/0.6`).
    pub telemetry_events: Option<String>,

    /// Client git commit reported in `pq.context`.
    pub client_commit: String,
}

/// ERC-8517 mnemonic derivation parameters for `ethlambda validator`.
#[derive(Clone)]
pub struct PqMnemonicConfig {
    pub mnemonic: zeroize::Zeroizing<String>,
    pub passphrase: zeroize::Zeroizing<String>,
    /// Explicit `chain_id`, or `None` to use the beacon node's
    /// `DEPOSIT_CHAIN_ID`.
    pub chain_id: Option<u64>,
    pub role: ethlambda_crypto::pq_keys::PqRole,
    pub account_min: u64,
    pub account_max: u64,
}

impl PqMnemonicConfig {
    pub fn new(
        mnemonic: String,
        passphrase: String,
        chain_id: Option<u64>,
        role: ethlambda_crypto::pq_keys::PqRole,
        account_min: u64,
        account_max: u64,
    ) -> Self {
        Self {
            mnemonic: zeroize::Zeroizing::new(mnemonic),
            passphrase: zeroize::Zeroizing::new(passphrase),
            chain_id,
            role,
            account_min,
            account_max,
        }
    }
}

impl std::fmt::Debug for PqMnemonicConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqMnemonicConfig")
            .field("chain_id", &self.chain_id)
            .field("role", &self.role)
            .field("account_min", &self.account_min)
            .field("account_max", &self.account_max)
            .finish_non_exhaustive()
    }
}

/// Builder proposals: register each validator with the beacon node's builder
/// and accept a blinded block when the builder's bid wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuilderProposals {
    /// The `builder_boost_factor` sent in every block request's query before
    /// gloas: 100 compares the bid and the local payload as they are;
    /// `u64::MAX` takes the builder whenever there is a bid. From gloas
    /// [`ValidatorConfig::gloas_boost_factor`] is sent, with or without these.
    pub boost_factor: u64,
}

/// Refuse distributed mode together with doppelganger protection.
///
/// The cluster's other operators keep a share's validator live, so the
/// liveness check would see it attesting and stop this client as a
/// doppelganger on every start, with nothing naming the two settings. The
/// binary's flags refuse the pair, but they are not the only way to build a
/// [`ValidatorConfig`], so [`run`] checks it too, beside the code that relies
/// on it.
fn refuse_conflicting_modes(distributed: bool, doppelganger_protection: bool) -> Result<()> {
    if distributed && doppelganger_protection {
        return Err(Error::ConflictingConfig(
            "distributed mode cannot run with doppelganger protection: the cluster's other \
             operators keep the validator live, so the check would stop this client"
                .to_string(),
        ));
    }
    Ok(())
}

/// Run the validator client until the future `stop` returns resolves, or
/// until something stops it with an error.
///
/// `stop` is called once, when startup is done: after the keystores are
/// decrypted and the slashing-protection record is open, and before the
/// keymanager serves its first request or any duty runs. A caller may read
/// that call as the end of startup: the binary ends the process at once on a
/// signal that comes before it, since nothing is signed and no keymanager
/// request is in flight yet. A client that stops before then drops `stop`
/// uncalled.
///
/// The future it returns resolves with the name of what asked the client to
/// stop, a signal in the binary. Once it does the client starts no other
/// slot, lets the work in flight finish, and returns `Ok(())` (see
/// [`run_until_stopped`]). Every other way the client stops is an `Err`.
pub async fn run<S>(config: ValidatorConfig, stop: impl FnOnce() -> S) -> Result<()>
where
    S: Future<Output = &'static str>,
{
    metrics::init();
    refuse_conflicting_modes(config.distributed, config.doppelganger_protection)?;

    // Said at startup, where an operator reads it: an operator
    // who never sets this proposes blocks that pay their execution-layer
    // rewards to whatever address their beacon node was configured with, which
    // on a default configuration is nobody useful. It is silent money, and
    // nothing later in a normal run mentions it again.
    if config.suggested_fee_recipient.is_none() {
        warn!(
            "No --suggested-fee-recipient was set. Any block this client proposes will pay its \
             execution-layer rewards to an address chosen by the beacon node, which is very \
             unlikely to be yours, unless that validator is given its own address through the \
             keymanager API."
        );
    }
    // Accepted, as every other client's flag accepts it, but said loudly:
    // nobody holds the zero address's key, so what it is paid is burned, and
    // a builder registration or proposer preference signs that into a
    // commitment the builder honours. Only the default can be zero, since the
    // keymanager API refuses it for a single validator.
    if config.suggested_fee_recipient == Some(ExecutionAddress::ZERO) {
        error!(
            "--suggested-fee-recipient is the zero address. Every validator without its own \
             address burns its execution-layer rewards, and builder registrations and proposer \
             preferences sign that address for the builder to pay."
        );
    }
    let settings = Arc::new(
        ProposerSettings::new(config.graffiti, config.suggested_fee_recipient)
            .with_default_gas_limit(config.gas_limit)
            // Cloned: the PQ key setup below still reads `config` whole.
            .with_graffiti_file(config.graffiti_file.clone()),
    );

    // The directory's lock first, before any key is read: held from here,
    // nothing another process does to the directory can get between what
    // this one loads and what it signs with. See `SlashingProtection::lock`.
    let record_lock = slashing_protection::SlashingProtection::lock(&config.validators_dir)?;

    let discovered = keys::definitions::ValidatorDefinitions::discover_if_absent(
        &config.validators_dir,
        &config.secrets_dir,
    )?;
    if discovered > 0 {
        info!(
            count = discovered,
            "No validator definitions file; wrote one from the keystores found in the validators \
             directory"
        );
    }
    // Checked for shape at startup rather than at the first import that
    // leans on it, which could be days later.
    if let Some(url) = &config.web3signer_url {
        keys::Web3Signer::normalize_url(url)?;
    }

    // Read once, for the settings its entries carry and then for the keys.
    let definitions = keys::ValidatorDefinitions::open(&config.validators_dir)?;
    // The per-validator fee recipients, graffiti and gas limits the keymanager
    // persisted, or the operator wrote by hand. A malformed one is fatal, as a
    // bad keystore is: a validator paying an address the operator did not
    // mean is worse than a refused start. Ahead of the keys, so that refusal
    // comes before every keystore has been decrypted rather than after.
    let seeded = definitions.seed_overrides(&settings)?;
    if seeded > 0 {
        info!(
            count = seeded,
            "Loaded per-validator proposer settings from the definitions file"
        );
    }
    let store = ValidatorStore::from_definitions(&config.validators_dir, &definitions)?;
    if store.is_empty() && config.pq_mnemonic.is_none() && config.pq_seeds_file.is_none() {
        warn!("No validators loaded; the client will idle");
    }
    metrics::set_validators_loaded(store.len() as u64);
    // The keymanager mutates this at runtime while the duty loop reads it, so
    // it is shared rather than owned outright from here on.
    let store = Arc::new(RwLock::new(store));
    // What `/health` reports. The nodes and the record are attached once
    // they exist; until the first refresh it answers `starting`.
    let health = Arc::new(client_health::ClientHealth::new(
        config.beacon_nodes.len(),
        store.clone(),
    ));

    // Bound before any beacon-node network call, deliberately: a validator
    // that cannot reach its beacon node waits for one at startup, for as long
    // as it takes (see `FallbackBeaconNode::establish`), and meanwhile it must
    // expose `/health` and `/metrics`, so an operator can tell "still
    // starting, node unreachable" apart from "crashed with no HTTP surface at
    // all".
    let listener = tokio::net::TcpListener::bind(config.metrics)
        .await
        .map_err(|source| Error::Io {
            path: config.metrics.to_string(),
            source,
        })?;
    info!(address = %config.metrics, "Metrics listening");
    let router = metrics::router(health.clone());
    tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, router).await {
            error!(%err, "Metrics server stopped");
        }
    });

    let nodes = config
        .beacon_nodes
        .iter()
        .map(HttpBeaconNode::new)
        .collect::<Result<Vec<_>>>()?;
    let beacon_node = Arc::new(FallbackBeaconNode::new(nodes).with_broadcast(config.broadcast));

    // The chain the client runs on is the first node's that answers, waiting
    // for one while none does; every other node is checked against it, and a
    // node on another chain is not used. With `--network`, only a node on
    // that network can be the first. The schedule is the reference's: a fork
    // another node schedules is taken by the background check once every
    // node answering schedules it alike. See `chain_check`.
    let ChainId {
        genesis,
        config: spec,
    } = beacon_node
        .establish_on(config.network.as_ref(), |reference| {
            // Right after the reference is chosen and before anything reads a
            // preset value, which the epoch below does.
            require_unread_preset()?;
            adopt_preset(&reference.config)?;
            Ok(chain_check::current_epoch_of(reference))
        })
        .await?;
    settings.set_gas_limit_schedule(spec.gas_limit_schedule.clone());
    let network = config.network.as_ref().map(|network| network.name.as_str());
    info!(
        network = network.unwrap_or("any, taken from the beacon nodes"),
        preset = spec.preset_base.as_str(),
        genesis_time = genesis.genesis_time,
        slot_duration_ms = spec.slot_duration_ms,
        attestation_due_bps = spec.attestation_due_bps,
        aggregate_due_bps = spec.aggregate_due_bps,
        validators = store.read().await.len(),
        gas_limit = ?config.gas_limit,
        gas_limit_schedule = %chain_check::gas_limit_schedule_text(&spec.gas_limit_schedule),
        "Validator client starting"
    );

    // One handle for the slot clock and every signing domain, so the chain
    // check moves them together when the network schedules a fork.
    let shared_config = SharedConfig::new(spec.clone());
    let clock = SlotClock::from_shared(genesis.genesis_time, shared_config.clone());

    // A network scheduling the PQ fork: derive every PQ account's leanXMSS key
    // from its ERC-8517 account seed (ERC-8519 v5 keystores, `--pq-mnemonic`,
    // or `--pq-seeds-file`) before slashing protection, doppelganger and any
    // duty run, so mnemonic- and seed-file-loaded accounts get their full
    // 32-byte public keys and enter `ValidatorStore` ahead of those checks.
    // BLS secret keys (`SigningMethod::LocalKeystore`) are never hashed into
    // PQ seeds (`pq-devnet-2` / ERC-8517).
    let pq_epoch = spec.fork_epoch(ethlambda_types::beacon::fork::ForkName::Pq);
    if let Some(ref families) = config.telemetry_events {
        ethlambda_telemetry::pq_events::event_families(families).map_err(Error::TelemetryConfig)?;
        // Validate OTEL_* settings up front even if PQ is not scheduled, per spec.
        ethlambda_telemetry::pq_events::ExportSettings::from_env("ethlambda-vc")
            .map_err(Error::TelemetryConfig)?;
        if pq_epoch != ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH {
            ethlambda_telemetry::pq_events::start(ethlambda_telemetry::pq_events::StartParams {
                role: "vc",
                families: ethlambda_telemetry::pq_events::Families {
                    pq: true,
                    cl: false,
                },
                execution_engine: false,
                network: spec.config_name.as_str(),
                genesis_root: format!("0x{}", hex::encode(genesis.genesis_validators_root.0)),
                genesis_time: genesis.genesis_time,
                slot_duration: std::time::Duration::from_millis(spec.slot_duration_ms),
                client_commit: &config.client_commit,
                prover_revision: None,
                prover_backend: None,
                log_inverse_rate: None,
                effective_prover_threads: None,
                waggle: None,
            })
            .map_err(Error::TelemetryConfig)?;
        }
    }
    let mut vrf_startup: Option<Vec<BlsPubkey>> = None;
    if pq_epoch != ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH {
        // The leaf record and the tree store before any key, and whether or
        // not the directory holds one yet: a key the keymanager API imports
        // later signs under the same record and stores its trees in the same
        // place. Opened only beside the keys loaded here, a client started on
        // an empty directory kept an imported key's leaves in memory, and its
        // next start signed other messages at them.
        pq::use_tree_store(&config.validators_dir);
        let kept = pq::open_leaf_record(&config.validators_dir).map_err(|source| Error::Io {
            path: config
                .validators_dir
                .join(pq::LEAF_RECORD_FILE)
                .display()
                .to_string(),
            source,
        })?;
        info!(keys = kept, "Opened the PQ leaf record");
        // The ranges the network's keys are over, before any key: from the
        // cache files' first records, else from what an earlier start stored.
        let xmss_cache = establish_pq_ranges(&config).await?;
        let candidates = collect_pq_candidates(&store, &config, spec.deposit_chain_id).await?;
        if !candidates.is_empty() {
            let count = candidates.len();
            let started = std::time::Instant::now();
            let leaves = pq::xmss_leaves();
            let public_param = {
                let leaves = leaves.clone();
                move |seed: &[u8; 32]| {
                    leaves
                        .as_ref()
                        .map(|leaves| ethlambda_crypto::pq_keys::xmss_public_param(seed, leaves))
                }
            };
            let stored_by_param = pq::stored_tree_paths_by_param(&config.validators_dir);
            let mut unstored: Vec<(usize, [u8; 32])> = Vec::new();
            let mut stored_count = 0usize;
            for (idx, candidate) in candidates.iter().enumerate() {
                let has_stored = match candidate.existing_handle {
                    Some(handle) => pq::has_stored_trees(&config.validators_dir, &handle),
                    None => public_param(&candidate.seed)
                        .is_some_and(|param| stored_by_param.contains_key(&param)),
                };
                if has_stored {
                    stored_count += 1;
                } else {
                    unstored.push((idx, *candidate.seed));
                }
            }
            let cache = match (xmss_cache, &leaves) {
                (Some(file), Some(leaves)) if !unstored.is_empty() => {
                    load_xmss_cache(beacon_node.as_ref(), &unstored, file, leaves).await
                }
                _ => HashMap::new(),
            };
            info!(
                count,
                pq_epoch,
                leaves = ?leaves,
                leaf_budget = leaves.as_ref().map(|leaves| u64::from(leaves.end() - leaves.start()) + 1),
                stored_trees = stored_count,
                cache_records = cache.len(),
                "Deriving the validators' PQ keys (ERC-8517)"
            );
            let outcomes = tokio::task::spawn_blocking(move || {
                use rayon::prelude::*;
                candidates
                    .into_par_iter()
                    .enumerate()
                    .map(|(idx, candidate)| {
                        let stored_hint = candidate
                            .existing_handle
                            .is_none()
                            .then(|| public_param(&candidate.seed))
                            .flatten()
                            .and_then(|param| stored_by_param.get(&param))
                            .map(PathBuf::as_path);
                        let (handle, derived) = pq::derive_and_register_account(
                            &candidate.seed,
                            candidate.role,
                            candidate.declared_pubkey,
                            candidate.existing_handle,
                            stored_hint,
                            cache.get(&idx),
                        )
                        .map_err(|reason| Error::Keystore {
                            path: candidate.origin.clone(),
                            reason,
                        })?;
                        if derived.source == pq::KeySource::CacheRefused {
                            warn!(
                                pubkey = %crate::beacon_node::dto::encode_hex(&handle.0),
                                "The leanXMSS cache record is not this key's; built it instead"
                            );
                        }
                        Ok((handle, candidate, derived))
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .await
            .map_err(|err| Error::Io {
                path: "PQ key derivation".into(),
                source: std::io::Error::other(err.to_string()),
            })??;

            let mut validator_pubkeys = Vec::with_capacity(outcomes.len());
            {
                let mut store_guard = store.write().await;
                for (handle, candidate, _) in &outcomes {
                    if candidate.existing_handle.is_none() {
                        store_guard.insert_pq_account(
                            *handle,
                            candidate.seed.clone(),
                            candidate.declared_pubkey,
                            candidate.path,
                        );
                    }
                    if candidate.role == ethlambda_crypto::pq_keys::PqRole::Validator {
                        validator_pubkeys.push(*handle);
                    }
                }
                metrics::set_validators_loaded(store_guard.len() as u64);
            }
            let tally = |wanted| {
                outcomes
                    .iter()
                    .filter(|(_, _, derived)| derived.source == wanted)
                    .count()
            };
            let slowest = |time: fn(&pq::Derived) -> std::time::Duration| {
                outcomes
                    .iter()
                    .map(|(_, _, derived)| time(derived))
                    .max()
                    .unwrap_or_default()
                    .as_millis() as u64
            };
            info!(
                count,
                stored = tally(pq::KeySource::Stored),
                cached = tally(pq::KeySource::Cached),
                built = tally(pq::KeySource::Built) + tally(pq::KeySource::CacheRefused),
                refused = tally(pq::KeySource::CacheRefused),
                slowest_key_ms = slowest(|derived| derived.key_time),
                elapsed_ms = started.elapsed().as_millis() as u64,
                "Derived the validators' PQ keys"
            );
            vrf_startup = Some(validator_pubkeys);
        } else if config.pq_mnemonic.is_some() || config.pq_seeds_file.is_some() {
            warn!("PQ seed source yielded zero accounts; the client will idle");
        }
    } else if config.pq_mnemonic.is_some() || config.pq_seeds_file.is_some() {
        return Err(Error::Keystore {
            path: "--pq-mnemonic / --pq-seeds-file".to_string(),
            reason: "post-quantum seed flags were given, but the beacon node's network does not schedule the PQ fork"
                .to_string(),
        });
    }

    // After the beacon node names the chain, which the record must belong to,
    // and before any service that signs exists. Every loaded key must already
    // have a record, unless the operator said otherwise. That includes a key
    // a remote signer holds: the signer keeps its own record, and this one is
    // kept as well, so a key is covered whichever of the two it meets first.
    let keys = store.read().await.pubkeys();
    let protection = slashing_protection::SlashingProtection::open_locked(
        record_lock,
        &config.validators_dir,
        genesis.genesis_validators_root,
        &keys,
        config.init_slashing_protection,
    )?;
    info!(
        validators = protection.len(),
        path = %protection.path().map(|path| path.display().to_string()).unwrap_or_default(),
        "Slashing protection loaded"
    );
    let protection = slashing_protection::SharedProtection::new(protection);
    health.attach(
        beacon_node.health().clone(),
        clock.clone(),
        protection.clone(),
    );

    // Every key loaded is registered before anything that signs exists, in
    // the epoch the clock is in now, so this process's own activity before a
    // restart within the epoch is never mistaken for a doppelganger.
    let doppelganger = config.doppelganger_protection.then(|| {
        let doppelganger = Arc::new(doppelganger::Doppelganger::new());
        // Epoch 0 before genesis: a key registered then signs at once.
        let epoch = clock.current_epoch().unwrap_or(0);
        doppelganger.register_all(&keys, epoch);
        let withheld = doppelganger.detecting();
        if withheld > 0 {
            info!(
                validators = withheld,
                %epoch,
                earliest_signing_epoch = epoch + doppelganger::DETECTION_EPOCHS + 2,
                "Doppelganger protection on: no attestation or block is signed until the beacon \
                 network has seen none of these validators act for a full epoch"
            );
        } else if !keys.is_empty() {
            info!(
                "Doppelganger protection on; the chain is at genesis, so the loaded validators \
                 sign at once"
            );
        }
        doppelganger
    });

    let mut context = SigningContext::with_shared(shared_config, genesis.genesis_validators_root);
    if let Some(doppelganger) = &doppelganger {
        context = context.with_doppelganger(doppelganger.clone());
    }
    if config.distributed {
        context = context.with_distributed();
    }
    context = context.with_slashed(slashed::SlashedValidators::new(
        config.shut_down_when_slashed,
    ));
    let context = Arc::new(context);
    let distributed = config.distributed.then(|| {
        Arc::new(distributed::Distributed::new(
            beacon_node.clone(),
            context.clone(),
        ))
    });

    // Each validator's duty outcomes, counted by the services that serve them.
    let performance = Arc::new(performance::Performance::new(
        performance::LABELLED_VALIDATORS,
    ));
    // Every node's stream, read until `run` returns and `_monitor` with it.
    let (_monitor, triggers) =
        head_monitor::start(&config.beacon_nodes, &context, config.event_stream)?;

    // Wherever PQ is scheduled, keys loaded or not: a key the keymanager API
    // imports is prepared on the same thread, after the ones loaded here.
    let vrf_trees = (pq_epoch != ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH).then(|| {
        VrfTrees::start(
            config.validators_dir.clone(),
            config.vrf_state_url.clone(),
            beacon_node.clone(),
        )
    });
    if let Some(validator_pubkeys) = vrf_startup {
        if !validator_pubkeys.is_empty()
            && let Some(vrf_trees) = &vrf_trees
        {
            vrf_trees.prepare(validator_pubkeys);
        }
    }

    let mut duties = DutiesService::new(beacon_node.clone(), Vec::new());
    let attestation =
        AttestationService::new(beacon_node.clone(), context.clone(), protection.clone())
            .with_clock(clock.clone())
            .with_performance(performance.clone());
    let aggregation = AggregationService::new(beacon_node.clone(), context.clone());
    let payload_attestation = PayloadAttestationService::new(beacon_node.clone(), context.clone())
        .with_performance(performance.clone());
    let sync_committee = SyncCommitteeService::new(beacon_node.clone(), context.clone())
        .with_performance(performance.clone());

    // Unconditional, as Lighthouse does: from gloas the preferences carry the
    // fee recipient of every proposal, builders or not. See the module doc.
    let preferences = Arc::new(
        PreferencesService::new(beacon_node.clone(), context.clone(), settings.clone())
            .with_clock(clock.clone()),
    );

    // The detached tasks a shutdown signal waits for: a signed blinded
    // block's publish. See `run_until_stopped`.
    let tasks = TaskTracker::new();
    let proposal = ProposalService::new(
        beacon_node.clone(),
        context.clone(),
        settings.clone(),
        protection.clone(),
        config.builder.map(|builder| builder.boost_factor),
    )
    .with_clock(clock.clone())
    .with_builder_min_bid(config.builder_min_bid)
    .with_gloas_boost_factor(config.gloas_boost_factor)
    .with_self_build_only(config.self_build_only)
    .with_preferences(preferences.clone())
    .with_tasks(tasks.clone())
    .with_performance(performance);
    // The proposer preparations' per-slot re-send. The epoch's own send is
    // `refresh_epoch`'s.
    let preparations = Arc::new(Preparations::new(beacon_node.clone(), settings.clone()));
    let registration = config.builder.map(|builder| {
        info!(
            boost_factor = builder.boost_factor,
            min_bid_gwei = config.builder_min_bid,
            "Builder proposals on: registering validators and accepting blinded blocks"
        );
        Arc::new(RegistrationService::new(
            beacon_node.clone(),
            context.clone(),
            settings.clone(),
        ))
    });
    // From gloas, with or without builder proposals. Said only on a network
    // that schedules gloas: elsewhere the factor and the floor do nothing yet,
    // which an operator who set them without builder proposals (once refused
    // at startup) is warned of instead.
    let gloas_epoch = context.config().gloas_fork_epoch;
    if gloas_epoch == ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH {
        let builder_settings_given = config.gloas_boost_factor
            != proposal::DEFAULT_BUILDER_BOOST_FACTOR
            || config.builder_min_bid > 0;
        if config.builder.is_none() && builder_settings_given {
            warn!(
                boost_factor = config.gloas_boost_factor,
                min_bid_gwei = config.builder_min_bid,
                "This network schedules no gloas, and before gloas a boost factor is sent only \
                 with --builder-proposals: these builder settings do nothing yet"
            );
        }
    } else if config.self_build_only {
        info!(
            %gloas_epoch,
            "Self-build only: from gloas, no block built on a builder's bid is signed"
        );
    } else {
        info!(
            %gloas_epoch,
            boost_factor = config.gloas_boost_factor,
            min_bid_gwei = config.builder_min_bid,
            "From gloas, builders' p2p bids compete with the local payload"
        );
    }

    // Startup is done: nothing is signed yet, and the keymanager is not
    // serving. From here a signal stops the client by draining rather than
    // ending the process (see this function's doc), so this comes before the
    // keymanager can take a request that ending the process would cut, such
    // as an import between saving its keys and registering them. A signal
    // that arrives before `run_until_stopped` first polls the future is held
    // for it.
    let stop = stop();

    // Cancelled when the client stops, whatever stopped it: the keymanager
    // server then stops accepting requests and finishes the ones in flight,
    // and `run` waits for it before returning. On a shutdown signal it is
    // cancelled first, and the duty loop then starts no other slot.
    let shutdown = CancellationToken::new();
    // The per-node chain check and the schedule follower, on a task of their
    // own so a node that hangs until its timeout never delays a duty. Its
    // handle is kept: the duties race it below, as they do the doppelganger
    // check.
    let mut chain_check = tokio::spawn(chain_check::run(
        beacon_node.clone(),
        genesis,
        clock.clone(),
        context.clone(),
        settings.clone(),
        config.network.clone(),
        shutdown.clone(),
    ));
    let mut keymanager = None;
    if let Some(address) = config.keymanager {
        let token_file = config.keymanager_token_file.as_deref();
        let token = http_api::load_token(&config.validators_dir, token_file)?;
        let context = http_api::KeymanagerContext {
            store: store.clone(),
            settings: settings.clone(),
            validators_dir: config.validators_dir.clone(),
            secrets_dir: config.secrets_dir.clone(),
            definitions_lock: Arc::new(Mutex::new(())),
            default_remote_signer: config.web3signer_url.clone(),
            beacon_node: beacon_node.clone(),
            signing: context.clone(),
            clock: clock.clone(),
            definitions_unflushed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            protection: protection.clone(),
            vrf_trees: vrf_trees.clone(),
        };
        let router = http_api::router(context, token);
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .map_err(|source| Error::Io {
                path: address.to_string(),
                source,
            })?;
        info!(%address, "Keymanager API listening");
        let shutdown = shutdown.clone();
        keymanager = Some(tokio::spawn(async move {
            if let Err(err) = http_api::serve(listener, router, shutdown).await {
                error!(%err, "Keymanager API stopped");
            }
        }));
    } else if let Some(path) = &config.keymanager_token_file {
        // Accepted, like `--keymanager-port`, but worth saying: tooling holding
        // that token would otherwise find nothing listening and no reason why.
        warn!(
            path = %path.display(),
            "--keymanager-token-file is set without --enable-keymanager; the keymanager API is off and the file is not read"
        );
    }

    // Every beacon node's sync status, probed a sixth of a slot ahead of each
    // boundary on its own clock: the duty loop reads it at the boundary and
    // never waits for it. Aborted once the client stops. See
    // `beacon_node::health`.
    //
    // It loops for the life of the client, so it ends only by panicking. The
    // duties then go on as before the check existed (every slot signs, and
    // requests walk the nodes in command-line order), which is logged here
    // rather than left to pass unnoticed.
    let probes = tokio::spawn(crate::beacon_node::health::run(
        beacon_node.clone(),
        clock.clone(),
    ));
    let stop_probes = probes.abort_handle();
    tokio::spawn(async move {
        let ended = probes.await;
        if !ended
            .as_ref()
            .is_err_and(tokio::task::JoinError::is_cancelled)
        {
            let reason = match ended {
                Err(err) => err.to_string(),
                Ok(()) => "its task returned".to_string(),
            };
            error!(
                %reason,
                "The beacon node sync probe stopped; no slot is withheld for a syncing node from \
                 now on, until the validator client is restarted"
            );
        }
    });

    // The check runs on its own clock, three quarters into each slot, so a
    // slow duty never delays it and a slow liveness query never delays a
    // duty. Its handle is kept: the duties race it below, and it is aborted
    // once the client stops.
    let mut check = doppelganger.as_ref().map(|doppelganger| {
        tokio::spawn(doppelganger::run(
            doppelganger.clone(),
            beacon_node.clone(),
            store.clone(),
            clock.clone(),
        ))
    });

    // The duty loop, as a future that ends with the error that stopped it, or
    // with `Ok` between two slots once `shutdown` is cancelled. Not awaited
    // here: `run_until_stopped` races it against the slashing-protection
    // record becoming unusable and against `stop`.
    let duty_loop = async {
        let mut last_epoch: Option<u64> = None;
        // The slot whose duties were last attempted, so an overrunning slot does
        // not cost the next one as well. See `SlotClock::next_slot_to_serve`.
        let mut served: Option<u64> = None;
        // The validators the last refresh resolved, whose proposer
        // preparations are re-sent every slot (see `Preparations`).
        let mut resolved: Arc<Vec<ValidatorEntry>> = Arc::default();
        // Warns when the wall clock stepped since the last pass. See
        // `clock_check::StepWatch`.
        let mut steps = crate::clock_check::StepWatch::default();
        // Whether the last refresh attempt found the node syncing or
        // optimistic, until one gets through (see `settle_refresh`).
        let mut node_syncing = false;
        // The beacon node's readmission count, and the schedule's generation,
        // as of the last slot, so a node the chain check let back in since
        // then is sent what it missed, and a schedule it swapped gets the
        // subnet subscriptions sent again.
        let mut readmissions_seen = beacon_node.readmissions();
        let mut schedule_seen = context.schedule_generation();

        loop {
            steps.check(&clock, served);

            // One wake per slot, at the slot boundary, rather than one at the
            // attester offset.
            //
            // A slot has more than one thing due in it and they are due at
            // different points: a proposer publishes at the boundary, every
            // attester votes one third in. A loop woken only at the attester
            // offset can never propose, because by the time it runs the slot it
            // would be proposing for is already a third gone.
            //
            // Waking at the boundary and sleeping further in reaches both. The
            // epoch refresh no longer stands between the two (see below).
            let (slot, delay) = clock.next_slot_to_serve(served, SystemTime::now());
            // The one place a shutdown is taken: between slots, so a slot
            // that has started runs to its end, which `run_until_stopped`
            // bounds. Biased, since a slot that overran leaves no delay
            // before the next one, and that one must not start either.
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Ok(()),
                () = tokio::time::sleep(delay) => {}
            }
            served = Some(slot);

            let epoch = clock.epoch_of(slot);
            let refresh_due = last_epoch != Some(epoch);

            // The slot's sync check, from the probe taken ahead of this
            // boundary. A slot it withholds signs nothing and skips the epoch
            // refresh, which the next slot that passes tries again. Only the
            // fee recipient re-send goes on, since it signs nothing and a node
            // restarted mid-sync must be prepared before its first proposal.
            // Ahead of the readmission read below, so a node let back in
            // during a withheld slot is still sent what it missed at the next
            // slot that passes.
            if !crate::beacon_node::health::slot_signs(beacon_node.health(), slot) {
                preparations.after_slot(slot, &resolved, &store);
                continue;
            }

            // Read before the refresh below, so a node let back in, or a
            // schedule swapped, while it runs is seen at the next slot rather
            // than taken as covered by sends the refresh made before it.
            let readmissions = beacon_node.readmissions();
            let readmitted = readmissions != readmissions_seen;
            readmissions_seen = readmissions;
            let schedule = context.schedule_generation();
            let rescheduled = schedule != schedule_seen;
            schedule_seen = schedule;

            // Snapshot the pubkeys and let the guard drop right here, before
            // `refresh_epoch`'s awaits (the duties fetches, a validator
            // lookup). Passing the guard itself in used to extend it
            // across that whole call, because `&*store.read().await` as a match
            // scrutinee has its temporary lifetime extended to the entire
            // match. Holding a read lock that long lets the keymanager's write
            // lock (`http_api::keystores::import`, held across slow EIP-2335
            // derivation) queue ahead of it, and since `tokio::sync::RwLock` is
            // write-preferring, every read after that point, including this one
            // next epoch, would starve until the import finished.
            let pubkeys = if refresh_due {
                store.read().await.pubkeys()
            } else {
                Vec::new()
            };

            // Only what the slot's block cannot go without, ahead of it: the
            // whole refresh when nothing held says who acts this epoch (the
            // first slot served, or a lookahead that failed), and otherwise at
            // most this epoch's proposers when none are held. From fulu (PQ
            // included) they are fetched an epoch ahead, so an epoch's first
            // slot normally proposes with no request in front of its block.
            // See `ahead_of_block`.
            let early = ahead_of_block(
                &beacon_node,
                &mut duties,
                &pubkeys,
                &clock,
                slot,
                refresh_due,
                &settings,
                &context,
            )
            .await;
            // The refresh still owed this slot: due, and not run above.
            let defer_refresh = refresh_due && early.is_none();
            // What a refresh leaves owing once the slot's block is out.
            let mut owed = None;
            if let Some(outcome) = early {
                let settled = settle_refresh(
                    epoch,
                    outcome,
                    &mut last_epoch,
                    &mut resolved,
                    &mut node_syncing,
                );
                // A refresh that found a key slashed and then failed partway
                // keeps the entries of the last full one, which predate it.
                resolved = mark_slashed(&resolved, context.slashed());
                match settled {
                    Ok(settled) => owed = settled,
                    Err(err) => return Err(err),
                }
                if owed.is_some() {
                    report_refreshed(&health, &duties, epoch, resolved.len());
                }
            }

            // A node the chain check let back in since the last slot was
            // skipped by every send before that: it holds none of the epoch's
            // subnet subscriptions, sync committee subscriptions or builder
            // registrations, and an aggregate or a contribution it is failed
            // over to for needs the votes those subnets carry. All three go to
            // every usable node again, after the block like the refresh's own;
            // a node that has them already takes them again. What a refresh
            // run ahead of the block this slot sends is not sent twice, and
            // before any refresh got through there is nothing held to send. A
            // refresh deferred past the block can still send its own after
            // these, which only repeats them.
            //
            // A schedule the chain check swapped resends the subnet
            // subscriptions too: each one's `is_aggregator` came from a
            // selection proof under the old schedule's domain, and a fork it
            // moved can change which validators aggregate.
            let owed_moved = owed.as_ref().is_some_and(|owed: &Refreshed| owed.moved);
            let resubscribe = (readmitted || rescheduled) && last_epoch.is_some() && !owed_moved;
            let readmission = (readmitted && last_epoch.is_some() && owed.is_none()).then(|| {
                let registrable = resolved
                    .iter()
                    .filter(|entry| is_registrable(entry))
                    .map(|entry| entry.pubkey)
                    .collect::<Vec<_>>();
                (registrable, sync_subscriptions_owed(&duties, epoch))
            });

            // A block is due now, at the boundary this iteration woke on.
            //
            // Cloned out of `duties` so the borrow ends before the await: the duty
            // is three small fields, and holding a borrow of the schedule across
            // the proposal would stop the next epoch's refresh from replacing it.
            //
            // Not while the last refresh attempt found the node syncing or
            // optimistic: a block must not be built on a head it has not
            // validated. The schedule can be held regardless, prefetched a
            // whole epoch ahead from fulu, where a refresh that checked the
            // node first used to be the only source of an epoch's proposers.
            // The slot's own sync check above, from the probe taken ahead of
            // the boundary, already withheld this slot if every node that
            // answered was syncing or optimistic; this is the backstop for a
            // node that refused the last refresh's duties fetch as syncing.
            if let Some(duty) = duties.proposer_at_slot(slot, epoch).cloned() {
                if node_syncing {
                    warn!(
                        %slot,
                        validator = duty.validator_index,
                        "Not proposing: the beacon node was syncing or optimistic at the last \
                         duty refresh"
                    );
                } else if doppelganger_cleared(&context, &duty.pubkey) {
                    propose(&proposal, &clock, slot, &duty, &store).await;
                } else {
                    warn!(
                        %slot,
                        validator = duty.validator_index,
                        "Not proposing: doppelganger protection has not cleared this validator yet"
                    );
                }
            } else if let Some(duty) = duties.slashed_proposer_at_slot(slot, epoch) {
                warn!(
                    %slot,
                    validator = duty.validator_index,
                    "Not proposing: the validator is slashed, and the chain refuses a block \
                     from a slashed proposer"
                );
            }

            // Right after the proposal and ahead of the slot's other duties: the
            // preferences for the slots after this one must be out before those
            // slots start (gossip IGNOREs a started slot), and the poll's v2 duties
            // fetch for the next epoch can make the node advance a state, which
            // should not compete with it producing this slot's block. Off the slot
            // loop, since it is single-flight and a slow node must not delay this
            // slot's duties.
            // At PQ the service signs with leanXMSS, once per slot.
            tokio::spawn(preferences.clone().poll(slot, store.clone()));

            // What a refresh run ahead of the block left owing, now that the
            // block is out. See `send_owed`.
            if let Some(owed) = owed {
                send_owed(
                    owed,
                    slot,
                    epoch,
                    &beacon_node,
                    &duties,
                    &store,
                    &context,
                    &registration,
                    distributed.as_ref(),
                );
            }
            // What a node let back in, or a swapped schedule, left owing (see
            // above), now that the block is out.
            if resubscribe {
                spawn_subscriptions(
                    slot,
                    epoch,
                    &beacon_node,
                    &duties,
                    &store,
                    &context,
                    distributed.as_ref(),
                );
            }
            // In distributed mode, every slot once the block is out: the
            // retry for the current epoch's duties still missing a combined
            // selection proof, unless a round just started above covers them,
            // and the slot's sync committee exchange. See `distributed`.
            if let Some(distributed) = &distributed {
                let round = owed_moved || resubscribe;
                // Only what a retry reads: this epoch's duties still ahead,
                // and nothing when a round covers them. The whole schedule
                // is two epochs of duties to clone, every slot, on the way
                // to the slot's duties.
                let retried = if round {
                    Vec::new()
                } else {
                    duties.from_slot(slot, epoch)
                };
                let sync_owed = duties.sync_at_slot(slot);
                distributed.after_proposal(slot, round, retried, sync_owed, &store, &clock);
            }
            if let Some((registrable, sync_owed)) = readmission {
                let node = beacon_node.clone();
                tokio::spawn(async move { send_sync_subscriptions(&node, &sync_owed).await });
                if let Some(registration) = &registration {
                    let registration = registration.clone();
                    let store = store.clone();
                    tokio::spawn(registration.register_all_again(epoch, registrable, store));
                }
            }

            // This epoch's payload committee schedule, while none is held:
            // the gloas fork epoch's cannot be fetched before the fork (see
            // `refresh_ptc`), and any other epoch's lookahead can have failed.
            // A single request, bounded by the first of the slot's own duties,
            // so it delays none of them, and ahead of the committee lookup
            // below so this slot's vote is not lost to it. Held, the normal
            // case, it asks nothing and returns at once.
            let budget = clock.until_first_slot_duty(slot, SystemTime::now());
            retry_missing_ptc(&mut duties, epoch, budget, &context).await;

            // Attesting and aggregating both start from these, so a key
            // doppelganger protection still withholds does neither. Before
            // PQ its sync committee and payload committee duties go on; at PQ
            // the payload attestation service skips it (see `doppelganger`).
            // Read from the schedule held now, which the previous epoch's
            // lookahead filled for an epoch's first slot, so they need nothing
            // from the refresh below, and taken out of `duties` so the refresh
            // can hold it while the duties run. A withheld duty still counts
            // against its committee's length (see `cleared_slot_duties`).
            // That lookahead was fetched at the previous epoch's first slot,
            // one slot after the block it depends on, so a one-slot reorg of a
            // late block there leaves it stale. From fulu
            // `follow_dependent_roots` refetches it within the previous epoch;
            // before fulu this slot acts on it, and the refresh below corrects
            // it from the next slot only.
            let (slot_duties, conflicting) =
                cleared_slot_duties(&context, slot, duties.at_slot(slot, epoch));
            let committee = duties.ptc_at_slot(slot, epoch);
            let sync_duties = duties.sync_at_slot(slot);

            // The epoch's refresh, when it is owed and did not run ahead of
            // the block: after the block, beside the slot's duties rather than
            // in front of them, and bounded by the end of the slot so a slow
            // node holds the loop for one slot at most. A refresh cut off there
            // is retried at the next slot, as a failed one is.
            //
            // Cut off too once the client is stopping: the schedule is for
            // slots it will not serve, and the refresh could use up the stop's
            // wait for nothing (see `run_until_stopped`), while the slot's own
            // duties beside it run to their end.
            //
            // Settled as soon as it ends, not once the slot's duties have: a
            // refresh that stops the client stops them too (see
            // `beside_slot_duties`).
            let refresh = async {
                if !defer_refresh {
                    return Ok(None);
                }
                let budget = clock.remaining_in(slot, SystemTime::now());
                let refreshed = bounded_refresh(
                    &beacon_node,
                    &mut duties,
                    &pubkeys,
                    slot,
                    epoch,
                    &settings,
                    &context,
                    budget,
                );
                let outcome = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => return Ok(None),
                    outcome = refreshed => outcome,
                };
                let settled = settle_refresh(
                    epoch,
                    outcome,
                    &mut last_epoch,
                    &mut resolved,
                    &mut node_syncing,
                );
                // As for a refresh run ahead of the block.
                resolved = mark_slashed(&resolved, context.slashed());
                settled
            };
            let slot_work = async {
                // The rest of the way to the first of the slot's remaining
                // duties: the attester offset, or the sync committee offset
                // when the network puts it earlier, or the slot's block (or
                // its payload) when a beacon node reports it first. Zero if
                // the proposal above already ran past it, in which case the
                // duty is late rather than skipped. Each branch of
                // `serve_slot_duties` waits for its own trigger.
                let first_duty = clock.until_first_slot_duty(slot, SystemTime::now());
                triggers.report_within(slot, first_duty).await;
                serve_slot_duties(
                    &attestation,
                    &aggregation,
                    &payload_attestation,
                    &sync_committee,
                    &triggers,
                    &clock,
                    slot,
                    &slot_duties,
                    &conflicting,
                    &committee,
                    &sync_duties,
                    &store,
                )
                .await;
            };
            let deferred = beside_slot_duties(refresh, slot_work).await?;
            if let Some(owed) = deferred {
                report_refreshed(&health, &duties, epoch, resolved.len());
                // From the next slot: this one's duties are served.
                send_owed(
                    owed,
                    slot + 1,
                    epoch,
                    &beacon_node,
                    &duties,
                    &store,
                    &context,
                    &registration,
                    distributed.as_ref(),
                );
            }

            // Off the slot loop, like the epoch's full send: a keymanager change
            // to a fee recipient or gas limit reaches the builder within a slot,
            // and a slow node cannot delay the next slot's duties.
            if let Some(registration) = &registration {
                tokio::spawn(registration.clone().register_changed(epoch, store.clone()));
            }

            // The proposer preparations again, for a beacon node that restarted
            // since the refresh sent them and so builds for its fallback fee
            // recipient (the zero address without one) until it hears from
            // this client. Once the slot's duties are done, so they reach the
            // node ahead of the next slot's proposal rather than racing this
            // one's: on the slot's block or a third of the way in on a slot
            // with no duties, after the aggregation or the payload vote on one
            // with them. Off the slot loop like the sends above. The refresh's
            // slot too, although its refresh sent them: see `Preparations`.
            preparations.after_slot(slot, &resolved, &store);

            // Whether a reorg moved a held schedule since it was fetched, so
            // the next slot's duties run on the chain the node follows now.
            // After the slot's duties and bounded by the slot's end, so it
            // delays none of them, and after the sends above, so a slow node
            // cannot hold them to the slot's end either. Not on a slot whose
            // refresh was due: that refresh compared every root itself, or
            // failed and runs again. Not once the client is stopping: the
            // schedule is for slots it will not serve, and the refetch could
            // use up the stop's wait for nothing. So only once this epoch's
            // refresh got through, and never ahead of it: the next epoch's
            // payload committee it fetches when none is held is then asked of
            // a head that has normally entered this epoch (see
            // `fetch_ptc_lookahead`).
            if !refresh_due && !shutdown.is_cancelled() {
                let budget = clock.remaining_in(slot, SystemTime::now());
                if follow_dependent_roots(&mut duties, epoch, budget, &context.config()).await {
                    metrics::set_duties_held(duties.all().len() as u64);
                    // From the next slot: this one's duties are served.
                    spawn_subscriptions(
                        slot + 1,
                        epoch,
                        &beacon_node,
                        &duties,
                        &store,
                        &context,
                        distributed.as_ref(),
                    );
                }
            }

            // The next epoch's payload committee schedule, which the refresh
            // leaves to this point (see `fetch_ptc_lookahead`), once this
            // epoch's refresh got through: until then the refresh itself runs
            // again every slot. After the slot's duties and bounded by the
            // slot's end, so it never delays a duty. It asks nothing once one
            // is held, so on a slot whose dependent roots were checked above,
            // which fetches a missing one itself, it asks only when that check
            // could not. Not once the client is stopping, for the reason above.
            if last_epoch == Some(epoch) && !shutdown.is_cancelled() {
                let budget = clock.remaining_in(slot, SystemTime::now());
                fetch_ptc_lookahead(&mut duties, epoch, budget, &context).await;
            }
        }
    };

    // A doppelganger stops the duties where they stand, as an unusable record
    // does: what is left of them signs nothing slashable anyway (see
    // `Doppelganger::allows_signing`), and the operator has to find the
    // other client before this one runs again.
    //
    // The check's task ending stops them too. It loops for the life of the
    // client, so it ends only by panicking, which would leave every key it
    // had not cleared withheld for good with nothing to say why; stopping
    // hands the supervisor the restart, as an unusable record does.
    let doppelganger_watch = async {
        let (Some(doppelganger), Some(check)) = (&doppelganger, &mut check) else {
            return std::future::pending().await;
        };
        tokio::select! {
            // A sighting is reported as one even when the check's task ends
            // in the same poll.
            biased;
            () = doppelganger.detected() => {
                let validators = doppelganger
                    .sightings()
                    .iter()
                    .map(|sighting| sighting.index)
                    .collect();
                Err(Error::DoppelgangerDetected { validators })
            }
            ended = check => {
                let reason = match ended {
                    Err(err) => err.to_string(),
                    Ok(()) => "its task returned".to_string(),
                };
                let err = Error::DoppelgangerCheckStopped { reason };
                error!(%err, "Stopping so the validator client can be restarted");
                Err(err)
            }
        }
    };
    // The chain check's task ending stops them for the same reason. It runs
    // until `shutdown`, so it ends before that only by panicking. Left
    // running without it, the duties would go on with every node it took out
    // still out, none let back in, and no later fork followed, so the client
    // would stop signing valid messages at the next fork with nothing to say
    // why. A shutdown signal cancels `shutdown` before the duties have
    // stopped, and the check returning then is that stop, not a failure: the
    // slot in flight still runs to its end (see `run_until_stopped`).
    let chain_check_ended = async {
        let ended = (&mut chain_check).await;
        if ended.is_ok() && shutdown.is_cancelled() {
            return std::future::pending().await;
        }
        let reason = match ended {
            Err(err) => err.to_string(),
            Ok(()) => "its task returned".to_string(),
        };
        let err = Error::ChainCheckStopped { reason };
        error!(%err, "Stopping so the validator client can be restarted");
        Err(err)
    };
    let duties = async {
        tokio::select! {
            biased;
            stopped = doppelganger_watch => stopped,
            stopped = chain_check_ended => stopped,
            stopped = duty_loop => stopped,
        }
    };

    let stopped = run_until_stopped(
        duties,
        &protection,
        stop,
        shutdown.clone(),
        keymanager,
        &tasks,
    )
    .await;
    // Whatever stopped the client, the check and the probe stop with it rather
    // than polling the beacon node for a runtime that outlives `run`.
    if let Some(check) = check {
        check.abort();
    }
    stop_probes.abort();
    chain_check.abort();
    ethlambda_telemetry::pq_events::shutdown(std::time::Duration::from_secs(2)).await;
    stopped
}

/// Whether doppelganger protection lets the validator a duty names act on
/// it. A pubkey that does not parse is not cleared: with the protection on,
/// a key it cannot name is a key it cannot vouch for.
fn doppelganger_cleared(context: &SigningContext, pubkey: &str) -> bool {
    context.doppelganger().is_none()
        || crate::beacon_node::dto::parse_pubkey(pubkey)
            .is_ok_and(|pubkey| context.doppelganger_allows(&pubkey))
}

/// `duties`, less those of validators doppelganger protection has not
/// cleared: dropped before the attestation service records or fetches
/// anything for them.
fn withhold_uncleared(
    context: &SigningContext,
    slot: ethlambda_types::beacon::primitives::Slot,
    duties: Vec<crate::beacon_node::dto::AttesterDutyDto>,
) -> Vec<crate::beacon_node::dto::AttesterDutyDto> {
    if context.doppelganger().is_none() {
        return duties;
    }
    let before = duties.len();
    let cleared: Vec<_> = duties
        .into_iter()
        .filter(|duty| doppelganger_cleared(context, &duty.pubkey))
        .collect();
    if cleared.len() < before {
        tracing::debug!(
            %slot,
            withheld = before - cleared.len(),
            "Attester duties withheld by doppelganger protection"
        );
    }
    cleared
}

/// The attester duties of `slot` doppelganger protection lets act
/// ([`withhold_uncleared`]), and the committees that `duties`, the withheld
/// ones too, give more than one length
/// ([`crate::aggregation::conflicting_committees`]), which are not aggregated
/// for.
///
/// Compared before any duty is withheld: a withheld duty can be the one with
/// the right length, and the cleared aggregator's the wrong one, whose
/// aggregate no node accepts and whose signature at PQ spends the one leaf
/// its aggregator has for the slot.
fn cleared_slot_duties(
    context: &SigningContext,
    slot: ethlambda_types::beacon::primitives::Slot,
    duties: Vec<crate::beacon_node::dto::AttesterDutyDto>,
) -> (
    Vec<crate::beacon_node::dto::AttesterDutyDto>,
    std::collections::BTreeSet<u64>,
) {
    let conflicting = crate::aggregation::conflicting_committees(slot, &duties);
    (withhold_uncleared(context, slot, duties), conflicting)
}

/// How long the keymanager gets to finish its requests in flight once the
/// client is stopping.
///
/// Generous on purpose. An import decrypts every keystore of its batch before
/// it registers any, tens of seconds for a full one, and cut short between
/// saving its keys and registering them it leaves keys the next start
/// refuses. Nothing waits this long unless a request really is in flight, and
/// one that never ends must not keep a stopped client from being restarted.
const KEYMANAGER_DRAIN: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a shutdown signal lets the work in flight run before the client
/// stops without it: the slot that has started, and a signed blinded block's
/// publish.
///
/// Every duty in a slot is bounded by the slot's end, and a blinded publish by
/// the HTTP client's 8 s request timeout, but a 12 s slot outlasts the 10 s
/// `docker stop` waits before it kills the container, and an epoch refresh is
/// bounded by neither. 8 s is what Prysm's validator client waits. On a 12 s
/// slot it covers the proposal, which must be out by the attester offset, and
/// the slot's attestations, and cuts at most the duties due two thirds of the
/// way in or later: aggregates, sync committee contributions and the payload
/// timeliness vote. On a shorter slot the slot ends first. Cutting any duty is
/// as safe as abandoning it at its own deadline: a block or attestation is
/// recorded before it is signed, and the rest is not slashable.
const DUTY_DRAIN: std::time::Duration = std::time::Duration::from_secs(8);

/// Run `duties` until they stop on their own, the slashing-protection record
/// becomes unusable or `stop` resolves, then let the keymanager finish, and
/// say why the client stopped: `Ok(())` when `stop` stopped it, the error
/// otherwise.
///
/// # Stopping on a signal
///
/// `stop` resolving cancels `shutdown`, so the duty loop starts no other slot
/// and the keymanager takes no new request. The slot that has started runs
/// on, its proposal, gloas envelope and attestations with it, and so does the
/// publish of a signed blinded block on `tasks`. Dropping either would lose
/// what is signed and not yet out, and the restarted client cannot sign it
/// again, since the record already holds it. Both get until [`DUTY_DRAIN`]
/// after the signal, and the keymanager is then drained as below. Duties that
/// end in an error meanwhile (a doppelganger seen, say) stop the client with
/// that error.
///
/// # Stopping on an unusable record
///
/// A poisoned record signs no attestation and no block for the rest of the
/// process (see [`slashing_protection::SharedProtection`]). Carrying on would
/// leave a client that answers `/health` and does not attest, which nothing
/// that supervises it has a reason to touch; stopping hands systemd or
/// Kubernetes the restart. The duties are dropped where they stand, at once,
/// since the access that poisons the record is the one that raises the
/// signal. Dropping them is safe for the reason abandoning one at its
/// deadline is: whatever was signed was recorded first.
///
/// # The keymanager goes last
///
/// Returning from [`run`] drops the runtime, and a request dropped with it
/// stops at whichever await it was parked on. For an import that can be
/// between saving its keys and registering them, the one place it must not
/// stop (see [`http_api::serve`]). So the server is told to stop and waited
/// for: on a poisoned record the import's registration fails, and it takes
/// its keys off disk again before it answers.
async fn run_until_stopped(
    duties: impl Future<Output = Result<()>>,
    protection: &slashing_protection::SharedProtection,
    stop: impl Future<Output = &'static str>,
    shutdown: CancellationToken,
    keymanager: Option<JoinHandle<()>>,
    tasks: &TaskTracker,
) -> Result<()> {
    // Boxed rather than pinned in place, so the duties can be dropped once
    // the race is decided, whichever arm won, rather than held through the
    // keymanager's drain.
    let mut duties = Box::pin(duties);
    let stopped = tokio::select! {
        stopped = &mut duties => stopped,
        () = protection.unusable() => {
            let err = Error::SlashingProtectionUnusable {
                reason: "an access panicked while holding the record, so no attestation or \
                         block is signed until the validator client is restarted"
                    .to_string(),
            };
            error!(%err, "Stopping so the validator client can be restarted");
            Err(err)
        }
        signal = stop => {
            info!(signal, "Shutdown signal received, finishing the duties in flight");
            shutdown.cancel();
            tasks.close();
            let deadline = tokio::time::Instant::now() + DUTY_DRAIN;
            let finished = tokio::time::timeout_at(deadline, &mut duties).await;
            let finished = finished.inspect_err(|_| {
                warn!(
                    waited_s = DUTY_DRAIN.as_secs(),
                    "The slot in flight is still running; stopping without it"
                )
            });
            let published = tokio::time::timeout_at(deadline, tasks.wait()).await;
            let _ = published.inspect_err(|_| {
                warn!(
                    waited_s = DUTY_DRAIN.as_secs(),
                    "A blinded block's publish is still in flight; stopping without it"
                )
            });
            finished.unwrap_or(Ok(()))
        }
    };
    drop(duties);

    shutdown.cancel();
    if let Some(keymanager) = keymanager {
        match tokio::time::timeout(KEYMANAGER_DRAIN, keymanager).await {
            Ok(joined) => {
                let _ =
                    joined.inspect_err(|err| error!(%err, "Keymanager API failed while stopping"));
            }
            Err(_) => warn!(
                waited_s = KEYMANAGER_DRAIN.as_secs(),
                "Keymanager API still has a request in flight; stopping without it"
            ),
        }
    }
    stopped.inspect(|()| info!("Shutdown complete"))
}

/// Everything a slot owes after its proposal: attest and aggregate, the
/// payload timeliness committee vote, and the sync committee's work.
///
/// The parts are independent on purpose. Committee membership is drawn
/// separately from attester duties, so a client can sit on a slot's committee
/// with no attester duty in it at all, and an early return for "no attester
/// duties" would skip exactly those votes. The committee part is also gated on
/// the slot being a gloas one: before the fork there is no committee and no
/// payload to vote on.
///
/// Each part waits for its own trigger (see [`head_monitor`]): the slot's
/// block or the attester offset, its payload or three quarters into the slot,
/// the block or the sync message offset. They run side by side rather than
/// one after another, so the committee vote, which the payload can start
/// before the aggregation is due, is not held behind it. Each is bounded by
/// the end of the slot.
///
/// # From PQ the committee vote waits for the slot's attestations
///
/// A leanXMSS signature costs about 0.3 s of a core (see `pq::sign_batch`),
/// and the slot's attestations and committee votes, twenty and fifteen of
/// them on a devnet host, used to sign at once on the same cores, so both
/// finished together. The attestations are due a quarter into the slot and
/// the votes three quarters in, so at PQ the vote starts only once the
/// attestations are out (or their duty gave up), and the attestations have
/// the cores to themselves. Not the aggregation: that comes later in the
/// slot, and its own wait would hold the vote for nothing.
#[allow(clippy::too_many_arguments)]
async fn serve_slot_duties<B: BeaconNodeApi>(
    attestation: &AttestationService<B>,
    aggregation: &AggregationService<B>,
    payload_attestation: &PayloadAttestationService<B>,
    sync_committee: &SyncCommitteeService<B>,
    triggers: &DutyTriggers,
    clock: &SlotClock,
    slot: u64,
    slot_duties: &[crate::beacon_node::dto::AttesterDutyDto],
    conflicting: &std::collections::BTreeSet<u64>,
    committee: &[crate::beacon_node::dto::PtcDutyDto],
    sync_duties: &[crate::beacon_node::dto::SyncDutyDto],
    store: &RwLock<ValidatorStore>,
) {
    // Dropped unsent when the attestation part ends without signing (no
    // duties, or abandoned), which releases the vote just the same.
    let (attested, attestations_out) = tokio::sync::oneshot::channel::<()>();
    let attest = async {
        if !slot_duties.is_empty() {
            attest_and_aggregate(
                attestation,
                aggregation,
                triggers,
                clock,
                slot,
                slot_duties,
                conflicting,
                store,
                attested,
            )
            .await;
        }
    };
    let vote = async {
        if clock.is_gloas(slot) && !committee.is_empty() {
            if clock.is_pq(slot) {
                let _ = attestations_out.await;
            }
            payload_attest(payload_attestation, triggers, clock, slot, committee, store).await;
        }
    };
    tokio::join!(
        attest,
        vote,
        sync_committee_duty(sync_committee, triggers, clock, slot, sync_duties, store)
    );
}

/// Run one slot's sync committee duty: sign the head when the slot's block
/// arrives or at the message deadline, whichever comes first, then aggregate
/// at the contribution deadline if a root was signed.
///
/// Each half is bounded by the end of the slot, like the other duties, and
/// failures are logged and counted rather than propagated. Nothing here is
/// slashable, so abandoning a half costs only that half.
async fn sync_committee_duty<B: BeaconNodeApi>(
    service: &SyncCommitteeService<B>,
    triggers: &DutyTriggers,
    clock: &SlotClock,
    slot: u64,
    duties: &[crate::beacon_node::dto::SyncDutyDto],
    store: &RwLock<ValidatorStore>,
) {
    if duties.is_empty() {
        return;
    }
    let now = SystemTime::now();
    let (wait, budget) = (
        clock.until_sync_message(slot, now),
        clock.remaining_in(slot, now),
    );
    let messages = triggers.publish_sync_messages(service, slot, wait, duties, store);
    let root = match tokio::time::timeout(budget, messages).await {
        Ok(Ok(root)) => root,
        Ok(Err(err)) => {
            error!(%slot, %err, "Failed to publish sync committee messages for this slot");
            metrics::inc_sync_committee_failures();
            return;
        }
        Err(_) => {
            warn!(
                %slot,
                budget_ms = budget.as_millis() as u64,
                "Sync committee messages ran past the end of their slot and were abandoned"
            );
            metrics::inc_sync_committee_failures();
            return;
        }
    };
    let Some(root) = root else {
        return;
    };

    tokio::time::sleep(clock.until_contribution(slot, SystemTime::now())).await;
    let budget = clock.remaining_in(slot, SystemTime::now());
    match tokio::time::timeout(budget, service.aggregate(slot, root, duties, store)).await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            error!(%slot, %err, "Failed to publish this slot's sync contributions");
            metrics::inc_sync_contribution_failures();
        }
        Err(_) => {
            warn!(
                %slot,
                budget_ms = budget.as_millis() as u64,
                "Sync aggregation ran past the end of its slot and was abandoned"
            );
            metrics::inc_sync_contribution_failures();
        }
    }
}

/// Run one slot's attestation duty, when the slot's block arrives or at the
/// attester offset, whichever comes first, and, when it produced data, the
/// aggregation duty that follows it at its own offset.
///
/// Split out of the loop so the loop can go on to the payload committee duty
/// whether or not this client has an attester duty in the slot.
///
/// `attested` is told once the attestations are out, or the duty failed or
/// gave up, before the aggregation's wait.
#[allow(clippy::too_many_arguments)]
async fn attest_and_aggregate<B: BeaconNodeApi>(
    attestation: &AttestationService<B>,
    aggregation: &AggregationService<B>,
    triggers: &DutyTriggers,
    clock: &SlotClock,
    slot: u64,
    slot_duties: &[crate::beacon_node::dto::AttesterDutyDto],
    conflicting: &std::collections::BTreeSet<u64>,
    store: &RwLock<ValidatorStore>,
    attested: tokio::sync::oneshot::Sender<()>,
) {
    // Bound the slot's work by what is left of the slot.
    //
    // Nothing else does. The per-request timeout in `HttpBeaconNode` is 8
    // seconds, failover tries each node in turn, and `attest` makes two
    // calls, so one hung node can carry a 12-second slot's duty well past
    // the slot itself and into the next one, whose duty is then late in
    // turn. An attestation that misses its slot is worth little; one that
    // also delays the next slot's is worth less than nothing.
    //
    // Dropping the future mid-flight is safe here specifically because of
    // slashing protection: it records before signing, so a duty abandoned
    // between signing and submission cannot be re-signed next slot under
    // the same target. That is the intended outcome and matches `attest`'s
    // own "do not retry within a slot" rule; the attestation is simply
    // lost.
    let now = SystemTime::now();
    let (wait, budget) = (
        clock.until_attestation(slot, now),
        clock.remaining_in(slot, now),
    );
    let attempt = tokio::time::timeout(
        budget,
        triggers.attest(attestation, slot, wait, slot_duties, store),
    );
    let outcome = attempt.await.unwrap_or_else(|_| {
        warn!(
            %slot,
            budget_ms = budget.as_millis() as u64,
            "Attestation duty ran past the end of its slot and was abandoned"
        );
        metrics::inc_attestation_deadline_missed();
        Err(Error::AttestationDeadline { slot })
    });
    // A committee vote waiting for the cores (see `serve_slot_duties`) may go
    // now; nobody waiting is fine.
    let _ = attested.send(());
    match outcome {
        // `attest` scopes its own read guard away from every await (see
        // its doc comment), so passing the shared `store` straight
        // through here holds nothing across this call.
        Ok(attested) => {
            if attested.published > 0 {
                let elapsed = SystemTime::now()
                    .duration_since(clock.start_of(slot))
                    .unwrap_or_default();
                metrics::observe_publication_delay(elapsed.as_secs_f64());
            }

            // Aggregation, for whichever of this slot's duties this client
            // was selected for.
            //
            // Reached only when the attestation duty produced data, since
            // that data is what names the aggregate to ask for. It is not
            // gated on anything having been *published*, though: an
            // aggregator collects the whole committee's votes, so the duty
            // is still owed when this client's own signatures were refused.
            if let Some(data) = attested.data {
                let delay = clock.until_aggregation(slot, SystemTime::now());
                tokio::time::sleep(delay).await;
                aggregate(
                    aggregation,
                    clock,
                    slot,
                    &data,
                    slot_duties,
                    conflicting,
                    store,
                )
                .await;
            }
        }
        Err(err) => {
            error!(%slot, %err, "Failed to publish attestations for this slot");
            metrics::inc_attestation_failures();
        }
    }
}

/// Run one slot's payload timeliness committee duty, when the slot's payload
/// and its blob data are available or three quarters into the slot,
/// whichever comes first, bounded by what is left of the slot.
///
/// The budget is the end of the slot, like the aggregation's and for the same
/// reason: this is the last duty in its slot, so the only thing past its
/// deadline is the next slot's work. A vote that arrives after its slot is
/// worthless, since the committee's attestations are only counted for the slot
/// they are about.
///
/// Abandoning it is safe: the service records per validator at signing time, so
/// a duty dropped mid-flight is lost rather than re-signed. Failures are logged
/// and counted rather than propagated, like every other duty's.
async fn payload_attest<B: BeaconNodeApi>(
    service: &PayloadAttestationService<B>,
    triggers: &DutyTriggers,
    clock: &SlotClock,
    slot: u64,
    committee: &[crate::beacon_node::dto::PtcDutyDto],
    store: &RwLock<ValidatorStore>,
) {
    let now = SystemTime::now();
    let (wait, budget) = (
        clock.until_payload_attestation(slot, now),
        clock.remaining_in(slot, now),
    );
    let votes = triggers.attest_payload(service, slot, wait, committee, store);
    let attempt = tokio::time::timeout(budget, votes);
    match attempt.await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            error!(%slot, %err, "Failed to publish payload attestations for this slot");
            metrics::inc_payload_attestation_failures();
        }
        Err(_) => {
            warn!(
                %slot,
                budget_ms = budget.as_millis() as u64,
                "Payload attestation duty ran past the end of its slot and was abandoned"
            );
            metrics::inc_payload_attestation_failures();
        }
    }
}

/// Run one slot's aggregation, bounded by what is left of the slot.
///
/// # The budget is the end of the slot, not the attester offset
///
/// Looser than the proposal's, because the thing it competes with is different.
/// A proposal that overruns eats into this client's own attestations, which are
/// due for every validator it holds. An aggregation is already the last duty in
/// its slot, so the only thing past its deadline is the next slot's work, and
/// the same budget the attestation gets is the right one.
///
/// Abandoning it is cheap and safe. Nothing here is slashable (see
/// [`crate::aggregation`]), so a dropped future costs one aggregate and
/// nothing else, and other aggregators were selected for the same committee.
///
/// Failures are logged and counted rather than propagated, like the proposal's:
/// one slot's aggregate must not stop the client attesting for the rest of the
/// epoch.
async fn aggregate<B: BeaconNodeApi>(
    aggregation: &AggregationService<B>,
    clock: &SlotClock,
    slot: u64,
    data: &ethlambda_types::beacon::containers::shared::AttestationData,
    duties: &[crate::beacon_node::dto::AttesterDutyDto],
    conflicting: &std::collections::BTreeSet<u64>,
    store: &RwLock<ValidatorStore>,
) {
    // None for a committee the slot's duties, withheld ones included, give
    // more than one length (see `cleared_slot_duties`).
    let duties: Vec<_> = duties
        .iter()
        .filter(|duty| !conflicting.contains(&duty.committee_index))
        .cloned()
        .collect();
    let duties = duties.as_slice();
    let budget = clock.remaining_in(slot, SystemTime::now());
    // PQ aggregators are the aggregation committee and publish what the node
    // proved; see `AggregationService::aggregate_pq`.
    let outcome = if data.target.epoch >= aggregation.pq_fork_epoch() {
        tokio::time::timeout(budget, aggregation.aggregate_pq(clock, slot, data, duties)).await
    } else {
        tokio::time::timeout(budget, aggregation.aggregate(slot, data, duties, store)).await
    };
    match outcome {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            error!(%slot, %err, "Failed to publish this slot's aggregates");
            metrics::inc_aggregation_failures();
        }
        Err(_) => {
            warn!(
                %slot,
                budget_ms = budget.as_millis() as u64,
                "Aggregation ran past the end of its slot and was abandoned"
            );
            metrics::inc_aggregation_failures();
        }
    }
}

/// Run one slot's proposal, bounded by what is left before the attestation is
/// due.
///
/// Split out of the loop so the deadline's reasoning has somewhere to live, and
/// so the loop body stays readable with two duties in it.
///
/// # The budget is the attester offset, not the end of the slot
///
/// Deliberately tighter than the attestation's own budget. A block published
/// after the attester offset has already lost most of its value, because that
/// is the point at which attesters stop waiting for it and vote for the
/// previous head; the specification defines no block-production deadline of its
/// own, and this is the nearest thing to one that it does define. Meanwhile
/// every second spent here past that point comes straight out of this client's
/// own attestations, which are due for every validator it holds rather than for
/// the one proposing.
///
/// So: a proposal that overruns is abandoned, and the slot's attesters still
/// vote. Dropping the future mid-flight is safe for the same reason it is on
/// the attestation path, and only for that reason: `ProposalService` records
/// the slot in slashing protection before signing, so a block abandoned between
/// signing and publication cannot be signed a second time.
///
/// Failures are logged and counted rather than propagated. A proposal is one
/// slot's work; losing it must not stop the client attesting for the rest of
/// the epoch.
async fn propose<B: BeaconNodeApi + 'static>(
    proposal: &ProposalService<B>,
    clock: &SlotClock,
    slot: u64,
    duty: &crate::beacon_node::dto::ProposerDutyDto,
    store: &RwLock<ValidatorStore>,
) {
    let budget = clock.until_attestation(slot, SystemTime::now());
    let deadline = tokio::time::Instant::now() + budget;
    match proposal.propose_by(slot, duty, store, deadline).await {
        // The service took the delay when the node accepted the block: a
        // full one's before a gloas envelope's publish, a blinded one's in
        // the task that published it.
        Ok(Proposed::Full(_) | Proposed::Blinded(BlindedOutcome::Published(_))) => {}
        // Already logged at error and counted on its own series; the block
        // may well be out, so it is neither a published-in-time delay nor a
        // failure.
        Ok(Proposed::Blinded(BlindedOutcome::Unconfirmed)) => {}
        // The beacon node waits up to 5 s for the relay, which can outlast
        // this budget. Not a missed proposal: the publish goes on, on its own
        // task, which reports and counts the real outcome.
        Ok(Proposed::Blinded(BlindedOutcome::StillPublishing)) => {
            info!(
                %slot,
                validator = duty.validator_index,
                budget_ms = budget.as_millis() as u64,
                "Blinded block signed; its publish outlived the proposal budget and continues"
            );
        }
        Err(Error::ProposalDeadline { .. }) => {
            warn!(
                %slot,
                validator = duty.validator_index,
                budget_ms = budget.as_millis() as u64,
                "Block proposal ran past the point attesters stop waiting and was abandoned"
            );
            metrics::inc_block_proposal_failures();
        }
        Err(err) => {
            error!(%slot, validator = duty.validator_index, %err, "Failed to propose this slot's block");
            metrics::inc_block_proposal_failures();
        }
    }
}

/// What one epoch's [`refresh_epoch`] leaves the duty loop to do.
#[derive(Debug, Default)]
struct Refreshed {
    /// Whether the attester schedule moved, in this refresh or in an earlier
    /// attempt abandoned after it moved it (see
    /// [`DutiesService::take_attesters_moved`]). When it did, the beacon node
    /// is owed this client's subnet subscriptions, which the caller sends once
    /// the slot's block is out rather than having them sent from the refresh:
    /// each needs a selection proof, a round trip per remote key, and the
    /// refresh can run ahead of the proposal. See [`send_owed`].
    moved: bool,
    /// The pubkeys a builder registration is signed for: those the beacon
    /// node resolved to an index whose validator is pending or active (see
    /// [`is_registrable`]).
    registrable: Vec<BlsPubkey>,
    /// Every validator the beacon node resolved to an index, which the duty
    /// loop re-sends the proposer preparations of each slot until the next
    /// refresh (see [`Preparations`]).
    resolved: Vec<ValidatorEntry>,
}

/// What the duty loop runs at a slot boundary before it proposes, which is as
/// little as the slot's block can do with.
///
/// An epoch's refresh is up to a dozen requests, and the block needs one
/// thing from it: whether one of this client's validators proposes. So:
///
/// - **The whole refresh**, when it is due and the schedule held cannot say
///   who acts this epoch: no validator index resolved yet (the first slot
///   served) or no attester schedule for the epoch (its lookahead failed).
///   Returned, for the caller to settle. Not cut off at the end of the slot,
///   unlike the refresh run after a block: with nothing held there is no
///   duty for the loop to get back to, and a refresh that restarted from its
///   first request every slot could never get past a hung first node. Each
///   request is bounded by its own timeout, so the fallback does reach the
///   next node, as it did when every refresh ran this way.
/// - **This epoch's proposers alone**, when no proposer schedule is held for
///   it: before fulu, where they cannot be fetched an epoch ahead, or after a
///   prefetch that failed. Bounded by the proposal's own budget, the
///   attester offset, since a block cannot be proposed past it anyway. A
///   failure is logged, and the next slot asks again.
/// - **Nothing**, otherwise: the case at every first slot of a fulu or later
///   epoch (PQ's included), whose proposers the previous epoch's refresh
///   fetched. The refresh then runs after the block (see the duty loop in
///   [`run`]).
#[allow(clippy::too_many_arguments)]
async fn ahead_of_block<B: BeaconNodeApi>(
    beacon_node: &Arc<B>,
    duties: &mut DutiesService<B>,
    pubkeys: &[BlsPubkey],
    clock: &SlotClock,
    slot: u64,
    refresh_due: bool,
    settings: &ProposerSettings,
    context: &SigningContext,
) -> Option<Result<Refreshed>> {
    let epoch = clock.epoch_of(slot);
    let schedule_held = !duties.indices().is_empty() && duties.holds_attesters(epoch);
    if refresh_due && !schedule_held {
        let refreshed = refresh_epoch(beacon_node, duties, pubkeys, epoch, settings, context);
        return Some(refreshed.await);
    }

    if !duties.holds_proposers(epoch) && !duties.indices().is_empty() {
        let version = ProposerDutiesVersion::for_epoch(&context.config(), epoch);
        let budget = clock.until_attestation(slot, SystemTime::now());
        let fetched = tokio::time::timeout(budget, duties.refresh_proposers(epoch, version));
        match fetched.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                warn!(%slot, %err, "Proposer duties fetch failed; asking again next slot");
            }
            Err(_) => {
                warn!(
                    %slot,
                    budget_ms = budget.as_millis() as u64,
                    "Proposer duties fetch ran past this slot's proposal budget; asking again \
                     next slot"
                );
            }
        }
    }
    None
}

/// [`refresh_epoch`], abandoned once `budget` runs out.
///
/// Dropping it mid-way is safe: every fetch in it answers in full before it
/// changes the schedule it fetched (see [`DutiesService::refresh_around`]), so
/// an abandoned refresh leaves each schedule either refreshed or as it was,
/// never half of one. It is retried at the next slot, as a failed one is, and
/// a move it made to the attester schedule waits on the service for that
/// retry to report, so the subscriptions it owes are not lost with it.
///
/// A retry starts again from the first request. Against a first node that
/// hangs each request to its timeout, a refresh cut off every slot may never
/// complete. The epoch's own schedule stays in use meanwhile, and an epoch
/// that starts with no lookahead held refreshes ahead of its block without
/// this deadline (see [`ahead_of_block`]).
#[allow(clippy::too_many_arguments)]
async fn bounded_refresh<B: BeaconNodeApi>(
    beacon_node: &Arc<B>,
    duties: &mut DutiesService<B>,
    pubkeys: &[BlsPubkey],
    slot: u64,
    epoch: u64,
    settings: &ProposerSettings,
    context: &SigningContext,
    budget: std::time::Duration,
) -> Result<Refreshed> {
    let refreshed = refresh_epoch(beacon_node, duties, pubkeys, epoch, settings, context);
    tokio::time::timeout(budget, refreshed)
        .await
        .unwrap_or(Err(Error::DutyRefreshDeadline { epoch, slot }))
}

/// Run the epoch's refresh, deferred past the slot's block, beside the slot's
/// duties (`slot_work`), and hand back what it settled to. `refresh` has been
/// through [`settle_refresh`] already, so an error from it is one that stops
/// the client.
///
/// Such an error stops the slot's duties at once, where they stand, rather
/// than once they end. With `--shut-down-when-slashed` a refresh that finds a
/// key slashed returns one, and waiting would leave every other key
/// attesting, aggregating and serving its committees for the rest of the
/// slot after the stop was decided; the refresh asks for the slashed flags
/// before anything else, so it usually ends ahead of the slot's attestations.
/// A doppelganger sighting stops the duty loop the same way (see
/// `doppelganger_watch` in [`run`]), and dropping the duties mid-flight is
/// safe for the same reason: slashing protection records before signing (see
/// [`attest_and_aggregate`]).
///
/// Anything else, a refresh that failed and is retried included, waits for
/// both, so the slot's duties run to their end.
async fn beside_slot_duties<T>(
    refresh: impl Future<Output = Result<T>>,
    slot_work: impl Future<Output = ()>,
) -> Result<T> {
    let slot_work = async {
        slot_work.await;
        Ok::<(), Error>(())
    };
    let (settled, ()) = tokio::try_join!(refresh, slot_work)?;
    Ok(settled)
}

/// Record a refresh's outcome in the duty loop's state, and hand back what it
/// leaves owing for [`send_owed`].
///
/// One that got through marks `epoch` refreshed and replaces the validators
/// whose preparations are re-sent every slot. One that failed leaves both as
/// they were, so the held schedule stays in use and the next slot tries again.
/// Only a failure that will not fix itself is returned, to stop the client.
///
/// `node_syncing` is set by a refresh that found the node syncing or
/// optimistic and cleared by one that got through; a failure that says
/// nothing of the node's sync state leaves it. The duty loop proposes no
/// block while it is set (see [`run`]).
fn settle_refresh(
    epoch: u64,
    outcome: Result<Refreshed>,
    last_epoch: &mut Option<u64>,
    resolved: &mut Arc<Vec<ValidatorEntry>>,
    node_syncing: &mut bool,
) -> std::result::Result<Option<Refreshed>, Error> {
    match outcome {
        Ok(mut refreshed) => {
            *last_epoch = Some(epoch);
            *resolved = Arc::new(std::mem::take(&mut refreshed.resolved));
            *node_syncing = false;
            Ok(Some(refreshed))
        }
        Err(Error::BeaconNodeSyncing) => {
            warn!(
                %epoch,
                "Failed to refresh duties: the beacon node is syncing or optimistic; keeping the \
                 previous schedule and proposing no block until a refresh gets through"
            );
            *node_syncing = true;
            Ok(None)
        }
        // A beacon node that is down, syncing, slow or answering badly will
        // likely answer later, so keep the schedule already held and try
        // again. Anything else will not fix itself, and looping on it would
        // hide the cause behind a warning every slot.
        Err(err) if err.is_retryable() => {
            warn!(%epoch, %err, "Failed to refresh duties; keeping the previous schedule");
            Ok(None)
        }
        // A slashed key under `--shut-down-when-slashed`, whose reason
        // `slashed` has already logged. Every other error `refresh_epoch` can
        // produce comes from a `BeaconNodeApi` call or its deadline, and every
        // variant those raise is classified retryable (see
        // `Error::is_retryable`).
        Err(err) => {
            error!(%epoch, %err, "Cannot refresh duties; stopping");
            Err(err)
        }
    }
}

/// Tell `/health` that `epoch`'s refresh got through, resolving `resolved`
/// validators, and how far the schedule it left reaches: through the
/// lookahead epoch only when its fetch went through, since `refresh_around`
/// shrugs a failed one off and the schedule then ends with this epoch. With
/// no validator resolved there is no schedule to run out, and nothing to fetch
/// for the next epoch either, so it stands until the next refresh.
fn report_refreshed<B: BeaconNodeApi>(
    health: &client_health::ClientHealth,
    duties: &DutiesService<B>,
    epoch: u64,
    resolved: usize,
) {
    let covered_through = if resolved == 0 || duties.holds_attesters(epoch + 1) {
        epoch + 1
    } else {
        epoch
    };
    health.epoch_refreshed(resolved, covered_through);
}

/// Send what a refresh left owing, from tasks of their own, once the slot's
/// block is out: the subnet subscriptions when it moved the attester
/// schedule, and the builder registrations of the validators it resolved.
///
/// Each subscription needs a selection proof, and each registration signed
/// anew a signature: for a remote key, a round trip to its signer. Awaited
/// on the duty loop, a slow signer would stand between the slot boundary and
/// a block, a block from a local key included, for as long as the signing
/// budget lets it; started before the proposal, they would queue ahead of the
/// block's own signatures at the same signer (requests to one signer are
/// capped, see `Web3Signer`).
///
/// Nothing waits on them. The schedule covers this epoch and the next, so the
/// duties that are near were subscribed an epoch ago, and the proofs are
/// remembered for the aggregation whenever they land. A missed registration
/// costs at most a builder block, never a duty. Only a refresh that got all
/// the way through leaves anything owing, so a failing one does not respawn a
/// full registration send every slot.
#[allow(clippy::too_many_arguments)]
fn send_owed<B: BeaconNodeApi + 'static>(
    owed: Refreshed,
    slot: u64,
    epoch: u64,
    beacon_node: &Arc<B>,
    duties: &DutiesService<B>,
    store: &Arc<RwLock<ValidatorStore>>,
    context: &Arc<SigningContext>,
    registration: &Option<Arc<RegistrationService<B>>>,
    distributed: Option<&Arc<distributed::Distributed<B>>>,
) {
    if owed.moved {
        spawn_subscriptions(
            slot,
            epoch,
            beacon_node,
            duties,
            store,
            context,
            distributed,
        );
    }
    if let Some(registration) = registration {
        let registration = registration.clone();
        tokio::spawn(registration.register_all(epoch, owed.registrable, store.clone()));
    }
}

/// Send the subnet subscriptions of every attester duty held, from a task of
/// its own: after the attester schedule moved, a node was let back in, or the
/// schedule was swapped. See [`send_owed`] for why nothing waits on it.
///
/// In distributed mode, the epoch's selection round for the duties from
/// `slot` on instead: the subscriptions go out, the middleware's combined
/// proofs are asked for, and those they select are subscribed again with
/// the role (see [`distributed::Distributed::spawn_round`]). `slot` is the
/// first slot whose duties are still to be served, so a caller that runs
/// after the slot's duties passes the next one.
///
/// At a PQ slot a duty's aggregator role is the node's `is_aggregator` rather
/// than a BLS selection proof; `subscribe` reads either.
fn spawn_subscriptions<B: BeaconNodeApi + 'static>(
    slot: u64,
    epoch: u64,
    beacon_node: &Arc<B>,
    duties: &DutiesService<B>,
    store: &Arc<RwLock<ValidatorStore>>,
    context: &Arc<SigningContext>,
    distributed: Option<&Arc<distributed::Distributed<B>>>,
) {
    let schedule = duties.all();
    if let Some(distributed) = distributed {
        distributed.spawn_round(slot, schedule, store);
        return;
    }
    let (beacon_node, store, context) = (beacon_node.clone(), store.clone(), context.clone());
    tokio::spawn(async move {
        let subscribed = subscriptions::subscribe(&beacon_node, &schedule, &store, &context);
        let _ = subscribed.await.inspect_err(|err| {
            warn!(%epoch, %err, "Failed to subscribe to attestation subnets");
        });
    });
}

/// Check this epoch's and the next one's held schedules against the node's
/// dependent roots, within `budget`, and refetch those a reorg moved. Returns
/// whether the attester schedule moved, which owes the node this client's
/// subnet subscriptions again. Read off the service
/// ([`DutiesService::take_attesters_moved`]) rather than from each check's
/// answer: a check that replaced the attester schedule and then failed or ran
/// out of budget on the payload committee fetch would lose the move, and the
/// next slot's check finds the roots matching.
///
/// # Why every slot
///
/// The epoch refresh compares roots once an epoch, and nothing else noticed a
/// reorg between two refreshes: the next epoch's attester and payload
/// committee schedules go stale on an ordinary one-slot reorg at the epoch
/// boundary, and the subscriptions computed from them with it; this epoch's,
/// on a reorg deeper than an epoch, which long non-finality makes ordinary.
/// One v2 proposer duties request per epoch checked, and the refetch only
/// when a root moved (see [`DutiesService::follow_dependent_root`]), so a
/// held schedule is never more than a slot behind the chain the node
/// follows. Polled rather than driven by `head` events: no event stream to
/// keep, reconnect and pick a node for, and a node more than 32 slots behind
/// sends no `head` at all.
///
/// # Only from fulu
///
/// Before fulu the next epoch's proposers are not fixed in advance, so no
/// cheap request names the next epoch's root, and this epoch's attester root
/// moves only on a reorg deeper than an epoch. Such an epoch is checked at
/// its refresh alone, as before. Every PQ epoch after the first is checked.
///
/// # The payload committee
///
/// Checked for a gloas or later epoch other than the gloas fork epoch, whose
/// committee has a dependent root of its own. Its lookahead, the next
/// epoch's, is the schedule [`fetch_ptc_lookahead`] keeps off the epoch's
/// first slot because a head still in the previous epoch answers it only by
/// advancing a state through two epoch transitions. The duty loop calls this
/// only once the epoch's refresh got through, after the slot's duties, so the
/// head has normally entered this epoch by then and the committee is read off
/// its state.
///
/// Failures are logged at debug: this runs every slot, and the slot's duties
/// already report a node that is down. Cut off at `budget` with whatever it
/// had done kept, since each fetch answers in full before it changes its
/// schedule.
async fn follow_dependent_roots<B: BeaconNodeApi>(
    duties: &mut DutiesService<B>,
    epoch: u64,
    budget: std::time::Duration,
    config: &ethlambda_types::beacon::config::Config,
) -> bool {
    use ethlambda_types::beacon::fork::ForkName;

    let probe = async {
        for target in [epoch, epoch + 1] {
            if !ProposerDutiesVersion::fixed_ahead(config, target) {
                continue;
            }
            let ptc = config.fork_at_epoch(target) >= ForkName::Gloas
                && target != config.gloas_fork_epoch;
            let checked = duties.follow_dependent_root(target, ptc).await;
            let _ = checked.inspect_err(|err| {
                debug!(epoch = target, %err, "Dependent root check failed; trying again next slot");
            });
        }
    };
    if tokio::time::timeout(budget, probe).await.is_err() {
        debug!(%epoch, "Dependent root check ran out of slot; trying again next slot");
    }
    duties.take_attesters_moved()
}

/// Resolve any newly activated validators and refresh the duty schedule.
///
/// Sends no subnet subscription and no builder registration itself: both
/// need signatures, so the duty loop sends them from tasks of their own, off
/// the path to the slot's block. See [`Refreshed`].
///
/// Asks no node whether it is syncing: the duty loop runs this only in a slot
/// its per-slot sync check passed (see [`beacon_node::health`]).
async fn refresh_epoch<B: BeaconNodeApi>(
    beacon_node: &Arc<B>,
    duties: &mut DutiesService<B>,
    pubkeys: &[BlsPubkey],
    epoch: u64,
    settings: &ProposerSettings,
    context: &SigningContext,
) -> Result<Refreshed> {
    // Nothing to resolve, nothing to schedule, nothing to register. Returning
    // here also keeps an empty pubkey list away from `validator_indices`, whose
    // endpoint reads one as "every validator on the chain".
    //
    // The indices of keys no longer held are forgotten here too: the duty
    // loop's own fetches between refreshes (the proposers ahead of a block,
    // the payload committee retry) ask for nothing without indices, and
    // would otherwise keep asking for validators whose keys were all deleted.
    if pubkeys.is_empty() {
        duties.set_indices(Vec::new());
        // No key loaded is no key slashed: forgets any that keymanager
        // deletes took out, in the duties service too, so a key imported
        // again before the next refresh is not withheld there alone.
        context.slashed().observe(&[])?;
        duties.set_slashed(context.slashed().indices());
        return Ok(Refreshed::default());
    }

    // Re-resolved every epoch, not once at startup: a validator can be
    // deposited but not yet activated, in which case it has no index to ask
    // duties for until it is.
    //
    // Only the keys asked for: a node that answers for more must not have this
    // client fetch duties for, prepare, register, report slashed or stop over
    // a validator it does not hold.
    let asked: HashSet<&BlsPubkey> = pubkeys.iter().collect();
    let answered = beacon_node.validator_indices(pubkeys).await?;
    let answered_count = answered.len();
    let entries: Vec<ValidatorEntry> = answered
        .into_iter()
        .filter(|entry| asked.contains(&entry.pubkey))
        .collect();
    if entries.len() != answered_count {
        warn!(
            answered = answered_count,
            kept = entries.len(),
            "The beacon node answered for validators this client did not ask about; ignoring them"
        );
    }
    let indices: Vec<ValidatorIndex> = entries.iter().map(|entry| entry.index).collect();
    if indices.len() != pubkeys.len() {
        info!(
            resolved = indices.len(),
            loaded = pubkeys.len(),
            "Some validators have no index yet; they are not active on chain"
        );
    }
    // Kept as a continuously updated gauge, not just the one-shot warning in
    // `DutiesService::refresh` (which only fires once per empty-to-nonempty
    // transition): an operator needs to see "no validator indices resolved"
    // stay visible in monitoring for as long as it is true, not read it off
    // a single log line from whenever it first happened.
    metrics::set_validators_resolved(indices.len() as u64);
    duties.set_indices(indices);
    // Before anything is fetched or sent for the epoch, so a key found slashed
    // has no duty, preparation or registration from here on, and
    // `--shut-down-when-slashed` stops the client ahead of all of them.
    context.slashed().observe(&entries)?;
    duties.set_slashed(context.slashed().indices());

    // Sent here, with the epoch's duties, and then again every slot by the
    // duty loop (see `Preparations`). Ahead of a block only on the refresh the
    // loop runs before one (see `ahead_of_block`), the first slot served
    // among them, when the node may not have heard from this client yet.
    //
    // A failure is logged rather than propagated. The consequence is a payload
    // built for the wrong address, which the check before signing catches; the
    // consequence of returning here would be losing this epoch's attester
    // duties, which is worse and unrelated. The duty loop sends again once
    // this slot's duties are done.
    let sent = prepare_proposers(beacon_node.as_ref(), &entries, settings).await;
    let _ = sent.inspect_err(|err| {
        warn!(
            %epoch,
            %err,
            "Failed to register this client's fee recipients; a block proposed before the \
             re-send after this slot's duties may pay somewhere else"
        );
    });

    duties.refresh_around(epoch, &context.config()).await?;
    refresh_ptc(duties, epoch, context).await;
    refresh_sync(beacon_node, duties, epoch, context).await;
    metrics::set_duties_held(duties.all().len() as u64);
    let registrable = entries.iter().filter(|entry| is_registrable(entry));
    Ok(Refreshed {
        // Taken here, after the last await, rather than from
        // `refresh_around`'s answer: a refresh abandoned after that answer
        // would lose it, and its retry sees the same roots.
        moved: duties.take_attesters_moved(),
        registrable: registrable.map(|entry| entry.pubkey).collect(),
        resolved: entries,
    })
}

/// Tell the beacon node the address each of `entries`' blocks pays: one
/// `prepare_beacon_proposer` call, or none when no validator has an address.
/// The epoch refresh's send; the duty loop's per-slot one is [`Preparations`].
async fn prepare_proposers<B: BeaconNodeApi>(
    beacon_node: &B,
    entries: &[ValidatorEntry],
    settings: &ProposerSettings,
) -> Result<()> {
    let preparations = preparations(entries, settings);
    if preparations.is_empty() {
        return Ok(());
    }
    beacon_node.prepare_beacon_proposer(&preparations).await
}

/// One preparation for each of `entries` that has an address, its own or the
/// default, as `settings` names it now.
///
/// A validator with neither is left out: there is nothing to tell the node,
/// which then picks an address itself, as the startup warning says. So is a
/// slashed one, whose block the chain would refuse (see [`slashed`]).
fn preparations<'a>(
    entries: impl IntoIterator<Item = &'a ValidatorEntry>,
    settings: &ProposerSettings,
) -> Vec<ProposerPreparationDto> {
    entries
        .into_iter()
        .filter(|entry| !entry.slashed)
        .filter_map(|entry| {
            let fee_recipient = settings.fee_recipient(&entry.pubkey)?;
            Some(ProposerPreparationDto {
                validator_index: entry.index,
                fee_recipient: crate::beacon_node::dto::encode_hex(&fee_recipient.0),
            })
        })
        .collect()
}

/// The proposer preparations, sent again once every slot's duties are done.
///
/// # Every slot, not once an epoch
///
/// As Lighthouse's validator client does. A node keeps a preparation for the
/// epoch it arrived in and two more, and loses all of them when it restarts;
/// until the next one arrives it builds its own payloads for its fallback fee
/// recipient, which is the zero address unless its operator set one.
/// Sent only by the epoch refresh, a restart mid-epoch cost the rest of that
/// epoch's local blocks their execution-layer rewards: six blocks on a devnet,
/// from a beacon node killed 14 slots into its epoch. Sent every slot, a
/// restart costs at most a proposal that comes before the first re-send the
/// node is back up for, which is within a slot of its return.
///
/// # What is sent
///
/// The validators the last refresh resolved that the store still holds, each
/// with the address [`ProposerSettings`] gives it at the send, so a
/// keymanager change to a fee recipient reaches the node after the duties of
/// the slot it is made in, or the next slot's while a slow node still holds
/// the last send (see below). Three cases that does not cover:
///
/// - **A key deleted through the keymanager** (`DELETE /eth/v1/keystores` or
///   `/remotekeys`) is not sent again. Its overrides are forgotten with it, so
///   it would otherwise go out with `--suggested-fee-recipient`, overwriting
///   the preparation of a client the key moved to on the same node. The node
///   keeps the address it was last given until it expires it or restarts.
///   Imported again before the next refresh, the key is sent again, with the
///   defaults a key starts on once its overrides are forgotten.
/// - **A `DELETE` of a validator's fee recipient that leaves it no address**
///   (no `--suggested-fee-recipient` either) sends nothing for it, so the node
///   keeps the address it was last given, the same way.
/// - **A key imported mid-epoch** is not sent until the next refresh resolves
///   its index. Nothing is lost: that refresh is also what fetches its
///   proposer duties (they are narrowed to the indices it resolves, see
///   [`DutiesService::set_indices`]), so this client proposes no block for it
///   before the refresh that prepares it.
///
/// # One send at a time
///
/// Each send reads the settings, then waits on every node. Against a slow
/// node a send can outlive the next slot's, and two in flight could land in
/// either order, reverting a fee recipient changed in between. So a send that
/// finds the last one still running skips, and the slot after it sends what
/// is current then (see [`crate::in_flight`]). A node that never answers is
/// cut off by the HTTP client's request timeout, 8 s, so a hung node costs
/// the healthy ones only the re-sends that come due while a send waits on it:
/// at most every other one on 12 s slots, more on shorter ones, never all of
/// them.
///
/// The epoch refresh's send does not take part. It is the first a node hears
/// of a validator the refresh resolved for the first time, and on the first
/// slot served it runs ahead of the slot's block (see `ahead_of_block`), where
/// skipping would cost that proposal its preparation. A re-send still in
/// flight from the slot before can then land after it, which is why the
/// refresh's slot re-sends too, once its duties are done, although its
/// refresh just sent the same: the late send can then cost at most the next
/// proposal. If it is still running at that point, that re-send skips and the
/// next slot's puts the current address back.
///
/// # Quiet on failure
///
/// A node that is down, restarting or refusing costs a `debug!` line, here
/// and per node (see [`BeaconNodeApi::prepare_beacon_proposer_quietly`]): the
/// slot's duties already report a node that is down, and the next slot tries
/// again. The refresh's send still warns.
struct Preparations<B> {
    beacon_node: Arc<B>,
    settings: Arc<ProposerSettings>,
    /// The re-send, while it runs.
    in_flight: InFlight,
}

impl<B: BeaconNodeApi + 'static> Preparations<B> {
    fn new(beacon_node: Arc<B>, settings: Arc<ProposerSettings>) -> Self {
        Self {
            beacon_node,
            settings,
            in_flight: InFlight::default(),
        }
    }

    /// The duty loop's gate, once every slot's duties are done, the
    /// refresh's slot included: spawn the re-send of `resolved`'s
    /// preparations, unless there is nobody to prepare. Returns the spawned
    /// task's handle so a test can await it; the duty loop drops it, as it
    /// does its other sends' handles.
    fn after_slot(
        self: &Arc<Self>,
        slot: u64,
        resolved: &Arc<Vec<ValidatorEntry>>,
        store: &Arc<RwLock<ValidatorStore>>,
    ) -> Option<JoinHandle<()>> {
        if resolved.is_empty() {
            return None;
        }
        let resend = self.clone().resend(slot, resolved.clone(), store.clone());
        Some(tokio::spawn(resend))
    }

    async fn resend(
        self: Arc<Self>,
        slot: u64,
        resolved: Arc<Vec<ValidatorEntry>>,
        store: Arc<RwLock<ValidatorStore>>,
    ) {
        // Before the settings are read, so the sends reach the nodes in the
        // order they read them.
        let Some(_running) = self.in_flight.enter() else {
            debug!(
                %slot,
                "The last fee recipient re-send is still running; skipping this slot's"
            );
            return;
        };
        // Built under the store's read guard, which is released before the
        // send, so a keymanager write waits on no node.
        let preparations = {
            let store = store.read().await;
            let held = resolved
                .iter()
                .filter(|entry| store.contains(&entry.pubkey));
            preparations(held, &self.settings)
        };
        if preparations.is_empty() {
            return;
        }
        let sent = self
            .beacon_node
            .prepare_beacon_proposer_quietly(&preparations)
            .await;
        let _ = sent.inspect_err(|err| {
            debug!(%slot, %err, "Failed to re-send this client's fee recipients");
        });
    }
}

/// The thread that gives keys their VRF trees ([`prepare_vrf_batch`]), one
/// request after another: the keys loaded at startup, then each key the
/// keymanager API imports. A key imported into a running client would
/// otherwise have no tree until a restart, and every proposal of it would be
/// missed. One thread for both, so two trees are never hashed at once: each
/// already takes every core but one.
///
/// A request for a key whose tree is ready, or under way, prepares nothing a
/// second time: it is handled after the one under way, and by then the key
/// holds its tree, or reads back the one just stored. A key deleted before
/// its request is handled is skipped. One deleted while its tree is prepared
/// stays deleted: preparing looks keys up and never registers one, so the
/// tree goes at most to the key the registry no longer holds, and to disk
/// for a later import of it. Once every key a state lookup is for is deleted,
/// the lookup ends at once ([`look_up_vrf_states`]), since it may otherwise
/// ask the beacon node for their indices for ever, ahead of every request
/// made after it.
#[derive(Clone)]
pub struct VrfTrees {
    requests: std::sync::mpsc::Sender<VrfTreeRequest>,
    /// Stops the thread once the last handle is dropped.
    _stop: Arc<tokio_util::sync::DropGuard>,
}

/// One request to [`VrfTrees`]: the keys, and who is told once they are done.
struct VrfTreeRequest {
    pubkeys: Vec<BlsPubkey>,
    done: Option<tokio::sync::oneshot::Sender<()>>,
}

impl VrfTrees {
    /// Starts the thread, which reads records from `vrf_state_url` and asks
    /// `beacon_node` for their indices. Once every handle is dropped, a state
    /// lookup under way is cancelled, no tree is hashed any more but the one
    /// under way, and the thread ends. A lookup also ends with the runtime
    /// this is called in, whose timers and sockets it uses.
    ///
    /// A plain thread, not the runtime's blocking pool, so a shutdown does not
    /// wait minutes for a tree nobody will use; each finished tree is already
    /// on disk for the next start.
    fn start<B: BeaconNodeApi + 'static>(
        validators_dir: PathBuf,
        vrf_state_url: Option<String>,
        beacon_node: Arc<B>,
    ) -> Self {
        let (vrf_trees, thread) = Self::spawn(validators_dir, vrf_state_url, beacon_node);
        if let Err(err) = thread {
            warn!(%err, "Could not start preparing the VRF trees; PQ proposals will be missed");
        }
        vrf_trees
    }

    /// [`Self::start`], with the thread it started.
    fn spawn<B: BeaconNodeApi + 'static>(
        validators_dir: PathBuf,
        vrf_state_url: Option<String>,
        beacon_node: Arc<B>,
    ) -> (Self, std::io::Result<std::thread::JoinHandle<()>>) {
        let (requests, received) = std::sync::mpsc::channel::<VrfTreeRequest>();
        let runtime = tokio::runtime::Handle::current();
        let stop = CancellationToken::new();
        let stopped = stop.clone();
        let thread = std::thread::Builder::new()
            .name("pq-vrf-trees".into())
            .spawn(move || {
                while let Ok(first) = received.recv() {
                    if stopped.is_cancelled() {
                        break;
                    }
                    // The requests waiting are handled together, so a key
                    // asked for twice meanwhile is prepared once.
                    let mut batch = vec![first];
                    batch.extend(received.try_iter());
                    let mut seen = std::collections::HashSet::new();
                    let pubkeys = batch
                        .iter()
                        .flat_map(|request| &request.pubkeys)
                        .copied()
                        .filter(|pubkey| seen.insert(*pubkey))
                        .collect();
                    prepare_vrf_batch(
                        pubkeys,
                        &validators_dir,
                        vrf_state_url.as_ref(),
                        &beacon_node,
                        &runtime,
                        &stopped,
                    );
                    for done in batch.into_iter().filter_map(|request| request.done) {
                        let _ = done.send(());
                    }
                }
            });
        let vrf_trees = Self {
            requests,
            _stop: Arc::new(stop.drop_guard()),
        };
        (vrf_trees, thread)
    }

    /// Asks for `pubkeys`' VRF trees, after every request made before, and
    /// returns at once.
    pub fn prepare(&self, pubkeys: Vec<BlsPubkey>) {
        let request = VrfTreeRequest {
            pubkeys,
            done: None,
        };
        if let Err(err) = self.requests.send(request) {
            warn!(
                keys = err.0.pubkeys.len(),
                "VRF trees are not being prepared; these keys' PQ proposals will be missed until a restart"
            );
        }
    }

    /// Waits until every request made before this call is done.
    #[cfg(test)]
    pub(crate) async fn settled(&self) {
        let (done, finished) = tokio::sync::oneshot::channel();
        let request = VrfTreeRequest {
            pubkeys: Vec::new(),
            done: Some(done),
        };
        if self.requests.send(request).is_ok() {
            let _ = finished.await;
        }
    }
}

/// Give every key of `pubkeys` that still awaits its VRF tree
/// ([`pq::awaits_vrf_tree`]) that tree, one key after another: the tree it
/// stored at an earlier start, else its record from `vrf_state_url` when one
/// is configured, else the tree hashed in full.
///
/// Off the duty path, on [`VrfTrees`]' thread, because hashing a tree takes
/// minutes of every core (`ethlambda_crypto::lean_vrf`), and only a proposal reads
/// one: the keys attest meanwhile, and a proposal that falls before its key's
/// tree is ready is missed and logged as such. One key at a time since each
/// already uses every core.
///
/// A state record is looked up by validator index, which the beacon node
/// resolves, and checked against the key's own seed: a genesis whose
/// validators are not in the file's order only costs those keys the hashing.
///
/// Once `stopped`, the keys left are given none. Each key is the registration
/// it was when the batch began ([`pq::AwaitingVrfTree`]): one deleted and
/// imported again meanwhile is left to the request its import queued.
fn prepare_vrf_batch<B: BeaconNodeApi + 'static>(
    pubkeys: Vec<BlsPubkey>,
    validators_dir: &std::path::Path,
    vrf_state_url: Option<&String>,
    beacon_node: &Arc<B>,
    runtime: &tokio::runtime::Handle,
    stopped: &CancellationToken,
) {
    let awaiting: Vec<pq::AwaitingVrfTree> =
        pubkeys.iter().filter_map(pq::AwaitingVrfTree::of).collect();
    if awaiting.is_empty() {
        return;
    }
    let count = awaiting.len();
    let started = std::time::Instant::now();
    let mut pending = Vec::new();
    for key in awaiting {
        // Checking each stored tree hashes a subtree, so a large batch is not
        // read to its end once the client stops.
        if stopped.is_cancelled() {
            return;
        }
        if pq::restore_vrf_tree(&key.pubkey, validators_dir).is_none() {
            pending.push(key);
        }
    }
    let stored = count - pending.len();
    let mut loaded = 0usize;
    if let Some(source) = vrf_state_url.filter(|_| !pending.is_empty()) {
        let Some(slots) = pq::vrf_slots() else {
            warn!(
                source,
                count = pending.len(),
                "The VRF state file's slot range is not known; these keys cannot propose"
            );
            return;
        };
        let states = pq::RecordFile::new(
            reqwest::Client::new(),
            source.clone(),
            pq::vrf_state_record_size(&slots),
        );
        let mut refused = 0usize;
        let mut first_refusal = None;
        let misses = look_up_vrf_states(
            beacon_node,
            states,
            &pending,
            runtime,
            stopped,
            |awaited, index, record| {
                if adopt_vrf_record(
                    &awaited,
                    index,
                    &record,
                    validators_dir,
                    &mut refused,
                    &mut first_refusal,
                ) {
                    loaded += 1;
                }
            },
        );
        let Some(mut misses) = misses else {
            return;
        };
        misses.refused = refused;
        // Neither the keys that got their tree nor the ones deleted since,
        // even if imported again.
        pending.retain(pq::AwaitingVrfTree::is_current);
        if stored + loaded + pending.len() == 0 {
            // Every key was deleted meanwhile, so none is ready.
            return;
        }
        if !pending.is_empty() {
            warn!(
                source,
                loaded,
                no_index = misses.no_index,
                no_record = misses.no_record,
                unreadable = misses.unreadable,
                refused = misses.refused,
                first_refusal = first_refusal.as_deref().unwrap_or("-"),
                "Some keys' VRF states were not in the state file; hashing their trees instead"
            );
        }
    }
    if !pending.is_empty() {
        info!(
            count = pending.len(),
            "Hashing the VRF trees no state was found for; each takes minutes"
        );
    }
    let to_hash = pending.len();
    let hash_all = || {
        for (done, key) in pending.iter().enumerate() {
            if stopped.is_cancelled() {
                return;
            }
            if !key.is_current() {
                continue;
            }
            let pubkey = &key.pubkey;
            let key_started = std::time::Instant::now();
            if pq::prepare_vrf_tree(pubkey, validators_dir) == Some(pq::VrfTreeSource::Hashed) {
                info!(
                    pubkey = %crate::beacon_node::dto::encode_hex(&pubkey.0),
                    hashed = done + 1,
                    count = to_hash,
                    elapsed_ms = key_started.elapsed().as_millis() as u64,
                    "Hashed a validator's VRF tree"
                );
            }
        }
    };
    if to_hash > 0 {
        // In a pool of its own, never rayon's global one. leanXMSS
        // signing parallelizes on the global pool, and rayon runs a
        // job injected from outside a pool only once a worker's own
        // queue is empty: a tree hashed there keeps every queue full
        // for minutes, and every attestation, aggregate and PTC vote
        // signature waits behind it. One core is left to the rest.
        let threads = std::thread::available_parallelism()
            .map_or(1, |cores| cores.get().saturating_sub(1).max(1));
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|index| format!("pq-vrf-hash-{index}"))
            .build();
        match pool {
            Ok(pool) => pool.install(hash_all),
            Err(err) => {
                warn!(%err, "Could not start the VRF hashing pool; hashing on the shared one, which delays every PQ signature until it is done");
                hash_all();
            }
        }
        if stopped.is_cancelled() {
            return;
        }
    }
    info!(
        count,
        stored,
        loaded,
        hashed = to_hash,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "Every validator's VRF tree is ready; PQ proposals can be made"
    );
}

/// Runs [`load_vrf_states`] for `awaiting` on `runtime` and hands each record
/// to `on_record` on this thread as it arrives, with the registration of
/// `awaiting` it was looked up for: a key deleted and imported again while
/// its record waits here is another registration, which the record is not
/// for ([`pq::adopt_vrf_state`]). Returns once the lookup is
/// done, or as soon as no registration of `awaiting` still awaits its tree
/// (each got it, or was deleted, even if its pubkey was imported again since):
/// nothing is missed then. `None` when the client stops first.
///
/// The lookup is a task of `runtime` rather than blocked on here, because it
/// waits on timers and sockets of that runtime: a timer polled once its
/// runtime is shut down panics, while a task is dropped with it, which ends
/// the wait for its records here.
fn look_up_vrf_states<B: BeaconNodeApi + 'static>(
    beacon_node: &Arc<B>,
    states: pq::RecordFile,
    awaiting: &[pq::AwaitingVrfTree],
    runtime: &tokio::runtime::Handle,
    stopped: &CancellationToken,
    mut on_record: impl FnMut(pq::AwaitingVrfTree, u64, Vec<u8>),
) -> Option<VrfStateMisses> {
    let (records, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let (done, misses) = tokio::sync::oneshot::channel();
    let lookup = {
        let beacon_node = beacon_node.clone();
        let awaiting = awaiting.to_vec();
        let pubkeys: Vec<BlsPubkey> = awaiting.iter().map(|key| key.pubkey).collect();
        let registrations: HashMap<BlsPubkey, pq::AwaitingVrfTree> =
            awaiting.iter().map(|key| (key.pubkey, *key)).collect();
        let stopped = stopped.clone();
        async move {
            let forward = |pubkey, index, record| {
                if let Some(awaited) = registrations.get(&pubkey) {
                    let _ = records.send((*awaited, index, record));
                }
            };
            let misses = tokio::select! {
                biased;
                () = stopped.cancelled() => return,
                () = pq::no_vrf_tree_awaited(&awaiting) => VrfStateMisses::default(),
                misses = load_vrf_states(beacon_node.as_ref(), &states, &pubkeys, forward) => misses,
            };
            let _ = done.send(misses);
        }
    };
    runtime.spawn(lookup);
    while let Some((awaited, index, record)) = arrived.blocking_recv() {
        if stopped.is_cancelled() {
            return None;
        }
        on_record(awaited, index, record);
    }
    misses.blocking_recv().ok()
}

/// How many times [`open_record_file`] asks for a file's first record.
const RECORD_HEADER_ATTEMPTS: u32 = 3;

/// `source` (a `vrf_state_url` or `xmss_cache_url` file), its records sized
/// by the range its first record's header names (`range_of`, read off the
/// first `header_len` bytes; `size_of` the record size for it), with the
/// range. `None`, logged, when the first record cannot be read or names no
/// range: the caller then learns the range elsewhere.
async fn open_record_file(
    source: &str,
    header_len: usize,
    range_of: fn(&[u8]) -> Option<std::ops::RangeInclusive<u32>>,
    size_of: fn(&std::ops::RangeInclusive<u32>) -> usize,
) -> Option<(pq::RecordFile, std::ops::RangeInclusive<u32>)> {
    for attempt in 1..=RECORD_HEADER_ATTEMPTS {
        let mut range = None;
        let opened = pq::RecordFile::sized_by_header(
            reqwest::Client::new(),
            source.to_string(),
            header_len,
            |header| {
                range = range_of(header);
                range.as_ref().map(size_of)
            },
        )
        .await;
        match (opened, range) {
            (Ok(file), Some(range)) => return Some((file, range)),
            (Ok(_), None) => unreachable!("a file is sized only once its range is read"),
            (Err(err), _) if attempt < RECORD_HEADER_ATTEMPTS => {
                warn!(source, attempt, %err, "Could not read a PQ cache file's first record; retrying");
                tokio::time::sleep(REGISTRY_RETRY).await;
            }
            (Err(err), _) => {
                warn!(source, %err, "Could not read a PQ cache file's first record");
            }
        }
    }
    None
}

/// Learns the leaf range the network's leanXMSS keys are over and the slot
/// range its VRF trees are over ([`pq::set_xmss_leaves`],
/// [`pq::set_vrf_slots`]): from the first record of `--xmss-cache-url` and
/// `--vrf-state-url`, else from a tree an earlier start stored. A range is
/// never guessed: a key over another range is another key, which no registry
/// holds. Returns the opened leanXMSS cache file, for [`load_xmss_cache`].
async fn establish_pq_ranges(config: &ValidatorConfig) -> Result<Option<pq::RecordFile>> {
    let refuse = |source: &str, reason: String| Error::Keystore {
        path: source.to_string(),
        reason,
    };
    let mut xmss_cache = None;
    if let Some(source) = &config.xmss_cache_url
        && let Some((file, leaves)) =
            open_record_file(source, 8, pq::xmss_cache_range, pq::xmss_cache_record_size).await
    {
        pq::set_xmss_leaves(leaves).map_err(|reason| refuse(source, reason))?;
        xmss_cache = Some(file);
    }
    if pq::xmss_leaves().is_none()
        && let Some(leaves) = pq::stored_tree_range(&config.validators_dir)
    {
        pq::set_xmss_leaves(leaves).map_err(|reason| refuse("stored leanXMSS trees", reason))?;
    }
    if let Some(source) = &config.vrf_state_url
        && let Some((_, slots)) = open_record_file(
            source,
            ethlambda_types::beacon::constants::VRF_ROOT_SIZE + 8,
            pq::vrf_state_range,
            pq::vrf_state_record_size,
        )
        .await
    {
        pq::set_vrf_slots(slots).map_err(|reason| refuse(source, reason))?;
    }
    if pq::vrf_slots().is_none()
        && let Some(slots) = pq::stored_vrf_slots(&config.validators_dir)
    {
        pq::set_vrf_slots(slots).map_err(|reason| refuse("stored VRF trees", reason))?;
    }
    match pq::xmss_leaves() {
        Some(leaves) => info!(
            ?leaves,
            leaf_budget = u64::from(leaves.end() - leaves.start()) + 1,
            vrf_slots = ?pq::vrf_slots(),
            "PQ key ranges"
        ),
        None => warn!(
            "The leanXMSS leaf range is not known (no --xmss-cache-url record and no stored \
             tree): a PQ key with no stored tree cannot be built"
        ),
    }
    Ok(xmss_cache)
}

/// How long [`load_xmss_cache`] waits for the beacon node's registry before
/// building every key instead: [`REGISTRY_ATTEMPTS`] tries this far apart,
/// about two minutes. [`resolve_indices`] retries at the same interval, with
/// no cap while the node is unreachable or syncing and this cap once a synced
/// node still knows none of the keys.
///
/// Short, because nothing waits on the node more than this: no key signs
/// until the cache is read, and no proposal is made until the VRF trees
/// loaded after it. A node answers "syncing" for its first slots at genesis,
/// and at ten seconds apart a client started then missed a proposal at slot 2
/// on the PQ devnet (its trees were ready three seconds late).
const REGISTRY_RETRY: std::time::Duration = std::time::Duration::from_secs(2);
const REGISTRY_ATTEMPTS: u32 = 60;

/// How many leanXMSS cache or VRF state records are fetched at once.
const RECORD_FETCHES: usize = 16;

/// Each of `keys`' leanXMSS cache record from `source` (ethereum-package's
/// `xmss_cache_url`: [`pq::XMSS_CACHE_RECORD_SIZE`]-byte records indexed by
/// validator index), with the public key the registry holds for it.
///
/// A key's index is found before the key exists: the registry is scanned for
/// the entry whose public parameter is the one the key's seed gives
/// ([`pq::indices_by_public_param`]). Best effort throughout: a registry the
/// node does not give within about two minutes, a record the file lacks, or a
/// source that fails leaves those keys out, and [`pq::derive_and_register`]
/// builds them. A record is only offered here; it is checked against the
/// seed and the registered key when loaded.
struct PqSeedCandidate {
    origin: String,
    seed: zeroize::Zeroizing<[u8; 32]>,
    role: ethlambda_crypto::pq_keys::PqRole,
    path: Option<ethlambda_crypto::pq_keys::PqAccountPath>,
    declared_pubkey: Option<[u8; XMSS_PUBKEY_SIZE]>,
    existing_handle: Option<BlsPubkey>,
}

/// Gather and validate every ERC-8517 account seed from ERC-8519 keystores,
/// `--pq-mnemonic`, and `--pq-seeds-file`, refusing any seed, `chain_id`,
/// role or account index outside ERC-8517's bounds or belonging to a
/// different network (`deposit_chain_id`).
async fn collect_pq_candidates(
    store: &RwLock<ValidatorStore>,
    config: &ValidatorConfig,
    deposit_chain_id: u64,
) -> Result<Vec<PqSeedCandidate>> {
    use ethlambda_crypto::pq_keys::{
        HARDENED_OFFSET, PqAccountPath, account_seed, bip39_seed_with_passphrase,
    };

    let mut candidates = Vec::new();
    let mut bls_only_count = 0usize;
    {
        let store = store.read().await;
        for pubkey in store.pubkeys() {
            match store.signer(&pubkey) {
                Some(keys::store::SigningMethod::PqAccount {
                    account_seed,
                    declared_pubkey,
                    path,
                }) => {
                    if let Some(parsed) = path
                        && parsed.chain_id != deposit_chain_id
                    {
                        return Err(Error::Keystore {
                            path: crate::beacon_node::dto::encode_hex(&pubkey.0),
                            reason: format!(
                                "ERC-8519 keystore path is for chain_id {}, but the beacon node's DEPOSIT_CHAIN_ID is {deposit_chain_id}",
                                parsed.chain_id
                            ),
                        });
                    }
                    candidates.push(PqSeedCandidate {
                        origin: crate::beacon_node::dto::encode_hex(&pubkey.0),
                        seed: (*account_seed).clone(),
                        role: keys::keystore::Keystore::pq_role(path),
                        path,
                        declared_pubkey,
                        existing_handle: Some(pubkey),
                    });
                }
                Some(keys::store::SigningMethod::LocalKeystore { .. }) => {
                    bls_only_count += 1;
                }
                Some(keys::store::SigningMethod::Web3Signer { .. }) | None => {}
            }
        }
    }
    if bls_only_count > 0 {
        warn!(
            bls_keystores = bls_only_count,
            "Loaded EIP-2335 (v4) BLS keystores on a network scheduling the PQ fork: \
             PQ keys derive from ERC-8517 account seeds (ERC-8519 v5 keystores, --pq-mnemonic, \
             or --pq-seeds-file), never from BLS secret keys"
        );
    }

    if let Some(mnemonic_cfg) = &config.pq_mnemonic {
        let chain_id = mnemonic_cfg.chain_id.unwrap_or(deposit_chain_id);
        if !(1..HARDENED_OFFSET).contains(&chain_id) {
            return Err(Error::Keystore {
                path: "--pq-chain-id".to_string(),
                reason: format!("chain_id {chain_id} is outside [1, {HARDENED_OFFSET})"),
            });
        }
        if chain_id != deposit_chain_id {
            return Err(Error::Keystore {
                path: "--pq-chain-id".to_string(),
                reason: format!(
                    "configured PQ chain_id {chain_id} disagrees with the beacon node's DEPOSIT_CHAIN_ID ({deposit_chain_id})"
                ),
            });
        }
        if mnemonic_cfg.account_min > mnemonic_cfg.account_max {
            return Err(Error::Keystore {
                path: "--pq-account-min / --pq-account-max".to_string(),
                reason: format!(
                    "account_min ({}) exceeds account_max ({})",
                    mnemonic_cfg.account_min, mnemonic_cfg.account_max
                ),
            });
        }
        if mnemonic_cfg.account_max > HARDENED_OFFSET {
            return Err(Error::Keystore {
                path: "--pq-account-max".to_string(),
                reason: format!(
                    "account_max ({}) exceeds ERC-8517's limit ({HARDENED_OFFSET})",
                    mnemonic_cfg.account_max
                ),
            });
        }
        let root_seed = zeroize::Zeroizing::new(bip39_seed_with_passphrase(
            &mnemonic_cfg.mnemonic,
            &mnemonic_cfg.passphrase,
        ));
        for account in mnemonic_cfg.account_min..mnemonic_cfg.account_max {
            let path = PqAccountPath::new(chain_id, mnemonic_cfg.role, account).map_err(|err| {
                Error::Keystore {
                    path: "--pq-mnemonic".to_string(),
                    reason: err.to_string(),
                }
            })?;
            let derived =
                account_seed(&*root_seed, chain_id, mnemonic_cfg.role, account).map_err(|err| {
                    Error::Keystore {
                        path: path.to_string(),
                        reason: err.to_string(),
                    }
                })?;
            candidates.push(PqSeedCandidate {
                origin: path.to_string(),
                seed: zeroize::Zeroizing::new(derived),
                role: mnemonic_cfg.role,
                path: Some(path),
                declared_pubkey: None,
                existing_handle: None,
            });
        }
    }

    if let Some(seeds_path) = &config.pq_seeds_file {
        let parsed = parse_pq_seeds_file(seeds_path, deposit_chain_id)?;
        candidates.extend(parsed);
    }

    Ok(candidates)
}

#[derive(serde::Deserialize)]
struct RawSeedEntry {
    #[serde(default)]
    path: Option<String>,
    account_seed: String,
}

fn parse_pq_seeds_file(
    path: &std::path::Path,
    deposit_chain_id: u64,
) -> Result<Vec<PqSeedCandidate>> {
    use ethlambda_crypto::pq_keys::{PqAccountPath, PqRole};

    let display = path.display().to_string();
    let contents =
        zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|source| Error::Io {
            path: display.clone(),
            source,
        })?);
    let trimmed = contents.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let decode_seed = |hex_str: &str, entry_origin: &str| -> Result<zeroize::Zeroizing<[u8; 32]>> {
        let bytes = hex::decode(hex_str.trim().trim_start_matches("0x")).map_err(|err| {
            Error::Keystore {
                path: entry_origin.to_string(),
                reason: format!("account_seed is not valid hex: {err}"),
            }
        })?;
        let array: [u8; 32] = bytes.try_into().map_err(|got: Vec<u8>| Error::Keystore {
            path: entry_origin.to_string(),
            reason: format!("account_seed must be 32 bytes, got {} bytes", got.len()),
        })?;
        Ok(zeroize::Zeroizing::new(array))
    };
    let build_candidate = |raw_path: Option<String>,
                           raw_seed: &str,
                           index: usize|
     -> Result<PqSeedCandidate> {
        let origin = format!("{display}#{index}");
        let parsed_path = match raw_path.as_deref() {
            None | Some("") => None,
            Some(text) => {
                let parsed = PqAccountPath::parse(text).map_err(|err| Error::Keystore {
                    path: origin.clone(),
                    reason: err.to_string(),
                })?;
                if parsed.chain_id != deposit_chain_id {
                    return Err(Error::Keystore {
                        path: origin,
                        reason: format!(
                            "seed path {parsed} is for chain_id {}, expected DEPOSIT_CHAIN_ID {deposit_chain_id}",
                            parsed.chain_id
                        ),
                    });
                }
                Some(parsed)
            }
        };
        let role = parsed_path.map_or(PqRole::Validator, |p| p.role);
        let seed = decode_seed(raw_seed, &origin)?;
        Ok(PqSeedCandidate {
            origin,
            seed,
            role,
            path: parsed_path,
            declared_pubkey: None,
            existing_handle: None,
        })
    };

    if trimmed.starts_with('[') {
        let entries: Vec<RawSeedEntry> =
            serde_json::from_str(trimmed).map_err(|err| Error::Keystore {
                path: display.clone(),
                reason: format!("invalid pq-seeds JSON list: {err}"),
            })?;
        return entries
            .into_iter()
            .enumerate()
            .map(|(idx, entry)| build_candidate(entry.path, &entry.account_seed, idx))
            .collect();
    }

    let mut out = Vec::new();
    for (line_no, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('{') {
            let entry: RawSeedEntry =
                serde_json::from_str(line).map_err(|err| Error::Keystore {
                    path: format!("{display}:{}", line_no + 1),
                    reason: format!("invalid pq-seeds JSON line: {err}"),
                })?;
            out.push(build_candidate(
                entry.path,
                &entry.account_seed,
                line_no + 1,
            )?);
        } else {
            out.push(build_candidate(None, line, line_no + 1)?);
        }
    }
    Ok(out)
}

async fn load_xmss_cache<B: BeaconNodeApi, K: Copy + Eq + std::hash::Hash + Send>(
    beacon_node: &B,
    keys: &[(K, [u8; 32])],
    file: pq::RecordFile,
    leaves: &std::ops::RangeInclusive<u32>,
) -> HashMap<K, pq::XmssCacheRecord> {
    use futures_util::StreamExt as _;

    let mut registry = None;
    for attempt in 1..=REGISTRY_ATTEMPTS {
        match beacon_node.registry().await {
            Ok(entries) => {
                registry = Some(entries);
                break;
            }
            Err(err) if attempt < REGISTRY_ATTEMPTS => {
                if worth_a_warning(attempt) {
                    warn!(attempt, %err, "Could not read the registry for the leanXMSS cache; retrying");
                }
                tokio::time::sleep(REGISTRY_RETRY).await;
            }
            Err(err) => {
                warn!(%err, "Could not read the registry for the leanXMSS cache; building every key");
            }
        }
    }
    let Some(registry) = registry else {
        return HashMap::new();
    };
    let indices = pq::indices_by_public_param(keys, &registry, leaves);
    if indices.len() < keys.len() {
        warn!(
            unregistered = keys.len() - indices.len(),
            "Keys with no registry entry are built, not loaded from the leanXMSS cache"
        );
    }
    let fetch = |(handle, (index, registered)): (K, (u64, [u8; XMSS_PUBKEY_SIZE]))| {
        let file = &file;
        async move { (handle, index, registered, file.fetch(index).await) }
    };
    let mut wanted = indices.into_iter();
    // One record first, alone: a server that ignores the range sends the
    // whole file, which is then kept, rather than sent once per key.
    let Some(first) = wanted.next() else {
        return HashMap::new();
    };
    let first = fetch(first).await;
    if let (_, index, _, Err(err)) = &first {
        warn!(source = file.source(), index, %err, "Could not read the leanXMSS cache; building every key");
        return HashMap::new();
    }
    let fetched: Vec<_> = futures_util::stream::iter(wanted)
        .map(fetch)
        .buffer_unordered(RECORD_FETCHES)
        .collect()
        .await;
    let (mut missing, mut failed) = (0usize, 0usize);
    let records = std::iter::once(first)
        .chain(fetched)
        .filter_map(|(pubkey, index, registered, fetched)| match fetched {
            Ok(Some(bytes)) => Some((pubkey, pq::XmssCacheRecord { registered, bytes })),
            Ok(None) => {
                missing += 1;
                None
            }
            Err(err) => {
                failed += 1;
                warn!(index, %err, "Could not read a leanXMSS cache record; building that key");
                None
            }
        })
        .collect::<HashMap<_, _>>();
    if missing > 0 {
        warn!(
            missing,
            source = file.source(),
            "The leanXMSS cache file does not reach these validators' indices; building them"
        );
    }
    info!(
        records = records.len(),
        missing,
        failed,
        source = file.source(),
        "Read the leanXMSS cache"
    );
    records
}

/// Each of `pubkeys`' validator index, from the beacon node. Keys the node
/// does not know are left out.
///
/// While the node is unreachable or still syncing/optimistic, this retries
/// every [`REGISTRY_RETRY`] with no limit, unlike [`load_xmss_cache`]'s
/// bounded wait: giving up there costs seconds of building per key, whereas
/// giving up here costs minutes of hashing per key (hours for a few hundred),
/// and a validator client whose node cannot serve duties has no proposal to
/// make meanwhile. The caller gives up on it instead, once it has no key left
/// to look up or stops ([`look_up_vrf_states`]).
///
/// Once a healthy, synced node answers `Ok([])` [`REGISTRY_ATTEMPTS`] times in
/// a row (~2 minutes), the keys are treated as not yet registered on-chain
/// (for instance, keys loaded ahead of deposit inclusion), and an empty map is
/// returned so [`prepare_vrf_batch`] can precompute their VRF trees before
/// activation instead of waiting forever.
async fn resolve_indices<B: BeaconNodeApi>(
    beacon_node: &B,
    pubkeys: &[BlsPubkey],
) -> HashMap<BlsPubkey, u64> {
    if pubkeys.is_empty() {
        return HashMap::new();
    }
    let mut attempt = 0u32;
    let mut synced_empty_attempts = 0u32;
    loop {
        attempt += 1;
        match beacon_node.validator_indices(pubkeys).await {
            Ok(entries) if !entries.is_empty() => {
                return entries
                    .into_iter()
                    .map(|entry| (entry.pubkey, entry.index))
                    .collect();
            }
            Ok(_) => match beacon_node.is_optimistic_or_syncing().await {
                Ok(false) => {
                    synced_empty_attempts += 1;
                    if synced_empty_attempts >= REGISTRY_ATTEMPTS {
                        warn!(
                            attempts = synced_empty_attempts,
                            keys = pubkeys.len(),
                            "Synced beacon node knows none of these keys; hashing their VRF trees instead of waiting further"
                        );
                        return HashMap::new();
                    }
                    if worth_a_warning(attempt) {
                        warn!(
                            attempt,
                            keys = pubkeys.len(),
                            "The beacon node knows none of these keys yet; asking again before looking up their VRF states"
                        );
                    }
                }
                Ok(true) => {
                    synced_empty_attempts = 0;
                    if worth_a_warning(attempt) {
                        warn!(
                            attempt,
                            keys = pubkeys.len(),
                            "Beacon node is still syncing or optimistic and knows none of these keys yet; retrying"
                        );
                    }
                }
                Err(err) => {
                    synced_empty_attempts = 0;
                    if worth_a_warning(attempt) {
                        warn!(
                            attempt,
                            %err,
                            "Could not check beacon node sync status while resolving validator indices; retrying"
                        );
                    }
                }
            },
            Err(err) => {
                synced_empty_attempts = 0;
                if worth_a_warning(attempt) {
                    warn!(attempt, %err, "Could not resolve validator indices for the VRF states; retrying");
                }
            }
        }
        tokio::time::sleep(REGISTRY_RETRY).await;
    }
}

/// Checks `record` (fetched at validator `index` for the registration
/// `awaited`) against that registration's VRF seed, storing and adopting the
/// tree when accepted, or counting the refusal in `refused` and recording the
/// first error in `first_refusal`.
fn adopt_vrf_record(
    awaited: &pq::AwaitingVrfTree,
    index: u64,
    record: &[u8],
    validators_dir: &std::path::Path,
    refused: &mut usize,
    first_refusal: &mut Option<String>,
) -> bool {
    match pq::adopt_vrf_state(awaited, record, validators_dir) {
        Ok(()) => true,
        Err(err) => {
            let encoded = crate::beacon_node::dto::encode_hex(&awaited.pubkey.0);
            debug!(pubkey = %encoded, index, %err, "Refused this validator's VRF state");
            *refused += 1;
            first_refusal.get_or_insert_with(|| err.to_string());
            false
        }
    }
}

/// Whether a startup retry's `attempt` is logged: the first and every fifth,
/// so a node that answers "syncing" for a minute is not a warning every
/// [`REGISTRY_RETRY`].
fn worth_a_warning(attempt: u32) -> bool {
    attempt == 1 || attempt.is_multiple_of(5)
}

/// How many times one VRF state record is read before its key is hashed
/// instead, [`REGISTRY_RETRY`] apart and doubling: about half a minute in all.
/// A read that fails is a server or disk that failed for now, and one key's
/// hashing costs minutes.
const STATE_READ_ATTEMPTS: u32 = 5;

/// Per-attempt HTTP timeout once the initial probe ([`pq::WHOLE_FILE_TIMEOUT`])
/// has succeeded: either a whole-file `200 OK` response is already cached in
/// memory, or the server honors `Range` and each request transfers a single
/// 1,028-byte record.
const STATE_RECORD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How many keys got no VRF state from the state file, by reason. The
/// reasons point at different fixes, so they are reported apart.
#[derive(Debug, Default, PartialEq, Eq)]
struct VrfStateMisses {
    /// The beacon node does not know the key: not a validator on this chain.
    no_index: usize,
    /// The file has no record at the key's index: it covers fewer validators.
    no_record: usize,
    /// The record could not be read, or the state source was abandoned after
    /// an earlier record failed [`STATE_READ_ATTEMPTS`] tries.
    unreadable: usize,
    /// The record is not the key's: another key set, or another VRF rule.
    /// Counted by the caller, which checks each record against its seed.
    refused: usize,
}

/// Streams each of `pubkeys`' VRF state record from `states` into `on_record`
/// as it arrives, at the validator index the beacon node gives it
/// ([`resolve_indices`]), [`RECORD_FETCHES`] at a time: sixteen fetched one
/// after another took longer than a slot, and adopting on arrival lets earlier
/// keys propose even if later reads stall.
///
/// The first record is fetched alone, as [`load_xmss_cache`] does: a server
/// that ignores the range sends the whole file, which `states` then keeps
/// rather than being sent it once per key. Once any record (the first or a
/// later one) still fails after [`STATE_READ_ATTEMPTS`], the source is
/// reported once, in-flight reads are dropped, and the remaining keys are
/// counted `unreadable` so their VRF trees start hashing without incurring
/// per-key retry rounds across thousands of validators.
async fn load_vrf_states<B: BeaconNodeApi>(
    beacon_node: &B,
    states: &pq::RecordFile,
    pubkeys: &[BlsPubkey],
    on_record: impl FnMut(BlsPubkey, u64, Vec<u8>),
) -> VrfStateMisses {
    load_vrf_states_with_timing(
        beacon_node,
        states,
        pubkeys,
        REGISTRY_RETRY,
        pq::WHOLE_FILE_TIMEOUT,
        STATE_RECORD_TIMEOUT,
        on_record,
    )
    .await
}

async fn load_vrf_states_with_timing<B: BeaconNodeApi>(
    beacon_node: &B,
    states: &pq::RecordFile,
    pubkeys: &[BlsPubkey],
    retry_delay: std::time::Duration,
    first_timeout: std::time::Duration,
    record_timeout: std::time::Duration,
    mut on_record: impl FnMut(BlsPubkey, u64, Vec<u8>),
) -> VrfStateMisses {
    use futures_util::StreamExt as _;

    let indices = resolve_indices(beacon_node, pubkeys).await;
    let mut misses = VrfStateMisses::default();
    let mut wanted = Vec::with_capacity(indices.len());
    for pubkey in pubkeys {
        match indices.get(pubkey) {
            Some(&index) => wanted.push((*pubkey, index)),
            None => {
                let encoded = crate::beacon_node::dto::encode_hex(&pubkey.0);
                debug!(pubkey = %encoded, "The beacon node does not know this key; no VRF state to look up");
                misses.no_index += 1;
            }
        }
    }
    let total_wanted = wanted.len();
    let mut wanted = wanted.into_iter();
    let Some((first_pubkey, first_index)) = wanted.next() else {
        return misses;
    };
    match read_vrf_state(states, first_index, retry_delay, first_timeout).await {
        Ok(Some(record)) => on_record(first_pubkey, first_index, record),
        Ok(None) => {
            debug!(
                index = first_index,
                "The VRF state file has no record for this validator"
            );
            misses.no_record += 1;
        }
        Err(err) => {
            warn!(
                source = states.source(),
                index = first_index,
                %err,
                "Could not read the VRF states; hashing every tree"
            );
            misses.unreadable += total_wanted;
            return misses;
        }
    }
    let mut completed = 1usize;
    let mut rest = futures_util::stream::iter(wanted)
        .map(|(pubkey, index)| async move {
            (
                pubkey,
                index,
                read_vrf_state(states, index, retry_delay, record_timeout).await,
            )
        })
        .buffer_unordered(RECORD_FETCHES);
    while let Some((pubkey, index, fetched)) = rest.next().await {
        match fetched {
            Ok(Some(record)) => {
                completed += 1;
                on_record(pubkey, index, record);
            }
            Ok(None) => {
                completed += 1;
                debug!(index, "The VRF state file has no record for this validator");
                misses.no_record += 1;
            }
            Err(err) => {
                let remaining = total_wanted - completed;
                warn!(
                    source = states.source(),
                    index,
                    remaining,
                    %err,
                    "Could not read the VRF states; hashing the remaining trees"
                );
                misses.unreadable += remaining;
                break;
            }
        }
    }
    misses
}

/// One VRF state record, read up to [`STATE_READ_ATTEMPTS`] times. A record
/// the file does not have is an answer, not a failure, and is not asked
/// again.
async fn read_vrf_state(
    states: &pq::RecordFile,
    index: u64,
    initial_delay: std::time::Duration,
    timeout: std::time::Duration,
) -> std::result::Result<Option<Vec<u8>>, String> {
    let mut delay = initial_delay;
    for attempt in 1..STATE_READ_ATTEMPTS {
        match states.fetch_with_timeout(index, timeout).await {
            Ok(record) => return Ok(record),
            Err(err) => {
                debug!(index, attempt, %err, "Could not read a VRF state record; retrying");
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
        }
    }
    states.fetch_with_timeout(index, timeout).await
}

/// Whether a validator is sent a builder registration: one that is pending or
/// active, not one that exited or was withdrawn, and not one the chain reports
/// slashed.
///
/// The flashbots relay refuses a whole registration request over one key it
/// does not know, and it knows only pending and active validators, so one
/// exited key would cost every other in its batch of up to
/// [`beacon_node::REGISTRATION_BATCH`]. Teku's validator client leaves exited
/// keys out the same way, and Lighthouse's beacon node drops them before
/// forwarding; a node that forwards as it gets would otherwise pass them on.
///
/// The relay would take a slashed one, which is still active until it exits,
/// but its block would be refused, so there is nothing to register it for
/// (see [`slashed`]).
fn is_registrable(entry: &ValidatorEntry) -> bool {
    let status = entry.status.as_str();
    !entry.slashed && (status.starts_with("pending") || status.starts_with("active"))
}

/// `resolved` with every key `slashed` holds marked slashed, or `resolved`
/// itself when it already says so for each of them.
fn mark_slashed(
    resolved: &Arc<Vec<ValidatorEntry>>,
    slashed: &slashed::SlashedValidators,
) -> Arc<Vec<ValidatorEntry>> {
    let found = |entry: &ValidatorEntry| !entry.slashed && slashed.contains(&entry.pubkey);
    if !resolved.iter().any(found) {
        return resolved.clone();
    }
    let marked = resolved.iter().map(|entry| ValidatorEntry {
        slashed: entry.slashed || found(entry),
        ..entry.clone()
    });
    Arc::new(marked.collect())
}

/// Fetch the payload timeliness committee schedule for this epoch, if it is a
/// gloas epoch. The next epoch's, the lookahead, is fetched after the slot's
/// duties instead ([`fetch_ptc_lookahead`]).
///
/// A failed fetch is logged and shrugged off, like the proposer and lookahead
/// ones: it must not cost this epoch's attester schedule, which is already in
/// hand. It is then fetched again ahead of each slot's duties until one is
/// held ([`retry_missing_ptc`]).
async fn refresh_ptc<B: BeaconNodeApi>(
    duties: &mut DutiesService<B>,
    epoch: u64,
    context: &SigningContext,
) {
    if context.config().fork_at_epoch(epoch) >= ethlambda_types::beacon::fork::ForkName::Gloas
        && let Err(err) = duties.refresh_ptc(epoch).await
    {
        warn!(
            %epoch,
            %err,
            "Payload committee duties fetch failed; this client may miss its votes"
        );
    }
    duties.prune_ptc_before(epoch);
}

/// Fetch the next epoch's payload timeliness committee schedule, within
/// `budget`, when it is a gloas epoch, none is held and a node can know it.
///
/// # After the slot's duties, not with the epoch's refresh
///
/// The refresh runs at the epoch's first slot, beside its duties and from its
/// start (after this client's block, when it has one), normally before the
/// epoch's first block has arrived, so the node's head state is still in the
/// previous epoch. A gloas state holds the committees of its own epoch, the
/// one before and the one after (`ptc_window`), so the epoch after next is out
/// of its reach and the node advances a copy of the head state through two
/// epoch transitions to answer: about 2 s of a core on pq-devnet-0's 10,000
/// validators, which held every first slot's attestations back to 3-4 s.
/// After the slot's duties the head has normally entered the epoch, and the
/// node reads the answer off its state.
///
/// Fetched once per epoch: held, later slots ask nothing, and one that
/// failed is asked again next slot, by the dependent root check
/// ([`follow_dependent_roots`]) or by this. The gloas fork epoch's committee
/// is not a lookahead: it is computed at the fork from the effective balances
/// the last pre-gloas epoch ends with, so a node serves it only from the fork
/// on (beacon-APIs `ptc.yaml`; Lighthouse answers `400` before), and it is
/// fetched by the fork epoch's own refresh.
async fn fetch_ptc_lookahead<B: BeaconNodeApi>(
    duties: &mut DutiesService<B>,
    epoch: u64,
    budget: std::time::Duration,
    context: &SigningContext,
) {
    let next = epoch + 1;
    let config = context.config();
    if config.fork_at_epoch(next) < ethlambda_types::beacon::fork::ForkName::Gloas
        || next == config.gloas_fork_epoch
        || duties.holds_ptc(next)
    {
        return;
    }
    match tokio::time::timeout(budget, duties.refresh_ptc(next)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            debug!(epoch = next, %err, "Next epoch's payload committee duties fetch failed; trying again next slot");
        }
        Err(_) => {
            debug!(
                epoch = next,
                "Next epoch's payload committee duties fetch ran out of slot; trying again next slot"
            );
        }
    }
}

/// Fetch this epoch's payload timeliness committee schedule again, within
/// `budget`, when it is a gloas epoch and none is held.
///
/// The duty loop calls it every slot, after the block and ahead of reading the
/// slot's committee, so a failed fetch costs the votes of the slots until the
/// next one succeeds rather than the rest of the epoch. That is also how the
/// gloas fork epoch's first slot gets its committee: the schedule cannot be
/// fetched before the fork, and the epoch's refresh runs beside the slot's
/// duties, too late for their committee lookup. With a schedule held, the
/// normal case, it returns at once without a request. A failure here is
/// logged at debug: `refresh_ptc` already warned once, and this runs again
/// every slot until it succeeds. Dropping the fetch at the deadline is safe,
/// since `DutiesService::refresh_ptc` changes nothing until its request has
/// answered.
async fn retry_missing_ptc<B: BeaconNodeApi>(
    duties: &mut DutiesService<B>,
    epoch: u64,
    budget: std::time::Duration,
    context: &SigningContext,
) {
    if context.config().fork_at_epoch(epoch) < ethlambda_types::beacon::fork::ForkName::Gloas
        || duties.holds_ptc(epoch)
    {
        return;
    }
    match tokio::time::timeout(budget, duties.refresh_ptc(epoch)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            debug!(%epoch, %err, "Payload committee duties retry failed; trying again next slot");
        }
        Err(_) => {
            debug!(%epoch, "Payload committee duties retry ran out of slot; trying again next slot");
        }
    }
}

/// How many epochs before a period boundary the next period's subnets are
/// joined: lighthouse's lookahead, at the specification's upper bound
/// `SYNC_COMMITTEE_SUBNET_COUNT` for the random early-join window.
const SYNC_SUBSCRIPTION_LOOKAHEAD_EPOCHS: u64 =
    ethlambda_types::beacon::constants::SYNC_COMMITTEE_SUBNET_COUNT as u64;

/// Fetch the sync committee schedule for this period and the next, and ask the
/// node to join the subnets involved.
///
/// Only from altair. Failures are logged and swallowed, like the payload
/// committee's: they must not cost this epoch's attester schedule.
///
/// Subscriptions are sent every epoch because the node forgets them on
/// restart. The current period's run to its end; the next period's are added
/// once the boundary is within [`SYNC_SUBSCRIPTION_LOOKAHEAD_EPOCHS`], so the
/// subnets are already joined when the new committee starts signing.
async fn refresh_sync<B: BeaconNodeApi>(
    beacon_node: &Arc<B>,
    duties: &mut DutiesService<B>,
    epoch: u64,
    context: &SigningContext,
) {
    use ethlambda_types::beacon::fork::ForkName;

    // Sync committees start at altair, and PQ removes them.
    let fork = context.config().fork_at_epoch(epoch);
    if fork < ForkName::Altair || fork == ForkName::Pq {
        return;
    }
    let period = crate::duties::sync_committee_period(epoch);
    for target in [period, period + 1] {
        if let Err(err) = duties.refresh_sync(target).await {
            warn!(
                period = target,
                %err,
                "Sync committee duties fetch failed; this client may miss its messages"
            );
        }
    }
    duties.prune_sync_before(period);
    metrics::set_sync_duties_held(duties.sync_for_period(period).len() as u64);

    send_sync_subscriptions(beacon_node, &sync_subscriptions_owed(duties, epoch)).await;
}

/// The sync committee subscriptions owed at `epoch`, from the duties held:
/// the current period's seats until the period ends, and the next period's
/// once its boundary is within [`SYNC_SUBSCRIPTION_LOOKAHEAD_EPOCHS`], until
/// that one ends. Each with the epoch it runs until.
///
/// What [`refresh_sync`] sends every epoch, and what the duty loop sends again
/// to a node the chain check let back in.
fn sync_subscriptions_owed<B: BeaconNodeApi>(
    duties: &DutiesService<B>,
    epoch: u64,
) -> Vec<(Vec<crate::beacon_node::dto::SyncDutyDto>, u64)> {
    use ethlambda_types::beacon::preset::epochs_per_sync_committee_period as period_epochs;

    let period = crate::duties::sync_committee_period(epoch);
    let mut owed = vec![(
        duties.sync_for_period(period),
        (period + 1) * period_epochs(),
    )];
    if epoch + SYNC_SUBSCRIPTION_LOOKAHEAD_EPOCHS >= (period + 1) * period_epochs() {
        owed.push((
            duties.sync_for_period(period + 1),
            (period + 2) * period_epochs(),
        ));
    }
    owed
}

/// Send each of `owed` (see [`sync_subscriptions_owed`]), warning about any
/// no node took.
async fn send_sync_subscriptions<B: BeaconNodeApi>(
    beacon_node: &Arc<B>,
    owed: &[(Vec<crate::beacon_node::dto::SyncDutyDto>, u64)],
) {
    for (seats, until_epoch) in owed {
        let subscribed = subscriptions::subscribe_sync(beacon_node, seats, *until_epoch).await;
        let _ = subscribed.inspect_err(|err| {
            warn!(until_epoch, %err, "Failed to subscribe to sync committee subnets");
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon_node::ValidatorEntry;
    use crate::beacon_node::mock::MockBeaconNode;
    use ethlambda_types::beacon::primitives::{H160, Root};

    /// A registry entry for the key `secret` grows, under an arbitrary root:
    /// the cache lookup reads only its public parameter.
    fn pq_entry(index: u64, secret: &[u8; 32]) -> (u64, [u8; 48]) {
        let param_at = 48 - ethlambda_crypto::lean_xmss::PUBLIC_PARAM_SIZE;
        let mut request = [0u8; 48];
        request[8..param_at].fill(index as u8);
        request[param_at..].copy_from_slice(&ethlambda_crypto::pq_keys::xmss_public_param(
            secret,
            &pq::tests::TEST_LEAVES,
        ));
        (index, request)
    }

    /// The size of a `vrf_state_url` record for trees over
    /// [`pq::tests::TEST_SLOTS`].
    fn state_record_size() -> usize {
        pq::vrf_state_record_size(&pq::tests::TEST_SLOTS)
    }

    /// The leanXMSS cache file at `source`, its records sized for keys over
    /// [`pq::tests::TEST_LEAVES`].
    fn test_cache(source: String) -> pq::RecordFile {
        let size = pq::xmss_cache_record_size(&pq::tests::TEST_LEAVES);
        pq::RecordFile::new(reqwest::Client::new(), source, size)
    }

    #[tokio::test]
    async fn each_registered_key_gets_its_own_cache_record() {
        let (ours, past_the_file, unregistered) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let keys = [
            (pubkey(1), ours),
            (pubkey(2), past_the_file),
            (pubkey(3), unregistered),
        ];
        let node = MockBeaconNode {
            registry: vec![
                pq_entry(0, &[9; 32]),
                pq_entry(2, &ours),
                pq_entry(5, &past_the_file),
            ],
            ..MockBeaconNode::default()
        };
        // Three records, each filled with its index: index 5 is past the end.
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("keys.xmss");
        let size = pq::xmss_cache_record_size(&pq::tests::TEST_LEAVES);
        let file: Vec<u8> = (0..3u8).flat_map(|index| vec![index; size]).collect();
        std::fs::write(&path, file).unwrap();

        let source = path.to_str().unwrap().to_string();
        let leaves = pq::tests::TEST_LEAVES;
        let records = load_xmss_cache(&node, &keys, test_cache(source), &leaves).await;
        assert_eq!(records.len(), 1);
        let record = &records[&pubkey(1)];
        assert_eq!(record.bytes, vec![2; size]);
        assert_eq!(record.registered[..], pq_entry(2, &ours).1[8..]);

        // A source that cannot be read leaves every key to be built.
        let gone = directory
            .path()
            .join("missing")
            .to_str()
            .unwrap()
            .to_string();
        let records = load_xmss_cache(&node, &keys, test_cache(gone), &leaves).await;
        assert!(records.is_empty());
    }

    /// A node that never gives its registry costs the cache, not the start:
    /// after a bounded wait, every key is built.
    #[tokio::test(start_paused = true)]
    async fn an_unreadable_registry_gives_up_after_a_bounded_wait() {
        let node = MockBeaconNode::default().failing_call("registry", "down");
        let keys = [(pubkey(1), [1u8; 32])];
        let started = tokio::time::Instant::now();
        let file = test_cache("/nonexistent".to_string());
        let records = load_xmss_cache(&node, &keys, file, &pq::tests::TEST_LEAVES).await;
        assert!(records.is_empty());
        assert_eq!(started.elapsed(), REGISTRY_RETRY * (REGISTRY_ATTEMPTS - 1));
    }

    #[derive(Debug, Default)]
    struct VrfStates {
        records: HashMap<BlsPubkey, (u64, Vec<u8>)>,
        misses: VrfStateMisses,
    }

    async fn collect_vrf_states<B: BeaconNodeApi>(
        beacon_node: &B,
        states: &pq::RecordFile,
        pubkeys: &[BlsPubkey],
    ) -> VrfStates {
        let mut records = HashMap::new();
        let misses = load_vrf_states(beacon_node, states, pubkeys, |pubkey, index, record| {
            records.insert(pubkey, (index, record));
        })
        .await;
        VrfStates { records, misses }
    }

    /// A state file of `count` records, each filled with its index.
    fn state_file(directory: &tempfile::TempDir, count: u8) -> String {
        let path = directory.path().join("states.vrf");
        let file: Vec<u8> = (0..count)
            .flat_map(|index| vec![index; state_record_size()])
            .collect();
        std::fs::write(&path, file).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn states(source: String) -> pq::RecordFile {
        pq::RecordFile::new(
            reqwest::Client::new(),
            source,
            state_record_size(),
        )
    }

    /// Each known key gets the record at its own index; a key the node does
    /// not know and a key past the file's end are counted apart.
    #[tokio::test]
    async fn each_known_key_gets_the_state_record_at_its_index() {
        let mut node = node();
        node.validators[1].index = 5;
        let directory = tempfile::tempdir().unwrap();
        let states = states(state_file(&directory, 3));
        let keys = [pubkey(1), pubkey(2), pubkey(3)];

        let found = collect_vrf_states(&node, &states, &keys).await;
        // pubkey(1) is index 11, past the three records; pubkey(2) is 5, too.
        assert!(found.records.is_empty());
        assert_eq!(
            found.misses,
            VrfStateMisses {
                no_index: 1,
                no_record: 2,
                ..VrfStateMisses::default()
            }
        );

        node.validators[0].index = 2;
        let found = collect_vrf_states(&node, &states, &keys).await;
        let (index, record) = &found.records[&pubkey(1)];
        assert_eq!(*index, 2);
        assert_eq!(*record, vec![2; state_record_size()]);
        assert_eq!(found.misses.no_record, 1);
    }

    /// A node that does not answer for longer than the leanXMSS cache waits
    /// does not cost every key its state: the lookup waits for it, and the
    /// records are read once it answers.
    #[tokio::test(start_paused = true)]
    async fn the_vrf_state_lookup_waits_for_the_beacon_node() {
        let mut node = node();
        node.validators[0].index = 0;
        let node = Arc::new(node.failing_call("validator_indices", "down"));
        let late = REGISTRY_RETRY * (REGISTRY_ATTEMPTS * 3);
        let answering = node.clone();
        tokio::spawn(async move {
            tokio::time::sleep(late).await;
            answering.stop_failing("validator_indices");
        });
        let directory = tempfile::tempdir().unwrap();
        let states = states(state_file(&directory, 1));

        let started = tokio::time::Instant::now();
        let found = collect_vrf_states(node.as_ref(), &states, &[pubkey(1)]).await;
        assert!(started.elapsed() >= late);
        assert!(found.records.contains_key(&pubkey(1)));
        assert_eq!(found.misses, VrfStateMisses::default());
    }

    /// How a client stops while a VRF state lookup is under way.
    #[derive(Debug, Clone, Copy)]
    enum Stop {
        /// The last handle is dropped, and the runtime runs on.
        Handle,
        /// The runtime is shut down under a handle still held.
        Runtime,
        /// The last handle is dropped and the runtime shut down right after,
        /// as when [`run`] returns.
        Both,
    }

    /// A client that stops while the node does not know its key yet ends the
    /// key's VRF state lookup, whether the lookup waits to ask again or for
    /// an answer that never comes: its thread ends, without hashing the
    /// key's tree instead and without a panic as the runtime goes.
    #[test]
    fn a_stopped_client_ends_the_vrf_state_lookup_under_way() {
        const BOUND: std::time::Duration = std::time::Duration::from_secs(10);

        let key = pubkey(0xd7);
        pq::tests::register_test_key(key, &[0xd7; 32]);
        for stop in [Stop::Handle, Stop::Runtime, Stop::Both] {
            for answers in [true, false] {
                let mut node = MockBeaconNode::new();
                node.syncing = true;
                if !answers {
                    let gate = Arc::new(tokio::sync::Semaphore::new(0));
                    node = node.with_validator_indices_gate(gate);
                }
                let node = Arc::new(node);
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_all()
                    .build()
                    .expect("a runtime");
                let directory = tempfile::tempdir().expect("temp dir");
                let (vrf_trees, thread) = runtime.block_on(async {
                    let validators_dir = directory.path().to_path_buf();
                    let states = Some("/nonexistent".to_string());
                    VrfTrees::spawn(validators_dir, states, node.clone())
                });
                let thread = thread.expect("the thread starts");
                vrf_trees.prepare(vec![key]);
                let asked = node.validator_indices_entered.notified();
                runtime
                    .block_on(async { tokio::time::timeout(BOUND, asked).await })
                    .expect("the node is asked for the key's index");

                let held = matches!(stop, Stop::Runtime).then(|| vrf_trees.clone());
                drop(vrf_trees);
                if !matches!(stop, Stop::Handle) {
                    runtime.shutdown_background();
                }
                if let Some(held) = held {
                    // The thread is free for a request made after the lookup.
                    tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .build()
                        .expect("a runtime")
                        .block_on(async { tokio::time::timeout(BOUND, held.settled()).await })
                        .unwrap_or_else(|_| panic!("{stop:?}, {answers}: the lookup goes on"));
                }
                ended_within(BOUND, thread, (stop, answers));
            }
        }
        assert!(pq::awaits_vrf_tree(&key), "no tree was hashed for it");
        pq::unregister(&key);
    }

    /// A client that stops while the stored trees of a batch are read reads no
    /// further one: the key whose tree is being read is given it, and the next
    /// key is left without. The first tree's file is a named pipe, so its read
    /// lasts until the client was told to stop.
    #[cfg(unix)]
    #[test]
    fn a_stopped_client_reads_no_further_stored_vrf_tree() {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        const BOUND: std::time::Duration = std::time::Duration::from_secs(10);

        let secrets = [[0xdbu8; 32], [0xdcu8; 32]];
        let keys = [pubkey(0xdb), pubkey(0xdc)];
        let directory = tempfile::tempdir().expect("temp dir");
        let trees = directory.path().join(pq::VRF_TREE_DIRECTORY);
        std::fs::create_dir(&trees).unwrap();
        let path = |key: &BlsPubkey| trees.join(format!("0x{}.bin", hex::encode(key.0)));
        let stored = secrets.map(|secret| {
            let seed = ethlambda_crypto::pq_keys::vrf_seed(&secret);
            pq::tests::stand_in_state_record(seed)
        });
        let made = std::process::Command::new("mkfifo")
            .arg(path(&keys[0]))
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        std::fs::write(path(&keys[1]), &stored[1]).unwrap();
        for (key, secret) in keys.iter().zip(&secrets) {
            pq::tests::register_test_key(*key, secret);
        }

        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let stopped = CancellationToken::new();
        let batch = std::thread::spawn({
            let validators_dir = directory.path().to_path_buf();
            let (handle, stopped) = (runtime.handle().clone(), stopped.clone());
            let node = Arc::new(MockBeaconNode::new());
            move || {
                prepare_vrf_batch(
                    keys.to_vec(),
                    &validators_dir,
                    None,
                    &node,
                    &handle,
                    &stopped,
                )
            }
        });
        // Opens once the batch reads the other end, and fails until then.
        let started = std::time::Instant::now();
        let mut pipe = loop {
            let opened = std::fs::File::options()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path(&keys[0]));
            match opened {
                Ok(pipe) => break pipe,
                Err(err) => assert!(started.elapsed() < BOUND, "never read: {err}"),
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        stopped.cancel();
        pipe.write_all(&stored[0]).unwrap();
        drop(pipe);
        ended_within(BOUND, batch, "stopped during the first read");

        assert!(!pq::awaits_vrf_tree(&keys[0]), "its read was under way");
        assert!(pq::awaits_vrf_tree(&keys[1]), "its tree was not read");
        // The tree left unread is one a running client restores.
        assert_eq!(
            pq::restore_vrf_tree(&keys[1], directory.path()),
            Some(pq::VrfTreeSource::Stored)
        );
        for key in &keys {
            pq::unregister(key);
        }
    }

    /// A key deleted and imported again while its VRF state is looked up ends
    /// the lookup of the registration it replaced, though its pubkey awaits a
    /// tree again: the lookup does not go on asking for the new registration
    /// ahead of the request that registration's import queued, and hashes no
    /// tree for it.
    #[test]
    fn a_key_imported_again_ends_the_lookup_of_its_deleted_registration() {
        const BOUND: std::time::Duration = std::time::Duration::from_secs(10);

        let key = pubkey(0xd8);
        pq::tests::register_test_key(key, &[0xd8; 32]);
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let mut node = MockBeaconNode::new().with_validator_indices_gate(gate);
        node.syncing = true;
        let node = Arc::new(node);
        // On one thread, so the lookup runs only while this test drives it.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let directory = tempfile::tempdir().expect("temp dir");
        let (vrf_trees, thread) = runtime.block_on(async {
            let validators_dir = directory.path().to_path_buf();
            let states = Some("/nonexistent".to_string());
            VrfTrees::spawn(validators_dir, states, node.clone())
        });
        let thread = thread.expect("the thread starts");
        vrf_trees.prepare(vec![key]);
        let asked = node.validator_indices_entered.notified();
        runtime
            .block_on(async { tokio::time::timeout(BOUND, asked).await })
            .expect("the node is asked for the key's index");

        // Deleted and imported again before the lookup runs once more.
        pq::unregister(&key);
        pq::tests::register_test_key(key, &[0xd8; 32]);
        assert!(pq::awaits_vrf_tree(&key));

        runtime
            .block_on(async { tokio::time::timeout(BOUND, vrf_trees.settled()).await })
            .expect("the replaced registration's lookup ends");
        assert!(
            pq::awaits_vrf_tree(&key),
            "the new registration's tree is left to its own request"
        );
        drop(vrf_trees);
        ended_within(BOUND, thread, "after the lookup ended");
        pq::unregister(&key);
    }

    /// One key's record arrived and waits to be adopted while another's read
    /// stalls. The stalled key is deleted, which leaves the lookup to the
    /// first one, and the tree that one is then given ends it: the lookup does
    /// not go on reading for a key nobody holds.
    #[test]
    fn a_tree_adopted_after_the_stalled_key_is_deleted_ends_the_lookup() {
        const BOUND: std::time::Duration = std::time::Duration::from_secs(10);

        let (arrived, stalled) = (pubkey(0xd9), pubkey(0xda));
        let secret = [0xd9u8; 32];
        pq::tests::register_test_key(arrived, &secret);
        pq::tests::register_test_key(stalled, &[0xda; 32]);
        let awaiting = [arrived, stalled].map(|key| pq::AwaitingVrfTree::of(&key).unwrap());
        let mut node = MockBeaconNode::new();
        node.validators = [arrived, stalled]
            .into_iter()
            .zip(0..)
            .map(|(pubkey, index)| ValidatorEntry {
                index,
                pubkey,
                status: "active_ongoing".to_string(),
                slashed: false,
            })
            .collect();
        let node = Arc::new(node);

        // One worker, so what is queued on it runs in order.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime");
        // Serves the first key's record, and never answers for the second's.
        let record = pq::tests::stand_in_state_record(ethlambda_crypto::pq_keys::vrf_seed(&secret));
        let stalled_read = Arc::new(tokio::sync::Notify::new());
        let app = {
            let stalled_read = stalled_read.clone();
            axum::Router::new().route(
                "/states.vrf",
                axum::routing::get(move |headers: axum::http::HeaderMap| {
                    let (stalled_read, record) = (stalled_read.clone(), record.clone());
                    async move {
                        if requested_record_index(&headers) != 0 {
                            stalled_read.notify_one();
                            std::future::pending::<()>().await;
                        }
                        (axum::http::StatusCode::PARTIAL_CONTENT, record)
                    }
                }),
            )
        };
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let source = format!("http://{}/states.vrf", listener.local_addr().unwrap());
        runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });

        let directory = tempfile::tempdir().expect("temp dir");
        let handle = runtime.handle().clone();
        let lookup = std::thread::spawn(move || {
            let mut adopted = 0;
            let stopped = CancellationToken::new();
            let on_record = |awaited, _, record: Vec<u8>| {
                assert_eq!(awaited, awaiting[0], "the registration looked up for");
                handle.block_on(stalled_read.notified());
                pq::unregister(&stalled);
                // Lets the lookup see that, and wait on for the first key.
                let settled = handle.spawn(async {
                    for _ in 0..10 {
                        tokio::task::yield_now().await;
                    }
                });
                handle.block_on(settled).expect("the worker runs");
                pq::adopt_vrf_state(&awaited, &record, directory.path()).expect("its own record");
                adopted += 1;
            };
            let source = states(source);
            let misses = look_up_vrf_states(&node, source, &awaiting, &handle, &stopped, on_record);
            assert_eq!(misses, Some(VrfStateMisses::default()));
            assert_eq!(adopted, 1);
        });
        ended_within(BOUND, lookup, "the first key has its tree");
        pq::unregister(&arrived);
    }

    /// Waits at most `bound` for `thread` to end, and checks it did not panic.
    fn ended_within(
        bound: std::time::Duration,
        thread: std::thread::JoinHandle<()>,
        case: impl std::fmt::Debug,
    ) {
        let started = std::time::Instant::now();
        while !thread.is_finished() {
            assert!(started.elapsed() < bound, "{case:?}: still running");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(thread.join().is_ok(), "{case:?}: the thread panicked");
    }

    /// A synced node that answers with no known keys is asked again briefly,
    /// then given up after `REGISTRY_ATTEMPTS` so not-yet-deposited keys still
    /// get their VRF trees precomputed instead of waiting forever.
    #[tokio::test(start_paused = true)]
    async fn a_node_that_knows_none_of_the_keys_is_asked_again_then_bounded() {
        let mut node = node();
        node.validators.clear();
        let node = Arc::new(node);
        let asked = node.clone();
        let indices =
            tokio::spawn(async move { resolve_indices(asked.as_ref(), &[pubkey(1)]).await });
        tokio::time::sleep(REGISTRY_RETRY * 10).await;
        assert!(!indices.is_finished());
        assert!(node.validator_indices_call_count() > 1);

        let resolved = indices.await.unwrap();
        assert!(resolved.is_empty());
        assert_eq!(
            node.validator_indices_call_count(),
            REGISTRY_ATTEMPTS as usize
        );
    }

    /// While the beacon node reports itself as syncing, empty `validator_indices`
    /// answers do not burn the synced fallback cap: the lookup waits past
    /// `REGISTRY_ATTEMPTS` and resolves the key once a synced node answers.
    #[tokio::test(start_paused = true)]
    async fn a_syncing_node_with_no_keys_waits_past_the_synced_cap() {
        let mut syncing = node();
        syncing.syncing = true;
        syncing.validators.clear();

        let mut synced = node();
        synced.validators[0].index = 0;
        let synced = synced
            .failing_call("validator_indices", "down")
            .failing_call("is_syncing", "down");
        let fallback = Arc::new(FallbackBeaconNode::new(vec![syncing, synced]));
        let late = REGISTRY_RETRY * (REGISTRY_ATTEMPTS * 3);
        let ready = fallback.clone();
        tokio::spawn(async move {
            tokio::time::sleep(late).await;
            ready.nodes()[1].stop_failing("is_syncing");
            ready.nodes()[1].stop_failing("validator_indices");
        });
        let directory = tempfile::tempdir().unwrap();
        let states = states(state_file(&directory, 1));

        let started = tokio::time::Instant::now();
        let found = collect_vrf_states(fallback.as_ref(), &states, &[pubkey(1)]).await;
        assert!(started.elapsed() >= late);
        assert!(found.records.contains_key(&pubkey(1)));
    }

    /// A record at the right index that fails `adopt_vrf_state` is not adopted,
    /// increments `refused`, and captures the first refusal reason.
    #[test]
    fn refused_vrf_states_are_counted_with_the_first_reason() {
        let directory = tempfile::tempdir().unwrap();
        let mut refused = 0usize;
        let mut first_refusal = None;
        let bad_a = vec![0xaa; state_record_size()];
        let bad_b = vec![0xbb; state_record_size()];
        assert!(!adopt_vrf_record(
            &pq::AwaitingVrfTree::never_registered(pubkey(91)),
            0,
            &bad_a,
            directory.path(),
            &mut refused,
            &mut first_refusal,
        ));
        assert!(!adopt_vrf_record(
            &pq::AwaitingVrfTree::never_registered(pubkey(92)),
            1,
            &bad_b,
            directory.path(),
            &mut refused,
            &mut first_refusal,
        ));
        assert_eq!(refused, 2);
        assert!(first_refusal.is_some());
    }

    /// A state file that cannot be read is retried a bounded number of
    /// times, then every key is counted unreadable and left to be hashed.
    #[tokio::test(start_paused = true)]
    async fn an_unreadable_state_file_is_retried_then_given_up() {
        let mut node = node();
        node.validators[0].index = 0;
        let directory = tempfile::tempdir().unwrap();
        let gone = directory
            .path()
            .join("missing")
            .to_str()
            .unwrap()
            .to_string();

        let started = tokio::time::Instant::now();
        let found = collect_vrf_states(&node, &states(gone), &[pubkey(1), pubkey(2)]).await;
        assert!(found.records.is_empty());
        assert_eq!(found.misses.unreadable, 2);
        // 2 + 4 + 8 + 16 seconds between the five reads.
        assert_eq!(started.elapsed(), REGISTRY_RETRY * 15);
    }

    /// Parses `bytes=<start>-<end>` into the record index (`start / state_record_size()`).
    fn requested_record_index(headers: &axum::http::HeaderMap) -> u64 {
        let range = headers
            .get(axum::http::header::RANGE)
            .and_then(|value| value.to_str().ok())
            .expect("Range header");
        let start: u64 = range
            .strip_prefix("bytes=")
            .and_then(|rest| rest.split('-').next())
            .and_then(|num| num.parse().ok())
            .expect("byte range start");
        start / state_record_size() as u64
    }

    /// A remote state source that serves early records and then starts failing
    /// (503) or hanging delivers the early records on arrival and cuts off
    /// after one retry cycle instead of retrying every remaining batch of
    /// `RECORD_FETCHES` keys independently.
    #[tokio::test]
    async fn a_state_source_that_fails_or_hangs_after_the_first_record_cuts_off() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let key_count = (RECORD_FETCHES * 3 + 2) as u8; // 50 keys (> 3 batches)
        let keys: Vec<BlsPubkey> = (1..=key_count).map(pubkey).collect();
        let mut mock = node();
        mock.validators = keys
            .iter()
            .enumerate()
            .map(|(idx, &pk)| ValidatorEntry {
                index: idx as u64,
                pubkey: pk,
                status: "active_ongoing".to_string(),
                slashed: false,
            })
            .collect();

        // Case 1: indices 0 and 1 succeed (206), indices >= 2 return 503.
        let failing_hits = Arc::new(AtomicUsize::new(0));
        let app_503 = {
            let failing_hits = failing_hits.clone();
            axum::Router::new().route(
                "/states.vrf",
                axum::routing::get(move |headers: axum::http::HeaderMap| {
                    let failing_hits = failing_hits.clone();
                    async move {
                        let idx = requested_record_index(&headers);
                        if idx < 2 {
                            (
                                axum::http::StatusCode::PARTIAL_CONTENT,
                                vec![idx as u8; state_record_size()],
                            )
                        } else {
                            failing_hits.fetch_add(1, Ordering::SeqCst);
                            (axum::http::StatusCode::SERVICE_UNAVAILABLE, Vec::new())
                        }
                    }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app_503).await.unwrap() });

        let mut received_503 = HashMap::new();
        let first_seen_before_retries_ended = Arc::new(AtomicUsize::new(usize::MAX));
        let misses = load_vrf_states_with_timing(
            &mock,
            &states(format!("http://{address}/states.vrf")),
            &keys,
            std::time::Duration::from_millis(2),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
            |pk, idx, record| {
                if idx == 0 {
                    first_seen_before_retries_ended
                        .store(failing_hits.load(Ordering::SeqCst), Ordering::SeqCst);
                }
                received_503.insert(pk, (idx, record));
            },
        )
        .await;

        assert_eq!(
            first_seen_before_retries_ended.load(Ordering::SeqCst),
            0,
            "record 0 must be delivered before later records even start failing"
        );
        assert!(received_503.contains_key(&pubkey(1)));
        assert_eq!(
            received_503.len() + misses.unreadable,
            keys.len(),
            "every key is either delivered or counted unreadable"
        );
        let hits = failing_hits.load(Ordering::SeqCst);
        let max_cutoff_hits = (RECORD_FETCHES + 1) * STATE_READ_ATTEMPTS as usize;
        assert!(
            hits <= max_cutoff_hits,
            "expected source-wide cutoff (<= {max_cutoff_hits} failing requests), got {hits}"
        );

        // Case 2: indices 0 and 1 succeed (206), indices >= 2 hang forever.
        let hanging_hits = Arc::new(AtomicUsize::new(0));
        let app_hang = {
            let hanging_hits = hanging_hits.clone();
            axum::Router::new().route(
                "/states.vrf",
                axum::routing::get(move |headers: axum::http::HeaderMap| {
                    let hanging_hits = hanging_hits.clone();
                    async move {
                        let idx = requested_record_index(&headers);
                        if idx < 2 {
                            (
                                axum::http::StatusCode::PARTIAL_CONTENT,
                                vec![idx as u8; state_record_size()],
                            )
                        } else {
                            hanging_hits.fetch_add(1, Ordering::SeqCst);
                            std::future::pending::<()>().await;
                            unreachable!()
                        }
                    }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app_hang).await.unwrap() });

        let mut received_hang = HashMap::new();
        let started = std::time::Instant::now();
        let misses = load_vrf_states_with_timing(
            &mock,
            &states(format!("http://{address}/states.vrf")),
            &keys,
            std::time::Duration::from_millis(2),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_millis(40),
            |pk, idx, record| {
                received_hang.insert(pk, (idx, record));
            },
        )
        .await;

        // Both index 0 (probed first) and index 1 (answered immediately while
        // indices 2..=16 hung for 5 * 40ms) are delivered before the cutoff.
        assert_eq!(received_hang.len(), 2);
        assert!(received_hang.contains_key(&pubkey(1)));
        assert!(received_hang.contains_key(&pubkey(2)));
        assert_eq!(misses.unreadable, keys.len() - 2);
        assert!(
            hanging_hits.load(Ordering::SeqCst) <= max_cutoff_hits,
            "hanging source must cut off after the first batch instead of trying all 48 keys"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "50 keys on a hanging source must cut off in one retry window, took {:?}",
            started.elapsed()
        );
    }

    /// The initial probe keeps `pq::WHOLE_FILE_TIMEOUT` (120s) so a server that
    /// ignores `Range` and streams the full `.vrf` file slower than
    /// `STATE_RECORD_TIMEOUT` still succeeds on the probe and serves every
    /// remaining key from memory.
    #[tokio::test]
    async fn a_slow_whole_file_state_source_succeeds_under_the_probe_timeout() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert_eq!(pq::WHOLE_FILE_TIMEOUT, std::time::Duration::from_secs(120));

        let keys = [pubkey(1), pubkey(2), pubkey(3)];
        let mut mock = node();
        mock.validators = vec![
            ValidatorEntry {
                index: 0,
                pubkey: pubkey(1),
                status: "active_ongoing".to_string(),
                slashed: false,
            },
            ValidatorEntry {
                index: 1,
                pubkey: pubkey(2),
                status: "active_ongoing".to_string(),
                slashed: false,
            },
            ValidatorEntry {
                index: 2,
                pubkey: pubkey(3),
                status: "active_ongoing".to_string(),
                slashed: false,
            },
        ];

        let whole: Vec<u8> = (0..3u8)
            .flat_map(|idx| vec![idx; state_record_size()])
            .collect();
        let hits = Arc::new(AtomicUsize::new(0));
        let app = {
            let hits = hits.clone();
            axum::Router::new().route(
                "/states.vrf",
                axum::routing::get(move || {
                    let hits = hits.clone();
                    let whole = whole.clone();
                    async move {
                        let hit = hits.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(hit, 0, "whole-file response must be cached on first probe");
                        // Slower than `record_timeout` (10ms), well within `first_timeout` (500ms).
                        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                        (axum::http::StatusCode::OK, whole)
                    }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut received = HashMap::new();
        let misses = load_vrf_states_with_timing(
            &mock,
            &states(format!("http://{address}/states.vrf")),
            &keys,
            std::time::Duration::from_millis(2),
            std::time::Duration::from_millis(500),
            std::time::Duration::from_millis(10),
            |pk, idx, record| {
                received.insert(pk, (idx, record));
            },
        )
        .await;

        assert_eq!(misses, VrfStateMisses::default());
        assert_eq!(received.len(), 3);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    fn pubkey(byte: u8) -> BlsPubkey {
        BlsPubkey([byte; 48])
    }

    /// Distributed mode and doppelganger protection are refused together by
    /// the client itself, since the binary's flags are not the only way to
    /// reach `run`. Either alone, or neither, starts.
    #[test]
    fn distributed_mode_is_refused_with_doppelganger_protection() {
        assert!(refuse_conflicting_modes(false, false).is_ok());
        assert!(refuse_conflicting_modes(true, false).is_ok());
        assert!(refuse_conflicting_modes(false, true).is_ok());
        let refused = refuse_conflicting_modes(true, true);
        assert!(
            matches!(refused, Err(Error::ConflictingConfig(_))),
            "got {refused:?}"
        );
    }

    /// A node that resolves two validators and has duties for epoch 3, so
    /// `refresh_epoch` gets all the way through to the preparation.
    fn node() -> MockBeaconNode {
        let mut node = MockBeaconNode::new().with_duties(3, Root::repeat_byte(1), Vec::new());
        node = node.with_duties(4, Root::repeat_byte(2), Vec::new());
        node = node.with_proposers(3, Root::repeat_byte(1), Vec::new());
        node.validators = vec![
            ValidatorEntry {
                index: 11,
                pubkey: pubkey(1),
                status: "active_ongoing".to_string(),
                slashed: false,
            },
            ValidatorEntry {
                index: 22,
                pubkey: pubkey(2),
                status: "active_ongoing".to_string(),
                slashed: false,
            },
        ];
        node
    }

    fn context() -> SigningContext {
        SigningContext::new(
            ethlambda_types::beacon::config::Config::mainnet(),
            Root::ZERO,
        )
    }

    fn empty_store() -> RwLock<ValidatorStore> {
        RwLock::new(ValidatorStore::new())
    }

    fn settings(fee_recipient: Option<ExecutionAddress>) -> ProposerSettings {
        ProposerSettings::new(Bytes32::ZERO, fee_recipient)
    }

    async fn refresh(node: Arc<MockBeaconNode>, fee_recipient: Option<ExecutionAddress>) {
        refresh_with(node, &settings(fee_recipient)).await;
    }

    async fn refresh_with(node: Arc<MockBeaconNode>, settings: &ProposerSettings) {
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        refresh_epoch(&node, &mut duties, &keys, 3, settings, &context())
            .await
            .expect("refreshes");
    }

    /// One preparation per resolved validator from every refresh, ahead of
    /// the epoch's duties. The node keeps a preparation for three epochs and
    /// forgets all of them on restart, so a client that sent this once at
    /// startup would quietly stop being registered; the duty loop also sends
    /// them again after every slot's duties (see
    /// `the_preparations_go_out_again_after_every_slot_the_refreshs_included`).
    #[tokio::test]
    async fn every_resolved_validator_is_registered_for_its_fee_recipient() {
        let node = Arc::new(node());
        refresh(node.clone(), Some(H160([0xab; 20]))).await;

        let sent = node.preparations();
        assert_eq!(sent.len(), 2);
        let indices: Vec<u64> = sent.iter().map(|entry| entry.validator_index).collect();
        assert_eq!(indices, vec![11, 22]);
        assert!(
            sent.iter()
                .all(|entry| entry.fee_recipient == format!("0x{}", "ab".repeat(20))),
            "got {sent:?}"
        );
    }

    /// Re-sent, not sent once. Two refreshes must produce two registrations.
    #[tokio::test]
    async fn the_registration_is_repeated_on_every_refresh() {
        let node = Arc::new(node());
        refresh(node.clone(), Some(H160([0xab; 20]))).await;
        refresh(node.clone(), Some(H160([0xab; 20]))).await;
        assert_eq!(node.preparations().len(), 4);
    }

    /// A store holding `keys`, behind a signer nothing calls: these tests ask
    /// the store which keys it holds, never for a signature.
    fn store_holding(keys: &[BlsPubkey]) -> Arc<RwLock<ValidatorStore>> {
        let mut store = ValidatorStore::new();
        for key in keys {
            store
                .insert_remote(*key, "http://127.0.0.1:9000")
                .expect("inserts");
        }
        Arc::new(RwLock::new(store))
    }

    /// Every preparation `node` was sent, as (index, address), in order.
    fn sent(node: &MockBeaconNode) -> Vec<(u64, String)> {
        node.preparations()
            .into_iter()
            .map(|entry| (entry.validator_index, entry.fee_recipient))
            .collect()
    }

    /// The address whose twenty bytes are all `byte`, as a preparation
    /// carries it.
    fn address(byte: u8) -> String {
        crate::beacon_node::dto::encode_hex(&[byte; 20])
    }

    /// The duty loop's gate: after every slot's duties, the refresh's
    /// included, the refresh's validators again, with the addresses the
    /// settings name by then. That re-send is what a beacon node restarted
    /// mid-epoch hears from first: sent only by the refresh, its local blocks
    /// paid its fallback fee recipient (the zero address without one) for the
    /// rest of the epoch.
    ///
    /// On the refresh's own slot it puts the current address back when the
    /// refresh's send was overtaken, here by the previous slot's re-send
    /// landing late with the address a keymanager change replaced. Skipped
    /// there, that address would stand until after the next slot's duties,
    /// past the next proposal.
    #[tokio::test]
    async fn the_preparations_go_out_again_after_every_slot_the_refreshs_included() {
        let node = Arc::new(node());
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let settings = Arc::new(settings(Some(H160([0xab; 20]))));
        settings.set_fee_recipient(&pubkey(2), H160([0xcd; 20]));
        let keys = [pubkey(1), pubkey(2)];
        let store = store_holding(&keys);
        let preparations = Arc::new(Preparations::new(node.clone(), settings.clone()));

        let Refreshed { resolved, .. } =
            refresh_epoch(&node, &mut duties, &keys, 3, &settings, &context())
                .await
                .expect("refreshes");
        assert_eq!(sent(&node), [(11, address(0xab)), (22, address(0xcd))]);
        // The previous slot's re-send, which read validator 22's address
        // before the change, reaching the node after the refresh's send.
        let late = ProposerPreparationDto {
            validator_index: 22,
            fee_recipient: address(0xab),
        };
        node.preparations.lock().expect("lock").push(late);

        let resolved = Arc::new(resolved);
        preparations
            .after_slot(96, &resolved, &store)
            .expect("the refresh's slot re-sends too")
            .await
            .expect("the re-send ends");
        assert_eq!(sent(&node)[3..], [(11, address(0xab)), (22, address(0xcd))]);

        settings.set_fee_recipient(&pubkey(2), H160([0xef; 20]));
        preparations
            .after_slot(97, &resolved, &store)
            .expect("and so does every slot after it")
            .await
            .expect("the re-send ends");
        assert_eq!(sent(&node)[5..], [(11, address(0xab)), (22, address(0xef))]);
    }

    /// A key the keymanager deleted after the refresh is not prepared again.
    /// Its overrides went with it, so it would otherwise go out every slot
    /// with the default address, overwriting the preparation of a client the
    /// key moved to on the same node.
    #[tokio::test]
    async fn a_key_deleted_since_the_refresh_is_not_prepared_again() {
        let node = Arc::new(node());
        let settings = Arc::new(settings(Some(H160([0xab; 20]))));
        settings.set_fee_recipient(&pubkey(2), H160([0xcd; 20]));
        let store = store_holding(&[pubkey(1), pubkey(2)]);
        let preparations = Arc::new(Preparations::new(node.clone(), settings.clone()));
        let resolved = Arc::new(node.validators.clone());

        // What a keystore or remote key `DELETE` does to the two.
        store.write().await.remove(&pubkey(2));
        settings.forget(&pubkey(2));
        preparations
            .after_slot(97, &resolved, &store)
            .expect("due")
            .await
            .expect("the re-send ends");

        assert_eq!(sent(&node), [(11, address(0xab))]);
    }

    /// One re-send at a time. A slot whose re-send finds the last one still
    /// waiting on a node skips, so a send that read an older fee recipient
    /// cannot land after one that read the newer; the slot after sends what
    /// is current then.
    #[tokio::test]
    async fn a_re_send_still_waiting_on_a_node_makes_the_next_slot_skip() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let node = Arc::new(node().with_preparation_gate(gate.clone()));
        let settings = Arc::new(settings(Some(H160([0xab; 20]))));
        let store = store_holding(&[pubkey(1), pubkey(2)]);
        let preparations = Arc::new(Preparations::new(node.clone(), settings.clone()));
        let resolved = Arc::new(node.validators.clone());

        let slow = preparations.after_slot(97, &resolved, &store).expect("due");
        node.preparation_entered.notified().await;
        settings.set_fee_recipient(&pubkey(1), H160([0xcd; 20]));
        let skipped = preparations.after_slot(98, &resolved, &store).expect("due");
        tokio::time::timeout(std::time::Duration::from_secs(5), skipped)
            .await
            .expect("a skipped re-send does not wait on the node")
            .expect("the skipped re-send ends");
        assert!(
            node.preparations().is_empty(),
            "the slow re-send is still parked at the gate, and the skipped one sent nothing"
        );

        gate.add_permits(1);
        slow.await.expect("the slow re-send ends");
        assert_eq!(sent(&node), [(11, address(0xab)), (22, address(0xab))]);

        gate.add_permits(1);
        preparations
            .after_slot(99, &resolved, &store)
            .expect("due")
            .await
            .expect("the re-send ends");
        assert_eq!(sent(&node)[2..], [(11, address(0xcd)), (22, address(0xab))]);
    }

    /// The refresh says when the attester schedule moved, which is what owes
    /// the node its subnet subscriptions, and sends none itself: they wait
    /// for the slot's block, since each costs a remote key a round trip to
    /// its signer.
    #[tokio::test]
    async fn a_refresh_reports_a_moved_schedule_and_leaves_the_subscriptions_to_the_caller() {
        let node = Arc::new(node());
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        let settings = settings(None);
        let context = context();

        let Refreshed { moved, .. } =
            refresh_epoch(&node, &mut duties, &keys, 3, &settings, &context)
                .await
                .expect("refreshes");
        assert!(moved, "a schedule fetched for the first time is a new one");

        let Refreshed { moved, .. } =
            refresh_epoch(&node, &mut duties, &keys, 3, &settings, &context)
                .await
                .expect("refreshes");
        assert!(!moved, "the same dependent roots are the same schedule");

        assert!(node.subscriptions().is_empty());
    }

    #[tokio::test]
    async fn no_configured_address_sends_no_registration() {
        let node = Arc::new(node());
        refresh(node.clone(), None).await;
        assert!(node.preparations().is_empty());
    }

    /// A validator's own address is the one registered for it, and the
    /// default still covers the rest.
    #[tokio::test]
    async fn a_validators_own_address_is_registered_for_it() {
        let node = Arc::new(node());
        let settings = settings(Some(H160([0xab; 20])));
        settings.set_fee_recipient(&pubkey(2), H160([0xcd; 20]));
        refresh_with(node.clone(), &settings).await;

        let sent: Vec<(u64, String)> = node
            .preparations()
            .into_iter()
            .map(|entry| (entry.validator_index, entry.fee_recipient))
            .collect();
        assert_eq!(
            sent,
            vec![
                (11, format!("0x{}", "ab".repeat(20))),
                (22, format!("0x{}", "cd".repeat(20))),
            ]
        );
    }

    /// With no default, only the validators given an address of their own are
    /// registered. The others have nothing to tell the node.
    #[tokio::test]
    async fn without_a_default_only_validators_with_their_own_address_are_registered() {
        let node = Arc::new(node());
        let settings = settings(None);
        settings.set_fee_recipient(&pubkey(1), H160([0xcd; 20]));
        refresh_with(node.clone(), &settings).await;

        let sent = node.preparations();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].validator_index, 11);
        assert_eq!(sent[0].fee_recipient, format!("0x{}", "cd".repeat(20)));
    }

    /// A failed registration must not cost this epoch's duties. The
    /// consequence of the failure is a payload built for the wrong address,
    /// which the check before signing catches; the consequence of propagating
    /// it would be attesting on last epoch's schedule, which is worse and
    /// unrelated.
    #[tokio::test]
    async fn a_failed_registration_does_not_fail_the_refresh() {
        let node = Arc::new(node().failing_call("prepare_beacon_proposer", "node is unhappy"));
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];

        refresh_epoch(
            &node,
            &mut duties,
            &keys,
            3,
            &settings(Some(H160([0xab; 20]))),
            &context(),
        )
        .await
        .expect("the refresh must survive a failed registration");
        assert_eq!(duties.indices(), &[11, 22]);
    }

    /// A client with no keys must not ask the beacon node anything.
    ///
    /// The validators endpoint reads an empty id list as "return every
    /// validator", which on mainnet is millions of entries, fetched every
    /// epoch, and then fed straight into the attester-duties request. A keyless
    /// client is a supported state, so this is reachable by simply starting one
    /// with an empty validators directory.
    #[tokio::test]
    async fn a_client_with_no_keys_asks_the_node_for_nothing() {
        let node = Arc::new(node());
        let mut duties = DutiesService::new(node.clone(), Vec::new());

        refresh_epoch(
            &node,
            &mut duties,
            &[],
            3,
            &settings(Some(H160([0xab; 20]))),
            &context(),
        )
        .await
        .expect("a keyless client idles rather than failing");

        assert_eq!(
            node.validator_indices_call_count(),
            0,
            "an empty id list means every validator on the chain; it must never be sent"
        );
        assert_eq!(node.duties_call_count(), 0);
        assert!(node.preparations().is_empty());
    }

    /// And the implementations answer an empty request themselves, so a caller
    /// that reaches them directly cannot make the same mistake.
    #[tokio::test]
    async fn an_empty_pubkey_list_resolves_to_no_validators() {
        let node = node();
        let resolved = node
            .validator_indices(&[])
            .await
            .expect("an empty request is not an error");
        assert!(
            resolved.is_empty(),
            "the answer to 'resolve nothing' is nothing, not everything"
        );
    }

    /// Only pending and active validators get a builder registration: the
    /// flashbots relay refuses a whole batch over one key it does not know, and
    /// it knows no exited or withdrawn one. Nor does a slashed one, whose block
    /// would be refused. Proposer preparations still go to every resolved
    /// validator but the slashed one.
    #[tokio::test]
    async fn only_pending_and_active_validators_are_registered() {
        let mut node = node();
        node.validators[1].status = "exited_unslashed".to_string();
        node.validators.push(ValidatorEntry {
            index: 33,
            pubkey: pubkey(3),
            status: "pending_queued".to_string(),
            slashed: false,
        });
        node.validators.push(ValidatorEntry {
            index: 44,
            pubkey: pubkey(4),
            status: "withdrawal_done".to_string(),
            slashed: false,
        });
        // Exiting is still active: the relay loads validators with
        // `status=active,pending`, which takes it in. So is slashed, but
        // that one is left out all the same.
        node.validators.push(ValidatorEntry {
            index: 55,
            pubkey: pubkey(5),
            status: "active_exiting".to_string(),
            slashed: false,
        });
        node.validators.push(ValidatorEntry {
            index: 66,
            pubkey: pubkey(6),
            status: "active_slashed".to_string(),
            slashed: true,
        });
        let node = Arc::new(node);
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [
            pubkey(1),
            pubkey(2),
            pubkey(3),
            pubkey(4),
            pubkey(5),
            pubkey(6),
        ];
        let settings = settings(Some(H160([0xab; 20])));

        let Refreshed { registrable, .. } =
            refresh_epoch(&node, &mut duties, &keys, 3, &settings, &context())
                .await
                .expect("refreshes");

        assert_eq!(registrable, vec![pubkey(1), pubkey(3), pubkey(5)]);
        assert_eq!(node.preparations().len(), 5);
    }

    /// With nothing resolved there is nobody to register, and an empty array
    /// must not be posted: it is a request that can only fail or do nothing.
    #[tokio::test]
    async fn nothing_is_registered_when_no_validator_resolved() {
        let mut bare = MockBeaconNode::new().with_duties(3, Root::repeat_byte(1), Vec::new());
        bare = bare.with_duties(4, Root::repeat_byte(2), Vec::new());
        bare = bare.with_proposers(3, Root::repeat_byte(1), Vec::new());
        let node = Arc::new(bare);

        refresh(node.clone(), Some(H160([0xab; 20]))).await;
        assert!(node.preparations().is_empty());
    }

    // ---- what runs ahead of an epoch's first block (#826) -----------------

    /// Mainnet's config with every fork through fulu at genesis, so every
    /// epoch after the first has its proposers fixed an epoch ahead.
    fn fulu_context() -> SigningContext {
        use ethlambda_types::beacon::fork::ForkName;
        let config = [
            ForkName::Altair,
            ForkName::Bellatrix,
            ForkName::Capella,
            ForkName::Deneb,
            ForkName::Electra,
            ForkName::Fulu,
        ]
        .into_iter()
        .fold(
            ethlambda_types::beacon::config::Config::mainnet(),
            |config, fork| config.with_fork_epoch(fork, 0),
        );
        SigningContext::new(config, Root::ZERO)
    }

    /// A clock on `context`'s chain whose `slot` started at most a second ago.
    /// Every fork through PQ at genesis, as a PQ devnet schedules them: every
    /// epoch after the first has its proposers fixed an epoch ahead, and a
    /// payload committee whose dependent root is the proposers' own (the
    /// gloas fork epoch, genesis, is the one exception).
    fn pq_genesis_context() -> SigningContext {
        let config = ethlambda_types::beacon::fork::ForkName::ALL
            .into_iter()
            .fold(
                ethlambda_types::beacon::config::Config::mainnet(),
                |config, fork| config.with_fork_epoch(fork, 0),
            );
        SigningContext::new(config, Root::ZERO)
    }

    /// A clock on `context`'s chain whose `slot` started at most a second ago.
    fn clock_at(slot: u64, context: &SigningContext) -> SlotClock {
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let genesis = now - slot * context.config().slot_duration_ms / 1000;
        SlotClock::from_config(genesis, &context.config())
    }

    fn proposer_duty(index: u64, slot: u64) -> crate::beacon_node::dto::ProposerDutyDto {
        crate::beacon_node::dto::ProposerDutyDto {
            pubkey: crate::beacon_node::dto::encode_hex(&[0u8; 48]),
            validator_index: index,
            slot,
        }
    }

    /// Every duty-related request `node` has answered so far, by kind.
    fn requests(node: &MockBeaconNode) -> [usize; 6] {
        [
            node.validator_indices_call_count(),
            node.duties_call_count(),
            node.proposer_duties_call_count(),
            node.proposer_duties_v2_call_count(),
            node.preparations().len(),
            node.sync_duty_requests().len(),
        ]
    }

    /// From fulu the previous epoch's refresh fetched this epoch's proposers,
    /// so at its first slot nothing stands between the boundary and the
    /// block: the refresh is left for after it.
    #[tokio::test]
    async fn from_fulu_an_epochs_first_slot_asks_nothing_ahead_of_its_block() {
        let node = Arc::new(
            node()
                .with_proposers_v2(3, Root::repeat_byte(1), Vec::new())
                .with_proposers_v2(4, Root::repeat_byte(2), vec![proposer_duty(11, 128)]),
        );
        let context = fulu_context();
        let settings = settings(Some(H160([0xab; 20])));
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        refresh_epoch(&node, &mut duties, &keys, 3, &settings, &context)
            .await
            .expect("refreshes");
        let before = requests(&node);

        let clock = clock_at(128, &context);
        let early = ahead_of_block(
            &node,
            &mut duties,
            &keys,
            &clock,
            128,
            true,
            &settings,
            &context,
        )
        .await;

        assert!(early.is_none(), "the refresh is left for after the block");
        assert_eq!(
            requests(&node),
            before,
            "nothing is asked ahead of the block"
        );
        assert_eq!(
            duties
                .proposer_at_slot(128, 4)
                .map(|duty| duty.validator_index),
            Some(11)
        );
    }

    /// The same on a PQ-at-genesis chain, the pq-devnet's schedule: the
    /// refresh of the epoch before fetched this epoch's proposers from v2,
    /// so an epoch's first slot (`slot % 32 == 0`) asks the node nothing,
    /// no payload committee either, ahead of its block.
    #[tokio::test]
    async fn from_pq_genesis_an_epochs_first_slot_asks_nothing_ahead_of_its_block() {
        let node = Arc::new(
            node()
                .with_proposers_v2(3, Root::repeat_byte(1), Vec::new())
                .with_proposers_v2(4, Root::repeat_byte(2), vec![proposer_duty(11, 128)])
                .with_ptc_duties(3, Root::repeat_byte(1), Vec::new())
                .with_ptc_duties(4, Root::repeat_byte(2), Vec::new()),
        );
        let context = pq_genesis_context();
        let settings = settings(Some(H160([0xab; 20])));
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        refresh_epoch(&node, &mut duties, &keys, 3, &settings, &context)
            .await
            .expect("refreshes");
        assert_eq!(
            node.proposer_duties_call_count(),
            0,
            "every PQ epoch after genesis is v2"
        );
        let budget = std::time::Duration::from_secs(1);
        fetch_ptc_lookahead(&mut duties, 3, budget, &context).await;
        let (before, ptc_before) = (requests(&node), node.ptc_call_count());

        let clock = clock_at(128, &context);
        let early = ahead_of_block(
            &node,
            &mut duties,
            &keys,
            &clock,
            128,
            true,
            &settings,
            &context,
        )
        .await;
        retry_missing_ptc(&mut duties, 4, budget, &context).await;

        assert!(early.is_none(), "the refresh is left for after the block");
        assert_eq!(requests(&node), before, "nothing is asked ahead of it");
        assert_eq!(
            node.ptc_call_count(),
            ptc_before,
            "the held committee is not asked for again ahead of the slot's duties"
        );
        assert_eq!(
            duties
                .proposer_at_slot(128, 4)
                .map(|duty| duty.validator_index),
            Some(11)
        );
    }

    /// Before fulu the next epoch's proposers cannot be known an epoch ahead,
    /// so an epoch's first slot asks for them, and for nothing else, before
    /// its block.
    #[tokio::test]
    async fn before_fulu_an_epochs_first_slot_asks_for_its_proposers_alone() {
        let node =
            Arc::new(node().with_proposers(4, Root::repeat_byte(2), vec![proposer_duty(11, 128)]));
        let context = context();
        let settings = settings(Some(H160([0xab; 20])));
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        refresh_epoch(&node, &mut duties, &keys, 3, &settings, &context)
            .await
            .expect("refreshes");
        assert!(!duties.holds_proposers(4), "not prefetched before fulu");
        let [indices, attesters, v1, v2, preparations, sync] = requests(&node);

        let clock = clock_at(128, &context);
        let early = ahead_of_block(
            &node,
            &mut duties,
            &keys,
            &clock,
            128,
            true,
            &settings,
            &context,
        )
        .await;

        assert!(early.is_none(), "the refresh is left for after the block");
        assert_eq!(
            requests(&node),
            [indices, attesters, v1 + 1, v2, preparations, sync],
            "one v1 proposer request and nothing else"
        );
        assert_eq!(
            duties
                .proposer_at_slot(128, 4)
                .map(|duty| duty.validator_index),
            Some(11)
        );
    }

    /// The first slot served holds no schedule at all, so the whole refresh
    /// runs before its block: nothing else can say whether this client
    /// proposes there.
    #[tokio::test]
    async fn with_nothing_held_the_whole_refresh_runs_ahead_of_the_block() {
        let node = Arc::new(node());
        let context = context();
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];

        let clock = clock_at(96, &context);
        let early = ahead_of_block(
            &node,
            &mut duties,
            &keys,
            &clock,
            96,
            true,
            &settings(None),
            &context,
        )
        .await;

        assert!(matches!(early, Some(Ok(_))), "got {early:?}");
        assert_eq!(node.validator_indices_call_count(), 1);
        assert!(duties.holds_attesters(3) && duties.holds_proposers(3));
    }

    /// With nothing held the refresh ahead of the block runs to the end, past
    /// its slot: cut off there, it would start again from its first request
    /// every slot, and a first node that hangs each request to its timeout
    /// would keep it from ever reaching a healthy one.
    #[tokio::test(start_paused = true)]
    async fn with_nothing_held_the_refresh_is_not_cut_off_at_the_slots_end() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let node = Arc::new(node().with_preparation_gate(gate.clone()));
        let context = context();
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        let clock = clock_at(96, &context);
        let settings = settings(Some(H160([0xab; 20])));
        let slot = std::time::Duration::from_millis(context.config().slot_duration_ms);

        let started = tokio::time::Instant::now();
        let release = async {
            tokio::time::sleep(slot * 2).await;
            gate.add_permits(1);
        };
        let refresh = ahead_of_block(
            &node,
            &mut duties,
            &keys,
            &clock,
            96,
            true,
            &settings,
            &context,
        );
        let (early, ()) = tokio::join!(refresh, release);

        assert!(matches!(early, Some(Ok(_))), "got {early:?}");
        assert!(started.elapsed() >= slot * 2);
        assert!(duties.holds_attesters(3));
    }

    /// A refresh that finds the node syncing or optimistic stops the
    /// proposals until one gets through: the schedule held, prefetched from
    /// fulu, would otherwise have them built on a head the node has not
    /// validated. `refresh_epoch` no longer asks the node's sync status itself
    /// (the per-slot probe does, see `beacon_node::health`), so what reaches
    /// `settle_refresh` here is a duties fetch every node refused with a 503,
    /// which the HTTP client reads as `BeaconNodeSyncing`.
    #[tokio::test]
    async fn a_refresh_that_finds_the_node_syncing_stops_the_proposals() {
        let outcome = Err(Error::BeaconNodeSyncing);

        let mut last_epoch = Some(2);
        let mut resolved = Arc::default();
        let mut node_syncing = false;
        let owed = settle_refresh(
            3,
            outcome,
            &mut last_epoch,
            &mut resolved,
            &mut node_syncing,
        )
        .expect("a syncing node does not stop the client");
        assert!(owed.is_none());
        assert_eq!(last_epoch, Some(2));
        assert!(node_syncing, "no block until a refresh gets through");
    }

    /// With every key deleted the indices go too, so nothing between
    /// refreshes keeps asking for duties of validators no longer held.
    #[tokio::test]
    async fn with_every_key_deleted_the_indices_are_forgotten() {
        let node = Arc::new(node());
        let mut duties = DutiesService::new(node.clone(), vec![11, 22]);
        let (settings, context) = (settings(None), context());
        let refreshed = refresh_epoch(&node, &mut duties, &[], 3, &settings, &context);
        refreshed.await.expect("refreshes");
        assert!(duties.indices().is_empty());
        assert_eq!(node.validator_indices_call_count(), 0);
    }

    /// A refresh a node holds past the end of its slot is abandoned, so the
    /// loop goes on to the next slot's duties on time, and retried there: the
    /// epoch is not marked refreshed.
    #[tokio::test(start_paused = true)]
    async fn a_refresh_held_past_the_end_of_its_slot_is_abandoned() {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let node = Arc::new(node().with_preparation_gate(gate));
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        let budget = std::time::Duration::from_secs(12);

        let started = tokio::time::Instant::now();
        let outcome = bounded_refresh(
            &node,
            &mut duties,
            &keys,
            96,
            3,
            &settings(Some(H160([0xab; 20]))),
            &context(),
            budget,
        )
        .await;
        assert_eq!(started.elapsed(), budget);
        assert!(
            matches!(
                outcome,
                Err(Error::DutyRefreshDeadline { epoch: 3, slot: 96 })
            ),
            "got {outcome:?}"
        );

        let mut last_epoch = Some(2);
        let mut resolved = Arc::default();
        let mut node_syncing = false;
        let owed = settle_refresh(
            3,
            outcome,
            &mut last_epoch,
            &mut resolved,
            &mut node_syncing,
        )
        .expect("a deadline does not stop the client");
        assert!(owed.is_none(), "an abandoned refresh owes nothing");
        assert_eq!(last_epoch, Some(2), "the refresh runs again next slot");
        assert!(!node_syncing, "a deadline says nothing of the node's sync");
    }

    /// A refresh that got through marks its epoch done and hands over the
    /// validators whose preparations are re-sent every slot.
    #[tokio::test]
    async fn a_settled_refresh_marks_its_epoch_and_keeps_what_it_resolved() {
        let node = Arc::new(node());
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        let outcome =
            refresh_epoch(&node, &mut duties, &keys, 3, &settings(None), &context()).await;

        let mut last_epoch = Some(2);
        let mut resolved = Arc::default();
        let mut node_syncing = true;
        let owed = settle_refresh(
            3,
            outcome,
            &mut last_epoch,
            &mut resolved,
            &mut node_syncing,
        )
        .expect("settles")
        .expect("owes its sends");
        assert!(!node_syncing, "a refresh that got through clears it");
        assert_eq!(last_epoch, Some(3));
        assert_eq!(resolved.len(), 2);
        assert!(owed.moved, "the first schedule is a move");
        assert_eq!(owed.registrable.len(), 2);
    }

    /// `outcome` settled as the duty loop settles a refresh deferred past the
    /// slot's block.
    async fn settled(outcome: Result<Refreshed>) -> Result<Option<Refreshed>> {
        let (mut last_epoch, mut resolved, mut node_syncing) = (Some(2), Arc::default(), false);
        settle_refresh(
            3,
            outcome,
            &mut last_epoch,
            &mut resolved,
            &mut node_syncing,
        )
    }

    /// A deferred refresh that stops the client, as one that finds a key
    /// slashed does under `--shut-down-when-slashed`, stops the slot's duties
    /// beside it there and then: waiting for them would leave every other key
    /// attesting and aggregating for the rest of the slot after the stop was
    /// decided. The duties here never end, so only that stop returns.
    #[tokio::test]
    async fn a_refresh_that_stops_the_client_stops_the_slots_duties_with_it() {
        let refresh = settled(Err(Error::ValidatorSlashed {
            validators: vec![22],
        }));
        let stopped = beside_slot_duties(refresh, std::future::pending());
        let stopped = tokio::time::timeout(std::time::Duration::from_secs(5), stopped)
            .await
            .expect("the slot's duties are not waited for");
        assert!(
            matches!(&stopped, Err(Error::ValidatorSlashed { validators }) if *validators == [22]),
            "got {stopped:?}"
        );
    }

    /// Any other deferred refresh leaves the slot's duties beside it to run
    /// to their end: one that got through, one that failed and is retried
    /// next slot, and one a shutdown cut off, which settles nothing.
    #[tokio::test]
    async fn a_refresh_that_does_not_stop_the_client_waits_for_the_slots_duties() {
        /// Whether `refresh` returned only once the slot's duties ended, and
        /// what it settled to.
        async fn beside(
            refresh: impl Future<Output = Result<Option<Refreshed>>>,
        ) -> (Result<Option<Refreshed>>, bool) {
            let served = std::sync::atomic::AtomicBool::new(false);
            let slot_work = async {
                // Not done at its first poll, unlike every refresh here.
                tokio::task::yield_now().await;
                served.store(true, std::sync::atomic::Ordering::Relaxed);
            };
            let outcome = beside_slot_duties(refresh, slot_work).await;
            (outcome, served.load(std::sync::atomic::Ordering::Relaxed))
        }

        let node = Arc::new(node());
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        let outcome =
            refresh_epoch(&node, &mut duties, &keys, 3, &settings(None), &context()).await;
        let (got_through, served) = beside(settled(outcome)).await;
        assert!(matches!(got_through, Ok(Some(_))), "got {got_through:?}");
        assert!(served, "the duties ran to their end");

        let retried = [
            Error::BeaconNodeSyncing,
            Error::DutyRefreshDeadline { epoch: 3, slot: 96 },
        ];
        for err in retried {
            let (failed, served) = beside(settled(Err(err))).await;
            assert!(matches!(failed, Ok(None)), "got {failed:?}");
            assert!(served, "the duties ran to their end");
        }

        let (cut_off, served) = beside(async { Ok(None) }).await;
        assert!(matches!(cut_off, Ok(None)), "got {cut_off:?}");
        assert!(served, "the duties ran to their end");
    }

    /// A refresh abandoned after it moved the attester schedule still owes
    /// the subscriptions. Its retry fetches the same roots, so only the move
    /// kept on the service can tell it so.
    #[tokio::test]
    async fn a_move_an_abandoned_refresh_made_is_reported_by_its_retry() {
        let node = Arc::new(node());
        let context = context();
        let mut duties = DutiesService::new(node.clone(), vec![11, 22]);
        // What the abandoned refresh got through before its deadline.
        duties
            .refresh_around(3, &context.config())
            .await
            .expect("refreshes");

        let keys = [pubkey(1), pubkey(2)];
        let settings = settings(None);
        let retry = refresh_epoch(&node, &mut duties, &keys, 3, &settings, &context);
        assert!(retry.await.expect("retries").moved, "the retry owes them");
        let again = refresh_epoch(&node, &mut duties, &keys, 3, &settings, &context);
        assert!(!again.await.expect("refreshes").moved, "and only once");
    }

    // ---- following dependent roots between refreshes (#827) ---------------

    /// Before fulu no cheap request names the next epoch's root, so nothing
    /// is checked between refreshes.
    #[tokio::test]
    async fn before_fulu_no_root_is_checked_between_refreshes() {
        let node = Arc::new(node());
        let mut duties = DutiesService::new(node.clone(), vec![11]);
        let budget = std::time::Duration::from_secs(1);

        let moved = follow_dependent_roots(&mut duties, 3, budget, &context().config()).await;

        assert!(!moved);
        assert_eq!(requests(&node), [0; 6]);
    }

    /// The lookahead's root moving between two slots is caught within the
    /// slot and reported, which is what makes the duty loop send the
    /// subscriptions again.
    #[tokio::test]
    async fn a_moved_lookahead_is_refetched_and_reported_for_resubscription() {
        let node = Arc::new(
            node()
                .with_proposers_v2(3, Root::repeat_byte(1), Vec::new())
                .with_proposers_v2(4, Root::repeat_byte(2), Vec::new()),
        );
        let context = fulu_context();
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        refresh_epoch(&node, &mut duties, &keys, 3, &settings(None), &context)
            .await
            .expect("refreshes");
        let budget = std::time::Duration::from_secs(1);
        assert!(!follow_dependent_roots(&mut duties, 3, budget, &context.config()).await);

        node.set_duties(4, Root::repeat_byte(9), Vec::new());
        node.set_proposers_v2(4, Root::repeat_byte(9), Vec::new());
        assert!(follow_dependent_roots(&mut duties, 3, budget, &context.config()).await);
        assert!(
            !follow_dependent_roots(&mut duties, 3, budget, &context.config()).await,
            "once replaced, the schedule matches again"
        );
    }

    /// The gloas fork epoch's payload committee has a dependent root of its
    /// own, so it is never checked against the v2 one (it would never match);
    /// the epoch after it is.
    #[tokio::test]
    async fn the_gloas_fork_epochs_committee_is_not_checked_against_v2() {
        let node = Arc::new(
            MockBeaconNode::new()
                .with_proposers_v2(5, Root::repeat_byte(5), Vec::new())
                .with_proposers_v2(6, Root::repeat_byte(6), Vec::new())
                .with_duties(5, Root::repeat_byte(5), Vec::new())
                .with_duties(6, Root::repeat_byte(6), Vec::new())
                .with_ptc_duties(6, Root::repeat_byte(6), Vec::new()),
        );
        let config = fulu_context()
            .config()
            .as_ref()
            .clone()
            .with_fork_epoch(ethlambda_types::beacon::fork::ForkName::Gloas, 5);
        let mut duties = DutiesService::new(node.clone(), vec![11]);
        let budget = std::time::Duration::from_secs(1);

        follow_dependent_roots(&mut duties, 5, budget, &config).await;

        assert_eq!(node.ptc_requested_epochs(), vec![6]);
    }

    /// A check that replaced the attester schedule still reports the move
    /// when the payload committee fetch after it fails: the next slot's check
    /// finds the roots matching, so nothing else would send the
    /// subscriptions.
    #[tokio::test]
    async fn a_move_is_reported_although_the_committee_fetch_after_it_failed() {
        // No payload committee duties: the mock refuses them.
        let node = Arc::new(
            MockBeaconNode::new()
                .with_proposers_v2(5, Root::repeat_byte(5), Vec::new())
                .with_duties(5, Root::repeat_byte(5), Vec::new()),
        );
        let config = fulu_context()
            .config()
            .as_ref()
            .clone()
            .with_fork_epoch(ethlambda_types::beacon::fork::ForkName::Gloas, 0);
        let mut duties = DutiesService::new(node.clone(), vec![11]);
        let budget = std::time::Duration::from_secs(1);

        assert!(follow_dependent_roots(&mut duties, 5, budget, &config).await);
        assert_eq!(node.ptc_requested_epochs(), vec![5], "and it failed");
        assert!(
            !follow_dependent_roots(&mut duties, 5, budget, &config).await,
            "reported once"
        );
    }

    /// On a PQ-at-genesis chain the check runs from the epoch after genesis
    /// and covers the payload committees of this epoch and the next. Once a
    /// slot's check has fetched a missing next-epoch committee, the
    /// lookahead fetch the duty loop runs after it asks nothing: one request
    /// per schedule per slot, not two.
    #[tokio::test]
    async fn at_pq_the_check_fetches_a_missing_committee_once_per_slot() {
        let node = Arc::new(
            node()
                .with_proposers_v2(3, Root::repeat_byte(1), Vec::new())
                .with_proposers_v2(4, Root::repeat_byte(2), Vec::new())
                .with_ptc_duties(3, Root::repeat_byte(1), Vec::new()),
        );
        let context = pq_genesis_context();
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        refresh_epoch(&node, &mut duties, &keys, 3, &settings(None), &context)
            .await
            .expect("refreshes");
        assert_eq!(node.ptc_requested_epochs(), vec![3], "this epoch's alone");
        let budget = std::time::Duration::from_secs(1);

        // The epoch's first slot: its lookahead fetch fails (none served).
        fetch_ptc_lookahead(&mut duties, 3, budget, &context).await;
        assert_eq!(node.ptc_requested_epochs(), vec![3, 4]);
        assert!(!duties.holds_ptc(4));

        // The next slot's check fetches it, and the lookahead fetch after it
        // in the same slot asks nothing.
        node.set_ptc_duties(4, Root::repeat_byte(2), vec![ptc_duty(11, 130)]);
        assert!(!follow_dependent_roots(&mut duties, 3, budget, &context.config()).await);
        fetch_ptc_lookahead(&mut duties, 3, budget, &context).await;
        assert_eq!(node.ptc_requested_epochs(), vec![3, 4, 4]);
        assert_eq!(duties.ptc_at_slot(130, 4).len(), 1);

        // Unmoved roots after that cost the v2 requests alone.
        let v2 = node.proposer_duties_v2_call_count();
        follow_dependent_roots(&mut duties, 3, budget, &context.config()).await;
        fetch_ptc_lookahead(&mut duties, 3, budget, &context).await;
        assert_eq!(node.ptc_requested_epochs(), vec![3, 4, 4]);
        assert_eq!(node.proposer_duties_v2_call_count(), v2 + 2);
    }

    // ---- gloas ----------------------------------------------------------

    fn gloas_context(epoch: u64) -> SigningContext {
        SigningContext::new(
            ethlambda_types::beacon::config::Config::mainnet()
                .with_fork_epoch(ethlambda_types::beacon::fork::ForkName::Gloas, epoch),
            Root::ZERO,
        )
    }

    fn ptc_duty(index: u64, slot: u64) -> crate::beacon_node::dto::PtcDutyDto {
        crate::beacon_node::dto::PtcDutyDto {
            pubkey: crate::beacon_node::dto::encode_hex(&[0u8; 48]),
            validator_index: index,
            slot,
        }
    }

    /// The committee schedule is fetched for gloas epochs only, so a chain that
    /// has not forked is never asked. The fork epoch's is not fetched as a
    /// lookahead from the last pre-gloas epoch, since a node cannot know it
    /// before the fork, but at the fork epoch itself. The refresh asks for its
    /// own epoch only: the lookahead waits for the slot's duties.
    #[tokio::test]
    async fn the_committee_schedule_is_fetched_for_gloas_epochs_only() {
        let node = Arc::new(
            node()
                .with_duties(5, Root::repeat_byte(2), Vec::new())
                .with_proposers(4, Root::repeat_byte(2), Vec::new())
                .with_ptc_duties(4, Root::repeat_byte(1), vec![ptc_duty(11, 130)])
                .with_ptc_duties(5, Root::repeat_byte(1), Vec::new()),
        );
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        let gloas_at_4 = gloas_context(4);

        // Epoch 3 is the last before gloas at epoch 4: nothing is asked.
        refresh_epoch(&node, &mut duties, &keys, 3, &settings(None), &gloas_at_4)
            .await
            .expect("refreshes");
        assert_eq!(
            node.ptc_requested_epochs(),
            Vec::<u64>::new(),
            "the fork epoch's committee is not known before the fork"
        );
        assert!(duties.ptc_at_slot(130, 4).is_empty());

        // At the fork epoch, it alone is asked.
        refresh_epoch(&node, &mut duties, &keys, 4, &settings(None), &gloas_at_4)
            .await
            .expect("refreshes");
        assert_eq!(node.ptc_requested_epochs(), vec![4]);
        assert_eq!(duties.ptc_at_slot(130, 4).len(), 1);

        // A chain with no gloas scheduled is never asked at all.
        let node = Arc::new(node_without_ptc());
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        refresh_epoch(&node, &mut duties, &keys, 3, &settings(None), &context())
            .await
            .expect("refreshes");
        assert_eq!(node.ptc_call_count(), 0);
    }

    fn node_without_ptc() -> MockBeaconNode {
        node()
    }

    /// The fork epoch's committee is fetched once, at its first slot, so a
    /// fetch that failed there is retried after each slot until a schedule is
    /// held, and then no more. A pre-gloas epoch is never asked.
    #[tokio::test]
    async fn a_missing_committee_schedule_is_fetched_again() {
        // No duties stored for epoch 4 yet, so the mock refuses the request.
        let node = Arc::new(node());
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        duties.set_indices(vec![11]);
        let gloas_at_4 = gloas_context(4);
        let budget = std::time::Duration::from_secs(1);

        retry_missing_ptc(&mut duties, 4, budget, &gloas_at_4).await;
        assert_eq!(node.ptc_requested_epochs(), vec![4]);
        assert!(!duties.holds_ptc(4), "a failed retry holds nothing");

        // The node answers now: the next slot's retry gets the schedule.
        node.set_ptc_duties(4, Root::repeat_byte(1), vec![ptc_duty(11, 130)]);
        retry_missing_ptc(&mut duties, 4, budget, &gloas_at_4).await;
        assert_eq!(node.ptc_requested_epochs(), vec![4, 4]);
        assert_eq!(duties.ptc_at_slot(130, 4).len(), 1);

        // Held: no further request.
        retry_missing_ptc(&mut duties, 4, budget, &gloas_at_4).await;
        assert_eq!(node.ptc_requested_epochs(), vec![4, 4]);

        // Before gloas there is no committee to ask about.
        retry_missing_ptc(&mut duties, 3, budget, &gloas_at_4).await;
        assert_eq!(node.ptc_requested_epochs(), vec![4, 4]);
    }

    /// The next epoch's committee is asked after the slot's duties until one
    /// is held, and then no more. Never the gloas fork epoch's, which no node
    /// knows before the fork, nor a pre-gloas epoch's.
    #[tokio::test]
    async fn the_next_epochs_committee_is_fetched_after_the_slots_duties() {
        // No duties stored for epoch 5 yet, so the mock refuses the request.
        let node = Arc::new(node());
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        duties.set_indices(vec![11]);
        let gloas_at_4 = gloas_context(4);
        let budget = std::time::Duration::from_secs(1);

        fetch_ptc_lookahead(&mut duties, 4, budget, &gloas_at_4).await;
        assert_eq!(node.ptc_requested_epochs(), vec![5]);
        assert!(!duties.holds_ptc(5), "a failed fetch holds nothing");

        // The node answers now: the next slot's fetch gets the schedule.
        node.set_ptc_duties(5, Root::repeat_byte(1), vec![ptc_duty(11, 170)]);
        fetch_ptc_lookahead(&mut duties, 4, budget, &gloas_at_4).await;
        assert_eq!(node.ptc_requested_epochs(), vec![5, 5]);
        assert_eq!(duties.ptc_at_slot(170, 5).len(), 1);

        // Held: no further request.
        fetch_ptc_lookahead(&mut duties, 4, budget, &gloas_at_4).await;
        assert_eq!(node.ptc_requested_epochs(), vec![5, 5]);

        // From the last pre-gloas epoch the next is the fork epoch, whose
        // committee is fetched by its own refresh; before that, nothing.
        fetch_ptc_lookahead(&mut duties, 3, budget, &gloas_at_4).await;
        fetch_ptc_lookahead(&mut duties, 2, budget, &gloas_at_4).await;
        assert_eq!(node.ptc_requested_epochs(), vec![5, 5]);
    }

    /// A schedule that came back empty is still a schedule: nothing to retry.
    #[tokio::test]
    async fn an_empty_committee_schedule_is_not_fetched_again() {
        let node = Arc::new(node().with_ptc_duties(4, Root::repeat_byte(1), Vec::new()));
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        duties.set_indices(vec![11]);
        let gloas_at_4 = gloas_context(4);
        let budget = std::time::Duration::from_secs(1);

        retry_missing_ptc(&mut duties, 4, budget, &gloas_at_4).await;
        retry_missing_ptc(&mut duties, 4, budget, &gloas_at_4).await;
        assert_eq!(node.ptc_requested_epochs(), vec![4]);
    }

    /// A failed committee fetch must not cost the epoch's attester schedule.
    #[tokio::test]
    async fn a_failed_committee_fetch_does_not_fail_the_refresh() {
        let node = Arc::new(node().failing_call("ptc_duties", "node is unhappy"));
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        refresh_epoch(
            &node,
            &mut duties,
            &keys,
            3,
            &settings(None),
            &gloas_context(0),
        )
        .await
        .expect("the refresh survives it");
        assert_eq!(duties.indices(), &[11, 22]);
    }

    /// The restructured loop: a client on a slot's committee with no attester
    /// duty at all must still vote. This is the case the old early `continue`
    /// on "no attester duties" would have skipped.
    #[tokio::test]
    async fn a_committee_member_with_no_attester_duty_still_votes() {
        use crate::beacon_node::mock::MockBeaconNode;
        use ethlambda_types::beacon::containers::gloas::PayloadAttestationData;

        let mut config = ethlambda_types::beacon::config::Config::mainnet()
            .with_fork_epoch(ethlambda_types::beacon::fork::ForkName::Gloas, 0);
        config.slot_duration_ms = 1_000;
        let context = Arc::new(SigningContext::new(config.clone(), Root::ZERO));
        let now_secs = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        let clock = SlotClock::from_config(now_secs - 100, &config);
        let slot = clock.now().expect("after genesis") + 1;

        let mut store = ValidatorStore::new();
        let secret: [u8; 32] =
            hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
                .expect("hex")
                .try_into()
                .expect("32 bytes");
        let key = store.insert_secret("test", &secret).expect("inserts");
        let store = RwLock::new(store);

        let node = Arc::new(MockBeaconNode::new().with_payload_attestation_data(
            PayloadAttestationData {
                beacon_block_root: Root::repeat_byte(5),
                slot,
                payload_present: true,
                blob_data_available: true,
            },
        ));
        let committee = [crate::beacon_node::dto::PtcDutyDto {
            pubkey: crate::beacon_node::dto::encode_hex(&key.0),
            validator_index: 3,
            slot,
        }];

        serve_slot_duties(
            &AttestationService::new(
                node.clone(),
                context.clone(),
                slashing_protection::SlashingProtection::in_memory(),
            ),
            &AggregationService::new(node.clone(), context.clone()),
            &PayloadAttestationService::new(node.clone(), context.clone()),
            &SyncCommitteeService::new(node.clone(), context.clone()),
            &DutyTriggers::off(),
            &clock,
            slot,
            &[],
            &Default::default(),
            &committee,
            &[],
            &store,
        )
        .await;

        assert_eq!(node.attestation_data_call_count(), 0, "no attester duty");
        assert_eq!(node.submitted_payload_attestations().len(), 1);
    }

    /// With live triggers, each of a gloas slot's duties signs once, and the
    /// payload vote, started by its payload event, does not wait behind the
    /// slot's attestation: here that one's early request hangs until its
    /// deadline, and the vote is out before it.
    #[tokio::test]
    async fn with_live_triggers_each_duty_signs_once_and_the_vote_does_not_wait() {
        use crate::beacon_node::events::{
            EventSource, HeadEvent, NodeEvent, PayloadAvailableEvent, Topic,
        };
        use crate::beacon_node::mock::{MockBeaconNode, StreamEnd, StreamStep};
        use crate::head_monitor::HeadMonitor;
        use ethlambda_types::beacon::containers::gloas::PayloadAttestationData;
        use std::time::Duration;

        let mut config = ethlambda_types::beacon::config::Config::mainnet()
            .with_fork_epoch(ethlambda_types::beacon::fork::ForkName::Gloas, 0);
        config.slot_duration_ms = 1_000;
        let context = Arc::new(SigningContext::new(config.clone(), Root::ZERO));
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch");
        let genesis = now.as_secs() - 100;
        let clock = SlotClock::from_config(genesis, &config);
        let slot = clock.now().expect("after genesis") + 1;
        // When the slot starts, from now: its events are scripted from there.
        let slot_start = Duration::from_secs(genesis + slot) - now;
        let at = |millis: u64| StreamStep::Wait(slot_start + Duration::from_millis(millis));

        let (store, pubkeys) = crate::test_support::store_with_keys(1);
        let store = RwLock::new(store);
        let pubkey = crate::beacon_node::dto::encode_hex(&pubkeys[0].0);
        let block = Root::repeat_byte(5);

        let head = NodeEvent::Head(HeadEvent {
            slot,
            block,
            execution_optimistic: false,
        });
        let payload = NodeEvent::PayloadAvailable(PayloadAvailableEvent {
            slot,
            block_root: block,
        });
        let node = Arc::new(
            MockBeaconNode::new()
                .with_attestation_data(slot)
                .with_attestation_block_root(block)
                // The early attestation request hangs past its deadline.
                .with_first_call_delay("attestation_data", Duration::from_secs(10))
                .with_head_root(block)
                .with_payload_attestation_data(PayloadAttestationData {
                    beacon_block_root: block,
                    slot,
                    payload_present: true,
                    blob_data_available: true,
                })
                .with_topic_stream(
                    Topic::Head,
                    vec![at(30), StreamStep::Event(head)],
                    StreamEnd::Hang,
                )
                .with_topic_stream(
                    Topic::ExecutionPayloadAvailable,
                    vec![at(60), StreamStep::Event(payload)],
                    StreamEnd::Hang,
                ),
        );
        let sources = vec![("mock".to_string(), node.clone() as Arc<dyn EventSource>)];
        let (_monitor, triggers) = HeadMonitor::spawn(sources, || true);

        let attester = [crate::beacon_node::dto::AttesterDutyDto {
            pubkey: pubkey.clone(),
            validator_index: 3,
            committee_index: 0,
            committee_length: 128,
            committees_at_slot: 1,
            validator_committee_index: 0,
            slot,
            is_aggregator: None,
            aggregator_position: None,
        }];
        let committee = [crate::beacon_node::dto::PtcDutyDto {
            pubkey: pubkey.clone(),
            validator_index: 3,
            slot,
        }];
        let sync = [crate::beacon_node::dto::SyncDutyDto {
            pubkey,
            validator_index: 3,
            validator_sync_committee_indices: vec![0],
        }];

        let attestation = AttestationService::new(
            node.clone(),
            context.clone(),
            slashing_protection::SlashingProtection::in_memory(),
        );
        let aggregation = AggregationService::new(node.clone(), context.clone());
        let payload_attestation = PayloadAttestationService::new(node.clone(), context.clone());
        let sync_committee = SyncCommitteeService::new(node.clone(), context.clone());
        let conflicting = std::collections::BTreeSet::new();
        let serve = serve_slot_duties(
            &attestation,
            &aggregation,
            &payload_attestation,
            &sync_committee,
            &triggers,
            &clock,
            slot,
            &attester,
            &conflicting,
            &committee,
            &sync,
            &store,
        );
        // How many attestations were out when the vote went out.
        let watch = async {
            while node.submitted_payload_attestations().is_empty() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            node.submitted().len()
        };
        let ((), attested_before_the_vote) = tokio::join!(serve, watch);

        assert_eq!(
            attested_before_the_vote, 0,
            "the vote waited for the attestation"
        );
        assert_eq!(node.submitted().len(), 1, "one attestation");
        assert_eq!(
            node.attestation_data_call_count(),
            2,
            "early, then deadline"
        );
        assert_eq!(node.submitted_sync_messages().len(), 1, "one sync message");
        assert_eq!(node.submitted_payload_attestations().len(), 1, "one vote");
    }

    fn altair_context() -> SigningContext {
        SigningContext::new(
            ethlambda_types::beacon::config::Config::mainnet()
                .with_fork_epoch(ethlambda_types::beacon::fork::ForkName::Altair, 0),
            Root::ZERO,
        )
    }

    fn sync_duty(index: u64, seats: Vec<u64>) -> crate::beacon_node::dto::SyncDutyDto {
        crate::beacon_node::dto::SyncDutyDto {
            pubkey: crate::beacon_node::dto::encode_hex(&[0u8; 48]),
            validator_index: index,
            validator_sync_committee_indices: seats,
        }
    }

    /// Both periods' duties are fetched, and the current period's subnets are
    /// subscribed every refresh, to the period's end.
    #[tokio::test]
    async fn sync_duties_for_both_periods_are_fetched_and_subscribed() {
        use ethlambda_types::beacon::preset::epochs_per_sync_committee_period as period;

        let node = Arc::new(
            node()
                .with_sync_duties(0, vec![sync_duty(11, vec![3, 130])])
                .with_sync_duties(period(), vec![sync_duty(11, vec![200])]),
        );
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        for _ in 0..2 {
            refresh_epoch(
                &node,
                &mut duties,
                &keys,
                3,
                &settings(None),
                &altair_context(),
            )
            .await
            .expect("refreshes");
        }

        let requested: Vec<u64> = node
            .sync_duty_requests()
            .iter()
            .map(|(epoch, _)| *epoch)
            .collect();
        assert_eq!(requested, vec![0, period(), 0, period()]);
        assert_eq!(duties.sync_for_period(1).len(), 1);

        let sent = node.sync_subscriptions();
        assert_eq!(sent.len(), 2, "re-sent every epoch, current period only");
        assert_eq!(sent[0].sync_committee_indices, vec![3, 130]);
        assert_eq!(sent[0].until_epoch, period());
    }

    /// Not asked before altair.
    #[tokio::test]
    async fn no_sync_duties_are_fetched_before_altair() {
        let node = Arc::new(node());
        refresh(node.clone(), None).await;
        assert!(node.sync_duty_requests().is_empty());
    }

    /// A failed sync fetch must not cost the epoch's attester schedule.
    #[tokio::test]
    async fn a_failed_sync_fetch_does_not_fail_the_refresh() {
        let node = Arc::new(node().failing_call("sync_duties", "node is unhappy"));
        let mut duties = DutiesService::new(node.clone(), Vec::new());
        let keys = [pubkey(1), pubkey(2)];
        refresh_epoch(
            &node,
            &mut duties,
            &keys,
            3,
            &settings(None),
            &altair_context(),
        )
        .await
        .expect("the refresh survives it");
        assert_eq!(duties.indices(), &[11, 22]);
    }

    /// A sync committee member with no other duty in the slot still signs.
    #[tokio::test]
    async fn a_sync_committee_member_with_no_other_duty_still_signs() {
        use crate::beacon_node::mock::MockBeaconNode;

        let mut config = ethlambda_types::beacon::config::Config::mainnet()
            .with_fork_epoch(ethlambda_types::beacon::fork::ForkName::Altair, 0);
        config.slot_duration_ms = 1_000;
        let context = Arc::new(SigningContext::new(config.clone(), Root::ZERO));
        let now_secs = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        let clock = SlotClock::from_config(now_secs - 100, &config);
        let slot = clock.now().expect("after genesis") + 1;

        let mut store = ValidatorStore::new();
        let secret: [u8; 32] =
            hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
                .expect("hex")
                .try_into()
                .expect("32 bytes");
        let key = store.insert_secret("test", &secret).expect("inserts");
        let store = RwLock::new(store);

        let node = Arc::new(MockBeaconNode::new().with_head_root(Root::repeat_byte(5)));
        let duties = [crate::beacon_node::dto::SyncDutyDto {
            pubkey: crate::beacon_node::dto::encode_hex(&key.0),
            validator_index: 3,
            validator_sync_committee_indices: vec![0],
        }];

        serve_slot_duties(
            &AttestationService::new(
                node.clone(),
                context.clone(),
                slashing_protection::SlashingProtection::in_memory(),
            ),
            &AggregationService::new(node.clone(), context.clone()),
            &PayloadAttestationService::new(node.clone(), context.clone()),
            &SyncCommitteeService::new(node.clone(), context.clone()),
            &DutyTriggers::off(),
            &clock,
            slot,
            &[],
            &Default::default(),
            &[],
            &duties,
            &store,
        )
        .await;

        assert_eq!(node.attestation_data_call_count(), 0, "no attester duty");
        let sent = node.submitted_sync_messages();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].slot, slot);
        assert_eq!(sent[0].beacon_block_root, Root::repeat_byte(5));
    }

    /// Before gloas there is no committee: even a stale schedule entry is not
    /// acted on.
    #[tokio::test]
    async fn no_committee_vote_is_cast_before_gloas() {
        use crate::beacon_node::mock::MockBeaconNode;

        let config = ethlambda_types::beacon::config::Config::mainnet();
        let context = Arc::new(SigningContext::new(config.clone(), Root::ZERO));
        let clock = SlotClock::from_config(0, &config);
        let node = Arc::new(MockBeaconNode::new());
        let store = empty_store();

        serve_slot_duties(
            &AttestationService::new(
                node.clone(),
                context.clone(),
                slashing_protection::SlashingProtection::in_memory(),
            ),
            &AggregationService::new(node.clone(), context.clone()),
            &PayloadAttestationService::new(node.clone(), context.clone()),
            &SyncCommitteeService::new(node.clone(), context.clone()),
            &DutyTriggers::off(),
            &clock,
            5,
            &[],
            &Default::default(),
            &[ptc_duty(3, 5)],
            &[],
            &store,
        )
        .await;
        assert_eq!(node.payload_attestation_data_call_count(), 0);
    }

    // Stopping.

    /// Stands in for the keymanager server with a request in flight: told to
    /// stop, it takes `work` to finish, and the flag says when it has.
    fn keymanager_finishing_in(
        shutdown: &CancellationToken,
        work: std::time::Duration,
    ) -> (JoinHandle<()>, Arc<std::sync::atomic::AtomicBool>) {
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handle = tokio::spawn({
            let shutdown = shutdown.clone();
            let finished = finished.clone();
            async move {
                shutdown.cancelled().await;
                tokio::time::sleep(work).await;
                finished.store(true, std::sync::atomic::Ordering::Release);
            }
        });
        (handle, finished)
    }

    /// A record poisoned by one of its accesses stops duties that would
    /// otherwise never end, and the client is not reported stopped until the
    /// keymanager has finished what it had in flight.
    #[tokio::test(start_paused = true)]
    async fn an_unusable_record_stops_the_client_once_the_keymanager_has_finished() {
        let protection = slashing_protection::SlashingProtection::in_memory();
        let shutdown = CancellationToken::new();
        let (keymanager, finished) =
            keymanager_finishing_in(&shutdown, std::time::Duration::from_secs(5));

        slashing_protection::blocking(&protection, |_| -> Result<()> {
            panic!("a bug in the record")
        })
        .await
        .expect_err("the access panicked");

        let stopped = run_until_stopped(
            std::future::pending(),
            &protection,
            std::future::pending(),
            shutdown.clone(),
            Some(keymanager),
            &TaskTracker::new(),
        )
        .await;
        assert!(
            matches!(stopped, Err(Error::SlashingProtectionUnusable { .. })),
            "got {stopped:?}"
        );
        assert!(shutdown.is_cancelled(), "the keymanager was told to stop");
        assert!(
            finished.load(std::sync::atomic::Ordering::Acquire),
            "its request in flight finishes before the client stops"
        );
    }

    /// The duties an unusable record stops are dropped where they stand, and
    /// are gone by the time the keymanager is told to stop, rather than held
    /// suspended through its drain.
    #[tokio::test(start_paused = true)]
    async fn an_unusable_record_drops_the_duties_before_the_keymanager_drains() {
        use std::sync::atomic::{AtomicBool, Ordering};

        /// Sets its flag when the future holding it is dropped.
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let protection = slashing_protection::SlashingProtection::in_memory();
        slashing_protection::blocking(&protection, |_| -> Result<()> {
            panic!("a bug in the record")
        })
        .await
        .expect_err("the access panicked");

        let dropped = Arc::new(AtomicBool::new(false));
        let duties = {
            let guard = DropFlag(dropped.clone());
            async move {
                let _guard = guard;
                std::future::pending::<Result<()>>().await
            }
        };
        let shutdown = CancellationToken::new();
        let gone_when_told = Arc::new(AtomicBool::new(false));
        let keymanager = tokio::spawn({
            let (shutdown, dropped, gone_when_told) =
                (shutdown.clone(), dropped.clone(), gone_when_told.clone());
            async move {
                shutdown.cancelled().await;
                let gone = dropped.load(Ordering::Acquire);
                gone_when_told.store(gone, Ordering::Release);
            }
        });

        let stopped = run_until_stopped(
            duties,
            &protection,
            std::future::pending(),
            shutdown,
            Some(keymanager),
            &TaskTracker::new(),
        )
        .await;
        assert!(
            matches!(stopped, Err(Error::SlashingProtectionUnusable { .. })),
            "got {stopped:?}"
        );
        assert!(
            gone_when_told.load(Ordering::Acquire),
            "the duties were dropped before the keymanager was told to stop"
        );
    }

    /// Duties that end on their own leave the same way: with the error that
    /// ended them, after the keymanager has finished.
    #[tokio::test(start_paused = true)]
    async fn duties_that_stop_on_their_own_also_wait_for_the_keymanager() {
        let protection = slashing_protection::SlashingProtection::in_memory();
        let shutdown = CancellationToken::new();
        let (keymanager, finished) =
            keymanager_finishing_in(&shutdown, std::time::Duration::from_secs(5));

        let stopped = run_until_stopped(
            async { Err(Error::BeaconNodeSyncing) },
            &protection,
            std::future::pending(),
            shutdown,
            Some(keymanager),
            &TaskTracker::new(),
        )
        .await;
        assert!(
            matches!(stopped, Err(Error::BeaconNodeSyncing)),
            "got {stopped:?}"
        );
        assert!(finished.load(std::sync::atomic::Ordering::Acquire));
    }

    /// A request that never ends does not keep a stopped client from being
    /// restarted: the wait for the keymanager is bounded.
    #[tokio::test(start_paused = true)]
    async fn a_keymanager_that_never_finishes_does_not_hold_the_client_up() {
        let protection = slashing_protection::SlashingProtection::in_memory();
        let keymanager = tokio::spawn(std::future::pending::<()>());

        let before = tokio::time::Instant::now();
        let stopped = run_until_stopped(
            async { Err(Error::BeaconNodeSyncing) },
            &protection,
            std::future::pending(),
            CancellationToken::new(),
            Some(keymanager),
            &TaskTracker::new(),
        )
        .await;
        assert!(
            matches!(stopped, Err(Error::BeaconNodeSyncing)),
            "got {stopped:?}"
        );
        assert_eq!(before.elapsed(), KEYMANAGER_DRAIN);
    }

    /// Stands in for the duty loop with a slot in flight: told to stop, it
    /// takes `work` to finish the slot and then returns between slots, and
    /// the flag says when it has.
    fn duties_finishing_in(
        shutdown: &CancellationToken,
        work: std::time::Duration,
    ) -> (
        impl Future<Output = Result<()>>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let duties = {
            let shutdown = shutdown.clone();
            let finished = finished.clone();
            async move {
                shutdown.cancelled().await;
                tokio::time::sleep(work).await;
                finished.store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            }
        };
        (duties, finished)
    }

    /// A shutdown signal is a clean stop: the duty loop and the keymanager
    /// are told to stop, and the client returns `Ok` only once the slot in
    /// flight, a blinded block's publish and the keymanager's request have
    /// all finished.
    #[tokio::test(start_paused = true)]
    async fn a_signal_stops_the_client_once_the_work_in_flight_has_finished() {
        let secs = std::time::Duration::from_secs;
        let protection = slashing_protection::SlashingProtection::in_memory();
        let shutdown = CancellationToken::new();
        let (keymanager, keymanager_finished) = keymanager_finishing_in(&shutdown, secs(2));
        let (duties, slot_finished) = duties_finishing_in(&shutdown, secs(3));
        let tasks = TaskTracker::new();
        let published = Arc::new(std::sync::atomic::AtomicBool::new(false));
        tasks.spawn({
            let published = published.clone();
            async move {
                tokio::time::sleep(secs(6)).await;
                published.store(true, std::sync::atomic::Ordering::Release);
            }
        });
        let signal = async {
            tokio::time::sleep(secs(1)).await;
            "SIGTERM"
        };

        let before = tokio::time::Instant::now();
        let stopped = run_until_stopped(
            duties,
            &protection,
            signal,
            shutdown.clone(),
            Some(keymanager),
            &tasks,
        )
        .await;
        assert!(stopped.is_ok(), "a signal is a clean stop, got {stopped:?}");
        assert!(shutdown.is_cancelled(), "the duty loop was told to stop");
        let acquire = std::sync::atomic::Ordering::Acquire;
        assert!(slot_finished.load(acquire), "the slot in flight finished");
        assert!(published.load(acquire), "the blinded publish finished");
        assert!(keymanager_finished.load(acquire), "the request finished");
        // The publish ends last, 6 s in, which is 5 s after the signal and
        // within the drain.
        assert_eq!(before.elapsed(), secs(6));
    }

    /// Work in flight that never finishes does not keep a signalled client
    /// from stopping: the slot and the publish share `DUTY_DRAIN` from the
    /// signal, and the stop is still clean.
    #[tokio::test(start_paused = true)]
    async fn a_signal_stops_the_client_at_the_drain_deadline_whatever_is_left() {
        let protection = slashing_protection::SlashingProtection::in_memory();
        let tasks = TaskTracker::new();
        tasks.spawn(std::future::pending::<()>());

        let before = tokio::time::Instant::now();
        let stopped = run_until_stopped(
            std::future::pending(),
            &protection,
            async { "SIGINT" },
            CancellationToken::new(),
            None,
            &tasks,
        )
        .await;
        assert!(stopped.is_ok(), "got {stopped:?}");
        assert_eq!(before.elapsed(), DUTY_DRAIN);
    }

    /// Duties that end in an error while the slot in flight finishes stop the
    /// client with that error rather than a clean stop.
    #[tokio::test(start_paused = true)]
    async fn an_error_while_the_slot_finishes_is_still_an_error() {
        let protection = slashing_protection::SlashingProtection::in_memory();
        let shutdown = CancellationToken::new();
        let duties = {
            let shutdown = shutdown.clone();
            async move {
                shutdown.cancelled().await;
                Err(Error::BeaconNodeSyncing)
            }
        };

        let stopped = run_until_stopped(
            duties,
            &protection,
            async { "SIGTERM" },
            shutdown,
            None,
            &TaskTracker::new(),
        )
        .await;
        assert!(
            matches!(stopped, Err(Error::BeaconNodeSyncing)),
            "got {stopped:?}"
        );
    }

    fn attester_duty(
        pubkey: &BlsPubkey,
        validator_index: u64,
    ) -> beacon_node::dto::AttesterDutyDto {
        beacon_node::dto::AttesterDutyDto {
            pubkey: beacon_node::dto::encode_hex(&pubkey.0),
            validator_index,
            committee_index: 0,
            committee_length: 128,
            committees_at_slot: 64,
            validator_committee_index: 0,
            slot: 3200,
            is_aggregator: None,
            aggregator_position: None,
        }
    }

    /// The duty loop drops a withheld key's attester duties, and with them
    /// its aggregation, before anything is recorded or fetched for it; a
    /// cleared key's duties go through.
    #[test]
    fn only_cleared_keys_keep_their_attester_and_proposer_duties() {
        let doppelganger = Arc::new(doppelganger::Doppelganger::new());
        doppelganger.register(pubkey(1), 0);
        doppelganger.register(pubkey(2), 100);
        let context = context().with_doppelganger(doppelganger);

        let duties = vec![
            attester_duty(&pubkey(1), 11),
            attester_duty(&pubkey(2), 22),
            attester_duty(&pubkey(3), 33),
        ];
        let kept: Vec<u64> = withhold_uncleared(&context, 3200, duties)
            .iter()
            .map(|duty| duty.validator_index)
            .collect();
        assert_eq!(kept, vec![11], "under the check, and never registered");

        assert!(doppelganger_cleared(
            &context,
            &beacon_node::dto::encode_hex(&pubkey(1).0)
        ));
        assert!(!doppelganger_cleared(
            &context,
            &beacon_node::dto::encode_hex(&pubkey(2).0)
        ));
        assert!(!doppelganger_cleared(&context, "not a pubkey"));
    }

    /// With the protection off the filter is not there at all.
    #[test]
    fn without_doppelganger_protection_every_duty_is_kept() {
        let duties = vec![attester_duty(&pubkey(1), 11), attester_duty(&pubkey(2), 22)];
        assert_eq!(withhold_uncleared(&context(), 3200, duties).len(), 2);
        assert!(doppelganger_cleared(&context(), "not a pubkey"));
    }

    /// A duty doppelganger protection withholds still counts against its
    /// committee's length: it may be the right one, and the cleared
    /// aggregator's the wrong one. The slot's duties are compared before any
    /// is withheld, so no aggregate is asked for that committee, at PQ or
    /// before it, while the committee the duties agree on is still
    /// aggregated.
    #[tokio::test(start_paused = true)]
    async fn a_withheld_duty_still_contradicts_its_committees_length() {
        use crate::beacon_node::dto::{AttesterDutyDto, encode_hex};
        use crate::beacon_node::mock::MockBeaconNode;
        use ethlambda_types::beacon::config::Config;
        use ethlambda_types::beacon::containers::shared::{AttestationData, Checkpoint};
        use ethlambda_types::beacon::fork::ForkName;

        let mut store = ValidatorStore::new();
        let secret: [u8; 32] =
            hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
                .expect("hex")
                .try_into()
                .expect("32 bytes");
        let cleared = store.insert_secret("test", &secret).expect("inserts");
        let store = RwLock::new(store);
        let withheld = pubkey(2);
        let doppelganger = Arc::new(doppelganger::Doppelganger::new());
        doppelganger.register(cleared, 0);
        doppelganger.register(withheld, 100);

        // Slot 64 began within the last second. A committee of sixteen
        // selects every member before PQ.
        let slot = 64;
        let duty = |pubkey: &BlsPubkey, validator_index, committee_index, committee_length| {
            AttesterDutyDto {
                pubkey: encode_hex(&pubkey.0),
                validator_index,
                committee_index,
                committee_length,
                committees_at_slot: 64,
                validator_committee_index: 0,
                slot,
                is_aggregator: Some(true),
                aggregator_position: Some(0),
            }
        };
        let data = AttestationData {
            slot,
            index: 0,
            beacon_block_root: Root::repeat_byte(7),
            source: Checkpoint {
                epoch: 1,
                root: Root::ZERO,
            },
            target: Checkpoint {
                epoch: 2,
                root: Root::ZERO,
            },
        };
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        for fork in [ForkName::Electra, ForkName::Pq] {
            let config = Config::mainnet().with_fork_epoch(fork, 0);
            let context = Arc::new(
                SigningContext::new(config.clone(), Root::ZERO)
                    .with_doppelganger(doppelganger.clone()),
            );
            let clock = SlotClock::from_config(now - slot * 12, &config);
            let duties = vec![
                duty(&cleared, 1, 2, 16),
                duty(&withheld, 2, 2, 17),
                duty(&cleared, 3, 5, 16),
            ];
            let (slot_duties, conflicting) = cleared_slot_duties(&context, slot, duties);
            let kept: Vec<u64> = slot_duties
                .iter()
                .map(|duty| duty.validator_index)
                .collect();
            assert_eq!(kept, vec![1, 3], "{fork:?}");
            assert_eq!(conflicting, [2].into(), "{fork:?}");

            let node = Arc::new(MockBeaconNode::new().with_aggregate(data));
            let aggregation = AggregationService::new(node.clone(), context);
            aggregate(
                &aggregation,
                &clock,
                slot,
                &data,
                &slot_duties,
                &conflicting,
                &store,
            )
            .await;
            let asked: Vec<u64> = match fork {
                ForkName::Pq => node.pq_aggregate_calls().iter().map(|c| c.1).collect(),
                _ => node.aggregate_requests().iter().map(|r| r.2).collect(),
            };
            assert_eq!(asked, vec![5], "{fork:?}: the agreed committee's alone");
        }
    }

    /// With no keymanager there is nothing to wait for.
    #[tokio::test(start_paused = true)]
    async fn stopping_without_a_keymanager_waits_for_nothing() {
        let protection = slashing_protection::SlashingProtection::in_memory();
        let before = tokio::time::Instant::now();
        let stopped = run_until_stopped(
            async { Err(Error::BeaconNodeSyncing) },
            &protection,
            std::future::pending(),
            CancellationToken::new(),
            None,
            &TaskTracker::new(),
        )
        .await;
        assert!(
            matches!(stopped, Err(Error::BeaconNodeSyncing)),
            "got {stopped:?}"
        );
        assert_eq!(before.elapsed(), std::time::Duration::ZERO);
    }

    #[tokio::test]
    async fn collect_pq_candidates_derives_erc8517_and_refuses_bls_or_wrong_network() {
        use ethlambda_crypto::pq_keys::PqRole;

        let dir = tempfile::tempdir().unwrap();
        let seeds_path = dir.path().join("seeds.jsonl");
        std::fs::write(
            &seeds_path,
            r#"{"path":"m/5326/3600/3151908/1/0","account_seed":"0x1111111111111111111111111111111111111111111111111111111111111111"}"#,
        )
        .unwrap();

        let mut store = ValidatorStore::new();
        // A BLS v4 key in the store must never be hashed into a PQ seed.
        store
            .insert_secret("bls-test", &[1u8; 32])
            .expect("valid bls scalar");
        let store = RwLock::new(store);

        let mnemonic = "giant issue aisle success illegal bike spike question tent bar rely \
                        arctic volcano long crawl hungry vocal artwork sniff fantasy very lucky \
                        have athlete";
        let config = ValidatorConfig {
            beacon_nodes: vec!["http://localhost:5052".into()],
            validators_dir: dir.path().to_path_buf(),
            secrets_dir: dir.path().join("secrets"),
            metrics: "127.0.0.1:0".parse().unwrap(),
            graffiti: None,
            graffiti_file: None,
            suggested_fee_recipient: None,
            keymanager: None,
            keymanager_token_file: None,
            web3signer_url: None,
            gas_limit: None,
            builder: None,
            builder_min_bid: 0,
            gloas_boost_factor: proposal::DEFAULT_BUILDER_BOOST_FACTOR,
            self_build_only: false,
            init_slashing_protection: false,
            vrf_state_url: None,
            doppelganger_protection: false,
            network: None,
            broadcast: beacon_node::fallback::Broadcast::default(),
            distributed: false,
            shut_down_when_slashed: false,
            event_stream: false,
            xmss_cache_url: None,
            pq_mnemonic: Some(PqMnemonicConfig::new(
                mnemonic.into(),
                String::new(),
                None,
                PqRole::Validator,
                0,
                2,
            )),
            pq_seeds_file: Some(seeds_path),
            telemetry_events: None,
            client_commit: String::new(),
        };

        let candidates = collect_pq_candidates(&store, &config, 3_151_908)
            .await
            .expect("valid ERC-8517 candidates");
        assert_eq!(
            candidates.len(),
            3,
            "2 mnemonic validators + 1 builder seed"
        );
        assert_eq!(
            hex::encode(*candidates[0].seed),
            "55fbb215782cdb01ef92bcbdea7b437a5515b505513175c63c89155c75204f8e"
        );
        assert_eq!(
            hex::encode(*candidates[1].seed),
            "fd3783c0cad0af04cbca453c255fae510bb581569e125798d321be01fb45de13"
        );
        assert_eq!(candidates[2].role, PqRole::Builder);

        // Wrong network chain_id is refused rather than reused across networks.
        assert!(collect_pq_candidates(&store, &config, 1).await.is_err());
    }

    /// What `spawn_subscriptions` sent, from slot 3201, for a schedule of two
    /// duties in epoch 100: one at slot 3200, which has passed, and one at
    /// 3205. In distributed mode when `context` is.
    async fn subscriptions_spawned_from_3201(context: SigningContext) -> Arc<MockBeaconNode> {
        let mut store = ValidatorStore::new();
        let secret: [u8; 32] =
            hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
                .expect("hex")
                .try_into()
                .expect("32 bytes");
        let key = store.insert_secret("test", &secret).expect("inserts");
        let store = Arc::new(RwLock::new(store));

        let ahead = beacon_node::dto::AttesterDutyDto {
            slot: 3205,
            ..attester_duty(&key, 22)
        };
        let schedule = vec![attester_duty(&key, 11), ahead];
        let node = Arc::new(MockBeaconNode::new().with_duties(100, Root::repeat_byte(1), schedule));
        let context = Arc::new(context);
        let mut duties = DutiesService::new(node.clone(), vec![11, 22]);
        duties
            .refresh_around(100, &context.config())
            .await
            .expect("refreshes");
        let distributed = context
            .is_distributed()
            .then(|| Arc::new(distributed::Distributed::new(node.clone(), context.clone())));

        let distributed = distributed.as_ref();
        spawn_subscriptions(3201, 100, &node, &duties, &store, &context, distributed);
        // On the paused clock: back once the task it spawned has run.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        node
    }

    /// In distributed mode the subnet subscriptions go through the selection
    /// round, for the duties from the slot given. The one before it is left
    /// out, which a caller that runs after its slot's duties relies on when
    /// it passes the next slot.
    #[tokio::test(start_paused = true)]
    async fn in_distributed_mode_the_subscriptions_go_through_the_selection_round() {
        let node = subscriptions_spawned_from_3201(context().with_distributed()).await;

        let asked: Vec<u64> = node
            .selection_requests()
            .iter()
            .flatten()
            .map(|entry| entry.slot)
            .collect();
        assert_eq!(asked, vec![3205], "the middleware is asked, from the slot");
        let subscribed: Vec<u64> = node
            .subscriptions()
            .iter()
            .map(|entry| entry.slot)
            .collect();
        assert_eq!(subscribed, vec![3205]);
    }

    /// With the mode off the whole schedule held is subscribed as it is, and
    /// no middleware is asked for anything.
    #[tokio::test(start_paused = true)]
    async fn with_distributed_mode_off_the_schedule_is_subscribed_without_an_exchange() {
        let node = subscriptions_spawned_from_3201(context()).await;

        assert!(node.selection_requests().is_empty());
        let mut subscribed: Vec<u64> = node
            .subscriptions()
            .iter()
            .map(|entry| entry.slot)
            .collect();
        subscribed.sort_unstable();
        assert_eq!(subscribed, vec![3200, 3205]);
    }
}
