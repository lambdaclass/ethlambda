//! `/eth/v1/config/spec` and `/eth/v1/config/deposit_contract`.
//!
//! The Beacon API asks for three things in one flat object: the network's
//! configuration, the preset the node was built against, and the
//! specification's constants. Validator clients read all three, and compare
//! what they read (`PRESET_BASE` above all) against their own before using a
//! node, so an absent key can cost the node its validator clients.
//!
//! The configuration, `PRESET_BASE` and `CONFIG_NAME` included, comes straight
//! off the `Config` the store was bootstrapped with, so a node started with
//! `--network <dir>` reports that network's values rather than mainnet's.
//! Where the node runs on a compile-time constant rather than reading
//! `Config` (the custody counts, `MAX_REQUEST_BLOCKS`, ...), startup refuses a
//! network whose `Config` differs from the constant, so reporting the
//! `Config`'s value is reporting the one the node uses.
//! `GENESIS_TIME` is absent by design: it is not a `config.yaml` key, and
//! `/eth/v1/beacon/genesis` is where it is reported.
//!
//! The configuration keys include gloas's (`GLOAS_*` and the other gloas
//! timing and churn keys), since `Config` holds them and this serializes the
//! whole of it. That includes `GAS_LIMIT_SCHEDULE` (EIP-8261), a list of
//! `{"EPOCH", "GAS_LIMIT"}` entries with quoted values, ascending by epoch, as
//! `BLOB_SCHEDULE` is reported. It is reported empty when the network
//! schedules nothing: the specification's own `config.yaml`s carry it empty,
//! and this endpoint echoes every key a `config.yaml` carries.
//! A validator client takes its default gas limit from it.
//!
//! The preset keys are every key of the specification's `presets/*/*.yaml`
//! for phase0 through heze (consensus-specs v1.7.0-beta.6), gloas's
//! `MAX_*_SIZE` message bounds and heze's EIP-8483 request limits included,
//! at the active preset's values; `every_preset_key_of_the_pinned_specification_is_reported`
//! pins the set. The constant keys are the domains, prefixes, request types
//! (heze's EIP-8483 ones included) and the other `beacon-chain.md` and
//! `validator.md` constants a validator client reads, plus
//! `CONFIRMATION_BYZANTINE_THRESHOLD`, the Fast Confirmation Rule's
//! `config.yaml` key, which the node runs on as a constant. Keys of forks the
//! node does not know (the EIP feature forks the specification's
//! `config.yaml` schedules) are not reported: the Beacon API asks for the
//! forks known to the node.
//!
//! Izar's and PQ's keys are reported beside them: `presets/*/izar.yaml`,
//! `presets/*/pq.yaml`, `DOMAIN_ORBIT`, the leanXMSS and leanVRF sizes, the
//! participation weights and the four request types Izar adds (`IZAR_*`,
//! `CORE_SIZE`, `ORBIT_SIZE`, `UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY`
//! and the PQ subnet counts are `Config` keys).
//!
//! The PQ fork is reported as Prysm and Lodestar report it, under
//! `IZAR_FORK_VERSION` and `IZAR_FORK_EPOCH` alone: `PQ_FORK_VERSION` names a
//! version no message signs under (see `Config::settle_pq_fork_keys`), so it
//! and `PQ_FORK_EPOCH` are left out.

use axum::{Router, extract::State, response::Response, routing::get};
use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    config::Config, constants, fork::ForkName, preset, serde_helpers::HexPrefixed,
};
use serde_json::{Map, Value};

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route("/eth/v1/config/spec", get(get_spec))
        .route("/eth/v1/config/fork_schedule", get(get_fork_schedule))
        .route("/eth/v1/config/deposit_contract", get(get_deposit_contract))
        .route_layer(axum::middleware::from_fn(super::json_only))
}

/// `GET /eth/v1/config/fork_schedule`: every fork of the node's `Config`
/// that is scheduled, oldest first.
///
/// Validator clients compare this against their own schedule at startup, and
/// may refuse a node that cannot answer it.
async fn get_fork_schedule(State(store): State<Store>) -> Response {
    crate::json_response(serde_json::json!({ "data": fork_schedule(store.config().as_ref()) }))
}

/// The `Fork` objects (`previous_version`, `current_version`, `epoch`) for
/// phase0 and every later fork whose epoch is not `FAR_FUTURE_EPOCH`.
///
/// Phase0 is its own predecessor, as in the spec's genesis `Fork`. An
/// unscheduled fork is skipped without breaking the chain: the next scheduled
/// fork's `previous_version` is the last *scheduled* one's version.
fn fork_schedule(config: &Config) -> Vec<Value> {
    let forks = [
        (config.altair_fork_version, config.altair_fork_epoch),
        (config.bellatrix_fork_version, config.bellatrix_fork_epoch),
        (config.capella_fork_version, config.capella_fork_epoch),
        (config.deneb_fork_version, config.deneb_fork_epoch),
        (config.electra_fork_version, config.electra_fork_epoch),
        (config.fulu_fork_version, config.fulu_fork_epoch),
        (config.gloas_fork_version, config.gloas_fork_epoch),
        (
            config.fork_version(ForkName::Heze),
            config.fork_epoch(ForkName::Heze),
        ),
        // One entry, `{heze, IZAR_FORK_VERSION}`, as a PQ state's `Fork` says
        // and as Prysm and Lodestar serve it: no `PQ_FORK_VERSION` entry.
        (
            config.fork_version(ForkName::Pq),
            config.fork_epoch(ForkName::Pq),
        ),
    ];
    let fork = |previous: [u8; 4], current: [u8; 4], epoch: u64| {
        serde_json::json!({
            "previous_version": hex_string(previous),
            "current_version": hex_string(current),
            "epoch": epoch.to_string(),
        })
    };

    let genesis = config.genesis_fork_version;
    let mut schedule = vec![fork(genesis, genesis, 0)];
    let mut previous = genesis;
    for (version, epoch) in forks {
        if epoch == constants::FAR_FUTURE_EPOCH {
            continue;
        }
        schedule.push(fork(previous, version, epoch));
        previous = version;
    }
    schedule
}

/// `GET /eth/v1/config/deposit_contract`: the network's deposit contract, off
/// the same `Config` `/eth/v1/config/spec` reports it from (as
/// `DEPOSIT_CHAIN_ID` and `DEPOSIT_CONTRACT_ADDRESS`).
async fn get_deposit_contract(State(store): State<Store>) -> Response {
    let config = store.config();
    crate::json_response(serde_json::json!({
        "data": {
            "chain_id": config.deposit_chain_id.to_string(),
            "address": HexPrefixed(&config.deposit_contract_address).to_string(),
        }
    }))
}

async fn get_spec(State(store): State<Store>) -> Response {
    // Through the `Arc` rather than cloning: `Config` carries a blob of
    // scalars plus the blob schedule, and nothing here needs to own it.
    let data = spec(store.config().as_ref());
    crate::json_response(serde_json::json!({ "data": data }))
}

/// `Config` keys the endpoint leaves out: the specification's names for the
/// PQ fork, read only as fallbacks for `IZAR_FORK_VERSION` and
/// `IZAR_FORK_EPOCH`, which are reported instead, as Prysm and Lodestar
/// report them. `PQ_FORK_VERSION` is not the version the fork signs under.
const UNREPORTED_CONFIG_KEYS: [&str; 2] = ["PQ_FORK_VERSION", "PQ_FORK_EPOCH"];

/// Pairs each named item of `$module` with `$render` of its value, keyed by
/// the item's own name, which is the specification's.
macro_rules! entries {
    ($render:expr; $module:ident: $($name:ident),+ $(,)?) => {
        [$((stringify!($name), ($render)($module::$name))),+]
    };
}

/// The `data` object: `config`'s own keys but [`UNREPORTED_CONFIG_KEYS`],
/// then everything else in [`extra_entries`].
fn spec(config: &Config) -> Map<String, Value> {
    let Value::Object(mut data) =
        serde_json::to_value(config).expect("Config serializes to a JSON value")
    else {
        unreachable!("Config serializes as a struct, so as a JSON object");
    };
    for key in UNREPORTED_CONFIG_KEYS {
        data.remove(key);
    }
    data.extend(extra_entries().map(|(key, value)| (key.to_owned(), Value::String(value))));
    data
}

/// Every key the endpoint reports that is not a [`Config`] field: the
/// preset, then the constants.
///
/// A key must not also be a `Config` field, or it would silently replace that
/// field's value; `no_key_is_reported_twice` checks this.
fn extra_entries() -> impl Iterator<Item = (&'static str, String)> {
    // Phase0 through fulu, in the order of `preset.rs`, read from the preset
    // this process runs: both modules carry every name, at its own value.
    use preset::{mainnet, minimal};
    macro_rules! preset_entries {
        ($module:ident) => {
            entries!(decimal; $module:
                MAX_COMMITTEES_PER_SLOT,
                TARGET_COMMITTEE_SIZE,
                MAX_VALIDATORS_PER_COMMITTEE,
                SHUFFLE_ROUND_COUNT,
                HYSTERESIS_QUOTIENT,
                HYSTERESIS_DOWNWARD_MULTIPLIER,
                HYSTERESIS_UPWARD_MULTIPLIER,
                MIN_DEPOSIT_AMOUNT,
                MAX_EFFECTIVE_BALANCE,
                EFFECTIVE_BALANCE_INCREMENT,
                MIN_ATTESTATION_INCLUSION_DELAY,
                SLOTS_PER_EPOCH,
                MIN_SEED_LOOKAHEAD,
                MAX_SEED_LOOKAHEAD,
                EPOCHS_PER_ETH1_VOTING_PERIOD,
                SLOTS_PER_HISTORICAL_ROOT,
                MIN_EPOCHS_TO_INACTIVITY_PENALTY,
                EPOCHS_PER_HISTORICAL_VECTOR,
                EPOCHS_PER_SLASHINGS_VECTOR,
                HISTORICAL_ROOTS_LIMIT,
                VALIDATOR_REGISTRY_LIMIT,
                BASE_REWARD_FACTOR,
                WHISTLEBLOWER_REWARD_QUOTIENT,
                PROPOSER_REWARD_QUOTIENT,
                INACTIVITY_PENALTY_QUOTIENT,
                MIN_SLASHING_PENALTY_QUOTIENT,
                PROPORTIONAL_SLASHING_MULTIPLIER,
                MAX_PROPOSER_SLASHINGS,
                MAX_ATTESTER_SLASHINGS,
                MAX_ATTESTATIONS,
                MAX_DEPOSITS,
                MAX_VOLUNTARY_EXITS,
                INACTIVITY_PENALTY_QUOTIENT_ALTAIR,
                MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR,
                PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR,
                SYNC_COMMITTEE_SIZE,
                EPOCHS_PER_SYNC_COMMITTEE_PERIOD,
                MIN_SYNC_COMMITTEE_PARTICIPANTS,
                UPDATE_TIMEOUT,
                INACTIVITY_PENALTY_QUOTIENT_BELLATRIX,
                MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX,
                PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX,
                MAX_BYTES_PER_TRANSACTION,
                MAX_TRANSACTIONS_PER_PAYLOAD,
                BYTES_PER_LOGS_BLOOM,
                MAX_EXTRA_DATA_BYTES,
                MAX_BLS_TO_EXECUTION_CHANGES,
                MAX_WITHDRAWALS_PER_PAYLOAD,
                MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP,
                MAX_BLOB_COMMITMENTS_PER_BLOCK,
                KZG_COMMITMENT_INCLUSION_PROOF_DEPTH,
                FIELD_ELEMENTS_PER_BLOB,
                MIN_ACTIVATION_BALANCE,
                MAX_EFFECTIVE_BALANCE_ELECTRA,
                MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA,
                WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA,
                PENDING_DEPOSITS_LIMIT,
                PENDING_PARTIAL_WITHDRAWALS_LIMIT,
                PENDING_CONSOLIDATIONS_LIMIT,
                MAX_ATTESTER_SLASHINGS_ELECTRA,
                MAX_ATTESTATIONS_ELECTRA,
                MAX_DEPOSIT_REQUESTS_PER_PAYLOAD,
                MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD,
                MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD,
                MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP,
                MAX_PENDING_DEPOSITS_PER_EPOCH,
                KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH,
                FIELD_ELEMENTS_PER_CELL,
                FIELD_ELEMENTS_PER_EXT_BLOB,
                CELLS_PER_EXT_BLOB,
                NUMBER_OF_COLUMNS,
                // Gloas, in the order of the specification's `presets/*/gloas.yaml`.
                PTC_SIZE,
                MAX_PAYLOAD_ATTESTATIONS,
                MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
                MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD,
                MAX_BUILDERS_PER_WITHDRAWALS_SWEEP,
                MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE,
                MAX_ATTESTER_SLASHING_SIZE,
                MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE,
                // Heze (EIP-8483), from `presets/*/heze.yaml`.
                MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
                MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
                // Izar, in the order of `presets/*/izar.yaml`.
                PTC_SIZE_IZAR,
                MAX_EFFECTIVE_BALANCE_IZAR,
                MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
                MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
                PREREGISTRATIONS_LIMIT,
                PREREGISTRATION_EXPIRY_EPOCHS,
                MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD,
                MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD,
                // PQ, in the order of `presets/*/pq.yaml`.
                ATTESTING_SET_EPOCHS,
                ATTESTING_SET_LIMIT,
                MAX_ATTESTATIONS_PQ,
                MAX_ATTESTATION_SIGNATURES_PER_BLOCK,
                MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK,
                MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK,
                MAX_ATTESTER_SLASHINGS_PQ,
            )
        };
    }
    let preset = match preset::Preset::active() {
        preset::Preset::Mainnet => preset_entries!(mainnet),
        preset::Preset::Minimal => preset_entries!(minimal),
    };

    let domains = entries!(hex_string; constants:
        DOMAIN_BEACON_PROPOSER,
        DOMAIN_BEACON_ATTESTER,
        DOMAIN_RANDAO,
        DOMAIN_DEPOSIT,
        DOMAIN_VOLUNTARY_EXIT,
        DOMAIN_SELECTION_PROOF,
        DOMAIN_AGGREGATE_AND_PROOF,
        DOMAIN_APPLICATION_MASK,
        DOMAIN_SYNC_COMMITTEE,
        DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
        DOMAIN_CONTRIBUTION_AND_PROOF,
        DOMAIN_BLS_TO_EXECUTION_CHANGE,
        DOMAIN_BEACON_BUILDER,
        DOMAIN_PTC_ATTESTER,
        DOMAIN_PROPOSER_PREFERENCES,
        DOMAIN_BUILDER_DEPOSIT,
        DOMAIN_ORBIT,
    );

    // One-byte constants (withdrawal prefixes and execution request types), so
    // each goes out as a one-byte array would.
    let one_byte_constants = entries!(|prefix: u8| hex_string([prefix]); constants:
        BLS_WITHDRAWAL_PREFIX,
        ETH1_ADDRESS_WITHDRAWAL_PREFIX,
        COMPOUNDING_WITHDRAWAL_PREFIX,
        DEPOSIT_REQUEST_TYPE,
        WITHDRAWAL_REQUEST_TYPE,
        CONSOLIDATION_REQUEST_TYPE,
        BUILDER_WITHDRAWAL_PREFIX,
        BUILDER_DEPOSIT_REQUEST_TYPE,
        BUILDER_EXIT_REQUEST_TYPE,
        VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE,
        BUILDER_PQ_REGISTRATION_REQUEST_TYPE,
        VALIDATOR_PREREGISTRATION_REQUEST_TYPE,
        BUILDER_PREREGISTRATION_REQUEST_TYPE,
        VOLUNTARY_EXIT_REQUEST_TYPE,
        SWEEP_THRESHOLD_REQUEST_TYPE,
    );

    // `VERSIONED_HASH_VERSION_KZG` is a `Bytes1` like the withdrawal prefixes,
    // but it goes out as a decimal, as validator clients read it.
    let other_constants = entries!(decimal; constants:
        TARGET_AGGREGATORS_PER_COMMITTEE,
        TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE,
        SYNC_COMMITTEE_SUBNET_COUNT,
        VERSIONED_HASH_VERSION_KZG,
        UNSET_DEPOSIT_REQUESTS_START_INDEX,
        FULL_EXIT_REQUEST_AMOUNT,
        BUILDER_INDEX_FLAG,
        BUILDER_INDEX_SELF_BUILD,
        BUILDER_PAYMENT_THRESHOLD_NUMERATOR,
        BUILDER_PAYMENT_THRESHOLD_DENOMINATOR,
        PAYLOAD_BUILDER_VERSION,
        PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR,
        DATA_AVAILABILITY_THRESHOLD_DENOMINATOR,
        XMSS_SIGNATURE_SIZE,
        TIMELY_SOURCE_WEIGHT_PQ,
        TIMELY_HEAD_WEIGHT_PQ,
        VRF_TREE_DEPTH,
    );

    // The Fast Confirmation Rule's `config.yaml` key, which the node runs on
    // as a compile-time constant.
    let fast_confirmation = [(
        "CONFIRMATION_BYZANTINE_THRESHOLD",
        decimal(
            ethlambda_state_transition::beacon::fast_confirmation::CONFIRMATION_BYZANTINE_THRESHOLD,
        ),
    )];

    preset
        .into_iter()
        .chain(domains)
        .chain(one_byte_constants)
        .chain(other_constants)
        .chain(fast_confirmation)
}

/// A quoted decimal, the Beacon API's encoding for every integer.
fn decimal(value: impl ToString) -> String {
    value.to_string()
}

/// `0x`-prefixed hex, the Beacon API's encoding for every byte string.
fn hex_string(bytes: impl AsRef<[u8]>) -> String {
    HexPrefixed(bytes.as_ref()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::beacon_fixture;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    async fn get_spec_json() -> serde_json::Value {
        get_json("/eth/v1/config/spec").await
    }

    async fn get_json(uri: &str) -> serde_json::Value {
        let fixture = beacon_fixture(64);
        let app = routes().with_state(fixture.store);
        let response = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    /// The fixture's store is bootstrapped with `Config::mainnet()`, whose
    /// deposit contract is the one on Ethereum mainnet.
    #[tokio::test]
    async fn the_deposit_contract_is_mainnets() {
        let json = get_json("/eth/v1/config/deposit_contract").await;
        assert_eq!(json["data"]["chain_id"], "1");
        assert_eq!(
            json["data"]["address"],
            "0x00000000219ab540356cbb839cbe05303d7705fa"
        );
    }

    /// Every key of the specification's `presets/mainnet/{phase0,..,gloas}.yaml`
    /// at consensus-specs v1.7.0-beta.5, the release the node's fixtures are
    /// pinned to, plus the Fast Confirmation Rule's `config.yaml` key.
    #[tokio::test]
    async fn every_preset_key_of_the_pinned_specification_is_reported() {
        let json = get_spec_json().await;
        let data = json["data"].as_object().unwrap();
        let expected = [
            "BASE_REWARD_FACTOR",
            "BYTES_PER_LOGS_BLOOM",
            "CELLS_PER_EXT_BLOB",
            "EFFECTIVE_BALANCE_INCREMENT",
            "EPOCHS_PER_ETH1_VOTING_PERIOD",
            "EPOCHS_PER_HISTORICAL_VECTOR",
            "EPOCHS_PER_SLASHINGS_VECTOR",
            "EPOCHS_PER_SYNC_COMMITTEE_PERIOD",
            "FIELD_ELEMENTS_PER_BLOB",
            "FIELD_ELEMENTS_PER_CELL",
            "FIELD_ELEMENTS_PER_EXT_BLOB",
            "HISTORICAL_ROOTS_LIMIT",
            "HYSTERESIS_DOWNWARD_MULTIPLIER",
            "HYSTERESIS_QUOTIENT",
            "HYSTERESIS_UPWARD_MULTIPLIER",
            "INACTIVITY_PENALTY_QUOTIENT",
            "INACTIVITY_PENALTY_QUOTIENT_ALTAIR",
            "INACTIVITY_PENALTY_QUOTIENT_BELLATRIX",
            "KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH",
            "KZG_COMMITMENT_INCLUSION_PROOF_DEPTH",
            "MAX_ATTESTATIONS",
            "MAX_ATTESTATIONS_ELECTRA",
            "MAX_ATTESTER_SLASHINGS",
            "MAX_ATTESTER_SLASHINGS_ELECTRA",
            "MAX_ATTESTER_SLASHING_SIZE",
            "MAX_BLOB_COMMITMENTS_PER_BLOCK",
            "MAX_BLS_TO_EXECUTION_CHANGES",
            "MAX_BUILDERS_PER_WITHDRAWALS_SWEEP",
            "MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD",
            "MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD",
            "MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD",
            "MAX_BYTES_PER_TRANSACTION",
            "MAX_COMMITTEES_PER_SLOT",
            "MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD",
            "MAX_DEPOSITS",
            "MAX_DEPOSIT_REQUESTS_PER_PAYLOAD",
            "MAX_EFFECTIVE_BALANCE",
            "MAX_EFFECTIVE_BALANCE_ELECTRA",
            "MAX_EXTRA_DATA_BYTES",
            "MAX_PAYLOAD_ATTESTATIONS",
            "MAX_PENDING_DEPOSITS_PER_EPOCH",
            "MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP",
            "MAX_PROPOSER_SLASHINGS",
            "MAX_SEED_LOOKAHEAD",
            "MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE",
            "MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE",
            "MAX_TRANSACTIONS_PER_PAYLOAD",
            "MAX_VALIDATORS_PER_COMMITTEE",
            "MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD",
            "MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP",
            "MAX_VOLUNTARY_EXITS",
            "MAX_WITHDRAWALS_PER_PAYLOAD",
            "MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD",
            "MIN_ACTIVATION_BALANCE",
            "MIN_ATTESTATION_INCLUSION_DELAY",
            "MIN_DEPOSIT_AMOUNT",
            "MIN_EPOCHS_TO_INACTIVITY_PENALTY",
            "MIN_SEED_LOOKAHEAD",
            "MIN_SLASHING_PENALTY_QUOTIENT",
            "MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR",
            "MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX",
            "MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA",
            "MIN_SYNC_COMMITTEE_PARTICIPANTS",
            "NUMBER_OF_COLUMNS",
            "PENDING_CONSOLIDATIONS_LIMIT",
            "PENDING_DEPOSITS_LIMIT",
            "PENDING_PARTIAL_WITHDRAWALS_LIMIT",
            "PROPORTIONAL_SLASHING_MULTIPLIER",
            "PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR",
            "PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX",
            "PROPOSER_REWARD_QUOTIENT",
            "PTC_SIZE",
            "SHUFFLE_ROUND_COUNT",
            "SLOTS_PER_EPOCH",
            "SLOTS_PER_HISTORICAL_ROOT",
            "SYNC_COMMITTEE_SIZE",
            "TARGET_COMMITTEE_SIZE",
            "UPDATE_TIMEOUT",
            "VALIDATOR_REGISTRY_LIMIT",
            "WHISTLEBLOWER_REWARD_QUOTIENT",
            "WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA",
            "CONFIRMATION_BYZANTINE_THRESHOLD",
        ];
        let missing: Vec<_> = expected
            .iter()
            .filter(|key| !data.contains_key(**key))
            .collect();
        assert!(missing.is_empty(), "missing spec keys: {missing:?}");
        assert_eq!(data["MAX_ATTESTER_SLASHING_SIZE"], "2097616");
        assert_eq!(data["CONFIRMATION_BYZANTINE_THRESHOLD"], "25");
    }

    #[tokio::test]
    async fn the_spec_is_screaming_snake_case_with_quoted_values() {
        let json = get_spec_json().await;

        assert_eq!(json["data"]["SECONDS_PER_SLOT"], "12");
        assert!(
            json["data"]["GENESIS_FORK_VERSION"]
                .as_str()
                .unwrap()
                .starts_with("0x")
        );
        assert!(json["data"]["DEPOSIT_CHAIN_ID"].is_string());
        // No bare numbers, lists aside: the Beacon API quotes every value.
        for (key, value) in json["data"].as_object().unwrap() {
            assert!(
                value.is_string() || value.is_array(),
                "{key} is {value}, not a string"
            );
        }
    }

    #[tokio::test]
    async fn the_spec_carries_the_preset_and_constants() {
        let json = get_spec_json().await;
        let data = &json["data"];

        // What a validator client checks before anything else. The fixture's
        // store is bootstrapped with `Config::mainnet()`.
        assert_eq!(data["PRESET_BASE"], "mainnet");
        assert_eq!(data["CONFIG_NAME"], "mainnet");

        assert_eq!(
            data["SLOTS_PER_EPOCH"],
            preset::slots_per_epoch().to_string()
        );
        assert_eq!(data["DOMAIN_BEACON_ATTESTER"], "0x01000000");
        assert_eq!(data["DOMAIN_APPLICATION_MASK"], "0x00000001");
        assert_eq!(data["COMPOUNDING_WITHDRAWAL_PREFIX"], "0x02");
        assert_eq!(data["VERSIONED_HASH_VERSION_KZG"], "1");
        assert_eq!(
            data["UNSET_DEPOSIT_REQUESTS_START_INDEX"],
            "18446744073709551615"
        );
    }

    /// Keys a validator client reads off the spec before it will use a node,
    /// where a missing or differing key marks the node incompatible: the
    /// identity and fork schedule, the presets, the timing and churn values,
    /// the sync committee and blob parameters, and the domain constants.
    #[tokio::test]
    async fn the_spec_carries_every_key_a_validator_client_checks() {
        let json = get_spec_json().await;
        let data = &json["data"];

        let checked = [
            (
                "MAX_VALIDATORS_PER_COMMITTEE",
                preset::MAX_VALIDATORS_PER_COMMITTEE.to_string(),
            ),
            ("SLOTS_PER_EPOCH", preset::slots_per_epoch().to_string()),
            (
                "EPOCHS_PER_ETH1_VOTING_PERIOD",
                preset::epochs_per_eth1_voting_period().to_string(),
            ),
            (
                "SLOTS_PER_HISTORICAL_ROOT",
                preset::slots_per_historical_root().to_string(),
            ),
            (
                "EPOCHS_PER_HISTORICAL_VECTOR",
                preset::epochs_per_historical_vector().to_string(),
            ),
            (
                "EPOCHS_PER_SLASHINGS_VECTOR",
                preset::epochs_per_slashings_vector().to_string(),
            ),
            (
                "HISTORICAL_ROOTS_LIMIT",
                preset::HISTORICAL_ROOTS_LIMIT.to_string(),
            ),
            (
                "VALIDATOR_REGISTRY_LIMIT",
                preset::VALIDATOR_REGISTRY_LIMIT.to_string(),
            ),
            (
                "MAX_PROPOSER_SLASHINGS",
                preset::MAX_PROPOSER_SLASHINGS.to_string(),
            ),
            (
                "MAX_ATTESTER_SLASHINGS",
                preset::MAX_ATTESTER_SLASHINGS.to_string(),
            ),
            ("MAX_ATTESTATIONS", preset::MAX_ATTESTATIONS.to_string()),
            ("MAX_DEPOSITS", preset::MAX_DEPOSITS.to_string()),
            (
                "MAX_VOLUNTARY_EXITS",
                preset::MAX_VOLUNTARY_EXITS.to_string(),
            ),
        ];
        for (key, expected) in checked {
            assert_eq!(data[key], expected, "{key}");
        }
        for domain in [
            "DOMAIN_BEACON_PROPOSER",
            "DOMAIN_BEACON_ATTESTER",
            "DOMAIN_RANDAO",
            "DOMAIN_DEPOSIT",
            "DOMAIN_VOLUNTARY_EXIT",
            "DOMAIN_SELECTION_PROOF",
            "DOMAIN_AGGREGATE_AND_PROOF",
        ] {
            assert!(data[domain].as_str().unwrap().starts_with("0x"), "{domain}");
        }
        // One of the two keys that fix the slot time (it compares the one
        // present with its own and refuses a node that has neither, unless
        // it too runs the default).
        assert!(data["SECONDS_PER_SLOT"].is_string());
        // Each fork's version and epoch, altair's scheduled.
        for fork in [
            "ALTAIR",
            "BELLATRIX",
            "CAPELLA",
            "DENEB",
            "ELECTRA",
            "FULU",
            "GLOAS",
        ] {
            assert!(data[format!("{fork}_FORK_VERSION")].is_string(), "{fork}");
            assert!(data[format!("{fork}_FORK_EPOCH")].is_string(), "{fork}");
        }
        assert_ne!(
            data["ALTAIR_FORK_EPOCH"],
            constants::FAR_FUTURE_EPOCH.to_string()
        );
    }

    #[tokio::test]
    async fn the_spec_carries_gloas_preset_and_constant_keys() {
        let json = get_spec_json().await;
        let data = &json["data"];

        assert_eq!(data["PTC_SIZE"], preset::ptc_size().to_string());
        assert_eq!(
            data["MAX_PAYLOAD_ATTESTATIONS"],
            preset::MAX_PAYLOAD_ATTESTATIONS.to_string()
        );
        assert_eq!(
            data["MAX_BUILDERS_PER_WITHDRAWALS_SWEEP"],
            preset::max_builders_per_withdrawals_sweep().to_string()
        );
        assert_eq!(data["DOMAIN_BEACON_BUILDER"], "0x0b000000");
        assert_eq!(data["DOMAIN_PTC_ATTESTER"], "0x0c000000");
        assert_eq!(data["DOMAIN_PROPOSER_PREFERENCES"], "0x0d000000");
        assert_eq!(data["DOMAIN_BUILDER_DEPOSIT"], "0x0e000000");
        assert_eq!(data["DEPOSIT_REQUEST_TYPE"], "0x00");
        assert_eq!(data["CONSOLIDATION_REQUEST_TYPE"], "0x02");
        assert_eq!(data["BUILDER_WITHDRAWAL_PREFIX"], "0xb0");
        assert_eq!(data["BUILDER_DEPOSIT_REQUEST_TYPE"], "0x03");
        assert_eq!(data["BUILDER_EXIT_REQUEST_TYPE"], "0x04");
        assert_eq!(data["BUILDER_INDEX_SELF_BUILD"], "18446744073709551615");
        assert_eq!(data["BUILDER_INDEX_FLAG"], "1099511627776");
        assert_eq!(
            data["BUILDER_PAYMENT_THRESHOLD_NUMERATOR"],
            constants::BUILDER_PAYMENT_THRESHOLD_NUMERATOR.to_string()
        );
        // A `Config` field, so it comes from the config half of the object.
        assert!(data["MIN_BUILDER_WITHDRAWABILITY_DELAY"].is_string());
    }

    /// Heze's preset keys (`presets/*/heze.yaml`) and the constants
    /// consensus-specs `v1.7.0-beta.6` defines for it and for the PTC vote
    /// thresholds, as the specification spells them. Both presets give each
    /// the same value, so a minimal build (`preset-minimal`) reports the same
    /// strings.
    #[tokio::test]
    async fn the_spec_carries_heze_preset_and_constant_keys() {
        let json = get_spec_json().await;
        let data = &json["data"];

        for (key, expected) in [
            ("MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD", "1024"),
            ("MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD", "1024"),
            ("VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE", "0x05"),
            ("BUILDER_PQ_REGISTRATION_REQUEST_TYPE", "0x06"),
            ("PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR", "2"),
            ("DATA_AVAILABILITY_THRESHOLD_DENOMINATOR", "2"),
        ] {
            assert_eq!(data[key], expected, "{key}");
        }
        // The decimal `Bytes1` keeps the encoding it always had.
        assert_eq!(data["VERSIONED_HASH_VERSION_KZG"], "1");
    }

    /// Heze's fork keys come off the `Config` like every other fork's: the
    /// version as hex and the epoch quoted, `FAR_FUTURE_EPOCH` while heze is
    /// unscheduled. A custom heze schedule reads back from the reported object
    /// into the same `Config`, and `/eth/v1/config/fork_schedule` closes on
    /// the same version and epoch.
    #[test]
    fn the_heze_fork_keys_round_trip_through_the_spec() {
        let mainnet = Config::mainnet();
        let unscheduled = spec(&mainnet);
        assert_eq!(
            unscheduled["HEZE_FORK_EPOCH"],
            constants::FAR_FUTURE_EPOCH.to_string()
        );
        assert_eq!(
            unscheduled["HEZE_FORK_VERSION"],
            hex_string(mainnet.fork_version(ForkName::Heze))
        );

        let mut config = Config::mainnet();
        config.gloas_fork_epoch = 100;
        let config = config
            .with_fork_epoch(ForkName::Heze, 200)
            .with_fork_version(ForkName::Heze, [0x08, 0x00, 0x00, 0x2a]);
        let data = spec(&config);
        assert_eq!(data["HEZE_FORK_EPOCH"], "200");
        assert_eq!(data["HEZE_FORK_VERSION"], "0x0800002a");

        let schedule = fork_schedule(&config);
        let last = schedule.last().unwrap();
        assert_eq!(last["epoch"], data["HEZE_FORK_EPOCH"]);
        assert_eq!(last["current_version"], data["HEZE_FORK_VERSION"]);

        let decoded: Config = serde_json::from_value(Value::Object(data))
            .expect("the reported object reads back as a Config");
        assert_eq!(decoded.fork_epoch(ForkName::Heze), 200);
        assert_eq!(
            decoded.fork_version(ForkName::Heze),
            [0x08, 0x00, 0x00, 0x2a]
        );
        assert_eq!(decoded.fork_at_epoch(199), ForkName::Gloas);
        assert_eq!(decoded.fork_at_epoch(200), ForkName::Heze);
        assert_eq!(decoded, config);
    }

    /// The fixture's `Config::mainnet()` schedules no gas limit, which is
    /// reported as an empty list rather than left out.
    #[tokio::test]
    async fn the_spec_reports_an_empty_gas_limit_schedule() {
        let json = get_spec_json().await;
        assert_eq!(json["data"]["GAS_LIMIT_SCHEDULE"], serde_json::json!([]));
    }

    /// The shape validator clients read: quoted values, ascending by epoch,
    /// as `BLOB_SCHEDULE`'s entries are.
    #[test]
    fn the_spec_reports_the_gas_limit_schedule_as_quoted_entries() {
        use ethlambda_types::beacon::config::GasLimitScheduleEntry;

        let mut config = Config::mainnet();
        config.gas_limit_schedule = vec![
            GasLimitScheduleEntry {
                epoch: 400_000,
                gas_limit: 300_000_000,
            },
            GasLimitScheduleEntry {
                epoch: 353_024,
                gas_limit: 200_000_000,
            },
        ]
        .into();

        let data = spec(&config);
        assert_eq!(
            data["GAS_LIMIT_SCHEDULE"],
            serde_json::json!([
                {"EPOCH": "353024", "GAS_LIMIT": "200000000"},
                {"EPOCH": "400000", "GAS_LIMIT": "300000000"},
            ])
        );
    }

    #[tokio::test]
    async fn the_fork_schedule_lists_scheduled_forks_with_quoted_epochs() {
        let fixture = beacon_fixture(64);
        let config = fixture.store.config();
        let app = routes().with_state(fixture.store);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/eth/v1/config/fork_schedule")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let data = json["data"].as_array().unwrap();

        // Phase0 comes first and is its own predecessor.
        assert_eq!(data[0]["epoch"], "0");
        assert_eq!(data[0]["previous_version"], data[0]["current_version"]);
        assert_eq!(
            data[0]["current_version"],
            hex_string(config.genesis_fork_version)
        );
        // Each fork's predecessor is the previous entry's version, and epochs
        // never go down.
        let epoch = |v: &serde_json::Value| v["epoch"].as_str().unwrap().parse::<u64>().unwrap();
        for pair in data.windows(2) {
            assert_eq!(pair[1]["previous_version"], pair[0]["current_version"]);
            assert!(epoch(&pair[1]) >= epoch(&pair[0]));
        }
        for fork in data {
            assert_ne!(fork["epoch"], constants::FAR_FUTURE_EPOCH.to_string());
        }
    }

    #[test]
    fn an_unscheduled_fork_is_left_out_of_the_schedule() {
        let mut config = Config::mainnet();
        config.gloas_fork_epoch = constants::FAR_FUTURE_EPOCH;
        let schedule = fork_schedule(&config);
        let last = schedule.last().unwrap();
        assert_eq!(
            last["current_version"],
            hex_string(config.fulu_fork_version)
        );

        config.fulu_fork_epoch = constants::FAR_FUTURE_EPOCH;
        config.gloas_fork_epoch = 100;
        let schedule = fork_schedule(&config);
        let last = schedule.last().unwrap();
        // Gloas follows the last scheduled fork, electra.
        assert_eq!(
            last["previous_version"],
            hex_string(config.electra_fork_version)
        );
    }

    /// The PQ fork is one entry, `{heze, IZAR_FORK_VERSION}`, as a PQ state's
    /// `Fork` says and Prysm and Lodestar serve it, with no entry under
    /// `PQ_FORK_VERSION`; the spec reports the fork under Izar's keys alone.
    #[test]
    fn a_scheduled_pq_is_one_entry_under_izars_version() {
        let heze = [0x90, 0x00, 0x00, 0x38];
        let izar = [0xa0, 0x00, 0x00, 0x38];
        let pq = [0xef, 0x00, 0x00, 0x38];
        let mut config = Config::mainnet();
        config.gloas_fork_epoch = 0;
        let mut config = config
            .with_fork_epoch(ForkName::Heze, 1)
            .with_fork_version(ForkName::Heze, heze)
            .with_fork_epoch(ForkName::Pq, 5)
            .with_fork_version(ForkName::Pq, izar);
        config.pq_fork_version = ethlambda_types::beacon::config::PqForkVersion(pq);

        let schedule = fork_schedule(&config);
        let [.., before, upgrade] = &schedule[..] else {
            panic!("at least two entries")
        };
        assert_eq!(before["epoch"], "1");
        assert_eq!(before["current_version"], "0x90000038");
        assert_eq!(upgrade["epoch"], "5");
        assert_eq!(upgrade["previous_version"], "0x90000038");
        assert_eq!(upgrade["current_version"], "0xa0000038");
        for entry in &schedule {
            assert_ne!(entry["current_version"], "0xef000038");
            assert_ne!(entry["previous_version"], "0xef000038");
        }

        let data = spec(&config);
        assert_eq!(data["IZAR_FORK_VERSION"], "0xa0000038");
        assert_eq!(data["IZAR_FORK_EPOCH"], "5");
        assert!(!data.contains_key("PQ_FORK_VERSION"));
        assert!(!data.contains_key("PQ_FORK_EPOCH"));
    }

    #[test]
    fn a_scheduled_heze_closes_the_schedule() {
        let mut config = Config::mainnet();
        config.gloas_fork_epoch = 100;
        let config = config.with_fork_epoch(ForkName::Heze, 200);
        let schedule = fork_schedule(&config);
        let last = schedule.last().unwrap();
        assert_eq!(last["epoch"], "200");
        assert_eq!(
            last["current_version"],
            hex_string(config.fork_version(ForkName::Heze))
        );
        assert_eq!(
            last["previous_version"],
            hex_string(config.gloas_fork_version)
        );

        // Unscheduled, as on every built-in network today, it is left out.
        let schedule = fork_schedule(&Config::mainnet());
        for fork in schedule {
            assert_ne!(
                fork["current_version"],
                hex_string(Config::mainnet().fork_version(ForkName::Heze))
            );
        }
    }

    #[test]
    fn no_key_is_reported_twice() {
        let config = Config::mainnet();
        let Value::Object(config_keys) = serde_json::to_value(&config).unwrap() else {
            panic!("Config should serialize as an object");
        };
        let extra: Vec<_> = extra_entries().map(|(key, _)| key).collect();

        for key in &extra {
            assert!(
                !config_keys.contains_key(*key),
                "{key} is both a Config field and an extra entry"
            );
        }
        let distinct: std::collections::HashSet<_> = extra.iter().collect();
        assert_eq!(
            distinct.len(),
            extra.len(),
            "an extra entry is listed twice"
        );
        let reported = config_keys.len() - UNREPORTED_CONFIG_KEYS.len();
        assert_eq!(spec(&config).len(), reported + extra.len());
        for key in UNREPORTED_CONFIG_KEYS {
            assert!(config_keys.contains_key(key), "{key} is no Config key");
        }
    }
}
