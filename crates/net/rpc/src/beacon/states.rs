//! `/eth/v2/debug/beacon/states/{state_id}`,
//! `/eth/v1/beacon/states/{state_id}/finality_checkpoints` and
//! `/eth/v1/beacon/states/{state_id}/validators`.
//!
//! Serving the first makes this client checkpoint-syncable from itself:
//! `bin/ethlambda/src/checkpoint_sync.rs` fetches exactly that path, as SSZ,
//! from whichever Beacon API server `--checkpoint-sync-url` names.

use std::collections::HashSet;

use axum::{
    Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_storage::Store;
use ethlambda_types::{
    beacon::{
        constants::FAR_FUTURE_EPOCH,
        containers::{BeaconState, pq, shared::Validator},
        primitives::{
            BLS_PUBKEY_SIZE, BlsPubkey, Epoch, Gwei, ValidatorIndex, XMSS_PUBKEY_SIZE, XmssPubkey,
        },
        signing::compute_epoch_at_slot,
    },
    primitives::H256,
};
use serde::{Deserialize, Serialize};

use crate::{
    beacon::{ApiError, Envelope, blocks::is_finalized},
    shared::{
        block_id::BlockId,
        content::{Encoding, ssz_response, with_consensus_version},
    },
};

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route("/eth/v2/debug/beacon/states/{state_id}", get(get_state))
        .route("/eth/v1/beacon/states/{state_id}/fork", get(get_fork))
        .route(
            "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
            get(get_finality_checkpoints),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/validators",
            get(get_validators).post(post_validators),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/validators/{validator_id}",
            get(get_validator),
        )
}

/// Resolve a `state_id` to the block root its state is stored under.
///
/// A `0x…` id is a *state* root in this API, and states here are keyed by
/// block root with no reverse index. Rather than return the wrong state, or
/// quietly treat the id as a block root and be right only by coincidence,
/// refuse it and say which ids do work.
fn resolve_state_id(store: &Store, state_id: &str) -> Result<H256, ApiError> {
    match BlockId::parse(state_id)? {
        BlockId::Root(_) => Err(ApiError::NotFound(
            "lookup by state root is not indexed; use head, finalized, justified or a slot",
        )),
        id => Ok(id.resolve_beacon(store)?),
    }
}

/// Load the state a `state_id` names, or the response explaining why not.
pub(crate) fn load(
    store: &Store,
    state_id: &str,
) -> Result<(H256, std::sync::Arc<BeaconState>), ApiError> {
    let root = resolve_state_id(store, state_id)?;
    let state = store
        .get_state(&root)
        .map_err(|_| ApiError::Internal("store read failed"))?
        .ok_or(ApiError::NotFound("state not found"))?;
    Ok((root, state))
}

async fn get_state(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    headers: HeaderMap,
) -> Response {
    let (root, state) = match load(&store, &state_id) {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };
    let fork = state.fork_name();

    let accept = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok());
    // The canonical encodings, not the stored state's: import caches the
    // block's state root in `latest_block_header`, a field the specification
    // leaves zero until the slot moves past the block, and other clients'
    // checkpoint sync checks `hash_tree_root(state)` against the block's
    // `state_root`. Both clear the field only while the state is inside its
    // block's slot, in what they write rather than in a copy of the state,
    // which on mainnet runs to hundreds of megabytes.
    let response = match Encoding::from_accept(accept) {
        Encoding::Ssz => ssz_response(state.to_canonical_ssz()),
        Encoding::Json => crate::json_response(Envelope {
            version: fork.as_str(),
            execution_optimistic: crate::shared::optimistic::block_is_optimistic(&store, root),
            finalized: is_finalized(&store, state.slot()),
            data: state.canonical_json(),
        }),
    };

    with_consensus_version(response, fork)
}

/// `GET /eth/v1/beacon/states/{state_id}/fork`: the `Fork` the state carries,
/// which is what a validator client builds its signing domains from.
async fn get_fork(Path(state_id): Path<String>, State(store): State<Store>) -> Response {
    let (root, state) = match load(&store, &state_id) {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };
    crate::json_response(serde_json::json!({
        "execution_optimistic": crate::shared::optimistic::block_is_optimistic(&store, root),
        "finalized": is_finalized(&store, state.slot()),
        "data": state.fork(),
    }))
}

async fn get_finality_checkpoints(
    Path(state_id): Path<String>,
    State(store): State<Store>,
) -> Response {
    let (root, state) = match load(&store, &state_id) {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };

    // The state's own three checkpoints, not the store's fork-choice view.
    // This endpoint is defined as a read of the state `state_id` names, and
    // the state is the only place a *previous* justified checkpoint is kept
    // at all: the store keeps one justified row and one finalized row.
    crate::json_response(serde_json::json!({
        "execution_optimistic": crate::shared::optimistic::block_is_optimistic(&store, root),
        "finalized": is_finalized(&store, state.slot()),
        "data": {
            "previous_justified": state.previous_justified_checkpoint(),
            "current_justified": state.current_justified_checkpoint(),
            "finalized": state.finalized_checkpoint(),
        }
    }))
}

/// A validator's lifecycle status, as the Beacon API's `ValidatorStatus` names
/// it: the nine fine-grained statuses, each belonging to one of the four
/// coarse ones (`pending`, `active`, `exited`, `withdrawal`) a filter may also
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValidatorStatus {
    PendingInitialized,
    PendingQueued,
    ActiveOngoing,
    ActiveExiting,
    ActiveSlashed,
    ExitedUnslashed,
    ExitedSlashed,
    WithdrawalPossible,
    WithdrawalDone,
}

impl ValidatorStatus {
    /// The status of `validator` as of `epoch`, per the beacon-APIs
    /// validator-status definitions. The cases are tested in epoch order, so
    /// each arm can rely on every earlier one having failed.
    fn of(validator: &Validator, balance: Gwei, epoch: Epoch) -> Self {
        if validator.activation_epoch > epoch {
            return if validator.activation_eligibility_epoch == FAR_FUTURE_EPOCH {
                Self::PendingInitialized
            } else {
                Self::PendingQueued
            };
        }
        if epoch < validator.exit_epoch {
            return if validator.exit_epoch == FAR_FUTURE_EPOCH {
                Self::ActiveOngoing
            } else if validator.slashed {
                Self::ActiveSlashed
            } else {
                Self::ActiveExiting
            };
        }
        if epoch < validator.withdrawable_epoch {
            return if validator.slashed {
                Self::ExitedSlashed
            } else {
                Self::ExitedUnslashed
            };
        }
        if balance == 0 {
            Self::WithdrawalDone
        } else {
            Self::WithdrawalPossible
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::PendingInitialized => "pending_initialized",
            Self::PendingQueued => "pending_queued",
            Self::ActiveOngoing => "active_ongoing",
            Self::ActiveExiting => "active_exiting",
            Self::ActiveSlashed => "active_slashed",
            Self::ExitedUnslashed => "exited_unslashed",
            Self::ExitedSlashed => "exited_slashed",
            Self::WithdrawalPossible => "withdrawal_possible",
            Self::WithdrawalDone => "withdrawal_done",
        }
    }

    /// Whether a `statuses` filter entry selects this status: its own name, or
    /// the coarse status it belongs to.
    fn matches(self, filter: &str) -> bool {
        let name = self.name();
        name == filter || name.split('_').next() == Some(filter)
    }
}

/// A `validator_id`: an index into the registry, or a public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValidatorId {
    Index(ValidatorIndex),
    /// In the registry's in-memory form, which is what it is compared with.
    Pubkey(BlsPubkey),
}

impl ValidatorId {
    /// An index, a 48-byte key, or a 40-byte XMSS key. The last is the form a
    /// PQ registry names a validator by (the specification's `XMSSPubkey`), and
    /// the one Lighthouse's PQ validator client asks by; it is read into the
    /// request form the registry keeps it in, so it matches nothing before PQ.
    /// A 48-byte key is still read as it is: a client may ask for a PQ key in
    /// that request form.
    fn parse(text: &str) -> Result<Self, ApiError> {
        if let Some(hex_digits) = text.strip_prefix("0x") {
            let invalid = |_| ApiError::BadRequest("invalid validator id");
            if hex_digits.len() == 2 * XMSS_PUBKEY_SIZE {
                let mut bytes = [0u8; XMSS_PUBKEY_SIZE];
                hex::decode_to_slice(hex_digits, &mut bytes).map_err(invalid)?;
                return Ok(Self::Pubkey(XmssPubkey(bytes).to_request_key()));
            }
            let mut bytes = [0u8; BLS_PUBKEY_SIZE];
            hex::decode_to_slice(hex_digits, &mut bytes).map_err(invalid)?;
            return Ok(Self::Pubkey(BlsPubkey(bytes)));
        }
        text.parse()
            .map(Self::Index)
            .map_err(|_| ApiError::BadRequest("invalid validator id"))
    }
}

/// A validator's public key as the Beacon API names it: the BLS key, or in a
/// PQ state the 40-byte XMSS key (`Validator.pubkey: XMSSPubkey`).
///
/// A PQ registry keeps each XMSS key in memory in the 48-byte form an
/// execution-layer request names it by (8 zero bytes, then the key; see
/// `containers::pq`). That form is for deposits and requests only: the API
/// answers with the key itself, as Lighthouse and Lodestar do, and a client
/// expecting 40 bytes cannot read the padded form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub(crate) enum ApiPubkey {
    Bls(BlsPubkey),
    Xmss(XmssPubkey),
}

impl ApiPubkey {
    /// `pubkey`, read from `state`'s registry, as the API names it.
    pub(crate) fn of(state: &BeaconState, pubkey: BlsPubkey) -> Self {
        match state {
            BeaconState::Pq(_) => Self::Xmss(XmssPubkey::from_request_key(&pubkey)),
            _ => Self::Bls(pubkey),
        }
    }
}

/// A registry entry as the API renders it: the state's own `Validator`
/// container. A PQ state's is [`pq::Validator`], whose JSON is the
/// specification's (the 40-byte key, then `vrf_root`), not the shared record
/// it keeps in memory.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(untagged)]
enum RegistryEntry<'a> {
    Shared(&'a Validator),
    Pq(&'a pq::Validator),
}

impl<'a> RegistryEntry<'a> {
    /// The fields every fork shares, which status and id matching read.
    fn record(self) -> &'a Validator {
        match self {
            Self::Shared(validator) => validator,
            Self::Pq(validator) => &validator.record,
        }
    }

    /// Every entry of `state`'s registry, in index order.
    fn iter(state: &'a BeaconState) -> Box<dyn Iterator<Item = Self> + 'a> {
        match state {
            BeaconState::Pq(pq_state) => Box::new(pq_state.validators.iter().map(Self::Pq)),
            _ => Box::new(state.iter_validators().map(Self::Shared)),
        }
    }

    /// The entry at `index` in `state`'s registry.
    fn at(state: &'a BeaconState, index: ValidatorIndex) -> Result<Self, ApiError> {
        let found = match state {
            BeaconState::Pq(_) => state.pq_validator(index).map(Self::Pq),
            _ => state.validator(index).map(Self::Shared),
        };
        found.map_err(|_| ApiError::NotFound("validator not found"))
    }
}

/// The body of `POST .../validators`. Both fields are optional, and an absent,
/// `null` or empty one does not filter.
///
/// `null` is spelled out in the Beacon API ("Either or both may be `null` to
/// signal that no filtering on that attribute is desired"), and `default`
/// alone covers only an absent field: serde reads an explicit `null` as the
/// wrong type for a `Vec` and fails the whole body.
#[derive(Debug, Default, Deserialize)]
struct ValidatorsRequest {
    #[serde(default, deserialize_with = "null_as_empty")]
    ids: Vec<String>,
    #[serde(default, deserialize_with = "null_as_empty")]
    statuses: Vec<String>,
}

fn null_as_empty<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Serialize)]
struct ValidatorEntry<'a> {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    index: ValidatorIndex,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    balance: Gwei,
    status: &'static str,
    validator: RegistryEntry<'a>,
}

/// `GET .../validators?id=…&status=…`. Each parameter may repeat, and each
/// value may itself be a comma-separated list.
async fn get_validators(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    let mut request = ValidatorsRequest::default();
    for (key, value) in pairs {
        let values = value.split(',').map(str::to_owned);
        match key.as_str() {
            "id" => request.ids.extend(values),
            "status" => request.statuses.extend(values),
            _ => {}
        }
    }
    validators_response(&store, &state_id, request)
}

/// `POST .../validators`, the form a validator client uses: a long list of
/// public keys does not fit in a query string.
async fn post_validators(
    Path(state_id): Path<String>,
    State(store): State<Store>,
    body: Bytes,
) -> Response {
    let request = if body.is_empty() {
        ValidatorsRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(request) => request,
            Err(_) => return ApiError::BadRequest("invalid request body").into_response(),
        }
    };
    validators_response(&store, &state_id, request)
}

/// The registry entries of the state `state_id` names that match `request`,
/// in registry order. An id naming no validator is omitted rather than failing
/// the request, as the Beacon API specifies.
fn validators_response(store: &Store, state_id: &str, request: ValidatorsRequest) -> Response {
    let filter_ids = !request.ids.is_empty();
    let mut wanted_indices = HashSet::new();
    let mut wanted_pubkeys = HashSet::new();
    for raw in &request.ids {
        match ValidatorId::parse(raw) {
            Ok(ValidatorId::Index(index)) => {
                wanted_indices.insert(index);
            }
            Ok(ValidatorId::Pubkey(pubkey)) => {
                wanted_pubkeys.insert(pubkey);
            }
            Err(err) => return err.into_response(),
        }
    }
    let (root, state) = match load(store, state_id) {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };

    let epoch = compute_epoch_at_slot(state.slot());
    let selected = |index: ValidatorIndex, validator: &Validator| {
        !filter_ids || wanted_indices.contains(&index) || wanted_pubkeys.contains(&validator.pubkey)
    };
    let entries: Vec<ValidatorEntry> = RegistryEntry::iter(&state)
        .zip(state.iter_balances())
        .enumerate()
        .filter(|(index, (validator, _))| selected(*index as ValidatorIndex, validator.record()))
        .map(|(index, (validator, balance))| {
            let status = ValidatorStatus::of(validator.record(), balance, epoch);
            (index as ValidatorIndex, balance, status, validator)
        })
        .filter(|(_, _, status, _)| {
            request.statuses.is_empty()
                || request.statuses.iter().any(|filter| status.matches(filter))
        })
        .map(|(index, balance, status, validator)| ValidatorEntry {
            index,
            balance,
            status: status.name(),
            validator,
        })
        .collect();

    crate::json_response(serde_json::json!({
        "execution_optimistic": crate::shared::optimistic::block_is_optimistic(store, root),
        "finalized": is_finalized(store, state.slot()),
        "data": entries,
    }))
}

/// `GET .../validators/{validator_id}`: one registry entry, by index or by
/// public key, as the `data` object itself rather than a one-element list.
///
/// What a validator client resolves its keys' indices with: Lighthouse calls
/// it once per key and knows no index for a key it gets a 404 for, which
/// leaves that validator unable to take any duty. A key looked up this way is
/// found by one scan of the registry.
async fn get_validator(
    Path((state_id, validator_id)): Path<(String, String)>,
    State(store): State<Store>,
) -> Response {
    match validator_response(&store, &state_id, &validator_id) {
        Ok(body) => crate::json_response(body),
        Err(err) => err.into_response(),
    }
}

fn validator_response(
    store: &Store,
    state_id: &str,
    validator_id: &str,
) -> Result<serde_json::Value, ApiError> {
    let id = ValidatorId::parse(validator_id)?;
    let (root, state) = load(store, state_id)?;
    let index = match id {
        ValidatorId::Index(index) => index,
        ValidatorId::Pubkey(pubkey) => state
            .iter_validators()
            .position(|validator| validator.pubkey == pubkey)
            .ok_or(ApiError::NotFound("validator not found"))?
            as ValidatorIndex,
    };
    let validator = RegistryEntry::at(&state, index)?;
    let balance = state
        .balance(index)
        .map_err(|_| ApiError::Internal("the registry and balances disagree in length"))?;
    let epoch = compute_epoch_at_slot(state.slot());
    let status = ValidatorStatus::of(validator.record(), balance, epoch);
    Ok(serde_json::json!({
        "execution_optimistic": crate::shared::optimistic::block_is_optimistic(store, root),
        "finalized": is_finalized(store, state.slot()),
        "data": ValidatorEntry {
            index,
            balance,
            status: status.name(),
            validator,
        },
    }))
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

    const ANCHOR_SLOT: u64 = 64;

    async fn get(uri: &str, accept: Option<&str>) -> axum::response::Response {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let app = routes().with_state(fixture.store);
        let mut request = Request::builder().uri(uri);
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        app.oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn body_json(response: axum::response::Response) -> serde_json::Value {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    /// Exactly what `bin/ethlambda/src/checkpoint_sync.rs` asks other clients
    /// for, so serving it makes this client checkpoint-syncable from itself.
    #[tokio::test]
    async fn the_finalized_state_comes_back_as_ssz_for_checkpoint_sync() {
        let response = get(
            "/eth/v2/debug/beacon/states/finalized",
            Some("application/octet-stream"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap(),
            crate::SSZ_CONTENT_TYPE
        );
        assert_eq!(
            response.headers().get("eth-consensus-version").unwrap(),
            "phase0"
        );

        // The bytes have to decode back into the state they came from, since
        // checkpoint sync's whole job is to do exactly that.
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let slot = ethlambda_types::beacon::containers::BeaconState::slot_from_ssz(&body)
            .expect("the body is a beacon state");
        assert_eq!(slot, ANCHOR_SLOT);
    }

    #[tokio::test]
    async fn a_state_comes_back_as_json_by_default() {
        let json = body_json(get("/eth/v2/debug/beacon/states/head", None).await).await;
        assert_eq!(json["version"], "phase0");
        assert_eq!(json["data"]["slot"], "65", "integers are quoted");
        assert!(
            json["data"]["genesis_validators_root"]
                .as_str()
                .unwrap()
                .starts_with("0x")
        );
    }

    #[tokio::test]
    async fn a_state_root_id_is_refused_because_states_are_indexed_by_block_root() {
        let id = format!("0x{}", "cd".repeat(32));
        let response = get(&format!("/eth/v2/debug/beacon/states/{id}"), None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let json = body_json(response).await;
        assert!(
            json["message"].as_str().unwrap().contains("state root"),
            "the refusal has to say why, got {}",
            json["message"]
        );
    }

    #[tokio::test]
    async fn finality_checkpoints_report_all_three() {
        let response = get("/eth/v1/beacon/states/head/finality_checkpoints", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;

        for field in ["previous_justified", "current_justified", "finalized"] {
            assert!(
                json["data"][field]["epoch"].is_string(),
                "{field} epoch must be quoted, got {}",
                json["data"][field]["epoch"]
            );
            assert!(
                json["data"][field]["root"]
                    .as_str()
                    .unwrap()
                    .starts_with("0x")
            );
        }
    }

    #[tokio::test]
    async fn the_fork_is_the_one_the_state_carries() {
        let fixture = beacon_fixture(ANCHOR_SLOT);
        let head_state = fixture
            .store
            .get_state(&fixture.head_root)
            .unwrap()
            .unwrap();
        let expected = serde_json::to_value(head_state.fork()).unwrap();

        let response = get("/eth/v1/beacon/states/head/fork", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["data"], expected);
        assert!(
            json["data"]["epoch"].is_string(),
            "the epoch must be quoted"
        );
        assert!(json["execution_optimistic"].is_boolean());
        assert!(json["finalized"].is_boolean());
    }

    #[tokio::test]
    async fn the_finalized_states_fork_is_marked_finalized() {
        let response = get("/eth/v1/beacon/states/finalized/fork", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["finalized"], true);
    }

    /// The same refusal every other state endpoint gives: state roots are not
    /// indexed, so a `0x` id is a 404 rather than a guess.
    #[tokio::test]
    async fn a_fork_by_state_root_is_a_404() {
        let root = format!("0x{}", "ab".repeat(32));
        let response = get(&format!("/eth/v1/beacon/states/{root}/fork"), None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    mod validators {
        use super::*;
        use crate::test_utils::beacon_store_at;
        use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
        use ethlambda_types::beacon::fork::ForkName;

        const COUNT: usize = 8;

        fn app() -> (Router, BeaconState) {
            let state = with_signing_validators_at(ForkName::Fulu, COUNT);
            let (store, _root) = beacon_store_at(state.clone());
            (routes().with_state(store), state)
        }

        async fn post(body: serde_json::Value) -> axum::response::Response {
            let (app, _) = app();
            let request = Request::post("/eth/v1/beacon/states/head/validators")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            app.oneshot(request).await.unwrap()
        }

        fn pubkey_hex(state: &BeaconState, index: usize) -> String {
            format!(
                "0x{}",
                hex::encode(state.validator(index as u64).unwrap().pubkey.0)
            )
        }

        /// What `ethlambda validator` sends: its keys, to learn their indices.
        async fn get_one(validator_id: &str) -> axum::response::Response {
            let (app, _) = app();
            let uri = format!("/eth/v1/beacon/states/head/validators/{validator_id}");
            app.oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap()
        }

        /// What Lighthouse's validator client resolves each key's index with.
        /// The answer is the same entry the list endpoint gives, as an object.
        #[tokio::test]
        async fn one_validator_by_pubkey_or_index_is_the_list_entry() {
            let (_, state) = app();
            let listed = body_json(post(serde_json::json!({ "ids": ["5"] })).await).await;
            let expected = &listed["data"][0];

            for id in [pubkey_hex(&state, 5), "5".to_owned()] {
                let response = get_one(&id).await;
                assert_eq!(response.status(), StatusCode::OK, "{id}");
                let json = body_json(response).await;
                assert_eq!(&json["data"], expected, "{id}");
                assert!(json["execution_optimistic"].is_boolean());
                assert!(json["finalized"].is_boolean());
            }
        }

        /// Unlike the list endpoint, which omits an id naming no validator,
        /// this one has nothing to answer with.
        #[tokio::test]
        async fn one_unknown_validator_is_a_404() {
            let unknown_key = format!("0x{}", "ab".repeat(48));
            for id in [unknown_key, COUNT.to_string()] {
                assert_eq!(get_one(&id).await.status(), StatusCode::NOT_FOUND, "{id}");
            }
        }

        #[tokio::test]
        async fn one_malformed_validator_id_is_a_400() {
            for id in ["0x1234", "not-an-index"] {
                assert_eq!(get_one(id).await.status(), StatusCode::BAD_REQUEST, "{id}");
            }
        }

        #[tokio::test]
        async fn a_pubkey_resolves_to_its_index() {
            let (_, state) = app();
            let json =
                body_json(post(serde_json::json!({ "ids": [pubkey_hex(&state, 5)] })).await).await;
            let data = json["data"].as_array().unwrap();
            assert_eq!(data.len(), 1);
            assert_eq!(data[0]["index"], "5");
            assert_eq!(data[0]["status"], "active_ongoing");
            assert_eq!(data[0]["validator"]["pubkey"], pubkey_hex(&state, 5));
            assert!(data[0]["balance"].is_string(), "integers are quoted");
        }

        /// A `null` filter is the Beacon API's "no filtering on that
        /// attribute", not a malformed body.
        #[tokio::test]
        async fn a_null_filter_does_not_filter() {
            let (_, state) = app();
            let body = serde_json::json!({ "ids": [pubkey_hex(&state, 5)], "statuses": null });
            let response = post(body).await;
            assert_eq!(response.status(), StatusCode::OK);
            let json = body_json(response).await;
            assert_eq!(json["data"].as_array().unwrap().len(), 1);

            let response = post(serde_json::json!({ "ids": null, "statuses": null })).await;
            assert_eq!(response.status(), StatusCode::OK);
            let json = body_json(response).await;
            assert_eq!(json["data"].as_array().unwrap().len(), COUNT);
        }

        #[tokio::test]
        async fn an_unknown_id_is_omitted_not_an_error() {
            let unknown = format!("0x{}", "ab".repeat(48));
            let json =
                body_json(post(serde_json::json!({ "ids": ["2", unknown, "999"] })).await).await;
            let data = json["data"].as_array().unwrap();
            assert_eq!(data.len(), 1);
            assert_eq!(data[0]["index"], "2");
        }

        #[tokio::test]
        async fn no_ids_means_every_validator() {
            let json = body_json(post(serde_json::json!({})).await).await;
            assert_eq!(json["data"].as_array().unwrap().len(), COUNT);
        }

        #[tokio::test]
        async fn a_malformed_id_is_a_400() {
            let response = post(serde_json::json!({ "ids": ["0x1234"] })).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn a_coarse_status_filter_selects_its_fine_statuses() {
            let active = body_json(post(serde_json::json!({ "statuses": ["active"] })).await).await;
            assert_eq!(active["data"].as_array().unwrap().len(), COUNT);
            let exited = body_json(post(serde_json::json!({ "statuses": ["exited"] })).await).await;
            assert!(exited["data"].as_array().unwrap().is_empty());
        }

        #[tokio::test]
        async fn get_takes_repeated_and_comma_separated_ids() {
            let (app, _) = app();
            let request = Request::get("/eth/v1/beacon/states/head/validators?id=1,3&id=4")
                .body(Body::empty())
                .unwrap();
            let json = body_json(app.oneshot(request).await.unwrap()).await;
            let indices: Vec<&str> = json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["index"].as_str().unwrap())
                .collect();
            assert_eq!(indices, ["1", "3", "4"]);
        }

        #[test]
        fn status_follows_the_lifecycle() {
            let epoch = 10;
            let validator = |eligibility, activation, exit, withdrawable, slashed| Validator {
                activation_eligibility_epoch: eligibility,
                activation_epoch: activation,
                exit_epoch: exit,
                withdrawable_epoch: withdrawable,
                slashed,
                ..Default::default()
            };
            let far = FAR_FUTURE_EPOCH;
            let cases = [
                (
                    validator(far, far, far, far, false),
                    0,
                    "pending_initialized",
                ),
                (validator(5, far, far, far, false), 0, "pending_queued"),
                (validator(0, 1, far, far, false), 1, "active_ongoing"),
                (validator(0, 1, 20, 30, false), 1, "active_exiting"),
                (validator(0, 1, 20, 30, true), 1, "active_slashed"),
                (validator(0, 1, 5, 30, false), 1, "exited_unslashed"),
                (validator(0, 1, 5, 30, true), 1, "exited_slashed"),
                (validator(0, 1, 5, 8, false), 1, "withdrawal_possible"),
                (validator(0, 1, 5, 8, false), 0, "withdrawal_done"),
            ];
            for (validator, balance, expected) in cases {
                assert_eq!(
                    ValidatorStatus::of(&validator, balance, epoch).name(),
                    expected
                );
            }
        }
    }

    /// A PQ registry, as the Beacon API names it: the 40-byte XMSS key, not
    /// the 48-byte request form the state keeps it in.
    mod pq_registry {
        use super::*;
        use crate::test_utils::beacon_store_at;
        use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
        use ethlambda_types::beacon::fork::ForkName;

        const COUNT: u64 = 8;

        /// Validator `index`'s XMSS key in [`pq_state`].
        fn key(index: u64) -> XmssPubkey {
            XmssPubkey([index as u8 + 1; XMSS_PUBKEY_SIZE])
        }

        /// A PQ head whose validators each hold their own [`key`], and whose
        /// validator 5 has a VRF root of its own.
        fn pq_state() -> BeaconState {
            let mut state = with_validators_at(ForkName::Pq, COUNT as usize);
            for index in 0..COUNT {
                state.validator_mut(index).unwrap().pubkey = key(index).to_request_key();
            }
            let BeaconState::Pq(pq_state) = &mut state else {
                unreachable!("built at PQ")
            };
            pq_state.validators.get_mut(5).unwrap().vrf_root =
                ethlambda_types::beacon::primitives::VrfRoot([0x77; 40]);
            state.apply_pending_mutations();
            state
        }

        async fn get_json(uri: &str) -> (axum::http::StatusCode, serde_json::Value) {
            let (store, _root) = beacon_store_at(pq_state());
            let request = Request::get(uri).body(Body::empty()).unwrap();
            let response = routes().with_state(store).oneshot(request).await.unwrap();
            let status = response.status();
            (status, body_json(response).await)
        }

        fn hex40(index: u64) -> String {
            format!("0x{}", hex::encode(key(index).0))
        }

        #[tokio::test]
        async fn the_list_names_each_key_in_40_bytes_with_its_vrf_root() {
            let (status, json) = get_json("/eth/v1/beacon/states/head/validators").await;
            assert_eq!(status, StatusCode::OK);
            let data = json["data"].as_array().unwrap();
            assert_eq!(data.len(), COUNT as usize);
            for (index, entry) in data.iter().enumerate() {
                assert_eq!(entry["validator"]["pubkey"], hex40(index as u64));
            }
            assert_eq!(
                data[5]["validator"]["vrf_root"],
                format!("0x{}", "77".repeat(40))
            );
            assert_eq!(data[5]["status"], "active_ongoing");
        }

        /// A 40-byte id is what a PQ client asks by; a client may send the
        /// 48-byte request form instead. Both find the key.
        #[tokio::test]
        async fn a_key_is_found_by_either_width() {
            let request = format!("0x{}", hex::encode(key(5).to_request_key().0));
            for id in [hex40(5), request] {
                let (status, json) =
                    get_json(&format!("/eth/v1/beacon/states/head/validators/{id}")).await;
                assert_eq!(status, StatusCode::OK, "{id}");
                assert_eq!(json["data"]["index"], "5");
                assert_eq!(json["data"]["validator"]["pubkey"], hex40(5));

                let (status, json) =
                    get_json(&format!("/eth/v1/beacon/states/head/validators?id={id}")).await;
                assert_eq!(status, StatusCode::OK, "{id}");
                assert_eq!(json["data"].as_array().unwrap().len(), 1);
                assert_eq!(json["data"][0]["index"], "5");
            }
        }

        #[tokio::test]
        async fn post_deduplicates_mixed_id_forms_and_keeps_registry_order() {
            let (store, _root) = beacon_store_at(pq_state());
            let body = serde_json::json!({
                "ids": [
                    format!("0x{}", hex::encode(key(6).to_request_key().0)),
                    hex40(2),
                    "6",
                    hex40(6),
                    "1",
                    // Keys of both widths no validator holds.
                    format!("0x{}", "ff".repeat(XMSS_PUBKEY_SIZE)),
                    format!("0x{}", "00".repeat(48)),
                ]
            });
            let request = Request::post("/eth/v1/beacon/states/head/validators")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = routes().with_state(store).oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let json = body_json(response).await;
            let indices: Vec<&str> = json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["index"].as_str().unwrap())
                .collect();
            assert_eq!(indices, ["1", "2", "6"]);
        }

        #[tokio::test]
        async fn an_id_of_another_width_is_a_400() {
            for width in [XMSS_PUBKEY_SIZE - 1, XMSS_PUBKEY_SIZE + 1] {
                let id = format!("0x{}", "01".repeat(width));
                let (status, _) =
                    get_json(&format!("/eth/v1/beacon/states/head/validators/{id}")).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{width} bytes");
            }
        }

        /// Before PQ a key is the BLS key it always was, and the registry
        /// entry has no `vrf_root`.
        #[test]
        fn a_key_before_pq_stays_48_bytes() {
            let state = with_validators_at(ForkName::Gloas, 2);
            let pubkey = state.validator(1).unwrap().pubkey;
            assert_eq!(ApiPubkey::of(&state, pubkey), ApiPubkey::Bls(pubkey));
            let entry = serde_json::to_value(RegistryEntry::at(&state, 1).unwrap()).unwrap();
            assert_eq!(entry["pubkey"].as_str().unwrap().len(), 2 + 2 * 48);
            assert!(entry.get("vrf_root").is_none());
        }
    }

    /// `fork_choice::on_block` and `get_forkchoice_store` cache a block's
    /// state root in its post-state's `latest_block_header`, a field the
    /// specification leaves zero until the slot moves past the block. Other
    /// clients' checkpoint sync checks `hash_tree_root(state)` against the
    /// block's `state_root`, so a served state must have the field cleared
    /// while it is inside its block's slot, and kept once it is past it.
    mod header_state_root {
        use super::*;
        use crate::test_utils::{
            beacon_store_at, beacon_store_with_head_block, phase0_beacon_block,
        };
        use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
        use ethlambda_types::beacon::{
            config::Config,
            containers::{BeaconBlockHeader, SignedBeaconBlock, phase0},
            fork::ForkName,
            primitives::HashTreeRoot as _,
        };

        /// A store whose head and finalized block is a block at `fork`'s
        /// state's own slot, with the state carrying that block's state root
        /// in `latest_block_header`, the way import leaves it. Returns the
        /// store, the block's state root and the stored state.
        fn store_with_cached_root(fork: ForkName) -> (Store, H256, BeaconState) {
            let mut state = with_validators_at(fork, 4);
            let slot = state.slot();
            let parent_root = H256::repeat_byte(0x11);
            *state.latest_block_header_mut() = BeaconBlockHeader {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body_root: phase0::BeaconBlockBody::default().hash_tree_root(),
            };
            let state_root = state.hash_tree_root();
            state.latest_block_header_mut().state_root = state_root;

            let mut block = phase0_beacon_block(slot, parent_root);
            let SignedBeaconBlock::Phase0(inner) = &mut block else {
                unreachable!("phase0_beacon_block builds a phase0 block");
            };
            inner.message.state_root = state_root;
            let root = block.message_hash_tree_root();
            assert_eq!(state.latest_block_header().hash_tree_root(), root);

            let store =
                beacon_store_with_head_block(state.clone(), Config::mainnet(), block, root, slot);
            (store, state_root, state)
        }

        async fn send(store: &Store, uri: &str, accept: &str) -> Response {
            let request = Request::get(uri)
                .header("accept", accept)
                .body(Body::empty())
                .unwrap();
            let response = routes()
                .with_state(store.clone())
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            response
        }

        async fn body_bytes(response: Response) -> Bytes {
            response.into_body().collect().await.unwrap().to_bytes()
        }

        fn state_ids(slot: u64) -> [String; 3] {
            ["head".to_owned(), "finalized".to_owned(), slot.to_string()]
        }

        #[tokio::test]
        async fn ssz_inside_the_blocks_slot_is_served_with_the_header_root_cleared() {
            for fork in [ForkName::Phase0, ForkName::Heze] {
                let (store, state_root, stored) = store_with_cached_root(fork);
                for id in state_ids(stored.slot()) {
                    let uri = format!("/eth/v2/debug/beacon/states/{id}");
                    let body =
                        body_bytes(send(&store, &uri, "application/octet-stream").await).await;
                    let served = BeaconState::from_ssz(fork, &body).expect("a state of the fork");

                    assert_eq!(
                        served.latest_block_header().state_root,
                        H256::ZERO,
                        "{fork} {id}"
                    );
                    assert_eq!(served.hash_tree_root(), state_root, "{fork} {id}");
                }
            }
        }

        #[tokio::test]
        async fn json_inside_the_blocks_slot_is_served_with_the_header_root_cleared() {
            let zero = format!("0x{}", "00".repeat(32));
            for fork in [ForkName::Phase0, ForkName::Heze] {
                let (store, _, stored) = store_with_cached_root(fork);
                for id in state_ids(stored.slot()) {
                    let uri = format!("/eth/v2/debug/beacon/states/{id}");
                    let json = body_json(send(&store, &uri, "application/json").await).await;

                    let header = &json["data"]["latest_block_header"];
                    assert_eq!(header["state_root"], zero.as_str(), "{fork} {id}");
                    assert_eq!(header["slot"], stored.slot().to_string(), "{fork} {id}");
                }
            }
        }

        /// The response is built from the stored state without clearing the
        /// root there: `compute_state_root` reads it back, and the next block
        /// writes it into `state_roots`.
        #[tokio::test]
        async fn serving_a_state_leaves_the_stored_one_untouched() {
            let (store, state_root, stored) = store_with_cached_root(ForkName::Heze);
            let uri = "/eth/v2/debug/beacon/states/head";
            send(&store, uri, "application/octet-stream").await;
            send(&store, uri, "application/json").await;

            let head = store.head().expect("a head");
            let after = store.get_state(&head).unwrap().expect("the head state");
            assert_eq!(after.latest_block_header().state_root, state_root);
            assert_eq!(*after, stored);
        }

        /// A checkpoint-synced anchor whose boundary slot was empty: the state
        /// is past its block, and `process_slot` already wrote the block's
        /// real state root into the header. That root is part of the state
        /// and is served as it is.
        #[tokio::test]
        async fn a_state_past_its_blocks_slot_keeps_its_header_root() {
            let filled = H256::repeat_byte(0x33);
            let mut state = with_validators_at(ForkName::Phase0, 4);
            let slot = state.slot();
            let header = state.latest_block_header_mut();
            header.slot = slot - 1;
            header.state_root = filled;
            let (store, _) = beacon_store_at(state);
            let uri = "/eth/v2/debug/beacon/states/finalized";

            let body = body_bytes(send(&store, uri, "application/octet-stream").await).await;
            let served = BeaconState::from_ssz(ForkName::Phase0, &body).expect("a phase0 state");
            assert_eq!(served.latest_block_header().state_root, filled);

            let json = body_json(send(&store, uri, "application/json").await).await;
            let served_root = &json["data"]["latest_block_header"]["state_root"];
            assert_eq!(served_root, format!("0x{}", hex::encode(filled.0)).as_str());
        }
    }

    #[tokio::test]
    async fn a_malformed_id_is_a_400_and_an_absent_one_a_404() {
        assert_eq!(
            get("/eth/v2/debug/beacon/states/nope", None).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            get("/eth/v2/debug/beacon/states/999999", None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }
}
