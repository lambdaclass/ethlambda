use std::cmp::Ordering;

use axum::{
    Json, Router,
    http::{HeaderValue, StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use ethlambda_storage::Store;
use ethlambda_types::beacon::containers::{BeaconState, SignedBeaconBlock};
use ethlambda_types::primitives::H256;
use libssz::SszEncode;
use tracing::error;

use crate::shared::content::ssz_response;

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route("/lean/v0/health", get(crate::metrics::get_health))
        .route("/lean/v0/states/finalized", get(get_latest_finalized_state))
        .route("/lean/v0/blocks/finalized", get(get_latest_finalized_block))
        .route(
            "/lean/v0/checkpoints/justified",
            get(get_latest_justified_checkpoint),
        )
}

/// `404` when the store holds no state for the finalized checkpoint, `500` when
/// reading the checkpoint or its state fails, the state is not a lean one, or
/// its header does not fit its slot: a damaged data directory gets an error
/// answer, never a panic and never a state no peer could use.
pub(crate) async fn get_latest_finalized_state(
    axum::extract::State(store): axum::extract::State<Store>,
) -> axum::response::Response {
    let state = store
        .latest_finalized()
        .and_then(|finalized| store.get_state(&finalized.root))
        .inspect_err(|err| error!(%err, "Failed to read the finalized state"));
    let state = match state {
        Ok(Some(state)) => state,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    // This endpoint is under the lean `/lean/v0/` surface, so a beacon state
    // here would mean the store's chain tag lied.
    let BeaconState::Lean(state) = state.as_ref() else {
        error!(fork = %state.fork_name(), "The finalized state of a lean store is not a lean state");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut state = state.clone();

    // Serve the canonical state, which keeps checkpoint sync interoperable.
    // `process_block_header` leaves `latest_block_header.state_root` zero for
    // the rest of the block's slot, and `process_slots` fills it in with the
    // real root when the state advances past that slot. The stored state may
    // carry the root filled in early, so it is cleared inside the block's slot;
    // past that slot the filled-in root is part of the canonical state and is
    // served as stored. A header ahead of its state, or a zero root past the
    // block's slot, is a state the state transition never produces.
    let header_slot = state.latest_block_header.slot;
    match state.slot.cmp(&header_slot) {
        Ordering::Equal => state.latest_block_header.state_root = H256::ZERO,
        Ordering::Greater if state.latest_block_header.state_root != H256::ZERO => {}
        Ordering::Greater => {
            error!(
                slot = state.slot,
                header_slot, "The finalized state is past its block with no root for it"
            );
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Ordering::Less => {
            error!(
                slot = state.slot,
                header_slot, "The finalized state's block header is ahead of it"
            );
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    ssz_response(state.to_ssz())
}

pub(crate) async fn get_latest_finalized_block(
    axum::extract::State(store): axum::extract::State<Store>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let finalized = store.latest_finalized().expect("finalized block exists");
    // Genesis has no stored signature; `get_signed_block` synthesizes a
    // placeholder blank proof so this always returns 200.
    match store.get_signed_block(&finalized.root) {
        Ok(Some(SignedBeaconBlock::Lean(block))) => {
            // SSZ unless JSON is asked for by name, which is the opposite of
            // the beacon surface's default and deliberately so:
            // `bin/ethlambda/src/checkpoint_sync.rs` reads these bytes, and
            // other clients' lean checkpoint sync may send no `Accept` at
            // all. Moving the default would break every one of them.
            //
            // Not routed through `Encoding::from_accept` for that same
            // reason: that helper defaults to JSON. The asymmetry is the
            // point, so it is spelled out rather than hidden behind a shared
            // name that means something else here.
            let wants_json = headers
                .get(header::ACCEPT)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.contains("application/json"));

            if wants_json {
                json_response(block)
            } else {
                ssz_response(block.to_ssz())
            }
        }
        // This endpoint is under the lean `/lean/v0/` surface, so a beacon
        // block here would mean the store's chain tag lied.
        Ok(Some(other)) => panic!(
            "lean/v0/blocks/finalized found a {} block in a lean store",
            other.fork_name()
        ),
        Ok(None) => axum::http::StatusCode::NOT_FOUND.into_response(),
        Err(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub(crate) async fn get_latest_justified_checkpoint(
    axum::extract::State(store): axum::extract::State<Store>,
) -> impl IntoResponse {
    let checkpoint = store
        .latest_justified()
        .expect("justified checkpoint exists");
    json_response(checkpoint)
}

pub(crate) fn json_response<T: serde::Serialize>(value: T) -> axum::response::Response {
    let mut response = Json(value).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(crate::JSON_CONTENT_TYPE),
    );
    response
}
