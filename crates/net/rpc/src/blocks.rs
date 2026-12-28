use axum::{
    Router,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
};
use ethlambda_storage::{Error, Store};
use ethlambda_types::primitives::H256;
use serde_json::json;

use crate::json_response;

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route("/lean/v0/blocks/{block_id}", get(get_block))
        .route("/lean/v0/blocks/{block_id}/header", get(get_block_header))
}

/// `GET /lean/v0/blocks/:block_id` — returns the block as JSON.
///
/// `block_id` can be a `0x`-prefixed 32-byte hex root or a decimal slot.
pub(crate) async fn get_block(
    Path(block_id): Path<String>,
    State(store): State<Store>,
) -> impl IntoResponse {
    let root = match resolve_block_id(&store, &block_id) {
        Ok(root) => root,
        Err(err) => return err.into_response(),
    };

    match admitted(&store, &root, Store::get_block) {
        Ok(Some(block)) => json_response(block),
        Ok(None) => BlockIdError::NotFound.into_response(),
        Err(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// `GET /lean/v0/blocks/:block_id/header` — returns the block header as JSON.
pub(crate) async fn get_block_header(
    Path(block_id): Path<String>,
    State(store): State<Store>,
) -> impl IntoResponse {
    let root = match resolve_block_id(&store, &block_id) {
        Ok(root) => root,
        Err(err) => return err.into_response(),
    };

    match admitted(&store, &root, Store::get_block_header) {
        Ok(Some(header)) => json_response(header),
        Ok(None) => BlockIdError::NotFound.into_response(),
        Err(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// What `read` finds under `root`, or `None` for a block that was never
/// imported: a caller chooses the root, and a block parked for its parent is
/// stored before anything has checked it ([`Store::has_admitted_block`]).
fn admitted<T>(
    store: &Store,
    root: &H256,
    read: impl FnOnce(&Store, &H256) -> Result<Option<T>, Error>,
) -> Result<Option<T>, Error> {
    if !store.has_admitted_block(root)? {
        return Ok(None);
    }
    read(store, root)
}

/// Resolve a `block_id` (hex root or decimal slot) into a block root.
///
/// Slot lookups use the head state's `historical_block_hashes`, so only
/// canonical blocks are reachable by slot — blocks on side forks must be
/// addressed by their root.
fn resolve_block_id(store: &Store, block_id: &str) -> Result<H256, BlockIdError> {
    if block_id.starts_with("0x") {
        H256::from_hex_str(block_id).map_err(|_| BlockIdError::Invalid)
    } else if block_id.chars().all(|c| c.is_ascii_digit()) {
        let slot: u64 = block_id.parse().map_err(|_| BlockIdError::Invalid)?;
        resolve_slot(store, slot)
    } else {
        Err(BlockIdError::Invalid)
    }
}

fn resolve_slot(store: &Store, slot: u64) -> Result<H256, BlockIdError> {
    let head_state = store.head_state();
    let root = head_state
        .historical_block_hashes
        .get(slot as usize)
        .ok_or(BlockIdError::NotFound)?;
    if root.is_zero() {
        return Err(BlockIdError::NotFound);
    }
    Ok(*root)
}

#[derive(Debug)]
enum BlockIdError {
    Invalid,
    NotFound,
}

impl IntoResponse for BlockIdError {
    fn into_response(self) -> axum::response::Response {
        let (status, message) = match self {
            BlockIdError::Invalid => (StatusCode::BAD_REQUEST, "invalid block_id"),
            BlockIdError::NotFound => (StatusCode::NOT_FOUND, "block not found"),
        };
        let mut response = json_response(json!({ "error": message }));
        *response.status_mut() = status;
        response
    }
}
