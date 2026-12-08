//! What the publication endpoints (`POST /eth/v2/beacon/blocks`,
//! `/eth/v2/beacon/blinded_blocks`, `/eth/v1/beacon/execution_payload_envelopes`)
//! share: the `broadcast_validation` levels, the equivocation check at the
//! publication boundary, and how a publish learns whether this node itself
//! went on to import what it broadcast.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use ethlambda_storage::Store;
use ethlambda_types::{
    beacon::primitives::{Slot, ValidatorIndex},
    primitives::H256,
};
use serde::Deserialize;

use super::ApiError;

/// `broadcast_validation`: how much is checked before anything is broadcast.
/// A failure at the requested level is a `400`, and nothing goes out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum BroadcastValidation {
    /// The default: the topic's gossip rules.
    Gossip,
    /// Also every consensus check of the state transition, signatures and
    /// the post-state root included, except the execution payload's
    /// transactions, which are the execution client's.
    Consensus,
    /// Also refuse an object whose proposer has another block for the slot
    /// that this node holds, checked immediately before the broadcast.
    ConsensusAndEquivocation,
}

impl BroadcastValidation {
    pub(crate) fn parse(value: Option<&str>) -> Result<Self, ApiError> {
        match value {
            None | Some("gossip") => Ok(Self::Gossip),
            Some("consensus") => Ok(Self::Consensus),
            Some("consensus_and_equivocation") => Ok(Self::ConsensusAndEquivocation),
            Some(_) => Err(ApiError::BadRequest("invalid broadcast_validation")),
        }
    }
}

/// The query of every publication endpoint.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct BroadcastQuery {
    pub(crate) broadcast_validation: Option<String>,
}

/// Whether `proposer` has a block at `slot` other than `root` that this node
/// holds: an equivocation, if `root` went out too.
///
/// Reads the fork choice's index for that one slot (`Store::block_index_at_slot`),
/// so an unfinalized competitor is found without a scan of the whole index,
/// and decodes only the handful of blocks at the slot.
pub(crate) fn proposer_equivocates(
    store: &Store,
    slot: Slot,
    proposer: ValidatorIndex,
    root: H256,
) -> Result<bool, ApiError> {
    for candidate in store.block_index_at_slot(slot).into_keys() {
        if candidate == root {
            continue;
        }
        let block = store.get_signed_block(&candidate).map_err(|err| {
            tracing::warn!(%err, "Reading a competing block failed");
            ApiError::Internal("store read failed")
        })?;
        if block.is_some_and(|block| block.proposer_index() == proposer) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// How long a publish waits for this node's own import of what it broadcast
/// before answering `202`. A gloas block imports in milliseconds and a fulu
/// one in well under a second with a healthy execution client; past this the
/// import has stalled or failed, which is what `202` says. The broadcast
/// itself is never held back by this: it has gone out before the wait.
#[cfg(not(test))]
const IMPORT_WAIT: Duration = Duration::from_secs(2);
/// Short in tests, whose network double imports nothing.
#[cfg(test)]
const IMPORT_WAIT: Duration = Duration::from_millis(50);

/// How often the wait looks.
const IMPORT_POLL: Duration = Duration::from_millis(20);

/// `200` once `imported` answers yes within [`IMPORT_WAIT`], `202` otherwise:
/// the Beacon API's "broadcast, and integrated into the node's database"
/// against "broadcast, but not integrated".
///
/// The chain actor imports what the network actor hands it after gossiping it
/// (gossip never delivers a node its own messages), with no acknowledgement
/// back to the API, so the answer is read off the store.
pub(crate) async fn import_status(imported: impl Fn() -> bool) -> StatusCode {
    let deadline = Instant::now() + IMPORT_WAIT;
    loop {
        if imported() {
            return StatusCode::OK;
        }
        if Instant::now() >= deadline {
            return StatusCode::ACCEPTED;
        }
        tokio::time::sleep(IMPORT_POLL).await;
    }
}

/// Whether the block at `root` has been imported: its post-state is stored.
pub(crate) fn block_imported(store: &Store, root: H256) -> bool {
    store.has_state(&root).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_levels_parse_and_anything_else_is_a_400() {
        assert_eq!(
            BroadcastValidation::parse(None).unwrap(),
            BroadcastValidation::Gossip
        );
        for (name, level) in [
            ("gossip", BroadcastValidation::Gossip),
            ("consensus", BroadcastValidation::Consensus),
            (
                "consensus_and_equivocation",
                BroadcastValidation::ConsensusAndEquivocation,
            ),
        ] {
            assert_eq!(BroadcastValidation::parse(Some(name)).unwrap(), level);
        }
        assert!(BroadcastValidation::parse(Some("full")).is_err());
        assert!(BroadcastValidation::parse(Some("")).is_err());
    }

    #[tokio::test]
    async fn an_import_seen_in_time_is_a_200_and_none_a_202() {
        assert_eq!(import_status(|| true).await, StatusCode::OK);
        assert_eq!(import_status(|| false).await, StatusCode::ACCEPTED);
    }
}
