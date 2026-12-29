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
/// Asks both places a held block can be: the blocks parked before import
/// (waiting for a parent or for custody columns), which the store indexes by
/// slot and proposer (`Store::has_pending_competing_block`), and the fork
/// choice's index for that one slot (`Store::block_index_at_slot`), so an
/// unfinalized competitor is found without a scan of the whole index,
/// decoding only the handful of blocks at the slot.
///
/// A `503` when neither holds a competitor but the parked-block index cannot
/// vouch for the slot (its bound dropped keys at or above it, or a row did
/// not read): the check fails closed rather than pass a block it could not
/// check. A `500` when the fork choice's index does not read, for the same
/// reason. A competitor found either way is still the definite answer.
pub(crate) fn proposer_equivocates(
    store: &Store,
    slot: Slot,
    proposer: ValidatorIndex,
    root: H256,
) -> Result<bool, ApiError> {
    let pending_unverifiable = match store.has_pending_competing_block(slot, proposer, root) {
        Ok(true) => return Ok(true),
        Ok(false) => false,
        Err(err) => {
            tracing::warn!(%err, slot, proposer, "Cannot rule out a parked competing block");
            true
        }
    };
    let at_slot = store.block_index_at_slot(slot).map_err(|err| {
        tracing::warn!(%err, "Reading the slot's blocks failed");
        ApiError::Internal("store read failed")
    })?;
    for candidate in at_slot.into_keys() {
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
    if pending_unverifiable {
        return Err(ApiError::ServiceUnavailable(
            "cannot verify equivocation: the parked block index is incomplete for this slot",
        ));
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
    use ethlambda_storage::{
        StorageBackend, StorageReadView, StorageWriteBatch, Table, backend::InMemoryBackend,
    };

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

    /// A competing block parked before import (no `LiveChain` entry) is an
    /// equivocation as much as an admitted one: for its own proposer and
    /// slot, under any root but its own.
    #[test]
    fn a_parked_competing_block_is_an_equivocation() {
        use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
        use ethlambda_types::beacon::{
            containers::{SignedBeaconBlock, electra},
            fork::ForkName,
        };

        let state = with_signing_validators_at(ForkName::Fulu, 64);
        let slot = state.slot() + 1;
        let (mut store, head_root) = crate::test_utils::beacon_store_at(state);
        let proposer = 3;
        let parked = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: proposer,
                parent_root: head_root,
                state_root: H256::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        });
        let parked_root = parked.message_hash_tree_root();
        store.insert_pending_block(parked_root, parked).unwrap();
        assert!(
            store.block_index_at_slot(slot).unwrap().is_empty(),
            "never admitted"
        );

        let ours = H256::repeat_byte(1);
        assert!(proposer_equivocates(&store, slot, proposer, ours).unwrap());
        assert!(!proposer_equivocates(&store, slot, proposer, parked_root).unwrap());
        assert!(!proposer_equivocates(&store, slot, proposer + 1, ours).unwrap());
        assert!(!proposer_equivocates(&store, slot + 1, proposer, ours).unwrap());
    }

    /// Once the parked-block index has dropped a key at or above a slot, no
    /// competitor found there is a `503`, not a pass; a competitor found in
    /// the fork choice's index is still a definite equivocation, and a slot
    /// above the loss still answers.
    #[test]
    fn an_incomplete_parked_index_fails_closed() {
        use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
        use ethlambda_types::beacon::{
            containers::{SignedBeaconBlock, electra},
            fork::ForkName,
        };

        let state = with_signing_validators_at(ForkName::Fulu, 64);
        let first_slot = state.slot() + 1;
        let (mut store, head_root) = crate::test_utils::beacon_store_at(state);
        let proposer = 3;
        let block_at = |slot: Slot| {
            SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
                message: electra::BeaconBlock {
                    slot,
                    proposer_index: proposer,
                    parent_root: head_root,
                    state_root: H256::ZERO,
                    body: electra::BeaconBlockBody::empty(),
                },
                signature: Default::default(),
            })
        };
        // One key more than the store keeps in memory (8192): the lowest
        // slot's gives way.
        for offset in 0..=8192 {
            let block = block_at(first_slot + offset);
            store
                .insert_pending_block(block.message_hash_tree_root(), block)
                .unwrap();
        }

        let ours = H256::repeat_byte(1);
        assert!(matches!(
            proposer_equivocates(&store, first_slot, proposer, ours),
            Err(ApiError::ServiceUnavailable(_))
        ));
        assert!(proposer_equivocates(&store, first_slot + 1, proposer, ours).unwrap());
        assert!(!proposer_equivocates(&store, first_slot + 1, proposer + 1, ours).unwrap());

        let admitted = block_at(first_slot);
        store
            .insert_signed_block(admitted.message_hash_tree_root(), admitted)
            .unwrap();
        assert!(
            proposer_equivocates(&store, first_slot, proposer, ours).unwrap(),
            "a competitor the fork choice holds answers before the 503"
        );
    }

    type BackendError = Box<dyn std::error::Error + Send + Sync>;

    /// A backend whose `LiveChain` scans fail once armed, past their first row,
    /// as a RocksDB iterator does at a block that does not read.
    #[derive(Default)]
    struct FailingScans {
        inner: InMemoryBackend,
        failing: std::sync::atomic::AtomicBool,
    }

    struct FailingScanView<'a> {
        inner: Box<dyn StorageReadView + 'a>,
        failing: bool,
    }

    impl StorageBackend for FailingScans {
        fn begin_read(&self) -> Result<Box<dyn StorageReadView + '_>, BackendError> {
            Ok(Box::new(FailingScanView {
                inner: self.inner.begin_read()?,
                failing: self.failing.load(std::sync::atomic::Ordering::SeqCst),
            }))
        }

        fn begin_write(&self) -> Result<Box<dyn StorageWriteBatch + 'static>, BackendError> {
            self.inner.begin_write()
        }
    }

    impl StorageReadView for FailingScanView<'_> {
        fn read(
            &self,
            table: Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> Result<(), BackendError>,
        ) -> Result<bool, BackendError> {
            self.inner.read(table, key, read_fn)
        }

        fn prefix_iterator(
            &self,
            table: Table,
            prefix: &[u8],
        ) -> Result<
            Box<dyn Iterator<Item = Result<ethlambda_storage::StorageEntry, BackendError>> + '_>,
            BackendError,
        > {
            let rows = self.inner.prefix_iterator(table, prefix)?;
            if !self.failing || table != Table::LiveChain {
                return Ok(rows);
            }
            let failure = std::iter::once(Err(BackendError::from("the scan failed")));
            Ok(Box::new(rows.take(1).chain(failure)))
        }

        fn first_at_or_after(
            &self,
            table: Table,
            key: &[u8],
        ) -> Result<Option<ethlambda_storage::StorageEntry>, BackendError> {
            self.inner.first_at_or_after(table, key)
        }
    }

    /// A slot whose blocks do not all read cannot be cleared of a competing
    /// one: a `500`, and no broadcast, rather than a pass on the rows before the
    /// one that failed.
    #[test]
    fn a_slot_whose_blocks_do_not_read_is_not_cleared_of_equivocation() {
        use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
        use ethlambda_types::beacon::{config::Config, fork::ForkName};

        let backend = std::sync::Arc::new(FailingScans::default());
        let state = with_signing_validators_at(ForkName::Fulu, 64);
        let slot = state.slot();
        let (store, head_root) = crate::test_utils::beacon_store_with_config_on(
            backend.clone(),
            state,
            Config::mainnet(),
        );
        let nobodys = 63;
        assert!(!proposer_equivocates(&store, slot, nobodys, head_root).unwrap());

        backend
            .failing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            proposer_equivocates(&store, slot, nobodys, head_root),
            Err(ApiError::Internal(_))
        ));
    }

    #[tokio::test]
    async fn an_import_seen_in_time_is_a_200_and_none_a_202() {
        assert_eq!(import_status(|| true).await, StatusCode::OK);
        assert_eq!(import_status(|| false).await, StatusCode::ACCEPTED);
    }
}
