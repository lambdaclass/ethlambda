//! What each canonical block's proposer earned, kept once the Beacon API has
//! computed it: additive rows in `Table::Metadata` under
//! `beacon_api/v1/rewards/block/<root>`.
//!
//! Computing one replays the block on its parent's post-state, which finality
//! prunes, so a row kept while that state is here is what answers for the
//! block afterwards. A block never changes under its root, so a row never goes
//! stale, and one exists only for a block somebody asked about.

use ethlambda_types::primitives::H256;

use crate::{Store, Table, api::StorageReadViewExt as _, error::Error};

const BLOCK_REWARDS: &[u8] = b"beacon_api/v1/rewards/block/";

/// A block's proposer and what each kind of operation earned it, in Gwei.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredBlockRewards {
    pub proposer_index: u64,
    pub attestations: u64,
    pub sync_aggregate: u64,
    pub proposer_slashings: u64,
    pub attester_slashings: u64,
}

impl StoredBlockRewards {
    fn encode(&self) -> Vec<u8> {
        [
            self.proposer_index,
            self.attestations,
            self.sync_aggregate,
            self.proposer_slashings,
            self.attester_slashings,
        ]
        .map(u64::to_be_bytes)
        .concat()
    }

    /// `None` unless `bytes` is exactly one row.
    fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; 40] = bytes.try_into().ok()?;
        let (values, _) = bytes.as_chunks::<8>();
        let [
            proposer_index,
            attestations,
            sync_aggregate,
            proposer_slashings,
            attester_slashings,
        ] = values
        else {
            return None;
        };
        Some(Self {
            proposer_index: u64::from_be_bytes(*proposer_index),
            attestations: u64::from_be_bytes(*attestations),
            sync_aggregate: u64::from_be_bytes(*sync_aggregate),
            proposer_slashings: u64::from_be_bytes(*proposer_slashings),
            attester_slashings: u64::from_be_bytes(*attester_slashings),
        })
    }
}

pub(crate) fn block_rewards_key(root: &H256) -> Vec<u8> {
    [BLOCK_REWARDS, &root.0].concat()
}

impl Store {
    /// The rewards kept for the block at `root`.
    ///
    /// A failed read and a row that does not decode are errors, never a
    /// `None`.
    pub fn block_rewards(&self, root: &H256) -> Result<Option<StoredBlockRewards>, Error> {
        let view = self.backend_ref().begin_read().map_err(Error::Storage)?;
        match view
            .read_with(
                Table::Metadata,
                &block_rewards_key(root),
                StoredBlockRewards::decode,
            )
            .map_err(Error::Storage)?
        {
            Some(Some(rewards)) => Ok(Some(rewards)),
            Some(None) => Err(Error::CorruptIndex(format!("block rewards {root}"))),
            None => Ok(None),
        }
    }

    /// Keeps `rewards` for the block at `root`.
    pub fn put_block_rewards(
        &self,
        root: &H256,
        rewards: &StoredBlockRewards,
    ) -> Result<(), Error> {
        let mut batch = self.backend_ref().begin_write().map_err(Error::Storage)?;
        batch
            .put_batch(
                Table::Metadata,
                vec![(block_rewards_key(root), rewards.encode())],
            )
            .map_err(Error::Storage)?;
        batch.commit().map_err(Error::Storage)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{StorageBackend, backend::InMemoryBackend};
    use ethlambda_types::{beacon::config::Config, checkpoint::Checkpoint};

    #[test]
    fn rewards_come_back_as_they_were_kept_and_a_corrupt_row_is_an_error() {
        let backend = Arc::new(InMemoryBackend::new());
        let root = H256::repeat_byte(1);
        let anchor = Checkpoint { root, slot: 0 };
        let store = Store::init_beacon(backend.clone(), 0, Config::mainnet(), root, anchor, 0);
        let rewards = StoredBlockRewards {
            proposer_index: 1,
            attestations: u64::MAX,
            sync_aggregate: 3,
            proposer_slashings: 4,
            attester_slashings: 5,
        };
        assert_eq!(store.block_rewards(&root).unwrap(), None);
        store.put_block_rewards(&root, &rewards).unwrap();
        assert_eq!(store.block_rewards(&root).unwrap(), Some(rewards));

        for len in [0, 39, 41] {
            let mut batch = backend.begin_write().unwrap();
            batch
                .put_batch(
                    Table::Metadata,
                    vec![(block_rewards_key(&root), vec![0; len])],
                )
                .unwrap();
            batch.commit().unwrap();
            assert!(store.block_rewards(&root).is_err(), "{len} bytes");
        }
    }
}
