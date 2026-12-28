//! Dropping beacon blocks and execution payload envelopes nobody may ask for
//! any more: the once-an-epoch run that prunes what is past the config's
//! `block_history_cutoff`. What a prune deletes and what it must spare is
//! [`Store::prune_block_history_before`]'s.

use std::ops::Range;

use ethlambda_state_transition::beacon::fork_choice;
use ethlambda_storage::Store;
use ethlambda_types::beacon::preset;
use tracing::{error, info};

use crate::BlockChainServer;

/// How many slots of block history one run prunes at most, and how many of
/// them go in one write batch.
const MAX_PRUNED_SLOTS_PER_RUN: u64 = 4096;
const PRUNED_SLOTS_PER_BATCH: u64 = 256;

/// One run of the block history prune: up to [`MAX_PRUNED_SLOTS_PER_RUN`]
/// slots below `cutoff`, oldest first, each batch committed on its own.
fn prune_block_history(store: &Store, cutoff: u64) {
    let mut pruned: Option<Range<u64>> = None;
    for _ in 0..MAX_PRUNED_SLOTS_PER_RUN / PRUNED_SLOTS_PER_BATCH {
        match store.prune_block_history_before(cutoff, PRUNED_SLOTS_PER_BATCH) {
            Ok(Some(batch)) => {
                let start = pruned.map_or(batch.start, |pruned| pruned.start);
                pruned = Some(start..batch.end);
            }
            Ok(None) => break,
            Err(err) => {
                error!(%err, cutoff, "Failed to prune block history");
                break;
            }
        }
    }
    if let Some(pruned) = pruned {
        info!(
            from_slot = pruned.start,
            below_slot = pruned.end,
            cutoff,
            "Pruned beacon blocks and envelopes past the retention window"
        );
    }
}

impl BlockChainServer {
    /// Once an epoch, start dropping the beacon blocks and envelopes past the
    /// window peers must serve (`Config::block_history_cutoff`), unless the
    /// node was told to keep them (`--history archive`).
    ///
    /// On the blocking pool, since finding the blocks reads a row for each:
    /// the store holds the cutoff below everything finality still needs, and
    /// serializes this with a backfill writing history, so nothing here waits
    /// for it.
    /// A run takes [`MAX_PRUNED_SLOTS_PER_RUN`] slots at most, in smaller
    /// batches. An epoch's own 32 slots are all there is to do normally; a
    /// backlog (the first run over an old directory, or the gloas fork, which
    /// cuts mainnet's window by 83 days) goes over many epochs, so neither
    /// the reads nor RocksDB's compaction of what they free comes at once.
    pub(crate) fn prune_block_history_past_retention(&mut self) {
        if !self.store.prunes_block_history() {
            return;
        }
        let config = self.store.config();
        let current_slot = fork_choice::get_current_slot(&self.store, &config);
        let epoch = current_slot / preset::slots_per_epoch();
        if let Some((last_epoch, run)) = &self.block_history_prune
            && (*last_epoch == epoch || !run.is_finished())
        {
            return;
        }
        let cutoff = config.block_history_cutoff(current_slot);
        let store = self.store.clone();
        let run = tokio::task::spawn_blocking(move || prune_block_history(&store, cutoff));
        self.block_history_prune = Some((epoch, run));
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::{config::Config, fork::ForkName};

    use crate::tests::{beacon_server, beacon_store_with_config};

    /// The actor starts a run only when told to prune, once an epoch.
    #[tokio::test]
    async fn a_run_starts_once_an_epoch_and_never_in_archive_mode() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let mut server = beacon_server(beacon_store_with_config(0, 0, config));

        server.prune_block_history_past_retention();
        assert!(server.block_history_prune.is_none(), "archive");

        server.store.set_prunes_block_history(true);
        server.prune_block_history_past_retention();
        let (epoch, run) = server.block_history_prune.take().expect("a run started");
        assert_eq!(epoch, 0);
        run.await.expect("the run ends");

        server.block_history_prune = Some((0, tokio::spawn(async {})));
        let first = server.block_history_prune.as_ref().unwrap().1.id();
        server.prune_block_history_past_retention();
        let still = server.block_history_prune.as_ref().unwrap().1.id();
        assert_eq!(first, still, "one run an epoch");
    }
}
