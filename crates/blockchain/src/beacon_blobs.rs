//! Data columns from this node's own execution client (`engine_getBlobsV2`).
//!
//! The flow below is a fulu block's; a gloas envelope waiting on its columns
//! takes the same path from the engine call on (see "Gloas" below).
//!
//! A fulu block held for its custody columns (see
//! `BlockChainServer::hold_block_for_columns`) is usually answered by gossip
//! within a fraction of a second. When it is not, the execution client may
//! already hold every blob the block commits to, since the transactions that
//! carry them went through its pool first. This module asks it once and turns
//! the answer into the custody columns still missing.
//!
//! # Flow
//!
//! ```text
//! hold (first time, recent block) -> spawn_fetch
//!   task:          engine_getBlobsV2(versioned hashes)      1 s ceiling
//!     null / error -> count, give up (gossip and peer asks carry on)
//!     every blob   -> spawn_blocking:
//!                       block imported meanwhile?  -> stop
//!                       custody columns still missing, none? -> stop
//!                       cells + sidecars
//!                       the chain checks, KZG included (check_built)
//!                     check_data_column_sidecars(.., ExecutionLayer)
//!   p2p: records the columns as seen, publishes the new ones on their
//!        subnets, forwards them to the chain actor, which stores them and
//!        releases the held block
//! ```
//!
//! # Why it is shaped this way
//!
//! - **Spec basis.** Fulu `p2p-interface.md`, "Distributed blob publishing
//!   using blobs retrieved from local execution-layer client": honest nodes
//!   SHOULD query `engine_getBlobsV2` as soon as they receive a valid
//!   `beacon_block` or `data_column_sidecar` from gossip, convert a complete
//!   answer to data columns and import them as if received on gossip. This
//!   node asks on the first data-availability hold of a block at most
//!   [`MAX_ASK_AGE_SLOTS`] behind the clock, whether the block came from
//!   gossip or a by-root answer, once its proposer signature verifies against
//!   its parent's state (see [`signed_by_its_proposer`]); it does not yet ask
//!   when a sidecar arrives. Hence the hand-over to p2p rather than a direct
//!   store write: publishing on subscribed subnets and updating the
//!   anti-equivocation cache are MUSTs, and p2p owns both.
//! - **Recent blocks only.** The specification's trigger is gossip, so the
//!   tip. Range sync holds older blocks by the batch, and asking for each
//!   would be an unbounded fan-out of prechecks on the chain actor, engine
//!   calls and cell computations, for blocks whose columns peers are already
//!   being asked for (see [`MAX_ASK_AGE_SLOTS`]).
//! - **One attempt.** The call races gossip delivery of the same columns, the
//!   specification's own timeout for the method is 1 s, and a retry after the
//!   engine ladder's backoff would land after that race is decided. A miss
//!   leaves the block to gossip and the per-slot peer asks, which is where it
//!   was anyway. (The execution client can learn a blob a moment later, since
//!   blob transactions keep arriving in its pool; a later ask is not useless,
//!   just not worth the delay.)
//! - **V2, not V3.** V3 answers partially, but a column needs one cell from
//!   every blob, so a partial blob set builds no complete column and this node
//!   has no partial-column assembly.
//! - **Checked like a fetched column.** The specification lets a node skip
//!   verifying blobs from its own execution client, but this node does not:
//!   the built sidecars go through the same chain checks a fetched column does
//!   ([`check_built`]), KZG proofs included, before anything is published or
//!   stored. Two things depend on it. The proposer precheck below cannot name
//!   the expected proposer for a slot past its parent's lookahead, while the
//!   chain checks advance the parent's state to find out. And every row in
//!   `DataColumns` is one this node verified: a column stored here keeps every
//!   other copy of it out (`AlreadyStored`), and block import trusts the stored
//!   columns, so a wrong blob or proof taken on trust would either stop the
//!   block for good or import it on data nobody checked. The cost is one KZG
//!   batch over the custody columns, on the blocking pool. See
//!   `docs/spec_deviations.md`.
//! - **Gloas: on the envelope's hold.** From gloas on, data availability
//!   moves from the block to the payload envelope, and gloas keeps fulu's rule
//!   unchanged. So the ask fires when an envelope is first held for its
//!   sampled columns (`BlockChainServer::ask_execution_client_for_columns`),
//!   with the bid's commitments, under the same age bound and budget, and
//!   without the proposer precheck: its block has imported by then. The
//!   sidecars are gloas's, named by the block ([`spawn_gloas_fetch`]).
//!
//! The cell computation is CPU-heavy, so it runs on tokio's blocking pool: off
//! the async runtime and off the chain actor, which only ever sees the
//! finished columns, through p2p.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use ethlambda_engine::{BlobAndProofV2, EngineClient};
use ethlambda_network_api::{BlockChainToP2PRef, SidecarOrigin};
use ethlambda_state_transition::beacon::data_columns;
use ethlambda_state_transition::beacon::fork_choice;
use ethlambda_state_transition::beacon::gloas_block_production::gloas_data_column_sidecars;
use ethlambda_state_transition::beacon::gossip::column::{self, ChainPrechecks, ChainVerdict};
use ethlambda_state_transition::beacon::gossip::{IgnoreReason, Outcome};
use ethlambda_state_transition::beacon::precheck::{Reference, precheck_block};
use ethlambda_state_transition::beacon::stf::deneb::kzg_commitment_to_versioned_hash;
use ethlambda_storage::Store;
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::containers::{DataColumnSidecar, SignedBeaconBlock, deneb, electra};
use ethlambda_types::beacon::preset::CELLS_PER_EXT_BLOB;
use ethlambda_types::beacon::primitives::{KzgCommitment, KzgProof};
use ethlambda_types::primitives::H256;
use ethlambda_types::time::unix_now_ms;
use tracing::{debug, error, info, warn};

use crate::metrics;

/// How many slots behind the store's clock a held block may be and still have
/// the execution client asked for its blobs.
///
/// Wide enough for what the specification's trigger covers (a block gossip
/// delivered in its own slot or late) and for a by-root answer filling in a
/// parent missed a slot or two back. Range sync is what it cuts off: every
/// block that delivers is older than the slot it arrives in, a catch-up holds
/// them by the batch, and asking for each would cost a parent-state read and
/// a BLS verification on the chain actor ([`signed_by_its_proposer`]), an
/// engine round trip, and on a hit a cell computation, all unbounded. Such a
/// block's columns are asked of peers at once (`hold_block_for_columns`), so
/// it does not wait for a redrive either way. How often the execution client
/// would still hold an older block's blobs is not measured.
pub(crate) const MAX_ASK_AGE_SLOTS: u64 = 4;

/// Whether a held block at `slot` is recent enough, at `current_slot`, to ask
/// the execution client about (see [`MAX_ASK_AGE_SLOTS`]).
pub(crate) fn recent_enough_to_ask(slot: u64, current_slot: u64) -> bool {
    slot.saturating_add(MAX_ASK_AGE_SLOTS) >= current_slot
}

/// How many held blocks of one slot may be considered for an execution-client
/// ask, counting every block whose precheck runs, not only those that pass it.
///
/// [`MAX_ASK_AGE_SLOTS`] bounds which slots qualify, not how many blocks: a
/// peer answering by root can hand the actor any number of distinct roots for
/// a recent slot, each costing a BLS verification on the chain actor
/// ([`signed_by_its_proposer`]) and, past the parent's lookahead (where any
/// registered validator's signature passes the precheck), an engine call, a
/// cell computation and a parent-state advance in [`check_built`]. An honest
/// slot has one block, two when its proposer equivocates; the rest is room for
/// a forged one arriving first. A copy whose signature fails never reaches
/// the hold (the import's `precheck_before_waiting` refuses it), so "forged"
/// here means a block past the lookahead signed by a validator that is not
/// the slot's proposer. Once a slot's budget is spent its blocks are left to
/// gossip and the peer asks, which is where a miss leaves them anyway.
pub(crate) const MAX_ASKS_PER_SLOT: u8 = 4;

/// How many execution-client asks may be in flight at once, from the engine
/// call through the cell computation and the chain checks on the blocking
/// pool. A hold finding them all taken does not ask.
pub(crate) const MAX_ASKS_IN_FLIGHT: usize = 4;

/// The admission limits on execution-client asks ([`MAX_ASKS_PER_SLOT`],
/// [`MAX_ASKS_IN_FLIGHT`]), owned by the chain actor.
#[derive(Debug, Default)]
pub(crate) struct AskBudget {
    /// Asks admitted per block slot, for slots still inside
    /// [`MAX_ASK_AGE_SLOTS`].
    per_slot: BTreeMap<u64, u8>,
    in_flight: Arc<AtomicUsize>,
}

impl AskBudget {
    /// Admit one ask for a held block at `slot`, spending one of that slot's
    /// [`MAX_ASKS_PER_SLOT`] and taking an in-flight slot that is released
    /// when the returned permit drops. `None` when either is exhausted.
    ///
    /// Called before the precheck, so a block that fails it still spends its
    /// slot's budget: that is what bounds the BLS verifications.
    pub(crate) fn admit(&mut self, slot: u64, current_slot: u64) -> Option<AskPermit> {
        let oldest = current_slot.saturating_sub(MAX_ASK_AGE_SLOTS);
        self.per_slot = self.per_slot.split_off(&oldest);
        let asked = self.per_slot.entry(slot).or_default();
        if *asked >= MAX_ASKS_PER_SLOT {
            metrics::inc_engine_get_blobs_skipped("slot_budget");
            return None;
        }
        let taken = self
            .in_flight
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_ASKS_IN_FLIGHT).then_some(n + 1)
            });
        if taken.is_err() {
            metrics::inc_engine_get_blobs_skipped("in_flight");
            return None;
        }
        *asked += 1;
        Some(AskPermit(Arc::clone(&self.in_flight)))
    }
}

/// One in-flight execution-client ask; releases its slot on drop.
#[derive(Debug)]
pub(crate) struct AskPermit(Arc<AtomicUsize>);

impl Drop for AskPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Whether a held block may have its columns built from the execution
/// client's blobs: its proposer signature, and the rest of
/// [`precheck_block`]'s rules, hold against its parent's post-state.
///
/// A filter, not the guard: [`check_built`] runs every chain check on the
/// built columns before they leave this module, and is what keeps a forged
/// header out of p2p's seen cache and off the wire. This only saves asking the
/// execution client, and computing cells, for a block whose signature already
/// fails here. The chain actor's import runs the same check before any hold
/// (`BlockChainServer::precheck_before_waiting`), so a block the node holds
/// has passed it once already and this repeats it; it still guards a direct
/// caller of `hold_block_for_columns`.
///
/// It cannot catch everything [`check_built`] does: past the parent state's
/// proposer lookahead, [`precheck_block`] checks the signature against the
/// key of whichever validator the block names, not that this validator is the
/// slot's proposer.
///
/// The parent has a post-state whenever the import reaches a hold; a hold
/// without one is not asked about.
pub(crate) fn signed_by_its_proposer(
    store: &Store,
    block: &SignedBeaconBlock,
    block_root: H256,
) -> bool {
    let slot = block.slot();
    let Some(parent_state) = store
        .get_state(&block.parent_root())
        .expect("DB read should succeed")
    else {
        debug!(
            %slot,
            block_root = %ShortRoot(&block_root.0),
            "Not asking the execution client for blobs: the block's parent has no post-state"
        );
        return false;
    };
    let config = store.config();
    let parent_state = match fork_choice::block_judging_state(
        store,
        block,
        block.parent_root(),
        parent_state,
        &config,
    ) {
        Ok(state) => state,
        Err(err) => {
            warn!(%slot, %err, "Could not advance a PQ block's parent state across the upgrade");
            return false;
        }
    };
    precheck_block(block, block_root, Reference::Parent(&parent_state), &config)
        .inspect_err(|err| {
            let proposer = block.proposer_index();
            warn!(
                %slot,
                proposer,
                block_root = %ShortRoot(&block_root.0),
                %err,
                "Not asking the execution client for blobs: the block fails its precheck"
            )
        })
        .is_ok()
}

/// What an ask builds columns for.
enum Source {
    /// A fulu block held for its custody columns: its sidecars carry its
    /// signed header and inclusion proof.
    Fulu(Box<electra::SignedBeaconBlock>),
    /// A gloas block whose envelope waits on its sampled columns: its sidecars
    /// name the block, and their commitments are its bid's.
    Gloas(Vec<KzgCommitment>),
}

impl Source {
    fn versioned_hashes(&self) -> Vec<H256> {
        match self {
            Self::Fulu(block) => block
                .message
                .body
                .blob_kzg_commitments
                .iter()
                .map(kzg_commitment_to_versioned_hash)
                .collect(),
            Self::Gloas(commitments) => commitments
                .iter()
                .map(kzg_commitment_to_versioned_hash)
                .collect(),
        }
    }

    /// The sidecars of `missing` built from the execution client's answer,
    /// unverified, or why the answer does not fit the block.
    fn build(
        &self,
        slot: u64,
        block_root: H256,
        entries: Vec<BlobAndProofV2>,
        missing: &[u64],
    ) -> Result<Vec<DataColumnSidecar>, String> {
        let mut proofs: Vec<KzgProof> = Vec::with_capacity(entries.len() * CELLS_PER_EXT_BLOB);
        let mut blobs = Vec::with_capacity(entries.len());
        for entry in entries {
            blobs.push(entry.blob);
            proofs.extend(entry.proofs);
        }
        match self {
            Self::Fulu(block) => {
                let blobs = blobs
                    .into_iter()
                    .map(deneb::Blob::try_from)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| "a blob has the wrong size".to_string())?;
                let sidecars = data_columns::unverified_sidecars(block, &blobs, &proofs, missing)
                    .map_err(|err| err.to_string())?;
                Ok(sidecars.into_iter().map(DataColumnSidecar::Fulu).collect())
            }
            // Builds every column, since computing a blob's cells computes
            // them all, and keeps the missing ones.
            Self::Gloas(_) => {
                let sidecars = gloas_data_column_sidecars(block_root, slot, &blobs, &proofs)
                    .map_err(|err| err.to_string())?;
                Ok(sidecars
                    .into_iter()
                    .filter(|sidecar| missing.contains(&sidecar.index))
                    .map(DataColumnSidecar::Gloas)
                    .collect())
            }
        }
    }
}

/// Ask the execution client for a held fulu block's blobs on a task of its
/// own, and hand the custody columns built from them to the p2p layer.
pub(crate) fn spawn_fetch(
    engine: EngineClient,
    p2p: BlockChainToP2PRef,
    store: Store,
    block: electra::SignedBeaconBlock,
    block_root: H256,
    custody_columns: Vec<u64>,
    permit: AskPermit,
) {
    let slot = block.message.slot;
    let source = Source::Fulu(Box::new(block));
    tokio::spawn(fetch_and_publish(
        engine,
        p2p,
        store,
        source,
        slot,
        block_root,
        custody_columns,
        permit,
    ));
}

/// [`spawn_fetch`] for a gloas block whose envelope waits on its sampled
/// columns: `commitments` are its bid's.
///
/// No proposer precheck: an envelope is held for columns only once its block
/// has imported (and its own signature has verified), so the block's
/// signature already has. The built columns still go through every chain
/// check before they leave this module.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_gloas_fetch(
    engine: EngineClient,
    p2p: BlockChainToP2PRef,
    store: Store,
    commitments: Vec<KzgCommitment>,
    slot: u64,
    block_root: H256,
    sampled_columns: Vec<u64>,
    permit: AskPermit,
) {
    tokio::spawn(fetch_and_publish(
        engine,
        p2p,
        store,
        Source::Gloas(commitments),
        slot,
        block_root,
        sampled_columns,
        permit,
    ));
}

/// `permit` is held until the blocking work ends, so it bounds the cell
/// computation and the chain checks too, not only the engine call.
#[allow(clippy::too_many_arguments)]
async fn fetch_and_publish(
    engine: EngineClient,
    p2p: BlockChainToP2PRef,
    store: Store,
    source: Source,
    slot: u64,
    block_root: H256,
    custody_columns: Vec<u64>,
    permit: AskPermit,
) {
    let versioned_hashes = source.versioned_hashes();

    let started = Instant::now();
    let answer = engine.get_blobs_v2(&versioned_hashes).await;
    metrics::observe_engine_get_blobs_duration(started.elapsed());

    let entries = match answer {
        Err(err) => {
            debug!(%slot, block_root = %ShortRoot(&block_root.0), %err, "engine_getBlobsV2 failed");
            metrics::inc_engine_get_blobs("error");
            return;
        }
        Ok(None) => {
            debug!(%slot, block_root = %ShortRoot(&block_root.0), "Execution client is missing blobs for the block");
            metrics::inc_engine_get_blobs("miss");
            return;
        }
        Ok(Some(entries)) => {
            metrics::inc_engine_get_blobs("hit");
            entries
        }
    };

    let blob_count = entries.len();
    let work = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // A fulu block imported while the execution client answered (gossip
        // completed it first) has nothing left to supply. A gloas block is
        // imported before its envelope waits on columns, so only the missing
        // columns below say whether anything is left.
        if matches!(source, Source::Fulu(_)) {
            match store.has_state(&block_root) {
                Ok(false) => {}
                Ok(true) => return None,
                Err(err) => {
                    error!(%slot, block_root = %ShortRoot(&block_root.0), %err, "Failed to check whether a held block was imported");
                    return None;
                }
            }
        }
        let present = match store.data_column_indices_for(slot, &block_root) {
            Ok(present) => present,
            Err(err) => {
                error!(%slot, block_root = %ShortRoot(&block_root.0), %err, "Failed to read a held block's stored data columns");
                return None;
            }
        };
        let missing: Vec<u64> = custody_columns
            .iter()
            .copied()
            .filter(|index| !present.contains(index))
            .collect();
        if missing.is_empty() {
            return None;
        }

        let converted = Instant::now();
        let sidecars = match source.build(slot, block_root, entries, &missing) {
            Ok(sidecars) => sidecars,
            Err(err) => {
                warn!(%slot, block_root = %ShortRoot(&block_root.0), %err, "Execution client's blobs do not fit the block");
                return None;
            }
        };
        metrics::observe_engine_blobs_to_columns(converted.elapsed());
        let checked = check_built(
            &store,
            slot,
            block_root,
            sidecars,
            BuiltColumns::ExecutionLayer,
        );
        Some(checked.kept)
    })
    .await;

    let sidecars = match work {
        Ok(Some(sidecars)) if !sidecars.is_empty() => sidecars,
        Ok(_) => return,
        Err(err) => {
            error!(%slot, block_root = %ShortRoot(&block_root.0), %err, "Blob-to-column task failed");
            return;
        }
    };

    let columns = sidecars.len();
    if let Err(err) = p2p.check_data_column_sidecars(sidecars, SidecarOrigin::ExecutionLayer) {
        error!(%slot, %err, "Failed to hand execution-client columns to P2P");
        return;
    }

    info!(
        %slot,
        block_root = %ShortRoot(&block_root.0),
        blobs = blob_count,
        columns,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "Built data columns from the execution client's blobs"
    );
}

/// Where the sidecars [`check_built`] judges were built: what their refusals
/// are counted and logged under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BuiltColumns {
    /// From the execution client's blobs (`engine_getBlobsV2`).
    ExecutionLayer,
    /// Rebuilt from half of the block's stored columns
    /// (`beacon_reconstruction`).
    Reconstruction,
}

impl BuiltColumns {
    fn count_refused(self, reason: &str) {
        match self {
            Self::ExecutionLayer => metrics::inc_engine_blob_columns_refused(reason),
            Self::Reconstruction => metrics::inc_reconstructed_columns_refused(reason),
        }
    }

    fn source(self) -> &'static str {
        match self {
            Self::ExecutionLayer => "the execution client's blobs",
            Self::Reconstruction => "reconstruction",
        }
    }
}

/// The built `sidecars` that pass every chain check a fetched column gets
/// ([`column::chain_checks`]'s rules, in the two stages p2p runs them for one
/// block: [`ChainPrechecks`], then the KZG proofs, in sub-batches verified in
/// parallel).
///
/// That is the structure, the clock and finality, `AlreadyStored`, the signed
/// header (parent state, slot order, signature, the expected proposer, past
/// the lookahead by advancing the parent's state), finalized ancestry, the
/// inclusion proof, and the cells against the block's commitments. The
/// sidecars all carry one signed header, so the header is judged once.
///
/// A refusal drops the column and is counted by reason, under `built`'s own
/// counter (`lean_engine_blob_columns_refused_total` for the execution
/// client's, `lean_reconstructed_columns_refused_total` for reconstruction's).
/// `AlreadyStored` is not a refusal: gossip or a peer answer stored that
/// column while the columns were being built, which is the race either source
/// loses at times. Anything else is a block whose header does not hold (a
/// forged or wrong-proposer block that got past the precheck), an execution
/// client whose blobs or proofs do not match the block, or a rebuilt column
/// that does not verify, and none of it may reach p2p's seen cache, the wire
/// or `DataColumns`.
///
/// A column dropped as `Ignore(Internal)` (a store read that failed, such as
/// the parent state's) or `Ignore(Overloaded)` (the store already rebuilding
/// or advancing as many states for such checks as it allows) was not judged,
/// so [`CheckedBuilt::retry`] says the same columns may pass a later check.
pub(crate) fn check_built(
    store: &Store,
    slot: u64,
    block_root: H256,
    sidecars: Vec<DataColumnSidecar>,
    built: BuiltColumns,
) -> CheckedBuilt {
    let mut prechecks = ChainPrechecks::new(store, unix_now_ms());
    let mut refused: Vec<ChainVerdict> = Vec::new();
    let mut pending = Vec::with_capacity(sidecars.len());
    for sidecar in sidecars {
        match prechecks.check(&sidecar) {
            Ok(kzg) => pending.push((sidecar, kzg)),
            Err(verdict) => refused.push(verdict),
        }
    }

    // Up to a supernode's whole block of columns: verified in sub-batches
    // across rayon's pool rather than in one batch on this thread.
    let verdicts = {
        let items: Vec<_> = pending
            .iter()
            .map(|(sidecar, kzg)| (sidecar, kzg))
            .collect();
        column::kzg_verdicts_in_parallel(&items)
    };
    let mut kept = Vec::with_capacity(pending.len());
    for ((sidecar, _), verdict) in pending.into_iter().zip(verdicts) {
        match verdict {
            ChainVerdict::Keep => kept.push(sidecar),
            verdict => refused.push(verdict),
        }
    }
    summarize_built(slot, block_root, kept, &refused, built)
}

/// What [`check_built`] came to, from the sidecars that passed and the
/// verdicts of the ones that did not: the refusals counted and logged, and
/// whether a later attempt may get the refused ones through.
fn summarize_built(
    slot: u64,
    block_root: H256,
    kept: Vec<DataColumnSidecar>,
    refused: &[ChainVerdict],
    built: BuiltColumns,
) -> CheckedBuilt {
    let stored_meanwhile = ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::AlreadyStored));
    for verdict in refused
        .iter()
        .filter(|&&verdict| verdict != stored_meanwhile)
    {
        let reason = match verdict {
            ChainVerdict::Drop(outcome) => outcome.labels().1,
            // The parent has a post-state whenever a block is held, so this
            // is not expected; counted rather than asserted.
            ChainVerdict::AwaitParent(_) | ChainVerdict::Keep => "await_parent",
        };
        built.count_refused(reason);
    }
    if let Some(verdict) = refused.iter().find(|&&verdict| verdict != stored_meanwhile) {
        warn!(
            %slot,
            block_root = %ShortRoot(&block_root.0),
            ?verdict,
            refused = refused.len(),
            kept = kept.len(),
            source = built.source(),
            "The chain checks refused columns built here; not publishing them"
        );
    }
    CheckedBuilt {
        retry: refused.iter().any(left_unjudged),
        kept,
    }
}

/// Whether `verdict` dropped a column for this node's own state rather than
/// for anything about the column: a store read that failed (`Internal`), or
/// the store's bound on cold state rebuilds or checkpoint advances being
/// reached (`Overloaded`). Neither judged the column, so building it again
/// may get it through.
fn left_unjudged(verdict: &ChainVerdict) -> bool {
    matches!(
        verdict,
        ChainVerdict::Drop(Outcome::Ignore(
            IgnoreReason::Internal | IgnoreReason::Overloaded
        ))
    )
}

/// What [`check_built`] kept, and whether any column was dropped for a
/// failure that may pass.
#[derive(Debug, PartialEq)]
pub(crate) struct CheckedBuilt {
    /// The sidecars that passed every check.
    pub(crate) kept: Vec<DataColumnSidecar>,
    /// Some sidecar was dropped as `Ignore(Internal)` or
    /// `Ignore(Overloaded)`: a read failed, or the store was at its bound on
    /// state rebuilds or advances, before it could be judged, so building it
    /// again may get it through.
    pub(crate) retry: bool,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use ethlambda_engine::{EngineClient, JwtSecret};
    use ethlambda_state_transition::beacon::kzg;
    use ethlambda_types::beacon::containers::SignedBeaconBlock;
    use ethlambda_types::beacon::primitives::KzgCommitment;
    use ethlambda_types::primitives::HashTreeRoot as _;
    use libssz_types::SszList;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;
    use crate::import_timing::ImportTimings;
    use crate::tests::{bare_block, bare_state, beacon_server_recording, beacon_store, fulu_block};
    use ethlambda_state_transition::beacon::helpers::test_state;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::constants::DOMAIN_BEACON_PROPOSER;
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::preset::{self, BYTES_PER_BLOB};
    use ethlambda_types::beacon::signing::{
        compute_domain, compute_epoch_at_slot, compute_signing_root,
    };

    /// `beacon_store(0, 0)` whose anchor, the parent of every block here, has
    /// a post-state registering validator 0 under the key [`sign`] uses, so a
    /// signed block passes the precheck a hold runs before it asks the
    /// execution client.
    fn store_with_keyed_parent() -> Store {
        store_with_keyed_parent_of(1)
    }

    /// [`store_with_keyed_parent`] with `count` validators, each registered
    /// under the key [`sign`] uses for its index.
    fn store_with_keyed_parent_of(count: usize) -> Store {
        let mut store = beacon_store(0, 0);
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, keyed_parent_state(count))
            .expect("insert");
        store
    }

    /// `bare_state` with `count` validators keyed as [`sign`] signs.
    fn keyed_parent_state(count: usize) -> ethlambda_types::beacon::containers::BeaconState {
        let keyed = test_state::with_signing_validators_at(ForkName::Phase0, count);
        let mut state = bare_state();
        for index in 0..count {
            let validator = keyed.validator(index as u64).expect("keyed").clone();
            state
                .push_validator(validator, preset::MAX_EFFECTIVE_BALANCE)
                .expect("the validators fit the registry");
        }
        state.apply_pending_mutations();
        state
    }

    /// `block` signed by validator 0, its proposer, under the mainnet fork
    /// schedule `beacon_store` runs on.
    fn sign(block: SignedBeaconBlock) -> SignedBeaconBlock {
        sign_under(block, &Config::mainnet())
    }

    /// [`sign`] under `config`'s fork schedule.
    fn sign_under(mut block: SignedBeaconBlock, config: &Config) -> SignedBeaconBlock {
        let fork_version =
            config.fork_version(config.fork_at_epoch(compute_epoch_at_slot(block.slot())));
        // `bare_state`'s genesis validators root.
        let domain = compute_domain(DOMAIN_BEACON_PROPOSER, fork_version, H256::ZERO);
        let signing_root = compute_signing_root(block.message_hash_tree_root(), domain);
        let SignedBeaconBlock::Fulu(inner) = &mut block else {
            unreachable!("these tests build fulu blocks");
        };
        inner.signature = test_state::sign_for(inner.message.proposer_index as usize, signing_root);
        block
    }

    /// A blob whose every field element is below the BLS modulus.
    fn blob_bytes(seed: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; BYTES_PER_BLOB];
        for (i, element) in bytes.chunks_mut(32).enumerate() {
            element[1] = seed;
            element[2] = i as u8;
            element[3] = (i >> 8) as u8;
        }
        bytes
    }

    /// The `result` of an `engine_getBlobsV2` answer for `blobs`, with real
    /// cell proofs.
    fn answer_for(blobs: &[Vec<u8>]) -> String {
        answer_with_proofs_of(blobs, blobs)
    }

    /// An answer carrying `blobs`, each with the cell proofs of the blob at the
    /// same position in `proofs_from`: [`answer_for`] when the two are equal,
    /// a well-shaped answer with wrong proofs otherwise.
    fn answer_with_proofs_of(blobs: &[Vec<u8>], proofs_from: &[Vec<u8>]) -> String {
        let entries: Vec<String> = blobs
            .iter()
            .zip(proofs_from)
            .map(|(blob, proof_blob)| {
                let (_, proofs) = kzg::compute_cells_and_kzg_proofs(proof_blob).unwrap();
                let proofs: Vec<String> = proofs
                    .iter()
                    .map(|proof| format!("\"0x{}\"", hex::encode(proof.0)))
                    .collect();
                format!(
                    r#"{{"blob":"0x{}","proofs":[{}]}}"#,
                    hex::encode(blob),
                    proofs.join(",")
                )
            })
            .collect();
        format!("[{}]", entries.join(","))
    }

    /// A loopback JSON-RPC server answering every request with `result`, and
    /// counting them.
    async fn mock_engine(result: String) -> (EngineClient, Arc<AtomicUsize>) {
        let requests = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let addr = listener.local_addr().expect("bound address");
        let counter = Arc::clone(&requests);
        let payload = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let counter = Arc::clone(&counter);
                let payload = payload.clone();
                tokio::spawn(async move {
                    let mut pending: Vec<u8> = Vec::new();
                    loop {
                        let (head_end, body_len) = loop {
                            if let Some(end) =
                                pending.windows(4).position(|window| window == b"\r\n\r\n")
                            {
                                let head = String::from_utf8_lossy(&pending[..end]).to_lowercase();
                                let len = head
                                    .lines()
                                    .find_map(|line| line.strip_prefix("content-length:"))
                                    .and_then(|value| value.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                break (end + 4, len);
                            }
                            let mut chunk = [0u8; 16 * 1024];
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => pending.extend_from_slice(&chunk[..read]),
                            }
                        };
                        while pending.len() < head_end + body_len {
                            let mut chunk = [0u8; 16 * 1024];
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(read) => pending.extend_from_slice(&chunk[..read]),
                            }
                        }
                        pending.drain(..head_end + body_len);
                        counter.fetch_add(1, Ordering::SeqCst);

                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                            payload.len()
                        );
                        if socket.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let client = EngineClient::new(format!("http://{addr}"), JwtSecret::new([0x0f; 32]))
            .expect("a client");
        (client, requests)
    }

    /// A fulu block at slot 1 committing to each of `blobs`, signed by its
    /// proposer.
    fn block_committing_to(blobs: &[Vec<u8>]) -> SignedBeaconBlock {
        block_by(0, blobs)
    }

    /// [`block_committing_to`], naming `proposer` and signed by its key.
    fn block_by(proposer: u64, blobs: &[Vec<u8>]) -> SignedBeaconBlock {
        let mut block = fulu_block(H256::ZERO, 1, 0);
        let commitments: Vec<KzgCommitment> = blobs
            .iter()
            .map(|blob| kzg::blob_to_kzg_commitment(blob).unwrap())
            .collect();
        let SignedBeaconBlock::Fulu(inner) = &mut block else {
            unreachable!("fulu_block builds a fulu block");
        };
        inner.message.proposer_index = proposer;
        inner.message.body.blob_kzg_commitments = SszList::try_from(commitments).unwrap();
        sign(block)
    }

    const CUSTODY: [u64; 3] = [0, 5, 77];

    /// Polls until `RecordingP2P` has a hand-over, or a few seconds pass.
    async fn wait_for_hand_over(p2p: &crate::tests::RecordingP2P) {
        for _ in 0..100 {
            if !p2p.checks.lock().unwrap().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn a_full_answer_hands_over_exactly_the_custody_columns() {
        let blobs = vec![blob_bytes(1), blob_bytes(2)];
        let block = block_committing_to(&blobs);
        let root = block.message_hash_tree_root();
        let (engine, requests) = mock_engine(answer_for(&blobs)).await;
        let (mut server, p2p) = beacon_server_recording(store_with_keyed_parent());
        server.engine = Some(engine);
        server.custody_columns = CUSTODY.to_vec();

        server.hold_block_for_columns(block.clone(), 1, ImportTimings::default());
        wait_for_hand_over(&p2p).await;

        let checks = p2p.checks.lock().unwrap();
        assert_eq!(checks.len(), 1, "one hand-over");
        assert_eq!(
            *p2p.check_origins.lock().unwrap(),
            vec![ethlambda_network_api::SidecarOrigin::ExecutionLayer]
        );
        let indices: Vec<u64> = checks[0]
            .iter()
            .map(|sidecar| match sidecar {
                DataColumnSidecar::Fulu(sidecar) => sidecar.index,
                DataColumnSidecar::Gloas(_) => panic!("a fulu block yields fulu sidecars"),
            })
            .collect();
        assert_eq!(indices, CUSTODY.to_vec());
        for sidecar in checks[0].iter() {
            let DataColumnSidecar::Fulu(sidecar) = sidecar else {
                unreachable!()
            };
            let header = &sidecar.signed_block_header.message;
            assert_eq!(header.slot, block.slot());
            assert_eq!(header.parent_root, block.parent_root());
            assert_eq!(header.hash_tree_root(), root);
            assert_eq!(sidecar.column.len(), blobs.len());
        }
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    /// A supernode holding half of a signed fulu block's columns rebuilds the
    /// other half under the block's own header, commitments and inclusion
    /// proof, and they pass every chain check, the signature and the KZG
    /// proofs included, before p2p gets them.
    #[tokio::test]
    async fn a_supernode_rebuilds_half_a_fulu_blocks_columns() {
        let blobs = vec![blob_bytes(21), blob_bytes(22)];
        // Fulu from genesis, so a stored row at slot 1 reads back as the fulu
        // sidecar it is, and the block is signed under fulu's fork version.
        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let mut store = crate::tests::beacon_store_with_config(0, 0, config.clone());
        store
            .insert_signed_block(H256::ZERO, bare_block(0, H256::repeat_byte(0xcc)))
            .expect("insert");
        store
            .insert_state(H256::ZERO, keyed_parent_state(1))
            .expect("insert");
        let mut block = fulu_block(H256::ZERO, 1, 0);
        let SignedBeaconBlock::Fulu(inner) = &mut block else {
            unreachable!("fulu_block builds a fulu block");
        };
        inner.message.body.blob_kzg_commitments = SszList::try_from(
            blobs
                .iter()
                .map(|blob| kzg::blob_to_kzg_commitment(blob).unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let block = sign_under(block, &config);
        let SignedBeaconBlock::Fulu(inner) = &block else {
            unreachable!("fulu_block builds a fulu block");
        };
        let typed: Vec<deneb::Blob> = blobs
            .iter()
            .map(|blob| deneb::Blob::try_from(blob.clone()).unwrap())
            .collect();
        let proofs = proofs_of(&blobs);
        let all: Vec<DataColumnSidecar> = data_columns::verified_sidecars(inner, &typed, &proofs)
            .expect("every proof verifies")
            .into_iter()
            .map(DataColumnSidecar::Fulu)
            .collect();
        let (mut server, p2p) = beacon_server_recording(store);
        server.custody_columns = (0..128).collect();

        let held: Vec<DataColumnSidecar> = all.iter().take(64).cloned().collect();
        server.store_checked_columns(held).await;
        wait_for_hand_over(&p2p).await;

        let checks = p2p.checks.lock().unwrap();
        assert_eq!(checks.len(), 1, "one hand-over");
        assert_eq!(checks[0], all[64..].to_vec());
        assert_eq!(
            *p2p.check_origins.lock().unwrap(),
            vec![ethlambda_network_api::SidecarOrigin::Reconstruction]
        );
    }

    #[tokio::test]
    async fn a_stored_custody_column_is_not_handed_over_again() {
        let blobs = vec![blob_bytes(3)];
        let block = block_committing_to(&blobs);
        let root = block.message_hash_tree_root();
        let (engine, _requests) = mock_engine(answer_for(&blobs)).await;
        let (mut server, p2p) = beacon_server_recording(store_with_keyed_parent());
        server.engine = Some(engine);
        server.custody_columns = CUSTODY.to_vec();
        server
            .store
            .put_data_column_sidecar(block.slot(), &root, 0, vec![1])
            .unwrap();

        server.hold_block_for_columns(block, 1, ImportTimings::default());
        wait_for_hand_over(&p2p).await;

        let checks = p2p.checks.lock().unwrap();
        assert_eq!(checks.len(), 1);
        let indices: Vec<u64> = checks[0]
            .iter()
            .map(|sidecar| match sidecar {
                DataColumnSidecar::Fulu(sidecar) => sidecar.index,
                DataColumnSidecar::Gloas(_) => panic!("a fulu block yields fulu sidecars"),
            })
            .collect();
        assert_eq!(indices, vec![5, 77]);
    }

    #[tokio::test]
    async fn a_null_answer_hands_nothing_over() {
        let blobs = vec![blob_bytes(4)];
        let block = block_committing_to(&blobs);
        let (engine, requests) = mock_engine("null".to_string()).await;
        let (mut server, p2p) = beacon_server_recording(store_with_keyed_parent());
        server.engine = Some(engine);
        server.custody_columns = CUSTODY.to_vec();

        server.hold_block_for_columns(block, 1, ImportTimings::default());
        for _ in 0..40 {
            if requests.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(requests.load(Ordering::SeqCst), 1, "the engine was asked");
        assert!(p2p.checks.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn without_an_engine_nothing_is_asked_or_handed_over() {
        let blobs = vec![blob_bytes(5)];
        let block = block_committing_to(&blobs);
        let (mut server, p2p) = beacon_server_recording(store_with_keyed_parent());
        server.custody_columns = CUSTODY.to_vec();

        server.hold_block_for_columns(block, 1, ImportTimings::default());
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert!(p2p.checks.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_second_hold_of_the_same_root_does_not_ask_again() {
        let blobs = vec![blob_bytes(6)];
        let block = block_committing_to(&blobs);
        let (engine, requests) = mock_engine("null".to_string()).await;
        let (mut server, _p2p) = beacon_server_recording(store_with_keyed_parent());
        server.engine = Some(engine);
        server.custody_columns = CUSTODY.to_vec();

        server.hold_block_for_columns(block.clone(), 1, ImportTimings::default());
        for _ in 0..40 {
            if requests.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        server.hold_block_for_columns(block, 1, ImportTimings::default());
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    /// A block imported while the execution client answered (gossip
    /// completed it first): the answer is a hit, but the re-check before the
    /// build finds the block's state and nothing is built or handed over.
    #[tokio::test]
    async fn a_hit_for_a_block_imported_meanwhile_hands_nothing_over() {
        let blobs = vec![blob_bytes(8)];
        let block = block_committing_to(&blobs);
        let root = block.message_hash_tree_root();
        let mut store = beacon_store(0, 0);
        store
            .insert_signed_block(root, block.clone())
            .expect("insert");
        store.insert_state(root, bare_state()).expect("insert");
        let SignedBeaconBlock::Fulu(inner) = block else {
            unreachable!("fulu_block builds a fulu block");
        };
        let (engine, requests) = mock_engine(answer_for(&blobs)).await;
        let p2p = Arc::new(crate::tests::RecordingP2P::default());

        let permit = AskBudget::default()
            .admit(1, 1)
            .expect("an empty budget admits");
        let slot = inner.message.slot;
        fetch_and_publish(
            engine,
            p2p.clone(),
            store,
            Source::Fulu(Box::new(inner)),
            slot,
            root,
            CUSTODY.to_vec(),
            permit,
        )
        .await;

        assert_eq!(requests.load(Ordering::SeqCst), 1, "the engine was asked");
        assert!(p2p.checks.lock().unwrap().is_empty());
    }

    /// A gloas block whose envelope waits on columns: the answer becomes the
    /// sampled columns still missing, gloas-shaped (named by the block, no
    /// header), checked against the bid's commitments, and handed to p2p.
    #[tokio::test]
    async fn a_gloas_hit_hands_over_the_missing_sampled_columns() {
        use ethlambda_types::beacon::containers::gloas;

        let blobs = vec![blob_bytes(11), blob_bytes(12)];
        let commitments: Vec<KzgCommitment> = blobs
            .iter()
            .map(|blob| kzg::blob_to_kzg_commitment(blob).unwrap())
            .collect();
        let mut block = gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot: 1,
                proposer_index: 0,
                parent_root: H256::ZERO,
                state_root: H256::ZERO,
                body: Default::default(),
            },
            signature: Default::default(),
        };
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.blob_kzg_commitments = commitments.clone().try_into().unwrap();
        let root = H256::repeat_byte(0x9a);
        let mut store = beacon_store(0, 0);
        store
            .insert_pending_block(root, SignedBeaconBlock::Gloas(block))
            .expect("insert");
        store
            .insert_state(root, test_state::with_validators_at(ForkName::Gloas, 1))
            .expect("insert");
        // Column 5 arrived already, so only 0 and 77 are built.
        let stored = gloas_data_column_sidecars(root, 1, &blobs, &proofs_of(&blobs))
            .expect("columns")
            .swap_remove(5);
        store
            .put_data_column(&DataColumnSidecar::Gloas(stored))
            .expect("store column 5");
        let (engine, requests) = mock_engine(answer_for(&blobs)).await;
        let p2p = Arc::new(crate::tests::RecordingP2P::default());
        let permit = AskBudget::default()
            .admit(1, 1)
            .expect("an empty budget admits");

        fetch_and_publish(
            engine,
            p2p.clone(),
            store,
            Source::Gloas(commitments),
            1,
            root,
            CUSTODY.to_vec(),
            permit,
        )
        .await;

        assert_eq!(requests.load(Ordering::SeqCst), 1);
        let checks = p2p.checks.lock().unwrap();
        assert_eq!(checks.len(), 1, "one hand-over");
        let handed: Vec<(u64, H256, usize)> = checks[0]
            .iter()
            .map(|sidecar| match sidecar {
                DataColumnSidecar::Gloas(sidecar) => (
                    sidecar.index,
                    sidecar.beacon_block_root,
                    sidecar.column.len(),
                ),
                DataColumnSidecar::Fulu(_) => panic!("a gloas block yields gloas sidecars"),
            })
            .collect();
        assert_eq!(handed, vec![(0, root, 2), (77, root, 2)]);
    }

    /// The flattened cell proofs of `blobs`, as a `getBlobsV2` answer carries
    /// them.
    fn proofs_of(blobs: &[Vec<u8>]) -> Vec<KzgProof> {
        blobs
            .iter()
            .flat_map(|blob| kzg::compute_cells_and_kzg_proofs(blob).unwrap().1.to_vec())
            .collect()
    }

    /// A block more than `MAX_ASK_AGE_SLOTS` behind the clock (range sync's)
    /// is not asked about; one exactly that far behind still is.
    #[tokio::test]
    async fn only_a_recent_block_is_asked_about() {
        let at_the_edge = block_committing_to(&[blob_bytes(9)]);
        let too_old = block_committing_to(&[blob_bytes(10)]);
        let (engine, requests) = mock_engine("null".to_string()).await;
        let (mut server, _p2p) = beacon_server_recording(store_with_keyed_parent());
        server.engine = Some(engine);
        server.custody_columns = CUSTODY.to_vec();

        let edge = at_the_edge.slot() + MAX_ASK_AGE_SLOTS;
        server.hold_block_for_columns(too_old, edge + 1, ImportTimings::default());
        server.hold_block_for_columns(at_the_edge, edge, ImportTimings::default());
        for _ in 0..40 {
            if requests.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "only the block at the edge of the window was asked about"
        );
    }

    /// An execution client whose proofs do not match its blobs (here, each
    /// blob answered with another blob's proofs): the answer has the right
    /// shape and the precheck passes, but the KZG batch refuses every built
    /// column, so nothing reaches p2p's seen cache, the wire or `DataColumns`.
    #[tokio::test]
    async fn columns_with_wrong_proofs_are_not_handed_over() {
        let blobs = vec![blob_bytes(11), blob_bytes(12)];
        let block = block_committing_to(&blobs);
        // Not another `blob_bytes`: two of those differ by the same constant
        // in every field element, and a cell proof does not change when a
        // constant is added to the polynomial, so their proofs coincide.
        let scrambled = |seed: u8| -> Vec<u8> {
            let mut bytes = blob_bytes(seed);
            for element in bytes.chunks_mut(32) {
                element[2] = element[2].wrapping_mul(7);
            }
            bytes
        };
        let wrong = answer_with_proofs_of(&blobs, &[scrambled(11), scrambled(12)]);
        assert_ne!(wrong, answer_for(&blobs), "the proofs differ");
        let (engine, requests) = mock_engine(wrong).await;
        let (mut server, p2p) = beacon_server_recording(store_with_keyed_parent());
        server.engine = Some(engine);
        server.custody_columns = CUSTODY.to_vec();

        server.hold_block_for_columns(block, 1, ImportTimings::default());
        for _ in 0..40 {
            if requests.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;

        assert_eq!(requests.load(Ordering::SeqCst), 1, "the engine was asked");
        assert!(p2p.checks.lock().unwrap().is_empty());
    }

    /// A block past its parent state's proposer lookahead (a phase0 parent has
    /// none), naming a validator that is not the slot's proposer and signed by
    /// that validator's own key. The precheck can only check the signature
    /// there, so it passes and the execution client is asked; the chain checks
    /// advance the parent's state, find the real proposer, and refuse every
    /// column. The slot's real proposer's block, from the same blobs, is
    /// handed over.
    #[tokio::test]
    async fn a_block_from_the_wrong_proposer_past_the_lookahead_is_not_handed_over() {
        let config = Config::mainnet();
        let mut advanced = keyed_parent_state(2);
        ethlambda_state_transition::beacon::stf::process_slots(&mut advanced, 1, &config)
            .expect("advance to slot 1");
        let proposer =
            ethlambda_state_transition::beacon::helpers::accessors::get_beacon_proposer_index(
                &advanced,
            )
            .expect("a proposer for slot 1");
        let impostor = 1 - proposer;

        for (named, handed_over) in [(impostor, false), (proposer, true)] {
            let blobs = vec![blob_bytes(15)];
            let block = block_by(named, &blobs);
            let (engine, requests) = mock_engine(answer_for(&blobs)).await;
            let (mut server, p2p) = beacon_server_recording(store_with_keyed_parent_of(2));
            server.engine = Some(engine);
            server.custody_columns = CUSTODY.to_vec();

            server.hold_block_for_columns(block, 1, ImportTimings::default());
            if handed_over {
                wait_for_hand_over(&p2p).await;
            } else {
                for _ in 0..40 {
                    if requests.load(Ordering::SeqCst) > 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }

            assert_eq!(
                requests.load(Ordering::SeqCst),
                1,
                "the precheck let validator {named}'s block through to the engine"
            );
            assert_eq!(
                !p2p.checks.lock().unwrap().is_empty(),
                handed_over,
                "validator {named}'s columns handed over"
            );
        }
    }

    /// A slot's budget is spent by every admitted ask, whatever its precheck
    /// says, and frees up only as the slot leaves the age window; the
    /// in-flight cap frees up as permits drop.
    #[test]
    fn the_ask_budget_bounds_asks_per_slot_and_in_flight() {
        let mut budget = AskBudget::default();
        let held: Vec<AskPermit> = (0..MAX_ASKS_IN_FLIGHT)
            .map(|i| budget.admit(10 + i as u64, 10).expect("room in flight"))
            .collect();
        assert!(budget.admit(20, 20).is_none(), "every in-flight slot taken");
        drop(held);

        for _ in 0..MAX_ASKS_PER_SLOT {
            let _ = budget.admit(30, 30).expect("room in the slot");
        }
        assert!(budget.admit(30, 30).is_none(), "slot 30's budget spent");
        assert!(budget.admit(31, 31).is_some(), "another slot has its own");
        assert!(
            budget.admit(30, 30 + MAX_ASK_AGE_SLOTS).is_none(),
            "still inside the window"
        );
        assert!(
            budget.admit(31, 31 + MAX_ASK_AGE_SLOTS + 1).is_some(),
            "a pruned slot starts over"
        );
    }

    /// Distinct roots for one recent slot, each with a bad signature: only the
    /// slot's budget of them reaches the precheck, and none the engine.
    #[tokio::test]
    async fn a_flood_of_forged_roots_for_one_slot_spends_only_its_budget() {
        let (engine, requests) = mock_engine("null".to_string()).await;
        let (mut server, _p2p) = beacon_server_recording(store_with_keyed_parent());
        server.engine = Some(engine);
        server.custody_columns = CUSTODY.to_vec();

        for seed in 0..(MAX_ASKS_PER_SLOT + 3) {
            let mut block = block_committing_to(&[blob_bytes(20)]);
            let SignedBeaconBlock::Fulu(inner) = &mut block else {
                unreachable!("fulu_block builds a fulu block");
            };
            inner.message.body.graffiti = H256::repeat_byte(seed + 1);
            server.hold_block_for_columns(block, 1, ImportTimings::default());
        }
        let genuine = block_committing_to(&[blob_bytes(20)]);
        server.hold_block_for_columns(genuine, 1, ImportTimings::default());
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(
            requests.load(Ordering::SeqCst),
            0,
            "the budget was spent by the forged roots before the genuine one"
        );
        assert_eq!(
            server.blob_asks.per_slot.get(&1).copied(),
            Some(MAX_ASKS_PER_SLOT)
        );
    }

    /// A column the chain checks dropped as overloaded (the store at its
    /// bound on cold state rebuilds or checkpoint advances) was not judged:
    /// the attempt is transient whether every column hit the bound or only
    /// some did, so reconstruction tries again rather than settling. A
    /// failed read is transient the same way; a refusal is not.
    #[test]
    fn an_overloaded_column_leaves_the_attempt_to_be_retried() {
        let overloaded = ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::Overloaded));
        let internal = ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::Internal));
        let rejected = ChainVerdict::Drop(Outcome::Reject(
            ethlambda_state_transition::beacon::gossip::RejectReason::Kzg,
        ));
        let stored = ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::AlreadyStored));
        let sidecar = || DataColumnSidecar::Fulu(crate::tests::sidecar_at(1, H256::ZERO));
        let summary = |kept: Vec<DataColumnSidecar>, refused: &[ChainVerdict]| {
            summarize_built(1, H256::ZERO, kept, refused, BuiltColumns::Reconstruction).retry
        };

        assert!(
            summary(Vec::new(), &[overloaded; 3]),
            "every column overloaded"
        );
        assert!(
            summary(vec![sidecar()], &[overloaded]),
            "some columns overloaded"
        );
        assert!(summary(Vec::new(), &[internal]), "a failed read");
        assert!(!summary(Vec::new(), &[rejected]), "a refusal");
        assert!(!summary(vec![sidecar()], &[stored]), "stored meanwhile");
    }

    /// An altered copy of a block (its body changed after signing, the
    /// signature kept) whose commitments name blobs the execution client
    /// holds: the columns would carry a header nobody signed, so the client is
    /// not asked and nothing reaches p2p's seen cache or the wire.
    #[tokio::test]
    async fn a_block_whose_signature_does_not_verify_is_not_asked_about() {
        let blobs = vec![blob_bytes(7)];
        let mut block = block_committing_to(&blobs);
        let SignedBeaconBlock::Fulu(inner) = &mut block else {
            unreachable!("fulu_block builds a fulu block");
        };
        inner.message.body.graffiti = H256::repeat_byte(0x01);
        let (engine, requests) = mock_engine(answer_for(&blobs)).await;
        let (mut server, p2p) = beacon_server_recording(store_with_keyed_parent());
        server.engine = Some(engine);
        server.custody_columns = CUSTODY.to_vec();

        server.hold_block_for_columns(block, 1, ImportTimings::default());
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(
            requests.load(Ordering::SeqCst),
            0,
            "the engine was not asked"
        );
        assert!(p2p.checks.lock().unwrap().is_empty());
    }
}
