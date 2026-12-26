//! Partial message validation on `data_column_sidecar_{subnet_id}`: the
//! specification's `validate_partial_data_column_sidecar_gossip`, fulu's
//! (`specs/fulu/partial-columns/p2p-interface.md`) and gloas's modified one
//! (`specs/gloas/partial-columns/p2p-interface.md`).
//!
//! A partial message carries some of a column's cells rather than all of them.
//! What its cells are checked against is not in the message: fulu's
//! commitments come from a [`PartialDataColumnHeader`] seen earlier for the
//! block (or beside the cells), gloas's from the bid of the block itself. So
//! the caller keeps that context per block, and hands it in.
//!
//! Split like every other topic's rules: the `cheap_checks*` read the message,
//! the clock and the store's metadata, and run on the p2p actor;
//! [`header_stateful_checks`] and [`cells_verify`] verify a signature and KZG
//! proofs, and run on a blocking thread. [`validate_fulu`] and
//! [`validate_gloas`] run all of it in order, for the spec vectors.

use super::column::{self, PastLookahead};
use super::{
    IgnoreReason, Outcome, QueueReason, RejectReason, finalized_start_slot, is_future_slot,
};
use crate::beacon::containers::fulu::{Cell, PartialDataColumnHeader};
use crate::beacon::containers::{fulu, gloas};
use crate::beacon::fork_choice::{self, Store};
use crate::beacon::helpers::misc::compute_epoch_at_slot;
use crate::beacon::primitives::{HashTreeRoot as _, KzgCommitment, KzgProof, Root, Slot};
use crate::metrics;
use ethlambda_storage::CacheKey;

/// The cells of one partial message, in either fork's container.
///
/// `rows`, `cells` and `proofs` have one entry per cell, in ascending row
/// order. A row is the blob's position in the block, so the bit's position in
/// `cells_present_bitmap`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartialCells {
    /// The bitmap's length: how many blobs the sender says the block has.
    pub blob_count: usize,
    pub rows: Vec<usize>,
    pub cells: Vec<Cell>,
    pub proofs: Vec<KzgProof>,
}

impl PartialCells {
    /// Pairs each cell and proof with the row its bit names. `None` when either
    /// count differs from the number of set bits.
    fn pair(
        blob_count: usize,
        rows: Vec<usize>,
        cells: &[Cell],
        proofs: &[KzgProof],
    ) -> Option<Self> {
        (rows.len() == cells.len() && rows.len() == proofs.len()).then(|| Self {
            blob_count,
            rows,
            cells: cells.to_vec(),
            proofs: proofs.to_vec(),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Drops every cell `keep` refuses, given its row, cell and proof.
    pub fn retain(&mut self, mut keep: impl FnMut(usize, &Cell, &KzgProof) -> bool) {
        let all = std::mem::take(self);
        self.blob_count = all.blob_count;
        for ((row, cell), proof) in all.rows.into_iter().zip(all.cells).zip(all.proofs) {
            if keep(row, &cell, &proof) {
                self.rows.push(row);
                self.cells.push(cell);
                self.proofs.push(proof);
            }
        }
    }
}

/// The fulu rules that read only the message, the clock and the store's
/// metadata, and the message's cells when they pass.
///
/// `known` is the header already validated for `block_root`, if any. A header
/// in the message that equals it needs no further check, so only a message
/// whose header is new goes on to [`header_stateful_checks`]; the context
/// rules for its cells ([`check_context`]) then wait for that header's
/// verdict, since they read it.
pub fn cheap_checks(
    known: Option<&PartialDataColumnHeader>,
    store: &Store,
    sidecar: &fulu::PartialDataColumnSidecar,
    block_root: Root,
    now_ms: u64,
) -> Result<PartialCells, Outcome> {
    let header = sidecar.header.first();
    let bitmap = &sidecar.cells_present_bitmap;
    // [REJECT] A header and/or cells are present, and one cell and one proof
    // for each set bit.
    let cells = PartialCells::pair(
        bitmap.len(),
        set_bits(bitmap.len(), |row| bitmap.get(row)),
        &sidecar.partial_column,
        &sidecar.kzg_proofs,
    )
    .filter(|cells| header.is_some() || !cells.is_empty())
    .ok_or(Outcome::Reject(RejectReason::Malformed))?;
    match (header, known) {
        // [REJECT] The header equals any validated before it for this block.
        (Some(header), Some(known)) if header != known => {
            return Err(Outcome::Reject(RejectReason::HeaderMismatch));
        }
        (Some(header), None) => {
            header_cheap_checks(store, header, block_root, now_ms)?;
            return Ok(cells);
        }
        // [IGNORE] A valid header for the cells' block has been seen.
        (None, None) => return Err(Outcome::Ignore(IgnoreReason::HeaderUnseen)),
        (_, Some(_)) => {}
    }
    if let Some(known) = known
        && !cells.is_empty()
    {
        let slot = known.signed_block_header.message.slot;
        check_context(store, slot, &known.kzg_commitments, &cells, now_ms)?;
    }
    Ok(cells)
}

/// The rules of a new header that read only it, the clock and the store's
/// metadata.
fn header_cheap_checks(
    store: &Store,
    header: &PartialDataColumnHeader,
    block_root: Root,
    now_ms: u64,
) -> Result<(), Outcome> {
    let config = store.config();
    let block_header = &header.signed_block_header.message;
    // [REJECT] The header hashes to the group's block root.
    if block_header.hash_tree_root() != block_root {
        return Err(Outcome::Reject(RejectReason::HeaderMismatch));
    }
    // [REJECT] At least one commitment, and no more than the epoch allows.
    if header.kzg_commitments.is_empty() {
        return Err(Outcome::Reject(RejectReason::Malformed));
    }
    let epoch = compute_epoch_at_slot(block_header.slot);
    if header.kzg_commitments.len() as u64 > config.max_blobs_per_block(epoch) {
        return Err(Outcome::Reject(RejectReason::TooManyBlobs));
    }
    // [IGNORE] Not from a future slot, and above the finalized one.
    check_slot(store, block_header.slot, now_ms)
}

/// [IGNORE] `slot` is not in the future, and is above the finalized slot.
fn check_slot(store: &Store, slot: Slot, now_ms: u64) -> Result<(), Outcome> {
    if is_future_slot(&store.config(), slot, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::FutureSlot));
    }
    if slot <= finalized_start_slot(store) {
        return Err(Outcome::Ignore(IgnoreReason::Finalized));
    }
    Ok(())
}

/// The rules a fulu message's cells are held to against the validated header
/// of their block, before the proofs: its slot, and the bitmap's length.
pub fn check_context(
    store: &Store,
    slot: Slot,
    commitments: &[KzgCommitment],
    cells: &PartialCells,
    now_ms: u64,
) -> Result<(), Outcome> {
    check_slot(store, slot, now_ms)?;
    check_blob_count(commitments, cells)
}

/// [REJECT] The bitmap has one bit per commitment.
fn check_blob_count(commitments: &[KzgCommitment], cells: &PartialCells) -> Result<(), Outcome> {
    if cells.blob_count != commitments.len() {
        return Err(Outcome::Reject(RejectReason::BitsLength));
    }
    Ok(())
}

/// The rules of a new fulu header that need its parent's post-state: the same
/// ones, in the same order, a whole fulu sidecar's header is held to
/// (`column::stateful_checks`). Runs on a blocking thread, and reads states
/// only from the cache.
///
/// `Queue` where the specification says a header MAY be queued. Nothing parks
/// one: the block itself brings the same facts (its commitments and
/// signature), and gossip or a by-root answer delivers it. For the same
/// reason a header whose parent is not ready has nothing checked, not even its
/// signature. A parent seen without a post-state is queued rather than
/// rejected, as it is for a whole sidecar.
pub fn header_stateful_checks(store: &Store, header: &PartialDataColumnHeader) -> Outcome {
    let signed_header = &header.signed_block_header;
    let parent_root = signed_header.message.parent_root;
    // [IGNORE] The header's parent has been seen, and passed validation.
    if !store.has_block(&parent_root) {
        return Outcome::Queue(QueueReason::ParentUnknown);
    }
    let Some(parent_state) = store.cached_state(CacheKey::BlockState(parent_root)) else {
        return Outcome::Queue(QueueReason::ParentNotReady);
    };
    if let Err(outcome) = column::judge_header_against_parent(
        store,
        signed_header,
        &parent_state,
        PastLookahead::Queue,
    ) {
        return outcome;
    }
    // [REJECT] The commitments are the ones the block committed to.
    if !fork_choice::verify_partial_data_column_header_inclusion_proof(header) {
        return Outcome::Reject(RejectReason::InclusionProof);
    }
    match column::lookahead_covers(&parent_state, signed_header.message.slot) {
        Ok(()) => Outcome::Accept,
        Err(outcome) => outcome,
    }
}

/// [REJECT] Every cell matches its blob's commitment and its proof
/// (`verify_partial_data_column_sidecar_kzg_proofs`). `commitments` are the
/// whole block's. A row past them fails, as malformed input does.
pub fn cells_verify(index: u64, commitments: &[KzgCommitment], cells: &PartialCells) -> bool {
    let Some(commitments) = cells
        .rows
        .iter()
        .map(|&row| commitments.get(row).copied())
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let _timing = metrics::time_data_column_kzg_verify();
    matches!(
        fork_choice::verify_column_cells_batch(&[fork_choice::ColumnCells {
            index,
            column: &cells.cells,
            commitments: &commitments,
            proofs: &cells.proofs,
        }]),
        Ok(true)
    )
}

/// The gloas rules that read only the message, and its cells when they pass.
///
/// [REJECT] At least one cell, and one cell and one proof for each set bit.
pub fn cheap_checks_gloas(
    sidecar: &gloas::PartialDataColumnSidecar,
) -> Result<PartialCells, Outcome> {
    let bitmap = &sidecar.cells_present_bitmap;
    PartialCells::pair(
        bitmap.len(),
        set_bits(bitmap.len(), |row| bitmap.get(row)),
        &sidecar.partial_column,
        &sidecar.kzg_proofs,
    )
    .filter(|cells| !cells.is_empty())
    .ok_or(Outcome::Reject(RejectReason::Malformed))
}

/// The rules a gloas message's cells are held to against the block their group
/// names, before the proofs: the group's slot is the block's (`slot`), and the
/// bitmap has one bit per commitment of its bid.
pub fn check_context_gloas(
    group_slot: Slot,
    slot: Slot,
    commitments: &[KzgCommitment],
    cells: &PartialCells,
) -> Result<(), Outcome> {
    if group_slot != slot {
        return Err(Outcome::Reject(RejectReason::SlotMismatch));
    }
    check_blob_count(commitments, cells)
}

/// The slot and the bid's commitments of the block a gloas group names, or the
/// verdict on a message for it while it has none: `Queue` for a block not seen
/// or without a post-state, as for a whole gloas sidecar. Reads and decodes
/// the block, so a caller keeps the answer.
pub fn gloas_block_commitments(
    store: &Store,
    root: &Root,
) -> Result<(Slot, Vec<KzgCommitment>), Outcome> {
    let block = column::gloas_block(store, root)?;
    Ok((block.slot, block.commitments?))
}

/// Fulu's whole rule in order, for the spec vectors: the verdict, and whether
/// the message's header is to be recorded as validated, which it is even when
/// the cells beside it are then refused.
pub fn validate_fulu(
    known: Option<&PartialDataColumnHeader>,
    store: &Store,
    sidecar: &fulu::PartialDataColumnSidecar,
    block_root: Root,
    column_index: u64,
    now_ms: u64,
) -> (Outcome, bool) {
    let cells = match cheap_checks(known, store, sidecar, block_root, now_ms) {
        Ok(cells) => cells,
        Err(outcome) => return (outcome, false),
    };
    let new_header = sidecar.header.first().filter(|_| known.is_none());
    if let Some(header) = new_header {
        let outcome = header_stateful_checks(store, header);
        if outcome != Outcome::Accept {
            return (outcome, false);
        }
    }
    let Some(header) = known.or(new_header).filter(|_| !cells.is_empty()) else {
        return (Outcome::Accept, new_header.is_some());
    };
    let slot = header.signed_block_header.message.slot;
    let outcome = match check_context(store, slot, &header.kzg_commitments, &cells, now_ms) {
        Err(outcome) => outcome,
        Ok(()) if cells_verify(column_index, &header.kzg_commitments, &cells) => Outcome::Accept,
        Ok(()) => Outcome::Reject(RejectReason::Kzg),
    };
    (outcome, new_header.is_some())
}

/// Gloas's whole rule in order, for the spec vectors.
pub fn validate_gloas(
    store: &Store,
    sidecar: &gloas::PartialDataColumnSidecar,
    group_id: &gloas::PartialDataColumnGroupID,
    column_index: u64,
) -> Outcome {
    let checked = cheap_checks_gloas(sidecar).and_then(|cells| {
        let (slot, commitments) = gloas_block_commitments(store, &group_id.beacon_block_root)?;
        check_context_gloas(group_id.slot, slot, &commitments, &cells)?;
        Ok((commitments, cells))
    });
    match checked {
        Err(outcome) => outcome,
        Ok((commitments, cells)) if cells_verify(column_index, &commitments, &cells) => {
            Outcome::Accept
        }
        Ok(_) => Outcome::Reject(RejectReason::Kzg),
    }
}

/// The positions of the set bits among the first `len`.
fn set_bits(len: usize, bit: impl Fn(usize) -> Option<bool>) -> Vec<usize> {
    (0..len).filter(|&row| bit(row) == Some(true)).collect()
}
