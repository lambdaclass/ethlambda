//! Data column sidecars for a proposer's block: built from the block and its
//! blobs, and verified before they are gossiped.
//!
//! Mirrors "Constructing the sidecars" in the fulu `validator.md`. The
//! execution client hands a proposer the blobs and one KZG proof per cell
//! (`BlobsBundleV2`); the node turns those into one [`DataColumnSidecar`] per
//! column. The proofs come from an external party, so
//! [`verified_sidecars`] checks them against the block's own commitments
//! before anything is built, instead of gossiping sidecars that every peer
//! would reject.

use libssz_types::{SszList, SszVector};
use rayon::prelude::*;

use crate::beacon::containers::deneb::{Blob, KzgCommitments};
use crate::beacon::containers::fulu::{self, DataColumnSidecar, KzgCommitmentsInclusionProof};
use crate::beacon::containers::{BeaconBlockHeader, SignedBeaconBlockHeader, electra};
use crate::beacon::fork_choice::BLOB_KZG_COMMITMENTS_SUBTREE_INDEX;
use crate::beacon::hash::hash_concat;
use crate::beacon::kzg::{self, CellsPerExtBlob};
use crate::beacon::preset::{
    CELLS_PER_EXT_BLOB, KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH, NUMBER_OF_COLUMNS,
};
use crate::beacon::primitives::{Bytes32, HashTreeRoot as _, KzgProof, Root};

/// One blob's cell proofs, one per cell.
pub type ProofsPerBlob = [KzgProof; CELLS_PER_EXT_BLOB];

// The sidecar loop runs over columns and indexes cells and proofs by column,
// which is only sound while the two counts coincide.
const _: () = assert!(NUMBER_OF_COLUMNS == CELLS_PER_EXT_BLOB);

/// Leaves of the body's merkle tree: its field count rounded up to a power of
/// two, which is what `KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH` counts.
const BODY_LEAVES: usize = 1 << KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH;

/// Why a block's blob material cannot become sidecars.
#[derive(Debug, thiserror::Error)]
pub enum SidecarError {
    /// Counts that disagree: blobs vs commitments, or proofs vs
    /// `blobs * CELLS_PER_EXT_BLOB`. The message names which.
    #[error("{0}")]
    Shape(&'static str),
    /// A blob is not a valid polynomial evaluation (`compute_cells` failed).
    #[error("a blob is not a valid polynomial evaluation")]
    InvalidBlob,
    /// The batch cell-proof check failed: some proof does not open its cell
    /// against its blob's commitment.
    #[error("the cell proofs do not verify against the block's commitments")]
    InvalidProofs,
}

/// The `blob_kzg_commitments` branch of `body`: `compute_merkle_proof(body,
/// get_generalized_index(BeaconBlockBody, "blob_kzg_commitments"))`.
///
/// Built from the body's field roots rather than a generic proof routine, since
/// the position is a fixed constant; the folded root is asserted against
/// `body.hash_tree_root()` in debug builds so a field-order mistake fails
/// loudly in tests.
pub fn blob_kzg_commitments_inclusion_proof(
    body: &electra::BeaconBlockBody,
) -> KzgCommitmentsInclusionProof {
    let (branch, root) = inclusion_proof_and_body_root(body);
    debug_assert_eq!(root, body.hash_tree_root());
    branch
}

/// The branch together with the body root it was folded up to, so a caller
/// that needs both does not merkleize the body twice.
fn inclusion_proof_and_body_root(
    body: &electra::BeaconBlockBody,
) -> (KzgCommitmentsInclusionProof, Root) {
    let leaves: [Root; BODY_LEAVES] = [
        body.randao_reveal.hash_tree_root(),
        body.eth1_data.hash_tree_root(),
        body.graffiti.hash_tree_root(),
        body.proposer_slashings.hash_tree_root(),
        body.attester_slashings.hash_tree_root(),
        body.attestations.hash_tree_root(),
        body.deposits.hash_tree_root(),
        body.voluntary_exits.hash_tree_root(),
        body.sync_aggregate.hash_tree_root(),
        body.execution_payload.hash_tree_root(),
        body.bls_to_execution_changes.hash_tree_root(),
        body.blob_kzg_commitments.hash_tree_root(),
        body.execution_requests.hash_tree_root(),
        Root::ZERO,
        Root::ZERO,
        Root::ZERO,
    ];
    let mut layer = leaves.to_vec();
    let mut index = BLOB_KZG_COMMITMENTS_SUBTREE_INDEX as usize;
    let mut branch: Vec<Bytes32> = Vec::with_capacity(KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH);
    while layer.len() > 1 {
        branch.push(layer[index ^ 1]);
        layer = layer
            .chunks(2)
            .map(|pair| hash_concat(pair[0].as_slice(), pair[1].as_slice()))
            .collect();
        index /= 2;
    }
    let branch = branch
        .try_into()
        .expect("the branch has exactly KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH nodes");
    (branch, layer[0])
}

/// The header partial column messages about `block` start from: its
/// commitments, its signed header, and the proof that ties the two.
pub fn partial_data_column_header(
    block: &electra::SignedBeaconBlock,
) -> fulu::PartialDataColumnHeader {
    fulu::PartialDataColumnHeader {
        kzg_commitments: block.message.body.blob_kzg_commitments.clone(),
        signed_block_header: signed_block_header(block),
        kzg_commitments_inclusion_proof: blob_kzg_commitments_inclusion_proof(&block.message.body),
    }
}

/// `compute_signed_block_header`: the block's header with its body replaced by
/// the body's root, under the block's own signature.
pub fn signed_block_header(block: &electra::SignedBeaconBlock) -> SignedBeaconBlockHeader {
    header_with_body_root(block, block.message.body.hash_tree_root())
}

fn header_with_body_root(
    block: &electra::SignedBeaconBlock,
    body_root: Root,
) -> SignedBeaconBlockHeader {
    let message = &block.message;
    SignedBeaconBlockHeader {
        message: BeaconBlockHeader {
            slot: message.slot,
            proposer_index: message.proposer_index,
            parent_root: message.parent_root,
            state_root: message.state_root,
            body_root,
        },
        signature: block.signature,
    }
}

/// The specification's `get_data_column_sidecars`. `cells_and_proofs[i]` is
/// blob `i`'s cells and its `CELLS_PER_EXT_BLOB` proofs. A block without
/// commitments has no sidecars (consensus-specs #5767).
///
/// # Panics
///
/// If `cells_and_proofs` and `kzg_commitments` differ in length, the
/// specification's own assertion; [`verified_sidecars`] checks it first.
pub fn get_data_column_sidecars(
    signed_block_header: &SignedBeaconBlockHeader,
    kzg_commitments: &KzgCommitments,
    inclusion_proof: &KzgCommitmentsInclusionProof,
    cells_and_proofs: &[(Box<CellsPerExtBlob>, &ProofsPerBlob)],
) -> Vec<DataColumnSidecar> {
    assert_eq!(
        cells_and_proofs.len(),
        kzg_commitments.len(),
        "one cells-and-proofs entry per commitment"
    );
    if kzg_commitments.is_empty() {
        return Vec::new();
    }
    (0..NUMBER_OF_COLUMNS)
        .map(|column_index| {
            column_sidecar(
                column_index,
                signed_block_header,
                kzg_commitments,
                inclusion_proof,
                cells_and_proofs,
            )
        })
        .collect()
}

/// The sidecar for one column: that column's cell and proof from every blob,
/// under the block's header, commitments and inclusion proof. The one place a
/// sidecar is assembled, so the full set and a requested subset cannot differ.
fn column_sidecar(
    column_index: usize,
    signed_block_header: &SignedBeaconBlockHeader,
    kzg_commitments: &KzgCommitments,
    inclusion_proof: &KzgCommitmentsInclusionProof,
    cells_and_proofs: &[(Box<CellsPerExtBlob>, &ProofsPerBlob)],
) -> DataColumnSidecar {
    let column: Vec<fulu::Cell> = cells_and_proofs
        .iter()
        .map(|(cells, _)| {
            SszVector::try_from(cells[column_index].to_bytes().to_vec())
                .expect("a c-kzg cell is BYTES_PER_CELL bytes")
        })
        .collect();
    let kzg_proofs: Vec<KzgProof> = cells_and_proofs
        .iter()
        .map(|(_, proofs)| proofs[column_index])
        .collect();
    DataColumnSidecar {
        index: column_index as u64,
        column: SszList::try_from(column)
            .expect("a block holds at most MAX_BLOB_COMMITMENTS_PER_BLOCK blobs"),
        kzg_commitments: kzg_commitments.clone(),
        kzg_proofs: SszList::try_from(kzg_proofs)
            .expect("a block holds at most MAX_BLOB_COMMITMENTS_PER_BLOCK blobs"),
        signed_block_header: signed_block_header.clone(),
        kzg_commitments_inclusion_proof: inclusion_proof.clone(),
    }
}

/// The specification's `get_data_column_sidecars_from_block`.
///
/// # Panics
///
/// If `cells_and_proofs` and the block's commitments differ in length; see
/// [`get_data_column_sidecars`].
pub fn get_data_column_sidecars_from_block(
    block: &electra::SignedBeaconBlock,
    cells_and_proofs: &[(Box<CellsPerExtBlob>, &ProofsPerBlob)],
) -> Vec<DataColumnSidecar> {
    let (inclusion_proof, body_root) = inclusion_proof_and_body_root(&block.message.body);
    get_data_column_sidecars(
        &header_with_body_root(block, body_root),
        &block.message.body.blob_kzg_commitments,
        &inclusion_proof,
        cells_and_proofs,
    )
}

/// What a proposer's node runs before gossiping a block it was handed with
/// its blobs: check the counts, compute every blob's cells (in parallel, one
/// blob per task), batch-verify every cell proof against the block's
/// commitments, then build all `NUMBER_OF_COLUMNS` sidecars. Nothing is built
/// unless everything verifies. A block with zero blobs yields no sidecars:
/// `verify_data_column_sidecar` rejects a sidecar with zero commitments, so
/// there is nothing to publish. `cell_proofs` is flattened blob by blob, as
/// `BlobsBundleV2` and fulu's `BlockContents` carry it.
pub fn verified_sidecars(
    block: &electra::SignedBeaconBlock,
    blobs: &[Blob],
    cell_proofs: &[KzgProof],
) -> Result<Vec<DataColumnSidecar>, SidecarError> {
    check_shape(block, blobs, cell_proofs)?;
    if blobs.is_empty() {
        return Ok(Vec::new());
    }
    let commitments = &block.message.body.blob_kzg_commitments;
    let all_cells = compute_all_cells(blobs)?;

    let mut batch_commitments = Vec::with_capacity(cell_proofs.len());
    let mut batch_indices = Vec::with_capacity(cell_proofs.len());
    let mut batch_cells = Vec::with_capacity(cell_proofs.len());
    for (commitment, cells) in commitments.iter().zip(&all_cells) {
        for (cell_index, cell) in cells.iter().enumerate() {
            batch_commitments.push(*commitment);
            batch_indices.push(cell_index as u64);
            batch_cells.push(*cell);
        }
    }
    let verified = kzg::verify_cell_kzg_proof_batch(
        &batch_commitments,
        &batch_indices,
        &batch_cells,
        cell_proofs,
    )
    .map_err(|_| SidecarError::InvalidProofs)?;
    if !verified {
        return Err(SidecarError::InvalidProofs);
    }

    let cells_and_proofs = pair_cells_with_proofs(all_cells, cell_proofs);
    Ok(get_data_column_sidecars_from_block(
        block,
        &cells_and_proofs,
    ))
}

/// The sidecars for `columns` of `block`, built from blobs and cell proofs
/// this node's own execution client returned (`engine_getBlobsV2`), without
/// verifying the proofs.
///
/// Not [`verified_sidecars`], which verifies every cell of every blob and
/// builds all `NUMBER_OF_COLUMNS` columns. The caller, the chain actor's
/// `beacon_blobs` module, needs only its custody columns, and runs the chain
/// checks on what this returns (KZG proofs included) before anything is
/// published or stored. Blobs from any other source must go through
/// [`verified_sidecars`].
///
/// The shape checks are the same as [`verified_sidecars`]. Only the requested
/// columns are built, one per distinct index in ascending order, whatever the
/// order or repetition in `columns`; an index at or past `NUMBER_OF_COLUMNS`
/// is a [`SidecarError::Shape`]. A block with zero blobs, or an empty
/// `columns`, yields no sidecars and computes no cells.
pub fn unverified_sidecars(
    block: &electra::SignedBeaconBlock,
    blobs: &[Blob],
    cell_proofs: &[KzgProof],
    columns: &[u64],
) -> Result<Vec<DataColumnSidecar>, SidecarError> {
    check_shape(block, blobs, cell_proofs)?;
    let mut columns = columns.to_vec();
    columns.sort_unstable();
    columns.dedup();
    if columns
        .last()
        .is_some_and(|&last| last >= NUMBER_OF_COLUMNS as u64)
    {
        return Err(SidecarError::Shape(
            "a requested column index is not below NUMBER_OF_COLUMNS",
        ));
    }
    if blobs.is_empty() || columns.is_empty() {
        return Ok(Vec::new());
    }

    let cells_and_proofs = pair_cells_with_proofs(compute_all_cells(blobs)?, cell_proofs);
    let commitments = &block.message.body.blob_kzg_commitments;
    let (inclusion_proof, body_root) = inclusion_proof_and_body_root(&block.message.body);
    let header = header_with_body_root(block, body_root);
    Ok(columns
        .into_iter()
        .map(|column_index| {
            column_sidecar(
                column_index as usize,
                &header,
                commitments,
                &inclusion_proof,
                &cells_and_proofs,
            )
        })
        .collect())
}

/// The count checks both sidecar builders start with, before any KZG work.
fn check_shape(
    block: &electra::SignedBeaconBlock,
    blobs: &[Blob],
    cell_proofs: &[KzgProof],
) -> Result<(), SidecarError> {
    if blobs.len() != block.message.body.blob_kzg_commitments.len() {
        return Err(SidecarError::Shape(
            "the number of blobs differs from the block's commitments",
        ));
    }
    if cell_proofs.len() != blobs.len() * CELLS_PER_EXT_BLOB {
        return Err(SidecarError::Shape(
            "the number of cell proofs is not blobs * CELLS_PER_EXT_BLOB",
        ));
    }
    Ok(())
}

/// Every blob's cells, computed in parallel (one blob per task).
fn compute_all_cells(blobs: &[Blob]) -> Result<Vec<Box<CellsPerExtBlob>>, SidecarError> {
    blobs
        .par_iter()
        .map(|blob| kzg::compute_cells(&blob[..]).map_err(|_| SidecarError::InvalidBlob))
        .collect()
}

/// Blob `i`'s cells next to its `CELLS_PER_EXT_BLOB` proofs. `check_shape`
/// made the proof count an exact multiple, so there is no remainder.
fn pair_cells_with_proofs(
    all_cells: Vec<Box<CellsPerExtBlob>>,
    cell_proofs: &[KzgProof],
) -> Vec<(Box<CellsPerExtBlob>, &ProofsPerBlob)> {
    let (proof_chunks, _) = cell_proofs.as_chunks::<CELLS_PER_EXT_BLOB>();
    all_cells.into_iter().zip(proof_chunks).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::config::Config;
    use crate::beacon::containers::gloas;
    use crate::beacon::fork_choice::{
        DataAvailability, gloas_verify_data_column_sidecar_kzg_proofs, is_data_available_columns,
        is_data_available_gloas_columns, verify_data_column_sidecar,
        verify_data_column_sidecar_inclusion_proof, verify_data_column_sidecar_kzg_proofs,
    };
    use crate::beacon::preset::BYTES_PER_BLOB;
    use crate::beacon::primitives::{BLS_SIGNATURE_SIZE, BlsSignature};

    /// A blob whose every field element is below the BLS modulus: the first
    /// byte of each 32-byte element is zero, the rest are `seed`-derived.
    fn blob(seed: u8) -> Blob {
        let mut bytes = vec![0u8; BYTES_PER_BLOB];
        for (i, element) in bytes.chunks_mut(32).enumerate() {
            element[1] = seed;
            element[2] = i as u8;
            element[3] = (i >> 8) as u8;
        }
        SszVector::try_from(bytes).expect("exactly BYTES_PER_BLOB bytes")
    }

    /// A fulu signed block whose body commits to `blobs`, plus every blob's
    /// cell proofs flattened blob by blob, as `getPayloadV5` returns them.
    fn block_with(blobs: &[Blob]) -> (electra::SignedBeaconBlock, Vec<KzgProof>) {
        let commitments: Vec<_> = blobs
            .iter()
            .map(|blob| kzg::blob_to_kzg_commitment(&blob[..]).unwrap())
            .collect();
        let proofs: Vec<KzgProof> = blobs
            .iter()
            .flat_map(|blob| {
                kzg::compute_cells_and_kzg_proofs(&blob[..])
                    .unwrap()
                    .1
                    .to_vec()
            })
            .collect();
        let mut body = electra::BeaconBlockBody::empty();
        body.blob_kzg_commitments = SszList::try_from(commitments).unwrap();
        let block = electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: 1,
                proposer_index: 0,
                parent_root: Root::repeat_byte(0x11),
                state_root: Root::repeat_byte(0x22),
                body,
            },
            signature: BlsSignature([0x33; BLS_SIGNATURE_SIZE]),
        };
        (block, proofs)
    }

    #[test]
    fn every_sidecar_of_a_two_blob_block_verifies() {
        let blobs = [blob(1), blob(2)];
        let (block, proofs) = block_with(&blobs);
        let sidecars = verified_sidecars(&block, &blobs, &proofs).unwrap();
        assert_eq!(sidecars.len(), NUMBER_OF_COLUMNS);
        for (index, sidecar) in sidecars.iter().enumerate() {
            assert_eq!(sidecar.index, index as u64);
            assert_eq!(sidecar.column.len(), 2);
            assert_eq!(
                sidecar.signed_block_header.message.hash_tree_root(),
                block.message.hash_tree_root()
            );
            assert_eq!(sidecar.signed_block_header.signature, block.signature);
            assert!(verify_data_column_sidecar(sidecar, &Config::mainnet()));
            assert!(verify_data_column_sidecar_inclusion_proof(sidecar));
            assert!(verify_data_column_sidecar_kzg_proofs(sidecar).unwrap());
        }
    }

    #[test]
    fn a_wrong_cell_proof_fails_verification() {
        let blobs = [blob(1), blob(2)];
        let (block, mut proofs) = block_with(&blobs);
        proofs.swap(0, 1);
        assert!(matches!(
            verified_sidecars(&block, &blobs, &proofs),
            Err(SidecarError::InvalidProofs)
        ));
    }

    #[test]
    fn a_block_without_blobs_has_no_sidecars() {
        let (block, proofs) = block_with(&[]);
        assert!(verified_sidecars(&block, &[], &proofs).unwrap().is_empty());
    }

    #[test]
    fn mismatched_lengths_are_refused_before_any_kzg_work() {
        let blobs = [blob(1)];
        let (block, proofs) = block_with(&blobs);
        assert!(matches!(
            verified_sidecars(&block, &[], &proofs),
            Err(SidecarError::Shape(_))
        ));
        assert!(matches!(
            verified_sidecars(&block, &blobs, &proofs[..proofs.len() - 1]),
            Err(SidecarError::Shape(_))
        ));
    }

    #[test]
    fn shape_is_checked_before_the_blobs_are_looked_at() {
        let (block, proofs) = block_with(&[blob(1)]);
        let mut bad = blob(1);
        bad[0] = 0xff;
        assert!(matches!(
            verified_sidecars(&block, &[bad], &proofs[..proofs.len() - 1]),
            Err(SidecarError::Shape(_))
        ));
    }

    #[test]
    fn a_non_canonical_field_element_is_an_invalid_blob() {
        let (block, proofs) = block_with(&[blob(1)]);
        let mut bad = blob(1);
        bad[0] = 0xff;
        assert!(matches!(
            verified_sidecars(&block, &[bad], &proofs),
            Err(SidecarError::InvalidBlob)
        ));
    }

    #[test]
    fn requested_columns_match_the_verified_set_in_ascending_order() {
        let blobs = [blob(1), blob(2)];
        let (block, proofs) = block_with(&blobs);
        let all = verified_sidecars(&block, &blobs, &proofs).unwrap();
        let last = NUMBER_OF_COLUMNS as u64 - 1;
        let got = unverified_sidecars(&block, &blobs, &proofs, &[last, 5, 0, 5]).unwrap();
        let expected: Vec<_> = [0, 5, last as usize]
            .into_iter()
            .map(|i| all[i].clone())
            .collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn no_requested_columns_or_no_blobs_yield_nothing() {
        let blobs = [blob(1)];
        let (block, proofs) = block_with(&blobs);
        assert!(
            unverified_sidecars(&block, &blobs, &proofs, &[])
                .unwrap()
                .is_empty()
        );
        let (empty_block, empty_proofs) = block_with(&[]);
        assert!(
            unverified_sidecars(&empty_block, &[], &empty_proofs, &[0, 1])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn unverified_sidecars_refuse_bad_shapes() {
        let blobs = [blob(1)];
        let (block, proofs) = block_with(&blobs);
        assert!(matches!(
            unverified_sidecars(&block, &[], &proofs, &[0]),
            Err(SidecarError::Shape(_))
        ));
        assert!(matches!(
            unverified_sidecars(&block, &blobs, &proofs[..proofs.len() - 1], &[0]),
            Err(SidecarError::Shape(_))
        ));
        assert!(matches!(
            unverified_sidecars(&block, &blobs, &proofs, &[0, NUMBER_OF_COLUMNS as u64]),
            Err(SidecarError::Shape(_))
        ));
    }

    #[test]
    fn a_tampered_proof_still_builds_because_nothing_is_verified() {
        let blobs = [blob(1), blob(2)];
        let (block, mut proofs) = block_with(&blobs);
        proofs.swap(0, 1);
        let swapped = proofs[0];
        let got = unverified_sidecars(&block, &blobs, &proofs, &[0]).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kzg_proofs[0], swapped);
        assert!(!verify_data_column_sidecar_kzg_proofs(&got[0]).unwrap());
    }

    /// `sidecar` as gloas carries it: the same cells and proofs, its
    /// commitments left to the caller.
    fn as_gloas(sidecar: &DataColumnSidecar) -> gloas::DataColumnSidecar {
        gloas::DataColumnSidecar {
            index: sidecar.index,
            column: sidecar.column.to_vec().try_into().unwrap(),
            kzg_proofs: sidecar.kzg_proofs.to_vec().try_into().unwrap(),
            ..Default::default()
        }
    }

    /// Inputs the KZG library refuses as malformed rather than finding wrong
    /// (a proof that is not a G1 point, a cell of non-canonical field
    /// elements) fail verification: consensus-specs #5904 makes
    /// `verify_data_column_sidecar_kzg_proofs` answer `False` where the
    /// library raises, and with it `is_data_available`.
    #[test]
    fn malformed_kzg_inputs_fail_verification_instead_of_erroring() {
        let blobs = [blob(1), blob(2)];
        let (block, proofs) = block_with(&blobs);
        let sidecars = verified_sidecars(&block, &blobs, &proofs).unwrap();
        let block_root = block.message.hash_tree_root();
        let config = Config::mainnet();
        let available = |sidecar: &DataColumnSidecar| {
            let evidence = DataAvailability::Columns(vec![sidecar.clone()]);
            is_data_available_columns(block_root, &evidence, &config)
        };
        let commitments = sidecars[0].kzg_commitments.to_vec();

        // The untouched sidecar verifies, in either fork's shape.
        assert!(matches!(available(&sidecars[0]), Ok(true)));
        assert!(matches!(
            is_data_available_gloas_columns(&[as_gloas(&sidecars[0])], &commitments),
            Ok(true)
        ));

        let mut bad_proof = sidecars[0].clone();
        bad_proof.kzg_proofs[0] = KzgProof([0xff; 48]);
        let mut bad_cell = sidecars[0].clone();
        bad_cell.column[0] =
            SszVector::try_from(vec![0xff; crate::beacon::preset::BYTES_PER_CELL]).unwrap();
        for (name, sidecar) in [("proof", bad_proof), ("cell", bad_cell)] {
            // What the library makes of it: an error, not a mismatch.
            assert!(
                kzg::verify_cell_kzg_proof_batch(
                    &commitments,
                    &vec![sidecar.index; sidecar.column.len()],
                    &sidecar
                        .column
                        .iter()
                        .map(|cell| c_kzg::Cell::from_bytes(&cell[..]).unwrap())
                        .collect::<Vec<_>>(),
                    &sidecar.kzg_proofs,
                )
                .is_err(),
                "{name}"
            );
            // Still the block's own sidecar: only its KZG data is malformed.
            assert!(verify_data_column_sidecar(&sidecar, &config), "{name}");
            assert!(
                verify_data_column_sidecar_inclusion_proof(&sidecar),
                "{name}"
            );

            assert!(
                matches!(verify_data_column_sidecar_kzg_proofs(&sidecar), Ok(false)),
                "{name}"
            );
            assert!(matches!(available(&sidecar), Ok(false)), "{name}");
            let gloas_sidecar = as_gloas(&sidecar);
            assert!(
                matches!(
                    gloas_verify_data_column_sidecar_kzg_proofs(&gloas_sidecar, &commitments),
                    Ok(false)
                ),
                "{name}"
            );
            assert!(
                matches!(
                    is_data_available_gloas_columns(&[gloas_sidecar], &commitments),
                    Ok(false)
                ),
                "{name}"
            );
        }
    }
}
