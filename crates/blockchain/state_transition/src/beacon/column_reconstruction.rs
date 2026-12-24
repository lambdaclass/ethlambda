//! Rebuilding a block's missing data columns from the half of them a node
//! holds: fulu `das-core.md`, "Reconstruction and cross-seeding".
//!
//! A node that holds at least `NUMBER_OF_COLUMNS / 2` columns of a block
//! SHOULD reconstruct the whole matrix, and once it holds a column through
//! reconstruction it MUST expose it as if it had arrived over the network.
//! The extension is a Reed-Solomon code of rate one half, so any half of the
//! columns determine every blob's cells and their proofs
//! (`recover_cells_and_kzg_proofs`, fulu `polynomial-commitments-sampling.md`).
//! Gloas keeps the rule; only the sidecar's shape changes.
//!
//! Recovery runs once per blob, independently, so the blobs are recovered in
//! parallel on rayon's pool: with `MAX_BLOBS_PER_BLOCK` blobs, one recovery
//! each (about 180 ms with the precomputed tables `KZG_SETTINGS_WITH_TABLES`
//! holds, see [`super::kzg`]) would otherwise run back to back on one thread.
//!
//! Nothing here checks the result against the block's commitments. The
//! sidecars it starts from are verified ones (the only kind a node stores),
//! and the caller runs the rebuilt ones through the same chain checks a
//! fetched column gets before anything stores or publishes them.

use rayon::prelude::*;

use crate::beacon::containers::{DataColumnSidecar, fulu, gloas};
use crate::beacon::kzg;
use crate::beacon::preset::{CELLS_PER_EXT_BLOB, NUMBER_OF_COLUMNS};
use crate::beacon::primitives::KzgProof;

// A recovered blob's cells and proofs are indexed by column.
const _: () = assert!(NUMBER_OF_COLUMNS == CELLS_PER_EXT_BLOB);

/// Why a block's missing columns could not be rebuilt.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReconstructionError {
    /// Fewer than `NUMBER_OF_COLUMNS / 2` distinct columns were given.
    #[error("only {distinct} distinct columns are held; reconstruction needs half of them")]
    InsufficientColumns { distinct: usize },
    /// The sidecars are not all of one block: a different header, block
    /// root, slot or fork.
    #[error("the sidecars belong to more than one block")]
    MixedBlocks,
    /// A sidecar names a column outside the matrix, or does not carry one
    /// cell and one proof per blob of its block.
    #[error("column {index} is malformed")]
    MalformedColumn { index: u64 },
    /// The block carries no blob, so it has no matrix to rebuild.
    #[error("the block carries no blob")]
    NoBlobs,
    /// A blob's cells did not recover.
    #[error("the cells of blob {row} do not recover")]
    Recovery { row: usize },
}

/// The sidecars of the columns in `missing` that `sidecars` (the verified
/// columns held for one block, at least half of them) determine, ascending
/// by column.
///
/// Only the columns asked for and not already among `sidecars` are built,
/// once each, whatever the order or repeats in `missing`; an index outside
/// the matrix is ignored. A repeated column in `sidecars` counts once, and
/// every distinct column held goes into the recovery. A fulu sidecar is
/// rebuilt under the block's own header, commitments and inclusion proof,
/// copied from one it holds; a gloas one names the block and its slot.
pub fn reconstruct_missing_columns(
    sidecars: &[DataColumnSidecar],
    missing: &[u64],
) -> Result<Vec<DataColumnSidecar>, ReconstructionError> {
    let template = sidecars
        .first()
        .ok_or(ReconstructionError::InsufficientColumns { distinct: 0 })?;
    let rows = column_cells(template).len();

    // One column per index, in index order; a repeat is ignored.
    let mut columns: Vec<Option<&DataColumnSidecar>> = vec![None; NUMBER_OF_COLUMNS];
    for sidecar in sidecars {
        if !same_block(template, sidecar) {
            return Err(ReconstructionError::MixedBlocks);
        }
        let index = sidecar.index();
        let position = usize::try_from(index)
            .ok()
            .and_then(|position| columns.get_mut(position))
            .ok_or(ReconstructionError::MalformedColumn { index })?;
        if position.is_some() {
            continue;
        }
        if column_cells(sidecar).len() != rows || column_proofs(sidecar).len() != rows {
            return Err(ReconstructionError::MalformedColumn { index });
        }
        *position = Some(sidecar);
    }
    let held: Vec<(u64, &DataColumnSidecar)> = columns
        .iter()
        .enumerate()
        .filter_map(|(index, column)| column.map(|sidecar| (index as u64, sidecar)))
        .collect();
    if held.len() < NUMBER_OF_COLUMNS / 2 {
        return Err(ReconstructionError::InsufficientColumns {
            distinct: held.len(),
        });
    }
    if rows == 0 {
        return Err(ReconstructionError::NoBlobs);
    }

    let mut wanted: Vec<usize> = missing
        .iter()
        .filter_map(|&index| usize::try_from(index).ok())
        .filter(|&index| index < NUMBER_OF_COLUMNS && columns[index].is_none())
        .collect();
    wanted.sort_unstable();
    wanted.dedup();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }

    // c-kzg wants the indices strictly ascending, which `held` is.
    let indices: Vec<u64> = held.iter().map(|(index, _)| *index).collect();
    let recovered: Vec<(
        Box<kzg::CellsPerExtBlob>,
        Box<[KzgProof; CELLS_PER_EXT_BLOB]>,
    )> = (0..rows)
        .into_par_iter()
        .map(|row| {
            let cells = held
                .iter()
                .map(|(_, sidecar)| c_kzg::Cell::from_bytes(&column_cells(sidecar)[row][..]))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| ReconstructionError::Recovery { row })?;
            kzg::recover_cells_and_kzg_proofs(&indices, &cells)
                .map_err(|_| ReconstructionError::Recovery { row })
        })
        .collect::<Result<_, _>>()?;

    wanted
        .into_iter()
        .map(|index| rebuilt_sidecar(template, index, &recovered))
        .collect()
}

/// Whether `sidecar` is of the same block as `template`: the same signed
/// header for fulu (which fixes the commitments, through the inclusion proof
/// every stored sidecar passed), the same block root and slot for gloas.
fn same_block(template: &DataColumnSidecar, sidecar: &DataColumnSidecar) -> bool {
    match (template, sidecar) {
        (DataColumnSidecar::Fulu(template), DataColumnSidecar::Fulu(sidecar)) => {
            template.signed_block_header == sidecar.signed_block_header
                && template.kzg_commitments == sidecar.kzg_commitments
        }
        (DataColumnSidecar::Gloas(template), DataColumnSidecar::Gloas(sidecar)) => {
            template.beacon_block_root == sidecar.beacon_block_root && template.slot == sidecar.slot
        }
        _ => false,
    }
}

/// Column `index` of the recovered matrix, in `template`'s shape.
fn rebuilt_sidecar(
    template: &DataColumnSidecar,
    index: usize,
    recovered: &[(
        Box<kzg::CellsPerExtBlob>,
        Box<[KzgProof; CELLS_PER_EXT_BLOB]>,
    )],
) -> Result<DataColumnSidecar, ReconstructionError> {
    let malformed = ReconstructionError::MalformedColumn {
        index: index as u64,
    };
    let column: Vec<fulu::Cell> = recovered
        .iter()
        .map(|(cells, _)| fulu::Cell::try_from(cells[index].to_bytes().to_vec()))
        .collect::<Result<_, _>>()
        .map_err(|_| malformed.clone())?;
    let kzg_proofs: Vec<KzgProof> = recovered.iter().map(|(_, proofs)| proofs[index]).collect();
    match template {
        DataColumnSidecar::Fulu(template) => Ok(DataColumnSidecar::Fulu(fulu::DataColumnSidecar {
            index: index as u64,
            column: column.try_into().map_err(|_| malformed.clone())?,
            kzg_commitments: template.kzg_commitments.clone(),
            kzg_proofs: kzg_proofs.try_into().map_err(|_| malformed)?,
            signed_block_header: template.signed_block_header.clone(),
            kzg_commitments_inclusion_proof: template.kzg_commitments_inclusion_proof.clone(),
        })),
        DataColumnSidecar::Gloas(template) => {
            Ok(DataColumnSidecar::Gloas(gloas::DataColumnSidecar {
                index: index as u64,
                column: column.try_into().map_err(|_| malformed.clone())?,
                kzg_proofs: kzg_proofs.try_into().map_err(|_| malformed)?,
                slot: template.slot,
                beacon_block_root: template.beacon_block_root,
            }))
        }
    }
}

/// The cells a sidecar carries, one per blob.
fn column_cells(sidecar: &DataColumnSidecar) -> &[fulu::Cell] {
    match sidecar {
        DataColumnSidecar::Fulu(sidecar) => &sidecar.column,
        DataColumnSidecar::Gloas(sidecar) => &sidecar.column,
    }
}

/// The cell proofs a sidecar carries, one per blob.
fn column_proofs(sidecar: &DataColumnSidecar) -> &[KzgProof] {
    match sidecar {
        DataColumnSidecar::Fulu(sidecar) => &sidecar.kzg_proofs,
        DataColumnSidecar::Gloas(sidecar) => &sidecar.kzg_proofs,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::beacon::blob_recovery::tests::blob;
    use crate::beacon::containers::shared::SignedBeaconBlockHeader;
    use crate::beacon::preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH;
    use crate::beacon::primitives::{H256, KzgCommitment};

    /// Every column of `blobs`' extended matrix, with real cells and proofs:
    /// fulu sidecars under a placeholder header (`gloas: false`), or gloas
    /// ones naming a placeholder block.
    pub(crate) fn full_matrix(blobs: &[Vec<u8>], gloas: bool) -> Vec<DataColumnSidecar> {
        let commitments: Vec<KzgCommitment> = blobs
            .iter()
            .map(|blob| kzg::blob_to_kzg_commitment(blob).unwrap())
            .collect();
        let extended: Vec<_> = blobs
            .iter()
            .map(|blob| kzg::compute_cells_and_kzg_proofs(blob).unwrap())
            .collect();
        let mut header = SignedBeaconBlockHeader::default();
        header.message.slot = 77;
        header.message.proposer_index = 3;
        (0..NUMBER_OF_COLUMNS)
            .map(|index| {
                let column: Vec<fulu::Cell> = extended
                    .iter()
                    .map(|(cells, _)| {
                        fulu::Cell::try_from(cells[index].to_bytes().to_vec()).unwrap()
                    })
                    .collect();
                let proofs: Vec<KzgProof> =
                    extended.iter().map(|(_, proofs)| proofs[index]).collect();
                if gloas {
                    DataColumnSidecar::Gloas(gloas::DataColumnSidecar {
                        index: index as u64,
                        column: column.try_into().unwrap(),
                        kzg_proofs: proofs.try_into().unwrap(),
                        slot: 77,
                        beacon_block_root: H256::repeat_byte(0x77),
                    })
                } else {
                    DataColumnSidecar::Fulu(fulu::DataColumnSidecar {
                        index: index as u64,
                        column: column.try_into().unwrap(),
                        kzg_commitments: commitments.clone().try_into().unwrap(),
                        kzg_proofs: proofs.try_into().unwrap(),
                        signed_block_header: header.clone(),
                        kzg_commitments_inclusion_proof: vec![
                            H256::repeat_byte(5);
                            KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
                        ]
                        .try_into()
                        .unwrap(),
                    })
                }
            })
            .collect()
    }

    /// The columns of `matrix` at `indices`.
    fn subset(
        matrix: &[DataColumnSidecar],
        indices: impl Iterator<Item = u64>,
    ) -> Vec<DataColumnSidecar> {
        indices
            .map(|index| matrix[index as usize].clone())
            .collect()
    }

    fn rebuilds_the_missing_half(gloas: bool) {
        let matrix = full_matrix(&[blob(1), blob(2), blob(3)], gloas);
        // Every other column, held out of order and with a repeat, so neither
        // the input order nor duplicates can matter.
        let mut held = subset(&matrix, (0..128).filter(|index| index % 2 == 1).rev());
        held.push(matrix[5].clone());
        let missing: Vec<u64> = (0..128).filter(|index| index % 2 == 0).collect();

        let rebuilt = reconstruct_missing_columns(&held, &missing).unwrap();
        assert_eq!(rebuilt, subset(&matrix, missing.into_iter()));
    }

    #[test]
    fn half_of_a_fulu_blocks_columns_rebuild_the_other_half() {
        rebuilds_the_missing_half(false);
    }

    #[test]
    fn half_of_a_gloas_blocks_columns_rebuild_the_other_half() {
        rebuilds_the_missing_half(true);
    }

    #[test]
    fn only_columns_asked_for_and_not_held_are_built() {
        let matrix = full_matrix(&[blob(9)], false);
        let held = subset(&matrix, 0..100);
        // 3 is held, 200 is outside the matrix, 101 is asked twice.
        let rebuilt = reconstruct_missing_columns(&held, &[127, 3, 101, 200, 101]).unwrap();
        assert_eq!(rebuilt, subset(&matrix, [101, 127].into_iter()));
        assert_eq!(
            reconstruct_missing_columns(&held, &[4]).unwrap(),
            Vec::new()
        );
    }

    #[test]
    fn fewer_than_half_the_columns_rebuild_nothing() {
        let matrix = full_matrix(&[blob(4)], true);
        let held = subset(&matrix, 0..63);
        assert_eq!(
            reconstruct_missing_columns(&held, &[127]),
            Err(ReconstructionError::InsufficientColumns { distinct: 63 })
        );
        assert_eq!(
            reconstruct_missing_columns(&[], &[127]),
            Err(ReconstructionError::InsufficientColumns { distinct: 0 })
        );
    }

    #[test]
    fn columns_of_two_blocks_or_two_forks_are_refused() {
        let fulu = full_matrix(&[blob(6)], false);
        let gloas = full_matrix(&[blob(6)], true);

        let mut mixed = subset(&gloas, 0..64);
        let DataColumnSidecar::Gloas(other) = &mut mixed[10] else {
            unreachable!()
        };
        other.beacon_block_root = H256::repeat_byte(0x01);
        assert_eq!(
            reconstruct_missing_columns(&mixed, &[100]),
            Err(ReconstructionError::MixedBlocks)
        );

        let mut forks = subset(&fulu, 0..64);
        forks.push(gloas[100].clone());
        assert_eq!(
            reconstruct_missing_columns(&forks, &[101]),
            Err(ReconstructionError::MixedBlocks)
        );
    }

    #[test]
    fn a_column_short_of_a_cell_is_malformed() {
        let matrix = full_matrix(&[blob(7), blob(8)], true);
        let mut held = subset(&matrix, 0..64);
        let DataColumnSidecar::Gloas(short) = &mut held[20] else {
            unreachable!()
        };
        let cells: Vec<fulu::Cell> = short.column.iter().take(1).cloned().collect();
        short.column = cells.try_into().unwrap();
        assert_eq!(
            reconstruct_missing_columns(&held, &[100]),
            Err(ReconstructionError::MalformedColumn { index: 20 })
        );
    }
}
