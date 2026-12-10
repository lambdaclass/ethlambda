//! Rebuilding a block's blobs from its stored data column sidecars, for the
//! Beacon API's `GET /eth/v1/beacon/blobs/{block_id}`.
//!
//! From fulu a blob travels as one cell in each of the `NUMBER_OF_COLUMNS`
//! columns of the extended matrix, and a node keeps only the columns it
//! custodies. The extension is a Reed-Solomon code of rate one half, so any
//! `NUMBER_OF_COLUMNS / 2` distinct columns determine every blob
//! (`recover_cells_and_kzg_proofs`, fulu `polynomial-commitments-sampling.md`).
//! The cells are evaluations over the extended domain in bit-reversed order,
//! whose first half is the blob's own domain in the same order, so the first
//! `CELLS_PER_EXT_BLOB / 2` cells, concatenated, are the blob itself: a node
//! holding columns `0..64` needs no recovery at all.
//!
//! Each blob is rebuilt on its own, only for the rows asked for, and checked
//! against the commitment the block carries for it before it is returned: a
//! stored column that recovers to something else is corruption, never an
//! answer. The rows are independent (a Reed-Solomon recovery and a
//! commitment each, tens of milliseconds apiece), so they are rebuilt in
//! parallel on a small rayon pool of this module's own (`RECOVERY_POOL`),
//! never on rayon's global pool: consensus work (cell computation, the
//! state tree's hashing, BLS batches) runs there, and an API request must
//! not be able to occupy it. The answer and the error reported are the ones
//! a row-by-row pass would give.

use std::sync::LazyLock;

use rayon::prelude::*;
use tracing::warn;

use crate::beacon::containers::{DataColumnSidecar, fulu};
use crate::beacon::kzg;
use crate::beacon::preset;
use crate::beacon::primitives::KzgCommitment;

/// Most threads `RECOVERY_POOL` runs, however many cores the machine has.
const MAX_RECOVERY_THREADS: usize = 4;

/// The threads blob rows are rebuilt on: half the cores, between one and
/// `MAX_RECOVERY_THREADS`, apart from rayon's global pool so a recovery never
/// competes with consensus for it. `None` when the threads could not be
/// started, in which case rows are rebuilt one by one on the caller's thread.
static RECOVERY_POOL: LazyLock<Option<rayon::ThreadPool>> = LazyLock::new(|| {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let threads = (cores / 2).clamp(1, MAX_RECOVERY_THREADS);
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .thread_name(|index| format!("blob-recover-{index}"))
        .build()
        .inspect_err(|err| {
            warn!(%err, "Could not start the blob recovery pool; rebuilding blobs sequentially")
        })
        .ok()
});

/// Why blobs could not be rebuilt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobRecoveryError {
    /// Fewer than `NUMBER_OF_COLUMNS / 2` distinct columns are held: the
    /// blobs are not available here.
    InsufficientColumns { distinct: usize },
    /// A held column does not carry one cell per commitment, or names a
    /// column index outside the matrix.
    MalformedColumn { index: u64 },
    /// A row was asked for that the block has no commitment for.
    UnknownRow { row: usize },
    /// The cells did not recover, or a rebuilt blob does not match the
    /// commitment the block carries for it.
    Corrupt { row: usize },
}

/// The blobs at `rows` (positions in the block's `commitments`, in the order
/// asked for), rebuilt from `sidecars`, the verified columns held for the
/// block.
///
/// Columns are counted by the index each sidecar names, so a column held
/// twice counts once. Uses the cells of columns `0..NUMBER_OF_COLUMNS / 2`
/// directly when all of them are held, and Reed-Solomon recovery from the
/// distinct columns held otherwise. Every blob is checked against its
/// commitment. `commitments` comes from the block, since a gloas sidecar
/// carries none of its own.
///
/// Several rows are rebuilt in parallel on `RECOVERY_POOL`, one on the
/// caller's thread. When several fail, the error is the first failing row's
/// in the order `rows` asks for them, as a sequential pass would report it.
pub fn recover_blobs(
    sidecars: &[DataColumnSidecar],
    commitments: &[KzgCommitment],
    rows: &[usize],
) -> Result<Vec<Vec<u8>>, BlobRecoveryError> {
    let half = preset::NUMBER_OF_COLUMNS / 2;
    // One column per index, in index order; a repeat is ignored.
    let mut columns: Vec<Option<&[fulu::Cell]>> = vec![None; preset::NUMBER_OF_COLUMNS];
    for sidecar in sidecars {
        let index = sidecar.index();
        let slot = usize::try_from(index)
            .ok()
            .and_then(|position| columns.get_mut(position))
            .ok_or(BlobRecoveryError::MalformedColumn { index })?;
        if slot.is_some() {
            continue;
        }
        let cells = column_cells(sidecar);
        if cells.len() != commitments.len() {
            return Err(BlobRecoveryError::MalformedColumn { index });
        }
        *slot = Some(cells);
    }
    let distinct = columns.iter().filter(|column| column.is_some()).count();
    if distinct < half {
        return Err(BlobRecoveryError::InsufficientColumns { distinct });
    }
    let fast = columns[..half].iter().all(Option::is_some);

    let rebuild = |row: usize| -> Result<Vec<u8>, BlobRecoveryError> {
        let commitment = commitments
            .get(row)
            .ok_or(BlobRecoveryError::UnknownRow { row })?;
        let blob = if fast {
            first_half(columns[..half].iter().map(|column| {
                let cells = column.expect("every column of the first half is held");
                &cells[row][..]
            }))
        } else {
            recover_row(&columns, row)?
        };
        let rebuilt =
            kzg::blob_to_kzg_commitment(&blob).map_err(|_| BlobRecoveryError::Corrupt { row })?;
        if rebuilt != *commitment {
            return Err(BlobRecoveryError::Corrupt { row });
        }
        Ok(blob)
    };
    // Every row's outcome is kept in `rows`' order, and only then collapsed:
    // a parallel collect straight into a `Result` would report whichever
    // failing row finished first.
    map_rows(rows, rebuild).into_iter().collect()
}

/// `work` applied to each of `rows`, in `rows`' order. More than one row runs
/// on `RECOVERY_POOL`; a single row, or every row when the pool could not be
/// started, runs on the caller's thread. Rayon's global pool is never used.
fn map_rows<T: Send>(rows: &[usize], work: impl Fn(usize) -> T + Sync) -> Vec<T> {
    match RECOVERY_POOL.as_ref() {
        Some(pool) if rows.len() > 1 => {
            pool.install(|| rows.par_iter().map(|&row| work(row)).collect())
        }
        _ => rows.iter().map(|&row| work(row)).collect(),
    }
}

/// The cells a sidecar carries, one per blob row.
fn column_cells(sidecar: &DataColumnSidecar) -> &[fulu::Cell] {
    match sidecar {
        DataColumnSidecar::Fulu(sidecar) => &sidecar.column,
        DataColumnSidecar::Gloas(sidecar) => &sidecar.column,
    }
}

/// The blob the first half of a row's cells spell out.
fn first_half<'a>(cells: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut blob = Vec::with_capacity(preset::BYTES_PER_BLOB);
    for cell in cells {
        blob.extend_from_slice(cell);
    }
    blob
}

/// One row's blob, recovered from every distinct column held.
fn recover_row(
    columns: &[Option<&[fulu::Cell]>],
    row: usize,
) -> Result<Vec<u8>, BlobRecoveryError> {
    let corrupt = BlobRecoveryError::Corrupt { row };
    let mut indices = Vec::new();
    let mut cells = Vec::new();
    for (index, column) in columns.iter().enumerate() {
        let Some(column) = column else {
            continue;
        };
        indices.push(index as u64);
        cells.push(c_kzg::Cell::from_bytes(&column[row][..]).map_err(|_| corrupt.clone())?);
    }
    let (recovered, _proofs) =
        kzg::recover_cells_and_kzg_proofs(&indices, &cells).map_err(|_| corrupt)?;
    let mut blob = Vec::with_capacity(preset::BYTES_PER_BLOB);
    for cell in &recovered[..preset::NUMBER_OF_COLUMNS / 2] {
        blob.extend_from_slice(&cell.to_bytes());
    }
    Ok(blob)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::beacon::containers::shared::SignedBeaconBlockHeader;

    /// A valid blob whose field elements are all small and differ by `seed`.
    pub(crate) fn blob(seed: u8) -> Vec<u8> {
        let mut blob = vec![0u8; preset::BYTES_PER_BLOB];
        for (element, chunk) in blob.chunks_mut(32).enumerate() {
            // Big-endian field elements: a low byte keeps each below the
            // modulus.
            chunk[31] = seed.wrapping_add(element as u8);
            chunk[30] = seed;
        }
        blob
    }

    /// Every column of the extended matrix for `blobs`, as fulu sidecars
    /// whose other fields are placeholders, and the blobs' commitments.
    pub(crate) fn columns_for(blobs: &[Vec<u8>]) -> (Vec<DataColumnSidecar>, Vec<KzgCommitment>) {
        let commitments: Vec<KzgCommitment> = blobs
            .iter()
            .map(|blob| kzg::blob_to_kzg_commitment(blob).unwrap())
            .collect();
        let cells: Vec<_> = blobs
            .iter()
            .map(|blob| kzg::compute_cells(blob).unwrap())
            .collect();
        let sidecars = (0..preset::NUMBER_OF_COLUMNS)
            .map(|index| {
                let column: Vec<fulu::Cell> = cells
                    .iter()
                    .map(|row| fulu::Cell::try_from(row[index].to_bytes().to_vec()).unwrap())
                    .collect();
                DataColumnSidecar::Fulu(fulu::DataColumnSidecar {
                    index: index as u64,
                    column: column.try_into().unwrap(),
                    kzg_commitments: commitments.clone().try_into().unwrap(),
                    kzg_proofs: vec![Default::default(); blobs.len()].try_into().unwrap(),
                    signed_block_header: SignedBeaconBlockHeader::default(),
                    kzg_commitments_inclusion_proof: vec![
                        Default::default();
                        preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
                    ]
                    .try_into()
                    .unwrap(),
                })
            })
            .collect();
        (sidecars, commitments)
    }

    fn keep(
        sidecars: &[DataColumnSidecar],
        indices: impl Iterator<Item = usize>,
    ) -> Vec<DataColumnSidecar> {
        indices.map(|index| sidecars[index].clone()).collect()
    }

    #[test]
    fn the_first_half_of_the_cells_is_the_blob() {
        let blobs = [blob(1), blob(2)];
        let (sidecars, commitments) = columns_for(&blobs);
        let held = keep(&sidecars, 0..64);
        assert_eq!(
            recover_blobs(&held, &commitments, &[1, 0]).unwrap(),
            vec![blobs[1].clone(), blobs[0].clone()]
        );
    }

    #[test]
    fn any_half_of_the_columns_recovers_every_blob() {
        let blobs = [blob(3), blob(4)];
        let (sidecars, commitments) = columns_for(&blobs);
        let held = keep(&sidecars, 64..128);
        assert_eq!(
            recover_blobs(&held, &commitments, &[0, 1]).unwrap(),
            blobs.to_vec()
        );
        let odd = keep(&sidecars, (0..128).filter(|index| index % 2 == 1));
        assert_eq!(
            recover_blobs(&odd, &commitments, &[1]).unwrap(),
            vec![blobs[1].clone()]
        );
    }

    /// 63 distinct columns are not enough, and a column held twice counts
    /// once, so 63 plus a repeat is not either.
    #[test]
    fn fewer_than_half_the_distinct_columns_is_unavailable() {
        let blobs = [blob(5)];
        let (sidecars, commitments) = columns_for(&blobs);
        let mut held = keep(&sidecars, 1..64);
        assert_eq!(
            recover_blobs(&held, &commitments, &[0]),
            Err(BlobRecoveryError::InsufficientColumns { distinct: 63 })
        );
        held.push(sidecars[1].clone());
        assert_eq!(
            recover_blobs(&held, &commitments, &[0]),
            Err(BlobRecoveryError::InsufficientColumns { distinct: 63 })
        );
        held.push(sidecars[100].clone());
        assert_eq!(
            recover_blobs(&held, &commitments, &[0]).unwrap(),
            blobs.to_vec()
        );
    }

    #[test]
    fn a_corrupted_cell_is_never_served() {
        let blobs = [blob(6)];
        let (mut sidecars, commitments) = columns_for(&blobs);
        let DataColumnSidecar::Fulu(column) = &mut sidecars[3] else {
            unreachable!()
        };
        let mut cell = column.column[0].to_vec();
        cell[31] ^= 1;
        let mut cells = column.column.to_vec();
        cells[0] = fulu::Cell::try_from(cell).unwrap();
        column.column = cells.try_into().unwrap();
        // Through the first half, and through recovery.
        assert_eq!(
            recover_blobs(&keep(&sidecars, 0..64), &commitments, &[0]),
            Err(BlobRecoveryError::Corrupt { row: 0 })
        );
        assert_eq!(
            recover_blobs(&keep(&sidecars, 3..67), &commitments, &[0]),
            Err(BlobRecoveryError::Corrupt { row: 0 })
        );
    }

    /// The rows rebuilt in parallel come back in the order asked for,
    /// repeats included, through the first half and through recovery alike;
    /// with several rows failing, the error is the first failing row's in
    /// that order, whichever finishes first.
    #[test]
    fn parallel_rows_keep_the_order_asked_and_the_first_error() {
        let blobs: Vec<Vec<u8>> = (1..=6).map(blob).collect();
        let (mut sidecars, commitments) = columns_for(&blobs);
        let asked = [5, 0, 3, 3, 1, 4, 2];
        let expected: Vec<Vec<u8>> = asked.iter().map(|&row| blobs[row].clone()).collect();
        assert_eq!(
            recover_blobs(&keep(&sidecars, 0..64), &commitments, &asked).unwrap(),
            expected
        );
        assert_eq!(
            recover_blobs(&keep(&sidecars, 64..128), &commitments, &asked).unwrap(),
            expected
        );

        // Corrupt rows 1 and 4 of column 3: asked in the order 4, 1, the
        // error names row 4, and asked 1, 4 it names row 1.
        let DataColumnSidecar::Fulu(column) = &mut sidecars[3] else {
            unreachable!()
        };
        let mut cells = column.column.to_vec();
        for row in [1, 4] {
            let mut cell = cells[row].to_vec();
            cell[31] ^= 1;
            cells[row] = fulu::Cell::try_from(cell).unwrap();
        }
        column.column = cells.try_into().unwrap();
        for held in [keep(&sidecars, 0..64), keep(&sidecars, 3..67)] {
            assert_eq!(
                recover_blobs(&held, &commitments, &[0, 4, 2, 1]),
                Err(BlobRecoveryError::Corrupt { row: 4 })
            );
            assert_eq!(
                recover_blobs(&held, &commitments, &[1, 4]),
                Err(BlobRecoveryError::Corrupt { row: 1 })
            );
            assert_eq!(
                recover_blobs(&held, &commitments, &[0, 9, 4]),
                Err(BlobRecoveryError::UnknownRow { row: 9 })
            );
        }
    }

    fn thread_name() -> String {
        std::thread::current().name().unwrap_or_default().to_owned()
    }

    /// Several rows run on the recovery pool's own threads, never on rayon's
    /// global pool (whose threads carry no `blob-recover-` name), and come
    /// back in the order asked; one row runs on the caller's thread.
    #[test]
    fn rows_are_rebuilt_on_the_recovery_pool_only() {
        assert!(RECOVERY_POOL.is_some(), "the recovery pool must start");
        let rows: Vec<usize> = (0..32).collect();
        let ran_on = map_rows(&rows, |row| (row, thread_name()));
        assert_eq!(ran_on.iter().map(|(row, _)| *row).collect::<Vec<_>>(), rows);
        for (row, name) in &ran_on {
            assert!(
                name.starts_with("blob-recover-"),
                "row {row} ran on {name:?}, outside the recovery pool"
            );
        }

        let caller = thread_name();
        assert_eq!(map_rows(&[7], |_| thread_name()), vec![caller.clone()]);
        assert!(map_rows(&[], |_| thread_name()).is_empty());
    }

    #[test]
    fn a_column_of_the_wrong_length_is_malformed() {
        let blobs = [blob(7), blob(8)];
        let (sidecars, commitments) = columns_for(&blobs);
        assert_eq!(
            recover_blobs(&keep(&sidecars, 0..64), &commitments[..1], &[0]),
            Err(BlobRecoveryError::MalformedColumn { index: 0 })
        );
    }
}
