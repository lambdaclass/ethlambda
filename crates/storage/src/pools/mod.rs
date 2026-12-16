//! The beacon pools a [`crate::Store`] owns and shares across its clones.
//! In memory only: nothing here is persisted, and a restart empties them.

mod attestation;
mod operation;
mod single_attestation;

pub use attestation::{
    AttestationPool, BlockCandidatesSnapshot, PoolEntrySnapshot, VoteBucketSnapshot,
    single_committee,
};
pub use operation::OperationPool;
pub use single_attestation::{SingleAttestationPool, VerifiedVote};
