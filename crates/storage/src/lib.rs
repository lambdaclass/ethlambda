mod active_balance_cache;
mod api;
pub mod backend;
pub mod beacon_api_index;
mod beacon_state_delta;
pub mod block_rewards;
mod committee_cache;
mod error;
mod execution_optimistic;
pub mod fork_choice_snapshot;
pub mod light_client;
mod liveness;
pub mod metrics;
pub mod pools;
mod proto_array;
mod pubkey_index_cache;
mod state_codec;
mod state_diff;
mod state_writer;
mod store;
mod target_balance_cache;

pub use active_balance_cache::{ActiveBalanceCache, ActiveBalanceKey};
pub use api::{
    ALL_TABLES, Entry as StorageEntry, KeyResult as StorageKeyResult, StorageBackend,
    StorageReadView, StorageReadViewExt, StorageWriteBatch, Table,
};
pub use committee_cache::{
    AttesterAssignment, AttesterDutyIndex, CommitteeCache, Lookup, ShufflingKey,
};
/// Error type returned by the fallible [`Store`] operations, exported so
/// callers can match on it (e.g. to distinguish [`Error::DbVersionMismatch`]).
pub use error::Error;
pub use execution_optimistic::MAX_DURABLE_PROMOTION_HOPS;
pub use liveness::ObservedLiveness;
pub use proto_array::{ProtoArrayError, WeightRules};
pub use pubkey_index_cache::{PubkeyIndexCache, PubkeyIndexReader};
pub use target_balance_cache::{TargetBalanceCache, TargetBalances};
// `CacheKey` lives in `state_writer` (beside the `StateCache` it keys), not
// `store`; re-exported here so the public path (`ethlambda_storage::CacheKey`)
// is unaffected by which module owns it.
pub use state_writer::CacheKey;
pub use store::{
    AnchorProvenance, BeaconAnchor, CanonicalEnvelopes, Chain, CheckpointMoves, CheckpointPlan,
    CustodyRecord, DB_VERSION, EnvelopesOfBlocks, FinalityAdvance, ForkCheckpoints,
    GetForkchoiceStoreError, HeadVoteWindow, ImportedBlock, LiveChainAncestor,
    MAX_CHECKPOINT_ADVANCES, MAX_COLD_STATE_READS, MAX_RESUMABLE_DB_STATE_AGE, NEW_PAYLOAD_CAP,
    PendingProposersIncomplete, RationedState, Store, StoredBlock, StoredBlocks, StoredDataColumn,
    StoredDataColumns, StoredEnvelope, VerifiedHeader, WeakSubjectivityRows,
};
