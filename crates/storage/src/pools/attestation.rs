//! Unaggregated attestations, held until an aggregator asks for them.
//!
//! Lives in the store so every component that holds a [`crate::Store`] shares
//! the one pool.
//!
//! What `GET /eth/v2/validator/aggregate_attestation` answers from: phase0's
//! `validator.md` ("Aggregation selection" onward) has an aggregator collect
//! the attestations its committee gossiped for the slot and combine every one
//! sharing its own `AttestationData` into a single `Attestation`.
//!
//! Only attestations that already passed gossip validation go in (the Beacon
//! API's pool endpoint, or `beacon_attestation_{subnet_id}`'s verdict), since
//! that is what makes combining their signatures safe: one bad share would
//! make the whole aggregate fail verification for every peer that receives it.
//! The caller also supplies the attester's committee position and the
//! committee's length, which it has from the same validation.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use ethlambda_types::{
    beacon::{
        containers::{
            electra::{AggregationBits, Attestation, CommitteeBits, SingleAttestation},
            shared::AttestationData,
        },
        preset,
        primitives::{BlsSignature, CommitteeIndex, Root, Slot},
    },
    primitives::HashTreeRoot as _,
};

use ethlambda_crypto::bls;

/// One committee's votes on one `AttestationData`.
#[derive(Debug)]
struct Votes {
    data: AttestationData,
    /// One slot per committee member, by committee position.
    signatures: Vec<Option<BlsSignature>>,
    /// The last aggregate computed from these votes, so the next one adds
    /// only the votes since ([`AggregateMemo`]). Shared with the snapshots
    /// that compute it, which fill it in after the pool's lock is released;
    /// it goes with the bucket when a prune drops it, and a bucket made again
    /// under the same key starts with a cell of its own.
    memo: MemoCell,
}

/// A bucket's [`AggregateMemo`], behind a lock of its own: never the pool's,
/// so writing one back never waits on, or holds up, a gossip insert.
type MemoCell = Arc<Mutex<Option<AggregateMemo>>>;

/// The BLS aggregate of the signatures at the positions `covered` names, as
/// last computed for a bucket.
///
/// A position's signature is written once and never changed or removed (a
/// bucket only grows, until a prune drops it whole), so every position a
/// memo covers was voted when it was computed and is voted still. The votes
/// since are therefore exactly the voted positions it does not cover, which
/// it shares none of: adding their signatures to its aggregate gives the
/// aggregate of every vote, with no signature counted twice, and the same
/// point (so the same bytes) as aggregating every vote from scratch. Memos
/// computed from two snapshots of one bucket cover nested sets, the later
/// snapshot's the larger, so keeping whichever covers more keeps the newest.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AggregateMemo {
    /// One bit per committee position.
    covered: Vec<u64>,
    /// How many positions `covered` names.
    count: usize,
    signature: BlsSignature,
}

impl AggregateMemo {
    fn covers(&self, position: usize) -> bool {
        self.covered
            .get(position / 64)
            .is_some_and(|word| word & (1 << (position % 64)) != 0)
    }
}

/// What a snapshot copies of a bucket's votes under the pool's lock: its
/// memo as it stands, and the voted positions the memo does not cover yet.
fn copy_votes(votes: &Votes) -> (Option<AggregateMemo>, Vec<(usize, BlsSignature)>) {
    let memo = votes
        .memo
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let since = votes
        .signatures
        .iter()
        .enumerate()
        .filter_map(|(position, signature)| {
            let signature = (*signature)?;
            let covered = memo.as_ref().is_some_and(|memo| memo.covers(position));
            (!covered).then_some((position, signature))
        })
        .collect();
    (memo, since)
}

/// Keep `memo` for its bucket, unless the one held already covers as much:
/// a snapshot older than the memo held aggregates a subset of it.
fn remember(cell: &MemoCell, memo: AggregateMemo) {
    let mut held = cell.lock().unwrap_or_else(PoisonError::into_inner);
    if held.as_ref().is_none_or(|held| held.count < memo.count) {
        *held = Some(memo);
    }
}

/// The memory the pool may hold, as [`AttestationPool::bytes`] counts it.
///
/// An epoch of mainnet votes, every committee of every slot holding one
/// `Option<BlsSignature>` per member, is about 1M members times 97 bytes, so
/// under 100 MiB; this leaves room above that while bounding what a stream of
/// valid votes on many distinct `AttestationData` could make the pool keep.
pub const MAX_ATTESTATION_POOL_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug)]
pub struct AttestationPool {
    /// Keyed by the data's root and the committee, which is exactly what an
    /// aggregate request names.
    votes: HashMap<(Root, CommitteeIndex), Votes>,
    /// Single-committee aggregates this node has validated, the best-covered
    /// per data and committee: the ones its validator clients published
    /// through it, and gossip aggregates from other nodes once P2P has
    /// verified all three of their signatures. Block production packs from
    /// these as well as from `votes`.
    aggregates: HashMap<(Root, CommitteeIndex), Attestation>,
    /// What `votes` and `aggregates` hold, by [`votes_bytes`] and
    /// [`aggregate_bytes`].
    bytes: usize,
    /// The most `bytes` may reach; an insert that would pass it is refused.
    byte_budget: usize,
    /// The oldest data slot any entry in `votes` or `aggregates` is for,
    /// `None` when both are empty. What lets [`Self::prune_before`] and
    /// [`Self::bytes_after_prune`] answer "nothing is stale" without
    /// visiting an entry, which every insert and every submission's budget
    /// check asks.
    ///
    /// A lower bound kept exact rather than a record of the last prune: an
    /// insert can only lower it, and a prune recomputes it from the entries
    /// it keeps. So a vote that arrives already stale (gossip admits the
    /// previous epoch's) lowers it, and the next prune at the same slot
    /// drops that vote exactly as a full scan would.
    oldest_slot: Option<Slot>,
}

impl Default for AttestationPool {
    fn default() -> Self {
        Self::with_byte_budget(MAX_ATTESTATION_POOL_BYTES)
    }
}

/// What one committee's vote entry costs: the entry, one signature slot per
/// member, and its aggregate memo (the cell, the memo and its bitset).
fn votes_bytes(committee_len: usize) -> usize {
    std::mem::size_of::<Votes>()
        + committee_len.saturating_mul(std::mem::size_of::<Option<BlsSignature>>())
        + std::mem::size_of::<Mutex<Option<AggregateMemo>>>()
        + 2 * std::mem::size_of::<usize>()
        + committee_len.div_ceil(64) * std::mem::size_of::<u64>()
}

/// What one held aggregate costs: the container and its bitlist.
fn aggregate_bytes(aggregate: &Attestation) -> usize {
    std::mem::size_of::<Attestation>() + aggregate.aggregation_bits.len().div_ceil(8)
}

/// Whether an entry for data at `data_slot` is more than an epoch older than
/// `slot`, which [`AttestationPool::prune_before`] drops.
fn is_stale(data_slot: Slot, slot: Slot) -> bool {
    data_slot.saturating_add(preset::slots_per_epoch()) <= slot
}

impl AttestationPool {
    /// An empty pool that holds at most `byte_budget` bytes.
    pub fn with_byte_budget(byte_budget: usize) -> Self {
        Self {
            votes: HashMap::new(),
            aggregates: HashMap::new(),
            bytes: 0,
            byte_budget,
            oldest_slot: None,
        }
    }

    /// What the pool holds, in the bytes its budget counts.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Whether [`Self::prune_before`]`(slot)` would drop anything: an entry
    /// more than an epoch older than `slot` is held. Constant time, from
    /// [`Self::oldest_slot`].
    fn holds_stale(&self, slot: Slot) -> bool {
        self.oldest_slot
            .is_some_and(|oldest| is_stale(oldest, slot))
    }

    /// Record that an entry for data at `slot` was added.
    fn note_entry_at(&mut self, slot: Slot) {
        self.oldest_slot = Some(self.oldest_slot.map_or(slot, |oldest| oldest.min(slot)));
    }

    /// Whether `held` bytes, less `freed`, plus `cost` stay within the
    /// budget: the one rule [`Self::insert`], [`Self::insert_aggregate`] and
    /// their `has_budget_for_*` checks share.
    fn fits(&self, held: usize, freed: usize, cost: usize) -> bool {
        held.saturating_sub(freed).saturating_add(cost) <= self.byte_budget
    }

    /// What the pool would hold once `prune_before(slot)` ran, without
    /// running it. Constant time when nothing is stale, the usual answer.
    fn bytes_after_prune(&self, slot: Slot) -> usize {
        if !self.holds_stale(slot) {
            return self.bytes;
        }
        let votes: usize = self
            .votes
            .values()
            .filter(|votes| is_stale(votes.data.slot, slot))
            .map(|votes| votes_bytes(votes.signatures.len()))
            .sum();
        let aggregates: usize = self
            .aggregates
            .values()
            .filter(|aggregate| is_stale(aggregate.data.slot, slot))
            .map(aggregate_bytes)
            .sum();
        self.bytes.saturating_sub(votes).saturating_sub(aggregates)
    }

    /// Whether `attestation`'s own signature is among the votes held for its
    /// data and committee: recorded by an earlier insert.
    pub fn holds_vote(&self, attestation: &SingleAttestation) -> bool {
        let key = (
            attestation.data.hash_tree_root(),
            attestation.committee_index,
        );
        self.votes
            .get(&key)
            .is_some_and(|votes| votes.signatures.contains(&Some(attestation.signature)))
    }

    /// Whether [`Self::insert`] would have the room to record `attestation`
    /// now, computed without changing the pool: `false` exactly when it would
    /// refuse it for the byte budget, counting what its prune would free.
    /// A vote refused for another reason (its position already holds one)
    /// has room as far as this says, so a caller can tell a full pool from a
    /// repeat before doing anything it cannot take back.
    pub fn has_budget_for_attestation(
        &self,
        attestation: &SingleAttestation,
        committee_len: usize,
    ) -> bool {
        let key = (
            attestation.data.hash_tree_root(),
            attestation.committee_index,
        );
        // An entry under the key is for the same data, so the same slot, and
        // the prune keeps it.
        self.votes.contains_key(&key)
            || self.fits(
                self.bytes_after_prune(attestation.data.slot),
                0,
                votes_bytes(committee_len),
            )
    }

    /// Whether [`Self::insert_aggregate`] would have the room to keep
    /// `aggregate` now, computed without changing the pool: `false` exactly
    /// when it would refuse it for the byte budget, counting what its prune
    /// would free. One it would not keep for another reason (not a single
    /// committee, or covering no more than the one held) has room as far as
    /// this says.
    pub fn has_budget_for_aggregate(&self, aggregate: &Attestation) -> bool {
        let Some(committee_index) = single_committee(aggregate) else {
            return true;
        };
        let key = (aggregate.data.hash_tree_root(), committee_index);
        let held = self.aggregates.get(&key);
        if held.is_some_and(|held| set_bits(aggregate) <= set_bits(held)) {
            return true;
        }
        // The one held under the key is for the same data, so the same slot:
        // the prune keeps it, and keeping this one frees it.
        self.fits(
            self.bytes_after_prune(aggregate.data.slot),
            held.map_or(0, aggregate_bytes),
            aggregate_bytes(aggregate),
        )
    }

    /// Record a validated attestation, and drop everything more than an epoch
    /// older than it: an aggregate is requested in the slot its votes were
    /// cast, so older votes can no longer be asked for.
    ///
    /// A second attestation from the same committee position keeps the first,
    /// the same way gossip keeps the first valid attestation per validator.
    ///
    /// Returns whether the vote was recorded: `false` when its position
    /// already holds one, or when a new data and committee entry would take
    /// the pool past its byte budget.
    pub fn insert(
        &mut self,
        attestation: &SingleAttestation,
        committee_position: usize,
        committee_len: usize,
    ) -> bool {
        self.prune_before(attestation.data.slot);

        let key = (
            attestation.data.hash_tree_root(),
            attestation.committee_index,
        );
        if !self.votes.contains_key(&key) {
            let cost = votes_bytes(committee_len);
            if !self.fits(self.bytes, 0, cost) {
                return false;
            }
            self.bytes += cost;
            self.note_entry_at(attestation.data.slot);
        }
        let votes = self.votes.entry(key).or_insert_with(|| Votes {
            data: attestation.data,
            signatures: vec![None; committee_len],
            memo: MemoCell::default(),
        });
        match votes.signatures.get_mut(committee_position) {
            Some(position @ None) => {
                *position = Some(attestation.signature);
                true
            }
            Some(Some(_)) | None => false,
        }
    }

    /// Record a validated single-committee aggregate, keeping whichever of it
    /// and the one already held for its data and committee covers more
    /// members. An aggregate naming other than exactly one committee is
    /// ignored: this pool's unit is one committee.
    ///
    /// Returns whether it was kept: `false` when the held one covers as many,
    /// or when keeping it would take the pool past its byte budget.
    pub fn insert_aggregate(&mut self, aggregate: Attestation) -> bool {
        let Some(committee_index) = single_committee(&aggregate) else {
            return false;
        };
        self.prune_before(aggregate.data.slot);
        let key = (aggregate.data.hash_tree_root(), committee_index);
        let held = self.aggregates.get(&key);
        let better = held.is_none_or(|held| set_bits(&aggregate) > set_bits(held));
        if !better {
            return false;
        }
        let freed = held.map_or(0, aggregate_bytes);
        let cost = aggregate_bytes(&aggregate);
        if !self.fits(self.bytes, freed, cost) {
            return false;
        }
        self.bytes = self.bytes.saturating_sub(freed).saturating_add(cost);
        self.note_entry_at(aggregate.data.slot);
        self.aggregates.insert(key, aggregate);
        true
    }

    /// The best single-committee aggregate held for every data and
    /// committee, for block production to pack: whichever of the aggregate
    /// built from the pooled votes and a recorded aggregate covers more.
    ///
    /// Aggregates every bucket while the caller holds the pool's lock; a
    /// caller that does not need that should take
    /// [`Self::snapshot_block_candidates`] under the lock and aggregate after
    /// releasing it.
    pub fn block_candidates(&self) -> Vec<Attestation> {
        self.snapshot_block_candidates().aggregate()
    }

    /// Every data and committee the pool holds votes or an aggregate for,
    /// copied out for block production: [`BlockCandidatesSnapshot::aggregate`]
    /// then turns them into [`Self::block_candidates`]' answer without the
    /// pool's lock, so gossip inserts and API reads never wait on the BLS
    /// aggregation of every bucket.
    ///
    /// Bind the snapshot with its own `let` before aggregating it, so the
    /// guard `store.attestation_pool()` returns is dropped at the end of that
    /// statement; chaining `.aggregate()` onto the same expression would hold
    /// the lock through the aggregation.
    pub fn snapshot_block_candidates(&self) -> BlockCandidatesSnapshot {
        BlockCandidatesSnapshot(self.snapshot(None, None))
    }

    /// Drop everything more than an epoch older than `slot`.
    ///
    /// Inserts call this themselves; P2P also calls it once per slot, so a
    /// pool nothing is inserted into does not keep stale entries.
    ///
    /// Constant time when nothing held is stale, which is every call but the
    /// first of each slot: only then are the entries visited.
    pub fn prune_before(&mut self, slot: Slot) {
        if !self.holds_stale(slot) {
            return;
        }
        let mut freed = 0;
        let mut oldest: Option<Slot> = None;
        let mut keep_if_fresh = |data_slot: Slot, bytes: usize| {
            let keep = !is_stale(data_slot, slot);
            if keep {
                oldest = Some(oldest.map_or(data_slot, |held: Slot| held.min(data_slot)));
            } else {
                freed += bytes;
            }
            keep
        };
        self.votes
            .retain(|_, votes| keep_if_fresh(votes.data.slot, votes_bytes(votes.signatures.len())));
        self.aggregates
            .retain(|_, aggregate| keep_if_fresh(aggregate.data.slot, aggregate_bytes(aggregate)));
        self.bytes = self.bytes.saturating_sub(freed);
        self.oldest_slot = oldest;
    }

    /// Every vote held for `data_root` from `committee_index`'s committee,
    /// aggregated into electra's `Attestation`: one bit per committee member,
    /// the one committee named in `committee_bits`, and the BLS aggregate of
    /// the members' signatures.
    ///
    /// `None` if nothing is held for that data and committee, or if the data
    /// is not for `slot`, which the endpoint also names.
    ///
    /// Aggregates while the caller holds the pool's lock; a caller that does
    /// not need that should take [`Self::snapshot_votes`] under the lock and
    /// aggregate after releasing it.
    pub fn aggregate(
        &self,
        data_root: Root,
        slot: Slot,
        committee_index: CommitteeIndex,
    ) -> Option<Attestation> {
        self.snapshot_votes(data_root, slot, committee_index)?
            .aggregate()
    }

    /// The votes [`Self::aggregate`] would combine for `data_root` from
    /// `committee_index`'s committee at `slot`, copied out so the BLS
    /// aggregation runs after the pool's lock is released
    /// ([`VoteBucketSnapshot::aggregate`]).
    ///
    /// Copies only the positions that voted. `None` exactly when
    /// [`Self::aggregate`] finds no bucket: nothing held for that data and
    /// committee, or data that is not for `slot`. Recorded aggregates are not
    /// consulted, as [`Self::aggregate`] never did.
    pub fn snapshot_votes(
        &self,
        data_root: Root,
        slot: Slot,
        committee_index: CommitteeIndex,
    ) -> Option<VoteBucketSnapshot> {
        let votes = self.votes.get(&(data_root, committee_index))?;
        if votes.data.slot != slot {
            return None;
        }
        let (memo, since) = copy_votes(votes);
        Some(VoteBucketSnapshot {
            data: votes.data,
            committee_index,
            committee_len: votes.signatures.len(),
            memo,
            votes: since,
            cell: Arc::clone(&votes.memo),
        })
    }
}

/// One data and committee's pooled votes, copied out of the pool by
/// [`AttestationPool::snapshot_votes`] so the aggregation that turns them
/// into an `Attestation` runs without the pool's lock.
#[derive(Debug, Clone)]
pub struct VoteBucketSnapshot {
    data: AttestationData,
    committee_index: CommitteeIndex,
    /// The committee's length, the aggregation bitlist's.
    committee_len: usize,
    /// The bucket's last aggregate when the snapshot was taken.
    memo: Option<AggregateMemo>,
    /// The positions holding a vote `memo` does not cover, with their
    /// signatures, in position order: every vote, when there is no memo.
    votes: Vec<(usize, BlsSignature)>,
    /// Where this snapshot's aggregate is remembered for the next one.
    cell: MemoCell,
}

impl VoteBucketSnapshot {
    /// The votes aggregated into electra's single-committee `Attestation`,
    /// exactly as [`AttestationPool::aggregate`] answers: `None` when no
    /// signature aggregates (no position voted, or one does not decode).
    /// Only the votes since the bucket's last aggregate are added to it, and
    /// the result is remembered for the next. Aggregates BLS signatures, so
    /// call it off the lock and off an async worker.
    pub fn aggregate(self) -> Option<Attestation> {
        let (attestation, memo) = aggregate_votes(
            &self.data,
            self.committee_index,
            self.committee_len,
            self.memo.as_ref(),
            &self.votes,
        )?;
        remember(&self.cell, memo);
        Some(attestation)
    }
}

/// Every data and committee the pool holds, copied out by
/// [`AttestationPool::snapshot_block_candidates`] so block production
/// aggregates them without the pool's lock.
#[derive(Debug, Clone)]
pub struct BlockCandidatesSnapshot(Vec<PoolEntrySnapshot>);

impl BlockCandidatesSnapshot {
    /// The best aggregate of every entry, as
    /// [`AttestationPool::block_candidates`] answers. Aggregates BLS
    /// signatures, so call it off the lock and off an async worker.
    pub fn aggregate(self) -> Vec<Attestation> {
        self.0
            .into_iter()
            .filter_map(PoolEntrySnapshot::into_best_aggregate)
            .collect()
    }
}

/// One data and committee's votes and recorded aggregate, copied out of the
/// pool by [`AttestationPool::snapshot`] so the aggregation that turns them
/// into an `Attestation` runs without the pool's lock.
#[derive(Debug, Clone)]
pub struct PoolEntrySnapshot {
    pub data: AttestationData,
    pub committee_index: CommitteeIndex,
    /// The committee's length, the aggregation bitlist's.
    committee_len: usize,
    /// The votes' last aggregate when the snapshot was taken.
    memo: Option<AggregateMemo>,
    /// The positions holding a vote `memo` does not cover, with their
    /// signatures, in position order: every vote, when there is no memo.
    votes: Vec<(usize, BlsSignature)>,
    /// Where this snapshot's aggregate of the votes is remembered for the
    /// next one; `None` for an entry with a recorded aggregate alone.
    cell: Option<MemoCell>,
    /// The best single-committee aggregate recorded for this data and
    /// committee.
    recorded: Option<Attestation>,
}

impl PoolEntrySnapshot {
    /// The best aggregate this entry makes: whichever of the votes aggregated
    /// and the recorded aggregate covers more members, as
    /// [`AttestationPool::block_candidates`] picks. Aggregates BLS signatures,
    /// so call it off the lock and off an async worker.
    pub fn best_aggregate(&self) -> Option<Attestation> {
        better_covered(self.votes_aggregate(), self.recorded.clone())
    }

    /// [`Self::best_aggregate`], taking the entry so the recorded aggregate
    /// is moved rather than cloned.
    pub fn into_best_aggregate(self) -> Option<Attestation> {
        let from_votes = self.votes_aggregate();
        better_covered(from_votes, self.recorded)
    }

    /// The pooled votes aggregated, `None` when none voted: only the votes
    /// since the bucket's last aggregate are added to it, and the result is
    /// remembered for the next.
    fn votes_aggregate(&self) -> Option<Attestation> {
        if self.votes.is_empty() && self.memo.is_none() {
            return None;
        }
        let (attestation, memo) = aggregate_votes(
            &self.data,
            self.committee_index,
            self.committee_len,
            self.memo.as_ref(),
            &self.votes,
        )?;
        if let Some(cell) = &self.cell {
            remember(cell, memo);
        }
        Some(attestation)
    }
}

/// Whichever of the aggregate built from pooled votes and a recorded one
/// covers more members, the votes' on a tie.
fn better_covered(
    from_votes: Option<Attestation>,
    recorded: Option<Attestation>,
) -> Option<Attestation> {
    match (from_votes, recorded) {
        (Some(from_votes), Some(recorded)) => {
            Some(if set_bits(&from_votes) >= set_bits(&recorded) {
                from_votes
            } else {
                recorded
            })
        }
        (from_votes, recorded) => from_votes.or(recorded),
    }
}

/// `memo`'s positions and `votes` (committee positions and their signatures,
/// none of them `memo`'s) aggregated into electra's single-committee
/// `Attestation`, with the memo that covers them all. `None` when there is
/// nothing to aggregate or a signature does not decode, as aggregating every
/// vote from scratch would answer.
///
/// With no vote since the memo, its signature is the aggregate as it is: no
/// BLS work at all.
///
/// Valid votes whose signers' keys cancel (`P` and `-P`) add up to the point
/// at infinity, which `bls_aggregate_signatures` (consensus-specs #5906)
/// refuses: an aggregate there fails verification, so it must not be served
/// or remembered. The memo alone is then the answer, a valid aggregate of
/// the votes it covers; with no memo there is none.
fn aggregate_votes(
    data: &AttestationData,
    committee_index: CommitteeIndex,
    committee_len: usize,
    memo: Option<&AggregateMemo>,
    votes: &[(usize, BlsSignature)],
) -> Option<(Attestation, AggregateMemo)> {
    let mut aggregation_bits = AggregationBits::with_length(committee_len).ok()?;
    let mut covered = vec![0u64; committee_len.div_ceil(64)];
    let mut count = 0;
    let mut signatures = Vec::with_capacity(votes.len() + 1);
    if let Some(memo) = memo {
        for position in (0..committee_len).filter(|&position| memo.covers(position)) {
            aggregation_bits.set(position, true).ok()?;
            covered[position / 64] |= 1 << (position % 64);
            count += 1;
        }
        signatures.push(memo.signature);
    }
    for &(position, signature) in votes {
        aggregation_bits.set(position, true).ok()?;
        covered[position / 64] |= 1 << (position % 64);
        count += 1;
        signatures.push(signature);
    }
    let signature = match (memo, votes) {
        (Some(memo), []) => memo.signature,
        _ => match bls::bls_aggregate_signatures(&signatures).ok()? {
            Some(signature) => signature,
            None => {
                let memo = memo?;
                return aggregate_votes(data, committee_index, committee_len, Some(memo), &[]);
            }
        },
    };
    let mut committee_bits = CommitteeBits::default();
    committee_bits.set(committee_index as usize, true).ok()?;
    let attestation = Attestation {
        aggregation_bits,
        data: *data,
        signature,
        committee_bits,
    };
    let memo = AggregateMemo {
        covered,
        count,
        signature,
    };
    Some((attestation, memo))
}

impl AttestationPool {
    /// Every data and committee the pool holds votes or an aggregate for,
    /// narrowed to `slot` and `committee_index` when given, copied out so the
    /// caller can aggregate them after releasing the lock.
    ///
    /// Holds the lock only for the copy, which is bounded by the pool's byte
    /// budget and copies just the positions that voted; no signature is
    /// aggregated under it.
    pub fn snapshot(
        &self,
        slot: Option<Slot>,
        committee_index: Option<CommitteeIndex>,
    ) -> Vec<PoolEntrySnapshot> {
        let wanted = |data: &AttestationData, committee: CommitteeIndex| {
            slot.is_none_or(|slot| data.slot == slot)
                && committee_index.is_none_or(|index| committee == index)
        };
        let mut entries: HashMap<(Root, CommitteeIndex), PoolEntrySnapshot> = HashMap::new();
        for (&(data_root, committee), votes) in &self.votes {
            if !wanted(&votes.data, committee) {
                continue;
            }
            let (memo, since) = copy_votes(votes);
            entries.insert(
                (data_root, committee),
                PoolEntrySnapshot {
                    data: votes.data,
                    committee_index: committee,
                    committee_len: votes.signatures.len(),
                    memo,
                    votes: since,
                    cell: Some(Arc::clone(&votes.memo)),
                    recorded: None,
                },
            );
        }
        for (&(data_root, committee), aggregate) in &self.aggregates {
            if !wanted(&aggregate.data, committee) {
                continue;
            }
            entries
                .entry((data_root, committee))
                .or_insert_with(|| PoolEntrySnapshot {
                    data: aggregate.data,
                    committee_index: committee,
                    committee_len: aggregate.aggregation_bits.len(),
                    memo: None,
                    votes: Vec::new(),
                    cell: None,
                    recorded: None,
                })
                .recorded = Some(aggregate.clone());
        }
        let mut entries: Vec<_> = entries.into_values().collect();
        entries.sort_by_key(|entry| (entry.data.slot, entry.committee_index));
        entries
    }
}

/// The one committee a single-committee attestation names, `None` if it names
/// none or several.
pub fn single_committee(attestation: &Attestation) -> Option<CommitteeIndex> {
    let mut named = (0..preset::max_committees_per_slot())
        .filter(|&index| attestation.committee_bits.get(index).unwrap_or(false));
    let first = named.next()?;
    named.next().is_none().then_some(first as CommitteeIndex)
}

fn set_bits(attestation: &Attestation) -> usize {
    (0..attestation.aggregation_bits.len())
        .filter(|&i| attestation.aggregation_bits.get(i).unwrap_or(false))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::containers::shared::Checkpoint;

    /// Validator `index`'s signature over `message` under a key derived from
    /// the index, so every call for one validator signs with the same key.
    fn sign_for(index: usize, message: Root) -> BlsSignature {
        let mut ikm = [0u8; 32];
        ikm[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
        let secret = blst::min_pk::SecretKey::key_gen(&ikm, &[])
            .expect("32 bytes of input material is enough for key generation");
        BlsSignature(secret.sign(message.as_slice(), bls::DST, &[]).to_bytes())
    }

    fn data(slot: Slot) -> AttestationData {
        AttestationData {
            slot,
            index: 0,
            beacon_block_root: Root::repeat_byte(1),
            source: Checkpoint::default(),
            target: Checkpoint {
                epoch: 0,
                root: Root::repeat_byte(2),
            },
        }
    }

    fn vote(slot: Slot, committee_index: u64, validator: u64) -> SingleAttestation {
        let data = data(slot);
        SingleAttestation {
            committee_index,
            attester_index: validator,
            signature: sign_for(validator as usize, data.hash_tree_root()),
            data,
        }
    }

    #[test]
    fn the_aggregate_carries_every_member_seen_and_their_combined_signature() {
        let mut pool = AttestationPool::default();
        let (first, second) = (vote(5, 2, 10), vote(5, 2, 11));
        pool.insert(&first, 0, 4);
        pool.insert(&second, 3, 4);

        let aggregate = pool.aggregate(data(5).hash_tree_root(), 5, 2).unwrap();
        let bits: Vec<bool> = (0..4)
            .map(|i| aggregate.aggregation_bits.get(i).unwrap())
            .collect();
        assert_eq!(bits, [true, false, false, true]);
        assert!(aggregate.committee_bits.get(2).unwrap());
        assert!(!aggregate.committee_bits.get(0).unwrap());
        let expected = bls::aggregate(&[first.signature, second.signature]).unwrap();
        assert_eq!(aggregate.signature, expected);
    }

    #[test]
    fn a_repeated_position_keeps_the_first_signature() {
        let mut pool = AttestationPool::default();
        let first = vote(5, 0, 10);
        let mut repeat = vote(5, 0, 10);
        repeat.signature = vote(5, 0, 11).signature;
        pool.insert(&first, 1, 2);
        pool.insert(&repeat, 1, 2);

        let aggregate = pool.aggregate(data(5).hash_tree_root(), 5, 0).unwrap();
        assert_eq!(
            aggregate.signature,
            bls::aggregate(&[first.signature]).unwrap()
        );
    }

    #[test]
    fn nothing_is_answered_for_another_committee_slot_or_data() {
        let mut pool = AttestationPool::default();
        pool.insert(&vote(5, 0, 10), 0, 2);
        assert!(pool.aggregate(data(5).hash_tree_root(), 5, 1).is_none());
        assert!(pool.aggregate(data(5).hash_tree_root(), 6, 0).is_none());
        assert!(pool.aggregate(data(6).hash_tree_root(), 5, 0).is_none());
    }

    #[test]
    fn block_candidates_take_the_better_of_votes_and_a_recorded_aggregate() {
        let mut pool = AttestationPool::default();
        pool.insert(&vote(5, 0, 10), 0, 3);
        // A recorded aggregate for the same committee covering two members
        // beats the one pooled vote.
        let mut recorded = pool.aggregate(data(5).hash_tree_root(), 5, 0).unwrap();
        recorded.aggregation_bits.set(1, true).unwrap();
        pool.insert_aggregate(recorded.clone());
        // A second committee has only votes.
        pool.insert(&vote(5, 1, 11), 0, 2);

        let mut candidates = pool.block_candidates();
        candidates.sort_by_key(single_committee);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0], recorded);
        assert_eq!(single_committee(&candidates[1]), Some(1));
    }

    #[test]
    fn votes_an_epoch_old_are_dropped() {
        let mut pool = AttestationPool::default();
        pool.insert(&vote(5, 0, 10), 0, 2);
        pool.insert(&vote(5 + preset::slots_per_epoch(), 0, 11), 0, 2);
        assert!(pool.aggregate(data(5).hash_tree_root(), 5, 0).is_none());
    }

    /// The prune skips its scan only when nothing held is stale, judged from
    /// the oldest slot held rather than the slot it last ran at. A vote that
    /// arrives already stale after a prune at a later slot (gossip admits the
    /// previous epoch's) is dropped by the next prune at that same slot,
    /// exactly as a full scan would drop it, and its bytes are given back.
    #[test]
    fn a_stale_vote_inserted_after_a_prune_is_dropped_by_the_next_one() {
        let mut pool = AttestationPool::default();
        let later = 5 + 2 * preset::slots_per_epoch();
        assert!(pool.insert(&vote(later, 0, 10), 0, 2));
        pool.prune_before(later);
        assert_eq!(pool.oldest_slot, Some(later));

        assert!(
            pool.insert(&vote(5, 0, 11), 0, 2),
            "the insert's own prune is at 5"
        );
        assert_eq!(pool.oldest_slot, Some(5));
        assert!(pool.aggregate(data(5).hash_tree_root(), 5, 0).is_some());
        assert_eq!(pool.bytes_after_prune(later), votes_bytes(2));

        pool.prune_before(later);
        assert!(pool.aggregate(data(5).hash_tree_root(), 5, 0).is_none());
        assert!(
            pool.aggregate(data(later).hash_tree_root(), later, 0)
                .is_some()
        );
        assert_eq!(pool.bytes(), votes_bytes(2));
        assert_eq!(pool.oldest_slot, Some(later));

        // An aggregate lowers the watermark the same way.
        let mut stale = pool
            .aggregate(data(later).hash_tree_root(), later, 0)
            .unwrap();
        stale.data = data(5);
        assert!(pool.insert_aggregate(stale));
        assert_eq!(pool.oldest_slot, Some(5));
        pool.prune_before(later);
        assert!(pool.snapshot(Some(5), None).is_empty());
        assert_eq!(pool.bytes(), votes_bytes(2));

        // A prune that drops everything leaves nothing to watch.
        pool.prune_before(later + preset::slots_per_epoch());
        assert_eq!(pool.oldest_slot, None);
        assert_eq!(pool.bytes(), 0);
    }

    /// A new data and committee entry past the byte budget is refused, a
    /// vote into an entry already held is not, and pruning gives the budget
    /// back.
    #[test]
    fn the_pool_refuses_entries_past_its_byte_budget() {
        let committee_len = 4;
        let mut pool = AttestationPool::with_byte_budget(votes_bytes(committee_len));
        let data = |slot: Slot, root: u8| AttestationData {
            slot,
            index: 0,
            beacon_block_root: Root::repeat_byte(root),
            source: Checkpoint::default(),
            target: Checkpoint::default(),
        };
        let vote = |data: AttestationData, attester| SingleAttestation {
            committee_index: 0,
            attester_index: attester,
            data,
            signature: BlsSignature::default(),
        };
        assert!(pool.insert(&vote(data(1, 1), 0), 0, committee_len));
        assert!(pool.insert(&vote(data(1, 1), 1), 1, committee_len));
        assert!(
            !pool.insert(&vote(data(1, 1), 1), 1, committee_len),
            "the position is taken"
        );
        assert!(
            !pool.insert(&vote(data(1, 2), 0), 0, committee_len),
            "a second entry is past the budget"
        );
        assert_eq!(pool.bytes(), votes_bytes(committee_len));

        let later = 1 + preset::slots_per_epoch();
        assert!(pool.insert(&vote(data(later, 3), 0), 0, committee_len));
        assert_eq!(pool.bytes(), votes_bytes(committee_len));
    }

    /// The budget checks agree with the inserts without changing the pool:
    /// a new entry past the budget has no room, a vote into a held entry or
    /// a repeated position does, an entry the insert's prune would make room
    /// for does, and an aggregate that would not be kept anyway does.
    #[test]
    fn the_budget_checks_answer_what_the_inserts_would_do() {
        let committee_len = 4;
        let mut pool = AttestationPool::with_byte_budget(votes_bytes(committee_len));
        let data = |slot: Slot, root: u8| AttestationData {
            slot,
            index: 0,
            beacon_block_root: Root::repeat_byte(root),
            source: Checkpoint::default(),
            target: Checkpoint::default(),
        };
        // Signed, so the held votes aggregate.
        let vote = |data: AttestationData, attester: u64| SingleAttestation {
            committee_index: 0,
            attester_index: attester,
            signature: sign_for(attester as usize, data.hash_tree_root()),
            data,
        };
        assert!(pool.has_budget_for_attestation(&vote(data(1, 1), 0), committee_len));
        assert!(pool.insert(&vote(data(1, 1), 0), 0, committee_len));
        let bytes = pool.bytes();

        let other = vote(data(1, 2), 0);
        assert!(!pool.has_budget_for_attestation(&other, committee_len));
        assert!(
            !pool.insert(&other, 0, committee_len),
            "refused, as checked"
        );
        assert!(pool.has_budget_for_attestation(&vote(data(1, 1), 1), committee_len));
        assert!(
            pool.has_budget_for_attestation(&vote(data(1, 1), 0), committee_len),
            "a repeated position is not a budget refusal"
        );
        let later = vote(data(1 + preset::slots_per_epoch(), 3), 0);
        assert!(
            pool.has_budget_for_attestation(&later, committee_len),
            "the insert's prune makes room"
        );
        assert_eq!(pool.bytes(), bytes, "the checks change nothing");
        assert!(pool.holds_vote(&vote(data(1, 1), 0)));
        assert!(!pool.holds_vote(&other), "refused, so not held");
        assert!(pool.aggregate(data(1, 1).hash_tree_root(), 1, 0).is_some());

        // An aggregate past the budget has no room; one covering no more
        // than the one held is not kept anyway, so it is not a budget
        // refusal.
        let mut full = AttestationPool::with_byte_budget(votes_bytes(committee_len));
        full.insert(&vote(data(1, 1), 0), 0, committee_len);
        let aggregate = full.aggregate(data(1, 1).hash_tree_root(), 1, 0).unwrap();
        assert!(!full.has_budget_for_aggregate(&aggregate));
        assert!(!full.insert_aggregate(aggregate.clone()));
        let mut roomy = AttestationPool::default();
        assert!(roomy.has_budget_for_aggregate(&aggregate));
        assert!(roomy.insert_aggregate(aggregate.clone()));
        assert!(!roomy.insert_aggregate(aggregate.clone()), "not better");
        let mut tight = AttestationPool::with_byte_budget(roomy.bytes());
        assert!(tight.insert_aggregate(aggregate.clone()));
        assert!(
            tight.has_budget_for_aggregate(&aggregate),
            "a repeat is refused for coverage, not room"
        );
    }

    /// The snapshot narrows by slot and committee, and aggregates outside the
    /// lock to exactly what block production would pack from the same pool.
    #[test]
    fn a_snapshot_filters_and_aggregates_like_the_block_candidates() {
        let mut pool = AttestationPool::default();
        pool.insert(&vote(5, 0, 10), 0, 4);
        pool.insert(&vote(5, 0, 11), 2, 4);
        pool.insert(&vote(5, 3, 12), 1, 2);
        pool.insert(&vote(6, 0, 13), 0, 3);

        let all = pool.snapshot(None, None);
        assert_eq!(all.len(), 3);
        let mut from_snapshot: Vec<Attestation> = all
            .iter()
            .filter_map(PoolEntrySnapshot::best_aggregate)
            .collect();
        let mut candidates = pool.block_candidates();
        let key =
            |attestation: &Attestation| (attestation.data.slot, single_committee(attestation));
        from_snapshot.sort_by_key(key);
        candidates.sort_by_key(key);
        assert_eq!(from_snapshot, candidates);

        let slot_five = pool.snapshot(Some(5), None);
        assert_eq!(slot_five.len(), 2);
        let committee_zero = pool.snapshot(None, Some(0));
        assert_eq!(committee_zero.len(), 2, "slots 5 and 6");
        let one = pool.snapshot(Some(5), Some(0));
        assert_eq!(one.len(), 1);
        let aggregate = one[0].best_aggregate().unwrap();
        assert_eq!(set_bits(&aggregate), 2);
        assert!(pool.snapshot(Some(9), None).is_empty());
    }

    /// A vote bucket copied out of the pool aggregates, after the pool is
    /// gone, to the attestation built by hand from the same votes: the bits
    /// of the positions that voted and the BLS aggregate of their signatures.
    /// `None` exactly where the pool has no bucket, and a recorded aggregate
    /// is never answered in place of the votes.
    #[test]
    fn a_vote_bucket_snapshot_aggregates_outside_the_pool() {
        let mut pool = AttestationPool::default();
        let (first, second) = (vote(5, 2, 10), vote(5, 2, 11));
        pool.insert(&first, 1, 4);
        pool.insert(&second, 3, 4);
        let root = data(5).hash_tree_root();

        let snapshot = pool.snapshot_votes(root, 5, 2).unwrap();
        // A recorded aggregate covering more does not change the bucket's
        // answer.
        let mut wide = snapshot.clone().aggregate().unwrap();
        wide.aggregation_bits.set(0, true).unwrap();
        assert!(pool.insert_aggregate(wide));
        drop(pool);

        let aggregate = snapshot.aggregate().unwrap();
        let mut expected_bits = AggregationBits::with_length(4).unwrap();
        expected_bits.set(1, true).unwrap();
        expected_bits.set(3, true).unwrap();
        let mut expected_committee = CommitteeBits::default();
        expected_committee.set(2, true).unwrap();
        let expected = Attestation {
            aggregation_bits: expected_bits,
            data: data(5),
            signature: bls::aggregate(&[first.signature, second.signature]).unwrap(),
            committee_bits: expected_committee,
        };
        assert_eq!(aggregate, expected);

        let mut pool = AttestationPool::default();
        pool.insert(&first, 1, 4);
        assert!(pool.snapshot_votes(root, 6, 2).is_none(), "another slot");
        assert!(
            pool.snapshot_votes(root, 5, 3).is_none(),
            "another committee"
        );
        assert!(
            pool.snapshot_votes(data(6).hash_tree_root(), 5, 2)
                .is_none(),
            "other data"
        );
    }

    /// A bucket whose only insert named a position outside the committee
    /// holds no vote: its snapshot exists, as the bucket does, and
    /// aggregates to nothing, as the pool's own answer always did.
    #[test]
    fn a_bucket_without_a_vote_aggregates_to_nothing() {
        let mut pool = AttestationPool::default();
        assert!(!pool.insert(&vote(5, 0, 10), 7, 2), "position out of range");
        let root = data(5).hash_tree_root();
        let snapshot = pool.snapshot_votes(root, 5, 0).unwrap();
        assert!(snapshot.aggregate().is_none());
        assert!(pool.aggregate(root, 5, 0).is_none());
        assert!(pool.block_candidates().is_empty());
    }

    /// The block-candidate snapshot is taken under the lock and aggregated
    /// after it is released; meanwhile the pool takes new votes, which the
    /// snapshot does not see. Each candidate matches a hand-built aggregate
    /// of the votes the snapshot copied, and a recorded aggregate covering
    /// more wins its committee.
    #[test]
    fn block_candidates_aggregate_from_a_snapshot_taken_under_the_lock() {
        let pool = std::sync::Mutex::new(AttestationPool::default());
        let (a, b, c) = (vote(5, 0, 10), vote(5, 0, 11), vote(5, 1, 12));
        {
            let mut held = pool.lock().unwrap();
            held.insert(&a, 0, 3);
            held.insert(&b, 2, 3);
            held.insert(&c, 1, 2);
            let mut recorded = held.aggregate(data(5).hash_tree_root(), 5, 1).unwrap();
            recorded.aggregation_bits.set(0, true).unwrap();
            assert!(held.insert_aggregate(recorded));
        }

        let snapshot = pool.lock().unwrap().snapshot_block_candidates();
        // The guard is gone: the pool takes a new vote while the snapshot
        // aggregates, and the snapshot does not see it.
        assert!(pool.lock().unwrap().insert(&vote(5, 0, 13), 1, 3));
        let mut candidates = snapshot.aggregate();
        candidates.sort_by_key(single_committee);

        assert_eq!(candidates.len(), 2);
        assert_eq!(
            candidates[0].signature,
            bls::aggregate(&[a.signature, b.signature]).unwrap()
        );
        assert_eq!(set_bits(&candidates[0]), 2, "the later vote is not in it");
        assert_eq!(single_committee(&candidates[1]), Some(1));
        assert_eq!(set_bits(&candidates[1]), 2, "the recorded aggregate wins");
        assert_eq!(
            pool.lock().unwrap().block_candidates().len(),
            2,
            "the pool's own answer still covers both committees"
        );
    }

    /// `votes` at `positions` of a committee of `len`, aggregated from scratch
    /// by hand: what every incremental aggregate must equal.
    fn from_scratch(
        votes: &[(usize, SingleAttestation)],
        len: usize,
        committee: u64,
    ) -> Attestation {
        let mut bits = AggregationBits::with_length(len).unwrap();
        for (position, _) in votes {
            bits.set(*position, true).unwrap();
        }
        let mut committee_bits = CommitteeBits::default();
        committee_bits.set(committee as usize, true).unwrap();
        let signatures: Vec<BlsSignature> = votes.iter().map(|(_, vote)| vote.signature).collect();
        Attestation {
            aggregation_bits: bits,
            data: votes[0].1.data,
            signature: bls::aggregate(&signatures).unwrap(),
            committee_bits,
        }
    }

    /// Each aggregate adds only the votes since the bucket's last one to
    /// that one's signature, and still comes out exactly as aggregating every
    /// vote from scratch does, bits and bytes, through the aggregate route
    /// and through the block candidates alike, with votes arriving between
    /// aggregates and positions across more than one bitset word. A
    /// snapshot with nothing new needs no BLS work at all, and a snapshot
    /// older than the memo never makes the memo cover less.
    #[test]
    fn each_aggregate_builds_on_the_last_and_equals_one_from_scratch() {
        let len = 70;
        let mut pool = AttestationPool::default();
        let root = data(5).hash_tree_root();
        let voted: Vec<(usize, SingleAttestation)> = [0, 3, 64, 65, 7, 69]
            .into_iter()
            .enumerate()
            .map(|(validator, position)| (position, vote(5, 2, validator as u64)))
            .collect();
        let insert = |pool: &mut AttestationPool, votes: &[(usize, SingleAttestation)]| {
            for (position, vote) in votes {
                assert!(pool.insert(vote, *position, len));
            }
        };

        insert(&mut pool, &voted[..2]);
        let stale = pool.snapshot_votes(root, 5, 2).unwrap();
        assert_eq!(stale.votes.len(), 2);
        assert!(stale.memo.is_none());
        let first = pool
            .snapshot_votes(root, 5, 2)
            .unwrap()
            .aggregate()
            .unwrap();
        assert_eq!(first, from_scratch(&voted[..2], len, 2));

        insert(&mut pool, &voted[2..4]);
        let snapshot = pool.snapshot_votes(root, 5, 2).unwrap();
        assert_eq!(snapshot.memo.as_ref().unwrap().count, 2);
        assert_eq!(
            snapshot
                .votes
                .iter()
                .map(|(position, _)| *position)
                .collect::<Vec<_>>(),
            [64, 65],
            "only the votes since"
        );
        assert_eq!(
            snapshot.aggregate().unwrap(),
            from_scratch(&voted[..4], len, 2)
        );

        // Nothing new: the memo is the aggregate, with nothing to add.
        let unchanged = pool.snapshot_votes(root, 5, 2).unwrap();
        assert!(unchanged.votes.is_empty());
        assert_eq!(
            unchanged.aggregate().unwrap(),
            from_scratch(&voted[..4], len, 2)
        );

        insert(&mut pool, &voted[4..]);
        let entries = pool.snapshot(Some(5), Some(2));
        assert_eq!(
            entries[0].votes.len(),
            2,
            "the candidates add only the votes since too"
        );
        assert_eq!(
            entries[0].best_aggregate().unwrap(),
            from_scratch(&voted, len, 2)
        );
        let memo = || pool.votes[&(root, 2)].memo.lock().unwrap().clone().unwrap();
        assert_eq!(memo().count, 6);

        // The snapshot taken first aggregates its own two votes, and its
        // smaller memo is not kept over the newer one.
        assert_eq!(stale.aggregate().unwrap(), first);
        assert_eq!(memo().count, 6);
        assert_eq!(
            pool.aggregate(root, 5, 2).unwrap(),
            from_scratch(&voted, len, 2)
        );
    }

    /// A bucket made again under the same key after a prune starts with no
    /// memo: a snapshot of the pruned bucket remembers into that bucket's own
    /// cell, so the new bucket's aggregate never carries the old votes.
    #[test]
    fn a_pruned_buckets_memo_never_reaches_its_successor() {
        let mut pool = AttestationPool::default();
        let root = data(5).hash_tree_root();
        let (a, b, c) = (vote(5, 0, 10), vote(5, 0, 11), vote(5, 0, 12));
        pool.insert(&a, 0, 4);
        pool.insert(&b, 1, 4);
        let old = pool.snapshot_votes(root, 5, 0).unwrap();

        pool.prune_before(5 + 2 * preset::slots_per_epoch());
        assert!(pool.snapshot_votes(root, 5, 0).is_none());
        assert!(pool.insert(&c, 2, 4));
        assert_eq!(
            old.aggregate().unwrap(),
            from_scratch(&[(0, a), (1, b)], 4, 0)
        );

        let fresh = pool.snapshot_votes(root, 5, 0).unwrap();
        assert!(fresh.memo.is_none());
        assert_eq!(
            fresh.aggregate().unwrap(),
            from_scratch(&[(2, c)], 4, 0),
            "only the new bucket's vote"
        );
    }

    /// A recorded aggregate covering more members than the pooled votes wins,
    /// as it does for block production.
    #[test]
    fn a_snapshot_prefers_the_better_covered_aggregate() {
        let mut pool = AttestationPool::default();
        pool.insert(&vote(5, 0, 10), 0, 4);
        let mut wide = pool.aggregate(data(5).hash_tree_root(), 5, 0).unwrap();
        for position in 1..4 {
            wide.aggregation_bits.set(position, true).unwrap();
        }
        assert!(pool.insert_aggregate(wide.clone()));
        let snapshot = pool.snapshot(Some(5), Some(0));
        assert_eq!(snapshot[0].best_aggregate().unwrap(), wide);
    }

    /// `signature` negated: the same compressed point with its sign flag
    /// flipped. A validator with key `-P` signing what `P` signs produces it.
    fn negated(signature: BlsSignature) -> BlsSignature {
        let mut bytes = signature.0;
        bytes[0] ^= 0x20;
        BlsSignature(bytes)
    }

    /// Two valid votes on one `AttestationData` whose signatures add up to
    /// the point at infinity, as votes of validators with keys `P` and `-P`
    /// do (consensus-specs #5906).
    fn cancelling_votes(slot: Slot, committee: u64) -> (SingleAttestation, SingleAttestation) {
        let first = vote(slot, committee, 10);
        let mut second = vote(slot, committee, 11);
        second.signature = negated(first.signature);
        assert_eq!(
            bls::aggregate(&[first.signature, second.signature])
                .unwrap()
                .0,
            bls::G2_POINT_AT_INFINITY,
            "the two signatures cancel"
        );
        (first, second)
    }

    #[test]
    fn votes_whose_signatures_cancel_aggregate_to_nothing_and_are_not_remembered() {
        let mut pool = AttestationPool::default();
        let root = data(5).hash_tree_root();
        let (first, second) = cancelling_votes(5, 0);
        pool.insert(&first, 0, 4);
        pool.insert(&second, 1, 4);

        assert_eq!(pool.aggregate(root, 5, 0), None);
        assert!(pool.block_candidates().is_empty());
        assert!(
            pool.votes[&(root, 0)].memo.lock().unwrap().is_none(),
            "no aggregate at infinity is remembered"
        );
    }

    #[test]
    fn a_vote_cancelling_the_remembered_aggregate_leaves_that_aggregate() {
        let mut pool = AttestationPool::default();
        let root = data(5).hash_tree_root();
        let (first, second) = cancelling_votes(5, 0);
        pool.insert(&first, 0, 4);
        let remembered = pool.aggregate(root, 5, 0).unwrap();

        pool.insert(&second, 1, 4);
        assert_eq!(pool.aggregate(root, 5, 0), Some(remembered.clone()));
        assert_eq!(pool.block_candidates(), vec![remembered]);
        let memo = pool.votes[&(root, 0)].memo.lock().unwrap().clone().unwrap();
        assert_eq!((memo.count, memo.signature), (1, first.signature));

        // One more vote moves the sum off infinity, and every vote aggregates.
        let third = vote(5, 0, 12);
        pool.insert(&third, 2, 4);
        assert_eq!(
            pool.aggregate(root, 5, 0).unwrap(),
            from_scratch(&[(0, first), (1, second), (2, third)], 4, 0)
        );
    }
}
