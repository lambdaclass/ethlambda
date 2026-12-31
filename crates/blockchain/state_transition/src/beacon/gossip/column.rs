//! `data_column_sidecar_{subnet_id}` gossip validation: fulu's
//! `validate_data_column_sidecar_gossip` (`specs/fulu/p2p-interface.md`), and
//! gloas's modified one (`specs/gloas/p2p-interface.md`) in the `_gloas`
//! functions beside it.
//!
//! Also every check the chain relies on before it keeps a sidecar gossip did
//! not accept ([`chain_checks`]): one fetched over req/resp, one gossip queued
//! or had no free permit for, or a parked one whose block has since imported
//! (its parent, for a fulu sidecar; its own block, for a gloas one). The chain
//! actor stores whatever reaches it without checking it
//! again, so these are the only checks such a sidecar gets.

use std::collections::HashMap;

use ethlambda_storage::{CacheKey, RationedState};
use ethlambda_types::ShortRoot;
use rayon::prelude::*;
use tracing::debug;

use super::{
    FinalizedAncestry, IgnoreReason, Outcome, QueueReason, RejectReason, SeenBlockColumns,
    SeenColumns, finalized_ancestry, finalized_start_slot, is_future_slot,
};
use crate::beacon::bls;
use crate::beacon::config::Config;
use crate::beacon::constants::DOMAIN_BEACON_PROPOSER;
use crate::beacon::containers::BeaconState;
use crate::beacon::containers::DataColumnSidecar as AnyDataColumnSidecar;
use crate::beacon::containers::fulu::DataColumnSidecar;
use crate::beacon::containers::gloas;
use crate::beacon::containers::{SignedBeaconBlock, SignedBeaconBlockHeader};
use crate::beacon::das;
use crate::beacon::fork_choice::{self, Store};
use crate::beacon::helpers::accessors::get_beacon_proposer_index;
use crate::beacon::helpers::misc::{
    compute_domain, compute_epoch_at_slot, compute_signing_root, compute_start_slot_at_epoch,
};
use crate::beacon::lean_boundary::lean_block_unreachable;
use crate::beacon::precheck;
use crate::beacon::preset;
use crate::beacon::primitives::HashTreeRoot as _;
use crate::beacon::primitives::{BlsSignature, Epoch, KzgCommitment, Root, Slot, ValidatorIndex};
use crate::beacon::stf;
use crate::metrics;

/// The rules that read only the sidecar, the clock and the store's metadata.
///
/// `Err` carries the verdict; `Ok` sends the sidecar on to [`stateful_checks`].
pub fn cheap_checks(
    seen: &SeenColumns,
    store: &Store,
    sidecar: &DataColumnSidecar,
    subnet_id: u64,
    now_ms: u64,
) -> Result<(), Outcome> {
    let config = store.config();
    // [REJECT] The sidecar is structurally valid.
    if !fork_choice::verify_data_column_sidecar(sidecar, &config) {
        return Err(Outcome::Reject(RejectReason::Malformed));
    }
    // [REJECT] The sidecar is for the correct subnet.
    if das::compute_subnet_for_data_column_sidecar(sidecar.index) != subnet_id {
        return Err(Outcome::Reject(RejectReason::WrongSubnet));
    }
    let header = &sidecar.signed_block_header.message;
    // [IGNORE] The sidecar is not from a future slot.
    if is_future_slot(&config, header.slot, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::FutureSlot));
    }
    // [IGNORE] The sidecar is from a slot greater than the latest finalized slot.
    if header.slot <= finalized_start_slot(store) {
        return Err(Outcome::Ignore(IgnoreReason::Finalized));
    }
    // [IGNORE] The first valid sidecar for its (slot, proposer, index).
    if seen.contains(header.slot, header.proposer_index, sidecar.index) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    // [IGNORE] Already stored, fetched over req/resp before gossip delivered
    // it. Everything past here is the expensive part and would change
    // nothing.
    if store.has_data_column(header.slot, &header.hash_tree_root(), sidecar.index) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadyStored));
    }
    Ok(())
}

/// The rules that need the parent's post-state. Runs on a blocking thread,
/// and reads states only from the cache, as [`super::block::stateful_checks`]
/// does.
///
/// The header's rules first ([`judge_header_against_parent`]), then the
/// inclusion proof and the KZG proofs, and the lookahead last: every
/// REJECT-worthy rule is settled before the one rule that may only queue.
///
/// The parent's state is looked up before the inclusion proof here, unlike in
/// the chain checks ([`ChainPrechecks`]), which check the proof first: this
/// lookup is a state cache read that queues on a miss, never a rebuild from
/// storage, so a bad proof costs this path no cold read. The chain checks are
/// the ones that may rebuild a parent state, and bound how many at once.
pub fn stateful_checks(store: &Store, sidecar: &DataColumnSidecar) -> Outcome {
    match fulu_before_kzg(store, sidecar) {
        Err(outcome) => outcome,
        Ok(if_proven) => after_kzg(
            &fork_choice::ColumnCells {
                index: sidecar.index,
                column: &sidecar.column,
                commitments: &sidecar.kzg_commitments,
                proofs: &sidecar.kzg_proofs,
            },
            if_proven,
        ),
    }
}

/// [`stateful_checks`] or [`stateful_checks_gloas`], by fork, over several
/// sidecars: each gets the verdict it would get alone, in order.
///
/// What several of them share is done once: one lookup (and decode) of a gloas
/// block however many of its columns are here, and one KZG batch over every
/// sidecar that reaches its proofs, whichever block it is of, with a failed
/// batch checked again column by column ([`proofs_hold`]). For the gossip
/// queue, which takes at most [`KZG_BATCH_COLUMNS`] at a time.
pub fn stateful_checks_batch(store: &Store, sidecars: &[&AnyDataColumnSidecar]) -> Vec<Outcome> {
    let mut blocks: HashMap<Root, Result<GloasBlock, Outcome>> = HashMap::new();
    for sidecar in sidecars {
        if let AnyDataColumnSidecar::Gloas(sidecar) = sidecar {
            let root = sidecar.beacon_block_root;
            blocks
                .entry(root)
                .or_insert_with(|| gloas_block(store, &root));
        }
    }
    // The cells to prove and the verdict they lead to, or the verdict of the
    // rules before them.
    let mut cells = Vec::with_capacity(sidecars.len());
    let before_kzg: Vec<Result<Outcome, Outcome>> = sidecars
        .iter()
        .map(|sidecar| {
            let (commitments, if_proven): (&[KzgCommitment], Outcome) = match sidecar {
                AnyDataColumnSidecar::Fulu(sidecar) => {
                    let if_proven = fulu_before_kzg(store, sidecar)?;
                    (&sidecar.kzg_commitments, if_proven)
                }
                AnyDataColumnSidecar::Gloas(sidecar) => {
                    let block = blocks
                        .get(&sidecar.beacon_block_root)
                        .ok_or(Outcome::Ignore(IgnoreReason::Internal))?;
                    (gloas_before_kzg(sidecar, block)?, Outcome::Accept)
                }
            };
            cells.push(ColumnRef::from(*sidecar).cells(commitments));
            Ok(if_proven)
        })
        .collect();
    let mut proven = proofs_hold(&cells).into_iter();
    before_kzg
        .into_iter()
        .map(|before| match before {
            Err(outcome) => outcome,
            // One answer per `Ok`, in order: `cells` was filled beside it.
            Ok(if_proven) if proven.next() == Some(true) => if_proven,
            Ok(_) => Outcome::Reject(RejectReason::Kzg),
        })
        .collect()
}

/// `if_proven` when `cells` match their commitments and proofs.
fn after_kzg(cells: &fork_choice::ColumnCells<'_>, if_proven: Outcome) -> Outcome {
    // [REJECT] Every cell matches its commitment and proof.
    if proof_holds(cells) {
        if_proven
    } else {
        Outcome::Reject(RejectReason::Kzg)
    }
}

/// Every rule of [`stateful_checks`] but the KZG proofs. An `Err` is the
/// verdict whatever the proofs say; an `Ok` is the verdict if they hold.
fn fulu_before_kzg(store: &Store, sidecar: &DataColumnSidecar) -> Result<Outcome, Outcome> {
    let signed_header = &sidecar.signed_block_header;
    let header = &signed_header.message;
    let parent_known = store.has_block(&header.parent_root);
    let parent_state = if parent_known {
        store.cached_state(CacheKey::BlockState(header.parent_root))
    } else {
        None
    };
    // [IGNORE] The parent has been seen and passed validation (MAY queue).
    // Queued only once a recent state verified the header's signature, as a
    // queued block is (`super::block::queue_if_signed`): a queued column goes
    // on to the chain actor's `PendingDataColumns`, where each block root it
    // names takes one of its slot's few parking places, and a header nothing
    // can check would let anyone take them.
    let Some(parent_state) = parent_state else {
        let reason = if parent_known {
            QueueReason::ParentNotReady
        } else {
            QueueReason::ParentUnknown
        };
        return Err(match recent_signature(store, signed_header) {
            RecentSignature::Verified => Outcome::Queue(reason),
            RecentSignature::Forged => Outcome::Reject(RejectReason::BadSignature),
            RecentSignature::UnknownProposer | RecentSignature::Unjudged => {
                Outcome::Ignore(IgnoreReason::SignatureUnverified)
            }
        });
    };
    judge_header_against_parent(store, signed_header, &parent_state, PastLookahead::Queue)?;
    // [REJECT] The commitments are the ones the block committed to.
    if !fork_choice::verify_data_column_sidecar_inclusion_proof(sidecar) {
        return Err(Outcome::Reject(RejectReason::InclusionProof));
    }
    // [IGNORE] The sidecar's slot is outside the parent state's proposer
    // lookahead window (MAY queue). Only once the proofs hold: a sidecar whose
    // proofs fail is a REJECT whatever its slot.
    Ok(match lookahead_covers(&parent_state, header.slot) {
        Ok(()) => Outcome::Accept,
        Err(outcome) => outcome,
    })
}

/// What the chain may do with a sidecar [`chain_checks`] judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainVerdict {
    /// Passed every rule: the chain stores it as it is.
    Keep,
    /// The block it is judged against has no post-state yet: its parent for a
    /// fulu sidecar, its own block for a gloas one (whose commitments are in
    /// that block's bid). The chain parks it and sends it back through
    /// [`chain_checks_for`] once that block imports. Whether its header
    /// signature was verified before it was parked decides what a second copy
    /// under the same parking key may do (see [`HeaderSignature`]).
    AwaitParent(HeaderSignature),
    /// Not kept. The outcome says why: an `Ignore` or a `Reject`, or
    /// `Queue(ParentNotReady)` when the parent has a post-state but its
    /// finalized-ancestry walk cannot finish, which no import will fix.
    Drop(Outcome),
}

/// Whether a sidecar sent to be parked had its signed header's signature
/// verified first.
///
/// A parked sidecar takes its `(slot, block_root, index)` key, and copies under
/// one key differ in nothing the proofs checked before parking can tell apart
/// but that signature: the header's message is the block root itself, and the
/// cells and proofs are bound to its commitments. So the chain actor keeps a
/// verified copy over an unverified one, and treats a second unverified copy
/// with another signature as a sign the one it holds may be forged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderSignature {
    /// A recent state verified it: this copy carries its proposer's signature.
    Verified,
    /// Nothing checked it: no cached state names its proposer (a fetched
    /// sidecar range sync ran ahead of the head for), or the sidecar carries
    /// no signature at all (gloas).
    Unverified,
}

/// Every check the chain relies on before it keeps a sidecar gossip did not
/// accept.
///
/// The gossip rules minus the two that only mean something on a gossip topic
/// (the subnet match and the seen cache), with two differences that both come
/// from running with no gossipsub cache waiting on the answer:
///
/// - The parent's post-state may come from the database, not only from the
///   state cache: a parent whose state was written out is still a parent.
/// - A slot outside the parent state's proposer lookahead is answered by
///   bringing the parent into the slot's epoch ([`advanced_proposer`]): to the
///   epoch's first slot through the store's checkpoint single flight, a few
///   such advances at once and the column dropped as overloaded past that,
///   rather than queued. Nothing would ever come along to answer it later.
///
/// Runs off both actors. It costs a KZG batch and a BLS verification per
/// sidecar, and those used to run on the chain actor's single thread. The p2p
/// layer judges the sidecars of one block together, through
/// [`ChainPrechecks`] and [`kzg_verdicts`], which give each sidecar the
/// verdict this gives it alone.
pub fn chain_checks(store: &Store, sidecar: &DataColumnSidecar, now_ms: u64) -> ChainVerdict {
    match ChainPrechecks::new(store, now_ms).check_fulu(sidecar) {
        Ok(pending) => kzg_verdict_ref(&ColumnRef::Fulu(sidecar), &pending),
        Err(verdict) => verdict,
    }
}

/// [`chain_checks`] or [`chain_checks_gloas`], by the sidecar's shape.
pub fn chain_checks_for(
    store: &Store,
    sidecar: &AnyDataColumnSidecar,
    now_ms: u64,
) -> ChainVerdict {
    match ChainPrechecks::new(store, now_ms).check(sidecar) {
        Ok(pending) => kzg_verdict(sidecar, &pending),
        Err(verdict) => verdict,
    }
}

/// [`chain_checks`] for a gloas sidecar: the gloas gossip rules minus the two
/// that only mean something on a gossip topic (the subnet match and the seen
/// cache).
///
/// What the stateful half cannot yet judge is [`ChainVerdict::AwaitParent`]:
/// a block not seen, or seen without a post-state. Unlike a fulu header, a
/// gloas sidecar carries no signature, so nothing here can refuse a forged one
/// before it is parked; the future-slot and finalized rules bound how long a
/// made-up key can sit there.
pub fn chain_checks_gloas(
    store: &Store,
    sidecar: &gloas::DataColumnSidecar,
    now_ms: u64,
) -> ChainVerdict {
    match ChainPrechecks::new(store, now_ms).check_gloas(sidecar) {
        Ok(pending) => kzg_verdict_ref(&ColumnRef::Gloas(sidecar), &pending),
        Err(verdict) => verdict,
    }
}

/// The chain checks up to, and not including, the KZG proofs, for the sidecars
/// of one block: every rule that does not read the cells, in the order
/// [`chain_checks`] and [`chain_checks_gloas`] run them.
///
/// The rules that read nothing of a sidecar but what every sidecar of its
/// block carries run once per block rather than once per sidecar. For fulu
/// that is everything judged against the signed header ([`judge_header`]):
/// finding the parent's post-state, or the recent-state signature check before
/// parking ([`recent_signature`]), then `NotAfterParent`, the signature, the
/// expected proposer (past the lookahead, the parent advanced to the slot's
/// epoch start through the store's checkpoint single flight) and finalized
/// ancestry. For gloas it is finding and decoding the block the sidecar names
/// ([`gloas_block`]). An answer is worked out the first time a sidecar gets as
/// far as needing it, so a group whose sidecars all stop earlier (all already
/// stored, say) pays for none of it, and is remembered under everything it
/// read of the sidecar: the signed header's root *and* signature, so a forged
/// signature over a block's header is judged on its own, or the block root.
/// A fulu parent's post-state that could not be read, whatever the error, is
/// an answer too: it drops every sidecar of the header (`Ignore(Internal)`),
/// and the next group reads the state again.
/// Everything else (the structure, the clock, finality, `AlreadyStored`, the
/// inclusion proof, the slot match and shape against the bid's commitments)
/// runs for every sidecar, in its place.
///
/// `Err` is the verdict whatever the proofs say. `Ok` means every rule before
/// the proofs passed, and the proofs are the last rule on this path, so the
/// sidecar is [`ChainVerdict::Keep`] exactly when they verify: hand it to
/// [`kzg_verdict`], or to [`kzg_verdicts`] with the other sidecars of the same
/// block. A fulu sidecar whose parent has no post-state yet is `Ok` too, and
/// is [`ChainVerdict::AwaitParent`] exactly when its proofs verify: its
/// inclusion and KZG proofs need no parent state, so they are settled before
/// it is parked, where one copy per `(slot, block_root, index)` is kept. A
/// gloas sidecar without its block is still `Err(AwaitParent)`, since its
/// commitments are in that block's bid.
///
/// Meant to live as long as one group's checks. Each answer it remembers is the
/// store as it stood when that answer was first worked out, not when a later
/// sidecar asks: a parent whose post-state lands partway through a group
/// leaves the rest of the group parked on the answer given before it. That
/// costs a round trip, not the sidecars: the chain actor's
/// `park_data_columns` sends back at once any sidecar whose block can be
/// judged by the time it arrives.
pub struct ChainPrechecks<'a> {
    store: &'a Store,
    now_ms: u64,
    /// Whether a fulu sidecar whose parent has no post-state is parked when
    /// no cached state can check its header's signature; see
    /// [`Self::dropping_unverified_headers`].
    parks_unverified_headers: bool,
    /// [`judge_header`]'s answers, by the signed header's root and signature.
    headers: HashMap<(Root, BlsSignature), Result<(), ChainVerdict>>,
    /// [`gloas_block`]'s answers, by block root.
    blocks: HashMap<Root, Result<GloasBlock, Outcome>>,
}

impl<'a> ChainPrechecks<'a> {
    /// Checks against `store`, with `now_ms` as the clock for every sidecar.
    pub fn new(store: &'a Store, now_ms: u64) -> Self {
        Self {
            store,
            now_ms,
            parks_unverified_headers: true,
            headers: HashMap::new(),
            blocks: HashMap::new(),
        }
    }

    /// These checks, dropping (`Ignore(SignatureUnverified)`) rather than
    /// parking a fulu sidecar whose parent has no post-state when no cached
    /// state can check its header's signature: its proposer is newer than the
    /// head state, or no state is cached at all. Gossip's own rules do the
    /// same ([`stateful_checks`]).
    ///
    /// For a gossiped sidecar gossip did not finish judging (no permit was
    /// free), which anyone can send. Each block root parked takes one of its
    /// slot's few places in the chain actor's parking lot, so made-up headers
    /// nothing can check would shut an honest block's columns out of it. A
    /// sidecar this node asked a peer for is still parked: range sync can run
    /// far enough ahead of the head that a block's proposer joined after the
    /// head state, and its columns would otherwise wait for the by-root fetch.
    pub fn dropping_unverified_headers(mut self) -> Self {
        self.parks_unverified_headers = false;
        self
    }

    /// The verdict, when a rule before the KZG proofs settles it, or what the
    /// proofs are checked against.
    pub fn check(&mut self, sidecar: &AnyDataColumnSidecar) -> Result<PendingKzg, ChainVerdict> {
        match sidecar {
            AnyDataColumnSidecar::Fulu(sidecar) => self.check_fulu(sidecar),
            AnyDataColumnSidecar::Gloas(sidecar) => self.check_gloas(sidecar),
        }
    }

    /// [`Self::check`] for a fulu sidecar.
    fn check_fulu(&mut self, sidecar: &DataColumnSidecar) -> Result<PendingKzg, ChainVerdict> {
        let store = self.store;
        let config = store.config();
        // [REJECT] The sidecar is structurally valid. First, so a peer
        // answering a fetch with garbage cannot make this pay for a state read
        // or a KZG batch.
        if !fork_choice::verify_data_column_sidecar(sidecar, &config) {
            return Err(ChainVerdict::Drop(Outcome::Reject(RejectReason::Malformed)));
        }
        let signed_header = &sidecar.signed_block_header;
        let header = &signed_header.message;
        // [IGNORE] Not from a future slot. Also what bounds
        // `advanced_proposer`'s `process_slots` in `judge_header`: a header
        // naming a slot far ahead would otherwise make it advance one slot at
        // a time towards that slot.
        if is_future_slot(&config, header.slot, self.now_ms) {
            return Err(ChainVerdict::Drop(Outcome::Ignore(
                IgnoreReason::FutureSlot,
            )));
        }
        // [IGNORE] From a slot greater than the latest finalized slot.
        if header.slot <= finalized_start_slot(store) {
            return Err(ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::Finalized)));
        }
        // [IGNORE] Already stored. Common during a range sync, whose
        // consecutive batches ask for overlapping spans of columns, and
        // everything after this is the expensive part.
        let header_root = header.hash_tree_root();
        if store.has_data_column(header.slot, &header_root, sidecar.index) {
            return Err(ChainVerdict::Drop(Outcome::Ignore(
                IgnoreReason::AlreadyStored,
            )));
        }
        // [REJECT] The commitments are the ones the block committed to. Per
        // sidecar: the commitments and the branch proving them are the
        // sidecar's own, not the header's. Before anything the parent's
        // post-state decides: it reads nothing but the sidecar, so a sidecar
        // with a bad proof costs no state read, cold or cached.
        if !fork_choice::verify_data_column_sidecar_inclusion_proof(sidecar) {
            return Err(ChainVerdict::Drop(Outcome::Reject(
                RejectReason::InclusionProof,
            )));
        }
        // Everything the signed header and the parent's post-state decide,
        // once per signed header. Inserted only once `judge_header` returns an
        // answer, so a panic inside it leaves nothing behind for the next
        // sidecar to read. A failed read of the parent's post-state is
        // inserted as a drop.
        let key = (header_root, signed_header.signature);
        let shared = match self.headers.get(&key) {
            Some(shared) => *shared,
            None => match judge_header(store, signed_header, self.parks_unverified_headers) {
                Ok(shared) => {
                    self.headers.insert(key, shared);
                    shared
                }
                // A failed read or a corrupt row is not a parent still to
                // come, so parking would wait for an import that need never
                // happen. Dropped instead, as a panic in this read used to
                // drop it. Remembered whatever the error, so the rest of the
                // group is dropped without reading again: most of these fail
                // the same way every time, a corrupt state after about a
                // second of rebuilding, and a block has up to 128 columns. An
                // error that would have passed costs the group, and the next
                // group reads again. The store has already logged the failure
                // at `error`, so this only notes which column met it.
                Err(Unjudged::ReadFailed(err)) => {
                    let slot = header.slot;
                    let column = sidecar.index;
                    debug!(
                        slot,
                        column,
                        parent_root = %ShortRoot(&header.parent_root.0),
                        %err,
                        "Could not read a data column's parent state; dropping its group"
                    );
                    let dropped = Err(ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::Internal)));
                    self.headers.insert(key, dropped);
                    dropped
                }
                // The parent's state is not cached and the store is already
                // rebuilding as many others for column checks as it allows,
                // or the slot is past the parent's lookahead and the store is
                // advancing as many other checkpoint states as it allows.
                // Dropped rather than waited for: this runs under a
                // validation permit the rest of its pool needs. Not remembered
                // either, so the group's next sidecar asks again. A by-root
                // lookup counts such a column as left out, as it does one
                // dropped for any other reason of this node's own (a failed
                // state read): an attempt spent, the peer not charged with
                // sending anything invalid.
                Err(Unjudged::Busy) => {
                    let slot = header.slot;
                    let column = sidecar.index;
                    debug!(
                        slot,
                        column,
                        parent_root = %ShortRoot(&header.parent_root.0),
                        "A data column's parent state needs a rebuild or an advance and \
                         those are at their bound; dropping the column"
                    );
                    return Err(ChainVerdict::Drop(Outcome::Ignore(
                        IgnoreReason::Overloaded,
                    )));
                }
            },
        };
        let awaits_parent = match shared {
            Ok(()) => None,
            // The parent has no post-state yet, so the sidecar is to be parked
            // under its `(slot, block_root, index)` key, which holds one copy.
            // Its inclusion proof (above) and its KZG proofs need no parent
            // state, so both are settled before it takes that place: an
            // altered copy (a cell, a proof or a commitment changed) is
            // refused here, rather than parked ahead of the authentic one and
            // keeping it out. The parent-dependent rules run again when the
            // parked sidecar is replayed.
            Err(ChainVerdict::AwaitParent(signature)) => Some(signature),
            Err(verdict) => return Err(verdict),
        };
        Ok(PendingKzg {
            commitments: sidecar.kzg_commitments.to_vec(),
            awaits_parent,
        })
    }

    /// [`Self::check`] for a gloas sidecar. The commitments its proofs are
    /// checked against come out of the block's bid, so they travel in the
    /// [`PendingKzg`].
    fn check_gloas(
        &mut self,
        sidecar: &gloas::DataColumnSidecar,
    ) -> Result<PendingKzg, ChainVerdict> {
        let store = self.store;
        let config = store.config();
        // [IGNORE] Not from a future slot. Also what bounds how far ahead a
        // parked row can name.
        if is_future_slot(&config, sidecar.slot, self.now_ms) {
            return Err(ChainVerdict::Drop(Outcome::Ignore(
                IgnoreReason::FutureSlot,
            )));
        }
        // [IGNORE] From a slot greater than the latest finalized slot, unless
        // it is a column of the finalized block itself: gossip's rule
        // ([`cheap_checks_gloas`]), which here also bounds what a parked row
        // can name. The finalized block is exempt because its envelope can still be waiting on these columns: a
        // checkpoint-synced anchor is the finalized block, and no child
        // building on its payload imports until its sampled columns arrive.
        // Matched by root rather than by slot, since an anchor state advanced
        // past empty slots finalizes a block from before its epoch's start
        // slot. A column naming that root is never parked: the block and its
        // post-state are both stored, so it is judged at once.
        let finalized = store.beacon_finalized_checkpoint();
        if sidecar.slot <= compute_start_slot_at_epoch(finalized.epoch)
            && sidecar.beacon_block_root != finalized.root
        {
            return Err(ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::Finalized)));
        }
        // [IGNORE] Already stored, as in [`chain_checks`].
        if store.has_data_column(sidecar.slot, &sidecar.beacon_block_root, sidecar.index) {
            return Err(ChainVerdict::Drop(Outcome::Ignore(
                IgnoreReason::AlreadyStored,
            )));
        }
        // The block the sidecar names, looked up and decoded once per block.
        let block = self
            .blocks
            .entry(sidecar.beacon_block_root)
            .or_insert_with(|| gloas_block(store, &sidecar.beacon_block_root));
        match gloas_before_kzg(sidecar, block) {
            Ok(commitments) => Ok(PendingKzg {
                commitments: commitments.to_vec(),
                awaits_parent: None,
            }),
            Err(Outcome::Queue(QueueReason::BlockUnknown | QueueReason::BlockNotReady)) => {
                Err(ChainVerdict::AwaitParent(HeaderSignature::Unverified))
            }
            Err(outcome) => Err(ChainVerdict::Drop(outcome)),
        }
    }
}

/// The fulu chain rules that read nothing of a sidecar but its signed header,
/// in [`chain_checks`]'s order: what [`ChainPrechecks`] runs once per signed
/// header.
///
/// `Ok` carries the header's answer: `Err(AwaitParent)` when the parent has no
/// post-state and a recent state verifies the signature, or cannot check it
/// and `parks_unverified` says such a header is parked; any other `Err`
/// dropping the sidecar. The outer `Err` is no answer about the header (see
/// [`Unjudged`]): [`ChainPrechecks`] drops the group's other sidecars for a
/// failed read, and asks again after [`Unjudged::Busy`].
///
/// The parent's post-state comes from [`Store::get_state_rationed`]: a state
/// no longer cached is rebuilt from storage only while few other roots are,
/// since column sidecars naming many cold parents would otherwise rebuild
/// that many states at once.
fn judge_header(
    store: &Store,
    signed_header: &SignedBeaconBlockHeader,
    parks_unverified: bool,
) -> Result<Result<(), ChainVerdict>, Unjudged> {
    let header = &signed_header.message;
    // Before the state read, which for an old parent is a rebuild from
    // storage: its block row alone says it cannot be on the finalized chain.
    if is_settled_off_the_finalized_chain(store, header.parent_root) {
        return Ok(Err(ChainVerdict::Drop(off_the_finalized_chain(
            store,
            signed_header,
        ))));
    }
    let parent_state = match store
        .get_state_rationed(&header.parent_root)
        .map_err(Unjudged::ReadFailed)?
    {
        RationedState::Found(state) => Some(state),
        RationedState::Absent => None,
        RationedState::Busy => return Err(Unjudged::Busy),
    };
    let Some(parent_state) = parent_state else {
        // Parked rather than dropped: the specification's "MAY be queued"
        // for a sidecar whose parent has not been seen. The recent-state
        // signature check keeps a forged header from taking a
        // `PendingDataColumns` row while it waits.
        return Ok(Err(match recent_signature(store, signed_header) {
            RecentSignature::Verified => ChainVerdict::AwaitParent(HeaderSignature::Verified),
            RecentSignature::Forged => {
                ChainVerdict::Drop(Outcome::Reject(RejectReason::BadSignature))
            }
            RecentSignature::UnknownProposer | RecentSignature::Unjudged if parks_unverified => {
                ChainVerdict::AwaitParent(HeaderSignature::Unverified)
            }
            RecentSignature::UnknownProposer | RecentSignature::Unjudged => {
                ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::SignatureUnverified))
            }
        }));
    };
    match judge_header_against_parent(store, signed_header, &parent_state, PastLookahead::Advance) {
        // The store is advancing as many other checkpoint states as it
        // allows ([`advanced_proposer`]): an answer about the store's load,
        // not the header, so not one to remember for the rest of the group.
        Err(Outcome::Ignore(IgnoreReason::Overloaded)) => Err(Unjudged::Busy),
        judged => Ok(judged.map_err(ChainVerdict::Drop)),
    }
}

/// Why a header whose parent [`is_settled_off_the_finalized_chain`] is refused.
///
/// `FinalizedNotAncestor` only for one its proposer signed. That reason alone
/// says a header may be a valid one of a branch its sender still follows, and
/// the p2p layer holds it against no sender, so a header made up on any old
/// block must not get it: it would carry columns of any size at no cost. A
/// proposer the recent state does not hold is as made up. A validator activates
/// only once its own branch finalizes it, so none can propose on a branch
/// finality left that the finalized chain never heard of.
///
/// With no recent state cached the header is not judged, as any other is not.
fn off_the_finalized_chain(store: &Store, signed_header: &SignedBeaconBlockHeader) -> Outcome {
    match recent_signature(store, signed_header) {
        RecentSignature::Verified => Outcome::Reject(RejectReason::FinalizedNotAncestor),
        RecentSignature::Forged => Outcome::Reject(RejectReason::BadSignature),
        RecentSignature::UnknownProposer => Outcome::Reject(RejectReason::UnknownProposer),
        RecentSignature::Unjudged => Outcome::Ignore(IgnoreReason::SignatureUnverified),
    }
}

/// Whether the block at `parent_root` sits at or below the finalized epoch's
/// start slot and is not the finalized block: no descendant of it that skips
/// the finalized block is one this node will import, whatever signed it.
///
/// Costs a few point reads: the walk behind [`finalized_ancestry`] ends at its
/// first block for a parent this low, so a header can be asked this before
/// its parent's state is read. A parent above that slot, not stored, or
/// whose place cannot be told answers `false`, and is judged in full.
fn is_settled_off_the_finalized_chain(store: &Store, parent_root: Root) -> bool {
    let finalized = store.beacon_finalized_checkpoint();
    parent_root != finalized.root
        && matches!(
            store.stored_block_slot(&parent_root),
            Ok(Some(slot)) if slot <= compute_start_slot_at_epoch(finalized.epoch)
        )
        && finalized_ancestry(store, parent_root) == FinalizedAncestry::Conflicts
}

/// Why [`judge_header`] gave no answer about a header.
enum Unjudged {
    /// The parent's post-state did not read back (`Store::get_state`: a
    /// backend error or a corrupt row).
    ReadFailed(ethlambda_storage::Error),
    /// The parent's post-state is not cached and the store is rebuilding as
    /// many other states for such checks as it allows
    /// ([`RationedState::Busy`]), or the slot is past the parent's lookahead
    /// and the store is advancing as many other checkpoint states as it
    /// allows ([`advanced_proposer`]).
    Busy,
}

/// What the KZG proofs of a sidecar that passed [`ChainPrechecks`] are
/// checked against.
///
/// Fulu's sidecar carries its commitments, so this is a copy of them (a few
/// dozen bytes each, nothing next to the cells). Gloas's come from the bid of
/// the block the sidecar names, which only the precheck's store read could
/// supply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingKzg {
    commitments: Vec<KzgCommitment>,
    /// A fulu sidecar whose parent has no post-state yet, with whether its
    /// header signature was verified: proofs that verify make it
    /// [`ChainVerdict::AwaitParent`] rather than [`ChainVerdict::Keep`]. A
    /// gloas sidecar never gets this far without its block, whose bid holds
    /// its commitments.
    awaits_parent: Option<HeaderSignature>,
}

impl PendingKzg {
    /// The verdict, given whether the proofs verified.
    fn verdict(&self, proven: bool) -> ChainVerdict {
        // [REJECT] Every cell matches its commitment and proof.
        if proven {
            self.proven()
        } else {
            ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg))
        }
    }

    /// The verdict of a sidecar whose proofs verified.
    fn proven(&self) -> ChainVerdict {
        match self.awaits_parent {
            Some(signature) => ChainVerdict::AwaitParent(signature),
            None => ChainVerdict::Keep,
        }
    }
}

/// A sidecar of either fork, borrowed: lets [`chain_checks`] and
/// [`chain_checks_gloas`] verify the proofs the way [`kzg_verdict`] does
/// without wrapping (and so cloning) a sidecar into [`AnyDataColumnSidecar`].
enum ColumnRef<'a> {
    Fulu(&'a DataColumnSidecar),
    Gloas(&'a gloas::DataColumnSidecar),
}

impl<'a> From<&'a AnyDataColumnSidecar> for ColumnRef<'a> {
    fn from(sidecar: &'a AnyDataColumnSidecar) -> Self {
        match sidecar {
            AnyDataColumnSidecar::Fulu(sidecar) => Self::Fulu(sidecar),
            AnyDataColumnSidecar::Gloas(sidecar) => Self::Gloas(sidecar),
        }
    }
}

impl<'a> ColumnRef<'a> {
    /// The cells and proofs of the column, as [`fork_choice::ColumnCells`]
    /// against `commitments`.
    fn cells(&self, commitments: &'a [KzgCommitment]) -> fork_choice::ColumnCells<'a> {
        match self {
            Self::Fulu(sidecar) => fork_choice::ColumnCells {
                index: sidecar.index,
                column: &sidecar.column,
                commitments,
                proofs: &sidecar.kzg_proofs,
            },
            Self::Gloas(sidecar) => fork_choice::ColumnCells {
                index: sidecar.index,
                column: &sidecar.column,
                commitments,
                proofs: &sidecar.kzg_proofs,
            },
        }
    }
}

/// Verify one pending sidecar's KZG proofs on their own.
pub fn kzg_verdict(sidecar: &AnyDataColumnSidecar, pending: &PendingKzg) -> ChainVerdict {
    kzg_verdict_ref(&sidecar.into(), pending)
}

fn kzg_verdict_ref(sidecar: &ColumnRef<'_>, pending: &PendingKzg) -> ChainVerdict {
    pending.verdict(proof_holds(&sidecar.cells(&pending.commitments)))
}

/// Whether `cells` verify against their commitments and proofs, on their own.
fn proof_holds(cells: &fork_choice::ColumnCells<'_>) -> bool {
    let _timing = metrics::time_data_column_kzg_verify();
    matches!(
        fork_choice::verify_column_cells_batch(std::slice::from_ref(cells)),
        Ok(true)
    )
}

/// [`proof_holds`] for each of `columns`, in order, from one
/// `verify_cell_kzg_proof_batch` call over all their cells.
///
/// When that call fails it cannot say which column is at fault, so each is
/// verified again on its own: the answers are always what each column would
/// get alone.
fn proofs_hold(columns: &[fork_choice::ColumnCells<'_>]) -> Vec<bool> {
    match columns {
        // Nothing to verify, and nothing to time: an empty call must not add
        // an observation to the KZG histogram.
        [] => return Vec::new(),
        [only] => return vec![proof_holds(only)],
        _ => {}
    }
    let batch = {
        let _timing = metrics::time_data_column_kzg_verify();
        fork_choice::verify_column_cells_batch(columns)
    };
    if matches!(batch, Ok(true)) {
        return vec![true; columns.len()];
    }
    columns.iter().map(proof_holds).collect()
}

/// The KZG verdicts of several pending sidecars, one per entry and in order,
/// from one `verify_cell_kzg_proof_batch` call over all their cells.
///
/// Every entry is [`ChainVerdict::Keep`] when the batch verifies
/// ([`ChainVerdict::AwaitParent`] for a fulu sidecar whose parent has no
/// post-state yet). When it does not, the batch cannot say which sidecar is
/// at fault, so each is verified
/// again on its own: the verdicts are then exactly [`kzg_verdict`]'s, and a
/// forged column costs the rest of its batch one extra pass rather than their
/// acceptance. Intended for the sidecars of one block, which is where the
/// cost is shared: the batch pays its fixed work once instead of once per
/// sidecar. How many go in one call is the caller's to bound, since the
/// cells are copied into it and a failed batch is re-run one by one.
pub fn kzg_verdicts(items: &[(&AnyDataColumnSidecar, &PendingKzg)]) -> Vec<ChainVerdict> {
    let refs: Vec<ColumnRef<'_>> = items.iter().map(|(sidecar, _)| (*sidecar).into()).collect();
    let columns: Vec<fork_choice::ColumnCells<'_>> = refs
        .iter()
        .zip(items)
        .map(|(sidecar, (_, pending))| sidecar.cells(&pending.commitments))
        .collect();
    items
        .iter()
        .zip(proofs_hold(&columns))
        .map(|((_, pending), proven)| pending.verdict(proven))
        .collect()
}

/// The most columns one KZG batch verifies, wherever a block's columns are
/// verified in sub-batches.
///
/// One batch costs about 3 ms plus 0.55 ms per column (9 blobs, one core:
/// one column 3.2 ms, 8 columns 7.9 ms, 16 columns 12.6 ms, 128 columns
/// 73 ms). At 16, a node's 8 sampled columns are one batch, a third of the
/// CPU of eight separate checks; a supernode's 128 are 8 batches, about 13 ms
/// of wall-clock with 8 cores free where one batch takes 73 ms; and a failed
/// batch's one-by-one re-check covers 16 columns at most.
pub const KZG_BATCH_COLUMNS: usize = 16;

/// [`kzg_verdicts`] over sub-batches of at most [`KZG_BATCH_COLUMNS`],
/// verified on rayon's pool at once: the same verdicts, in the same order.
///
/// For a caller holding many columns of one block on one thread (the columns
/// built from the execution client's blobs, or rebuilt by reconstruction,
/// up to every column of a block), which would otherwise verify all of them
/// in one batch on one core. A failed sub-batch re-checks only its own
/// columns one by one. Up to [`KZG_BATCH_COLUMNS`] items stay on the calling
/// thread.
pub fn kzg_verdicts_in_parallel(
    items: &[(&AnyDataColumnSidecar, &PendingKzg)],
) -> Vec<ChainVerdict> {
    if items.len() <= KZG_BATCH_COLUMNS {
        return kzg_verdicts(items);
    }
    items
        .par_chunks(KZG_BATCH_COLUMNS)
        .map(kzg_verdicts)
        .collect::<Vec<_>>()
        .concat()
}

/// What [`judge_header_against_parent`] does when the parent state's proposer
/// lookahead has no answer for the sidecar's slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PastLookahead {
    /// Skip the proposer rule, as gossip does: [`stateful_checks`] queues the
    /// sidecar after its last REJECT rule instead ([`lookahead_covers`]), since
    /// advancing a state takes longer than a gossip verdict can wait.
    Queue,
    /// Bring the parent state into the slot's epoch and ask it, as the chain
    /// checks do ([`advanced_proposer`]).
    Advance,
}

/// The rules that read the parent's post-state and nothing of the sidecar but
/// its signed header, shared by [`stateful_checks`] and [`judge_header`]: in
/// order, `NotAfterParent`, the signature, the expected proposer when the
/// parent's lookahead names it, the finalized ancestry, and the expected
/// proposer when the parent has to be advanced to find it.
///
/// Signature first, mirroring [`super::block::stateful_checks`]'s own order: a
/// forged header naming a real parent is caught by
/// [`header_signature_is_valid`] before this pays for the finalized-ancestry
/// walk, and before its caller pays for the inclusion proof or the KZG proofs.
/// The advancement last: it is the one step whose cost grows with how old a
/// parent the header names, and any validator can sign a header naming any.
fn judge_header_against_parent(
    store: &Store,
    signed_header: &SignedBeaconBlockHeader,
    parent_state: &BeaconState,
    past_lookahead: PastLookahead,
) -> Result<(), Outcome> {
    let config = store.config();
    let header = &signed_header.message;
    // [REJECT] The sidecar is from a higher slot than its parent.
    if header.slot <= parent_state.slot() {
        return Err(Outcome::Reject(RejectReason::NotAfterParent));
    }
    // [REJECT] Signed by a validator the parent's state knows, over this
    // header.
    header_signature_is_valid(signed_header, parent_state, &config)?;
    // [REJECT] Proposed by the proposer the parent's state fixes for the
    // slot. Read from its lookahead when that covers the slot; past it, only
    // the chain path pays to find out, below.
    let fixed = precheck::fixed_proposer(parent_state, header.slot);
    if fixed.is_some_and(|expected| header.proposer_index != expected) {
        return Err(Outcome::Reject(RejectReason::WrongProposer));
    }
    // [REJECT] The finalized checkpoint is an ancestor of the sidecar's block.
    finalized_ancestry(store, header.parent_root).verdict()?;
    if fixed.is_none() && past_lookahead == PastLookahead::Advance {
        let expected = advanced_proposer(store, header.parent_root, parent_state, header.slot)?;
        if header.proposer_index != expected {
            return Err(Outcome::Reject(RejectReason::WrongProposer));
        }
    }
    Ok(())
}

/// How many epochs a parent other than the head is advanced to find a column's
/// expected proposer ([`advanced_proposer`]).
///
/// Each epoch is an epoch transition and a merkleization per slot, for a
/// `(parent, epoch)` pair the header's signer picks. While the chain finalizes,
/// no live parent is this far behind the clock. Past it, a branch that is not
/// the head's and got no block for over an hour and a half on mainnet is not
/// taken up from its columns.
const MAX_COLUMN_ADVANCE_EPOCHS: Epoch = 16;

/// The proposer `parent_state` names for `slot`, past the reach of its own
/// lookahead ([`precheck::fixed_proposer`]): the parent is brought into the
/// slot's epoch, and the proposer read there ([`proposer_in_epoch`]).
///
/// A parent already in that epoch is read as it is. Any other is advanced to
/// the epoch's first slot, as the `CheckpointState { epoch, root }` of the
/// parent, through [`Store::advance_checkpoint_state`]: every check naming
/// the same parent and epoch shares one `process_slots`, which crosses an
/// epoch transition and merkleizes the state once per empty slot, and the
/// store runs only a few distinct advancements at once. It is cached under
/// that key, the same identity fork choice and the Beacon API give an
/// epoch-start state, so it is computed once for all of them. The parent's
/// state is cloned to advance it, never changed: it is the store's cached
/// copy. An electra parent of a fulu-epoch slot is upgraded on the way.
///
/// At most [`MAX_COLUMN_ADVANCE_EPOCHS`] epochs, past which the answer is
/// `Err(Ignore(StateUnavailable))`. The head is advanced however far: after
/// the chain stood still, its next block is as far from the head as the halt
/// was long, and imports only once its columns pass here.
///
/// `Err(Ignore(Overloaded))` when no advancement ran here: the store was
/// already advancing as many other checkpoint states as it allows, or another
/// caller's advancement of the same key, which this one shared, failed.
/// [`judge_header`] does not remember it. `Err(Ignore(Internal))` when the
/// advancement ran here and failed, or no proposer could be read for
/// `slot`.
fn advanced_proposer(
    store: &Store,
    parent_root: Root,
    parent_state: &BeaconState,
    slot: Slot,
) -> Result<ValidatorIndex, Outcome> {
    let config = store.config();
    let epoch = compute_epoch_at_slot(slot);
    let parent_epoch = compute_epoch_at_slot(parent_state.slot());
    if parent_epoch == epoch {
        return proposer_in_epoch(parent_state, slot, &config)
            .ok_or(Outcome::Ignore(IgnoreReason::Internal));
    }
    if epoch.saturating_sub(parent_epoch) > MAX_COLUMN_ADVANCE_EPOCHS
        && !store.head().is_ok_and(|head| head == parent_root)
    {
        return Err(Outcome::Ignore(IgnoreReason::StateUnavailable));
    }
    let key = CacheKey::CheckpointState {
        epoch,
        root: parent_root,
    };
    let mut advanced_here = false;
    let advanced = store.advance_checkpoint_state(key, || {
        advanced_here = true;
        let mut state = parent_state.clone();
        stf::process_slots(&mut state, compute_start_slot_at_epoch(epoch), &config).ok()?;
        Some(std::sync::Arc::new(state))
    });
    match advanced {
        Some(state) => {
            proposer_in_epoch(&state, slot, &config).ok_or(Outcome::Ignore(IgnoreReason::Internal))
        }
        None if advanced_here => Err(Outcome::Ignore(IgnoreReason::Internal)),
        None => Err(Outcome::Ignore(IgnoreReason::Overloaded)),
    }
}

/// The proposer `state`, a state of `slot`'s own epoch at or before `slot`,
/// names for `slot`: what the state advanced through empty slots to `slot`
/// would answer.
///
/// From fulu, the epoch transition that starts an epoch fixes each of its
/// slots' proposers in `proposer_lookahead`, and the empty slots up to `slot`
/// change nothing there, so the lookahead is read as it is. Before fulu a
/// proposer is drawn when asked, for the state's own slot, so a clone of the
/// state is run on to `slot` first: no further than the end of one epoch,
/// and only for a sidecar whose slot is before fulu, which no fulu block has.
fn proposer_in_epoch(state: &BeaconState, slot: Slot, config: &Config) -> Option<ValidatorIndex> {
    if let Some(proposer) = precheck::fixed_proposer(state, slot) {
        return Some(proposer);
    }
    if state.slot() == slot {
        return get_beacon_proposer_index(state).ok();
    }
    let mut at_slot = state.clone();
    stf::process_slots(&mut at_slot, slot, config).ok()?;
    get_beacon_proposer_index(&at_slot).ok()
}

/// What a recent state says of a fulu header's signature, for a sidecar whose
/// parent has no post-state to judge it against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecentSignature {
    /// Signed with the key of the validator the header names.
    Verified,
    /// Not signed with it: forged.
    Forged,
    /// The recent state does not hold the validator the header names: newer
    /// than that state, or made up.
    UnknownProposer,
    /// No state is cached to look the validator up in.
    Unjudged,
}

/// Judge `signed_header`'s signature against a recent state: the head's,
/// else the finalized checkpoint's, as cached.
///
/// Mirrors the signature check in [`super::block::queue_if_signed`]:
/// validator indices never move, so a recent state's key for the header's
/// proposer is the one it was signed with, even when that state cannot say
/// whether this proposer is the *expected* one for the slot. So a validator's
/// signature over any header of its own passes; signing two for one slot is
/// a proposer slashing. A proposer newer than the state is
/// [`RecentSignature::UnknownProposer`], not forged: the state cannot answer for
/// it.
///
/// Read only through [`Store::cached_state`], as the gossip rules read states
/// (see [`stateful_checks`]). The finalized checkpoint's state stands in when
/// the head's is not cached, since every validator that can propose above
/// finality is in its registry: activation waits for finality.
fn recent_signature(store: &Store, signed_header: &SignedBeaconBlockHeader) -> RecentSignature {
    let head = store.head().ok().map(CacheKey::BlockState);
    let finalized = store.beacon_finalized_checkpoint();
    let finalized = CacheKey::CheckpointState {
        epoch: finalized.epoch,
        root: finalized.root,
    };
    let Some(state) = head
        .into_iter()
        .chain([finalized])
        .find_map(|key| store.cached_state(key))
    else {
        return RecentSignature::Unjudged;
    };
    match header_signature_is_valid(signed_header, &state, &store.config()) {
        Ok(()) => RecentSignature::Verified,
        Err(Outcome::Reject(RejectReason::BadSignature)) => RecentSignature::Forged,
        // `UnknownProposer`, the only other error it reports.
        Err(_) => RecentSignature::UnknownProposer,
    }
}

/// `cheap_checks` then `stateful_checks`, for callers with no reason to split
/// them, such as the spec vectors.
pub fn validate(
    seen: &SeenColumns,
    store: &Store,
    sidecar: &DataColumnSidecar,
    subnet_id: u64,
    now_ms: u64,
) -> Outcome {
    if let Err(outcome) = cheap_checks(seen, store, sidecar, subnet_id, now_ms) {
        return outcome;
    }
    stateful_checks(store, sidecar)
}

/// The gloas rules that read only the sidecar, the clock and the store's
/// metadata: the half [`validate_gloas`] runs first, beside fulu's
/// [`cheap_checks`].
///
/// Split from [`stateful_checks_gloas`] for the reason fulu's is: a duplicate
/// or a misrouted sidecar is dropped without taking a blocking-pool permit,
/// and the KZG batch stays off the swarm loop. `Err` carries the verdict; `Ok`
/// sends the sidecar on to [`stateful_checks_gloas`]. The caller records the
/// sidecar in `seen` once the whole rule answers [`Outcome::Accept`].
pub fn cheap_checks_gloas(
    seen: &SeenBlockColumns,
    store: &Store,
    sidecar: &gloas::DataColumnSidecar,
    subnet_id: u64,
    now_ms: u64,
) -> Result<(), Outcome> {
    let config = store.config();
    // [IGNORE] The first sidecar seen for this block root and column index.
    if seen.contains(sidecar.beacon_block_root, sidecar.index) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    }
    // [REJECT] The sidecar is for the correct subnet.
    if das::compute_subnet_for_data_column_sidecar(sidecar.index) != subnet_id {
        return Err(Outcome::Reject(RejectReason::WrongSubnet));
    }
    // [IGNORE] The sidecar is not from a future slot.
    if is_future_slot(&config, sidecar.slot, now_ms) {
        return Err(Outcome::Ignore(IgnoreReason::FutureSlot));
    }
    // [IGNORE] The sidecar is from a slot greater than the latest finalized
    // slot (consensus-specs #6122, v1.7.5).
    if sidecar.slot <= finalized_start_slot(store) {
        return Err(Outcome::Ignore(IgnoreReason::Finalized));
    }
    // [REJECT] The sidecar passes structural validation, as far as it can be
    // judged without the block's bid. The specification checks it once the
    // block is known; a sidecar refused here is valid under no bid, so it
    // takes neither a blocking-pool permit nor a place in the queue for its
    // block.
    if !is_well_formed_gloas(&config, sidecar) {
        return Err(Outcome::Reject(RejectReason::Malformed));
    }
    // [IGNORE] Already stored, fetched over req/resp before gossip delivered
    // it. Not a rule of the specification: it saves the KZG batch.
    if store.has_data_column(sidecar.slot, &sidecar.beacon_block_root, sidecar.index) {
        return Err(Outcome::Ignore(IgnoreReason::AlreadyStored));
    }
    Ok(())
}

/// The gloas rules that need the named block and its post-state, then the KZG
/// batch. Runs on a blocking thread, beside fulu's [`stateful_checks`].
///
/// A block the store has not seen is [`Outcome::Queue`], the specification's
/// "MAY be queued until block is retrieved". A block seen without a post-state
/// is queued too where the specification rejects it, the same deviation
/// fulu's parent rule makes until a bad-block cache exists.
pub fn stateful_checks_gloas(store: &Store, sidecar: &gloas::DataColumnSidecar) -> Outcome {
    let block = gloas_block(store, &sidecar.beacon_block_root);
    let kzg_commitments = match gloas_before_kzg(sidecar, &block) {
        Ok(commitments) => commitments,
        Err(outcome) => return outcome,
    };
    // [REJECT] The sidecar's column data passes KZG verification.
    let cells = fork_choice::ColumnCells {
        index: sidecar.index,
        column: &sidecar.column,
        commitments: kzg_commitments,
        proofs: &sidecar.kzg_proofs,
    };
    after_kzg(&cells, Outcome::Accept)
}

/// What a gloas sidecar's rules read of the block it names: its slot, and the
/// commitments of its bid, or the verdict for a block that has no bid.
#[derive(Debug, Clone)]
struct GloasBlock {
    slot: Slot,
    commitments: Result<Vec<KzgCommitment>, Outcome>,
}

/// The block `root` names, as far as its sidecars' rules need it, or the
/// verdict [`judgeable_block_gloas`] gives for why it cannot be judged against
/// yet. Decodes the block, so [`ChainPrechecks`] asks it once per block.
fn gloas_block(store: &Store, root: &Root) -> Result<GloasBlock, Outcome> {
    let block = judgeable_block_gloas(store, root)?;
    let commitments = match &block {
        SignedBeaconBlock::Gloas(block) => Ok(block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments
            .to_vec()),
        // Heze keeps gloas's bid, and its sidecars are gloas's.
        SignedBeaconBlock::Heze(block) => Ok(block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments
            .to_vec()),
        // A block of any other fork has no bid to read commitments from, so
        // no sidecar of this shape can be valid for it.
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Bellatrix(_)
        | SignedBeaconBlock::Capella(_)
        | SignedBeaconBlock::Deneb(_)
        | SignedBeaconBlock::Electra(_)
        | SignedBeaconBlock::Fulu(_) => Err(Outcome::Reject(RejectReason::BlockNotGloas)),
        SignedBeaconBlock::Lean(_) => lean_block_unreachable("column::gloas_block"),
    };
    Ok(GloasBlock {
        slot: block.slot(),
        commitments,
    })
}

/// Every rule [`stateful_checks_gloas`] runs before the KZG proofs, in the
/// same order, against `block` as [`gloas_block`] found it. `Ok` carries the
/// commitments the proofs are checked against (the block's bid's), and means
/// "accepted unless the proofs fail"; an `Err` is the verdict whatever the
/// proofs say. The commitments are borrowed from `block`, so gossip checks
/// against them without a copy and only a [`PendingKzg`] takes one.
fn gloas_before_kzg<'a>(
    sidecar: &gloas::DataColumnSidecar,
    block: &'a Result<GloasBlock, Outcome>,
) -> Result<&'a [KzgCommitment], Outcome> {
    let block = block.as_ref().map_err(|outcome| *outcome)?;
    // [REJECT] The sidecar's slot matches the slot of the block.
    if sidecar.slot != block.slot {
        return Err(Outcome::Reject(RejectReason::SlotMismatch));
    }
    let kzg_commitments = block.commitments.as_ref().map_err(|outcome| *outcome)?;
    // [REJECT] The sidecar passes structural validation.
    if !fork_choice::gloas_verify_data_column_sidecar(sidecar, kzg_commitments) {
        return Err(Outcome::Reject(RejectReason::Malformed));
    }
    Ok(kzg_commitments)
}

/// The block a gloas sidecar is judged against, or the verdict that says why
/// there is none yet.
///
/// The one predicate behind "this sidecar can be judged now": the chain actor
/// asks it before sending a parked sidecar back for checks, and
/// [`stateful_checks_gloas`] asks it first thing. Two predicates that differed
/// (a post-state without the block, say) would bounce a sidecar between the two
/// for ever, each side sure the other had what it needed.
pub fn judgeable_block_gloas(store: &Store, root: &Root) -> Result<SignedBeaconBlock, Outcome> {
    // [IGNORE] A block for the sidecar has been seen (MAY queue).
    if !store.has_block(root) {
        return Err(Outcome::Queue(QueueReason::BlockUnknown));
    }
    // [REJECT] The block for the sidecar passes validation. A block seen
    // without a post-state is queued rather than rejected, see above. Checked
    // before the block is decoded, so one without a state costs no read of it.
    match store.has_state(root) {
        Ok(true) => {}
        Ok(false) => return Err(Outcome::Queue(QueueReason::BlockNotReady)),
        Err(_) => return Err(Outcome::Ignore(IgnoreReason::Internal)),
    }
    // The post-state outlives an `INVALID` verdict that takes the block out of
    // fork choice, and nothing brings such a block back.
    match store.is_evicted_block(root) {
        Ok(false) => {}
        Ok(true) => return Err(Outcome::Ignore(IgnoreReason::BlockInvalidated)),
        Err(_) => return Err(Outcome::Ignore(IgnoreReason::Internal)),
    }
    match store.get_signed_block(root) {
        Ok(Some(block)) => Ok(block),
        // Stored a moment ago and gone now (pruned): nothing to judge against.
        Ok(None) => Err(Outcome::Queue(QueueReason::BlockUnknown)),
        Err(_) => Err(Outcome::Ignore(IgnoreReason::Internal)),
    }
}

/// Whether a gloas sidecar is shaped well enough to be worth parking for its
/// block: the structural rules that need no block, checked before anything is
/// written to disk on its behalf.
///
/// A gloas sidecar carries no signature, so nothing ties a parked one to a
/// real block; these are the only bounds on what a peer can make the node keep.
/// The slot must fall in gloas's epochs, the column index and the blob count
/// must be in range, the column and proof lists must agree, and the index must
/// be one this node custodies, since no other is ever stored.
pub fn is_parkable_gloas(
    config: &Config,
    custody_columns: &[u64],
    sidecar: &gloas::DataColumnSidecar,
) -> bool {
    let epoch = compute_epoch_at_slot(sidecar.slot);
    config.fork_at_epoch(epoch).has_payload_envelopes()
        && is_well_formed_gloas(config, sidecar)
        && custody_columns.contains(&sidecar.index)
}

/// The rules of `verify_data_column_sidecar` (gloas) that need no bid: the
/// column index is in range, and the sidecar carries at least one blob's cell,
/// a proof for each, and no more of them than its epoch allows a bid to commit
/// to.
fn is_well_formed_gloas(config: &Config, sidecar: &gloas::DataColumnSidecar) -> bool {
    sidecar.index < preset::NUMBER_OF_COLUMNS as u64
        && !sidecar.column.is_empty()
        && sidecar.column.len() == sidecar.kzg_proofs.len()
        && sidecar.column.len() as u64
            <= config.max_blobs_per_block(compute_epoch_at_slot(sidecar.slot))
}

/// [`cheap_checks_gloas`] then [`stateful_checks_gloas`], for callers with no
/// reason to split them, such as the spec vectors: gloas's
/// `validate_data_column_sidecar_gossip` (`specs/gloas/p2p-interface.md`,
/// "Modified `data_column_sidecar_{subnet_id}`"), beside fulu's [`validate`].
pub fn validate_gloas(
    seen: &SeenBlockColumns,
    store: &Store,
    sidecar: &gloas::DataColumnSidecar,
    subnet_id: u64,
    now_ms: u64,
) -> Outcome {
    if let Err(outcome) = cheap_checks_gloas(seen, store, sidecar, subnet_id, now_ms) {
        return outcome;
    }
    stateful_checks_gloas(store, sidecar)
}

/// Whether `parent_state`'s proposer lookahead covers `slot` at all.
///
/// Checked last in [`stateful_checks`], after every REJECT-worthy rule: the
/// proposer-identity and signature questions are both settled earlier, so a
/// sidecar reaching this has already cleared those, and the parent state may
/// simply have no answer yet for a slot this far out, which the spec lets us
/// queue rather than reject. The gossip counterpart of [`advanced_proposer`],
/// which advances the state to the slot's epoch instead and so can answer for
/// a slot outside the lookahead window, at the cost of an epoch transition
/// this path cannot afford.
fn lookahead_covers(parent_state: &BeaconState, slot: Slot) -> Result<(), Outcome> {
    if precheck::fixed_proposer(parent_state, slot).is_none() {
        return Err(Outcome::Queue(QueueReason::ShufflingUnavailable));
    }
    Ok(())
}

/// Whether `signed_header` carries `state`'s key for its `proposer_index`.
///
/// Checked in [`judge_header_against_parent`] before the proposer-identity
/// check and every later rule, so a forged header is caught before the
/// finalized-ancestry walk or the KZG proof. Also what [`recent_signature`]
/// judges a column on before its parent's own state is even available, against
/// a recent state instead of the parent's. Neither caller can answer the
/// *expected*-proposer question the state `state` is judged against here (the
/// head state may predate the proposer's own deposit; the parent's state
/// knows the proposer but not always the slot's shuffling), so this checks
/// only what the signature alone can tell them: an unknown proposer or a bad
/// signature, never `WrongProposer`.
fn header_signature_is_valid(
    signed_header: &SignedBeaconBlockHeader,
    state: &BeaconState,
    config: &Config,
) -> Result<(), Outcome> {
    let header = &signed_header.message;
    let Ok(proposer) = state.validator(header.proposer_index) else {
        return Err(Outcome::Reject(RejectReason::UnknownProposer));
    };
    // The domain comes from the fork schedule at the header's own epoch, not
    // from the state's `fork`, for the reason `precheck_block` gives.
    let fork_version =
        config.fork_version(config.fork_at_epoch(compute_epoch_at_slot(header.slot)));
    let domain = compute_domain(
        DOMAIN_BEACON_PROPOSER,
        fork_version,
        state.genesis_validators_root(),
    );
    let signing_root = compute_signing_root(header.hash_tree_root(), domain);
    let proposer = bls::IndexedPubkey {
        index: header.proposer_index,
        pubkey: proposer.pubkey,
    };
    if !bls::verify(&proposer, signing_root, &signed_header.signature) {
        return Err(Outcome::Reject(RejectReason::BadSignature));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering::SeqCst;

    use ethlambda_storage::backend::InMemoryBackend;
    use ethlambda_storage::{StorageBackend, Table};
    use ethlambda_types::checkpoint::Checkpoint;

    use super::*;
    use crate::beacon::constants::{
        DATA_COLUMN_SIDECAR_SUBNET_COUNT, MAXIMUM_GOSSIP_CLOCK_DISPARITY as DISPARITY,
    };
    use crate::beacon::containers::{SignedBeaconBlock, electra, fulu, shared};
    use crate::beacon::fork::ForkName;
    use crate::beacon::gossip::test_support::{
        FINALIZED_EPOCH, GENESIS_TIME, PastAFork, fulu_parent, insert_indexed_block, seen_columns,
        slot_start_ms, store, store_finalized_past_a_fork, store_finalized_past_a_fork_on,
        store_with_config,
    };
    use crate::beacon::gossip::{IgnoreReason, Outcome, QueueReason, RejectReason};
    use crate::beacon::helpers::misc::compute_start_slot_at_epoch;
    use crate::beacon::helpers::test_state::secret_key_for;
    use crate::beacon::preset;
    use crate::beacon::primitives::{
        BlsSignature, KzgCommitment, KzgProof, Root, Slot, ValidatorIndex,
    };

    /// A block that only needs to exist for [`Store::has_block`] to see its
    /// root: none of these tests read anything else out of it.
    fn parent_block(slot: Slot) -> SignedBeaconBlock {
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        })
    }

    /// Structurally valid (one commitment, one proof, one cell), with a header
    /// whose body commits to that commitment and the inclusion proof of it
    /// ([`prove_commitments`]), so every check before the parent lookup can
    /// be reached and the inclusion proof passes.
    fn sidecar(slot: Slot, proposer: ValidatorIndex, index: u64) -> DataColumnSidecar {
        let mut sidecar = unproven_sidecar(slot, proposer, index);
        prove_commitments(&mut sidecar);
        sidecar
    }

    /// Points `sidecar`'s header at a fulu body holding exactly
    /// `sidecar.kzg_commitments`, and gives the sidecar that body's inclusion
    /// proof. The header's root changes with its body root, so a sidecar is
    /// signed after this, never before.
    fn prove_commitments(sidecar: &mut DataColumnSidecar) {
        let mut body = electra::BeaconBlockBody::empty();
        body.blob_kzg_commitments = sidecar.kzg_commitments.clone();
        sidecar.kzg_commitments_inclusion_proof =
            crate::beacon::data_columns::blob_kzg_commitments_inclusion_proof(&body);
        sidecar.signed_block_header.message.body_root = body.hash_tree_root();
    }

    /// [`sidecar`] with real KZG material, column `index` of one blob with
    /// its cell proof and commitment, and the inclusion proof redone for that
    /// commitment: it passes every rule that reads only the sidecar. Sign it
    /// after this, never before.
    fn kzg_valid_sidecar(slot: Slot, proposer: ValidatorIndex, index: u64) -> DataColumnSidecar {
        let (commitments, columns) = real_columns(1, &[index]);
        let (_, column, proofs) = columns.into_iter().next().expect("one column asked for");
        let mut sidecar = sidecar(slot, proposer, index);
        sidecar.column = column.try_into().expect("within the per-block limit");
        sidecar.kzg_proofs = proofs.try_into().expect("within the per-block limit");
        sidecar.kzg_commitments = commitments.try_into().expect("within the per-block limit");
        prove_commitments(&mut sidecar);
        sidecar
    }

    /// The verdict a [`ChainPrechecks::check`] result comes to if the
    /// sidecar's KZG proofs verify: what the prechecks alone decided.
    fn verdict_if_proven(checked: Result<PendingKzg, ChainVerdict>) -> ChainVerdict {
        match checked {
            Ok(pending) => pending.proven(),
            Err(verdict) => verdict,
        }
    }

    /// [`sidecar`] with an all-zero inclusion proof under a zero body root,
    /// which no commitment list proves against.
    fn unproven_sidecar(slot: Slot, proposer: ValidatorIndex, index: u64) -> DataColumnSidecar {
        let cell: fulu::Cell = libssz_types::SszVector::try_from(vec![0u8; preset::BYTES_PER_CELL])
            .expect("exact cell size");
        DataColumnSidecar {
            index,
            column: vec![cell].try_into().expect("within the per-block limit"),
            kzg_commitments: vec![KzgCommitment::default()]
                .try_into()
                .expect("within the per-block limit"),
            kzg_proofs: vec![KzgProof::default()]
                .try_into()
                .expect("within the per-block limit"),
            signed_block_header: shared::SignedBeaconBlockHeader {
                message: shared::BeaconBlockHeader {
                    slot,
                    proposer_index: proposer,
                    parent_root: Root::repeat_byte(0x11),
                    ..Default::default()
                },
                signature: Default::default(),
            },
            kzg_commitments_inclusion_proof: vec![
                Root::ZERO;
                preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
            ]
            .try_into()
            .expect("exact depth"),
        }
    }

    #[test]
    fn a_well_formed_sidecar_on_its_subnet_passes() {
        let store = store(0);
        let subnet = 7 % DATA_COLUMN_SIDECAR_SUBNET_COUNT;
        assert_eq!(
            cheap_checks(
                &seen_columns(),
                &store,
                &sidecar(5, 1, 7),
                subnet,
                slot_start_ms(&store, 5)
            ),
            Ok(())
        );
    }

    #[test]
    fn a_sidecar_on_the_wrong_subnet_is_rejected() {
        let store = store(0);
        let wrong = (7 + 1) % DATA_COLUMN_SIDECAR_SUBNET_COUNT;
        assert_eq!(
            cheap_checks(
                &seen_columns(),
                &store,
                &sidecar(5, 1, 7),
                wrong,
                slot_start_ms(&store, 5)
            ),
            Err(Outcome::Reject(RejectReason::WrongSubnet))
        );
    }

    #[test]
    fn a_sidecar_with_no_commitments_is_rejected() {
        let store = store(0);
        let mut malformed = sidecar(5, 1, 0);
        malformed.kzg_commitments = Default::default();
        assert_eq!(
            cheap_checks(
                &seen_columns(),
                &store,
                &malformed,
                0,
                slot_start_ms(&store, 5)
            ),
            Err(Outcome::Reject(RejectReason::Malformed))
        );
    }

    #[test]
    fn future_finalized_and_seen_sidecars_are_ignored() {
        let store = store(32);
        let too_early = slot_start_ms(&store, 40) - (DISPARITY + 100);
        assert_eq!(
            cheap_checks(&seen_columns(), &store, &sidecar(40, 1, 0), 0, too_early),
            Err(Outcome::Ignore(IgnoreReason::FutureSlot))
        );
        assert_eq!(
            cheap_checks(
                &seen_columns(),
                &store,
                &sidecar(32, 1, 0),
                0,
                slot_start_ms(&store, 40)
            ),
            Err(Outcome::Ignore(IgnoreReason::Finalized))
        );
        let mut seen = seen_columns();
        seen.record(40, 1, 0);
        assert_eq!(
            cheap_checks(
                &seen,
                &store,
                &sidecar(40, 1, 0),
                0,
                slot_start_ms(&store, 40)
            ),
            Err(Outcome::Ignore(IgnoreReason::AlreadySeen))
        );
    }

    #[test]
    fn an_already_stored_sidecar_is_ignored() {
        let store = store(0);
        let card = sidecar(5, 1, 0);
        let header = &card.signed_block_header.message;
        store
            .put_data_column_sidecar(
                header.slot,
                &header.hash_tree_root(),
                card.index,
                Vec::new(),
            )
            .expect("store the column");
        assert_eq!(
            cheap_checks(&seen_columns(), &store, &card, 0, slot_start_ms(&store, 5)),
            Err(Outcome::Ignore(IgnoreReason::AlreadyStored))
        );
    }

    /// With no state cached to check the header's signature against, a
    /// sidecar whose parent was never seen is ignored rather than queued: a
    /// queued one would take a parking place its header cannot vouch for.
    #[test]
    fn a_sidecar_whose_parent_was_never_seen_is_ignored_with_no_state_to_check_it() {
        let store = store(0);
        assert_eq!(
            stateful_checks(&store, &sidecar(5, 1, 0)),
            Outcome::Ignore(IgnoreReason::SignatureUnverified)
        );
    }

    #[test]
    fn a_known_parent_with_no_cached_state_is_queued_only_once_signed() {
        let mut store = store(0);
        let config = store.config();
        let parent_root = Root::repeat_byte(0x11);
        store
            .insert_pending_block(parent_root, parent_block(4))
            .expect("insert pending parent");
        let proposer: ValidatorIndex = 3;
        let head_state = fulu_parent(proposer);
        let mut card = sidecar(head_state.slot() + 1, proposer, 0);
        card.signed_block_header.message.parent_root = parent_root;
        let card = signed(card, &head_state, &config, proposer);

        // The parent is known but uncached, and no head state is cached
        // either: nothing can check the signature.
        assert_eq!(
            stateful_checks(&store, &card),
            Outcome::Ignore(IgnoreReason::SignatureUnverified)
        );

        // `store()` sets the head to `Root::ZERO`.
        store.cache_state(CacheKey::BlockState(Root::ZERO), Arc::new(head_state));
        assert_eq!(
            stateful_checks(&store, &card),
            Outcome::Queue(QueueReason::ParentNotReady)
        );
    }

    #[test]
    fn an_unknown_parent_with_a_cached_head_state_is_judged_on_its_signature() {
        let store = store(0);
        let config = store.config();
        let proposer: ValidatorIndex = 3;
        // `store()` sets the head to `Root::ZERO`, the same root
        // `recent_signature` reads through `Store::head`.
        let head_state = fulu_parent(proposer);
        store.cache_state(
            CacheKey::BlockState(Root::ZERO),
            Arc::new(head_state.clone()),
        );

        let mut card = sidecar(head_state.slot() + 1, proposer, 0);
        card.signed_block_header.message.parent_root = Root::repeat_byte(0x22);

        // The default signature verifies against nobody.
        assert_eq!(
            stateful_checks(&store, &card),
            Outcome::Reject(RejectReason::BadSignature)
        );

        // A proposer index the head state does not hold: nothing can check
        // the signature, so the header vouches for nothing.
        let mut unknown = card.clone();
        unknown.signed_block_header.message.proposer_index = ValidatorIndex::MAX;
        assert_eq!(
            stateful_checks(&store, &unknown),
            Outcome::Ignore(IgnoreReason::SignatureUnverified)
        );

        // The same header, properly signed by the head state's proposer.
        let good = signed(card, &head_state, &config, proposer);
        assert_eq!(
            stateful_checks(&store, &good),
            Outcome::Queue(QueueReason::ParentUnknown)
        );
    }

    /// With the head's state out of the cache, the finalized checkpoint's
    /// still checks the signature, rather than every header going unchecked.
    #[test]
    fn a_cached_finalized_checkpoint_state_judges_the_signature_when_the_head_state_is_not() {
        let store = store(0);
        let config = store.config();
        let proposer: ValidatorIndex = 3;
        let state = fulu_parent(proposer);
        let mut card = sidecar(state.slot() + 1, proposer, 0);
        card.signed_block_header.message.parent_root = Root::repeat_byte(0x22);
        let good = signed(card.clone(), &state, &config, proposer);
        assert_eq!(
            stateful_checks(&store, &good),
            Outcome::Ignore(IgnoreReason::SignatureUnverified)
        );

        let finalized = store.beacon_finalized_checkpoint();
        let key = CacheKey::CheckpointState {
            epoch: finalized.epoch,
            root: finalized.root,
        };
        store.cache_state(key, Arc::new(state));
        assert_eq!(
            stateful_checks(&store, &good),
            Outcome::Queue(QueueReason::ParentUnknown)
        );
        assert_eq!(
            stateful_checks(&store, &card),
            Outcome::Reject(RejectReason::BadSignature)
        );
    }

    #[test]
    fn a_sidecar_not_after_its_parent_is_rejected() {
        let mut store = store(0);
        let proposer: ValidatorIndex = 3;
        let parent = fulu_parent(proposer);
        let parent_root = Root::repeat_byte(0x33);
        store
            .insert_pending_block(parent_root, parent_block(parent.slot()))
            .expect("insert pending parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));

        let mut card = sidecar(parent.slot(), proposer, 0);
        card.signed_block_header.message.parent_root = parent_root;

        assert_eq!(
            stateful_checks(&store, &card),
            Outcome::Reject(RejectReason::NotAfterParent)
        );
    }

    #[test]
    fn a_sidecar_off_the_finalized_chain_is_rejected() {
        let mut store = store(0);
        let config = store.config();
        let proposer: ValidatorIndex = 3;
        let parent = fulu_parent(proposer);
        let parent_root = Root::repeat_byte(0x44);
        let fork_root = Root::repeat_byte(0x55);

        store
            .insert_pending_block(parent_root, parent_block(parent.slot()))
            .expect("insert pending parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));
        // The chain from `parent_root` reaches the finalized epoch's start
        // (slot 0, since the store is finalized at slot 0) at `fork_root`
        // rather than the store's finalized root (`Root::ZERO`): a fork.
        store.insert_live_chain_entry(parent.slot(), parent_root, fork_root);
        insert_indexed_block(&mut store, 0, fork_root, fork_root);

        let mut card = sidecar(parent.slot() + 1, proposer, 0);
        card.signed_block_header.message.parent_root = parent_root;
        // Properly signed: the signature and proposer-identity checks now run
        // before the finalized-ancestry walk, so an unsigned header would be
        // rejected on that instead of ever reaching the walk this test means
        // to exercise.
        let card = signed(card, &parent, &config, proposer);

        assert_eq!(
            stateful_checks(&store, &card),
            Outcome::Reject(RejectReason::FinalizedNotAncestor)
        );
    }

    #[test]
    fn a_failed_finalized_ancestry_walk_checks_the_parents_signature_before_queuing() {
        let mut store = store(0);
        let config = store.config();
        let proposer: ValidatorIndex = 3;
        let parent = fulu_parent(proposer);
        let parent_root = Root::repeat_byte(0x66);

        store
            .insert_pending_block(parent_root, parent_block(parent.slot()))
            .expect("insert pending parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));
        // No `LiveChain` row for the parent: the finalized-ancestry walk
        // cannot finish.

        let mut card = sidecar(parent.slot() + 1, proposer, 0);
        card.signed_block_header.message.parent_root = parent_root;

        // The default signature verifies against nobody.
        assert_eq!(
            stateful_checks(&store, &card),
            Outcome::Reject(RejectReason::BadSignature)
        );

        // The same header, properly signed by the parent's own proposer.
        let good = signed(card, &parent, &config, proposer);
        assert_eq!(
            stateful_checks(&store, &good),
            Outcome::Queue(QueueReason::ParentNotReady)
        );
    }

    fn signed(
        mut sidecar: DataColumnSidecar,
        state: &BeaconState,
        config: &Config,
        signer: ValidatorIndex,
    ) -> DataColumnSidecar {
        let header = &sidecar.signed_block_header.message;
        let fork_version =
            config.fork_version(config.fork_at_epoch(compute_epoch_at_slot(header.slot)));
        let domain = compute_domain(
            DOMAIN_BEACON_PROPOSER,
            fork_version,
            state.genesis_validators_root(),
        );
        let signing_root = compute_signing_root(header.hash_tree_root(), domain);
        let signature =
            secret_key_for(signer as usize).sign(signing_root.as_slice(), bls::DST, &[]);
        sidecar.signed_block_header.signature = BlsSignature(signature.to_bytes());
        sidecar
    }

    /// A correctly signed header from a validator the parent's state knows,
    /// but not the one its lookahead names for the slot: `stateful_checks`
    /// must still reject it, on `WrongProposer` rather than accepting it or
    /// mistaking the mismatch for a bad signature.
    #[test]
    fn a_correctly_signed_header_from_the_wrong_proposer_is_rejected() {
        let mut store = store(0);
        let config = store.config();
        let expected_proposer: ValidatorIndex = 3;
        let signer: ValidatorIndex = 5;
        let parent = fulu_parent(expected_proposer);
        let parent_root = Root::repeat_byte(0x77);

        store
            .insert_pending_block(parent_root, parent_block(parent.slot()))
            .expect("insert pending parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));

        let mut card = sidecar(parent.slot() + 1, signer, 0);
        card.signed_block_header.message.parent_root = parent_root;
        // A real signature from validator 5, who is not who the lookahead
        // (fixed to `expected_proposer` for every slot by `fulu_parent`)
        // names for this slot.
        let card = signed(card, &parent, &config, signer);

        assert_eq!(
            stateful_checks(&store, &card),
            Outcome::Reject(RejectReason::WrongProposer)
        );
    }

    /// [`lookahead_covers`] answers only whether the parent state's
    /// lookahead can name a proposer for the slot at all; a real proposer
    /// mismatch is [`RejectReason::WrongProposer`], checked earlier in
    /// [`stateful_checks`] and covered there by
    /// [`a_correctly_signed_header_from_the_wrong_proposer_is_rejected`].
    #[test]
    fn a_slot_past_the_lookahead_is_queued() {
        let parent = fulu_parent(3);
        let slot = parent.slot() + 1;
        assert_eq!(lookahead_covers(&parent, slot), Ok(()));

        let window_start = compute_start_slot_at_epoch(compute_epoch_at_slot(parent.slot()));
        let beyond = window_start + preset::proposer_lookahead_length() as Slot;
        assert_eq!(
            lookahead_covers(&parent, beyond),
            Err(Outcome::Queue(QueueReason::ShufflingUnavailable))
        );
    }

    /// The signature and proposer-identity checks run before the lookahead
    /// check in [`stateful_checks`], so a forged header for a slot the
    /// lookahead cannot place is rejected rather than queued.
    #[test]
    fn a_forged_signature_past_the_lookahead_is_rejected_before_queuing() {
        let mut store = store(0);
        let proposer: ValidatorIndex = 3;
        let parent = fulu_parent(proposer);
        let parent_root = Root::repeat_byte(0x88);

        store
            .insert_pending_block(parent_root, parent_block(parent.slot()))
            .expect("insert pending parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));
        // No `LiveChain` row is set up: the forged signature must be caught
        // at the signature check, well before the finalized-ancestry walk
        // (let alone the lookahead check at the very end) is ever reached.

        let window_start = compute_start_slot_at_epoch(compute_epoch_at_slot(parent.slot()));
        let beyond = window_start + preset::proposer_lookahead_length() as Slot;
        let mut card = sidecar(beyond, proposer, 0);
        card.signed_block_header.message.parent_root = parent_root;
        // The default signature verifies against nobody.

        assert_eq!(
            stateful_checks(&store, &card),
            Outcome::Reject(RejectReason::BadSignature)
        );
    }

    // -- chain_checks --------------------------------------------------------

    /// A store holding `parent_root` as a block, with `parent`'s post-state
    /// cached against it.
    fn store_with_parent(parent: &BeaconState, parent_root: Root) -> Store {
        let mut store = store(0);
        store
            .insert_pending_block(parent_root, parent_block(parent.slot()))
            .expect("insert pending parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));
        store
    }

    /// `sidecar(slot, proposer, 0)` under `parent_root`, signed by `signer`.
    fn signed_child(
        parent: &BeaconState,
        parent_root: Root,
        slot: Slot,
        proposer: ValidatorIndex,
        signer: ValidatorIndex,
        config: &Config,
    ) -> DataColumnSidecar {
        let mut card = sidecar(slot, proposer, 0);
        card.signed_block_header.message.parent_root = parent_root;
        signed(card, parent, config, signer)
    }

    #[test]
    fn chain_checks_drop_what_gossips_cheap_checks_would() {
        let store = store(32);
        let now = slot_start_ms(&store, 40);

        let mut malformed = sidecar(40, 1, 0);
        malformed.kzg_commitments = Default::default();
        assert_eq!(
            chain_checks(&store, &malformed, now),
            ChainVerdict::Drop(Outcome::Reject(RejectReason::Malformed))
        );
        assert_eq!(
            chain_checks(&store, &sidecar(41, 1, 0), now - (DISPARITY + 100)),
            ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::FutureSlot))
        );
        assert_eq!(
            chain_checks(&store, &sidecar(32, 1, 0), now),
            ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::Finalized))
        );

        let stored = sidecar(40, 1, 0);
        let header = &stored.signed_block_header.message;
        store
            .put_data_column_sidecar(header.slot, &header.hash_tree_root(), 0, Vec::new())
            .expect("store the column");
        assert_eq!(
            chain_checks(&store, &stored, now),
            ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::AlreadyStored))
        );
    }

    #[test]
    fn chain_checks_park_a_sidecar_whose_parent_has_no_state() {
        let store = store(0);
        assert_eq!(
            chain_checks(
                &store,
                &kzg_valid_sidecar(5, 1, 0),
                slot_start_ms(&store, 5)
            ),
            ChainVerdict::AwaitParent(HeaderSignature::Unverified)
        );
    }

    /// A fulu sidecar whose parent has no post-state yet is parked under its
    /// `(slot, block_root, index)` key, one copy per key, so its inclusion and
    /// KZG proofs, which need no parent state, are settled before it is sent
    /// there: a copy with a cell altered is refused, and cannot take the
    /// place the authentic copy needs. The authentic copy waits, and once its
    /// parent's post-state is there it is kept.
    #[test]
    fn an_altered_fulu_column_is_refused_before_it_can_take_a_parking_place() {
        let proposer: ValidatorIndex = 3;
        let parent = fulu_parent(proposer);
        let parent_root = Root::repeat_byte(0x5a);
        let mut store = store(0);
        let config = store.config();
        let slot = parent.slot() + 1;
        let mut authentic = kzg_valid_sidecar(slot, proposer, 0);
        authentic.signed_block_header.message.parent_root = parent_root;
        let authentic = signed(authentic, &parent, &config, proposer);
        let mut altered = authentic.clone();
        let mut cell = altered.column[0].to_vec();
        // The last byte of a field element: still a canonical one, so the
        // cell decodes and only its proof fails.
        *cell.last_mut().expect("a cell has bytes") ^= 1;
        altered.column = vec![libssz_types::SszVector::try_from(cell).expect("exact cell size")]
            .try_into()
            .expect("within the per-block limit");
        let now = slot_start_ms(&store, slot);

        // Both name the same parking key; only the authentic one may take it.
        assert_eq!(
            altered.signed_block_header.message.hash_tree_root(),
            authentic.signed_block_header.message.hash_tree_root()
        );
        let mut prechecks = ChainPrechecks::new(&store, now);
        let checked = [&altered, &authentic].map(|sidecar| {
            let sidecar = AnyDataColumnSidecar::Fulu(sidecar.clone());
            let pending = prechecks.check(&sidecar);
            (sidecar, pending)
        });
        let items: Vec<_> = checked
            .iter()
            .map(|(sidecar, pending)| (sidecar, pending.as_ref().expect("both pass the prechecks")))
            .collect();
        assert_eq!(
            kzg_verdicts(&items),
            vec![
                ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg)),
                ChainVerdict::AwaitParent(HeaderSignature::Unverified),
            ],
            "the altered copy, checked first, is refused, and the authentic one waits"
        );
        assert_eq!(
            chain_checks(&store, &altered, now),
            ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg))
        );
        assert_eq!(
            chain_checks(&store, &authentic, now),
            ChainVerdict::AwaitParent(HeaderSignature::Unverified)
        );

        store
            .insert_pending_block(parent_root, parent_block(parent.slot()))
            .expect("insert the parent");
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));
        store.insert_live_chain_entry(parent.slot(), parent_root, Root::ZERO);
        insert_indexed_block(&mut store, 0, Root::ZERO, Root::ZERO);
        assert_eq!(
            chain_checks(&store, &authentic, now),
            ChainVerdict::Keep,
            "replayed once its parent is there, the authentic copy is kept"
        );
        assert_eq!(
            chain_checks(&store, &altered, now),
            ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg))
        );
    }

    /// The checks a gossiped sidecar gets when gossip never judged it park its
    /// header only once a recent state verified the signature; the ones a
    /// fetched sidecar gets park it whenever no state can tell it forged.
    #[test]
    fn only_checks_that_park_unverified_headers_park_one_no_state_can_check() {
        let store = store(0);
        let config = store.config();
        let proposer: ValidatorIndex = 3;
        let head_state = fulu_parent(proposer);
        let slot = head_state.slot() + 1;
        let now_ms = slot_start_ms(&store, slot);
        let mut card = sidecar(slot, proposer, 0);
        card.signed_block_header.message.parent_root = Root::repeat_byte(0x22);
        let good = signed(card, &head_state, &config, proposer);
        let gossiped = |sidecar: &DataColumnSidecar| {
            verdict_if_proven(
                ChainPrechecks::new(&store, now_ms)
                    .dropping_unverified_headers()
                    .check_fulu(sidecar),
            )
        };
        let fetched = |sidecar: &DataColumnSidecar| {
            verdict_if_proven(ChainPrechecks::new(&store, now_ms).check_fulu(sidecar))
        };
        let unverified = ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::SignatureUnverified));

        let parked = ChainVerdict::AwaitParent(HeaderSignature::Unverified);
        let parked_verified = ChainVerdict::AwaitParent(HeaderSignature::Verified);

        // No state cached at all.
        assert_eq!(gossiped(&good), unverified);
        assert_eq!(fetched(&good), parked);

        store.cache_state(
            CacheKey::BlockState(Root::ZERO),
            Arc::new(head_state.clone()),
        );
        assert_eq!(gossiped(&good), parked_verified);
        assert_eq!(fetched(&good), parked_verified);

        // A proposer index the head state does not hold.
        let mut unknown = good.clone();
        unknown.signed_block_header.message.proposer_index = ValidatorIndex::MAX;
        assert_eq!(gossiped(&unknown), unverified);
        assert_eq!(fetched(&unknown), parked);
    }

    /// A parent whose state is stored but does not read back is not waiting
    /// on an import, so the sidecar is dropped rather than parked, and the
    /// failed read is an error rather than a panic.
    #[test]
    fn chain_checks_drop_a_sidecar_whose_parent_state_does_not_read_back() {
        let backend = Arc::new(InMemoryBackend::new());
        let parent_slot = 4;
        let card = sidecar(parent_slot + 1, 1, 0);
        let store = store_with_a_corrupt_parent_state(backend, parent_slot, &card);

        assert_eq!(
            chain_checks(&store, &card, slot_start_ms(&store, parent_slot + 1)),
            ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::Internal))
        );
    }

    /// A store holding `card`'s parent block at `parent_slot`, with a state
    /// row that does not decode.
    fn store_with_a_corrupt_parent_state(
        backend: Arc<dyn StorageBackend>,
        parent_slot: Slot,
        card: &DataColumnSidecar,
    ) -> Store {
        let mut store = Store::init_beacon(
            backend.clone(),
            GENESIS_TIME,
            Config::mainnet().with_fork_epoch(ForkName::Fulu, 0),
            Root::ZERO,
            Checkpoint {
                root: Root::ZERO,
                slot: 0,
            },
            0,
        );
        let parent_root = card.signed_block_header.message.parent_root;
        store
            .insert_pending_block(parent_root, parent_block(parent_slot))
            .expect("insert pending parent");
        // `States` is keyed by the block's slot (big-endian), then its root.
        // A fork selector with no state after it decodes as no fork's state.
        let key = [parent_slot.to_be_bytes().as_slice(), parent_root.as_slice()].concat();
        let corrupt = vec![(key, vec![ForkName::Fulu.selector()])];
        let mut batch = backend.begin_write().expect("write batch");
        batch.put_batch(Table::States, corrupt).expect("put state");
        batch.commit().expect("commit");
        store
    }

    /// A parent state that cannot be read is read once for a block's whole
    /// group of sidecars, whether the row is corrupt or the read itself failed.
    /// Only that group is dropped for it: the next one reads again.
    #[test]
    fn a_group_reads_an_unreadable_parent_state_once() {
        let backend = Arc::new(StateTableCounter::default());
        let parent_slot = 4;
        let card = sidecar(parent_slot + 1, 1, 0);
        let store = store_with_a_corrupt_parent_state(backend.clone(), parent_slot, &card);
        let dropped = ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::Internal));

        for failing in [true, false] {
            let mut group = ChainPrechecks::new(&store, slot_start_ms(&store, parent_slot + 1));
            let mut looks = || {
                backend.reset();
                assert_eq!(group.check_fulu(&card).err(), Some(dropped));
                backend.looks()
            };
            backend.failing.store(failing, SeqCst);
            assert!(looks() > 0, "a new group reads, failing: {failing}");
            // Even once reads work again, the group keeps its answer.
            backend.failing.store(false, SeqCst);
            for _ in 0..3 {
                assert_eq!(looks(), 0, "the rest of it does not, failing: {failing}");
            }
        }
    }

    type StorageError = Box<dyn std::error::Error + Send + Sync>;

    /// An in-memory backend that counts every look at the `States` and
    /// `StateDiffs` tables, value reads and existence checks alike, and fails
    /// each one while `failing`.
    #[derive(Default)]
    struct StateTableCounter {
        inner: InMemoryBackend,
        looks: std::sync::atomic::AtomicUsize,
        failing: std::sync::atomic::AtomicBool,
    }

    impl StateTableCounter {
        fn looks(&self) -> usize {
            self.looks.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn reset(&self) {
            self.looks.store(0, std::sync::atomic::Ordering::SeqCst);
        }

        fn count(&self, table: Table) -> std::result::Result<(), StorageError> {
            if matches!(table, Table::States | Table::StateDiffs) {
                self.looks.fetch_add(1, SeqCst);
                if self.failing.load(SeqCst) {
                    return Err("the read failed".into());
                }
            }
            Ok(())
        }
    }

    struct StateTableCounterView<'a> {
        inner: Box<dyn ethlambda_storage::StorageReadView + 'a>,
        backend: &'a StateTableCounter,
    }

    impl StorageBackend for StateTableCounter {
        fn begin_read(
            &self,
        ) -> std::result::Result<Box<dyn ethlambda_storage::StorageReadView + '_>, StorageError>
        {
            Ok(Box::new(StateTableCounterView {
                inner: self.inner.begin_read()?,
                backend: self,
            }))
        }

        fn begin_write(
            &self,
        ) -> std::result::Result<
            Box<dyn ethlambda_storage::StorageWriteBatch + 'static>,
            StorageError,
        > {
            self.inner.begin_write()
        }
    }

    impl ethlambda_storage::StorageReadView for StateTableCounterView<'_> {
        fn read(
            &self,
            table: Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> std::result::Result<(), StorageError>,
        ) -> std::result::Result<bool, StorageError> {
            self.backend.count(table)?;
            self.inner.read(table, key, read_fn)
        }

        fn contains(&self, table: Table, key: &[u8]) -> std::result::Result<bool, StorageError> {
            self.backend.count(table)?;
            self.inner.contains(table, key)
        }

        fn prefix_iterator(
            &self,
            table: Table,
            prefix: &[u8],
        ) -> std::result::Result<
            Box<
                dyn Iterator<Item = std::result::Result<(Box<[u8]>, Box<[u8]>), StorageError>> + '_,
            >,
            StorageError,
        > {
            self.backend.count(table)?;
            self.inner.prefix_iterator(table, prefix)
        }

        fn first_at_or_after(
            &self,
            table: Table,
            key: &[u8],
        ) -> std::result::Result<Option<ethlambda_storage::StorageEntry>, StorageError> {
            self.backend.count(table)?;
            self.inner.first_at_or_after(table, key)
        }
    }

    /// A sidecar whose inclusion proof does not verify is refused before its
    /// parent's post-state is looked up at all: the proof reads nothing but
    /// the sidecar, so it costs no state read, cold or cached. The parent's
    /// state is stored, not cached, and corrupt, so a lookup made anyway
    /// would also show in the verdict (`Ignore(Internal)`), as it does for
    /// the same sidecar with its proof intact.
    #[test]
    fn a_bad_inclusion_proof_is_refused_before_any_parent_state_read() {
        let backend = Arc::new(StateTableCounter::default());
        let mut store = Store::init_beacon(
            backend.clone(),
            GENESIS_TIME,
            Config::mainnet().with_fork_epoch(ForkName::Fulu, 0),
            Root::ZERO,
            Checkpoint {
                root: Root::ZERO,
                slot: 0,
            },
            0,
        );
        let parent_slot = 4;
        let proven = sidecar(parent_slot + 1, 1, 0);
        let parent_root = proven.signed_block_header.message.parent_root;
        store
            .insert_pending_block(parent_root, parent_block(parent_slot))
            .expect("insert pending parent");
        let key = [parent_slot.to_be_bytes().as_slice(), parent_root.as_slice()].concat();
        let corrupt = vec![(key, vec![ForkName::Fulu.selector()])];
        let mut batch = backend.begin_write().expect("write batch");
        batch.put_batch(Table::States, corrupt).expect("put state");
        batch.commit().expect("commit");
        let now = slot_start_ms(&store, parent_slot + 1);

        backend.reset();
        assert_eq!(
            chain_checks(&store, &proven, now),
            ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::Internal)),
            "the control: with its proof intact the sidecar reaches the parent's state"
        );
        assert!(
            backend.looks() > 0,
            "the control looked at the state tables"
        );

        let mut unproven = proven.clone();
        unproven.kzg_commitments_inclusion_proof =
            vec![Root::ZERO; preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH]
                .try_into()
                .expect("exact depth");
        backend.reset();
        assert_eq!(
            chain_checks(&store, &unproven, now),
            ChainVerdict::Drop(Outcome::Reject(RejectReason::InclusionProof))
        );
        assert_eq!(backend.looks(), 0, "a bad proof looked at the state tables");
    }

    /// The recent-state signature check gossip runs before queuing runs before
    /// parking here too, so a forged header takes no `PendingDataColumns` row.
    #[test]
    fn chain_checks_drop_a_forged_header_rather_than_park_it() {
        let store = store(0);
        let proposer: ValidatorIndex = 3;
        let head_state = fulu_parent(proposer);
        store.cache_state(
            CacheKey::BlockState(Root::ZERO),
            Arc::new(head_state.clone()),
        );
        let slot = head_state.slot() + 1;
        let mut card = sidecar(slot, proposer, 0);
        card.signed_block_header.message.parent_root = Root::repeat_byte(0x22);

        assert_eq!(
            chain_checks(&store, &card, slot_start_ms(&store, slot)),
            ChainVerdict::Drop(Outcome::Reject(RejectReason::BadSignature))
        );
    }

    #[test]
    fn chain_checks_reject_a_header_from_the_wrong_proposer() {
        let parent = fulu_parent(3);
        let parent_root = Root::repeat_byte(0x99);
        let store = store_with_parent(&parent, parent_root);
        let config = store.config();
        let slot = parent.slot() + 1;
        let card = signed_child(&parent, parent_root, slot, 5, 5, &config);

        assert_eq!(
            chain_checks(&store, &card, slot_start_ms(&store, slot)),
            ChainVerdict::Drop(Outcome::Reject(RejectReason::WrongProposer))
        );
    }

    /// The sidecars of one block share a header, so a group's checks judge it
    /// once; a sidecar carrying a different signature over the same header is
    /// its own entry and fails on its own, with the verdict it has when
    /// checked alone.
    #[test]
    fn a_groups_shared_header_is_judged_once() {
        let parent = fulu_parent(3);
        let parent_root = Root::repeat_byte(0x99);
        let store = store_with_parent(&parent, parent_root);
        let config = store.config();
        let slot = parent.slot() + 1;
        let now = slot_start_ms(&store, slot);
        // Signed by the validator it names, which is not the slot's proposer:
        // the signature passes and `WrongProposer` follows.
        let good = signed_child(&parent, parent_root, slot, 5, 5, &config);
        let mut forged = signed_child(&parent, parent_root, slot, 5, 6, &config);
        forged.index = 3;
        let columns: Vec<DataColumnSidecar> = (0..3)
            .map(|index| DataColumnSidecar {
                index,
                ..good.clone()
            })
            .collect();

        let mut prechecks = ChainPrechecks::new(&store, now);
        for sidecar in &columns {
            assert_eq!(
                prechecks.check_fulu(sidecar),
                Err(ChainVerdict::Drop(Outcome::Reject(
                    RejectReason::WrongProposer
                )))
            );
        }
        assert_eq!(prechecks.headers.len(), 1);

        assert_eq!(
            prechecks.check_fulu(&forged),
            Err(ChainVerdict::Drop(Outcome::Reject(
                RejectReason::BadSignature
            )))
        );
        assert_eq!(prechecks.headers.len(), 2);
        // The forged one's answer is what it is alone, and does not leak onto
        // the sidecars that carry the good signature.
        assert_eq!(
            chain_checks(&store, &forged, now),
            ChainVerdict::Drop(Outcome::Reject(RejectReason::BadSignature))
        );
        assert_eq!(
            prechecks.check_fulu(&columns[0]),
            Err(ChainVerdict::Drop(Outcome::Reject(
                RejectReason::WrongProposer
            )))
        );
        assert_eq!(prechecks.headers.len(), 2);
    }

    /// A group whose sidecars all stop before the header's rules (here, all
    /// already stored) never reads the parent's state or judges the header:
    /// the shared answer is worked out only when a sidecar needs it.
    #[test]
    fn a_group_that_stops_early_never_judges_its_header() {
        let parent = fulu_parent(3);
        let parent_root = Root::repeat_byte(0x99);
        let store = store_with_parent(&parent, parent_root);
        let config = store.config();
        let slot = parent.slot() + 1;
        let now = slot_start_ms(&store, slot);
        let card = signed_child(&parent, parent_root, slot, 3, 3, &config);
        let header = &card.signed_block_header.message;
        store
            .put_data_column_sidecar(slot, &header.hash_tree_root(), card.index, Vec::new())
            .expect("store the column");

        let mut prechecks = ChainPrechecks::new(&store, now);
        assert_eq!(
            prechecks.check_fulu(&card),
            Err(ChainVerdict::Drop(Outcome::Ignore(
                IgnoreReason::AlreadyStored
            )))
        );
        assert!(prechecks.headers.is_empty());
    }

    /// A column naming a parent from before finality, genesis or a fork that
    /// lost, is refused on the parent's block row alone. The parent's state is
    /// stored but does not decode, so reading it would show in the verdict, as
    /// it does for a parent that is not settled yet.
    #[test]
    fn a_parent_below_finality_is_refused_before_its_state_is_read() {
        let backend = Arc::new(InMemoryBackend::new());
        let PastAFork {
            store,
            finalized,
            fork_base,
            fork_tip,
            ..
        } = store_finalized_past_a_fork_on(backend.clone());
        let corrupt = [Root::ZERO, fork_base, fork_tip, finalized]
            .map(|root| {
                let slot = store.stored_block_slot(&root).expect("read").expect("held");
                let key = [slot.to_be_bytes().as_slice(), root.as_slice()].concat();
                (key, vec![ForkName::Fulu.selector()])
            })
            .to_vec();
        let mut batch = backend.begin_write().expect("write batch");
        batch.put_batch(Table::States, corrupt).expect("put state");
        batch.commit().expect("commit");
        let slot = compute_start_slot_at_epoch(FINALIZED_EPOCH) + 5;
        let config = store.config();
        let recent = fulu_parent(3);
        let head = store.head().expect("a head");
        store.cache_state(CacheKey::BlockState(head), Arc::new(recent.clone()));
        let judged = |parent_root| {
            let header = signed_child(&recent, parent_root, slot, 1, 1, &config);
            judge_header(&store, &header.signed_block_header, true)
        };

        for parent_root in [Root::ZERO, fork_base] {
            assert!(
                matches!(
                    judged(parent_root),
                    Ok(Err(ChainVerdict::Drop(Outcome::Reject(
                        RejectReason::FinalizedNotAncestor
                    ))))
                ),
                "{parent_root:?}"
            );
        }
        for parent_root in [fork_tip, finalized] {
            assert!(
                matches!(judged(parent_root), Err(Unjudged::ReadFailed(_))),
                "{parent_root:?} is judged in full"
            );
        }
    }

    /// Only a header its proposer signed is refused for finality alone, which
    /// the p2p layer holds against nobody. One made up on an old parent is
    /// refused for what it is, whichever validator it names.
    #[test]
    fn a_header_made_up_on_a_parent_below_finality_is_not_excused_by_it() {
        let PastAFork {
            store, fork_base, ..
        } = store_finalized_past_a_fork();
        let config = store.config();
        let slot = compute_start_slot_at_epoch(FINALIZED_EPOCH) + 5;
        let recent = fulu_parent(3);
        let judged = |card: &DataColumnSidecar| {
            judge_header(&store, &card.signed_block_header, true)
                .unwrap_or_else(|_| panic!("judged"))
        };
        let refused = |reason| Err(ChainVerdict::Drop(Outcome::Reject(reason)));
        let good = signed_child(&recent, fork_base, slot, 1, 1, &config);

        // No state to check it by: not judged, whoever signed it.
        assert_eq!(
            judged(&good),
            Err(ChainVerdict::Drop(Outcome::Ignore(
                IgnoreReason::SignatureUnverified
            )))
        );

        let head = store.head().expect("a head");
        store.cache_state(CacheKey::BlockState(head), Arc::new(recent.clone()));
        assert_eq!(judged(&good), refused(RejectReason::FinalizedNotAncestor));

        let mut unsigned = good.clone();
        unsigned.signed_block_header.signature = Default::default();
        assert_eq!(judged(&unsigned), refused(RejectReason::BadSignature));
        let another = signed_child(&recent, fork_base, slot, 1, 2, &config);
        assert_eq!(judged(&another), refused(RejectReason::BadSignature));
        let mut nobody = good;
        nobody.signed_block_header.message.proposer_index = ValidatorIndex::MAX;
        assert_eq!(judged(&nobody), refused(RejectReason::UnknownProposer));
    }

    /// Past the parent's lookahead the parent has to be advanced to name the
    /// slot's proposer, which any validator's signature over any slot could
    /// ask for. A parent off the finalized chain is refused first, with
    /// nothing advanced; the same header under a parent on it is not.
    #[test]
    fn a_parent_off_the_finalized_chain_is_never_advanced() {
        let PastAFork {
            store,
            descendant,
            fork_tip,
            ..
        } = store_finalized_past_a_fork();
        let config = store.config();
        let parent = fulu_parent(3);
        let window_start = compute_start_slot_at_epoch(compute_epoch_at_slot(parent.slot()));
        let beyond = window_start + preset::proposer_lookahead_length() as Slot;
        let judged = |parent_root| {
            store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));
            let card = signed_child(&parent, parent_root, beyond, 5, 5, &config);
            let verdict = judge_header(&store, &card.signed_block_header, true);
            let advanced = store.cached_state(CacheKey::CheckpointState {
                epoch: compute_epoch_at_slot(beyond),
                root: parent_root,
            });
            (
                verdict.unwrap_or_else(|_| panic!("judged")),
                advanced.is_some(),
            )
        };

        assert_eq!(
            judged(fork_tip),
            (
                Err(ChainVerdict::Drop(Outcome::Reject(
                    RejectReason::FinalizedNotAncestor
                ))),
                false
            )
        );
        let (verdict, advanced) = judged(descendant);
        assert_ne!(
            verdict,
            Err(ChainVerdict::Drop(Outcome::Reject(
                RejectReason::FinalizedNotAncestor
            )))
        );
        assert!(advanced, "the control: this one is advanced to be judged");
    }

    /// A parent is advanced a bounded number of epochs, except the head: after
    /// a halt of any length its next block is that far from it, and never
    /// imports if its columns are refused.
    #[test]
    fn only_the_head_is_advanced_past_the_epoch_bound() {
        let parent = fulu_parent(3);
        let store = store(0);
        let head = store.head().expect("a head");
        let other = Root::repeat_byte(0xbd);
        let parent_epoch = compute_epoch_at_slot(parent.slot());
        let start_of = |gap| compute_start_slot_at_epoch(parent_epoch + gap);
        let advanced = |root, gap| {
            let answer = advanced_proposer(&store, root, &parent, start_of(gap));
            let cached = store.cached_state(CacheKey::CheckpointState {
                epoch: parent_epoch + gap,
                root,
            });
            (answer.map(drop), cached.is_some())
        };

        let past = MAX_COLUMN_ADVANCE_EPOCHS + 1;
        let refused = Err(Outcome::Ignore(IgnoreReason::StateUnavailable));
        assert_eq!(advanced(other, past), (refused, false));
        assert_eq!(advanced(other, past - 1), (Ok(()), true));
        assert_eq!(advanced(head, past), (Ok(()), true));
    }

    /// Where gossip queues, `chain_checks` drops: the parent already has a
    /// post-state, so no import will ever let the walk finish, and parking the
    /// sidecar would only wait for an import that has already happened.
    #[test]
    fn chain_checks_drop_a_sidecar_whose_ancestry_walk_cannot_finish() {
        let proposer: ValidatorIndex = 3;
        let parent = fulu_parent(proposer);
        let parent_root = Root::repeat_byte(0xaa);
        let store = store_with_parent(&parent, parent_root);
        let config = store.config();
        let slot = parent.slot() + 1;
        let card = signed_child(&parent, parent_root, slot, proposer, proposer, &config);

        assert_eq!(
            chain_checks(&store, &card, slot_start_ms(&store, slot)),
            ChainVerdict::Drop(Outcome::Queue(QueueReason::ParentNotReady))
        );
    }

    /// Past the parent state's lookahead, gossip queues the sidecar; the
    /// chain checks instead advance that state to the slot's epoch and judge
    /// the proposer against it. The parent descends from the finalized block
    /// here, so the finalized-ancestry walk passes, the inclusion proof is
    /// valid, and the placeholder KZG proof is the first rule after the
    /// proposer check to fail.
    #[test]
    fn past_the_lookahead_chain_checks_advance_the_parent_state_instead_of_queuing() {
        let parent = fulu_parent(3);
        let parent_root = Root::repeat_byte(0xbb);
        let mut store = store_with_parent(&parent, parent_root);
        // The parent's own parent is the finalized root (`Root::ZERO`, at
        // slot 0), where the walk stops.
        store.insert_live_chain_entry(parent.slot(), parent_root, Root::ZERO);
        insert_indexed_block(&mut store, 0, Root::ZERO, Root::ZERO);
        let config = store.config();
        let window_start = compute_start_slot_at_epoch(compute_epoch_at_slot(parent.slot()));
        let beyond = window_start + preset::proposer_lookahead_length() as Slot;
        let now = slot_start_ms(&store, beyond);
        let expected = slot_by_slot_proposer(&parent, beyond, &config);
        let other = (expected + 1) % 8;

        let from_expected = signed_child(&parent, parent_root, beyond, expected, expected, &config);
        assert_eq!(
            stateful_checks(&store, &from_expected),
            Outcome::Reject(RejectReason::Kzg),
            "gossip reaches the same proof, having skipped the proposer check"
        );
        assert_eq!(
            chain_checks(&store, &from_expected, now),
            ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg))
        );

        let from_other = signed_child(&parent, parent_root, beyond, other, other, &config);
        assert_eq!(
            chain_checks(&store, &from_other, now),
            ChainVerdict::Drop(Outcome::Reject(RejectReason::WrongProposer))
        );
    }

    /// What `parent` names as `slot`'s proposer once advanced slot by slot all
    /// the way to `slot`: the reference [`advanced_proposer`] must agree with.
    fn slot_by_slot_proposer(parent: &BeaconState, slot: Slot, config: &Config) -> ValidatorIndex {
        let mut state = parent.clone();
        stf::process_slots(&mut state, slot, config).expect("the test state advances");
        get_beacon_proposer_index(&state).expect("a proposer")
    }

    /// The parent advanced to the start of a slot's epoch names the same
    /// proposer for it as the parent advanced slot by slot to the slot
    /// itself, for the first, a middle and the last slot of an epoch past the
    /// lookahead, and for a slot of the epoch after. The slots of one epoch
    /// share one advancement, cached under that epoch's checkpoint key.
    #[test]
    fn an_epoch_start_state_names_the_proposer_of_every_slot_of_its_epoch() {
        let parent = fulu_parent(3);
        let parent_root = Root::repeat_byte(0xbc);
        let store = store_with_parent(&parent, parent_root);
        let config = store.config();
        let window_start = compute_start_slot_at_epoch(compute_epoch_at_slot(parent.slot()));
        let beyond = window_start + preset::proposer_lookahead_length() as Slot;
        let last = beyond + preset::slots_per_epoch() - 1;
        let next_epoch = beyond + preset::slots_per_epoch() + 5;

        for slot in [beyond, beyond + 13, last, next_epoch] {
            assert_eq!(
                advanced_proposer(&store, parent_root, &parent, slot),
                Ok(slot_by_slot_proposer(&parent, slot, &config)),
                "slot {slot}"
            );
        }
        let checkpoint = |slot: Slot| CacheKey::CheckpointState {
            epoch: compute_epoch_at_slot(slot),
            root: parent_root,
        };
        let shared = store.cached_state(checkpoint(beyond)).expect("cached");
        assert_eq!(shared.slot(), beyond, "advanced to the epoch's start");
        assert!(store.cached_state(checkpoint(next_epoch)).is_some());
    }

    /// Before fulu there is no lookahead: a proposer is drawn for a state's
    /// own slot. A phase0 parent still names the same proposer as the parent
    /// advanced slot by slot, for a slot of its own epoch (read with no
    /// advancement) and for slots of a later one (through the advancement to
    /// that epoch's start).
    #[test]
    fn a_parent_before_fulu_names_the_proposer_the_slot_by_slot_advance_does() {
        use crate::beacon::helpers::test_state::with_validators_at;

        let mut parent = with_validators_at(ForkName::Phase0, 8);
        parent.apply_pending_mutations();
        let parent_root = Root::repeat_byte(0xbe);
        let store = store_with_parent(&parent, parent_root);
        let config = store.config();
        let epoch = compute_epoch_at_slot(parent.slot());
        let later_epoch = compute_start_slot_at_epoch(epoch + 2);

        for slot in [
            parent.slot() + 1,
            parent.slot() + 5,
            later_epoch,
            later_epoch + 13,
        ] {
            assert_eq!(
                advanced_proposer(&store, parent_root, &parent, slot),
                Ok(slot_by_slot_proposer(&parent, slot, &config)),
                "slot {slot}"
            );
        }
        let same_epoch = CacheKey::CheckpointState {
            epoch,
            root: parent_root,
        };
        assert!(
            store.cached_state(same_epoch).is_none(),
            "a parent in the slot's epoch is not advanced"
        );
    }

    /// An electra parent in the epoch before fulu, for slots on both sides of
    /// the fork: one of its own epoch (electra's draw, read with no
    /// advancement), and the fork epoch's first, a middle and its last slot,
    /// where the advancement to the epoch's start upgrades the state and the
    /// proposer comes out of the lookahead fulu's upgrade fills. Each agrees
    /// with the parent advanced slot by slot to the slot itself.
    #[test]
    fn an_electra_parent_names_the_proposer_on_both_sides_of_the_fulu_fork() {
        use crate::beacon::helpers::test_state::with_validators_at;

        let mut parent = with_validators_at(ForkName::Electra, 8);
        parent.apply_pending_mutations();
        let fulu_epoch = compute_epoch_at_slot(parent.slot()) + 1;
        let config = [
            ForkName::Altair,
            ForkName::Bellatrix,
            ForkName::Capella,
            ForkName::Deneb,
            ForkName::Electra,
        ]
        .into_iter()
        .fold(Config::mainnet(), |config, fork| {
            config.with_fork_epoch(fork, 0)
        })
        .with_fork_epoch(ForkName::Fulu, fulu_epoch);
        let parent_root = Root::repeat_byte(0xbf);
        let store = store_with_config(0, config.clone());
        store.cache_state(CacheKey::BlockState(parent_root), Arc::new(parent.clone()));
        let fork_slot = compute_start_slot_at_epoch(fulu_epoch);

        for slot in [
            parent.slot() + 3,
            fork_slot,
            fork_slot + 13,
            fork_slot + preset::slots_per_epoch() - 1,
        ] {
            assert_eq!(
                advanced_proposer(&store, parent_root, &parent, slot),
                Ok(slot_by_slot_proposer(&parent, slot, &config)),
                "slot {slot}"
            );
        }
        let at_fork = store
            .cached_state(CacheKey::CheckpointState {
                epoch: fulu_epoch,
                root: parent_root,
            })
            .expect("the fork epoch's start is cached");
        assert_eq!(at_fork.fork_name(), ForkName::Fulu, "upgraded on the way");
    }

    /// Past the lookahead, the parent is advanced through the store's
    /// checkpoint single flight. While the store is advancing as many other
    /// checkpoint states as it allows, the column is dropped as overloaded
    /// with nothing advanced or cached, and the group's checks do not
    /// remember that answer; once those end, the parent is advanced once,
    /// cached under its checkpoint key, and the next header for that epoch
    /// reads the cached state rather than advancing again.
    #[test]
    fn past_the_lookahead_the_parent_is_advanced_through_the_stores_single_flight() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Condvar, Mutex};

        let parent = fulu_parent(3);
        let parent_root = Root::repeat_byte(0xbd);
        let mut store = store_with_parent(&parent, parent_root);
        store.insert_live_chain_entry(parent.slot(), parent_root, Root::ZERO);
        insert_indexed_block(&mut store, 0, Root::ZERO, Root::ZERO);
        let config = store.config();
        let window_start = compute_start_slot_at_epoch(compute_epoch_at_slot(parent.slot()));
        let beyond = window_start + preset::proposer_lookahead_length() as Slot;
        let now = slot_start_ms(&store, beyond + 1);
        let key = CacheKey::CheckpointState {
            epoch: compute_epoch_at_slot(beyond),
            root: parent_root,
        };
        let expected = slot_by_slot_proposer(&parent, beyond, &config);
        let card = signed_child(&parent, parent_root, beyond, expected, expected, &config);

        let gate = (Mutex::new(false), Condvar::new());
        struct OpenOnDrop<'a>(&'a (Mutex<bool>, Condvar));
        impl Drop for OpenOnDrop<'_> {
            fn drop(&mut self) {
                *self.0.0.lock().unwrap() = true;
                self.0.1.notify_all();
            }
        }
        let entered = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let _open = OpenOnDrop(&gate);
            let store = &store;
            for epoch in 0..ethlambda_storage::MAX_CHECKPOINT_ADVANCES as u64 {
                let (gate, entered) = (&gate, &entered);
                scope.spawn(move || {
                    let other = CacheKey::CheckpointState {
                        epoch: 1_000 + epoch,
                        root: Root::repeat_byte(0xc0),
                    };
                    store.advance_checkpoint_state(other, || {
                        entered.fetch_add(1, Ordering::SeqCst);
                        let mut open = gate.0.lock().unwrap();
                        while !*open {
                            open = gate.1.wait(open).unwrap();
                        }
                        None
                    })
                });
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while entered.load(Ordering::SeqCst) < ethlambda_storage::MAX_CHECKPOINT_ADVANCES {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the held advancements did not start"
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let mut prechecks = ChainPrechecks::new(store, now);
            assert_eq!(
                prechecks.check_fulu(&card),
                Err(ChainVerdict::Drop(Outcome::Ignore(
                    IgnoreReason::Overloaded
                ))),
                "with the store's advancements all taken, the check advances nothing"
            );
            assert!(
                prechecks.headers.is_empty(),
                "an overload is not remembered"
            );
            assert!(store.cached_state(key).is_none());
        });

        assert_eq!(
            chain_checks(&store, &card, now),
            ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg)),
            "advanced once the others end, the proposer passes"
        );
        let advanced = store
            .cached_state(key)
            .expect("cached under the checkpoint key");
        let mut again = card.clone();
        again.signed_block_header.message.slot = beyond + 1;
        let again = signed(again, &parent, &config, expected);
        let _ = chain_checks(&store, &again, now);
        let still = store.cached_state(key).expect("still cached");
        assert!(
            Arc::ptr_eq(&advanced, &still),
            "a second header of the epoch read the cached state"
        );
    }

    /// Empty column, so only the rules before the sidecar's shape is read, or
    /// a verdict given before the KZG batch, can be reached.
    fn gloas_sidecar(slot: Slot, index: u64) -> gloas::DataColumnSidecar {
        gloas::DataColumnSidecar {
            index,
            slot,
            beacon_block_root: Root::from([7; 32]),
            ..Default::default()
        }
    }

    fn block_columns() -> SeenBlockColumns {
        SeenBlockColumns::new(std::num::NonZeroUsize::new(8).expect("non-zero"))
    }

    #[test]
    fn a_gloas_sidecar_for_another_subnet_is_rejected() {
        let store = store(0);
        let now = slot_start_ms(&store, 5);
        assert_eq!(
            validate_gloas(&block_columns(), &store, &gloas_sidecar(5, 1), 0, now),
            Outcome::Reject(RejectReason::WrongSubnet)
        );
    }

    #[test]
    fn a_gloas_sidecar_from_a_future_slot_is_ignored() {
        let store = store(0);
        let now = slot_start_ms(&store, 5) - DISPARITY - 1;
        assert_eq!(
            validate_gloas(&block_columns(), &store, &gloas_sidecar(5, 0), 0, now),
            Outcome::Ignore(IgnoreReason::FutureSlot)
        );
    }

    #[test]
    fn a_gloas_sidecar_for_an_unseen_block_is_queued() {
        let store = store(0);
        let now = slot_start_ms(&store, 5);
        assert_eq!(
            validate_gloas(
                &block_columns(),
                &store,
                &shaped_gloas_sidecar(5, 0),
                0,
                now
            ),
            Outcome::Queue(QueueReason::BlockUnknown)
        );
    }

    #[test]
    fn a_gloas_sidecar_seen_for_its_block_root_and_index_is_ignored() {
        let store = store(0);
        let now = slot_start_ms(&store, 5);
        let sidecar = gloas_sidecar(5, 0);
        let mut seen = block_columns();
        seen.record(sidecar.beacon_block_root, sidecar.index);
        assert_eq!(
            validate_gloas(&seen, &store, &sidecar, 0, now),
            Outcome::Ignore(IgnoreReason::AlreadySeen)
        );
    }

    #[test]
    fn a_gloas_sidecar_whose_block_has_no_post_state_is_queued() {
        let mut store = store(0);
        let card = gloas_sidecar(5, 0);
        store
            .insert_pending_block(card.beacon_block_root, parent_block(5))
            .expect("insert pending block");
        assert_eq!(
            stateful_checks_gloas(&store, &card),
            Outcome::Queue(QueueReason::BlockNotReady)
        );
    }

    /// The store finalizes epoch 1: its first slot is refused, the next is not.
    #[test]
    fn a_gloas_sidecar_at_or_before_the_finalized_slot_is_ignored() {
        let finalized = preset::slots_per_epoch();
        let store = store(finalized);
        assert_eq!(finalized_start_slot(&store), finalized);
        let check = |slot| {
            let card = shaped_gloas_sidecar(slot, 0);
            let now = slot_start_ms(&store, slot);
            cheap_checks_gloas(&block_columns(), &store, &card, 0, now)
        };
        assert_eq!(
            check(finalized),
            Err(Outcome::Ignore(IgnoreReason::Finalized))
        );
        assert_eq!(check(finalized + 1), Ok(()));
    }

    #[test]
    fn an_already_stored_gloas_sidecar_is_ignored() {
        let store = store(0);
        let card = shaped_gloas_sidecar(5, 0);
        store
            .put_data_column_sidecar(card.slot, &card.beacon_block_root, card.index, Vec::new())
            .expect("store the column");
        assert_eq!(
            cheap_checks_gloas(&block_columns(), &store, &card, 0, slot_start_ms(&store, 5)),
            Err(Outcome::Ignore(IgnoreReason::AlreadyStored))
        );
    }

    /// A sidecar no bid could make valid is rejected by the inline half, ahead
    /// of the store: its row is there, and would answer `AlreadyStored`. Each
    /// breaks one rule, and the subnet rule passes for the index out of range
    /// too, which is taken modulo the subnet count.
    #[test]
    fn a_misshapen_gloas_sidecar_is_rejected_before_the_store_is_read() {
        let store = store(0);
        let now = slot_start_ms(&store, 5);
        let limit = store.config().max_blobs_per_block(0) as usize;
        let with_cells = |cells: usize, proofs: usize| {
            let shaped = shaped_gloas_sidecar(5, 0);
            gloas::DataColumnSidecar {
                column: vec![shaped.column[0].clone(); cells]
                    .try_into()
                    .expect("within the list bound"),
                kzg_proofs: vec![shaped.kzg_proofs[0]; proofs]
                    .try_into()
                    .expect("within the list bound"),
                ..shaped
            }
        };
        let check = |sidecar: &gloas::DataColumnSidecar| {
            store
                .put_data_column_sidecar(
                    sidecar.slot,
                    &sidecar.beacon_block_root,
                    sidecar.index,
                    Vec::new(),
                )
                .expect("store the column");
            cheap_checks_gloas(&block_columns(), &store, sidecar, 0, now)
        };

        let beyond = preset::NUMBER_OF_COLUMNS as u64;
        for (case, sidecar) in [
            ("no blobs", with_cells(0, 0)),
            ("a proof short", with_cells(2, 1)),
            ("a proof too many", with_cells(1, 2)),
            ("over the blob limit", with_cells(limit + 1, limit + 1)),
            ("no such column", shaped_gloas_sidecar(5, beyond)),
        ] {
            assert_eq!(
                check(&sidecar),
                Err(Outcome::Reject(RejectReason::Malformed)),
                "{case}"
            );
        }
        for cells in [1, limit] {
            assert_eq!(
                check(&with_cells(cells, cells)),
                Err(Outcome::Ignore(IgnoreReason::AlreadyStored)),
                "{cells} well-formed cells go on to the store"
            );
        }
    }

    /// A checkpoint-synced anchor is the finalized block, and its envelope
    /// waits on its columns, so the finalized rule lets that block's own
    /// columns through: at the finalized slot, and below it, where an anchor
    /// state advanced past empty slots puts its block. Any other block's
    /// columns there are still dropped.
    #[test]
    fn chain_checks_let_the_finalized_blocks_own_gloas_sidecars_through() {
        let store = store(32);
        let now = slot_start_ms(&store, 40);
        let finalized_root = store.beacon_finalized_checkpoint().root;
        for slot in [32, 30] {
            let of_finalized = gloas::DataColumnSidecar {
                beacon_block_root: finalized_root,
                ..gloas_sidecar(slot, 0)
            };
            // This store holds no block, so reaching the block lookup is as
            // far as it goes.
            assert_eq!(
                chain_checks_gloas(&store, &of_finalized, now),
                ChainVerdict::AwaitParent(HeaderSignature::Unverified),
                "the finalized block's column at slot {slot}"
            );
            assert_eq!(
                chain_checks_gloas(&store, &gloas_sidecar(slot, 0), now),
                ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::Finalized)),
                "another block's column at slot {slot}"
            );
        }
    }

    #[test]
    fn a_gloas_sidecar_naming_a_non_gloas_block_is_rejected() {
        let mut store = store(0);
        let card = gloas_sidecar(5, 0);
        store
            .insert_pending_block(card.beacon_block_root, parent_block(5))
            .expect("insert the block");
        store
            .insert_state(card.beacon_block_root, fulu_parent(3))
            .expect("insert the state");
        assert_eq!(
            stateful_checks_gloas(&store, &card),
            Outcome::Reject(RejectReason::BlockNotGloas)
        );
    }

    fn parkable_config() -> Config {
        Config::mainnet()
            .with_fork_epoch(ForkName::Fulu, 0)
            .with_fork_epoch(ForkName::Gloas, 1)
    }

    /// One blob's worth of column and proof, at `slot` and `index`.
    fn shaped_gloas_sidecar(slot: Slot, index: u64) -> gloas::DataColumnSidecar {
        let cell: fulu::Cell =
            libssz_types::SszVector::try_from(vec![0u8; preset::BYTES_PER_CELL]).expect("cell");
        gloas::DataColumnSidecar {
            column: vec![cell].try_into().expect("one cell"),
            kzg_proofs: vec![Default::default()].try_into().expect("one proof"),
            ..gloas_sidecar(slot, index)
        }
    }

    #[test]
    fn a_well_shaped_custodied_gloas_sidecar_is_parkable() {
        let config = parkable_config();
        let slot = preset::slots_per_epoch();
        assert!(is_parkable_gloas(
            &config,
            &[3],
            &shaped_gloas_sidecar(slot, 3)
        ));
    }

    #[test]
    fn a_gloas_sidecar_is_not_parkable_outside_gloas_or_off_the_custody_set_or_misshapen() {
        let config = parkable_config();
        let slot = preset::slots_per_epoch();
        let custody = [3u64];
        // A slot before gloas names another fork's shape.
        assert!(!is_parkable_gloas(
            &config,
            &custody,
            &shaped_gloas_sidecar(1, 3)
        ));
        // Not a column this node custodies.
        assert!(!is_parkable_gloas(
            &config,
            &custody,
            &shaped_gloas_sidecar(slot, 4)
        ));
        // Out of range, even if a custody set were to name it.
        let beyond = preset::NUMBER_OF_COLUMNS as u64;
        assert!(!is_parkable_gloas(
            &config,
            &[beyond],
            &shaped_gloas_sidecar(slot, beyond)
        ));
        // No blobs.
        assert!(!is_parkable_gloas(
            &config,
            &custody,
            &gloas_sidecar(slot, 3)
        ));
        // Column and proofs disagree.
        let mut uneven = shaped_gloas_sidecar(slot, 3);
        uneven.kzg_proofs = Default::default();
        assert!(!is_parkable_gloas(&config, &custody, &uneven));
        // More blobs than the schedule allows at that epoch.
        let limit = config.max_blobs_per_block(1) as usize;
        let cell: fulu::Cell =
            libssz_types::SszVector::try_from(vec![0u8; preset::BYTES_PER_CELL]).expect("cell");
        let mut crowded = shaped_gloas_sidecar(slot, 3);
        crowded.column = vec![cell; limit + 1]
            .try_into()
            .expect("within the list bound");
        crowded.kzg_proofs = vec![Default::default(); limit + 1]
            .try_into()
            .expect("within the list bound");
        assert!(!is_parkable_gloas(&config, &custody, &crowded));
    }

    // -- KZG batching ------------------------------------------------------

    /// A blob of `4096` canonical field elements derived from `seed`: the top
    /// byte of each 32-byte element is zero, which keeps it below the modulus.
    fn blob(seed: u8) -> Vec<u8> {
        (0..c_kzg::BYTES_PER_BLOB)
            .map(|i| {
                if i % 32 == 0 {
                    0
                } else {
                    (i as u8).wrapping_mul(31).wrapping_add(seed)
                }
            })
            .collect()
    }

    /// One column of real KZG material: its index, its cell of every blob, and
    /// the proof of each.
    type RealColumn = (u64, Vec<fulu::Cell>, Vec<KzgProof>);

    /// `blobs` blobs' worth of real commitments, and the cells and proofs of
    /// every column in `columns`. Every column carries one cell per blob, as on
    /// the wire.
    fn real_columns(blobs: usize, columns: &[u64]) -> (Vec<KzgCommitment>, Vec<RealColumn>) {
        let mut commitments = Vec::new();
        let mut cells = Vec::new();
        let mut proofs = Vec::new();
        for seed in 0..blobs {
            let blob = blob(seed as u8);
            commitments.push(crate::beacon::kzg::blob_to_kzg_commitment(&blob).expect("commit"));
            let (blob_cells, blob_proofs) =
                crate::beacon::kzg::compute_cells_and_kzg_proofs(&blob).expect("cells");
            cells.push(blob_cells);
            proofs.push(blob_proofs);
        }
        let columns = columns
            .iter()
            .map(|&index| {
                let column: Vec<fulu::Cell> = cells
                    .iter()
                    .map(|blob_cells| {
                        libssz_types::SszVector::try_from(
                            blob_cells[index as usize].to_bytes().to_vec(),
                        )
                        .expect("exact cell size")
                    })
                    .collect();
                let column_proofs: Vec<KzgProof> = proofs
                    .iter()
                    .map(|blob_proofs| blob_proofs[index as usize])
                    .collect();
                (index, column, column_proofs)
            })
            .collect();
        (commitments, columns)
    }

    /// [`real_columns`] as the fulu sidecars of those columns, each with its
    /// [`PendingKzg`] built by hand: for the tests of [`kzg_verdicts`] alone.
    fn real_sidecars(blobs: usize, columns: &[u64]) -> Vec<(AnyDataColumnSidecar, PendingKzg)> {
        let (commitments, columns) = real_columns(blobs, columns);
        columns
            .into_iter()
            .map(|(index, column, column_proofs)| {
                let mut sidecar = sidecar(5, 0, index);
                sidecar.column = column.try_into().expect("within the per-block limit");
                sidecar.kzg_proofs = column_proofs
                    .try_into()
                    .expect("within the per-block limit");
                sidecar.kzg_commitments = commitments
                    .clone()
                    .try_into()
                    .expect("within the per-block limit");
                let pending = PendingKzg {
                    commitments: commitments.clone(),
                    awaits_parent: None,
                };
                (AnyDataColumnSidecar::Fulu(sidecar), pending)
            })
            .collect()
    }

    fn verdicts_of(items: &[(AnyDataColumnSidecar, PendingKzg)]) -> Vec<ChainVerdict> {
        let refs: Vec<_> = items.iter().map(|(s, p)| (s, p)).collect();
        kzg_verdicts(&refs)
    }

    #[test]
    fn a_batch_of_valid_columns_keeps_every_one() {
        let items = real_sidecars(2, &[0, 7, 64]);
        assert_eq!(verdicts_of(&items), vec![ChainVerdict::Keep; 3]);
    }

    /// Sub-batches on rayon's pool give the verdicts one batch gives, in the
    /// same order, a forged column in one sub-batch costing only that one.
    #[test]
    fn parallel_sub_batches_give_the_verdicts_of_one_batch() {
        let all: Vec<u64> = (0..40).collect();
        let mut items = real_sidecars(1, &all);
        let AnyDataColumnSidecar::Fulu(forged) = &mut items[21].0 else {
            unreachable!("real_sidecars builds fulu sidecars");
        };
        let mut cell = forged.column[0].to_vec();
        cell[31] ^= 1;
        forged.column[0] = libssz_types::SszVector::try_from(cell).expect("exact cell size");

        let refs: Vec<_> = items.iter().map(|(s, p)| (s, p)).collect();
        let parallel = kzg_verdicts_in_parallel(&refs);
        let mut expected = vec![ChainVerdict::Keep; all.len()];
        expected[21] = ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg));
        assert_eq!(parallel, expected);
        assert_eq!(parallel, verdicts_of(&items));
        // At or under one sub-batch it is the single batch itself.
        assert_eq!(
            kzg_verdicts_in_parallel(&refs[..KZG_BATCH_COLUMNS]).len(),
            KZG_BATCH_COLUMNS
        );
        assert!(kzg_verdicts_in_parallel(&[]).is_empty());
    }

    /// The verdict the specification's own per-sidecar check gives, the one
    /// gossip runs and the chain checks ran before they batched: what a batch's
    /// verdicts must equal.
    fn spec_kzg_verdict(sidecar: &AnyDataColumnSidecar, pending: &PendingKzg) -> ChainVerdict {
        let kzg = match sidecar {
            AnyDataColumnSidecar::Fulu(sidecar) => {
                fork_choice::verify_data_column_sidecar_kzg_proofs(sidecar)
            }
            AnyDataColumnSidecar::Gloas(sidecar) => {
                fork_choice::gloas_verify_data_column_sidecar_kzg_proofs(
                    sidecar,
                    &pending.commitments,
                )
            }
        };
        if matches!(kzg, Ok(true)) {
            ChainVerdict::Keep
        } else {
            ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg))
        }
    }

    /// One forged cell fails the whole batch; the fallback must then give the
    /// verdicts the specification's per-sidecar check gives: the forged column
    /// dropped as a KZG rejection, its neighbours kept.
    #[test]
    fn one_bad_column_in_a_batch_drops_only_that_column() {
        let mut items = real_sidecars(2, &[0, 7, 64]);
        let AnyDataColumnSidecar::Fulu(forged) = &mut items[1].0 else {
            unreachable!("real_sidecars builds fulu sidecars");
        };
        let mut cell = forged.column[0].to_vec();
        cell[0] ^= 1;
        forged.column[0] = libssz_types::SszVector::try_from(cell).expect("exact cell size");

        let batched = verdicts_of(&items);
        assert_eq!(
            batched,
            vec![
                ChainVerdict::Keep,
                ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg)),
                ChainVerdict::Keep,
            ]
        );
        let one_by_one: Vec<_> = items
            .iter()
            .map(|(sidecar, pending)| spec_kzg_verdict(sidecar, pending))
            .collect();
        assert_eq!(batched, one_by_one);
    }

    /// Proofs swapped between two columns: each proof is a valid proof, for
    /// the other column's cell, so only a check of the pairing catches it.
    #[test]
    fn proofs_swapped_between_columns_are_both_rejected() {
        let mut items = real_sidecars(1, &[3, 4]);
        let (first, second) = items.split_at_mut(1);
        let (AnyDataColumnSidecar::Fulu(a), AnyDataColumnSidecar::Fulu(b)) =
            (&mut first[0].0, &mut second[0].0)
        else {
            unreachable!("real_sidecars builds fulu sidecars");
        };
        std::mem::swap(&mut a.kzg_proofs, &mut b.kzg_proofs);
        assert_eq!(
            verdicts_of(&items),
            vec![ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg)); 2]
        );
    }

    /// The sidecars of a real fulu block with `blobs` blobs, at every column in
    /// `columns`: a child of `parent` (stored under `parent_root`) at the next
    /// slot, proposed and signed by `proposer`, so that every chain rule, the
    /// inclusion proof and the KZG proofs included, can pass.
    fn real_block_sidecars(
        parent: &BeaconState,
        parent_root: Root,
        proposer: ValidatorIndex,
        blobs: usize,
        columns: &[u64],
        config: &Config,
    ) -> Vec<DataColumnSidecar> {
        let blobs: Vec<crate::beacon::containers::deneb::Blob> = (0..blobs)
            .map(|seed| libssz_types::SszVector::try_from(blob(seed as u8)).expect("blob size"))
            .collect();
        let commitments: Vec<KzgCommitment> = blobs
            .iter()
            .map(|blob| crate::beacon::kzg::blob_to_kzg_commitment(&blob[..]).expect("commit"))
            .collect();
        let cell_proofs: Vec<KzgProof> = blobs
            .iter()
            .flat_map(|blob| {
                crate::beacon::kzg::compute_cells_and_kzg_proofs(&blob[..])
                    .expect("cells")
                    .1
                    .to_vec()
            })
            .collect();
        let mut body = electra::BeaconBlockBody::empty();
        body.blob_kzg_commitments = commitments.try_into().expect("within the block limit");
        let block = electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: parent.slot() + 1,
                proposer_index: proposer,
                parent_root,
                state_root: Root::ZERO,
                body,
            },
            signature: Default::default(),
        };
        let sidecars = crate::beacon::data_columns::verified_sidecars(&block, &blobs, &cell_proofs)
            .expect("the block's own columns");
        columns
            .iter()
            .map(|&index| signed(sidecars[index as usize].clone(), parent, config, proposer))
            .collect()
    }

    /// The verdicts a group gets the way the p2p layer judges it: every
    /// sidecar through one [`ChainPrechecks`], then the pending ones through
    /// one [`kzg_verdicts`] batch, put back in order.
    fn group_verdicts(
        prechecks: &mut ChainPrechecks<'_>,
        group: &[AnyDataColumnSidecar],
    ) -> Vec<ChainVerdict> {
        let prechecked: Vec<_> = group
            .iter()
            .map(|sidecar| prechecks.check(sidecar))
            .collect();
        let pending: Vec<_> = group
            .iter()
            .zip(&prechecked)
            .filter_map(|(sidecar, precheck)| Some((sidecar, precheck.as_ref().ok()?)))
            .collect();
        let mut batch = kzg_verdicts(&pending).into_iter();
        prechecked
            .iter()
            .map(|precheck| match precheck {
                Ok(_) => batch.next().expect("one verdict per pending sidecar"),
                Err(verdict) => *verdict,
            })
            .collect()
    }

    /// A fulu group mixing every way a sidecar of one block can end gets,
    /// judged together, exactly the verdicts [`chain_checks_for`] gives each
    /// sidecar alone, the good ones kept through the batch, and judges the
    /// header once per signature it carries.
    #[test]
    fn a_fulu_group_gets_the_verdicts_each_sidecar_gets_alone() {
        let proposer: ValidatorIndex = 3;
        let parent = fulu_parent(proposer);
        let parent_root = Root::repeat_byte(0xcc);
        let mut store = store_with_parent(&parent, parent_root);
        // The parent's own parent is the finalized root (`Root::ZERO`, at
        // slot 0), so the finalized-ancestry walk passes.
        store.insert_live_chain_entry(parent.slot(), parent_root, Root::ZERO);
        insert_indexed_block(&mut store, 0, Root::ZERO, Root::ZERO);
        let config = store.config();
        let now = slot_start_ms(&store, parent.slot() + 1);
        let all: Vec<u64> = (0..8).collect();
        let mut group = real_block_sidecars(&parent, parent_root, proposer, 2, &all, &config);

        // 2: no commitments.
        group[2].kzg_commitments = Default::default();
        // 3: already stored.
        let header = &group[3].signed_block_header.message;
        store
            .put_data_column_sidecar(header.slot, &header.hash_tree_root(), 3, Vec::new())
            .expect("store the column");
        // 4: the block's header under another validator's signature.
        group[4] = signed(group[4].clone(), &parent, &config, 6);
        // 5: a branch that does not prove the commitments.
        let mut branch = group[5].kzg_commitments_inclusion_proof.to_vec();
        branch[0] = Root::repeat_byte(0xee);
        group[5].kzg_commitments_inclusion_proof = branch.try_into().expect("exact depth");
        // 6: a cell its proof does not open to.
        let mut cell = group[6].column[0].to_vec();
        cell[31] ^= 1;
        group[6].column[0] = libssz_types::SszVector::try_from(cell).expect("exact cell size");
        let group: Vec<AnyDataColumnSidecar> =
            group.into_iter().map(AnyDataColumnSidecar::Fulu).collect();

        let mut prechecks = ChainPrechecks::new(&store, now);
        let together = group_verdicts(&mut prechecks, &group);
        let alone: Vec<ChainVerdict> = group
            .iter()
            .map(|sidecar| chain_checks_for(&store, sidecar, now))
            .collect();
        assert_eq!(together, alone);
        assert_eq!(
            together,
            vec![
                ChainVerdict::Keep,
                ChainVerdict::Keep,
                ChainVerdict::Drop(Outcome::Reject(RejectReason::Malformed)),
                ChainVerdict::Drop(Outcome::Ignore(IgnoreReason::AlreadyStored)),
                ChainVerdict::Drop(Outcome::Reject(RejectReason::BadSignature)),
                ChainVerdict::Drop(Outcome::Reject(RejectReason::InclusionProof)),
                ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg)),
                ChainVerdict::Keep,
            ]
        );
        // The block's own signature, and the other validator's.
        assert_eq!(prechecks.headers.len(), 2);

        // Gossip's batch gives each the verdict gossip gives it alone too.
        let refs: Vec<_> = group.iter().collect();
        let gossip_alone: Vec<Outcome> = group
            .iter()
            .map(|sidecar| match sidecar {
                AnyDataColumnSidecar::Fulu(sidecar) => stateful_checks(&store, sidecar),
                AnyDataColumnSidecar::Gloas(_) => unreachable!("a fulu group"),
            })
            .collect();
        assert_eq!(stateful_checks_batch(&store, &refs), gossip_alone);
        assert_eq!(gossip_alone[0], Outcome::Accept);
        assert_eq!(gossip_alone[6], Outcome::Reject(RejectReason::Kzg));
    }

    /// A gloas group: the block it names is looked up and decoded once, each
    /// sidecar is shaped against that block's bid, and one batch keeps the
    /// columns that verify and drops the forged one, as the specification's
    /// per-sidecar check and [`chain_checks_for`] each do.
    #[test]
    fn a_gloas_group_reads_its_block_once_and_keeps_what_verifies() {
        let mut store = store(0);
        let slot = 5;
        let root = Root::repeat_byte(0x5a);
        let (commitments, columns) = real_columns(2, &[0, 1, 2]);
        let mut block = gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: Default::default(),
            },
            signature: Default::default(),
        };
        block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments = commitments.try_into().unwrap();
        store
            .insert_pending_block(root, SignedBeaconBlock::Gloas(block))
            .expect("insert the block");
        store
            .insert_state(root, fulu_parent(3))
            .expect("insert a post-state");
        let mut group: Vec<gloas::DataColumnSidecar> = columns
            .into_iter()
            .map(|(index, column, proofs)| gloas::DataColumnSidecar {
                index,
                slot,
                beacon_block_root: root,
                column: column.try_into().unwrap(),
                kzg_proofs: proofs.try_into().unwrap(),
            })
            .collect();
        let mut cell = group[1].column[0].to_vec();
        cell[31] ^= 1;
        group[1].column[0] = libssz_types::SszVector::try_from(cell).expect("exact cell size");
        let group: Vec<AnyDataColumnSidecar> =
            group.into_iter().map(AnyDataColumnSidecar::Gloas).collect();
        let now = slot_start_ms(&store, slot);

        let mut prechecks = ChainPrechecks::new(&store, now);
        let pending: Vec<(&AnyDataColumnSidecar, PendingKzg)> = group
            .iter()
            .map(|sidecar| {
                let pending = prechecks
                    .check(sidecar)
                    .expect("every rule before the proofs passes");
                (sidecar, pending)
            })
            .collect();
        assert_eq!(prechecks.blocks.len(), 1);
        let items: Vec<_> = pending
            .iter()
            .map(|(sidecar, pending)| (*sidecar, pending))
            .collect();
        let together = kzg_verdicts(&items);
        assert_eq!(
            together,
            vec![
                ChainVerdict::Keep,
                ChainVerdict::Drop(Outcome::Reject(RejectReason::Kzg)),
                ChainVerdict::Keep,
            ]
        );
        let spec: Vec<_> = pending
            .iter()
            .map(|(sidecar, pending)| spec_kzg_verdict(sidecar, pending))
            .collect();
        assert_eq!(together, spec);
        let alone: Vec<_> = group
            .iter()
            .map(|sidecar| chain_checks_for(&store, sidecar, now))
            .collect();
        assert_eq!(together, alone);

        // Gossip's batch, with a sidecar of a block not seen yet among them.
        let unknown = AnyDataColumnSidecar::Gloas(gloas_sidecar(slot, 3));
        let mixed = [&group[0], &unknown, &group[1], &group[2]];
        let verdicts = stateful_checks_batch(&store, &mixed);
        assert_eq!(
            verdicts,
            vec![
                Outcome::Accept,
                Outcome::Queue(QueueReason::BlockUnknown),
                Outcome::Reject(RejectReason::Kzg),
                Outcome::Accept,
            ]
        );
        let alone = mixed.map(|sidecar| match sidecar {
            AnyDataColumnSidecar::Gloas(sidecar) => stateful_checks_gloas(&store, sidecar),
            AnyDataColumnSidecar::Fulu(_) => unreachable!("a gloas group"),
        });
        assert_eq!(verdicts, alone);
        assert!(stateful_checks_batch(&store, &[]).is_empty());
    }

    /// Prints the time of one batch over `k` columns against `k` separate
    /// calls, the fastest of several runs of each so a loaded machine skews
    /// it less. Run with `--ignored --nocapture`.
    #[test]
    #[ignore = "benchmark: prints timings"]
    fn bench_kzg_batch_against_separate_calls() {
        use std::time::Instant;
        const BLOBS: usize = 9;
        let all: Vec<u64> = (0..preset::NUMBER_OF_COLUMNS as u64).collect();
        let items = real_sidecars(BLOBS, &all);
        for k in [1usize, 2, 4, 8, 16, 32, 64, 128] {
            let subset = &items[..k];
            let (mut batched, mut separate) = (Vec::new(), Vec::new());
            for _ in 0..15 {
                let start = Instant::now();
                assert!(
                    verdicts_of(subset)
                        .iter()
                        .all(|verdict| *verdict == ChainVerdict::Keep)
                );
                batched.push(start.elapsed());
                let start = Instant::now();
                for (sidecar, pending) in subset {
                    assert_eq!(kzg_verdict(sidecar, pending), ChainVerdict::Keep);
                }
                separate.push(start.elapsed());
            }
            let b = batched.into_iter().min().expect("measured");
            let s = separate.into_iter().min().expect("measured");
            println!(
                "k={k} blobs={BLOBS}: batch {b:?}, separate {s:?}, ratio {:.2}",
                s.as_secs_f64() / b.as_secs_f64()
            );
        }
    }
}
