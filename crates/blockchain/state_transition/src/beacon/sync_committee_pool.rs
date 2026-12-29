//! Sync committee messages and contributions, held until a proposer packs them.
//!
//! Altair `validator.md` ("Sync committee"): the proposer of slot `N` builds
//! its `SyncAggregate` from what the committee signed at slot `N - 1` over its
//! parent block's root. Members gossip a `SyncCommitteeMessage` per subnet;
//! aggregators combine a subcommittee's worth into a
//! `SyncCommitteeContribution`. This pool keeps both, keyed by
//! `(slot, beacon_block_root, subcommittee_index)`.
//!
//! Only objects that already passed validation go in (gossip's verdicts, or the
//! Beacon API's endpoints after the same checks). That is what makes combining
//! their signatures safe: one bad share fails the whole aggregate, and with it
//! the block that carries it.
//!
//! Block production reads [`SyncCommitteePool::sync_aggregate`] and verifies
//! its answer again (`block_production::verified_sync_aggregate`) before use.
//!
//! The pool also holds the node's authoritative seen caches for both topics
//! (`altair/p2p-interface.md`'s first-valid rules), and is where every object
//! is admitted, by gossip or by the Beacon API, under one lock. The first valid
//! object for a key takes it: a message its `(slot, validator index, subnet)`,
//! a contribution its aggregator for the slot and subcommittee, and the bits
//! that no single contribution admitted for its slot, root and subcommittee
//! holds. Only that object is pooled; a later one for the same key is ignored
//! whichever path it comes by, and never replaces what is held. Gossip settles
//! each of its verdicts here ([`SyncCommitteePool::settle_gossip_message`],
//! [`SyncCommitteePool::settle_gossip_contribution`]) before it reports it, and
//! claims its key for an `ACCEPT`. The caches are pruned with the pool's own
//! slots.
//!
//! What the Beacon API admits ([`SyncCommitteePool::admit_submitted_message`],
//! [`SyncCommitteePool::admit_submitted_contribution`]) is pooled at once,
//! before it is published. So the node's own votes reach its aggregators and
//! its blocks even when no peer is there to take them, as on an isolated node.
//! The publish then only decides whether the network got them: until it did,
//! the pool holds the object as unbroadcast, and that very object, and no other
//! for its key, may be published again without being pooled again. The network
//! actor settles each publish with what gossipsub did
//! ([`SyncCommitteePool::settle_message_publish`],
//! [`SyncCommitteePool::settle_contribution_publish`]), before it answers the
//! API, so a caller that stopped waiting changes nothing about it.
//!
//! Gossipsub refuses a publish as a duplicate when it knows the message's id,
//! whatever became of the message it learned it from, so a duplicate on its own
//! is no broadcast. The id may be one an earlier publish of this node left:
//! gossipsub keeps it before it tries the peers' queues, so when they were all
//! full it refuses the next publish of the same bytes although no peer got
//! them. Or it is that of a peer's copy, known from its arrival, before it is
//! validated. While that copy waits for its verdict it is the only one
//! gossipsub can relay, so the verdict relays it although its key is taken,
//! once, and pools nothing for it
//! ([`SyncCommitteePool::expect_duplicate_relay`]). But a copy ignored before
//! the submission came, for want of a free validation permit say, or one whose
//! verdict comes after gossipsub's message cache dropped it, is never relayed,
//! and its id stays known all the same.
//!
//! So a submission stops being unbroadcast for one of two reasons only, each
//! about the very id it is published under: a publish handed it to a peer
//! ([`Handoff::Sent`]), or gossipsub took the relay of a peer's copy
//! ([`SyncCommitteePool::confirm_relay`]). Until then every duplicate is
//! answered as a failure, and the submission stays owed its publish.
//!
//! A peer's copy of an unbroadcast submission is relayed the same way
//! ([`GossipSettlement::Relayed`]): its key is taken by the very object it
//! copies, so gossip's checks let it through to its verdict, which relays it.
//! Whether a verdict relays its copy or claims its key is one decision, made
//! under one hold of the lock, so a submission admitted meanwhile comes either
//! before it, and has the copy relayed for it, or after it, and finds the key
//! taken by a message that is relayed.
//!
//! An id names the topic as well as the bytes, and around a fork's boundary
//! this node is on the topics of both fork digests. The seen keys name neither.
//! So an object counts only under the id it is published by, on the topic of
//! the digest its slot is scheduled for: a copy on any other topic leaves a
//! submission's publish owed, and takes no key, which would keep the object
//! from being published on the topic it belongs to.

use std::{
    collections::{BTreeMap, HashMap},
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};

use lru::LruCache;

use ethlambda_types::beacon::{
    constants::SYNC_COMMITTEE_SUBNET_COUNT,
    containers::altair::{
        SignedContributionAndProof, SyncAggregate, SyncCommitteeContribution, SyncCommitteeMessage,
        sync_subcommittee_size,
    },
    primitives::{BlsSignature, Root, Slot, ValidatorIndex},
};

use super::bls;
use super::gossip::{
    IgnoreReason, Outcome, RejectReason, SeenSyncCommitteeMessages, SeenSyncContributions,
};

/// The pool, shared between whatever fills it (the sync committee gossip
/// verdicts, the Beacon API's endpoints) and what reads it (block production,
/// `GET /eth/v1/validator/sync_committee_contribution`). There must be exactly
/// one per node.
pub type SharedSyncCommitteePool = Arc<Mutex<SyncCommitteePool>>;

/// How many slots before the newest one the pool still holds. A block at slot
/// `N` reads slot `N - 1`, so only a little slack for clock skew is needed.
pub const RETAINED_SLOTS: u64 = 4;

/// `(beacon_block_root, subcommittee_index)`: what one contribution covers
/// within a slot.
type Key = (Root, u64);

/// Capacity of the seen messages, keyed by `(slot, validator index, subnet)`.
/// A slot admits at most one key per seat, `SYNC_COMMITTEE_SIZE` (512 on
/// mainnet), and the pool keeps [`RETAINED_SLOTS`] before the newest one, so
/// this holds every key the pool can still use.
const SEEN_MESSAGES_CAPACITY: NonZeroUsize = NonZeroUsize::new(4096).expect("non-zero");

/// Capacity of the seen aggregators, keyed by `(slot, aggregator index,
/// subcommittee)`: an aggregator sits in the subcommittee it aggregates, so a
/// slot admits at most one key per seat, as above.
const SEEN_AGGREGATORS_CAPACITY: NonZeroUsize = NonZeroUsize::new(4096).expect("non-zero");

/// Capacity of the seen participation masks, keyed by `(slot, root,
/// subcommittee)`. Every key takes an admitted aggregator, and an aggregator is
/// admitted once per slot and subcommittee whatever root it signs, so there
/// are never more of these than of the aggregators above: at their capacity,
/// no mask is dropped while its slot is still retained.
const SEEN_CONTRIBUTION_DATA_CAPACITY: NonZeroUsize = SEEN_AGGREGATORS_CAPACITY;

/// Capacity of each of the caches of submissions' message ids, past which the
/// oldest is dropped. Each holds at most one id per message and subnet, or per
/// contribution, that this node's own validators submitted, and drops it with
/// its slot. One dropped early is safe: a duplicate of an id the pool knows
/// nothing of is no broadcast.
const SUBMITTED_IDS_CAPACITY: NonZeroUsize = SEEN_MESSAGES_CAPACITY;

#[derive(Debug)]
pub struct SyncCommitteePool {
    /// slot -> key -> a signature slot per position of the subcommittee.
    messages: BTreeMap<Slot, HashMap<Key, Vec<Option<BlsSignature>>>>,
    /// slot -> key -> the held contribution with the most participants.
    contributions: BTreeMap<Slot, HashMap<Key, SyncCommitteeContribution>>,
    /// Every admitted message's `(slot, validator index, subnet)`.
    seen_messages: SeenSyncCommitteeMessages,
    /// Every admitted contribution's aggregator and participation mask.
    seen_contributions: SeenSyncContributions,
    /// The messages the Beacon API admitted and no peer was handed yet, by
    /// `(validator index, subnet)`.
    unbroadcast_messages: Unbroadcast<SyncCommitteeMessage>,
    /// The contributions the Beacon API admitted and no peer was handed yet,
    /// by `(aggregator index, subcommittee)`.
    unbroadcast_contributions: Unbroadcast<SignedContributionAndProof>,
    /// The number of the next publish of a submission.
    next_attempt: u64,
    /// The id of every submission a peer's copy is to be relayed for, with the
    /// submission, until that copy gets its verdict.
    pending_duplicate_relays: SubmittedIds<Submitted>,
    /// The id of every submission whose publish found the queue of every peer
    /// full: gossipsub refuses each later publish of it as a duplicate,
    /// although no peer got it, and drops any copy a peer sends.
    unsent_ids: SubmittedIds<()>,
    /// The id of every submission that is broadcast: a publish handed it to a
    /// peer, or gossipsub took the relay of a peer's copy. A duplicate of one
    /// is owed nothing.
    broadcast_ids: SubmittedIds<()>,
}

/// A submission, as the one gossip message it is published as: the message on
/// one of its validator's subnets, or the contribution.
#[derive(Debug, Clone, PartialEq)]
pub enum Submitted {
    Message {
        message: SyncCommitteeMessage,
        subnet_id: u64,
    },
    Contribution(Box<SignedContributionAndProof>),
}

impl Submitted {
    fn slot(&self) -> Slot {
        match self {
            Self::Message { message, .. } => message.slot,
            Self::Contribution(signed) => signed.message.contribution.slot,
        }
    }
}

/// Gossipsub ids of submissions, each held with its slot, which it is dropped
/// with, and what is kept for it.
#[derive(Debug)]
struct SubmittedIds<T> {
    ids: LruCache<Vec<u8>, (Slot, T)>,
    /// No id is for a slot before this one, `None` when none is held. A lower
    /// bound only (an id taken or dropped for room may have been the oldest),
    /// so [`Self::prune_before`] scans only when an id may be due.
    oldest: Option<Slot>,
}

impl<T> SubmittedIds<T> {
    fn new(capacity: NonZeroUsize) -> Self {
        Self {
            ids: LruCache::new(capacity),
            oldest: None,
        }
    }

    fn contains(&self, message_id: &[u8]) -> bool {
        self.ids.contains(message_id)
    }

    fn put(&mut self, message_id: &[u8], slot: Slot, kept: T) {
        self.ids.put(message_id.to_vec(), (slot, kept));
        self.oldest = Some(self.oldest.map_or(slot, |oldest| oldest.min(slot)));
    }

    fn take(&mut self, message_id: &[u8]) -> Option<T> {
        self.ids.pop(message_id).map(|(_, kept)| kept)
    }

    /// Forget every id for a slot before `slot`. Returns at once when none can
    /// be.
    fn prune_before(&mut self, slot: Slot) {
        if !self.oldest.is_some_and(|oldest| oldest < slot) {
            return;
        }
        let stale: Vec<Vec<u8>> = self
            .ids
            .iter()
            .filter(|&(_, &(kept_for, _))| kept_for < slot)
            .map(|(message_id, _)| message_id.clone())
            .collect();
        for message_id in &stale {
            self.ids.pop(message_id);
        }
        self.oldest = self.ids.iter().map(|(_, &(kept_for, _))| kept_for).min();
    }
}

/// What gossipsub did with one publish of a submission, as the pool records
/// it, with the id gossipsub knows the message by where that matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handoff<'id> {
    /// At least one peer was handed it.
    Sent { message_id: &'id [u8] },
    /// Refused as a duplicate: gossipsub knows the id already, from a peer's
    /// copy or from an earlier publish, which says nothing of whether the
    /// message went out.
    Duplicate { message_id: &'id [u8] },
    /// No peer was handed it, the queue of every one being full, and gossipsub
    /// keeps the id, so a later publish of it is refused as a duplicate.
    QueuesFull { message_id: &'id [u8] },
    /// No peer was handed it and gossipsub keeps no trace of it (no peer is on
    /// the topic, it is too large), or it never reached gossipsub.
    Unsent,
}

/// What becomes of a gossip message or contribution once its checks have
/// answered, as the pool settles it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GossipSettlement {
    /// The first valid one for its key, which it has now taken: it is accepted,
    /// and is to be pooled.
    Claimed,
    /// A copy of a submission no peer has yet, awaited now to be relayed in its
    /// place ([`SyncCommitteePool::take_duplicate_relay`]). Not to be pooled:
    /// the submission is.
    Relayed,
    /// Neither, for this outcome. It took nothing.
    Refused(Outcome),
}

impl GossipSettlement {
    /// Settle an object whose checks answered `outcome`. `scheduled` is whether
    /// it came under the id it is published by, `owed` whether it copies a
    /// submission no peer has yet, and `seen` the seen rules' verdict on it,
    /// both read under the hold of the pool's lock this is acted on in.
    ///
    /// A copy its checks ignored is relayed too: the same bytes passed every
    /// check before they were submitted. The seen rules come before every rule
    /// those checks run, so an object for a taken key is ignored for the reason
    /// they give, even one whose signature was refused. One that came by another
    /// digest's topic was sent on the wrong one, whatever its checks answered:
    /// a topic's digest is that of its messages' epoch
    /// (`phase0/p2p-interface.md`, "Topics and messages").
    fn of(outcome: Outcome, scheduled: bool, owed: bool, seen: Result<(), Outcome>) -> Self {
        if owed && scheduled && matches!(outcome, Outcome::Accept | Outcome::Ignore(_)) {
            return Self::Relayed;
        }
        match seen {
            Err(seen) => Self::Refused(seen),
            Ok(()) if outcome != Outcome::Accept => Self::Refused(outcome),
            Ok(()) if !scheduled => Self::Refused(Outcome::Reject(RejectReason::Malformed)),
            Ok(()) => Self::Claimed,
        }
    }
}

/// What the Beacon API admitted on one topic and no peer was handed yet, by
/// slot and key.
#[derive(Debug)]
struct Unbroadcast<T> {
    by_slot: BTreeMap<Slot, HashMap<(ValidatorIndex, u64), Submission<T>>>,
}

#[derive(Debug)]
struct Submission<T> {
    object: T,
    /// The attempt publishing it now, `None` while none is: then it may be
    /// published again.
    attempt: Option<u64>,
}

impl<T> Default for Unbroadcast<T> {
    fn default() -> Self {
        Self {
            by_slot: BTreeMap::new(),
        }
    }
}

impl<T: Clone + PartialEq> Unbroadcast<T> {
    fn get(&self, slot: Slot, key: (ValidatorIndex, u64)) -> Option<&Submission<T>> {
        self.by_slot.get(&slot)?.get(&key)
    }

    /// Every object held for `slot`, being published or not.
    fn at(&self, slot: Slot) -> impl Iterator<Item = &T> {
        self.by_slot
            .get(&slot)
            .into_iter()
            .flat_map(|by_key| by_key.values().map(|held| &held.object))
    }

    /// Whether `object` itself is held for `key`, being published or not.
    fn holds(&self, slot: Slot, key: (ValidatorIndex, u64), object: &T) -> bool {
        self.get(slot, key)
            .is_some_and(|held| held.object == *object)
    }

    /// Hold `object` for `key` while `attempt` publishes it.
    fn publishing(&mut self, slot: Slot, key: (ValidatorIndex, u64), object: &T, attempt: u64) {
        self.by_slot.entry(slot).or_default().insert(
            key,
            Submission {
                object: object.clone(),
                attempt: Some(attempt),
            },
        );
    }

    /// End the publish of `object` for `key`: forget it when a peer has it,
    /// else let it be published again. Only the one `attempt` names, when it
    /// names one. Nothing when `object` is not held for `key`.
    fn end(
        &mut self,
        slot: Slot,
        key: (ValidatorIndex, u64),
        object: &T,
        attempt: Option<u64>,
        broadcast: bool,
    ) {
        let Some(by_key) = self.by_slot.get_mut(&slot) else {
            return;
        };
        let Some(held) = by_key.get_mut(&key).filter(|held| held.object == *object) else {
            return;
        };
        if attempt.is_some() && held.attempt != attempt {
            return;
        }
        if broadcast {
            by_key.remove(&key);
            if by_key.is_empty() {
                self.by_slot.remove(&slot);
            }
        } else {
            held.attempt = None;
        }
    }

    fn prune_before(&mut self, slot: Slot) {
        if holds_slot_before(&self.by_slot, slot) {
            self.by_slot = self.by_slot.split_off(&slot);
        }
    }
}

impl Default for SyncCommitteePool {
    fn default() -> Self {
        Self {
            messages: BTreeMap::new(),
            contributions: BTreeMap::new(),
            seen_messages: SeenSyncCommitteeMessages::new(SEEN_MESSAGES_CAPACITY),
            seen_contributions: SeenSyncContributions::new(
                SEEN_AGGREGATORS_CAPACITY,
                SEEN_CONTRIBUTION_DATA_CAPACITY,
            ),
            unbroadcast_messages: Unbroadcast::default(),
            unbroadcast_contributions: Unbroadcast::default(),
            next_attempt: 0,
            pending_duplicate_relays: SubmittedIds::new(SUBMITTED_IDS_CAPACITY),
            unsent_ids: SubmittedIds::new(SUBMITTED_IDS_CAPACITY),
            broadcast_ids: SubmittedIds::new(SUBMITTED_IDS_CAPACITY),
        }
    }
}

/// The seen caches: what was admitted, by gossip or by the Beacon API.
impl SyncCommitteePool {
    /// Whether a message from `validator_index` for `slot` was already
    /// admitted on `subnet_id`, whatever root it signed. Read-only.
    pub fn message_seen(
        &self,
        slot: Slot,
        validator_index: ValidatorIndex,
        subnet_id: u64,
    ) -> bool {
        self.seen_messages
            .contains(slot, validator_index, subnet_id)
    }

    /// Admit a message on `subnet_id`: `false`, recording nothing, when one
    /// from the same validator for the same slot already was.
    pub fn claim_message(
        &mut self,
        slot: Slot,
        validator_index: ValidatorIndex,
        subnet_id: u64,
    ) -> bool {
        self.seen_messages.record(slot, validator_index, subnet_id)
    }

    /// The seen verdict for a contribution, in the specification's order, over
    /// everything admitted, by gossip or by the Beacon API, broadcast or not:
    /// `Ignore(CoveredBits)` when one admitted contribution for the same slot,
    /// root and subcommittee already holds every one of its bits, then
    /// `Ignore(AlreadySeen)` when its aggregator was admitted for the slot and
    /// subcommittee, under any root. Read-only.
    pub fn contribution_seen(&self, signed: &SignedContributionAndProof) -> Result<(), Outcome> {
        self.seen_contributions.verdict(signed)
    }

    /// Admit a contribution, or answer [`Self::contribution_seen`]'s verdict,
    /// recording nothing, when it refuses it.
    pub fn claim_contribution(
        &mut self,
        signed: &SignedContributionAndProof,
    ) -> Result<(), Outcome> {
        self.contribution_seen(signed)?;
        self.seen_contributions.record(signed);
        Ok(())
    }

    /// Settle gossip's verdict on `message`, which came on `subnet_id` with the
    /// id `message_id` and whose checks answered `outcome`: claim its key, have
    /// it relayed for the submission it copies, or refuse it.
    ///
    /// `scheduled_id` is the id the message is published by on `subnet_id`:
    /// that of its bytes on the topic of the fork digest its slot is scheduled
    /// for. A copy with any other id, which came by another digest's topic,
    /// changes nothing.
    ///
    /// One call, so one hold of the pool's lock covers it all. Were the lock let
    /// go between looking for a submission to relay it for and claiming the key,
    /// the Beacon API could admit the very object there, and this copy would be
    /// ignored for the key it then finds taken, and be relayed for nobody.
    pub fn settle_gossip_message(
        &mut self,
        message: &SyncCommitteeMessage,
        subnet_id: u64,
        message_id: &[u8],
        scheduled_id: Option<&[u8]>,
        outcome: Outcome,
    ) -> GossipSettlement {
        let (slot, validator) = (message.slot, message.validator_index);
        let seen = if self.message_seen(slot, validator, subnet_id) {
            Err(Outcome::Ignore(IgnoreReason::AlreadySeen))
        } else {
            Ok(())
        };
        let scheduled = scheduled_id == Some(message_id);
        let owed = self.holds_unbroadcast_message(message, subnet_id);
        let settlement = GossipSettlement::of(outcome, scheduled, owed, seen);
        match settlement {
            GossipSettlement::Claimed => {
                let claimed = self.claim_message(slot, validator, subnet_id);
                debug_assert!(claimed, "its key was read as free");
            }
            GossipSettlement::Relayed => {
                let submitted = Submitted::Message {
                    message: message.clone(),
                    subnet_id,
                };
                self.expect_duplicate_relay(message_id, submitted);
            }
            GossipSettlement::Refused(_) => {}
        }
        settlement
    }

    /// [`Self::settle_gossip_message`] for a contribution.
    pub fn settle_gossip_contribution(
        &mut self,
        signed: &SignedContributionAndProof,
        message_id: &[u8],
        scheduled_id: Option<&[u8]>,
        outcome: Outcome,
    ) -> GossipSettlement {
        let seen = self.contribution_seen(signed);
        let scheduled = scheduled_id == Some(message_id);
        let owed = self.holds_unbroadcast_contribution(signed);
        let settlement = GossipSettlement::of(outcome, scheduled, owed, seen);
        match settlement {
            GossipSettlement::Claimed => {
                let claimed = self.claim_contribution(signed);
                debug_assert_eq!(claimed, Ok(()), "its keys were read as free");
            }
            GossipSettlement::Relayed => {
                let submitted = Submitted::Contribution(Box::new(signed.clone()));
                self.expect_duplicate_relay(message_id, submitted);
            }
            GossipSettlement::Refused(_) => {}
        }
        settlement
    }
}

/// What the Beacon API admits, and what becomes of its publishes (see the
/// module documentation).
impl SyncCommitteePool {
    /// Judge a submitted message on `subnet_id`, its other checks' verdict
    /// being `verdict`, and admit it there when it passes: its key is taken and
    /// it is pooled at those of its `seats` that are on that subnet, unless it
    /// is the very message an earlier submission admitted there and no peer has
    /// yet, which is neither claimed nor pooled again. Answers with the number
    /// of the publish it is to be handed to, settled by
    /// [`Self::settle_message_publish`].
    ///
    /// In the order of the gossip rules, the seen rule first:
    /// `Ignore(AlreadySeen)` when the key is taken by any other message, or by
    /// this one while it is being published or once a peer has it; then
    /// `verdict`.
    pub fn admit_submitted_message(
        &mut self,
        message: &SyncCommitteeMessage,
        subnet_id: u64,
        seats: &[(u64, usize)],
        verdict: Result<(), Outcome>,
    ) -> Result<u64, Outcome> {
        let (slot, validator) = (message.slot, message.validator_index);
        let key = (validator, subnet_id);
        let again = match self.unbroadcast_messages.get(slot, key) {
            Some(held) if held.object == *message && held.attempt.is_none() => true,
            Some(_) => return Err(Outcome::Ignore(IgnoreReason::AlreadySeen)),
            None => false,
        };
        if !again && self.message_seen(slot, validator, subnet_id) {
            return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
        }
        verdict?;
        if !again {
            self.claim_message(slot, validator, subnet_id);
            let on_subnet: Vec<_> = seats
                .iter()
                .copied()
                .filter(|&(subcommittee, _)| subcommittee == subnet_id)
                .collect();
            self.insert_message(message, &on_subnet);
        }
        let attempt = self.next_attempt();
        self.unbroadcast_messages
            .publishing(slot, key, message, attempt);
        Ok(attempt)
    }

    /// [`Self::admit_submitted_message`] for a contribution: the seen rules are
    /// [`Self::contribution_seen`]'s, and the very contribution an earlier
    /// submission admitted and no peer has yet may be published again.
    pub fn admit_submitted_contribution(
        &mut self,
        signed: &SignedContributionAndProof,
        verdict: Result<(), Outcome>,
    ) -> Result<u64, Outcome> {
        let slot = signed.message.contribution.slot;
        let key = aggregator_key(signed);
        let again = match self.unbroadcast_contributions.get(slot, key) {
            Some(held) if held.object == *signed && held.attempt.is_none() => true,
            // Its aggregator was admitted: covered bits come first, as ever.
            Some(_) => {
                self.contribution_seen(signed)?;
                return Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
            }
            None => false,
        };
        if !again {
            self.contribution_seen(signed)?;
        }
        verdict?;
        if !again {
            self.seen_contributions.record(signed);
            self.insert_contribution(signed.message.contribution.clone());
        }
        let attempt = self.next_attempt();
        self.unbroadcast_contributions
            .publishing(slot, key, signed, attempt);
        Ok(attempt)
    }

    fn next_attempt(&mut self) -> u64 {
        let attempt = self.next_attempt;
        self.next_attempt = self.next_attempt.wrapping_add(1);
        attempt
    }

    /// Settle the publish of a submitted message on `subnet_id` by what
    /// gossipsub did with it, and answer whether the network has it now, so
    /// that it is owed no other publish. Run by whoever gets gossipsub's
    /// answer, before anyone who waits for it is told.
    pub fn settle_message_publish(
        &mut self,
        message: &SyncCommitteeMessage,
        subnet_id: u64,
        handoff: Handoff<'_>,
    ) -> bool {
        let slot = message.slot;
        let broadcast = self.record_handoff(slot, handoff, || Submitted::Message {
            message: message.clone(),
            subnet_id,
        });
        self.unbroadcast_messages.end(
            slot,
            (message.validator_index, subnet_id),
            message,
            None,
            broadcast,
        );
        broadcast
    }

    /// [`Self::settle_message_publish`] for a contribution.
    pub fn settle_contribution_publish(
        &mut self,
        signed: &SignedContributionAndProof,
        handoff: Handoff<'_>,
    ) -> bool {
        let slot = signed.message.contribution.slot;
        let broadcast = self.record_handoff(slot, handoff, || {
            Submitted::Contribution(Box::new(signed.clone()))
        });
        self.unbroadcast_contributions
            .end(slot, aggregator_key(signed), signed, None, broadcast);
        broadcast
    }

    /// Whether the network has the message now, given `handoff`: a peer was
    /// handed it, or it is a duplicate of an id already known to be broadcast.
    /// Any other duplicate is no broadcast. Unless an earlier publish of this
    /// node is what it repeats, a peer's copy is, which may still wait for its
    /// verdict: that verdict is then to relay it for `submitted`, and
    /// [`Self::confirm_relay`] settles it if gossipsub does.
    fn record_handoff(
        &mut self,
        slot: Slot,
        handoff: Handoff<'_>,
        submitted: impl FnOnce() -> Submitted,
    ) -> bool {
        match handoff {
            Handoff::Sent { message_id } => {
                self.record_broadcast(message_id, slot);
                true
            }
            Handoff::Duplicate { message_id } if self.broadcast_ids.contains(message_id) => true,
            Handoff::Duplicate { message_id } => {
                if !self.unsent_ids.contains(message_id) {
                    self.expect_duplicate_relay(message_id, submitted());
                }
                false
            }
            Handoff::QueuesFull { message_id } => {
                self.unsent_ids.put(message_id, slot, ());
                false
            }
            Handoff::Unsent => false,
        }
    }

    fn record_broadcast(&mut self, message_id: &[u8], slot: Slot) {
        self.unsent_ids.take(message_id);
        self.broadcast_ids.put(message_id, slot, ());
    }

    /// Settle publish `attempt` of a submitted message on `subnet_id` by the
    /// answer to it, when nothing settled it yet. The network actor settles
    /// every publish it runs before it answers, so what is left is one it did
    /// not run, being stopped, or one answered by an implementation with no
    /// gossipsub, as a test's recorder is. Nothing happens when `attempt` is no
    /// longer the publish under way.
    pub fn finish_message_attempt(
        &mut self,
        message: &SyncCommitteeMessage,
        subnet_id: u64,
        attempt: u64,
        broadcast: bool,
    ) {
        let key = (message.validator_index, subnet_id);
        self.unbroadcast_messages
            .end(message.slot, key, message, Some(attempt), broadcast);
    }

    /// [`Self::finish_message_attempt`] for a contribution.
    pub fn finish_contribution_attempt(
        &mut self,
        signed: &SignedContributionAndProof,
        attempt: u64,
        broadcast: bool,
    ) {
        self.unbroadcast_contributions.end(
            signed.message.contribution.slot,
            aggregator_key(signed),
            signed,
            Some(attempt),
            broadcast,
        );
    }

    /// Whether `message` on `subnet_id` is one the Beacon API admitted there
    /// and no peer has yet. Its key is taken, by this very message, so a peer's
    /// copy of it is not ignored for it but goes on to its verdict, which
    /// relays it ([`Self::settle_gossip_message`]). Read-only.
    pub fn holds_unbroadcast_message(
        &self,
        message: &SyncCommitteeMessage,
        subnet_id: u64,
    ) -> bool {
        self.unbroadcast_messages
            .holds(message.slot, (message.validator_index, subnet_id), message)
    }

    /// Whether a contribution admitted for `signed`'s slot, root and
    /// subcommittee holds every one of its bits and is either known to the
    /// network (one gossip admitted, or a submission a peer took) or one of
    /// `admitted`, though no peer has it yet. Any other submission still owed
    /// a broadcast, being published or not, covers nothing here: it may never
    /// reach a peer. Read-only.
    pub fn covered_by_broadcast(
        &self,
        signed: &SignedContributionAndProof,
        admitted: &[SignedContributionAndProof],
    ) -> bool {
        let contribution = &signed.message.contribution;
        let unbroadcast = self
            .unbroadcast_contributions
            .at(contribution.slot)
            .filter(|held| {
                let data = &held.message.contribution;
                data.beacon_block_root == contribution.beacon_block_root
                    && data.subcommittee_index == contribution.subcommittee_index
                    && !admitted.contains(held)
            });
        self.seen_contributions.covered_except(signed, unbroadcast)
    }

    /// [`Self::holds_unbroadcast_message`] for a contribution.
    pub fn holds_unbroadcast_contribution(&self, signed: &SignedContributionAndProof) -> bool {
        self.unbroadcast_contributions.holds(
            signed.message.contribution.slot,
            aggregator_key(signed),
            signed,
        )
    }

    /// Remember that a peer's copy of `submitted`, with the gossipsub id
    /// `message_id`, is to be relayed in its place: the publish was refused as
    /// a duplicate of it, so if it still waits for its verdict it is the only
    /// one that can be relayed, or no peer had the submission yet when the copy
    /// passed its checks. Past the capacity the oldest is forgotten.
    pub fn expect_duplicate_relay(&mut self, message_id: &[u8], submitted: Submitted) {
        self.pending_duplicate_relays
            .put(message_id, submitted.slot(), submitted);
    }

    /// The submission the gossip copy with the id `message_id` is to be relayed
    /// for, when [`Self::expect_duplicate_relay`] named it, forgetting it: an
    /// answer once. The relay settles nothing until [`Self::confirm_relay`].
    pub fn take_duplicate_relay(&mut self, message_id: &[u8]) -> Option<Submitted> {
        self.pending_duplicate_relays.take(message_id)
    }

    /// Settle `submitted` as broadcast: gossipsub still held the peer's copy of
    /// it with the id `message_id` when its verdict accepted it, and took its
    /// relay. Not to be called for a copy gossipsub had dropped by then, which
    /// it relays to nobody.
    pub fn confirm_relay(&mut self, message_id: &[u8], submitted: &Submitted) {
        let slot = submitted.slot();
        self.record_broadcast(message_id, slot);
        match submitted {
            Submitted::Message { message, subnet_id } => {
                let key = (message.validator_index, *subnet_id);
                self.unbroadcast_messages
                    .end(slot, key, message, None, true);
            }
            Submitted::Contribution(signed) => {
                self.unbroadcast_contributions.end(
                    slot,
                    aggregator_key(signed),
                    signed,
                    None,
                    true,
                );
            }
        }
    }
}

/// A contribution's key among the unbroadcast ones: an aggregator is admitted
/// once per slot and subcommittee.
fn aggregator_key(signed: &SignedContributionAndProof) -> (ValidatorIndex, u64) {
    (
        signed.message.aggregator_index,
        signed.message.contribution.subcommittee_index,
    )
}

impl SyncCommitteePool {
    /// Record a validated message at each of its `seats` (`(subcommittee,
    /// position)` pairs). A validator with several seats fills each one, so
    /// its signature is aggregated once per bit, as `validator.md` ("Signature")
    /// requires. Keeps the first signature per position, and drops every slot
    /// more than [`RETAINED_SLOTS`] before the message's own. Returns `true`
    /// when any position was new.
    pub fn insert_message(
        &mut self,
        message: &SyncCommitteeMessage,
        seats: &[(u64, usize)],
    ) -> bool {
        self.prune_before(message.slot.saturating_sub(RETAINED_SLOTS));
        let by_key = self.messages.entry(message.slot).or_default();
        let mut inserted = false;
        for &(subcommittee, position) in seats {
            if subcommittee >= SYNC_COMMITTEE_SUBNET_COUNT as u64
                || position >= sync_subcommittee_size()
            {
                continue;
            }
            let signatures = by_key
                .entry((message.beacon_block_root, subcommittee))
                .or_insert_with(|| vec![None; sync_subcommittee_size()]);
            if signatures[position].is_none() {
                signatures[position] = Some(message.signature);
                inserted = true;
            }
        }
        inserted
    }

    /// Record a validated contribution. Replaces the held one for its key only
    /// when it has strictly more participants. Returns whether it was kept.
    pub fn insert_contribution(&mut self, contribution: SyncCommitteeContribution) -> bool {
        self.prune_before(contribution.slot.saturating_sub(RETAINED_SLOTS));
        if contribution.subcommittee_index >= SYNC_COMMITTEE_SUBNET_COUNT as u64 {
            return false;
        }
        let by_key = self.contributions.entry(contribution.slot).or_default();
        let key = (
            contribution.beacon_block_root,
            contribution.subcommittee_index,
        );
        match by_key.get(&key) {
            Some(held)
                if held.aggregation_bits.count_ones()
                    >= contribution.aggregation_bits.count_ones() =>
            {
                false
            }
            _ => {
                by_key.insert(key, contribution);
                true
            }
        }
    }

    /// The best contribution for `(slot, beacon_block_root, subcommittee_index)`:
    /// the held one extended by every pooled message at a position it does not
    /// set, or the messages alone when no contribution is held. `None` when
    /// neither exists. When the signatures cannot be combined, the held
    /// contribution alone.
    ///
    /// Aggregates while the caller holds the pool's lock; a caller that does
    /// not need that should take [`Self::snapshot_contribution`] under the
    /// lock and aggregate after releasing it.
    pub fn contribution(
        &self,
        slot: Slot,
        beacon_block_root: Root,
        subcommittee_index: u64,
    ) -> Option<SyncCommitteeContribution> {
        self.snapshot_contribution(slot, beacon_block_root, subcommittee_index)
            .aggregate()
    }

    /// What [`Self::contribution`] combines for `(slot, beacon_block_root,
    /// subcommittee_index)`, copied out so the BLS aggregation runs after the
    /// pool's lock is released ([`ContributionSnapshot::aggregate`]): the
    /// held contribution, and the signature of every position a message
    /// filled.
    pub fn snapshot_contribution(
        &self,
        slot: Slot,
        beacon_block_root: Root,
        subcommittee_index: u64,
    ) -> ContributionSnapshot {
        let key = (beacon_block_root, subcommittee_index);
        let held = self
            .contributions
            .get(&slot)
            .and_then(|by_key| by_key.get(&key))
            .cloned();
        let messages = self
            .messages
            .get(&slot)
            .and_then(|by_key| by_key.get(&key))
            .map(|signatures| {
                signatures
                    .iter()
                    .enumerate()
                    .filter_map(|(position, signature)| {
                        signature.map(|signature| (position, signature))
                    })
                    .collect()
            })
            .unwrap_or_default();
        ContributionSnapshot {
            slot,
            beacon_block_root,
            subcommittee_index,
            held,
            messages,
        }
    }

    /// The aggregate for a block at `slot + 1` whose parent is
    /// `beacon_block_root`: per subcommittee, [`Self::contribution`]'s bits at
    /// `subcommittee * SYNC_SUBCOMMITTEE_SIZE + i`, the signatures combined.
    /// `None` when no bit is set, when the signatures cannot be combined, or
    /// when they add up to the point at infinity: altair's
    /// `process_sync_committee_contributions` then packs the empty aggregate
    /// (consensus-specs #5906), which is what the caller makes of `None`.
    ///
    /// Aggregates while the caller holds the pool's lock; block production
    /// takes [`Self::snapshot_sync_aggregate`] under the lock and aggregates
    /// after releasing it.
    pub fn sync_aggregate(&self, slot: Slot, beacon_block_root: Root) -> Option<SyncAggregate> {
        self.snapshot_sync_aggregate(slot, beacon_block_root)
            .aggregate()
    }

    /// What [`Self::sync_aggregate`] combines, copied out so the BLS
    /// aggregations run after the pool's lock is released
    /// ([`SyncAggregateSnapshot::aggregate`]).
    pub fn snapshot_sync_aggregate(
        &self,
        slot: Slot,
        beacon_block_root: Root,
    ) -> SyncAggregateSnapshot {
        SyncAggregateSnapshot {
            subcommittees: std::array::from_fn(|subcommittee| {
                self.snapshot_contribution(slot, beacon_block_root, subcommittee as u64)
            }),
        }
    }

    /// Drop every slot before `slot`, from the pooled objects, the seen caches,
    /// the unbroadcast submissions and the message ids kept for them alike.
    ///
    /// Every insert calls this, so when nothing is older than `slot` (every
    /// insert of a slot but its first) it returns after reading each map's
    /// first key, without splitting either map. Judged from the oldest slot
    /// held, never from the slot last pruned at, so a message for an older
    /// slot inserted since is still dropped. The seen caches and the message ids
    /// return as early, from the oldest slot they may hold.
    pub fn prune_before(&mut self, slot: Slot) {
        self.seen_messages.prune_before(slot);
        self.seen_contributions.prune_before(slot);
        self.unbroadcast_messages.prune_before(slot);
        self.unbroadcast_contributions.prune_before(slot);
        self.pending_duplicate_relays.prune_before(slot);
        self.unsent_ids.prune_before(slot);
        self.broadcast_ids.prune_before(slot);
        if !holds_slot_before(&self.messages, slot) && !holds_slot_before(&self.contributions, slot)
        {
            return;
        }
        self.messages = self.messages.split_off(&slot);
        self.contributions = self.contributions.split_off(&slot);
    }
}

/// One contribution's worth of the pool, copied out by
/// [`SyncCommitteePool::snapshot_contribution`] so the BLS aggregation that
/// turns it into a contribution runs without the pool's lock.
#[derive(Debug, Clone)]
pub struct ContributionSnapshot {
    slot: Slot,
    beacon_block_root: Root,
    subcommittee_index: u64,
    /// The held contribution with the most participants.
    held: Option<SyncCommitteeContribution>,
    /// Every position a pooled message filled, with its signature, in
    /// position order.
    messages: Vec<(usize, BlsSignature)>,
}

impl ContributionSnapshot {
    /// The contribution, exactly as [`SyncCommitteePool::contribution`]
    /// answers: the held one extended by every message at a position it does
    /// not set, or the messages alone. Aggregates BLS signatures, so call it
    /// off the lock and off an async worker.
    ///
    /// Signatures adding up to the point at infinity, as valid ones of
    /// members with keys `P` and `-P` do, make no contribution: a validator
    /// must not broadcast one (`bls_aggregate_signatures`, consensus-specs
    /// #5906). The held contribution, which is valid, is the answer then.
    pub fn aggregate(self) -> Option<SyncCommitteeContribution> {
        let held = self.held;
        let mut contribution = held.clone().unwrap_or_else(|| SyncCommitteeContribution {
            slot: self.slot,
            beacon_block_root: self.beacon_block_root,
            subcommittee_index: self.subcommittee_index,
            aggregation_bits: Default::default(),
            signature: BlsSignature::default(),
        });
        let mut signatures: Vec<BlsSignature> = held
            .as_ref()
            .map(|held| held.signature)
            .into_iter()
            .collect();
        let held_signatures = signatures.len();
        for (position, signature) in self.messages {
            if contribution.aggregation_bits.get(position).unwrap_or(true) {
                continue;
            }
            contribution
                .aggregation_bits
                .set(position, true)
                .expect("the position is below the subcommittee size");
            signatures.push(signature);
        }
        if signatures.is_empty() {
            return None;
        }
        if signatures.len() > held_signatures {
            match bls::bls_aggregate_signatures(&signatures) {
                Ok(Some(signature)) => contribution.signature = signature,
                // A pooled signature that fails to combine is not expected,
                // since everything pooled was verified; signatures that
                // cancel are. Either way, fall back to what was held.
                Ok(None) | Err(_) => return held,
            }
        }
        Some(contribution)
    }
}

/// A block's sync aggregate's worth of the pool, copied out by
/// [`SyncCommitteePool::snapshot_sync_aggregate`]: up to five BLS aggregations
/// that gossip inserts would otherwise wait on.
#[derive(Debug, Clone)]
pub struct SyncAggregateSnapshot {
    /// By subcommittee index.
    subcommittees: [ContributionSnapshot; SYNC_COMMITTEE_SUBNET_COUNT],
}

impl SyncAggregateSnapshot {
    /// The aggregate, exactly as [`SyncCommitteePool::sync_aggregate`]
    /// answers. Aggregates BLS signatures, so call it off the lock and off an
    /// async worker.
    pub fn aggregate(self) -> Option<SyncAggregate> {
        let mut bits = <SyncAggregate as Default>::default().sync_committee_bits;
        let mut signatures = Vec::new();
        for (subcommittee, snapshot) in self.subcommittees.into_iter().enumerate() {
            let Some(contribution) = snapshot.aggregate() else {
                continue;
            };
            let mut any = false;
            for position in 0..sync_subcommittee_size() {
                if contribution.aggregation_bits.get(position).unwrap_or(false) {
                    bits.set(subcommittee * sync_subcommittee_size() + position, true)
                        .expect("the position is below the committee size");
                    any = true;
                }
            }
            if any {
                signatures.push(contribution.signature);
            }
        }
        if signatures.is_empty() {
            return None;
        }
        let sync_committee_signature = bls::bls_aggregate_signatures(&signatures).ok().flatten()?;
        Some(SyncAggregate {
            sync_committee_bits: bits,
            sync_committee_signature,
        })
    }
}

/// Whether `by_slot` holds anything for a slot before `slot`: its first key,
/// the oldest.
fn holds_slot_before<V>(by_slot: &BTreeMap<Slot, V>, slot: Slot) -> bool {
    by_slot.keys().next().is_some_and(|&oldest| oldest < slot)
}

impl SyncCommitteePool {
    /// Whether nothing is held, for tests.
    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.messages.is_empty() && self.contributions.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::primitives::{BlsPubkey, ValidatorIndex};

    use super::*;
    use crate::beacon::bls::eth_fast_aggregate_verify;
    use crate::beacon::config::Config;
    use crate::beacon::gossip::IgnoreReason;
    use crate::beacon::helpers::sync_committee::tests::state_with_committees;
    use crate::beacon::helpers::sync_committee::{
        sync_committee_for_slot, sync_committee_message_signing_root, sync_committee_seats,
    };
    use crate::beacon::helpers::test_state::sign_for;

    const SLOT: Slot = 5;

    fn root() -> Root {
        Root::repeat_byte(9)
    }

    /// Validator `index`'s message for `SLOT` over `beacon_block_root`, with the
    /// seats it holds in the state's committee.
    fn message_for(
        state: &ethlambda_types::beacon::containers::BeaconState,
        index: ValidatorIndex,
        beacon_block_root: Root,
    ) -> (SyncCommitteeMessage, Vec<(u64, usize)>) {
        let signing_root = sync_committee_message_signing_root(
            &Config::mainnet(),
            state.genesis_validators_root(),
            SLOT,
            beacon_block_root,
        );
        let message = SyncCommitteeMessage {
            slot: SLOT,
            beacon_block_root,
            validator_index: index,
            signature: sign_for(index as usize, signing_root),
        };
        let pubkey = state.validator(index).unwrap().pubkey;
        let seats = sync_committee_seats(sync_committee_for_slot(state, SLOT).unwrap(), &pubkey);
        (message, seats)
    }

    fn pubkeys_of(
        state: &ethlambda_types::beacon::containers::BeaconState,
        subcommittee: u64,
        bits: &ethlambda_types::beacon::containers::altair::SyncSubcommitteeBits,
    ) -> Vec<BlsPubkey> {
        let committee = sync_committee_for_slot(state, SLOT).unwrap();
        (0..sync_subcommittee_size())
            .filter(|&i| bits.get(i).unwrap())
            .map(|i| committee.pubkeys[subcommittee as usize * sync_subcommittee_size() + i])
            .collect()
    }

    #[test]
    fn a_position_keeps_its_first_signature() {
        let state = state_with_committees(sync_committee_size_for_tests());
        let mut pool = SyncCommitteePool::default();
        let (message, seats) = message_for(&state, 3, root());
        assert!(pool.insert_message(&message, &seats));
        assert!(!pool.insert_message(&message, &seats));
        let mut later = message.clone();
        later.signature = sign_for(4, Root::ZERO);
        assert!(!pool.insert_message(&later, &seats));
        let contribution = pool.contribution(SLOT, root(), seats[0].0).unwrap();
        assert_eq!(contribution.signature, message.signature);
    }

    #[test]
    fn a_validator_with_several_seats_fills_each_and_signs_once_per_bit() {
        let state = state_with_committees(2);
        let mut pool = SyncCommitteePool::default();
        let (message, seats) = message_for(&state, 0, root());
        assert!(seats.len() > 1);
        assert!(pool.insert_message(&message, &seats));
        let mut total_bits = 0;
        for subcommittee in 0..SYNC_COMMITTEE_SUBNET_COUNT as u64 {
            let contribution = pool.contribution(SLOT, root(), subcommittee).unwrap();
            let pubkeys = pubkeys_of(&state, subcommittee, &contribution.aggregation_bits);
            total_bits += pubkeys.len();
            let signing_root = sync_committee_message_signing_root(
                &Config::mainnet(),
                state.genesis_validators_root(),
                SLOT,
                root(),
            );
            assert!(eth_fast_aggregate_verify(
                &pubkeys,
                signing_root,
                &contribution.signature
            ));
        }
        assert_eq!(total_bits, seats.len());
    }

    #[test]
    fn the_contribution_with_more_participants_is_kept() {
        let state = state_with_committees(sync_committee_size_for_tests());
        let (first, seats_first) = message_for(&state, 0, root());
        let (second, seats_second) = message_for(&state, 1, root());
        let subcommittee = seats_first[0].0;
        let one = pool_contribution(&[(&first, &seats_first)], subcommittee);
        let two = pool_contribution(
            &[(&first, &seats_first), (&second, &seats_second)],
            subcommittee,
        );
        let mut pool = SyncCommitteePool::default();
        assert!(pool.insert_contribution(one.clone()));
        assert!(!pool.insert_contribution(one.clone()));
        assert!(pool.insert_contribution(two.clone()));
        assert!(!pool.insert_contribution(one));
        assert_eq!(pool.contribution(SLOT, root(), subcommittee), Some(two));
    }

    /// The contribution a pool holding only `messages` would offer.
    fn pool_contribution(
        messages: &[(&SyncCommitteeMessage, &Vec<(u64, usize)>)],
        subcommittee: u64,
    ) -> SyncCommitteeContribution {
        let mut pool = SyncCommitteePool::default();
        for (message, seats) in messages {
            pool.insert_message(message, seats);
        }
        pool.contribution(SLOT, messages[0].0.beacon_block_root, subcommittee)
            .unwrap()
    }

    #[test]
    fn a_contribution_is_extended_by_messages_at_uncovered_positions() {
        // Committee of 512 seats drawn from 512 validators: validator v holds
        // position v, so subcommittee 0 holds validators 0..128.
        let state = state_with_committees(sync_committee_size_for_tests());
        let (a, seats_a) = message_for(&state, 0, root());
        let (b, seats_b) = message_for(&state, 1, root());
        let (c, seats_c) = message_for(&state, 2, root());
        assert_eq!(seats_a[0].0, seats_b[0].0);
        let subcommittee = seats_a[0].0;

        // The held contribution covers `a` and `b`; `c` arrives as a message.
        let held = {
            let mut helper = SyncCommitteePool::default();
            helper.insert_message(&a, &seats_a);
            helper.insert_message(&b, &seats_b);
            helper.contribution(SLOT, root(), subcommittee).unwrap()
        };
        let mut pool = SyncCommitteePool::default();
        assert!(pool.insert_contribution(held));
        // `a` is already covered by the contribution: a duplicate position.
        pool.insert_message(&a, &seats_a);
        pool.insert_message(&c, &seats_c);

        let best = pool.contribution(SLOT, root(), subcommittee).unwrap();
        assert_eq!(best.aggregation_bits.count_ones(), 3);
        let pubkeys = pubkeys_of(&state, subcommittee, &best.aggregation_bits);
        let signing_root = sync_committee_message_signing_root(
            &Config::mainnet(),
            state.genesis_validators_root(),
            SLOT,
            root(),
        );
        assert!(eth_fast_aggregate_verify(
            &pubkeys,
            signing_root,
            &best.signature
        ));
    }

    /// The committee size of the preset the tests build, as a validator count.
    fn sync_committee_size_for_tests() -> usize {
        ethlambda_types::beacon::preset::sync_committee_size()
    }

    #[test]
    fn the_aggregate_offsets_bits_per_subcommittee_and_verifies() {
        let state = state_with_committees(sync_committee_size_for_tests());
        let mut pool = SyncCommitteePool::default();
        // One member of each subcommittee: validator `s * SIZE` sits at the
        // subcommittee's first position.
        for subcommittee in 0..SYNC_COMMITTEE_SUBNET_COUNT {
            let (message, seats) = message_for(
                &state,
                (subcommittee * sync_subcommittee_size()) as u64,
                root(),
            );
            assert!(pool.insert_message(&message, &seats));
        }
        let aggregate = pool.sync_aggregate(SLOT, root()).unwrap();
        assert_eq!(
            aggregate.sync_committee_bits.count_ones(),
            SYNC_COMMITTEE_SUBNET_COUNT
        );
        let committee = sync_committee_for_slot(&state, SLOT).unwrap();
        let mut pubkeys = Vec::new();
        for subcommittee in 0..SYNC_COMMITTEE_SUBNET_COUNT {
            let position = subcommittee * sync_subcommittee_size();
            assert!(aggregate.sync_committee_bits.get(position).unwrap());
            pubkeys.push(committee.pubkeys[position]);
        }
        let signing_root = sync_committee_message_signing_root(
            &Config::mainnet(),
            state.genesis_validators_root(),
            SLOT,
            root(),
        );
        assert!(eth_fast_aggregate_verify(
            &pubkeys,
            signing_root,
            &aggregate.sync_committee_signature
        ));
    }

    /// The snapshot is fixed when it is taken, so what gossip inserts while
    /// the block's aggregate is computed changes neither its bits nor its
    /// signature.
    #[test]
    fn a_sync_aggregate_snapshot_does_not_see_later_inserts() {
        let state = state_with_committees(sync_committee_size_for_tests());
        let mut pool = SyncCommitteePool::default();
        let (first, first_seats) = message_for(&state, 0, root());
        pool.insert_message(&first, &first_seats);
        let snapshot = pool.snapshot_sync_aggregate(SLOT, root());
        let expected = pool.sync_aggregate(SLOT, root()).expect("one message");

        let other = sync_subcommittee_size() as u64;
        let (second, second_seats) = message_for(&state, other, root());
        pool.insert_message(&second, &second_seats);
        assert_eq!(snapshot.aggregate(), Some(expected.clone()));
        assert_ne!(pool.sync_aggregate(SLOT, root()), Some(expected));
    }

    /// How long a proposal keeps the pool's lock, aggregating under it and
    /// only copying: a full committee's messages, alone and over a held
    /// contribution missing one member per subcommittee.
    #[test]
    #[ignore = "a measurement; run in a release build with --ignored --nocapture"]
    fn sync_aggregate_lock_hold() {
        let size = sync_committee_size_for_tests();
        let state = state_with_committees(size);
        let messages: Vec<_> = (0..size as u64)
            .map(|index| message_for(&state, index, root()))
            .collect();
        let mut pool = SyncCommitteePool::default();
        for (message, seats) in &messages {
            pool.insert_message(message, seats);
        }
        let median = |run: &dyn Fn()| {
            let mut times: Vec<_> = (0..201)
                .map(|_| {
                    let start = std::time::Instant::now();
                    run();
                    start.elapsed()
                })
                .collect();
            times.sort();
            times[times.len() / 2]
        };
        let report = |name: &str, pool: &SyncCommitteePool| {
            let aggregating = median(&|| {
                std::hint::black_box(pool.sync_aggregate(SLOT, root()));
            });
            let copying = median(&|| {
                std::hint::black_box(pool.snapshot_sync_aggregate(SLOT, root()));
            });
            println!("{name}: lock held {aggregating:?} aggregating, {copying:?} copying");
        };
        report("messages alone", &pool);
        for (subcommittee, members) in messages.chunks(sync_subcommittee_size()).enumerate() {
            let members: Vec<_> = members[1..]
                .iter()
                .map(|(message, seats)| (message, seats))
                .collect();
            pool.insert_contribution(pool_contribution(&members, subcommittee as u64));
        }
        report("contributions, one member short", &pool);
    }

    #[test]
    fn different_roots_stay_separate_and_an_empty_pool_has_no_aggregate() {
        let state = state_with_committees(sync_committee_size_for_tests());
        let mut pool = SyncCommitteePool::default();
        assert!(pool.sync_aggregate(SLOT, root()).is_none());
        let (message, seats) = message_for(&state, 0, root());
        pool.insert_message(&message, &seats);
        assert!(pool.sync_aggregate(SLOT, Root::repeat_byte(1)).is_none());
        assert!(pool.sync_aggregate(SLOT + 1, root()).is_none());
        assert!(pool.contribution(SLOT, root(), 1).is_none());
        assert!(pool.sync_aggregate(SLOT, root()).is_some());
    }

    #[test]
    fn pruning_drops_older_slots_and_inserts_prune_themselves() {
        let state = state_with_committees(sync_committee_size_for_tests());
        let mut pool = SyncCommitteePool::default();
        let (message, seats) = message_for(&state, 0, root());
        pool.insert_message(&message, &seats);
        pool.prune_before(SLOT);
        assert!(pool.sync_aggregate(SLOT, root()).is_some());
        pool.prune_before(SLOT + 1);
        assert!(pool.sync_aggregate(SLOT, root()).is_none());

        pool.insert_message(&message, &seats);
        let mut newer = message.clone();
        newer.slot = SLOT + RETAINED_SLOTS + 1;
        pool.insert_message(&newer, &seats);
        assert!(pool.sync_aggregate(SLOT, root()).is_none());
        assert!(pool.sync_aggregate(newer.slot, root()).is_some());
    }

    /// A contribution copied out under the lock aggregates, after the pool
    /// has moved on, to what the pool itself answered when it was copied:
    /// messages alone, a held contribution extended by them, and nothing at
    /// all for a key with neither.
    #[test]
    fn a_contribution_snapshot_aggregates_like_the_pool() {
        let state = state_with_committees(sync_committee_size_for_tests());
        let mut pool = SyncCommitteePool::default();
        let (first, seats) = message_for(&state, 0, root());
        let (second, second_seats) = message_for(&state, 1, root());
        let subcommittee = seats[0].0;
        pool.insert_message(&first, &seats);
        let alone = pool.snapshot_contribution(SLOT, root(), subcommittee);
        let expected = pool.contribution(SLOT, root(), subcommittee).unwrap();
        pool.insert_message(&second, &second_seats);
        assert_eq!(
            alone.aggregate(),
            Some(expected),
            "the later message is not in it"
        );

        let held = pool_contribution(&[(&first, &seats)], subcommittee);
        let mut with_held = SyncCommitteePool::default();
        with_held.insert_contribution(held);
        with_held.insert_message(&second, &second_seats);
        assert_eq!(
            with_held
                .snapshot_contribution(SLOT, root(), subcommittee)
                .aggregate(),
            with_held.contribution(SLOT, root(), subcommittee)
        );
        assert!(
            pool.snapshot_contribution(SLOT, Root::repeat_byte(3), subcommittee)
                .aggregate()
                .is_none()
        );
    }

    /// The prune returns early only when nothing older than its slot is
    /// held, judged from the oldest slot held rather than the slot it last
    /// ran at: a message for an older slot inserted after a prune is still
    /// dropped by the next prune at the same slot, and so is a contribution.
    #[test]
    fn an_older_message_inserted_after_a_prune_is_dropped_by_the_next_one() {
        let state = state_with_committees(sync_committee_size_for_tests());
        let mut pool = SyncCommitteePool::default();
        let (message, seats) = message_for(&state, 0, root());
        let mut newer = message.clone();
        newer.slot = SLOT + 20;
        assert!(pool.insert_message(&newer, &seats));
        pool.prune_before(newer.slot);
        assert!(pool.sync_aggregate(newer.slot, root()).is_some());

        // Its own insert prunes before `SLOT - RETAINED_SLOTS` only.
        assert!(pool.insert_message(&message, &seats));
        let contribution = pool.contribution(SLOT, root(), seats[0].0).unwrap();
        assert!(pool.insert_contribution(contribution));
        assert!(pool.sync_aggregate(SLOT, root()).is_some());

        pool.prune_before(newer.slot);
        assert!(pool.sync_aggregate(SLOT, root()).is_none());
        assert!(pool.contribution(SLOT, root(), seats[0].0).is_none());
        assert!(pool.sync_aggregate(newer.slot, root()).is_some());

        pool.prune_before(newer.slot + 1);
        assert!(pool.is_empty());
    }

    /// `signature` negated: the same compressed point with its sign flag
    /// flipped. A member with key `-P` signing what `P` signs produces it.
    fn negated(signature: BlsSignature) -> BlsSignature {
        let mut bytes = signature.0;
        bytes[0] ^= 0x20;
        BlsSignature(bytes)
    }

    /// Two valid signatures over one root that add up to the point at
    /// infinity, as members with keys `P` and `-P` sign it
    /// (consensus-specs #5906).
    fn cancelling_signatures() -> (BlsSignature, BlsSignature) {
        let signature = sign_for(1, root());
        let negated = negated(signature);
        assert_eq!(
            bls::aggregate(&[signature, negated]).unwrap().0,
            bls::G2_POINT_AT_INFINITY,
            "the two signatures cancel"
        );
        (signature, negated)
    }

    /// A message for `SLOT` over `root()` carrying `signature`.
    fn message_with(validator_index: u64, signature: BlsSignature) -> SyncCommitteeMessage {
        SyncCommitteeMessage {
            slot: SLOT,
            beacon_block_root: root(),
            validator_index,
            signature,
        }
    }

    #[test]
    fn messages_whose_signatures_cancel_make_no_contribution() {
        let (signature, negated) = cancelling_signatures();
        let mut pool = SyncCommitteePool::default();
        pool.insert_message(&message_with(1, signature), &[(0, 0)]);
        pool.insert_message(&message_with(2, negated), &[(0, 1)]);

        assert_eq!(pool.contribution(SLOT, root(), 0), None);
        assert_eq!(pool.sync_aggregate(SLOT, root()), None);
    }

    #[test]
    fn messages_cancelling_the_held_contribution_leave_it_as_it_is() {
        let (signature, negated) = cancelling_signatures();
        let mut aggregation_bits =
            ethlambda_types::beacon::containers::altair::SyncSubcommitteeBits::default();
        aggregation_bits.set(0, true).unwrap();
        let held = SyncCommitteeContribution {
            slot: SLOT,
            beacon_block_root: root(),
            subcommittee_index: 0,
            aggregation_bits,
            signature,
        };
        let mut pool = SyncCommitteePool::default();
        assert!(pool.insert_contribution(held.clone()));
        pool.insert_message(&message_with(2, negated), &[(0, 1)]);

        assert_eq!(pool.contribution(SLOT, root(), 0), Some(held));
    }

    #[test]
    fn contributions_whose_signatures_cancel_make_no_sync_aggregate() {
        let (signature, negated) = cancelling_signatures();
        let mut pool = SyncCommitteePool::default();
        pool.insert_message(&message_with(1, signature), &[(0, 0)]);
        pool.insert_message(&message_with(2, negated), &[(1, 0)]);
        // Each subcommittee's contribution is a valid one on its own.
        assert!(pool.contribution(SLOT, root(), 0).is_some());
        assert!(pool.contribution(SLOT, root(), 1).is_some());

        assert_eq!(pool.sync_aggregate(SLOT, root()), None);
    }

    // --- seen caches --------------------------------------------------------

    /// A contribution from `aggregator` over `root()` on subcommittee 1 with
    /// `positions` set: only what the seen caches read.
    fn signed_contribution(
        slot: Slot,
        aggregator: ValidatorIndex,
        positions: &[usize],
    ) -> SignedContributionAndProof {
        use ethlambda_types::beacon::containers::altair::ContributionAndProof;
        let mut contribution = SyncCommitteeContribution {
            slot,
            beacon_block_root: root(),
            subcommittee_index: 1,
            aggregation_bits: Default::default(),
            signature: BlsSignature::default(),
        };
        for &position in positions {
            contribution.aggregation_bits.set(position, true).unwrap();
        }
        SignedContributionAndProof {
            message: ContributionAndProof {
                aggregator_index: aggregator,
                contribution,
                selection_proof: BlsSignature::default(),
            },
            signature: BlsSignature::default(),
        }
    }

    #[test]
    fn a_message_is_claimed_once_per_slot_validator_and_subnet() {
        let mut pool = SyncCommitteePool::default();
        assert!(!pool.message_seen(SLOT, 7, 1));
        assert!(pool.claim_message(SLOT, 7, 1));
        assert!(pool.message_seen(SLOT, 7, 1));
        // The key holds no root: a second claim is refused whatever was signed.
        assert!(!pool.claim_message(SLOT, 7, 1));
        // Another subnet, validator or slot is another key.
        assert!(pool.claim_message(SLOT, 7, 2));
        assert!(pool.claim_message(SLOT, 8, 1));
        assert!(pool.claim_message(SLOT + 1, 7, 1));
    }

    #[test]
    fn a_contribution_claim_follows_the_seen_verdicts() {
        let mut pool = SyncCommitteePool::default();
        let first = signed_contribution(SLOT, 1, &[0, 1]);
        assert_eq!(pool.contribution_seen(&first), Ok(()));
        assert_eq!(pool.claim_contribution(&first), Ok(()));
        let covered = signed_contribution(SLOT, 2, &[1]);
        let covered_bits = Err(Outcome::Ignore(IgnoreReason::CoveredBits));
        assert_eq!(pool.contribution_seen(&covered), covered_bits);
        assert_eq!(pool.claim_contribution(&covered), covered_bits);
        let larger = signed_contribution(SLOT, 1, &[0, 1, 2]);
        let already_seen = Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
        assert_eq!(pool.contribution_seen(&larger), already_seen);
        assert_eq!(pool.claim_contribution(&larger), already_seen);
        // A mask neither covered by nor covering the first, from another
        // aggregator.
        let incomparable = signed_contribution(SLOT, 3, &[2]);
        assert_eq!(pool.claim_contribution(&incomparable), Ok(()));
    }

    /// The most distinct masks the retained slots can hold: every member of
    /// every subcommittee aggregating over a root of its own, in each of them.
    /// None is dropped for room, so each still covers its bits for an
    /// aggregator not seen before, and still comes ahead of the aggregator
    /// rule for its own.
    #[test]
    fn no_mask_is_dropped_while_its_slot_is_retained() {
        let mut pool = SyncCommitteePool::default();
        let members = sync_subcommittee_size() as u64;
        let mut admitted = Vec::new();
        for slot in SLOT..=SLOT + RETAINED_SLOTS {
            for subcommittee in 0..SYNC_COMMITTEE_SUBNET_COUNT as u64 {
                for member in 0..members {
                    let aggregator = subcommittee * members + member;
                    let mut signed = signed_contribution(slot, aggregator, &[0, 1]);
                    let contribution = &mut signed.message.contribution;
                    contribution.subcommittee_index = subcommittee;
                    let mut own_root = [0; 32];
                    own_root[..8].copy_from_slice(&aggregator.to_le_bytes());
                    contribution.beacon_block_root = Root::from(own_root);
                    assert_eq!(pool.claim_contribution(&signed), Ok(()));
                    admitted.push(signed);
                }
            }
        }
        pool.prune_before(SLOT);

        for mut signed in admitted {
            let covered = Err(Outcome::Ignore(IgnoreReason::CoveredBits));
            assert_eq!(pool.contribution_seen(&signed), covered);
            signed.message.aggregator_index = u64::MAX;
            assert_eq!(pool.contribution_seen(&signed), covered);
        }
    }

    fn unsigned_message(slot: Slot, validator_index: ValidatorIndex) -> SyncCommitteeMessage {
        SyncCommitteeMessage {
            slot,
            beacon_block_root: root(),
            validator_index,
            signature: BlsSignature::default(),
        }
    }

    const ALREADY_SEEN: Result<(), Outcome> = Err(Outcome::Ignore(IgnoreReason::AlreadySeen));
    const COVERED_BITS: Result<(), Outcome> = Err(Outcome::Ignore(IgnoreReason::CoveredBits));

    fn message_over(
        slot: Slot,
        validator_index: ValidatorIndex,
        beacon_block_root: Root,
    ) -> SyncCommitteeMessage {
        SyncCommitteeMessage {
            beacon_block_root,
            ..unsigned_message(slot, validator_index)
        }
    }

    /// The positions pooled messages fill for `SLOT`, `root` and `subnet`.
    fn filled(pool: &SyncCommitteePool, root: Root, subnet: u64) -> Vec<usize> {
        let held = pool.snapshot_contribution(SLOT, root, subnet).messages;
        held.into_iter().map(|(position, _)| position).collect()
    }

    /// The positions of the contribution held for `SLOT`, `root` and `subnet`.
    fn held_positions(pool: &SyncCommitteePool, root: Root, subnet: u64) -> Vec<usize> {
        let Some(held) = pool.snapshot_contribution(SLOT, root, subnet).held else {
            return Vec::new();
        };
        (0..sync_subcommittee_size())
            .filter(|&position| held.aggregation_bits.get(position).unwrap())
            .collect()
    }

    const BAD_SIGNATURE: Outcome =
        Outcome::Reject(crate::beacon::gossip::RejectReason::BadSignature);

    /// A submitted message is pooled as it is admitted, at its seats on that
    /// subnet alone, whatever becomes of its publish. Held while it is being
    /// published, it may be published again once that failed, and is not
    /// pooled a second time; once a peer has it, it is seen. Each subnet is
    /// settled apart.
    #[test]
    fn a_submitted_message_is_pooled_at_once_and_published_again_until_a_peer_has_it() {
        let mut pool = SyncCommitteePool::default();
        let message = unsigned_message(SLOT, 7);
        let seats = [(1, 0), (1, 4), (2, 3)];
        let submit = |pool: &mut SyncCommitteePool, subnet, verdict| {
            pool.admit_submitted_message(&message, subnet, &seats, verdict)
        };

        let refused = submit(&mut pool, 1, Err(BAD_SIGNATURE));
        assert_eq!(refused, Err(BAD_SIGNATURE));
        assert!(pool.is_empty() && !pool.message_seen(SLOT, 7, 1));

        let first = submit(&mut pool, 1, Ok(())).unwrap();
        assert_eq!(
            filled(&pool, root(), 1),
            [0, 4],
            "pooled before it is published"
        );
        assert!(filled(&pool, root(), 2).is_empty());
        assert!(pool.message_seen(SLOT, 7, 1) && !pool.message_seen(SLOT, 7, 2));
        assert_eq!(submit(&mut pool, 1, Ok(())).map(|_| ()), ALREADY_SEEN);

        // No peer is on the topic: the message is owed a publish.
        let unsent = pool.settle_message_publish(&message, 1, Handoff::Unsent);
        assert!(!unsent);
        assert!(pool.holds_unbroadcast_message(&message, 1));
        let not_current = Outcome::Ignore(IgnoreReason::NotCurrentSlot);
        assert_eq!(submit(&mut pool, 1, Err(not_current)), Err(not_current));
        let second = submit(&mut pool, 1, Ok(())).unwrap();
        assert_ne!(first, second);
        assert_eq!(filled(&pool, root(), 1), [0, 4], "pooled once");

        let sent = Handoff::Sent { message_id: b"id" };
        assert!(pool.settle_message_publish(&message, 1, sent));
        assert!(!pool.holds_unbroadcast_message(&message, 1));
        assert_eq!(submit(&mut pool, 1, Ok(())).map(|_| ()), ALREADY_SEEN);

        assert!(submit(&mut pool, 2, Ok(())).is_ok());
        assert_eq!(filled(&pool, root(), 2), [3]);
        assert_eq!(filled(&pool, root(), 1), [0, 4]);
    }

    fn as_message(message: &SyncCommitteeMessage, subnet_id: u64) -> Submitted {
        Submitted::Message {
            message: message.clone(),
            subnet_id,
        }
    }

    fn as_contribution(signed: &SignedContributionAndProof) -> Submitted {
        Submitted::Contribution(Box::new(signed.clone()))
    }

    fn admit(pool: &mut SyncCommitteePool, submitted: &Submitted) -> Result<(), Outcome> {
        let attempt = match submitted {
            Submitted::Message { message, subnet_id } => {
                pool.admit_submitted_message(message, *subnet_id, &[(*subnet_id, 0)], Ok(()))
            }
            Submitted::Contribution(signed) => pool.admit_submitted_contribution(signed, Ok(())),
        };
        attempt.map(|_| ())
    }

    fn settle(pool: &mut SyncCommitteePool, submitted: &Submitted, handoff: Handoff<'_>) -> bool {
        match submitted {
            Submitted::Message { message, subnet_id } => {
                pool.settle_message_publish(message, *subnet_id, handoff)
            }
            Submitted::Contribution(signed) => pool.settle_contribution_publish(signed, handoff),
        }
    }

    /// Settle gossip's copy of `submitted` with the id `id`, `own` being the
    /// one it is published by.
    fn settle_copy(
        pool: &mut SyncCommitteePool,
        submitted: &Submitted,
        id: &[u8],
        own: Option<&[u8]>,
        outcome: Outcome,
    ) -> GossipSettlement {
        match submitted {
            Submitted::Message { message, subnet_id } => {
                pool.settle_gossip_message(message, *subnet_id, id, own, outcome)
            }
            Submitted::Contribution(signed) => {
                pool.settle_gossip_contribution(signed, id, own, outcome)
            }
        }
    }

    /// Whether an accepted copy of `submitted` is relayed for it.
    fn relay(pool: &mut SyncCommitteePool, submitted: &Submitted, id: &[u8], own: &[u8]) -> bool {
        settle_copy(pool, submitted, id, Some(own), Outcome::Accept) == GossipSettlement::Relayed
    }

    /// Gossip's valid object takes its key under the id it is published by and
    /// no other: one on another digest's topic is refused, as is one no id is
    /// known for, and leaves the key to whichever comes first by the right one,
    /// gossip's or the Beacon API's. One its checks did not accept keeps its
    /// outcome under either, and takes nothing.
    #[test]
    fn a_gossip_object_takes_its_key_only_under_the_id_it_is_published_by() {
        let (scheduled, other) = (&b"scheduled"[..], &b"other digest"[..]);
        let wrong_topic = GossipSettlement::Refused(Outcome::Reject(RejectReason::Malformed));
        let unavailable = Outcome::Ignore(IgnoreReason::StateUnavailable);
        for (object, seen) in [
            (as_message(&unsigned_message(SLOT, 7), 1), ALREADY_SEEN),
            (
                as_contribution(&signed_contribution(SLOT, 1, &[0, 1])),
                COVERED_BITS,
            ),
        ] {
            for from_gossip in [true, false] {
                let mut pool = SyncCommitteePool::default();
                let mut settled =
                    |id, own, outcome| settle_copy(&mut pool, &object, id, own, outcome);
                let accept = Outcome::Accept;
                assert_eq!(settled(other, Some(scheduled), accept), wrong_topic);
                assert_eq!(settled(scheduled, None, accept), wrong_topic);
                for outcome in [BAD_SIGNATURE, unavailable] {
                    let refused = GossipSettlement::Refused(outcome);
                    assert_eq!(settled(other, Some(scheduled), outcome), refused);
                    assert_eq!(settled(scheduled, Some(scheduled), outcome), refused);
                }

                if from_gossip {
                    let first = settled(scheduled, Some(scheduled), accept);
                    assert_eq!(first, GossipSettlement::Claimed);
                    assert_eq!(admit(&mut pool, &object), seen);
                } else {
                    assert_eq!(admit(&mut pool, &object), Ok(()));
                    let sent = Handoff::Sent {
                        message_id: scheduled,
                    };
                    assert!(settle(&mut pool, &object, sent));
                }
                let seen = GossipSettlement::Refused(seen.expect_err("taken"));
                for id in [scheduled, other] {
                    for outcome in [accept, BAD_SIGNATURE, unavailable] {
                        let settled = settle_copy(&mut pool, &object, id, Some(scheduled), outcome);
                        assert_eq!(settled, seen, "{outcome:?}");
                        assert_eq!(pool.take_duplicate_relay(id), None);
                    }
                }
            }
        }
    }

    /// The copy of a submission no peer has yet is relayed for it whether its
    /// checks accepted or ignored it, since they passed before. One they
    /// rejected is not, and is ignored for the key it finds taken.
    #[test]
    fn a_rejected_copy_is_not_relayed_for_its_submission() {
        let unavailable = Outcome::Ignore(IgnoreReason::StateUnavailable);
        for (submitted, seen) in [
            (as_message(&unsigned_message(SLOT, 7), 1), ALREADY_SEEN),
            (
                as_contribution(&signed_contribution(SLOT, 1, &[0, 1])),
                COVERED_BITS,
            ),
        ] {
            let mut pool = SyncCommitteePool::default();
            assert_eq!(admit(&mut pool, &submitted), Ok(()));
            let seen = GossipSettlement::Refused(seen.expect_err("taken"));
            for (outcome, settlement) in [
                (BAD_SIGNATURE, seen),
                (unavailable, GossipSettlement::Relayed),
                (Outcome::Accept, GossipSettlement::Relayed),
            ] {
                let settled = settle_copy(&mut pool, &submitted, b"id", Some(b"id"), outcome);
                assert_eq!(settled, settlement, "{outcome:?}");
                let awaited = pool.take_duplicate_relay(b"id");
                let relayed = settlement == GossipSettlement::Relayed;
                assert_eq!(awaited, relayed.then(|| submitted.clone()), "{outcome:?}");
                assert!(owed(&pool, &submitted), "accepted is not relayed");
            }
        }
    }

    /// Whether the pool holds `submitted` as one no peer has yet.
    fn owed(pool: &SyncCommitteePool, submitted: &Submitted) -> bool {
        match submitted {
            Submitted::Message { message, subnet_id } => {
                pool.holds_unbroadcast_message(message, *subnet_id)
            }
            Submitted::Contribution(signed) => pool.holds_unbroadcast_contribution(signed),
        }
    }

    /// A publish that found every peer's queue full leaves its id with
    /// gossipsub, so each later publish of it is a duplicate that sent nothing:
    /// the message stays unbroadcast, and no copy of it is awaited.
    #[test]
    fn a_duplicate_of_an_id_full_queues_left_is_no_broadcast() {
        let mut pool = SyncCommitteePool::default();
        let message = unsigned_message(SLOT, 7);
        let admit = |pool: &mut SyncCommitteePool| {
            pool.admit_submitted_message(&message, 1, &[(1, 0)], Ok(()))
        };
        admit(&mut pool).unwrap();
        let full = Handoff::QueuesFull { message_id: b"id" };
        assert!(!pool.settle_message_publish(&message, 1, full));
        for _ in 0..2 {
            admit(&mut pool).unwrap();
            let duplicate = Handoff::Duplicate { message_id: b"id" };
            assert!(!pool.settle_message_publish(&message, 1, duplicate));
            assert!(pool.holds_unbroadcast_message(&message, 1));
            assert_eq!(pool.take_duplicate_relay(b"id"), None, "no copy to relay");
        }
        assert_eq!(filled(&pool, root(), 1), [0]);
    }

    /// A duplicate of a peer's copy says nothing of whether that copy is ever
    /// relayed: it may have been ignored before the submission came. So the
    /// submission stays unbroadcast, and may be published again, through every
    /// such duplicate and through a copy whose relay gossipsub did not take,
    /// until one is confirmed. From then on it is seen, and a duplicate of that
    /// id, and of that id alone, is a broadcast.
    #[test]
    fn a_duplicate_leaves_the_publish_owed_until_its_copy_is_relayed() {
        let duplicate = Handoff::Duplicate { message_id: b"id" };
        for (submitted, seen) in [
            (as_message(&unsigned_message(SLOT, 7), 1), ALREADY_SEEN),
            (
                as_contribution(&signed_contribution(SLOT, 1, &[0, 1])),
                COVERED_BITS,
            ),
        ] {
            let mut pool = SyncCommitteePool::default();
            // No verdict ever comes for a copy that already had one.
            for _ in 0..2 {
                assert_eq!(admit(&mut pool, &submitted), Ok(()));
                assert!(!settle(&mut pool, &submitted, duplicate));
                assert!(owed(&pool, &submitted));
            }
            // A verdict accepts the copy, and gossipsub had dropped it.
            assert_eq!(pool.take_duplicate_relay(b"id"), Some(submitted.clone()));
            assert_eq!(pool.take_duplicate_relay(b"id"), None, "once");
            assert!(owed(&pool, &submitted), "accepted is not relayed");
            assert_eq!(admit(&mut pool, &submitted), Ok(()));
            assert!(!settle(&mut pool, &submitted, duplicate));
            assert!(owed(&pool, &submitted));

            // And one gossipsub still held.
            assert_eq!(pool.take_duplicate_relay(b"id"), Some(submitted.clone()));
            pool.confirm_relay(b"id", &submitted);
            assert!(!owed(&pool, &submitted));
            assert_eq!(admit(&mut pool, &submitted), seen);
            assert!(settle(&mut pool, &submitted, duplicate));
            assert_eq!(pool.take_duplicate_relay(b"id"), None, "owed no relay");
            let other = Handoff::Duplicate {
                message_id: b"other",
            };
            assert!(!settle(&mut pool, &submitted, other));
        }
    }

    /// An id a peer was handed is broadcast, and so is a later duplicate of it.
    #[test]
    fn a_duplicate_of_an_id_a_peer_was_handed_is_a_broadcast() {
        let mut pool = SyncCommitteePool::default();
        let message = unsigned_message(SLOT, 7);
        pool.admit_submitted_message(&message, 1, &[(1, 0)], Ok(()))
            .unwrap();
        assert!(pool.settle_message_publish(&message, 1, Handoff::Sent { message_id: b"id" }));
        let duplicate = Handoff::Duplicate { message_id: b"id" };
        assert!(pool.settle_message_publish(&message, 1, duplicate));
        assert_eq!(pool.take_duplicate_relay(b"id"), None);
    }

    /// A copy counts for a submission only under the id that one is published
    /// under. The same bytes on the topic of another fork digest have another
    /// id: that copy is not relayed for it and leaves its publish owed, before
    /// and after a publish was refused as a duplicate of the right one.
    #[test]
    fn a_copy_under_another_id_leaves_the_publish_owed() {
        let (scheduled, other) = (&b"scheduled"[..], &b"other digest"[..]);
        for submitted in [
            as_message(&unsigned_message(SLOT, 7), 1),
            as_contribution(&signed_contribution(SLOT, 1, &[0, 1])),
        ] {
            let mut pool = SyncCommitteePool::default();
            assert_eq!(admit(&mut pool, &submitted), Ok(()));
            assert!(!relay(&mut pool, &submitted, other, scheduled));
            let duplicate = Handoff::Duplicate {
                message_id: scheduled,
            };
            assert!(!settle(&mut pool, &submitted, duplicate));
            assert!(!relay(&mut pool, &submitted, other, scheduled));
            assert_eq!(pool.take_duplicate_relay(other), None);
            assert!(owed(&pool, &submitted));

            assert!(relay(&mut pool, &submitted, scheduled, scheduled));
            let relayed = pool.take_duplicate_relay(scheduled).expect("awaited");
            pool.confirm_relay(scheduled, &relayed);
            assert!(!owed(&pool, &submitted));
        }
    }

    /// The first valid message for a key keeps it whichever path it came by,
    /// and whatever became of its publish: a message over another root is never
    /// pooled, published or relayed for it.
    #[test]
    fn a_message_over_another_root_never_takes_a_key_from_the_first() {
        let other = Root::repeat_byte(8);
        let seats = [(1, 3)];
        for gossip_first in [true, false] {
            let mut pool = SyncCommitteePool::default();
            let first = message_over(SLOT, 7, root());
            let second = message_over(SLOT, 7, other);
            if gossip_first {
                assert!(pool.claim_message(SLOT, 7, 1));
                assert!(pool.insert_message(&first, &seats));
            } else {
                pool.admit_submitted_message(&first, 1, &seats, Ok(()))
                    .unwrap();
                assert!(!pool.settle_message_publish(&first, 1, Handoff::Unsent));
                assert!(!pool.claim_message(SLOT, 7, 1), "gossip's copy is refused");
            }
            let submitted = pool.admit_submitted_message(&second, 1, &seats, Ok(()));
            assert_eq!(submitted.map(|_| ()), ALREADY_SEEN);
            assert!(!relay(&mut pool, &as_message(&second, 1), b"id", b"id"));
            assert_eq!(pool.take_duplicate_relay(b"id"), None);
            assert_eq!(filled(&pool, root(), 1), [3]);
            assert!(filled(&pool, other, 1).is_empty());
        }
    }

    /// A contribution admitted by the Beacon API holds its aggregator and its
    /// mask like one gossip admitted, broadcast or not, and no other object for
    /// them, however many participants it has, takes its place in the pool.
    #[test]
    fn a_contribution_with_another_mask_or_root_never_replaces_the_first() {
        let mut pool = SyncCommitteePool::default();
        let first = signed_contribution(SLOT, 1, &[0, 1]);
        pool.admit_submitted_contribution(&first, Ok(())).unwrap();
        assert!(!pool.settle_contribution_publish(&first, Handoff::Unsent));
        let larger = signed_contribution(SLOT, 1, &[0, 1, 2]);
        let mut other_root = signed_contribution(SLOT, 1, &[0, 1, 2]);
        other_root.message.contribution.beacon_block_root = Root::repeat_byte(8);
        let covered = signed_contribution(SLOT, 2, &[1]);
        for (conflicting, verdict) in [
            (&larger, ALREADY_SEEN),
            (&other_root, ALREADY_SEEN),
            (&covered, COVERED_BITS),
        ] {
            let submitted = pool.admit_submitted_contribution(conflicting, Ok(()));
            assert_eq!(submitted.map(|_| ()), verdict);
            assert_eq!(pool.claim_contribution(conflicting), verdict);
            let conflicting = as_contribution(conflicting);
            assert!(!relay(&mut pool, &conflicting, b"id", b"id"));
        }
        assert_eq!(held_positions(&pool, root(), 1), [0, 1]);
        assert!(held_positions(&pool, Root::repeat_byte(8), 1).is_empty());

        // And the first is still owed its publish, by itself alone.
        let again = pool.admit_submitted_contribution(&first, Ok(())).unwrap();
        pool.finish_contribution_attempt(&first, again, true);
        let resubmitted = pool.admit_submitted_contribution(&first, Ok(()));
        assert_eq!(resubmitted.map(|_| ()), COVERED_BITS);
        assert_eq!(held_positions(&pool, root(), 1), [0, 1]);
    }

    /// Covered bits come before a seen aggregator over every admitted
    /// contribution at once, whichever path admitted each and whether its
    /// publish is under way, failed or done: here gossip admitted the
    /// candidate's aggregator, and the Beacon API a mask that covers it.
    #[test]
    fn covered_bits_come_before_a_seen_aggregator_whoever_admitted_each() {
        let gossiped = signed_contribution(SLOT, 1, &[0]);
        let submitted = signed_contribution(SLOT, 2, &[1, 2]);
        let candidate = signed_contribution(SLOT, 1, &[1]);
        let uncovered = signed_contribution(SLOT, 1, &[3]);
        for publish in [
            None,
            Some(Handoff::Unsent),
            Some(Handoff::Sent { message_id: b"id" }),
        ] {
            let mut pool = SyncCommitteePool::default();
            assert_eq!(pool.claim_contribution(&gossiped), Ok(()));
            pool.admit_submitted_contribution(&submitted, Ok(()))
                .unwrap();
            if let Some(handoff) = publish {
                pool.settle_contribution_publish(&submitted, handoff);
            }
            for (candidate, verdict) in [(&candidate, COVERED_BITS), (&uncovered, ALREADY_SEEN)] {
                assert_eq!(pool.contribution_seen(candidate), verdict, "{publish:?}");
                let submitted = pool.admit_submitted_contribution(candidate, Ok(()));
                assert_eq!(submitted.map(|_| ()), verdict, "{publish:?}");
            }
        }
    }

    /// A peer's copy of a submission no peer had is relayed for it, once, and
    /// the submission is broadcast once gossipsub took the relay: neither the
    /// copy nor a later submission is pooled again. Relayed while the submission
    /// is being published, that publish, a duplicate of the copy, is settled as
    /// sent.
    #[test]
    fn a_copy_of_an_unbroadcast_submission_is_relayed_once_in_its_place() {
        for failed_first in [true, false] {
            let mut pool = SyncCommitteePool::default();
            let message = unsigned_message(SLOT, 7);
            pool.admit_submitted_message(&message, 1, &[(1, 5)], Ok(()))
                .unwrap();
            let signed = signed_contribution(SLOT, 1, &[0, 1]);
            pool.admit_submitted_contribution(&signed, Ok(())).unwrap();
            if failed_first {
                assert!(!pool.settle_message_publish(&message, 1, Handoff::Unsent));
                assert!(!pool.settle_contribution_publish(&signed, Handoff::Unsent));
            }
            assert!(pool.holds_unbroadcast_message(&message, 1));
            assert!(!pool.holds_unbroadcast_message(&message, 2));
            assert!(pool.holds_unbroadcast_contribution(&signed));

            for (id, submitted) in [
                (&b"message"[..], as_message(&message, 1)),
                (&b"contribution"[..], as_contribution(&signed)),
            ] {
                assert!(relay(&mut pool, &submitted, id, id));
                assert_eq!(pool.take_duplicate_relay(id), Some(submitted.clone()));
                assert_eq!(pool.take_duplicate_relay(id), None, "once");
                pool.confirm_relay(id, &submitted);
                assert!(!relay(&mut pool, &submitted, id, id));
            }
            if !failed_first {
                let duplicate = |id| Handoff::Duplicate { message_id: id };
                assert!(pool.settle_message_publish(&message, 1, duplicate(b"message")));
                assert!(pool.settle_contribution_publish(&signed, duplicate(b"contribution")));
            }

            let resubmitted = pool.admit_submitted_message(&message, 1, &[(1, 5)], Ok(()));
            assert_eq!(resubmitted.map(|_| ()), ALREADY_SEEN);
            let resubmitted = pool.admit_submitted_contribution(&signed, Ok(()));
            assert_eq!(resubmitted.map(|_| ()), COVERED_BITS);
            assert_eq!(filled(&pool, root(), 1), [5]);
            assert_eq!(held_positions(&pool, root(), 1), [0, 1]);
        }
    }

    /// An answer ends the publish it answers and no other: one that comes
    /// after its publish was settled, or after a later one took its place,
    /// changes nothing.
    #[test]
    fn an_answer_settles_only_the_publish_it_answers() {
        let mut pool = SyncCommitteePool::default();
        let message = unsigned_message(SLOT, 7);
        let admit = |pool: &mut SyncCommitteePool| {
            pool.admit_submitted_message(&message, 1, &[(1, 0)], Ok(()))
        };
        let first = admit(&mut pool).unwrap();
        assert!(!pool.settle_message_publish(&message, 1, Handoff::Unsent));
        pool.finish_message_attempt(&message, 1, first, true);
        assert!(
            pool.holds_unbroadcast_message(&message, 1),
            "settled as unsent"
        );

        let second = admit(&mut pool).unwrap();
        pool.finish_message_attempt(&message, 1, first, false);
        assert_eq!(
            admit(&mut pool).map(|_| ()),
            ALREADY_SEEN,
            "still being published"
        );
        pool.finish_message_attempt(&message, 1, second, false);
        let third = admit(&mut pool).unwrap();
        pool.finish_message_attempt(&message, 1, third, true);
        assert!(!pool.holds_unbroadcast_message(&message, 1));
        assert_eq!(admit(&mut pool).map(|_| ()), ALREADY_SEEN);
        assert_eq!(filled(&pool, root(), 1), [0]);
    }

    /// A copy awaited for relay is told by its id, once. Past the capacity
    /// the oldest is forgotten, not the newest.
    #[test]
    fn an_awaited_relay_is_taken_once_and_the_oldest_makes_room() {
        let mut pool = SyncCommitteePool::default();
        let submitted = as_message(&unsigned_message(SLOT, 7), 1);
        pool.expect_duplicate_relay(b"one", submitted.clone());
        assert_eq!(pool.take_duplicate_relay(b"two"), None);
        assert_eq!(pool.take_duplicate_relay(b"one"), Some(submitted.clone()));
        assert_eq!(pool.take_duplicate_relay(b"one"), None);

        let capacity = SUBMITTED_IDS_CAPACITY.get() as u64;
        for id in 0..=capacity {
            pool.expect_duplicate_relay(&id.to_le_bytes(), submitted.clone());
        }
        assert_eq!(pool.pending_duplicate_relays.ids.len(), capacity as usize);
        for (id, held) in [(0, false), (1, true), (capacity, true)] {
            let taken = pool.take_duplicate_relay(&id.to_le_bytes());
            assert_eq!(taken.is_some(), held, "{id}");
        }
    }

    /// The oldest slot of an id cache follows what is put in it, in any slot
    /// order, so a prune drops what is due and nothing else, and returns before
    /// its scan when nothing can be. A cache whose oldest slot is made to say
    /// so keeps an id that is due: it was not looked for.
    #[test]
    fn message_ids_are_scanned_only_when_one_may_be_due() {
        let mut ids = SubmittedIds::new(NonZeroUsize::new(3).expect("non-zero"));
        ids.prune_before(SLOT + 9);
        assert_eq!(ids.oldest, None);
        ids.put(b"later", SLOT + 2, ());
        ids.put(b"first", SLOT, ());
        ids.put(b"second", SLOT + 1, ());
        assert_eq!(ids.oldest, Some(SLOT));
        ids.prune_before(SLOT);
        assert_eq!(ids.ids.len(), 3, "the slot itself is kept");

        ids.prune_before(SLOT + 1);
        assert!(!ids.contains(b"first") && ids.contains(b"second"));
        assert_eq!(ids.oldest, Some(SLOT + 1));
        // Taken, or dropped for room, the oldest leaves a bound that is only
        // too low, which the next scan corrects.
        assert_eq!(ids.take(b"second"), Some(()));
        assert_eq!(ids.oldest, Some(SLOT + 1));
        ids.prune_before(SLOT + 2);
        assert!(ids.contains(b"later"));
        assert_eq!(ids.oldest, Some(SLOT + 2));
        ids.put(b"older again", SLOT, ());
        ids.prune_before(SLOT + 1);
        assert!(!ids.contains(b"older again") && ids.contains(b"later"));

        ids.oldest = Some(SLOT + 9);
        ids.prune_before(SLOT + 9);
        assert!(ids.contains(b"later"), "no scan");
        ids.oldest = Some(SLOT + 2);
        ids.prune_before(SLOT + 9);
        assert!(ids.ids.is_empty());
        assert_eq!(ids.oldest, None);
    }

    /// Of many threads claiming one key at once, exactly one wins, whichever
    /// path (gossip or the Beacon API) each stands for.
    #[test]
    fn concurrent_claims_admit_exactly_one() {
        let pool: SharedSyncCommitteePool = Arc::default();
        let contribution = signed_contribution(SLOT, 1, &[0]);
        let wins: Vec<(bool, bool)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    let pool = pool.clone();
                    let contribution = contribution.clone();
                    scope.spawn(move || {
                        let mut pool = pool.lock().unwrap();
                        (
                            pool.claim_message(SLOT, 7, 1),
                            pool.claim_contribution(&contribution).is_ok(),
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        assert_eq!(wins.iter().filter(|(message, _)| *message).count(), 1);
        assert_eq!(
            wins.iter()
                .filter(|(_, contribution)| *contribution)
                .count(),
            1
        );
    }

    /// Of many threads each with an object of its own for one key, half from
    /// gossip, which claims and then pools, and half from the Beacon API,
    /// exactly one is admitted, and the pool holds that one alone.
    #[test]
    fn concurrent_conflicting_objects_leave_only_the_winner_in_the_pool() {
        let pool: SharedSyncCommitteePool = Arc::default();
        let seats = [(1, 0)];
        let won: Vec<(Option<Root>, Option<Vec<usize>>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8_u8)
                .map(|thread| {
                    let pool = pool.clone();
                    scope.spawn(move || {
                        let root = Root::repeat_byte(thread + 1);
                        let message = message_over(SLOT, 7, root);
                        let positions: Vec<usize> = (0..=usize::from(thread)).collect();
                        let signed = signed_contribution(SLOT, 1, &positions);
                        let mut pool = pool.lock().unwrap();
                        let (message_won, contribution_won) = if thread % 2 == 0 {
                            let mut claims = |object: &Submitted| {
                                let accept = Outcome::Accept;
                                settle_copy(&mut pool, object, b"id", Some(b"id"), accept)
                                    == GossipSettlement::Claimed
                            };
                            let message_won = claims(&as_message(&message, 1));
                            let contribution_won = claims(&as_contribution(&signed));
                            if message_won {
                                pool.insert_message(&message, &seats);
                            }
                            if contribution_won {
                                pool.insert_contribution(signed.message.contribution.clone());
                            }
                            (message_won, contribution_won)
                        } else {
                            let message = pool.admit_submitted_message(&message, 1, &seats, Ok(()));
                            let contribution = pool.admit_submitted_contribution(&signed, Ok(()));
                            (message.is_ok(), contribution.is_ok())
                        };
                        (
                            message_won.then_some(root),
                            contribution_won.then_some(positions),
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        let roots: Vec<Root> = won.iter().filter_map(|(root, _)| *root).collect();
        let masks: Vec<Vec<usize>> = won.into_iter().filter_map(|(_, mask)| mask).collect();
        let ([winner], [mask]) = (&roots[..], &masks[..]) else {
            panic!("one winner of each kind: {roots:?}, {masks:?}");
        };
        let pool = pool.lock().unwrap();
        for byte in 1..=8 {
            let candidate = Root::repeat_byte(byte);
            let expected: &[usize] = if candidate == *winner { &[0] } else { &[] };
            assert_eq!(filled(&pool, candidate, 1), expected);
        }
        assert_eq!(held_positions(&pool, root(), 1), *mask);
    }

    #[test]
    fn pruning_drops_the_seen_keys_with_the_pooled_slots() {
        let mut pool = SyncCommitteePool::default();
        assert!(pool.claim_message(SLOT, 7, 1));
        assert_eq!(
            pool.claim_contribution(&signed_contribution(SLOT, 1, &[0])),
            Ok(())
        );
        pool.prune_before(SLOT);
        assert!(pool.message_seen(SLOT, 7, 1));
        pool.prune_before(SLOT + 1);
        assert!(!pool.message_seen(SLOT, 7, 1));
        assert_eq!(
            pool.contribution_seen(&signed_contribution(SLOT, 1, &[0])),
            Ok(())
        );

        // An insert prunes the seen keys as it prunes the pool.
        assert!(pool.claim_message(SLOT, 7, 1));
        let later = signed_contribution(SLOT + RETAINED_SLOTS + 1, 1, &[0]);
        assert!(pool.insert_contribution(later.message.contribution));
        assert!(!pool.message_seen(SLOT, 7, 1));
    }

    /// A submission no peer got, the id full queues left behind, that of a
    /// broadcast and a relay no copy takes end with their slot.
    #[test]
    fn pruning_drops_unbroadcast_submissions_and_kept_ids_with_their_slot() {
        let mut pool = SyncCommitteePool::default();
        let message = unsigned_message(SLOT, 7);
        let contribution = signed_contribution(SLOT, 1, &[0]);
        pool.admit_submitted_message(&message, 1, &[(1, 0)], Ok(()))
            .unwrap();
        pool.admit_submitted_contribution(&contribution, Ok(()))
            .unwrap();
        let full = Handoff::QueuesFull {
            message_id: b"full",
        };
        assert!(!pool.settle_message_publish(&message, 1, full));
        pool.expect_duplicate_relay(b"id", as_contribution(&contribution));
        let gone = unsigned_message(SLOT, 8);
        assert!(pool.settle_message_publish(
            &gone,
            1,
            Handoff::Sent {
                message_id: b"sent"
            }
        ));
        pool.prune_before(SLOT);
        assert!(pool.holds_unbroadcast_message(&message, 1));
        assert!(pool.holds_unbroadcast_contribution(&contribution));
        assert!(pool.unsent_ids.contains(b"full"));
        assert!(pool.broadcast_ids.contains(b"sent"));
        assert!(pool.pending_duplicate_relays.contains(b"id"));
        pool.prune_before(SLOT + 1);
        assert!(!pool.holds_unbroadcast_message(&message, 1));
        assert!(!pool.holds_unbroadcast_contribution(&contribution));
        assert!(pool.unsent_ids.ids.is_empty());
        assert!(pool.broadcast_ids.ids.is_empty());
        assert!(pool.pending_duplicate_relays.ids.is_empty());
    }
}
