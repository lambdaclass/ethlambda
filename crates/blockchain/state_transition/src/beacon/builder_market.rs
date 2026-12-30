//! The shared state behind the gloas builder market: bids seen on
//! `execution_payload_bid` (or posted to the Beacon API) and pooled for block
//! production, the proposer preferences those bids are judged against, and the
//! execution payloads gossip has revealed.
//!
//! One [`SharedBuilderMarket`] exists per node. p2p validates against it and
//! the Beacon API reads it, like [`super::payload_attestation_pool`]. Gossip's
//! stateful checks run on blocking threads, so none of this can be owned by the
//! chain actor.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroUsize,
    sync::{Arc, Mutex, MutexGuard},
};

use lru::LruCache;

use super::containers::{SignedExecutionPayloadEnvelope, gloas};
use super::gossip::IgnoreReason;
use super::primitives::{BlsPubkey, ExecutionAddress, ExecutionBlockHash, Root, Slot};

/// Exactly one per node.
pub type SharedBuilderMarket = Arc<BuilderMarket>;

/// Bids pooled per `(slot, parent hash, parent root)`, top values kept.
pub const MAX_BIDS_PER_PARENT: usize = 16;
/// A full slot refuses new `(parent, builder)` keys, recorded or reserved:
/// `record_bid` answers `false` and `reserve_bid` [`BidRefusal::SlotFull`].
pub const MAX_SEEN_BID_KEYS_PER_SLOT: usize = 4096;
/// Over the cap, the lowest `proposal_slot` is dropped first.
pub const MAX_PREFERENCES: usize = 1024;
/// Known payloads, evicted least recently used first, by block hash.
pub const KNOWN_PAYLOADS_CAPACITY: NonZeroUsize = NonZeroUsize::new(256).unwrap();

/// What gossip learned about an execution payload from its envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownPayload {
    pub gas_limit: u64,
    /// The block whose envelope revealed it.
    pub beacon_block_root: Root,
    /// `(pubkey, source_address)` of every builder exit request it carries.
    pub builder_exits: Vec<(BlsPubkey, ExecutionAddress)>,
}

/// Bids for one `(parent_block_hash, parent_block_root)` of a slot.
#[derive(Debug, Default)]
struct ParentBids {
    /// The highest value recorded, which a later bid must strictly beat. Kept
    /// apart from `bids` because the pool is truncated and the bar is not.
    best_value: Option<u64>,
    /// Value descending, then builder index ascending.
    bids: Vec<gloas::SignedExecutionPayloadBid>,
}

type ParentKey = (ExecutionBlockHash, Root);

/// The key [`MAX_SEEN_BID_KEYS_PER_SLOT`] bounds within a slot: a builder
/// bidding on one parent.
type SeenKey = (ParentKey, u64);

fn seen_key(bid: &gloas::ExecutionPayloadBid) -> SeenKey {
    (
        (bid.parent_block_hash, bid.parent_block_root),
        bid.builder_index,
    )
}

#[derive(Debug, Default)]
struct SlotBids {
    /// The spec's `seen.execution_payload_bid_counts`: how many bids each
    /// builder has had accepted per `(slot, parent_hash, parent_root)`, which
    /// the gossip rule holds to the builder's bid limit (consensus-specs
    /// #5805; until v1.7.0-beta.5 a builder had one bid per key).
    counts: BTreeMap<SeenKey, u64>,
    parents: BTreeMap<ParentKey, ParentBids>,
}

#[derive(Debug, Default)]
struct BidPool {
    slots: BTreeMap<Slot, SlotBids>,
    /// Bids reserved by [`BuilderMarket::reserve_bid`] and being published
    /// now. Counted against their builder's bid limit and refused as
    /// duplicates, but never pooled, never the best value and never seen by
    /// a reader, so a publish that fails leaves the market as it found it.
    in_flight: Vec<gloas::SignedExecutionPayloadBid>,
}

impl BidPool {
    fn check(&self, bid: &gloas::ExecutionPayloadBid) -> Result<(), IgnoreReason> {
        let Some(slot) = self.slots.get(&bid.slot) else {
            return Ok(());
        };
        let parent = (bid.parent_block_hash, bid.parent_block_root);
        if let Some(best) = slot.parents.get(&parent).and_then(|p| p.best_value)
            && bid.value <= best
        {
            return Err(IgnoreReason::NotHighestBid);
        }
        Ok(())
    }

    fn count(&self, bid: &gloas::ExecutionPayloadBid) -> u64 {
        let parent = (bid.parent_block_hash, bid.parent_block_root);
        self.slots
            .get(&bid.slot)
            .and_then(|slot| slot.counts.get(&(parent, bid.builder_index)))
            .copied()
            .unwrap_or(0)
    }

    /// Whether `signed` itself is pooled.
    fn contains(&self, signed: &gloas::SignedExecutionPayloadBid) -> bool {
        self.slots
            .get(&signed.message.slot)
            .and_then(|slot| {
                slot.parents.get(&(
                    signed.message.parent_block_hash,
                    signed.message.parent_block_root,
                ))
            })
            .is_some_and(|parent| parent.bids.contains(signed))
    }

    /// How many reserved bids share `bid`'s slot, parent and builder.
    fn in_flight_count(&self, bid: &gloas::ExecutionPayloadBid) -> u64 {
        self.in_flight
            .iter()
            .filter(|held| {
                held.message.slot == bid.slot
                    && held.message.parent_block_hash == bid.parent_block_hash
                    && held.message.parent_block_root == bid.parent_block_root
                    && held.message.builder_index == bid.builder_index
            })
            .count() as u64
    }

    /// Whether `bid`'s `(parent, builder)` key fits in its slot's
    /// [`MAX_SEEN_BID_KEYS_PER_SLOT`]: already recorded or reserved, or new
    /// with room left once the keys reserved but not recorded yet are
    /// counted, so a reservation's key is never taken by another bid while
    /// its publish is under way.
    fn key_fits(&self, bid: &gloas::ExecutionPayloadBid) -> bool {
        let key = seen_key(bid);
        let recorded = self.slots.get(&bid.slot).map(|slot| &slot.counts);
        let is_recorded = |key: &SeenKey| recorded.is_some_and(|counts| counts.contains_key(key));
        if is_recorded(&key) {
            return true;
        }
        let reserved: BTreeSet<SeenKey> = self
            .in_flight
            .iter()
            .filter(|held| held.message.slot == bid.slot)
            .map(|held| seen_key(&held.message))
            .filter(|held| !is_recorded(held))
            .collect();
        if reserved.contains(&key) {
            return true;
        }
        recorded.map_or(0, BTreeMap::len) + reserved.len() < MAX_SEEN_BID_KEYS_PER_SLOT
    }

    /// [`BuilderMarket::record_bid_within`] under a lock already held.
    ///
    /// The builder's reserved bids count against `bid_limit` as its recorded
    /// ones do, so a bid gossip delivers cannot take the place a reserved bid
    /// holds while it is being published. A reservation being committed is
    /// released before it gets here, so it never counts against itself.
    fn record_within(&mut self, signed: gloas::SignedExecutionPayloadBid, bid_limit: u64) -> bool {
        let held = self
            .count(&signed.message)
            .saturating_add(self.in_flight_count(&signed.message));
        if self.check(&signed.message).is_err()
            || held >= bid_limit
            || !self.key_fits(&signed.message)
        {
            return false;
        }
        let bid_slot = signed.message.slot;
        let slot = self.slots.entry(bid_slot).or_default();
        let key = seen_key(&signed.message);
        let parent = key.0;
        *slot.counts.entry(key).or_default() += 1;
        let entry = slot.parents.entry(parent).or_default();
        entry.best_value = Some(signed.message.value);
        entry.bids.push(signed);
        entry.bids.sort_by(|a, b| {
            b.message
                .value
                .cmp(&a.message.value)
                .then(a.message.builder_index.cmp(&b.message.builder_index))
        });
        entry.bids.truncate(MAX_BIDS_PER_PARENT);
        let keep_from = bid_slot.saturating_sub(1);
        self.slots = self.slots.split_off(&keep_from);
        true
    }
}

/// Why [`BuilderMarket::reserve_bid`] refused a bid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BidRefusal {
    /// The identical bid is already pooled, so it was published.
    Pooled,
    /// The identical bid is being published by another caller right now; its
    /// outcome is not known yet.
    InFlight,
    /// The gossip rule the bid now fails, re-run under the market's lock.
    Ignore(IgnoreReason),
    /// The bid's slot already holds [`MAX_SEEN_BID_KEYS_PER_SLOT`] distinct
    /// `(parent, builder)` keys, recorded or reserved, and this is a new one:
    /// it could be published but never recorded.
    SlotFull,
}

/// A bid reserved for a publish: see [`BuilderMarket::reserve_bid`]. Dropped
/// uncommitted (a failed publish, a cancelled request), it leaves the market
/// exactly as it was.
#[derive(Debug)]
pub struct BidReservation {
    market: SharedBuilderMarket,
    bid: Option<gloas::SignedExecutionPayloadBid>,
    bid_limit: u64,
}

impl BidReservation {
    /// Record the published bid: [`BuilderMarket::record_bid_within`], with
    /// the reservation released under the same lock. `false` when the rules
    /// it is re-checked against refuse it now (a higher bid recorded while it
    /// was being published), in which case it is published but not pooled.
    pub fn commit(mut self) -> bool {
        let bid = self.bid.take().expect("a reservation commits once");
        let mut pool = lock(&self.market.bids);
        release(&mut pool, &bid);
        pool.record_within(bid, self.bid_limit)
    }
}

impl Drop for BidReservation {
    fn drop(&mut self) {
        if let Some(bid) = self.bid.take() {
            release(&mut lock(&self.market.bids), &bid);
        }
    }
}

/// Take `bid` off the reserved list.
fn release(pool: &mut BidPool, bid: &gloas::SignedExecutionPayloadBid) {
    if let Some(position) = pool.in_flight.iter().position(|held| held == bid) {
        pool.in_flight.swap_remove(position);
    }
}

/// Preferences by `(proposal_slot, dependent_root)`: the first valid one wins.
type PreferencesCache = BTreeMap<(Slot, Root), PooledPreferences>;

/// Preferences in the market, and whether this node still owes them a gossip
/// publish of its own.
#[derive(Debug)]
struct PooledPreferences {
    signed: gloas::SignedProposerPreferences,
    /// Set while this node owes them a publish: its last publish reached no
    /// peer. Cleared once a publish goes out. Never set for preferences gossip
    /// delivered, which peers already relay. Kept with the entry so it is
    /// pruned with it.
    publish_owed: bool,
    /// Set once a validator client submitted them through this node's Beacon
    /// API: the proposer is then one this node prepares payloads for.
    submitted: bool,
}

#[derive(Debug)]
pub struct BuilderMarket {
    bids: Mutex<BidPool>,
    preferences: Mutex<PreferencesCache>,
    payloads: Mutex<LruCache<ExecutionBlockHash, KnownPayload>>,
}

impl Default for BuilderMarket {
    fn default() -> Self {
        Self {
            bids: Mutex::default(),
            preferences: Mutex::default(),
            payloads: Mutex::new(LruCache::new(KNOWN_PAYLOADS_CAPACITY)),
        }
    }
}

/// A poisoned lock means a panic elsewhere interrupted an update, but every
/// mutation here is a single insert or remove, so the data is still consistent
/// and gossip should keep working.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl BuilderMarket {
    // Bids: seen.execution_payload_bid_counts + seen.best_execution_payload_bid
    // + pool.

    /// The spec's seen rule that reads no state: value <= best for `(slot,
    /// parent_hash, parent_root)` -> `NotHighestBid`. The other one, the
    /// builder's bid limit, needs the builder's balance; see
    /// [`Self::bid_count`].
    pub fn check_bid_seen(&self, bid: &gloas::ExecutionPayloadBid) -> Result<(), IgnoreReason> {
        lock(&self.bids).check(bid)
    }

    /// The spec's `seen.execution_payload_bid_counts[(slot, parent_hash,
    /// parent_root, builder)]`: how many bids this builder has had recorded
    /// for the bid's slot and parent.
    pub fn bid_count(&self, bid: &gloas::ExecutionPayloadBid) -> u64 {
        lock(&self.bids).count(bid)
    }

    /// [`Self::record_bid_within`] with no bid limit, for a caller that
    /// records each bid before validating the next, so the gossip rule's own
    /// count check already held: tests and the spec vectors.
    pub fn record_bid(&self, signed: gloas::SignedExecutionPayloadBid) -> bool {
        self.record_bid_within(signed, u64::MAX)
    }

    /// Re-runs [`Self::check_bid_seen`] and the bid-limit rule (the bids
    /// recorded and reserved for the builder's slot and parent below
    /// `bid_limit`, the limit the bid's stateful checks read) under the lock.
    /// If both pass, counts the bid against its builder, raises the slot and
    /// parent's best value and pools the bid. `false` = not recorded (race,
    /// or the per-slot key cap). Prunes slots below `bid.slot - 1`.
    ///
    /// The limit is compared again here because bids are validated
    /// concurrently: several of one builder's bids can pass the gossip rule's
    /// count at once, each before the others are recorded, and without this
    /// every one of them that outbid the last would be counted and forwarded,
    /// as many as validate at the same time.
    pub fn record_bid_within(
        &self,
        signed: gloas::SignedExecutionPayloadBid,
        bid_limit: u64,
    ) -> bool {
        lock(&self.bids).record_within(signed, bid_limit)
    }

    /// Reserve `signed`, a bid whose checks passed with `bid_limit`, for a
    /// publish that has not happened yet, without changing what the market
    /// holds: nothing is pooled, counted, raised or evicted until the
    /// reservation is committed after the publish succeeds
    /// ([`BidReservation::commit`]), and a reservation dropped uncommitted
    /// leaves no trace.
    ///
    /// Under the lock, the best-value rule is re-run against the pooled bids
    /// and the bid limit against the pooled and reserved ones, so concurrent
    /// submissions of one builder's bids cannot together pass a limit each
    /// passed alone. The slot's distinct-key bound
    /// ([`MAX_SEEN_BID_KEYS_PER_SLOT`]) counts reserved keys too, and holds
    /// them against gossip's records as well: a reserved bid is never
    /// published only to find its slot full at commit. An identical bid already pooled, or being published by
    /// another caller, is refused as such rather than reported published: a
    /// reserved bid's publish may still fail.
    ///
    /// For the Beacon API's bid submissions; gossip records what it accepts
    /// through [`Self::record_bid_within`].
    pub fn reserve_bid(
        self: &Arc<Self>,
        signed: &gloas::SignedExecutionPayloadBid,
        bid_limit: u64,
    ) -> Result<BidReservation, BidRefusal> {
        let mut pool = lock(&self.bids);
        if pool.contains(signed) {
            return Err(BidRefusal::Pooled);
        }
        if pool.in_flight.contains(signed) {
            return Err(BidRefusal::InFlight);
        }
        pool.check(&signed.message).map_err(BidRefusal::Ignore)?;
        let held = pool
            .count(&signed.message)
            .saturating_add(pool.in_flight_count(&signed.message));
        if held >= bid_limit {
            return Err(BidRefusal::Ignore(IgnoreReason::BidLimitReached));
        }
        if !pool.key_fits(&signed.message) {
            return Err(BidRefusal::SlotFull);
        }
        pool.in_flight.push(signed.clone());
        Ok(BidReservation {
            market: Arc::clone(self),
            bid: Some(signed.clone()),
            bid_limit,
        })
    }

    /// The identical message and signature is pooled (API idempotency).
    pub fn contains_bid(&self, signed: &gloas::SignedExecutionPayloadBid) -> bool {
        lock(&self.bids).contains(signed)
    }

    /// Pooled bids for the key: value descending, then builder index ascending.
    pub fn bids_for(
        &self,
        slot: Slot,
        parent_block_root: Root,
        parent_block_hash: ExecutionBlockHash,
    ) -> Vec<gloas::SignedExecutionPayloadBid> {
        lock(&self.bids)
            .slots
            .get(&slot)
            .and_then(|s| s.parents.get(&(parent_block_hash, parent_block_root)))
            .map(|p| p.bids.clone())
            .unwrap_or_default()
    }

    pub fn has_bids_for_slot(&self, slot: Slot) -> bool {
        lock(&self.bids)
            .slots
            .get(&slot)
            .is_some_and(|s| s.parents.values().any(|p| !p.bids.is_empty()))
    }

    pub fn prune_bids_before(&self, slot: Slot) {
        let mut pool = lock(&self.bids);
        pool.slots = pool.slots.split_off(&slot);
    }

    // Proposer preferences: seen.proposer_preferences.

    pub fn preferences(
        &self,
        proposal_slot: Slot,
        dependent_root: Root,
    ) -> Option<gloas::SignedProposerPreferences> {
        lock(&self.preferences)
            .get(&(proposal_slot, dependent_root))
            .map(|pooled| pooled.signed.clone())
    }

    /// Every held preference whose proposal slot and dependent root match the
    /// filters given (`None` matches anything), in `(proposal_slot,
    /// dependent_root)` order: what `GET /eth/v1/beacon/proposer_preferences`
    /// serves a builder that subscribed after they were broadcast.
    pub fn preferences_matching(
        &self,
        proposal_slot: Option<Slot>,
        dependent_root: Option<Root>,
    ) -> Vec<gloas::SignedProposerPreferences> {
        lock(&self.preferences)
            .iter()
            .filter(|((slot, root), _)| {
                proposal_slot.is_none_or(|wanted| wanted == *slot)
                    && dependent_root.is_none_or(|wanted| wanted == *root)
            })
            .map(|(_, pooled)| pooled.signed.clone())
            .collect()
    }

    /// The first valid preferences per key win. `false` if one is held. Prunes
    /// `proposal_slot < current_slot`.
    pub fn record_preferences(
        &self,
        signed: gloas::SignedProposerPreferences,
        current_slot: Slot,
    ) -> bool {
        let mut cache = lock(&self.preferences);
        let key = (signed.message.proposal_slot, signed.message.dependent_root);
        if cache.contains_key(&key) {
            return false;
        }
        *cache = cache.split_off(&(current_slot, Root::ZERO));
        let pooled = PooledPreferences {
            signed,
            publish_owed: false,
            submitted: false,
        };
        cache.insert(key, pooled);
        while cache.len() > MAX_PREFERENCES {
            cache.pop_first();
        }
        cache.contains_key(&key)
    }

    /// Takes `signed` back out, if it is what the market holds under its
    /// slot and dependent root: for preferences the Beacon API recorded whose
    /// publish never reached the network actor, so a retry is published
    /// rather than found held. Other preferences held under that key (gossip's,
    /// say, recorded first) are left alone. `true` if `signed` was removed.
    pub fn remove_preferences(&self, signed: &gloas::SignedProposerPreferences) -> bool {
        let key = (signed.message.proposal_slot, signed.message.dependent_root);
        let mut cache = lock(&self.preferences);
        let held = cache
            .get(&key)
            .is_some_and(|pooled| pooled.signed == *signed);
        if held {
            cache.remove(&key);
        }
        held
    }

    /// Notes that a validator client submitted `signed` through this node's
    /// Beacon API, if it is what the market holds under its slot and dependent
    /// root, and answers whether it is. Whoever recorded it first: a client
    /// posts to several nodes, so gossip can bring the same message before its
    /// own submission arrives.
    pub fn note_preferences_submitted(&self, signed: &gloas::SignedProposerPreferences) -> bool {
        let key = (signed.message.proposal_slot, signed.message.dependent_root);
        let mut cache = lock(&self.preferences);
        let Some(pooled) = cache
            .get_mut(&key)
            .filter(|pooled| pooled.signed == *signed)
        else {
            return false;
        };
        pooled.submitted = true;
        true
    }

    /// Whether the preferences held for `proposal_slot` under `dependent_root`
    /// were submitted to this node ([`Self::note_preferences_submitted`]),
    /// rather than only heard on gossip.
    pub fn preferences_submitted(&self, proposal_slot: Slot, dependent_root: Root) -> bool {
        lock(&self.preferences)
            .get(&(proposal_slot, dependent_root))
            .is_some_and(|pooled| pooled.submitted)
    }

    /// Whether any preferences for `proposal_slot` were submitted to this node,
    /// under whatever dependent root.
    pub fn any_preferences_submitted(&self, proposal_slot: Slot) -> bool {
        lock(&self.preferences)
            .range((proposal_slot, Root::ZERO)..)
            .take_while(|((slot, _), _)| *slot == proposal_slot)
            .any(|(_, pooled)| pooled.submitted)
    }

    /// Records whether `signed` is still owed a gossip publish by this node:
    /// `owed` when no peer was handed it, not once a publish went out. Applies only to the very message pooled under its
    /// key; one pruned, or other preferences pooled first, are left alone.
    pub fn record_preferences_publish(
        &self,
        signed: &gloas::SignedProposerPreferences,
        owed: bool,
    ) {
        let key = (signed.message.proposal_slot, signed.message.dependent_root);
        if let Some(pooled) = lock(&self.preferences)
            .get_mut(&key)
            .filter(|pooled| pooled.signed == *signed)
        {
            pooled.publish_owed = owed;
        }
    }

    /// Whether `signed` itself is pooled and still owed a publish by this
    /// node (see [`Self::record_preferences_publish`]).
    pub fn preferences_publish_owed(&self, signed: &gloas::SignedProposerPreferences) -> bool {
        let key = (signed.message.proposal_slot, signed.message.dependent_root);
        lock(&self.preferences)
            .get(&key)
            .is_some_and(|pooled| pooled.publish_owed && pooled.signed == *signed)
    }

    /// The pooled preferences still owed a publish (see
    /// [`Self::record_preferences_publish`]) for a proposal slot after `slot`,
    /// in slot order. Those for `slot` and earlier are left out: the slot has
    /// started, so its proposer has chosen its bid and none can use them.
    /// Peers still take them for the first `MAXIMUM_GOSSIP_CLOCK_DISPARITY`
    /// of the slot, but that allows for clock skew; it does not make them
    /// useful.
    pub fn preferences_owed_a_publish(&self, slot: Slot) -> Vec<gloas::SignedProposerPreferences> {
        lock(&self.preferences)
            .iter()
            .filter(|((proposal_slot, _), pooled)| *proposal_slot > slot && pooled.publish_owed)
            .map(|(_, pooled)| pooled.signed.clone())
            .collect()
    }

    pub fn prune_preferences_before(&self, slot: Slot) {
        let mut cache = lock(&self.preferences);
        *cache = cache.split_off(&(slot, Root::ZERO));
    }

    // Known payloads: seen.execution_payloads.

    pub fn record_execution_payload(&self, envelope: &gloas::ExecutionPayloadEnvelope) {
        self.record_payload(
            &envelope.payload,
            envelope.beacon_block_root,
            &envelope.execution_requests.builder_exits,
        );
    }

    /// [`Self::record_execution_payload`] for an envelope of either fork that
    /// has them: what is kept is the payload's gas limit, its block and its
    /// builder exits, which gloas's and heze's envelopes both carry.
    pub fn record_signed_envelope(&self, envelope: &SignedExecutionPayloadEnvelope) {
        self.record_payload(
            envelope.payload(),
            envelope.beacon_block_root(),
            envelope.builder_exits(),
        );
    }

    fn record_payload(
        &self,
        payload: &gloas::ExecutionPayload,
        beacon_block_root: Root,
        builder_exits: &gloas::BuilderExitRequests,
    ) {
        let builder_exits = builder_exits
            .iter()
            .map(|exit| (exit.pubkey, exit.source_address))
            .collect();
        let known = KnownPayload {
            gas_limit: payload.gas_limit,
            beacon_block_root,
            builder_exits,
        };
        lock(&self.payloads).put(payload.block_hash, known);
    }

    pub fn known_payload(&self, block_hash: ExecutionBlockHash) -> Option<KnownPayload> {
        lock(&self.payloads).get(&block_hash).cloned()
    }
}

/// Builder-market fixtures shared by this module's tests, the gossip rules'
/// and (`test-utils` feature) the Beacon API's and p2p's: a gloas state with a
/// registered builder, and signatures that state verifies.
#[cfg(any(test, feature = "test-utils"))]
pub mod test_support {
    use ethlambda_types::beacon::containers::bellatrix::{ExtraData, LogsBloom};
    use ethlambda_types::beacon::primitives::{BlsSignature, Bytes32, Uint256};

    use super::*;
    use crate::beacon::containers::BeaconState;
    use crate::beacon::gloas_block_production::test_support::parent_state;
    use crate::beacon::helpers::accessors::get_domain;
    use crate::beacon::helpers::misc::{compute_epoch_at_slot, compute_signing_root};
    use crate::beacon::helpers::test_state::{secret_key_for, sign_for};
    use crate::beacon::primitives::HashTreeRoot as _;
    use crate::beacon::{constants, preset};

    /// The secret key behind builder `index`'s registered pubkey. Offset from
    /// the validators' keys so the two never collide.
    pub fn builder_secret(index: usize) -> blst::min_pk::SecretKey {
        secret_key_for(1000 + index)
    }

    /// `gloas_block_production::test_support::parent_state` with builders
    /// `0..=builder_index` registered (each funded with `balance`, deposited at
    /// `deposit_epoch`), and the finalized checkpoint one epoch past
    /// `deposit_epoch` so they are active.
    pub fn gloas_state_with_builder(
        builder_index: u64,
        balance: u64,
        deposit_epoch: u64,
    ) -> BeaconState {
        let mut state = parent_state();
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("built as gloas")
        };
        for index in 0..=builder_index {
            let builder = gloas::Builder {
                pubkey: BlsPubkey(builder_secret(index as usize).sk_to_pk().to_bytes()),
                version: constants::PAYLOAD_BUILDER_VERSION,
                execution_address: ExecutionAddress::repeat_byte(index as u8 + 1),
                balance,
                deposit_epoch,
                withdrawable_epoch: constants::FAR_FUTURE_EPOCH,
            };
            inner.builders.push(builder);
        }
        inner.finalized_checkpoint.epoch = deposit_epoch + 1;
        state
    }

    /// `bid` signed by builder `builder_index` under `state`'s builder domain.
    pub fn sign_bid(
        state: &BeaconState,
        bid: gloas::ExecutionPayloadBid,
        builder_index: u64,
    ) -> gloas::SignedExecutionPayloadBid {
        let domain = get_domain(state, constants::DOMAIN_BEACON_BUILDER, None);
        let root = compute_signing_root(bid.hash_tree_root(), domain);
        let signature = builder_secret(builder_index as usize).sign(
            root.as_slice(),
            crate::beacon::bls::DST,
            &[],
        );
        gloas::SignedExecutionPayloadBid {
            message: bid,
            signature: BlsSignature(signature.to_bytes()),
        }
    }

    /// `prefs` signed by its own `validator_index` under the preferences
    /// domain of the proposal slot's epoch, as the spec's
    /// `get_signed_proposer_preferences` signs (consensus-specs #5665): the
    /// fork version `config` schedules for that epoch, and `state`'s genesis
    /// validators root.
    pub fn sign_preferences(
        state: &BeaconState,
        config: &crate::beacon::config::Config,
        prefs: gloas::ProposerPreferences,
    ) -> gloas::SignedProposerPreferences {
        let epoch = compute_epoch_at_slot(prefs.proposal_slot);
        let domain = crate::beacon::gossip::proposer_preferences::proposer_preferences_domain(
            config,
            state.genesis_validators_root(),
            epoch,
        );
        let root = compute_signing_root(prefs.hash_tree_root(), domain);
        let signature = sign_for(prefs.validator_index as usize, root);
        gloas::SignedProposerPreferences {
            message: prefs,
            signature,
        }
    }

    /// An envelope revealing payload `block_hash` with `gas_limit`, for the
    /// block `beacon_block_root`, carrying one exit request per `exits` entry.
    pub fn envelope_with_gas_limit(
        block_hash: ExecutionBlockHash,
        gas_limit: u64,
        beacon_block_root: Root,
        exits: Vec<(BlsPubkey, ExecutionAddress)>,
    ) -> gloas::ExecutionPayloadEnvelope {
        let payload = gloas::ExecutionPayload {
            parent_hash: ExecutionBlockHash::ZERO,
            fee_recipient: Default::default(),
            state_root: Bytes32::repeat_byte(1),
            receipts_root: Bytes32::repeat_byte(2),
            logs_bloom: LogsBloom::try_from(vec![0u8; preset::BYTES_PER_LOGS_BLOOM]).unwrap(),
            prev_randao: Default::default(),
            block_number: 7,
            gas_limit,
            gas_used: 0,
            timestamp: 0,
            extra_data: ExtraData::default(),
            base_fee_per_gas: Uint256::from_u128(7),
            block_hash,
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: 0,
        };
        let builder_exits: Vec<_> = exits
            .into_iter()
            .map(|(pubkey, source_address)| gloas::BuilderExitRequest {
                source_address,
                pubkey,
            })
            .collect();
        let execution_requests = gloas::ExecutionRequests {
            builder_exits: builder_exits.try_into().unwrap(),
            ..Default::default()
        };
        gloas::ExecutionPayloadEnvelope {
            payload,
            execution_requests,
            builder_index: 0,
            beacon_block_root,
            parent_beacon_block_root: Root::ZERO,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::envelope_with_gas_limit;
    use super::*;

    fn hash(byte: u8) -> ExecutionBlockHash {
        ExecutionBlockHash::repeat_byte(byte)
    }

    fn bid(slot: Slot, builder: u64, value: u64) -> gloas::SignedExecutionPayloadBid {
        gloas::SignedExecutionPayloadBid {
            message: gloas::ExecutionPayloadBid {
                slot,
                builder_index: builder,
                value,
                parent_block_hash: hash(1),
                parent_block_root: Root::repeat_byte(2),
                block_hash: hash(3),
                ..Default::default()
            },
            signature: Default::default(),
        }
    }

    /// A reserved bid changes nothing a reader sees, and a reservation
    /// dropped uncommitted (a failed publish) leaves a full pool exactly as
    /// it was: nothing evicted, no count, no raised bar.
    #[test]
    fn a_reservation_dropped_uncommitted_leaves_a_full_pool_untouched() {
        let market = Arc::new(BuilderMarket::default());
        for builder in 0..MAX_BIDS_PER_PARENT as u64 {
            assert!(market.record_bid(bid(5, builder, builder + 1)));
        }
        let before = market.bids_for(5, Root::repeat_byte(2), hash(1));
        assert_eq!(before.len(), MAX_BIDS_PER_PARENT);

        let high = bid(5, 99, 1_000);
        let reservation = market.reserve_bid(&high, 1).unwrap();
        assert!(!market.contains_bid(&high), "a reserved bid is not pooled");
        assert_eq!(market.bid_count(&high.message), 0);
        assert_eq!(market.bids_for(5, Root::repeat_byte(2), hash(1)), before);
        assert_eq!(
            market.reserve_bid(&high, 1).unwrap_err(),
            BidRefusal::InFlight,
            "an identical bid in flight is not reported published"
        );
        assert_eq!(
            market.reserve_bid(&bid(5, 99, 2_000), 1).unwrap_err(),
            BidRefusal::Ignore(IgnoreReason::BidLimitReached),
            "a reserved bid counts against its builder's limit"
        );

        drop(reservation);
        assert_eq!(market.bids_for(5, Root::repeat_byte(2), hash(1)), before);
        assert_eq!(market.bid_count(&high.message), 0);
        assert!(market.check_bid_seen(&bid(5, 7, 17).message).is_ok());

        let reservation = market.reserve_bid(&high, 1).unwrap();
        assert!(reservation.commit());
        assert!(market.contains_bid(&high));
        assert_eq!(market.bid_count(&high.message), 1);
        assert_eq!(
            market.reserve_bid(&high, 1).unwrap_err(),
            BidRefusal::Pooled
        );
        let after = market.bids_for(5, Root::repeat_byte(2), hash(1));
        assert_eq!(after.len(), MAX_BIDS_PER_PARENT);
        assert_eq!(after[0], high);
    }

    /// The best-value rule is re-run at commit: a bid outbid while it was
    /// being published is published but not pooled.
    #[test]
    fn a_reservation_outbid_meanwhile_is_not_pooled() {
        let market = Arc::new(BuilderMarket::default());
        let reservation = market.reserve_bid(&bid(5, 1, 10), u64::MAX).unwrap();
        assert!(market.record_bid(bid(5, 2, 20)));
        assert!(!reservation.commit());
        assert!(!market.contains_bid(&bid(5, 1, 10)));
        assert_eq!(market.bid_count(&bid(5, 1, 10).message), 0);
    }

    /// A builder with one bid left under its limit: an API bid reserves it,
    /// a lower gossip bid from the same builder arriving while that publish
    /// is under way is refused (the reserved bid holds the builder's last
    /// place), and the reservation then commits and is pooled.
    #[test]
    fn a_reserved_bid_holds_its_builders_last_place_against_gossip() {
        let market = Arc::new(BuilderMarket::default());
        let reserved = bid(5, 1, 20);
        let reservation = market.reserve_bid(&reserved, 1).unwrap();
        assert!(
            !market.record_bid_within(bid(5, 1, 10), 1),
            "gossip cannot take the place a reserved bid holds"
        );
        assert_eq!(market.bid_count(&reserved.message), 0);
        assert!(reservation.commit(), "the reservation is not counted twice");
        assert!(market.contains_bid(&reserved));
        assert_eq!(market.bid_count(&reserved.message), 1);
        assert!(!market.contains_bid(&bid(5, 1, 10)));
        // Another builder's limit is its own.
        assert!(market.record_bid_within(bid(5, 2, 30), 1));
    }

    fn prefs(slot: Slot, dependent: u8, validator: u64) -> gloas::SignedProposerPreferences {
        gloas::SignedProposerPreferences {
            message: gloas::ProposerPreferences {
                dependent_root: Root::repeat_byte(dependent),
                proposal_slot: slot,
                validator_index: validator,
                ..Default::default()
            },
            signature: Default::default(),
        }
    }

    /// consensus-specs #5805: a builder may bid again for a parent, as long
    /// as each bid beats the best; the market counts them for the gossip
    /// rule's bid limit.
    #[test]
    fn a_builders_bids_per_parent_are_counted() {
        let market = BuilderMarket::default();
        assert_eq!(market.bid_count(&bid(10, 1, 5).message), 0);
        assert!(market.record_bid(bid(10, 1, 5)));
        assert_eq!(market.check_bid_seen(&bid(10, 1, 9).message), Ok(()));
        assert!(market.record_bid(bid(10, 1, 9)));
        assert_eq!(market.bid_count(&bid(10, 1, 10).message), 2);
        // Another builder, and another parent hash, are other keys.
        assert_eq!(market.bid_count(&bid(10, 2, 10).message), 0);
        let mut other = bid(10, 1, 11);
        other.message.parent_block_hash = hash(9);
        assert_eq!(market.bid_count(&other.message), 0);
        assert!(market.record_bid(other.clone()));
        assert_eq!(market.bid_count(&other.message), 1);
    }

    /// Two of a builder's bids that both passed the gossip rule's count, at
    /// a limit of one, validated before either was recorded: the second is
    /// refused when recorded, though it beats the first on value, so the
    /// count never passes the limit.
    #[test]
    fn recording_holds_a_builder_to_its_bid_limit() {
        let market = BuilderMarket::default();
        assert!(market.record_bid_within(bid(10, 1, 5), 1));
        assert!(!market.record_bid_within(bid(10, 1, 9), 1));
        assert_eq!(market.bid_count(&bid(10, 1, 9).message), 1);
        // Refused for the limit, so the best value did not move: another
        // builder with its own limit still records above the first bid.
        assert!(market.record_bid_within(bid(10, 2, 6), 1));
        // A limit of zero records nothing.
        assert!(!market.record_bid_within(bid(10, 3, 7), 0));
    }

    #[test]
    fn a_bid_must_strictly_beat_the_best() {
        let market = BuilderMarket::default();
        assert!(market.record_bid(bid(10, 1, 5)));
        assert_eq!(
            market.check_bid_seen(&bid(10, 2, 5).message),
            Err(IgnoreReason::NotHighestBid)
        );
        assert_eq!(
            market.check_bid_seen(&bid(10, 2, 4).message),
            Err(IgnoreReason::NotHighestBid)
        );
        assert_eq!(market.check_bid_seen(&bid(10, 2, 6).message), Ok(()));
        assert!(market.record_bid(bid(10, 2, 6)));
        // A lower bid never reached the pool, the bar stays at the best.
        assert!(!market.record_bid(bid(10, 3, 6)));
    }

    #[test]
    fn a_stale_check_fails_the_record() {
        let market = BuilderMarket::default();
        let racing = bid(10, 2, 7);
        assert_eq!(market.check_bid_seen(&racing.message), Ok(()));
        assert!(market.record_bid(bid(10, 1, 8)));
        assert!(!market.record_bid(racing));
    }

    #[test]
    fn a_full_slot_refuses_new_keys() {
        let market = BuilderMarket::default();
        for builder in 0..MAX_SEEN_BID_KEYS_PER_SLOT as u64 {
            assert!(market.record_bid(bid(10, builder, builder + 1)));
        }
        let next = MAX_SEEN_BID_KEYS_PER_SLOT as u64;
        assert!(!market.record_bid(bid(10, next, next + 1)));
        // Other slots are unaffected.
        assert!(market.record_bid(bid(11, next, 1)));
    }

    /// A new key in a full slot is refused a reservation, so it is never
    /// published; a key the slot already counts still fits.
    #[test]
    fn a_full_slot_refuses_a_reservation_for_a_new_key() {
        let market = Arc::new(BuilderMarket::default());
        let full = MAX_SEEN_BID_KEYS_PER_SLOT as u64;
        for builder in 0..full {
            assert!(market.record_bid(bid(10, builder, builder + 1)));
        }
        assert_eq!(
            market
                .reserve_bid(&bid(10, full, full + 1), u64::MAX)
                .unwrap_err(),
            BidRefusal::SlotFull
        );
        let recorded_key = market.reserve_bid(&bid(10, 0, full + 1), u64::MAX);
        assert!(recorded_key.is_ok(), "a counted key still fits");
    }

    /// A reserved new key holds the slot's last place: another new key is
    /// refused while it is in flight, gossip cannot take the place either,
    /// and dropping the reservation uncommitted gives it back.
    #[test]
    fn a_reserved_key_holds_the_last_place_until_dropped() {
        let market = Arc::new(BuilderMarket::default());
        let last = MAX_SEEN_BID_KEYS_PER_SLOT as u64 - 1;
        for builder in 0..last {
            assert!(market.record_bid(bid(10, builder, builder + 1)));
        }
        let reserved = market
            .reserve_bid(&bid(10, last, last + 1), u64::MAX)
            .unwrap();
        assert_eq!(
            market
                .reserve_bid(&bid(10, last + 1, last + 2), u64::MAX)
                .unwrap_err(),
            BidRefusal::SlotFull
        );
        assert!(
            !market.record_bid(bid(10, last + 2, last + 3)),
            "gossip cannot take a reserved place"
        );

        drop(reserved);
        let other = market
            .reserve_bid(&bid(10, last + 1, last + 2), u64::MAX)
            .expect("the place is free again");
        assert!(other.commit());
        assert!(market.contains_bid(&bid(10, last + 1, last + 2)));
    }

    #[test]
    fn bids_for_orders_by_value_and_keeps_the_top() {
        let market = BuilderMarket::default();
        let total = MAX_BIDS_PER_PARENT as u64 + 4;
        for builder in 0..total {
            assert!(market.record_bid(bid(10, builder, builder + 1)));
        }
        let pooled = market.bids_for(10, Root::repeat_byte(2), hash(1));
        assert_eq!(pooled.len(), MAX_BIDS_PER_PARENT);
        let values: Vec<u64> = pooled.iter().map(|b| b.message.value).collect();
        let expected: Vec<u64> = (5..=total).rev().collect();
        assert_eq!(values, expected);
        // The truncated bar still holds: the best value is the latest.
        assert_eq!(
            market.check_bid_seen(&bid(10, 99, total).message),
            Err(IgnoreReason::NotHighestBid)
        );
        assert!(market.bids_for(10, Root::ZERO, hash(1)).is_empty());
    }

    #[test]
    fn contains_bid_matches_the_exact_message() {
        let market = BuilderMarket::default();
        let signed = bid(10, 1, 5);
        assert!(!market.contains_bid(&signed));
        assert!(market.record_bid(signed.clone()));
        assert!(market.contains_bid(&signed));
        let mut other = signed.clone();
        other.signature.0[0] = 1;
        assert!(!market.contains_bid(&other));
        assert!(market.has_bids_for_slot(10));
        assert!(!market.has_bids_for_slot(11));
    }

    #[test]
    fn bids_prune_below_the_previous_slot() {
        let market = BuilderMarket::default();
        assert!(market.record_bid(bid(10, 1, 5)));
        assert!(market.record_bid(bid(11, 1, 5)));
        assert!(market.has_bids_for_slot(10));
        assert!(market.record_bid(bid(12, 1, 5)));
        assert!(!market.has_bids_for_slot(10));
        assert!(market.has_bids_for_slot(11));
        market.prune_bids_before(12);
        assert!(!market.has_bids_for_slot(11));
        assert!(market.has_bids_for_slot(12));
    }

    #[test]
    fn the_first_preferences_win() {
        let market = BuilderMarket::default();
        let first = prefs(40, 1, 3);
        assert!(market.record_preferences(first.clone(), 38));
        assert!(!market.record_preferences(prefs(40, 1, 4), 38));
        assert_eq!(market.preferences(40, Root::repeat_byte(1)), Some(first));
        // Another dependent root is another key.
        assert!(market.record_preferences(prefs(40, 2, 3), 38));
        assert_eq!(market.preferences(41, Root::repeat_byte(1)), None);
    }

    /// Only the very message held under its key is taken back out: other
    /// preferences for the same slot and dependent root, or for another key,
    /// stay, and the key is free again once it is gone.
    #[test]
    fn preferences_are_removed_only_when_the_same_message_is_held() {
        let market = BuilderMarket::default();
        let held = prefs(40, 1, 3);
        let other_key = prefs(40, 2, 3);
        assert!(market.record_preferences(held.clone(), 38));
        assert!(market.record_preferences(other_key.clone(), 38));

        assert!(!market.remove_preferences(&prefs(40, 1, 4)));
        assert_eq!(
            market.preferences(40, Root::repeat_byte(1)),
            Some(held.clone())
        );

        assert!(market.remove_preferences(&held));
        assert_eq!(market.preferences(40, Root::repeat_byte(1)), None);
        assert_eq!(
            market.preferences(40, Root::repeat_byte(2)),
            Some(other_key)
        );
        assert!(!market.remove_preferences(&held));
        assert!(market.record_preferences(prefs(40, 1, 4), 38));
    }

    /// Every proposer on the network gossips its preferences, so only a
    /// submission to this node marks them, and only the message held.
    #[test]
    fn only_submitted_preferences_are_marked_as_this_nodes() {
        let market = BuilderMarket::default();
        let (gossiped, submitted) = (prefs(40, 1, 3), prefs(41, 2, 4));
        assert!(market.record_preferences(gossiped, 38));
        assert!(!market.note_preferences_submitted(&submitted), "not held");
        assert!(market.record_preferences(submitted.clone(), 38));
        assert!(!market.any_preferences_submitted(41));

        assert!(!market.note_preferences_submitted(&prefs(41, 2, 5)));
        assert!(!market.preferences_submitted(41, Root::repeat_byte(2)));
        assert!(market.note_preferences_submitted(&submitted));
        assert!(market.preferences_submitted(41, Root::repeat_byte(2)));
        assert!(!market.preferences_submitted(41, Root::repeat_byte(1)));
        assert!(!market.preferences_submitted(40, Root::repeat_byte(1)));
        assert!(market.any_preferences_submitted(41));
        assert!(!market.any_preferences_submitted(40));
        assert!(!market.any_preferences_submitted(42));

        // Taken back, the mark goes with them.
        assert!(market.remove_preferences(&submitted));
        assert!(market.record_preferences(submitted, 38));
        assert!(!market.any_preferences_submitted(41));
    }

    #[test]
    fn preferences_are_listed_by_slot_and_dependent_root() {
        let market = BuilderMarket::default();
        let (a, b, c) = (prefs(40, 1, 3), prefs(40, 2, 4), prefs(41, 1, 5));
        for signed in [&c, &b, &a] {
            assert!(market.record_preferences(signed.clone(), 38));
        }
        assert_eq!(
            market.preferences_matching(None, None),
            vec![a.clone(), b.clone(), c.clone()]
        );
        assert_eq!(
            market.preferences_matching(Some(40), None),
            vec![a.clone(), b.clone()]
        );
        assert_eq!(
            market.preferences_matching(None, Some(Root::repeat_byte(1))),
            vec![a.clone(), c]
        );
        assert_eq!(
            market.preferences_matching(Some(40), Some(Root::repeat_byte(2))),
            vec![b]
        );
        assert!(market.preferences_matching(Some(42), None).is_empty());
    }

    #[test]
    fn preferences_prune_by_proposal_slot() {
        let market = BuilderMarket::default();
        assert!(market.record_preferences(prefs(40, 1, 3), 38));
        assert!(market.record_preferences(prefs(41, 1, 3), 41));
        assert!(market.preferences(40, Root::repeat_byte(1)).is_none());
        assert!(market.preferences(41, Root::repeat_byte(1)).is_some());
        market.prune_preferences_before(42);
        assert!(market.preferences(41, Root::repeat_byte(1)).is_none());
    }

    #[test]
    fn preferences_over_the_cap_evict_the_lowest_slot() {
        let market = BuilderMarket::default();
        for slot in 0..MAX_PREFERENCES as u64 {
            assert!(market.record_preferences(prefs(100 + slot, 1, 3), 0));
        }
        let high = 100 + MAX_PREFERENCES as u64;
        assert!(market.record_preferences(prefs(high, 1, 3), 0));
        assert!(market.preferences(100, Root::repeat_byte(1)).is_none());
        assert!(market.preferences(101, Root::repeat_byte(1)).is_some());
        // A message below everything held is itself the one dropped.
        assert!(!market.record_preferences(prefs(50, 1, 3), 0));
    }

    #[test]
    fn an_owed_publish_is_remembered_until_one_goes_out() {
        let market = BuilderMarket::default();
        let held = prefs(40, 1, 3);
        assert!(market.record_preferences(held.clone(), 38));
        assert!(
            !market.preferences_publish_owed(&held),
            "recorded as published"
        );

        market.record_preferences_publish(&held, true);
        assert!(market.preferences_publish_owed(&held));
        // Only the held message itself: other preferences for its key are not.
        let mut other = held.clone();
        other.message.fee_recipient = ExecutionAddress::repeat_byte(9);
        assert!(!market.preferences_publish_owed(&other));
        market.record_preferences_publish(&other, false);
        assert!(market.preferences_publish_owed(&held));

        market.record_preferences_publish(&held, false);
        assert!(!market.preferences_publish_owed(&held));

        // A publish outcome for preferences not held records nothing.
        let unheld = prefs(41, 1, 3);
        market.record_preferences_publish(&unheld, true);
        assert!(!market.preferences_publish_owed(&unheld));
        assert!(market.preferences(41, Root::repeat_byte(1)).is_none());
    }

    /// Owed are the preferences whose publish failed and whose slot is still
    /// ahead: a slot that has started is stale, and one that went out is not
    /// owed anything.
    #[test]
    fn preferences_owed_a_publish_are_the_owed_ones_still_ahead() {
        let market = BuilderMarket::default();
        let started = prefs(40, 1, 3);
        let current = prefs(41, 1, 3);
        let ahead = prefs(42, 1, 3);
        let other_root = prefs(42, 2, 3);
        let delivered = prefs(43, 1, 3);
        for signed in [&started, &current, &ahead, &other_root, &delivered] {
            assert!(market.record_preferences(signed.clone(), 40));
        }
        for signed in [&started, &current, &ahead, &other_root] {
            market.record_preferences_publish(signed, true);
        }

        assert_eq!(
            market.preferences_owed_a_publish(41),
            vec![ahead.clone(), other_root.clone()]
        );
        assert_eq!(
            market.preferences_owed_a_publish(39),
            vec![started, current, ahead, other_root]
        );
        assert!(market.preferences_owed_a_publish(43).is_empty());
    }

    #[test]
    fn a_revealed_payload_is_known_with_its_exits() {
        let market = BuilderMarket::default();
        let pubkey = BlsPubkey([7; 48]);
        let source = ExecutionAddress::repeat_byte(9);
        let envelope = envelope_with_gas_limit(
            hash(5),
            36_000_000,
            Root::repeat_byte(4),
            vec![(pubkey, source)],
        );
        assert!(market.known_payload(hash(5)).is_none());
        market.record_execution_payload(&envelope);
        assert_eq!(
            market.known_payload(hash(5)),
            Some(KnownPayload {
                gas_limit: 36_000_000,
                beacon_block_root: Root::repeat_byte(4),
                builder_exits: vec![(pubkey, source)],
            })
        );
    }

    #[test]
    fn known_payloads_are_a_bounded_lru() {
        let market = BuilderMarket::default();
        let capacity = KNOWN_PAYLOADS_CAPACITY.get();
        for index in 0..capacity {
            let mut block_hash = ExecutionBlockHash::ZERO;
            block_hash.0[..8].copy_from_slice(&(index as u64).to_le_bytes());
            market.record_execution_payload(&envelope_with_gas_limit(
                block_hash,
                1,
                Root::ZERO,
                vec![],
            ));
        }
        let mut first = ExecutionBlockHash::ZERO;
        first.0[..8].copy_from_slice(&0u64.to_le_bytes());
        // Touch the oldest so the second becomes the least recently used.
        assert!(market.known_payload(first).is_some());
        market.record_execution_payload(&envelope_with_gas_limit(
            hash(0xff),
            1,
            Root::ZERO,
            vec![],
        ));
        let mut second = ExecutionBlockHash::ZERO;
        second.0[..8].copy_from_slice(&1u64.to_le_bytes());
        assert!(market.known_payload(first).is_some());
        assert!(market.known_payload(second).is_none());
    }
}
