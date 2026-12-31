//! The `cl-attestation` profile (`spec/cl-attestation.md`): individual
//! attestation publication and receipt timing, and the effective attestation
//! subnet subscription history.
//!
//! Its own `eth.cl.context` covers the one object kind `single_attestation`,
//! with the sampling policy every publication and receipt is filtered by
//! ([`Sampling`], `--telemetry-attestation-slots`). Receipts keep a pool of
//! their own ([`RECEIPT_WINDOW_SLOTS`], [`MAX_TRACKED_RECEIPTS`]) under a lock
//! no block or envelope hook takes, so vote traffic never contends with the
//! `cl` profile's state. Publications share the process's pending-summary
//! budget with the `cl` profile ([`super::cl::MAX_TRACKED`]).
//!
//! Subscription history (`eth.cl.attestation_subscription`) is captured on
//! the swarm adapter's task, the owner of the gossipsub topic set: one stream
//! per fork digest, sequenced from zero at a snapshot of the actual
//! membership, with each accepted single-subnet change, a snapshot at the
//! first capture opportunity of every epoch, and a recovery snapshot after
//! any record the exporter could not take. A digest the transport holds no
//! topic under any more ends its coverage with a gap in its sequence, so one
//! joined again starts from a fresh snapshot. Sampling never applies to it.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex, MutexGuard, TryLockError,
        atomic::{AtomicU64, Ordering},
    },
};

use serde_json::{Value, json};

use super::{
    ContextChain, Event, LossReason, Profile, Recorder, Stamp, cl, global, hex, missing,
    publication::{Handoff, Publication},
    votes::{self, Observed},
};

pub use super::votes::{MAX_SLOTS_PER_EPOCH, Sampling, parse_slot_positions};

/// First-observation window of a vote receipt, in receiver slots.
pub const RECEIPT_WINDOW_SLOTS: u64 = 4;
/// Retained vote receipt keys, recovery markers included.
pub const MAX_TRACKED_RECEIPTS: usize = 16_384;
/// The option that sets this profile's sampling policy.
pub const SLOTS_OPTION: &str = "--telemetry-attestation-slots";

/// Whether the attestation profile's hooks emit.
#[inline]
pub fn is_enabled() -> bool {
    super::is_enabled(Profile::Attestation)
}

fn recorder() -> Option<&'static Arc<Recorder>> {
    global(Profile::Attestation)
}

// ---------------------------------------------------------------------------
// Vote identity
// ---------------------------------------------------------------------------

/// A signed individual vote's decoded identity: claims until validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vote {
    pub slot: u64,
    pub beacon_block_root: [u8; 32],
    /// The outer `committee_index`.
    pub committee_index: u64,
    /// The outer `attester_index`.
    pub attester_index: u64,
}

impl Vote {
    fn to_json(self, fork_digest: Option<[u8; 4]>, signed_vote_root: [u8; 32]) -> Value {
        json!({
            "kind": "single_attestation",
            "fork_digest": fork_digest.map_or_else(|| missing("not_exposed"), |digest| json!(hex(&digest))),
            "slot": self.slot,
            "committee_index": self.committee_index.to_string(),
            "attester_index": self.attester_index.to_string(),
            "beacon_block_root": hex(&self.beacon_block_root),
            "signed_vote_root": hex(&signed_vote_root),
        })
    }
}

/// One gossip delivery of a vote: when it was read at ingress and the route
/// it came by.
#[derive(Clone, Copy, Debug)]
pub struct Delivery<'a> {
    /// The paired reading taken at the delivery's ingress.
    pub received: Stamp,
    pub topic: &'a str,
    pub gossip_id: &'a [u8],
    /// The topic's fork digest, which selected the decoder.
    pub fork_digest: [u8; 4],
    /// The topic's subnet.
    pub subnet: u64,
}

// ---------------------------------------------------------------------------
// Receipt pool
// ---------------------------------------------------------------------------

/// A receipt key: the observed route and the stack's message ID. The route
/// (topic and subnet) is part of the key, so a delivery on a wrong subnet
/// cannot suppress one on the expected subnet.
type ReceiptKey = (String, Vec<u8>, u64);

/// The attestation profile's first-receipt pool.
type Pool = votes::Pool<ReceiptKey, MAX_TRACKED_RECEIPTS, RECEIPT_WINDOW_SLOTS>;

// ---------------------------------------------------------------------------
// Subscription streams
// ---------------------------------------------------------------------------

/// One fork digest's subscription history.
struct Stream {
    /// The next `subscription_seq` to assign.
    next_seq: u64,
    /// The membership the stream's records established, while continuous.
    members: BTreeSet<u64>,
    /// A record was lost (or never taken): the next capture is a recovery
    /// snapshot.
    needs_snapshot: bool,
    /// The transport held topics under the digest at the last capture.
    active: bool,
}

impl Stream {
    /// Continuity cannot be proved past this point: skip one sequence number,
    /// so the history shows the gap, and take the next capture as a snapshot.
    fn break_continuity(&mut self) {
        self.next_seq = self.next_seq.saturating_add(1);
        self.needs_snapshot = true;
    }
}

/// Every stream this process opened, by fork digest. A stream is never
/// dropped: a digest joined again continues its sequence (from a snapshot),
/// since one `(process, context, fork_digest)` scope never reuses a
/// `subscription_seq`. Bounded by the handful of digests a process holds.
#[derive(Default)]
struct Subscriptions {
    streams: BTreeMap<[u8; 4], Stream>,
}

/// No periodic snapshot taken yet.
const NO_EPOCH: u64 = u64::MAX;

/// The attestation profile's state, owned by its recorder.
pub(crate) struct Tracker {
    sampling: Option<Sampling>,
    pool: Mutex<Pool>,
    loss_until: AtomicU64,
    subscriptions: Mutex<Subscriptions>,
    /// The receiver epoch of the latest periodic snapshot ([`NO_EPOCH`]
    /// before the first), read without a lock at every capture opportunity.
    last_epoch: AtomicU64,
}

impl Tracker {
    pub(crate) fn new(sampling: Option<Sampling>) -> Self {
        Self {
            sampling,
            pool: Mutex::default(),
            loss_until: AtomicU64::new(0),
            subscriptions: Mutex::default(),
            last_epoch: AtomicU64::new(NO_EPOCH),
        }
    }

    fn try_pool(&self) -> Option<MutexGuard<'_, Pool>> {
        match self.pool.try_lock() {
            Ok(pool) => Some(pool),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// The subscription state, held only by the swarm adapter's task.
    fn subscriptions(&self) -> MutexGuard<'_, Subscriptions> {
        self.subscriptions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Why a subscription snapshot is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotCause {
    /// The capture started (process start).
    Start,
    /// The first capture opportunity of a receiver epoch.
    Epoch,
}

impl Recorder {
    /// Whether a vote for `slot` is in the sampling policy.
    pub fn attestation_measures(&self, slot: u64) -> bool {
        self.attestation
            .sampling
            .as_ref()
            .is_some_and(|sampling| sampling.measures(slot))
    }

    /// Record a gossip delivery of a signed individual vote, read at
    /// `received` (the delivery's ingress, before decompression and decode):
    /// emit its first observation's receipt on `subnet`'s route. Called once
    /// the existing decode has exposed the vote's fields; `signed_vote_root`
    /// runs only for a receipt that is emitted.
    pub fn attestation_received(
        &self,
        delivery: Delivery<'_>,
        vote: Vote,
        signed_vote_root: impl FnOnce() -> [u8; 32],
    ) {
        let Delivery {
            received,
            topic,
            gossip_id,
            fork_digest,
            subnet,
        } = delivery;
        // Sampling first: nothing below runs for an unmeasured vote.
        if !self.attestation_measures(vote.slot) {
            return;
        }
        let point = self.point_at(received);
        let slot = self.receiver_slot_at(&point);
        let Some(mut pool) = self.attestation.try_pool() else {
            self.attestation
                .loss_until
                .fetch_max(slot.saturating_add(RECEIPT_WINDOW_SLOTS), Ordering::Relaxed);
            self.record_observation_losses(Event::ClObjectReceived, LossReason::Contention, 1);
            return;
        };
        pool.retire(slot);
        let key = (topic.to_owned(), gossip_id.to_vec(), subnet);
        let observed = pool.observe(&self.attestation.loss_until, key, slot);
        drop(pool);
        match observed {
            Observed::New => {
                let data = json!({
                    "receipt": self.reference(),
                    "object_kind": "single_attestation",
                    "message": { "topic": topic, "gossip_id": hex(gossip_id) },
                    "source": "gossip",
                    "received": point,
                    "object": vote.to_json(Some(fork_digest), signed_vote_root()),
                    "attestation_subnet": subnet,
                });
                self.emit(Event::ClObjectReceived, Profile::Attestation, &point, data);
            }
            Observed::TrackingLost => {
                self.record_observation_losses(Event::ClObjectReceived, LossReason::Capacity, 1);
            }
            Observed::Withheld => {
                self.record_observation_losses(Event::ClObjectReceived, LossReason::Withheld, 1);
            }
            Observed::Bound => {}
        }
    }

    /// Open the publication of a signed individual vote handed in through the
    /// Beacon API, read now, routed to `subnet`. `None` for a vote outside
    /// the sampling policy (decided before any other work) or when the
    /// pending-summary budget is spent. Its fork digest is recorded once the
    /// p2p actor chooses the topic.
    pub fn attestation_publication(
        self: &Arc<Self>,
        vote: Vote,
        subnet: u64,
        signed_vote_root: impl FnOnce() -> [u8; 32],
    ) -> Option<Publication> {
        if !self.attestation_measures(vote.slot) {
            return None;
        }
        let handoff = self.point();
        Publication::open(
            self,
            Profile::Attestation,
            "single_attestation",
            vote.to_json(None, signed_vote_root()),
            Some(subnet),
            self.submission_role(),
            handoff,
        )
    }

    /// Emit one subscription record for `digest`'s stream, assigning its
    /// sequence at capture. A record the exporter does not take leaves a gap
    /// and schedules a recovery snapshot.
    fn subscription_record(
        &self,
        stream: &mut Stream,
        digest: [u8; 4],
        operation: &str,
        subnets: Vec<u64>,
        at: &super::Point,
    ) {
        let seq = stream.next_seq;
        stream.next_seq = seq.saturating_add(1);
        let data = json!({
            "fork_digest": hex(&digest),
            "subscription_seq": seq,
            "operation": operation,
            "subnets": subnets,
            "observed": at,
        });
        if !self.emit(
            Event::ClAttestationSubscription,
            Profile::Attestation,
            at,
            data,
        ) {
            stream.needs_snapshot = true;
        }
    }

    /// Snapshot the effective membership of every fork digest the
    /// transport holds topics under, `sets` (read from the transport at
    /// `at`). A digest that holds none is not tracked, and takes no record.
    pub fn attestation_subscription_snapshot(
        &self,
        sets: &BTreeMap<[u8; 4], BTreeSet<u64>>,
        at: Stamp,
        cause: SnapshotCause,
    ) {
        let point = self.point_at(at);
        if matches!(cause, SnapshotCause::Start | SnapshotCause::Epoch) {
            self.attestation
                .last_epoch
                .store(self.receiver_epoch(&point), Ordering::Relaxed);
        }
        let mut subscriptions = self.attestation.subscriptions();
        // A digest no longer held is no longer covered: what it does until it
        // is joined again is not this history's to claim.
        for (digest, stream) in &mut subscriptions.streams {
            if stream.active && !sets.contains_key(digest) {
                stream.active = false;
                stream.break_continuity();
            }
        }
        for (digest, members) in sets {
            let stream = subscriptions.streams.entry(*digest).or_insert(Stream {
                next_seq: 0,
                members: BTreeSet::new(),
                needs_snapshot: true,
                active: true,
            });
            stream.active = true;
            if !stream.needs_snapshot && stream.members != *members {
                self.subscription_diverged(stream);
            }
            self.subscription_resync(stream, *digest, members, &point);
        }
    }

    /// The transport's membership is not what `stream`'s records add up to: a
    /// change went unobserved.
    fn subscription_diverged(&self, stream: &mut Stream) {
        stream.break_continuity();
        self.record_observation_losses(Event::ClAttestationSubscription, LossReason::Other, 1);
    }

    /// Snapshot `members`, the digest's actual membership.
    fn subscription_resync(
        &self,
        stream: &mut Stream,
        digest: [u8; 4],
        members: &BTreeSet<u64>,
        at: &super::Point,
    ) {
        stream.members.clone_from(members);
        stream.needs_snapshot = false;
        let subnets = members.iter().copied().collect();
        self.subscription_record(stream, digest, "snapshot", subnets, at);
    }

    /// Whether the receiver has entered an epoch with no periodic snapshot
    /// yet: the caller then reads the membership and snapshots it.
    pub fn attestation_snapshot_due(&self, now: Stamp) -> bool {
        let Some(sampling) = &self.attestation.sampling else {
            return false;
        };
        let slot = self.clock.slot_at(
            now.wall
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos()),
        );
        let epoch = slot / sampling.slots_per_epoch();
        let last = self.attestation.last_epoch.load(Ordering::Relaxed);
        last == NO_EPOCH || epoch > last
    }

    fn receiver_epoch(&self, at: &super::Point) -> u64 {
        let slots_per_epoch = self
            .attestation
            .sampling
            .as_ref()
            .map_or(1, Sampling::slots_per_epoch);
        self.receiver_slot_at(at) / slots_per_epoch
    }

    /// An accepted transport transition of one attestation subnet under
    /// `digest`, observed at `at`: `members` is the digest's whole effective
    /// set after it. A stream that starts here is opened with a snapshot of
    /// the set before the change, and a stream owing a recovery snapshot
    /// takes one of the set after it instead of the change record.
    pub fn attestation_subscription_changed(
        &self,
        digest: [u8; 4],
        subnet: u64,
        subscribed: bool,
        members: &BTreeSet<u64>,
        at: Stamp,
    ) {
        let point = self.point_at(at);
        let mut subscriptions = self.attestation.subscriptions();
        let stream = match subscriptions.streams.entry(digest) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let mut before = members.clone();
                if subscribed {
                    before.remove(&subnet);
                } else {
                    before.insert(subnet);
                }
                let stream = entry.insert(Stream {
                    next_seq: 0,
                    members: before.clone(),
                    needs_snapshot: false,
                    active: true,
                });
                self.subscription_record(
                    stream,
                    digest,
                    "snapshot",
                    before.into_iter().collect(),
                    &point,
                );
                stream
            }
        };
        stream.active = true;
        if stream.needs_snapshot {
            self.subscription_resync(stream, digest, members, &point);
            return;
        }
        let (operation, changed) = if subscribed {
            ("subscribe", stream.members.insert(subnet))
        } else {
            ("unsubscribe", stream.members.remove(&subnet))
        };
        // A delta is contiguous only if it takes the recorded set to the one
        // the transport now holds: a change it does not account for went
        // unobserved, so the history gets a gap and a snapshot instead of a
        // delta that replays to the wrong set.
        if !changed || stream.members != *members {
            self.subscription_diverged(stream);
            self.subscription_resync(stream, digest, members, &point);
            return;
        }
        self.subscription_record(stream, digest, operation, vec![subnet], &point);
    }
}

// ---------------------------------------------------------------------------
// Process-wide hooks (the installed recorder)
// ---------------------------------------------------------------------------

/// Whether a vote for `slot` is measured by the installed recorder: the
/// cheap check a hook runs before any telemetry-only work.
#[inline]
pub fn measures(slot: u64) -> bool {
    recorder().is_some_and(|recorder| recorder.attestation_measures(slot))
}

/// [`Recorder::attestation_received`] on the installed recorder.
pub fn received(delivery: Delivery<'_>, vote: Vote, signed_vote_root: impl FnOnce() -> [u8; 32]) {
    if let Some(recorder) = recorder() {
        recorder.attestation_received(delivery, vote, signed_vote_root);
    }
}

/// [`Recorder::attestation_publication`] on the installed recorder, to travel
/// with the vote.
pub fn publication(
    vote: Vote,
    subnet: u64,
    signed_vote_root: impl FnOnce() -> [u8; 32],
) -> Option<Handoff> {
    recorder()?
        .attestation_publication(vote, subnet, signed_vote_root)
        .map(Handoff::new)
}

/// [`Recorder::attestation_subscription_snapshot`] on the installed recorder.
pub fn subscription_snapshot(
    sets: &BTreeMap<[u8; 4], BTreeSet<u64>>,
    at: Stamp,
    cause: SnapshotCause,
) {
    if let Some(recorder) = recorder() {
        recorder.attestation_subscription_snapshot(sets, at, cause);
    }
}

/// [`Recorder::attestation_snapshot_due`] on the installed recorder.
pub fn snapshot_due(now: Stamp) -> bool {
    recorder().is_some_and(|recorder| recorder.attestation_snapshot_due(now))
}

/// [`Recorder::attestation_subscription_changed`] on the installed recorder.
pub fn subscription_changed(
    digest: [u8; 4],
    subnet: u64,
    subscribed: bool,
    members: &BTreeSet<u64>,
    at: Stamp,
) {
    if let Some(recorder) = recorder() {
        recorder.attestation_subscription_changed(digest, subnet, subscribed, members, at);
    }
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

/// The `eth.cl.context` payload of the attestation profile.
pub fn context_data(chain: &ContextChain, sampling: &Sampling) -> Value {
    use cl::hook;
    json!({
        "chain": chain.chain_json(),
        "client_revision": chain.client_revision,
        "instrumentation_revision": cl::INSTRUMENTATION_REVISION,
        "protocol": "gossipsub",
        "protocol_variant": "control",
        "gossip_id_rule": cl::GOSSIP_ID_RULE,
        "deployment_ref": chain.deployment_ref,
        "clock": ContextChain::clock_json(),
        "coverage": [{
            "object_kind": "single_attestation",
            "hooks": {
                "handoff": hook("available", hooks::HANDOFF),
                "network_result": hook("available", hooks::NETWORK_RESULT),
                "receipt": hook("available", hooks::RECEIPT),
                "decode": hook("not_exposed", hooks::DECODE),
                "validation": hook("not_exposed", hooks::VALIDATION),
                "import": hook("not_applicable", hooks::NOT_APPLICABLE),
                "payload_available": hook("not_applicable", hooks::NOT_APPLICABLE),
                "execution_validation": hook("not_applicable", hooks::NOT_APPLICABLE),
            },
            "receipt_after_decompression": "yes",
            "receipt_after_deduplication": "yes",
            "receipt_after_validation_queue": "no",
            "receive_sources": ["gossip"],
            "publication_roles": ["api_submission", "originator"],
            "receipt_identity": "gossip_id",
        }],
        "limits": {
            "dedup_slots": RECEIPT_WINDOW_SLOTS,
            "max_tracked_receipts": MAX_TRACKED_RECEIPTS,
            "summary_timeout_slots": super::SUMMARY_TIMEOUT_SLOTS,
        },
        "attestation_sampling": sampling.to_json(),
        "attestation_subscriptions": hook("available", hooks::SUBSCRIPTIONS),
    })
}

pub(crate) mod hooks {
    pub(crate) const HANDOFF: &str = "ethlambda_rpc::beacon::pool (POST /eth/v2/beacon/pool/attestations): each signed SingleAttestation the API accepted, at a PQ slot (post_pq_attestations) when it still owes a publication (single_attestation pool claim_publish), at an earlier one (post_pool_attestations) always, read right before it is handed to the p2p actor, so before that actor's mailbox, the topic choice, SSZ encoding, snappy compression and the swarm command channel. The subnet is the one the API computed for the vote; the fork digest is recorded when the p2p actor chooses the topic. Role api_submission: the API caller's provenance is unknown; originator, origin configured_producer, for a node whose operator set the resource attribute eth.cl.producer.ref. Only votes whose data.slot is in attestation_sampling are captured, decided before any other telemetry work; signed_vote_root is then computed from the complete vote. A vote the stopped p2p actor's mailbox refuses closes as failed/shutdown at stage local.";
    pub(crate) const NETWORK_RESULT: &str = "ethlambda_p2p::swarm_adapter, SwarmCommand::PublishMeasured: invoked immediately before rust-libp2p gossipsub::Behaviour::publish on beacon_attestation_{subnet}, the result at its synchronous return: Ok(id) -> accepted with the returned message ID; Duplicate -> duplicate_suppressed/duplicate; NoPeersSubscribedToTopic -> failed/no_peers; AllQueuesFull -> failed/queue_full; MessageTooLarge, SigningError, TransformFailed -> failed/encode_error; other -> failed/other (no message ID on an error). A closed swarm command channel before the call -> failed/shutdown at stage local. Ok is no evidence of transmission or receipt.";
    pub(crate) const RECEIPT: &str = "ethlambda_p2p::gossipsub::handle_gossip_message: the paired clock is read at the first application delivery of a complete beacon_attestation_{subnet} gossip message to the p2p actor, before the handler's snappy decompression, SSZ decode and every gossip rule (so before any validation and before any aggregator-only filter). rust-libp2p gossipsub has already computed the message ID (decompressing the payload) and dropped duplicate IDs. The record is built from that carried reading once the existing SSZ decode (gossipsub::triage_attestation) exposes the vote, so a delivery that fails decompression or decode emits nothing. The vote's data.slot decides sampling before any key reservation or hashing; the key is the topic (with its subnet), the message ID and the observed subnet, in a 4-slot, 16,384-key pool of its own. signed_vote_root is computed from the complete SingleAttestation only for an emitted receipt.";
    pub(crate) const DECODE: &str = "Not timed in this profile: the receipt's reading precedes the handler's snappy decompression and the SSZ decode in gossipsub::triage_attestation, and no processing summary records their duration.";
    pub(crate) const VALIDATION: &str = "Not timed in this profile: validation (gossip::pq_attestation cheap and stateful rules, XMSS signature on a blocking thread) follows the receipt and has no processing summary here.";
    pub(crate) const NOT_APPLICABLE: &str =
        "An individual attestation has no corresponding operation.";
    pub(crate) const SUBSCRIPTIONS: &str = "ethlambda_p2p::swarm_adapter, on the task that owns the gossipsub behaviour: a snapshot of every fork digest's subscribed beacon_attestation_{subnet} topics (gossipsub topics) when the adapter starts, at the first swarm event or command of each receiver epoch, and after any record the exporter did not take; a subscribe or unsubscribe record only after gossipsub::Behaviour::subscribe returned Ok(true) or unsubscribe returned true (a no-op, a refused or failed call, a duty request or an ENR advertisement records nothing). One stream per fork digest, subscription_seq from zero, overlapping digests independent. A digest with no topic left at an epoch's snapshot ends its coverage: its sequence skips one number, and a digest joined again starts from a fresh snapshot. A membership the records do not add up to skips one too, counts a loss and takes a snapshot.";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_descriptions_fit_the_schema() {
        for text in [
            hooks::HANDOFF,
            hooks::NETWORK_RESULT,
            hooks::RECEIPT,
            hooks::DECODE,
            hooks::VALIDATION,
            hooks::NOT_APPLICABLE,
            hooks::SUBSCRIPTIONS,
        ] {
            assert!(!text.is_empty() && text.len() <= 2048, "{}", text.len());
        }
    }

    #[test]
    fn a_wrong_route_keeps_its_own_first_observation() {
        let mut pool = Pool::default();
        let loss = AtomicU64::new(0);
        let right = (
            "/eth2/01020304/beacon_attestation_0/ssz_snappy".to_owned(),
            vec![1],
            0,
        );
        let wrong = (
            "/eth2/01020304/beacon_attestation_1/ssz_snappy".to_owned(),
            vec![1],
            1,
        );
        assert!(matches!(pool.observe(&loss, wrong, 260), Observed::New));
        assert!(matches!(
            pool.observe(&loss, right.clone(), 260),
            Observed::New
        ));
        assert!(matches!(
            pool.observe(&loss, right.clone(), 263),
            Observed::Bound
        ));
        // The window is four slots.
        pool.retire(264);
        assert!(matches!(pool.observe(&loss, right, 264), Observed::New));
    }

    #[test]
    fn a_full_pool_loses_tracking_and_withholds_until_its_horizon() {
        let mut pool = Pool::default();
        let loss = AtomicU64::new(0);
        for i in 0..MAX_TRACKED_RECEIPTS {
            let key = ("t".to_owned(), (i as u64).to_le_bytes().to_vec(), 0);
            assert!(matches!(pool.observe(&loss, key, 261), Observed::New));
        }
        let key = ("t".to_owned(), vec![0xff; 9], 0);
        assert!(matches!(
            pool.observe(&loss, key.clone(), 261),
            Observed::TrackingLost
        ));
        assert_eq!(loss.load(Ordering::Relaxed), 265);
        pool.retire(265);
        assert!(pool.observations.is_empty());
        // Past the horizon, a new key is a first observation again.
        assert!(matches!(pool.observe(&loss, key, 265), Observed::New));
        // A key seen during the loss horizon is withheld, not reported.
        loss.store(300, Ordering::Relaxed);
        let late = ("t".to_owned(), vec![0xee; 9], 0);
        assert!(matches!(pool.observe(&loss, late, 270), Observed::Withheld));
    }
}
