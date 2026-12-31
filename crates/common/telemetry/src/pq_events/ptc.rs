//! The `cl-ptc` profile (`spec/cl-ptc.md`): publication and receipt timing
//! of individual signed payload timeliness committee votes
//! (`PayloadAttestationMessage`, gloas's BLS container or PQ's leanXMSS one).
//!
//! Its own `eth.cl.context` covers the one object kind
//! `payload_attestation_message`, with the sampling policy every publication
//! and receipt is filtered by ([`Sampling`], `--telemetry-ptc-slots`).
//! Receipts keep a pool of their own ([`RECEIPT_WINDOW_SLOTS`],
//! [`MAX_TRACKED_RECEIPTS`]) under a lock no other hook takes, keyed by the
//! full topic and the stack's message ID (`receipt_identity=gossip_id`).
//! Publications share the process's pending-summary budget with the other CL
//! profiles ([`super::cl::MAX_TRACKED`]).

use std::sync::{
    Arc, Mutex, MutexGuard, TryLockError,
    atomic::{AtomicU64, Ordering},
};

use serde_json::{Value, json};

use super::{
    ContextChain, Event, LossReason, Profile, Recorder, Stamp, cl, global, hex, missing,
    publication::{Handoff, Publication},
    votes::{self, Observed},
};

pub use super::votes::Sampling;

/// The object kind of every record of this profile.
pub const KIND: &str = "payload_attestation_message";
/// First-observation window of a vote receipt, in receiver slots.
pub const RECEIPT_WINDOW_SLOTS: u64 = 4;
/// Retained vote receipt keys, recovery markers included.
pub const MAX_TRACKED_RECEIPTS: usize = 4_096;
/// The option that sets this profile's sampling policy.
pub const SLOTS_OPTION: &str = "--telemetry-ptc-slots";

/// Whether the PTC profile's hooks emit.
#[inline]
pub fn is_enabled() -> bool {
    super::is_enabled(Profile::Ptc)
}

fn recorder() -> Option<&'static Arc<Recorder>> {
    global(Profile::Ptc)
}

/// Parse a `--telemetry-ptc-slots` value ([`votes::parse_slot_positions`]).
pub fn parse_slot_positions(value: &str) -> Result<Vec<u64>, String> {
    votes::parse_slot_positions(value)
}

// ---------------------------------------------------------------------------
// Vote identity
// ---------------------------------------------------------------------------

/// A signed PTC vote's decoded identity: claims until validated. The slot,
/// block root and flags are its `PayloadAttestationData`'s, the validator
/// index its outer container's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vote {
    pub slot: u64,
    pub validator_index: u64,
    pub beacon_block_root: [u8; 32],
    pub payload_present: bool,
    pub blob_data_available: bool,
}

impl Vote {
    /// The record's `object`: `fork_digest` is the digest of the encoding
    /// the path selected, not yet known (`not_exposed`) for a publication
    /// whose topic is still to be chosen.
    pub(crate) fn to_json(self, fork_digest: Option<[u8; 4]>, signed_vote_root: [u8; 32]) -> Value {
        json!({
            "kind": KIND,
            "fork_digest": fork_digest.map_or_else(|| missing("not_exposed"), |digest| json!(hex(&digest))),
            "slot": self.slot,
            "validator_index": self.validator_index.to_string(),
            "beacon_block_root": hex(&self.beacon_block_root),
            "payload_present": self.payload_present,
            "blob_data_available": self.blob_data_available,
            "signed_vote_root": hex(&signed_vote_root),
        })
    }
}

/// One gossip delivery of a vote: when it was read at ingress and the
/// message it came in.
#[derive(Clone, Copy, Debug)]
pub struct Delivery<'a> {
    /// The paired reading taken at the delivery's ingress.
    pub received: Stamp,
    pub topic: &'a str,
    pub gossip_id: &'a [u8],
    /// The topic's fork digest, which selected the decoder.
    pub fork_digest: [u8; 4],
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// A receipt key: the full topic and the stack's message ID.
type ReceiptKey = (String, Vec<u8>);

/// The PTC profile's first-receipt pool.
type Pool = votes::Pool<ReceiptKey, MAX_TRACKED_RECEIPTS, RECEIPT_WINDOW_SLOTS>;

/// The PTC profile's state, owned by its recorder.
pub(crate) struct Tracker {
    sampling: Option<Sampling>,
    pool: Mutex<Pool>,
    loss_until: AtomicU64,
}

impl Tracker {
    pub(crate) fn new(sampling: Option<Sampling>) -> Self {
        Self {
            sampling,
            pool: Mutex::default(),
            loss_until: AtomicU64::new(0),
        }
    }

    fn try_pool(&self) -> Option<MutexGuard<'_, Pool>> {
        match self.pool.try_lock() {
            Ok(pool) => Some(pool),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }
}

impl Recorder {
    /// Whether a PTC vote for `slot` is in the sampling policy.
    pub fn ptc_measures(&self, slot: u64) -> bool {
        self.ptc
            .sampling
            .as_ref()
            .is_some_and(|sampling| sampling.measures(slot))
    }

    /// Record a gossip delivery of a signed PTC vote, read at `received`
    /// (the delivery's ingress, before decompression and decode): emit its
    /// first observation's receipt. Called once the existing decode has
    /// exposed the vote's fields; `signed_vote_root` runs only for a receipt
    /// that is emitted.
    pub fn ptc_received(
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
        } = delivery;
        // Sampling first: nothing below runs for an unmeasured vote.
        if !self.ptc_measures(vote.slot) {
            return;
        }
        let point = self.point_at(received);
        let slot = self.receiver_slot_at(&point);
        let Some(mut pool) = self.ptc.try_pool() else {
            self.ptc
                .loss_until
                .fetch_max(slot.saturating_add(RECEIPT_WINDOW_SLOTS), Ordering::Relaxed);
            self.record_observation_losses(Event::ClObjectReceived, LossReason::Contention, 1);
            return;
        };
        pool.retire(slot);
        let key = (topic.to_owned(), gossip_id.to_vec());
        let observed = pool.observe(&self.ptc.loss_until, key, slot);
        drop(pool);
        match observed {
            Observed::New => {
                let data = json!({
                    "receipt": self.reference(),
                    "object_kind": KIND,
                    "message": { "topic": topic, "gossip_id": hex(gossip_id) },
                    "source": "gossip",
                    "received": point,
                    "object": vote.to_json(Some(fork_digest), signed_vote_root()),
                });
                self.emit(Event::ClObjectReceived, Profile::Ptc, &point, data);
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

    /// Open the publication of a signed PTC vote handed in through the
    /// Beacon API, read now. `None` for a vote outside the sampling policy
    /// (decided before any other work) or when the pending-summary budget is
    /// spent. Its fork digest is recorded once the p2p actor chooses the
    /// topic.
    pub fn ptc_publication(
        self: &Arc<Self>,
        vote: Vote,
        signed_vote_root: impl FnOnce() -> [u8; 32],
    ) -> Option<Publication> {
        if !self.ptc_measures(vote.slot) {
            return None;
        }
        let handoff = self.point();
        Publication::open(
            self,
            Profile::Ptc,
            KIND,
            vote.to_json(None, signed_vote_root()),
            None,
            self.submission_role(),
            handoff,
        )
    }
}

// ---------------------------------------------------------------------------
// Process-wide hooks (the installed recorder)
// ---------------------------------------------------------------------------

/// Whether a PTC vote for `slot` is measured by the installed recorder: the
/// cheap check a hook runs before any telemetry-only work.
#[inline]
pub fn measures(slot: u64) -> bool {
    recorder().is_some_and(|recorder| recorder.ptc_measures(slot))
}

/// [`Recorder::ptc_received`] on the installed recorder.
pub fn received(delivery: Delivery<'_>, vote: Vote, signed_vote_root: impl FnOnce() -> [u8; 32]) {
    if let Some(recorder) = recorder() {
        recorder.ptc_received(delivery, vote, signed_vote_root);
    }
}

/// [`Recorder::ptc_publication`] on the installed recorder, to travel with
/// the vote.
pub fn publication(vote: Vote, signed_vote_root: impl FnOnce() -> [u8; 32]) -> Option<Handoff> {
    recorder()?
        .ptc_publication(vote, signed_vote_root)
        .map(Handoff::new)
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

/// The `eth.cl.context` payload of the PTC profile.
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
            "object_kind": KIND,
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
        "ptc_sampling": sampling.to_json(),
    })
}

pub(crate) mod hooks {
    pub(crate) const HANDOFF: &str = "ethlambda_rpc::beacon::ptc::post_pool_payload_attestations (POST /eth/v1/beacon/pool/payload_attestations): each signed PayloadAttestationMessage (PQ's leanXMSS container at a PQ slot, gloas's BLS one at gloas and heze) that passed the gossip checks and whose (slot, validator) claim this request holds in the submission ledger, read right before it is handed to the p2p actor (RpcToP2P::publish_payload_attestation_message), so before that actor's mailbox, the topic choice, SSZ encoding, snappy compression and the swarm adapter's command channel. A vote already published or pooled, or refused, is not handed off. Role api_submission, origin unknown: the API caller's provenance is unknown; originator, origin configured_producer, for a node whose operator set the resource attribute eth.cl.producer.ref. Only votes whose data.slot is in ptc_sampling are captured, decided before any other telemetry work; signed_vote_root is the whole signed message's root the API already computed for its ledger. The fork digest is recorded when the p2p actor chooses the topic. A vote the stopped p2p actor's mailbox refuses closes as failed/shutdown at stage local; one no held fork digest covers as failed/other at stage local, its fork_digest not_exposed; one discarded before publish is invoked as interrupted, or expired past two slots.";
    pub(crate) const NETWORK_RESULT: &str = "ethlambda_p2p::swarm_adapter, SwarmCommand::PublishMeasured: invoked immediately before rust-libp2p gossipsub::Behaviour::publish on payload_attestation_message, the result at its synchronous return: Ok(id) -> accepted with the returned message ID; Duplicate -> duplicate_suppressed/duplicate; NoPeersSubscribedToTopic -> failed/no_peers; AllQueuesFull -> failed/queue_full; MessageTooLarge, SigningError, TransformFailed -> failed/encode_error; other -> failed/other (no message ID on an error). A closed swarm command channel before the call -> failed/shutdown at stage local. A publication still waiting two slots after its handoff when the p2p actor or the swarm adapter takes it closes as expired. Ok is no evidence of transmission or receipt.";
    pub(crate) const RECEIPT: &str = "ethlambda_p2p::gossipsub::handle_gossip_message: the paired clock is read at the first application delivery of a complete payload_attestation_message gossip message from the swarm adapter's event stream to the p2p actor, before the handler's snappy decompression, SSZ decode and every gossip rule, so before any PTC validation; no validation queue precedes it. rust-libp2p gossipsub has already computed the message ID (ethlambda_p2p::compute_message_id, which decompresses the payload) and dropped duplicate IDs. The record is built from that carried reading once the existing SSZ decode in gossipsub::triage_payload_attestation_measured exposes the vote, before gossip::payload_attestation::cheap_checks: a delivery that fails decompression or decode emits nothing, one that later fails validation keeps its receipt. A topic of a fork this node does not follow is answered before decode and emits nothing. The vote's data.slot decides sampling before any key reservation or hashing; the key is the full topic and the message ID, in a 4-slot, 4,096-key pool of its own. signed_vote_root, the hash_tree_root of the whole fork-specific PayloadAttestationMessage, signature included, is computed from the decoded vote only for an emitted receipt. Gossip only: req/resp, Beacon API submissions and this node's own votes are not receipts.";
    pub(crate) const DECODE: &str = "Not timed in this profile: the receipt's reading precedes the handler's snappy decompression and the SSZ decode in gossipsub::triage_payload_attestation_measured, and no processing summary records their duration.";
    pub(crate) const VALIDATION: &str = "Not timed in this profile: validation (gossip::payload_attestation cheap checks on the p2p actor, then the stateful checks with the BLS or leanXMSS signature on a tokio blocking thread behind a validation permit, ethlambda_p2p::beacon::verdict) follows the receipt and has no processing summary here.";
    pub(crate) const NOT_APPLICABLE: &str = "A PTC vote has no corresponding operation.";
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vote() -> Vote {
        Vote {
            slot: 83,
            validator_index: 12_345,
            beacon_block_root: [0x8a; 32],
            payload_present: true,
            blob_data_available: false,
        }
    }

    #[test]
    fn hook_descriptions_fit_the_schema() {
        for text in [
            hooks::HANDOFF,
            hooks::NETWORK_RESULT,
            hooks::RECEIPT,
            hooks::DECODE,
            hooks::VALIDATION,
            hooks::NOT_APPLICABLE,
        ] {
            assert!(!text.is_empty() && text.len() <= 2048, "{}", text.len());
        }
    }

    /// The decoded object in the schema's shape: the validator index as a
    /// canonical decimal string, the flags as booleans, roots and digest as
    /// lowercase `0x` hex, and the digest not exposed until it is chosen.
    #[test]
    fn a_vote_has_the_schema_shape() {
        let root = [0xaf; 32];
        assert_eq!(
            vote().to_json(Some([1, 2, 3, 4]), root),
            json!({
                "kind": "payload_attestation_message",
                "fork_digest": "0x01020304",
                "slot": 83,
                "validator_index": "12345",
                "beacon_block_root": format!("0x{}", "8a".repeat(32)),
                "payload_present": true,
                "blob_data_available": false,
                "signed_vote_root": format!("0x{}", "af".repeat(32)),
            })
        );
        let unrouted = vote().to_json(None, root);
        assert_eq!(unrouted["fork_digest"], json!({ "missing": "not_exposed" }));
        let max = Vote {
            validator_index: u64::MAX,
            ..vote()
        };
        assert_eq!(
            max.to_json(None, root)["validator_index"],
            "18446744073709551615"
        );
    }

    /// One coverage entry for the one kind, the vote profile's limits, the
    /// sampling policy declared even when it is every slot, and none of the
    /// attestation profile's attributes.
    #[test]
    fn the_context_covers_the_vote_kind_alone() {
        let chain = ContextChain {
            genesis_validators_root: [0x11; 32],
            genesis_time: 1_799_999_000,
            slot_duration: std::time::Duration::from_secs(12),
            client_revision: "test".into(),
            deployment_ref: "node-a".into(),
        };
        let every_slot = Sampling::new(32, None).unwrap();
        let data = context_data(&chain, &every_slot);
        let coverage = data["coverage"].as_array().unwrap();
        assert_eq!(coverage.len(), 1);
        let coverage = &coverage[0];
        assert_eq!(coverage["object_kind"], KIND);
        assert_eq!(coverage["receipt_identity"], "gossip_id");
        assert_eq!(coverage["receive_sources"], json!(["gossip"]));
        assert_eq!(
            coverage["publication_roles"],
            json!(["api_submission", "originator"])
        );
        for (hook, status) in [
            ("handoff", "available"),
            ("network_result", "available"),
            ("receipt", "available"),
            ("decode", "not_exposed"),
            ("validation", "not_exposed"),
            ("import", "not_applicable"),
            ("payload_available", "not_applicable"),
            ("execution_validation", "not_applicable"),
        ] {
            assert_eq!(coverage["hooks"][hook]["status"], status, "{hook}");
        }
        assert_eq!(
            data["limits"],
            json!({ "dedup_slots": 4, "max_tracked_receipts": 4096, "summary_timeout_slots": 2 })
        );
        assert_eq!(data["ptc_sampling"]["slots_per_epoch"], 32);
        assert_eq!(
            data["ptc_sampling"]["slot_positions"],
            json!((0..32).collect::<Vec<_>>())
        );
        let object = data.as_object().unwrap();
        assert!(!object.contains_key("attestation_sampling"));
        assert!(!object.contains_key("attestation_subscriptions"));
        assert_eq!(data["gossip_id_rule"], cl::GOSSIP_ID_RULE);

        let some = Sampling::new(32, Some(&[26, 6, 18, 10])).unwrap();
        assert_eq!(
            context_data(&chain, &some)["ptc_sampling"],
            json!({ "slots_per_epoch": 32, "slot_positions": [6, 10, 18, 26] })
        );
    }

    /// The key is the topic and the message ID: another ID is another first
    /// observation, a copy within four slots is not, and the pool holds
    /// 4,096 keys.
    #[test]
    fn receipts_are_first_observations_per_message_for_four_slots() {
        let mut pool = Pool::default();
        let loss = AtomicU64::new(0);
        let topic = "/eth2/01020304/payload_attestation_message/ssz_snappy".to_owned();
        let key = |id: u8| (topic.clone(), vec![id; 20]);
        assert!(matches!(pool.observe(&loss, key(1), 83), Observed::New));
        assert!(matches!(pool.observe(&loss, key(2), 83), Observed::New));
        assert!(matches!(pool.observe(&loss, key(1), 86), Observed::Bound));
        pool.retire(87);
        assert!(matches!(pool.observe(&loss, key(1), 87), Observed::New));

        let mut full = Pool::default();
        for i in 0..MAX_TRACKED_RECEIPTS {
            let key = (topic.clone(), (i as u64).to_le_bytes().to_vec());
            assert!(matches!(full.observe(&loss, key, 86), Observed::New));
        }
        assert!(matches!(
            full.observe(&loss, key(0xff), 86),
            Observed::TrackingLost
        ));
        assert_eq!(loss.load(Ordering::Relaxed), 90);
    }
}
