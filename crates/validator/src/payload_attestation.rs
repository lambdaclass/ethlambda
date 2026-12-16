//! Voting on whether a slot's payload arrived: the payload timeliness
//! committee (PTC) duty that gloas adds.
//!
//! A small committee is drawn each slot, and its members attest to two facts
//! about the block they saw: whether the builder revealed the payload on time
//! (`payload_present`) and whether the blob data was available
//! (`blob_data_available`). The beacon node assembles those facts from its own
//! view, so this client does not judge them: it asks for the data, checks it is
//! about the right slot, signs it and submits it, which is the same division of
//! labour the attestation duty has.
//!
//! # Timing
//!
//! As soon as the node has the slot's payload and its blob data, and no later
//! than `PAYLOAD_ATTESTATION_DUE_BPS` of the slot, three quarters of the way
//! in. The early trigger is the node's `execution_payload_available` event for
//! the slot's block, and it signs only data that says both are there: the
//! block alone never starts the vote (see [`crate::head_monitor`]). Otherwise
//! the vote waits for the deadline, when the node's view of the payload is as
//! complete as it will be. See
//! [`crate::slot_clock::SlotClock::until_payload_attestation`].
//!
//! # No block, no vote
//!
//! A node that knows no block for the slot answers 204. That is not an error
//! and not a vote against the payload: there is nothing to attest to, so
//! nothing is signed. Voting `payload_present = false` for a block this client
//! never saw would be a claim about a block it cannot name.
//!
//! # Optimistic heads
//!
//! The optimistic-sync specification does not name `DOMAIN_PTC_ATTESTER`, and
//! the Beacon API asks for a 503 on the data only while a node syncs. This
//! client withholds the vote over an optimistic head anyway. The fallback does
//! not ask a node whose last sync probe reported syncing or optimistic for the
//! data (see [`crate::beacon_node::health`]), and with no node left to ask,
//! nothing is signed. A node that goes optimistic between its probe and the
//! vote is not caught here; ethlambda's own node refuses the data then.
//!
//! # Duplicates
//!
//! The specification attaches no slashing condition to a PTC vote, but a second,
//! different vote from one member for one slot is equivocation the network
//! penalises in gossip. So the slot is recorded per validator at signing time,
//! the way the attestation guard records, and a duty abandoned between signing
//! and submission is lost rather than re-signed. In memory only: this is not
//! slashing protection, and does not pretend to be.

use std::collections::HashSet;
use std::sync::Arc;

use ethlambda_types::beacon::containers::gloas::{
    PayloadAttestationData, PayloadAttestationMessage,
};
use ethlambda_types::beacon::primitives::{Slot, ValidatorIndex};
use ethlambda_types::beacon::signing::compute_epoch_at_slot;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

use crate::beacon_node::BeaconNodeApi;
use crate::beacon_node::dto::{PtcDutyDto, parse_pubkey};
use crate::error::{Error, Result};
use crate::keys::ValidatorStore;
use crate::performance::{Batch, Duty, Performance};
use crate::signing::{SigningContext, sign_all};

/// How many slots of dedup history are kept. Far more than the one slot a duty
/// is ever owed for; the margin only absorbs a clock that steps back a little.
const HISTORY_SLOTS: u64 = 64;

pub struct PayloadAttestationService<B> {
    beacon_node: Arc<B>,
    context: Arc<SigningContext>,
    /// Which (validator, slot) pairs already produced a signature.
    ///
    /// A `std::sync::Mutex` for the reason the attestation service's guard is:
    /// the critical section is a lookup and an insert with no await inside it.
    done: std::sync::Mutex<HashSet<(ValidatorIndex, Slot)>>,
    /// Where each member's vote outcome is counted. `None` counts nothing.
    performance: Option<Arc<Performance>>,
}

impl<B: BeaconNodeApi> PayloadAttestationService<B> {
    pub fn new(beacon_node: Arc<B>, context: Arc<SigningContext>) -> Self {
        Self {
            beacon_node,
            context,
            done: std::sync::Mutex::new(HashSet::new()),
            performance: None,
        }
    }

    /// Count each vote's outcome per validator in `performance`.
    pub fn with_performance(mut self, performance: Arc<Performance>) -> Self {
        self.performance = Some(performance);
        self
    }

    /// Sign and submit this client's committee votes for `slot`.
    ///
    /// Returns how many votes the node accepted: zero when the node has no
    /// block for the slot, or when every member was already served.
    ///
    /// # Do not retry this call within a slot
    ///
    /// For the reason the attestation duty's is not retried: a second call
    /// fetches the data again, and a head that moved in between would give a
    /// different vote from the same member. The dedup refuses it, so a retry is
    /// merely useless, but callers should not rely on it.
    pub async fn attest(
        &self,
        slot: Slot,
        duties: &[PtcDutyDto],
        store: &RwLock<ValidatorStore>,
    ) -> Result<usize> {
        // Cheap pre-check, so a slot already served, or one whose remaining
        // members doppelganger protection still withholds, costs the node no
        // request.
        if !self.owes_a_vote(slot, duties) {
            return Ok(0);
        }
        let pending = self.pending(slot, duties);
        // Counted from before the data is fetched: a fetch that fails, or one
        // the duty loop drops at the end of the slot (a hung node), counts
        // every pending vote failed.
        let mut outcomes = self.batch(slot, &pending);

        let data = match self.data(slot).await {
            Ok(Some(data)) => data,
            Ok(None) => {
                // Not a failure: there is nothing to vote on, so nothing is
                // counted.
                outcomes.skip_all();
                info!(%slot, "No block known for this slot; not voting on its payload");
                return Ok(0);
            }
            // Every node's last sync probe said syncing or optimistic, so none
            // was asked: see "Optimistic heads" above. Not a failure either:
            // nothing may be signed over such a head.
            Err(Error::BeaconNodeSyncing) => {
                outcomes.skip_all();
                warn!(%slot, "Every beacon node is syncing or on an optimistic head; not voting on this slot's payload");
                return Ok(0);
            }
            Err(err) => return Err(err),
        };
        self.attest_counted(slot, pending, store, data, outcomes)
            .await
    }

    /// What the node says the committee should vote at `slot`, checked to be
    /// about `slot`, with nothing recorded and nothing signed. `None` when the
    /// node knows no block for the slot (204).
    ///
    /// For a caller that must look at the data before committing to it: the
    /// duty loop's early trigger votes only on data that says the payload and
    /// its blob data are there, and otherwise leaves the duty to its deadline
    /// (see [`crate::head_monitor`]).
    pub async fn data(&self, slot: Slot) -> Result<Option<PayloadAttestationData>> {
        let data = self.beacon_node.payload_attestation_data(slot).await?;
        if let Some(data) = &data {
            check_slot(slot, data)?;
        }
        Ok(data)
    }

    /// [`Self::attest`], over `data` already fetched for `slot` with
    /// [`Self::data`] instead of fetching it here.
    pub async fn attest_with(
        &self,
        slot: Slot,
        duties: &[PtcDutyDto],
        store: &RwLock<ValidatorStore>,
        data: PayloadAttestationData,
    ) -> Result<usize> {
        let pending = self.pending(slot, duties);
        if pending.is_empty() {
            return Ok(0);
        }
        let outcomes = self.batch(slot, &pending);
        self.attest_counted(slot, pending, store, data, outcomes)
            .await
    }

    /// Where the `pending` votes' outcomes at `slot` are counted.
    fn batch(&self, slot: Slot, pending: &[&PtcDutyDto]) -> Batch {
        Batch::new(
            self.performance.as_ref(),
            Duty::PayloadAttestation,
            slot,
            pending.iter().map(|duty| duty.validator_index),
        )
    }

    /// Sign and submit the `pending` members' votes on `data`, counting into
    /// `outcomes`, which the caller created for exactly those members before
    /// it fetched `data`. Each vote counts once, published or failed, however
    /// this call ends: an early `?` or the duty loop's deadline counts it
    /// failed.
    async fn attest_counted(
        &self,
        slot: Slot,
        pending: Vec<&PtcDutyDto>,
        store: &RwLock<ValidatorStore>,
        data: PayloadAttestationData,
        mut outcomes: Batch,
    ) -> Result<usize> {
        // Checked again here, having already been checked by the
        // implementation (see `BeaconNodeApi::payload_attestation_data`), for
        // the reason the attestation duty does: the trait is public, and this
        // is the last point before the data becomes a signature.
        check_slot(slot, &data)?;

        // From PQ a leanXMSS signature at the slot's PTC leaf, which
        // `crate::pq` guards against a second message.
        let is_pq = self.context.config().fork_at_epoch(
            ethlambda_types::beacon::signing::compute_epoch_at_slot(slot),
        ) == ethlambda_types::beacon::fork::ForkName::Pq;
        if is_pq {
            return self.attest_pq(slot, &pending, data, outcomes).await;
        }

        // Recorded one by one before anything is signed, so a signature that
        // exists is one the record already knows about; then signed all at
        // once, each within the signing budget.
        let mut to_sign = Vec::with_capacity(pending.len());
        for duty in pending {
            let pubkey = match parse_pubkey(&duty.pubkey) {
                Ok(pubkey) => pubkey,
                Err(err) => {
                    error!(%slot, validator = duty.validator_index, %err, "Duty carried an unreadable pubkey");
                    continue;
                }
            };
            if self.record(duty.validator_index, slot) {
                to_sign.push((duty.validator_index, pubkey));
            }
        }
        let signatures = {
            let _timing = crate::metrics::time_signing();
            sign_all(to_sign.iter().map(|(_, pubkey)| {
                (
                    *pubkey,
                    self.context.sign_payload_attestation(store, pubkey, &data),
                )
            }))
            .await
        };
        let mut messages = Vec::with_capacity(to_sign.len());
        for ((validator_index, _), signature) in to_sign.into_iter().zip(signatures) {
            match signature {
                Ok(signature) => messages.push(PayloadAttestationMessage {
                    validator_index,
                    data,
                    signature,
                }),
                Err(err) => {
                    error!(%slot, validator = validator_index, %err, "Failed to sign payload attestation");
                    crate::metrics::inc_signing_failures();
                }
            }
        }

        if messages.is_empty() {
            return Ok(0);
        }

        let submitted = messages.len();
        // Tagged with the fork of the slot voted in: gloas, or heze, which
        // keeps the container.
        let fork = self
            .context
            .config()
            .fork_at_epoch(compute_epoch_at_slot(slot));
        let published = self
            .beacon_node
            .submit_payload_attestations(fork, &messages)
            .await?;
        let sent: Vec<_> = messages.iter().map(|m| m.validator_index).collect();
        outcomes.submitted(&sent, published);
        if published < submitted {
            warn!(
                %slot,
                published,
                submitted,
                "Some payload attestations in this slot's batch were rejected by the beacon node"
            );
        }
        info!(
            %slot,
            count = published,
            payload_present = data.payload_present,
            blob_data_available = data.blob_data_available,
            "Published payload attestations"
        );
        crate::metrics::inc_payload_attestations_published(published as u64);
        Ok(published)
    }

    /// [`Self::attest`] at a PQ slot, counting into `outcomes` as
    /// [`Self::attest_counted`] does. A member doppelganger protection still
    /// withholds is not counted: a later call for the slot may still serve
    /// it, and counts it then.
    async fn attest_pq(
        &self,
        slot: Slot,
        pending: &[&PtcDutyDto],
        data: ethlambda_types::beacon::containers::gloas::PayloadAttestationData,
        mut outcomes: Batch,
    ) -> Result<usize> {
        let root = self.context.payload_attestation_signing_root(&data);
        let leaf = crate::pq::slot_leaf(slot, crate::pq::LEAF_OFFSET_PTC_ATTESTER);
        let mut owed = Vec::with_capacity(pending.len());
        for duty in pending {
            let pubkey = match parse_pubkey(&duty.pubkey) {
                Ok(pubkey) => pubkey,
                Err(err) => {
                    error!(%slot, validator = duty.validator_index, %err, "Duty carried an unreadable pubkey");
                    continue;
                }
            };
            // `crate::pq` refuses every signature of a key under the
            // doppelganger check; skipped here, not reported as a failure.
            if !self.context.doppelganger_allows(&pubkey) {
                debug!(%slot, validator = duty.validator_index, "Not signing a PQ payload attestation: doppelganger protection has not cleared this validator yet");
                outcomes.skip(duty.validator_index);
                continue;
            }
            if !self.record(duty.validator_index, slot) {
                // Served by another call for the slot, which counts it.
                outcomes.skip(duty.validator_index);
                continue;
            }
            owed.push((
                duty.validator_index,
                crate::pq::SignRequest { pubkey, leaf, root },
            ));
        }
        // Signed together, in parallel off this task.
        let requests = owed.iter().map(|(_, request)| *request).collect();
        let signatures = crate::pq::sign_all(&self.context, requests).await;
        let mut messages = Vec::with_capacity(owed.len());
        for ((validator_index, _), signature) in owed.into_iter().zip(signatures) {
            match signature {
                Ok(signature) => messages.push(
                    ethlambda_types::beacon::containers::pq::PayloadAttestationMessage {
                        validator_index,
                        data,
                        signature,
                    },
                ),
                Err(err) => {
                    error!(%slot, validator = validator_index, %err, "Failed to sign a PQ payload attestation");
                    crate::metrics::inc_signing_failures();
                }
            }
        }
        if messages.is_empty() {
            return Ok(0);
        }
        let submitted = messages.len();
        let published = self
            .beacon_node
            .submit_pq_payload_attestations(&messages)
            .await?;
        let sent: Vec<_> = messages.iter().map(|m| m.validator_index).collect();
        outcomes.submitted(&sent, published);
        if published < submitted {
            warn!(
                %slot,
                published,
                submitted,
                "Some PQ payload attestations in this slot's batch were rejected by the beacon node"
            );
        }
        info!(
            %slot,
            count = published,
            payload_present = data.payload_present,
            "Published PQ payload attestations"
        );
        crate::metrics::inc_payload_attestations_published(published as u64);
        Ok(published)
    }

    /// Whether a member of `duties` has no vote recorded for `slot`: one the
    /// slot's early vote left out, which a later call may still serve.
    pub(crate) fn has_unserved(&self, slot: Slot, duties: &[PtcDutyDto]) -> bool {
        !self.pending(slot, duties).is_empty()
    }

    /// Whether a call now would sign for a member of `duties`: one not yet
    /// served for `slot` that, at a PQ slot, doppelganger protection has
    /// cleared (before PQ the check does not withhold this vote). A duty
    /// whose pubkey does not parse counts, so the call that follows reports
    /// it.
    fn owes_a_vote(&self, slot: Slot, duties: &[PtcDutyDto]) -> bool {
        let is_pq = self.context.config().fork_at_epoch(
            ethlambda_types::beacon::signing::compute_epoch_at_slot(slot),
        ) == ethlambda_types::beacon::fork::ForkName::Pq;
        self.pending(slot, duties).into_iter().any(|duty| {
            !is_pq
                || parse_pubkey(&duty.pubkey)
                    .map_or(true, |pubkey| self.context.doppelganger_allows(&pubkey))
        })
    }

    /// The duties not yet served for `slot`.
    fn pending<'d>(&self, slot: Slot, duties: &'d [PtcDutyDto]) -> Vec<&'d PtcDutyDto> {
        let done = self.lock();
        duties
            .iter()
            .filter(|duty| !done.contains(&(duty.validator_index, slot)))
            .collect()
    }

    /// Record that `validator` is being served for `slot`. `false` when it
    /// already was, or when the record is unusable, which is treated as a
    /// refusal for the reason the other guards' poisoned locks are.
    fn record(&self, validator: ValidatorIndex, slot: Slot) -> bool {
        let Ok(mut done) = self.done.lock() else {
            error!(%slot, "Payload attestation record is poisoned; refusing to sign");
            return false;
        };
        done.retain(|(_, held)| held + HISTORY_SLOTS > slot);
        done.insert((validator, slot))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashSet<(ValidatorIndex, Slot)>> {
        // A poisoned set is still a set: the worst a panic mid-insert could
        // leave is a missing entry, and the signing path re-checks through
        // `record`, which refuses on poison.
        self.done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// `data` is about `slot`, or the node answered a question it was not asked.
fn check_slot(slot: Slot, data: &PayloadAttestationData) -> Result<()> {
    if data.slot != slot {
        return Err(crate::error::Error::InconsistentResponse(format!(
            "requested payload attestation data for slot {slot}, node answered for slot {}",
            data.slot
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon_node::dto::encode_hex;
    use crate::beacon_node::mock::MockBeaconNode;
    use crate::error::Error;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::gloas::PayloadAttestationData;
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::preset::slots_per_epoch;
    use ethlambda_types::beacon::primitives::{BlsPubkey, Root};

    const GLOAS_EPOCH: u64 = 10;

    fn secret() -> [u8; 32] {
        hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
            .expect("valid hex")
            .try_into()
            .expect("32 bytes")
    }

    fn context() -> Arc<SigningContext> {
        Arc::new(SigningContext::new(
            Config::mainnet().with_fork_epoch(ForkName::Gloas, GLOAS_EPOCH),
            Root::ZERO,
        ))
    }

    fn store() -> (RwLock<ValidatorStore>, BlsPubkey) {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        (RwLock::new(store), pubkey)
    }

    fn slot() -> Slot {
        GLOAS_EPOCH * slots_per_epoch() + 4
    }

    fn data(slot: Slot) -> PayloadAttestationData {
        PayloadAttestationData {
            beacon_block_root: Root::repeat_byte(5),
            slot,
            payload_present: true,
            blob_data_available: false,
        }
    }

    fn duty(pubkey: &BlsPubkey, validator_index: u64, slot: Slot) -> PtcDutyDto {
        PtcDutyDto {
            pubkey: encode_hex(&pubkey.0),
            validator_index,
            slot,
        }
    }

    #[tokio::test]
    async fn a_committee_member_signs_and_submits_the_nodes_data() {
        use blst::min_pk::{PublicKey, Signature};

        let (store, pubkey) = store();
        let node = Arc::new(MockBeaconNode::new().with_payload_attestation_data(data(slot())));
        let service = PayloadAttestationService::new(node.clone(), context());

        let published = service
            .attest(slot(), &[duty(&pubkey, 9, slot())], &store)
            .await
            .expect("attests");
        assert_eq!(published, 1);

        let messages = node.submitted_payload_attestations();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].validator_index, 9);
        assert_eq!(messages[0].data, data(slot()));

        // Over the data's root alone, under the PTC domain at the data's epoch.
        let root = context().payload_attestation_signing_root(&messages[0].data);
        let pk = PublicKey::from_bytes(&pubkey.0).expect("valid pubkey");
        let sig = Signature::from_bytes(&messages[0].signature.0).expect("valid signature");
        assert_eq!(
            sig.verify(
                true,
                root.as_slice(),
                b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_",
                &[],
                &pk,
                true
            ),
            blst::BLST_ERROR::BLST_SUCCESS
        );
    }

    /// At PQ a member that doppelganger protection has not cleared signs no
    /// vote, and its duty stays unrecorded. Once cleared, it is served.
    #[tokio::test]
    async fn a_pq_member_waits_for_doppelganger_protection_to_clear_it() {
        crate::pq::open_test_leaf_record();
        let mut pq_secret = secret();
        pq_secret[31] ^= 0x04;
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("pq", &pq_secret).expect("inserts");
        crate::pq::derive_and_register(pubkey, &[44; 32], 0, None);
        let store = RwLock::new(store);
        let doppelganger = Arc::new(crate::doppelganger::Doppelganger::new());
        doppelganger.register(pubkey, 100);
        let config = Config::mainnet().with_fork_epoch(ForkName::Pq, 0);
        let context = Arc::new(
            SigningContext::new(config, Root::ZERO).with_doppelganger(doppelganger.clone()),
        );
        let node = Arc::new(MockBeaconNode::new().with_payload_attestation_data(data(4)));
        let service = PayloadAttestationService::new(node, context);
        let duties = [duty(&pubkey, 9, 4)];

        let published = service.attest(4, &duties, &store).await.expect("skips");
        assert_eq!(published, 0);
        assert_eq!(service.pending(4, &duties).len(), 1, "not recorded");

        // Registered at genesis: cleared at once.
        doppelganger.register(pubkey, 0);
        let published = service.attest(4, &duties, &store).await.expect("attests");
        assert_eq!(published, 1);
    }

    /// A 204 is an ordinary answer: nothing is signed and nothing fails.
    #[tokio::test]
    async fn no_block_for_the_slot_means_no_vote() {
        let (store, pubkey) = store();
        let node = Arc::new(MockBeaconNode::new());
        let service = PayloadAttestationService::new(node.clone(), context());

        let published = service
            .attest(slot(), &[duty(&pubkey, 9, slot())], &store)
            .await
            .expect("a 204 is not an error");
        assert_eq!(published, 0);
        assert_eq!(node.payload_attestation_data_call_count(), 1);
        assert!(node.submitted_payload_attestations().is_empty());
    }

    /// One vote per (validator, slot): the second call neither asks the node
    /// nor signs again.
    #[tokio::test]
    async fn a_member_is_served_once_per_slot() {
        let (store, pubkey) = store();
        let node = Arc::new(MockBeaconNode::new().with_payload_attestation_data(data(slot())));
        let service = PayloadAttestationService::new(node.clone(), context());
        let duties = [duty(&pubkey, 9, slot())];

        service
            .attest(slot(), &duties, &store)
            .await
            .expect("first");
        let again = service
            .attest(slot(), &duties, &store)
            .await
            .expect("second");

        assert_eq!(again, 0);
        assert_eq!(node.submitted_payload_attestations().len(), 1);
        assert_eq!(node.payload_attestation_data_call_count(), 1);
    }

    /// A new slot is a new vote, and a second member of the same slot is
    /// served even after the first.
    #[tokio::test]
    async fn dedup_is_per_validator_and_per_slot() {
        let (store, pubkey) = store();
        let node = Arc::new(MockBeaconNode::new().with_payload_attestation_data(data(slot())));
        let service = PayloadAttestationService::new(node.clone(), context());

        service
            .attest(slot(), &[duty(&pubkey, 9, slot())], &store)
            .await
            .expect("first member");
        service
            .attest(slot(), &[duty(&pubkey, 10, slot())], &store)
            .await
            .expect("second member");
        assert_eq!(node.submitted_payload_attestations().len(), 2);
    }

    /// Data about another slot is never signed.
    #[tokio::test]
    async fn data_for_another_slot_is_rejected() {
        let (store, pubkey) = store();
        let node = Arc::new(MockBeaconNode::new().with_payload_attestation_data(data(slot() - 1)));
        let service = PayloadAttestationService::new(node.clone(), context());

        let err = service
            .attest(slot(), &[duty(&pubkey, 9, slot())], &store)
            .await
            .expect_err("must reject");
        assert!(matches!(err, Error::InconsistentResponse(_)), "got {err:?}");
        assert!(node.submitted_payload_attestations().is_empty());
    }

    #[tokio::test]
    async fn no_duties_asks_the_node_for_nothing() {
        let (store, _) = store();
        let node = Arc::new(MockBeaconNode::new().with_payload_attestation_data(data(slot())));
        let service = PayloadAttestationService::new(node.clone(), context());

        assert_eq!(service.attest(slot(), &[], &store).await.expect("no-op"), 0);
        assert_eq!(node.payload_attestation_data_call_count(), 0);
    }
}
