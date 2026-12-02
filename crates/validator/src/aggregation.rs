//! Folding a committee's votes into one aggregate and publishing it.
//!
//! # What this client does and does not build
//!
//! It does not build the aggregate. The beacon node does, out of the votes it
//! collected on the subnet this client subscribed to, and hands back the best
//! one it has. What this client contributes is the wrapper: which of its
//! validators is publishing, the proof that validator was selected, and a
//! signature over both.
//!
//! That division matters for electra. A gossiped aggregate must cover exactly
//! one committee, even though the container widened to allow more; the
//! multi-committee form exists only on chain, assembled by a block proposer out
//! of several single-committee aggregates. Since this client never constructs
//! an aggregate, it cannot get that wrong.
//!
//! # Why the attestation data comes from the caller
//!
//! The aggregate asked for is the one covering the votes *this client's
//! validators cast*, which means the attestation data they actually signed.
//! Re-fetching it here would ask the beacon node again, and if the head moved
//! in between the answer would be different data, whose aggregate contains none
//! of this client's votes. So the attestation duty hands its data forward, and
//! a slot whose attestation failed is a slot with nothing to aggregate.
//!
//! # None of this is slashable
//!
//! Unlike every other duty here, aggregation signs nothing that can cost stake.
//! The aggregate's own signature belongs to the attesters and was produced by
//! somebody else; the selection proof commits to a slot, not a chain position;
//! and the wrapper signature says only "I collected these". Publishing two
//! different aggregates for one slot is wasteful, not punishable, which is why
//! there is no guard in this module.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use ethlambda_types::beacon::containers::electra;
use ethlambda_types::beacon::containers::gloas;
use ethlambda_types::beacon::containers::shared::AttestationData;
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::primitives::{BlsPubkey, BlsSignature, HashTreeRoot as _, Slot};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use crate::aggregation_selection::selection_for;
use crate::beacon_node::dto::{AttesterDutyDto, parse_pubkey};
use crate::beacon_node::{AggregateKind, BeaconNodeApi, SignedAggregates};
use crate::error::{Error, Result};
use crate::keys::ValidatorStore;
use crate::signing::{AggregateAndProofRef, SigningContext, sign_all};
use crate::slot_clock::SlotClock;

/// An `AggregateAndProof` of either fork, held between building it and
/// signing it.
enum Wrapper {
    Electra(electra::AggregateAndProof),
    Gloas(gloas::AggregateAndProof),
}

pub struct AggregationService<B> {
    beacon_node: Arc<B>,
    context: Arc<SigningContext>,
}

impl<B: BeaconNodeApi> AggregationService<B> {
    /// The epoch the PQ fork activates at, from which this service does not
    /// aggregate (`FAR_FUTURE_EPOCH` when unscheduled).
    pub fn pq_fork_epoch(&self) -> u64 {
        self.context
            .config
            .fork_epoch(ethlambda_types::beacon::fork::ForkName::Pq)
    }

    pub fn new(beacon_node: Arc<B>, context: Arc<SigningContext>) -> Self {
        Self {
            beacon_node,
            context,
        }
    }

    /// Publish an aggregate for every duty at `slot` this client was selected
    /// for.
    ///
    /// `data` must be what this slot's attestations were signed over. See the
    /// module doc for why it is not re-fetched.
    ///
    /// Returns how many aggregates were published, which is zero whenever none
    /// of this client's validators was selected. That is the ordinary case: a
    /// validator aggregates a few times a day.
    /// PQ's aggregation: each of this client's validators the node names an
    /// aggregator (its seat in the committee's aggregation committee) wraps
    /// the aggregate the node proved for its committee and signs the wrapper
    /// with leanXMSS at the slot's aggregate leaf (PQ `validator.md`,
    /// "Broadcast aggregate"). There is no selection proof, and the proof of
    /// the attesters' signatures is the node's: it collects them and proves
    /// ahead, since proving takes seconds.
    ///
    /// The aggregators are staggered by seat: the one at `position` publishes
    /// at `get_aggregate_due_ms(position)`. Each seat waits for its own time
    /// and then runs on its own, beside the others: the node may hold a
    /// seat's request for seconds while a proof is still being made, and a
    /// seat served in turn behind it would publish that much late, into the
    /// seats after it. The node answers 404 for an aggregate one already
    /// broadcast covers (`should_broadcast_aggregate`), which skips it here.
    pub async fn aggregate_pq(
        &self,
        clock: &SlotClock,
        slot: Slot,
        data: &AttestationData,
        duties: &[AttesterDutyDto],
    ) -> Result<usize> {
        let mut by_seat: BTreeMap<u64, Vec<&AttesterDutyDto>> = BTreeMap::new();
        for duty in duties
            .iter()
            .filter(|duty| duty.is_aggregator == Some(true))
        {
            by_seat
                .entry(duty.aggregator_position.unwrap_or(0))
                .or_default()
                .push(duty);
        }
        let seats = by_seat.into_iter().map(|(position, seated)| async move {
            let due = clock.pq_aggregation_time(slot, position);
            let wait = due.duration_since(SystemTime::now()).unwrap_or_default();
            tokio::time::sleep(wait).await;
            self.publish_pq_seat(slot, data, &seated)
                .await
                .inspect_err(|err| {
                    warn!(%slot, position, %err, "Failed to publish this seat's PQ aggregates")
                })
                .unwrap_or(0)
        });
        Ok(futures_util::future::join_all(seats)
            .await
            .into_iter()
            .sum())
    }

    /// Fetch, sign and publish the aggregates of the aggregators `selected`,
    /// all at one seat of their committees' aggregation committees.
    async fn publish_pq_seat(
        &self,
        slot: Slot,
        data: &AttestationData,
        selected: &[&AttesterDutyDto],
    ) -> Result<usize> {
        use ethlambda_types::beacon::constants::LEAF_OFFSET_AGGREGATE_AND_PROOF;
        use ethlambda_types::beacon::containers::pq;

        // One fetch per committee, as for the other forks.
        let data_root = data.hash_tree_root();
        let mut aggregates = BTreeMap::new();
        for duty in selected {
            if aggregates.contains_key(&duty.committee_index) {
                continue;
            }
            match self
                .beacon_node
                .pq_aggregate(slot, data_root, duty.committee_index)
                .await
            {
                Ok(aggregate) => {
                    aggregates.insert(duty.committee_index, aggregate);
                }
                // A 404 also when another aggregator's broadcast already
                // covers every attester: nothing to publish, as the
                // specification has it. The node's message says which.
                Err(Error::BeaconNodeStatus { status: 404, body }) => {
                    let suppressed = body.contains("covered");
                    for d in selected
                        .iter()
                        .filter(|d| d.committee_index == duty.committee_index)
                    {
                        if suppressed {
                            ethlambda_telemetry::pq_events::duty::committee_suppressed(
                                slot,
                                d.committee_index,
                                d.validator_index,
                            );
                        } else {
                            let key = ethlambda_telemetry::pq_events::duty::committee_key(
                                slot,
                                d.committee_index,
                                d.aggregator_position.unwrap_or(0),
                            );
                            ethlambda_telemetry::pq_events::duty::complete(
                                &key,
                                "no_inputs",
                                "no_inputs",
                                false,
                            );
                        }
                    }
                    info!(
                        %slot,
                        committee = duty.committee_index,
                        reason = %body,
                        "No PQ aggregate to publish for this committee"
                    );
                }
                Err(err) => {
                    for d in selected
                        .iter()
                        .filter(|d| d.committee_index == duty.committee_index)
                    {
                        let key = ethlambda_telemetry::pq_events::duty::committee_key(
                            slot,
                            d.committee_index,
                            d.aggregator_position.unwrap_or(0),
                        );
                        ethlambda_telemetry::pq_events::duty::complete(
                            &key, "failed", "other", false,
                        );
                    }
                    warn!(
                        %slot,
                        committee = duty.committee_index,
                        %err,
                        "Could not fetch this committee's PQ aggregate"
                    );
                }
            }
        }

        let mut owed = Vec::new();
        for duty in selected {
            let Some(proven) = aggregates.get(&duty.committee_index) else {
                continue;
            };
            let pubkey = match parse_pubkey(&duty.pubkey) {
                Ok(pubkey) => pubkey,
                Err(err) => {
                    let key = ethlambda_telemetry::pq_events::duty::committee_key(
                        slot,
                        duty.committee_index,
                        duty.aggregator_position.unwrap_or(0),
                    );
                    ethlambda_telemetry::pq_events::duty::complete(&key, "failed", "other", false);
                    warn!(%slot, validator = duty.validator_index, %err, "Duty carried an unreadable pubkey");
                    continue;
                }
            };
            let message = pq::AggregateAndProof {
                aggregator_index: duty.validator_index,
                aggregate: proven.aggregate.clone(),
                proof: proven.proof.clone(),
            };
            let root = self
                .context
                .aggregate_and_proof_signing_root(message.hash_tree_root(), slot);
            let leaf = crate::pq::slot_leaf(slot, LEAF_OFFSET_AGGREGATE_AND_PROOF);
            let request = crate::pq::SignRequest { pubkey, leaf, root };
            owed.push((duty, message, request));
        }
        // Signed together, in parallel off this task.
        let requests = owed.iter().map(|(_, _, request)| *request).collect();
        let signatures = crate::pq::sign_all(requests).await;
        let mut signed = Vec::with_capacity(owed.len());
        let mut signed_keys = Vec::with_capacity(owed.len());
        for ((duty, message, _), signature) in owed.into_iter().zip(signatures) {
            let key = ethlambda_telemetry::pq_events::duty::committee_key(
                slot,
                duty.committee_index,
                duty.aggregator_position.unwrap_or(0),
            );
            match signature {
                Ok(signature) => {
                    signed.push(pq::SignedAggregateAndProof { message, signature });
                    signed_keys.push(key);
                }
                Err(err) => {
                    ethlambda_telemetry::pq_events::duty::complete(&key, "failed", "other", false);
                    let validator = message.aggregator_index;
                    warn!(%slot, validator, %err, "Failed to sign a PQ aggregate");
                }
            }
        }
        if signed.is_empty() {
            return Ok(0);
        }
        for key in &signed_keys {
            ethlambda_telemetry::pq_events::duty::submitted(key);
        }
        let count = signed.len();
        self.beacon_node.publish_pq_aggregates(&signed).await?;
        info!(%slot, count, "Published PQ aggregates");
        crate::metrics::inc_aggregates_published(count as u64);
        Ok(count)
    }

    pub async fn aggregate(
        &self,
        slot: Slot,
        data: &AttestationData,
        duties: &[AttesterDutyDto],
        store: &RwLock<ValidatorStore>,
    ) -> Result<usize> {
        if duties.is_empty() {
            return Ok(0);
        }

        // Which of this client's validators aggregates, and with what proof.
        // Asked for all at once, each within the signing budget: with only
        // the last third of the slot left, a round trip per duty in series
        // could run the whole duty out. Usually no request is made at all,
        // since the proof was already produced for this epoch's subscription
        // and `sign_selection_proof` remembers it.
        let mut keyed = Vec::with_capacity(duties.len());
        for duty in duties {
            match parse_pubkey(&duty.pubkey) {
                Ok(pubkey) => keyed.push((duty, pubkey)),
                Err(err) => {
                    warn!(%slot, validator = duty.validator_index, %err, "Duty carried an unreadable pubkey")
                }
            }
        }
        let selections = sign_all(
            keyed
                .iter()
                .map(|(duty, pubkey)| (*pubkey, selection_for(&self.context, store, duty))),
        )
        .await;
        let mut selected: Vec<(&AttesterDutyDto, BlsPubkey, BlsSignature)> = Vec::new();
        for ((duty, pubkey), selection) in keyed.into_iter().zip(selections) {
            match selection {
                Ok(Some(proof)) => selected.push((duty, pubkey, proof)),
                Ok(None) => {}
                // A key the keymanager deleted since the schedule was
                // fetched. Its duty is skipped, as its attestation was, and
                // is not a signature that failed: counting it would raise a
                // signing alert for a delete the operator asked for.
                Err(Error::UnknownValidator(_)) => debug!(
                    %slot,
                    validator = duty.validator_index,
                    "Duty names a key this client no longer holds; skipped"
                ),
                Err(err) => {
                    warn!(
                        %slot,
                        validator = duty.validator_index,
                        %err,
                        "Could not compute aggregator selection; skipping this duty"
                    );
                    crate::metrics::inc_signing_failures();
                }
            }
        }

        if selected.is_empty() {
            return Ok(0);
        }

        // One fetch per committee, not per validator. Two of this client's
        // validators can be selected for the same committee, and they publish
        // one wrapper each around the identical aggregate; asking the node
        // twice for it would be the same answer at twice the cost.
        let data_root = data.hash_tree_root();
        let mut aggregates = BTreeMap::new();
        for (duty, _, _) in &selected {
            if aggregates.contains_key(&duty.committee_index) {
                continue;
            }
            match self
                .beacon_node
                .aggregate_attestation(slot, data_root, duty.committee_index)
                .await
            {
                Ok(aggregate) => {
                    aggregates.insert(duty.committee_index, aggregate);
                }
                // Not an error for the slot. A node with nothing to fold
                // answers 404, which the specification treats as an ordinary
                // outcome, and one committee's missing aggregate must not stop
                // another committee's from going out.
                Err(err) => warn!(
                    %slot,
                    committee = duty.committee_index,
                    %err,
                    "No aggregate available for this committee"
                ),
            }
        }

        if aggregates.is_empty() {
            return Ok(0);
        }

        // Every aggregate in this batch must share one fork, since the batch
        // goes out under a single header. They came from one slot, so a
        // disagreement means the nodes behind failover disagree about where a
        // fork boundary sits.
        let fork = self.batch_fork(&aggregates, slot)?;

        // Every wrapper is built first and all of them are signed at once,
        // each within the signing budget, for the reason the selections are.
        let mut wrappers = Vec::with_capacity(selected.len());
        for (duty, pubkey, selection_proof) in selected {
            let Some(aggregate) = aggregates.get(&duty.committee_index) else {
                continue;
            };
            // The wrapper is the fork's own container, and the signing path
            // takes its root from it: gloas's `Attestation` hashes
            // differently from electra's, so a root computed over the wrong
            // one would sign a message no node can verify.
            let wrapper = match &aggregate.attestation {
                AggregateKind::Electra(attestation) => {
                    Wrapper::Electra(electra::AggregateAndProof {
                        aggregator_index: duty.validator_index,
                        aggregate: attestation.clone(),
                        selection_proof,
                    })
                }
                AggregateKind::Gloas(attestation) => Wrapper::Gloas(gloas::AggregateAndProof {
                    aggregator_index: duty.validator_index,
                    aggregate: attestation.clone(),
                    selection_proof,
                }),
            };
            wrappers.push((duty, pubkey, wrapper));
        }

        // Signed over the whole wrapper, not over the aggregate: that is what
        // binds this validator's index and its selection proof to the votes
        // it is republishing.
        let signatures = sign_all(wrappers.iter().map(|(_, pubkey, wrapper)| {
            let message = match wrapper {
                Wrapper::Electra(message) => AggregateAndProofRef::Electra(message),
                Wrapper::Gloas(message) => AggregateAndProofRef::Gloas(message),
            };
            (
                *pubkey,
                self.context
                    .sign_aggregate_and_proof(store, pubkey, message),
            )
        }))
        .await;

        let signed = {
            let mut electra_signed = Vec::new();
            let mut gloas_signed = Vec::new();
            for ((duty, _, wrapper), signature) in wrappers.into_iter().zip(signatures) {
                let signature = match signature {
                    Ok(signature) => signature,
                    // Deleted between the selection above and here; not a
                    // signing failure, for the reason given there.
                    Err(Error::UnknownValidator(_)) => {
                        debug!(
                            %slot,
                            validator = duty.validator_index,
                            "Duty names a key this client no longer holds; skipped"
                        );
                        continue;
                    }
                    Err(err) => {
                        warn!(%slot, validator = duty.validator_index, %err, "Failed to sign aggregate");
                        crate::metrics::inc_signing_failures();
                        continue;
                    }
                };
                match wrapper {
                    Wrapper::Electra(message) => {
                        electra_signed.push(electra::SignedAggregateAndProof { message, signature })
                    }
                    Wrapper::Gloas(message) => {
                        gloas_signed.push(gloas::SignedAggregateAndProof { message, signature })
                    }
                }
            }
            // Every aggregate in a batch is one fork (see `batch_fork`), so only
            // one of the two lists is ever filled.
            if fork >= ForkName::Gloas {
                SignedAggregates::Gloas(gloas_signed)
            } else {
                SignedAggregates::Electra(electra_signed)
            }
        };

        if signed.is_empty() {
            return Ok(0);
        }

        let count = signed.len();
        self.beacon_node.publish_aggregates(fork, &signed).await?;
        info!(%slot, count, fork = fork.as_str(), "Published aggregates");
        crate::metrics::inc_aggregates_published(count as u64);
        Ok(count)
    }

    /// The one fork every aggregate in this batch was produced under.
    ///
    /// Split out so the disagreement case has somewhere to be explained. The
    /// batch is published under a single `Eth-Consensus-Version`, so a batch
    /// spanning two forks could not be announced truthfully; with failover in
    /// play the aggregates can come from different nodes, which is the only way
    /// that happens.
    fn batch_fork(
        &self,
        aggregates: &BTreeMap<u64, crate::beacon_node::AggregateAttestation>,
        slot: Slot,
    ) -> Result<ForkName> {
        let mut forks = aggregates.values().map(|aggregate| aggregate.fork);
        let first = forks.next().expect("the caller checked for emptiness");
        if let Some(other) = forks.find(|fork| *fork != first) {
            return Err(Error::InconsistentResponse(format!(
                "aggregates for slot {slot} came back as both {} and {}; they cannot be \
                 published under one consensus version",
                first.as_str(),
                other.as_str()
            )));
        }
        Ok(first)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregation_selection::is_aggregator;
    use crate::beacon_node::dto::encode_hex;
    use crate::beacon_node::mock::MockBeaconNode;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::shared::Checkpoint;
    use ethlambda_types::beacon::primitives::{BlsPubkey, Root};

    fn secret() -> [u8; 32] {
        hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
            .expect("valid hex")
            .try_into()
            .expect("32 bytes")
    }

    fn context() -> Arc<SigningContext> {
        Arc::new(SigningContext::new(Config::mainnet(), Root::ZERO))
    }

    fn store() -> (RwLock<ValidatorStore>, BlsPubkey) {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        (RwLock::new(store), pubkey)
    }

    fn data(slot: Slot) -> AttestationData {
        AttestationData {
            slot,
            index: 0,
            beacon_block_root: Root::repeat_byte(7),
            source: Checkpoint {
                epoch: slot / 32 - 1,
                root: Root::ZERO,
            },
            target: Checkpoint {
                epoch: slot / 32,
                root: Root::ZERO,
            },
        }
    }

    /// Each PQ seat asks for its aggregate at its own time. The node holds a
    /// request while a proof is still being made, here for three seconds:
    /// the next seat, due 0.6 s after the first, must not wait behind it.
    #[tokio::test(start_paused = true)]
    async fn a_slow_answer_for_one_pq_seat_does_not_delay_the_next() {
        use std::time::{Duration, UNIX_EPOCH};

        let held = Duration::from_secs(3);
        let node = Arc::new(MockBeaconNode::new().with_pq_aggregate_delay(held));
        let service = AggregationService::new(node.clone(), context());
        let config = Config::mainnet().with_fork_epoch(ForkName::Pq, 0);
        // Slot 64 began within the last second.
        let slot = 64;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let clock = SlotClock::from_config(now.as_secs() - slot * 12, &config);
        let (_, pubkey) = store();
        let seat = |position: u64| AttesterDutyDto {
            is_aggregator: Some(true),
            aggregator_position: Some(position),
            // A committee each, so each seat has its own request.
            ..duty(&pubkey, position, slot, position)
        };

        let started = tokio::time::Instant::now();
        let published = service
            .aggregate_pq(&clock, slot, &data(slot), &[seat(0), seat(1)])
            .await
            .expect("a 404 is no error");
        assert_eq!(published, 0, "the mock proves no aggregate");

        let calls = node.pq_aggregate_calls();
        assert_eq!(calls.len(), 2);
        let (first, second) = (calls[0].0 - started, calls[1].0 - started);
        // 7.2 s and 7.8 s into the slot, less the fraction of a second the
        // slot is already old.
        assert!(first > Duration::from_millis(6_200) && first <= Duration::from_millis(7_200));
        let apart = second - first;
        assert!(
            apart > Duration::from_millis(550) && apart < Duration::from_millis(650),
            "the second seat asked {apart:?} after the first"
        );
        // Both answers were held three seconds, side by side.
        let took = started.elapsed();
        assert!(took < first + held + Duration::from_secs(1), "{took:?}");
    }

    fn duty(
        pubkey: &BlsPubkey,
        validator_index: u64,
        slot: Slot,
        committee_index: u64,
    ) -> AttesterDutyDto {
        AttesterDutyDto {
            pubkey: encode_hex(&pubkey.0),
            validator_index,
            committee_index,
            committee_length: 128,
            committees_at_slot: 64,
            validator_committee_index: 7,
            slot,
            is_aggregator: None,
            aggregator_position: None,
        }
    }

    /// A slot this key is selected to aggregate at, and one it is not. Which
    /// slots those are is a property of SHA-256, so they are found rather than
    /// written down.
    async fn slots(pubkey: &BlsPubkey, store: &RwLock<ValidatorStore>) -> (Slot, Slot) {
        let context = context();
        let mut selected = None;
        let mut rejected = None;
        for slot in 3_200..3_400 {
            let proof = context
                .sign_selection_proof(store, pubkey, slot)
                .await
                .expect("signs");
            if is_aggregator(128, &proof) {
                selected.get_or_insert(slot);
            } else {
                rejected.get_or_insert(slot);
            }
            if selected.is_some() && rejected.is_some() {
                break;
            }
        }
        (
            selected.expect("some slot selects this key"),
            rejected.expect("some slot does not"),
        )
    }

    async fn fixture() -> (RwLock<ValidatorStore>, BlsPubkey, Slot, Slot) {
        let (store, pubkey) = store();
        let (selected, rejected) = slots(&pubkey, &store).await;
        (store, pubkey, selected, rejected)
    }

    #[tokio::test]
    async fn a_selected_validator_publishes_one_aggregate() {
        let (store, pubkey, slot, _) = fixture().await;
        let node = Arc::new(MockBeaconNode::new().with_aggregate(data(slot)));
        let service = AggregationService::new(node.clone(), context());

        let published = service
            .aggregate(slot, &data(slot), &[duty(&pubkey, 1, slot, 2)], &store)
            .await
            .expect("aggregates");

        assert_eq!(published, 1);
        assert_eq!(node.published_aggregates().len(), 1);
    }

    /// Nothing is asked of the beacon node when this client was not selected.
    /// That is the ordinary case, and it must cost nothing.
    #[tokio::test]
    async fn an_unselected_validator_asks_the_node_for_nothing() {
        let (store, pubkey, _, slot) = fixture().await;
        let node = Arc::new(MockBeaconNode::new().with_aggregate(data(slot)));
        let service = AggregationService::new(node.clone(), context());

        let published = service
            .aggregate(slot, &data(slot), &[duty(&pubkey, 1, slot, 2)], &store)
            .await
            .expect("no-op");

        assert_eq!(published, 0);
        assert!(node.aggregate_requests().is_empty());
        assert!(node.published_aggregates().is_empty());
    }

    /// The aggregate asked for must be keyed on the data this client's
    /// validators actually signed. Asking for anything else fetches an
    /// aggregate containing none of their votes.
    #[tokio::test]
    async fn the_aggregate_is_requested_for_the_signed_datas_root() {
        let (store, pubkey, slot, _) = fixture().await;
        let node = Arc::new(MockBeaconNode::new().with_aggregate(data(slot)));

        AggregationService::new(node.clone(), context())
            .aggregate(slot, &data(slot), &[duty(&pubkey, 1, slot, 5)], &store)
            .await
            .expect("aggregates");

        let asked = node.aggregate_requests();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].0, slot);
        assert_eq!(asked[0].1, data(slot).hash_tree_root());
        assert_eq!(asked[0].2, 5, "the committee index must be passed through");
    }

    /// Two validators selected for one committee share a fetch and publish one
    /// wrapper each.
    #[tokio::test]
    async fn two_validators_in_one_committee_share_a_single_fetch() {
        let (store, pubkey, slot, _) = fixture().await;
        let node = Arc::new(MockBeaconNode::new().with_aggregate(data(slot)));
        let duties = vec![duty(&pubkey, 1, slot, 2), duty(&pubkey, 2, slot, 2)];

        let published = AggregationService::new(node.clone(), context())
            .aggregate(slot, &data(slot), &duties, &store)
            .await
            .expect("aggregates");

        assert_eq!(published, 2, "one wrapper per selected validator");
        assert_eq!(
            node.aggregate_requests().len(),
            1,
            "but only one fetch, since it is the same aggregate"
        );
    }

    /// The signature covers the whole wrapper, which is what binds the
    /// aggregator's index and its selection proof to the votes it republishes.
    #[tokio::test]
    async fn the_published_signature_covers_the_whole_wrapper() {
        use blst::min_pk::{PublicKey, Signature};

        let (store, pubkey, slot, _) = fixture().await;
        let node = Arc::new(MockBeaconNode::new().with_aggregate(data(slot)));

        AggregationService::new(node.clone(), context())
            .aggregate(slot, &data(slot), &[duty(&pubkey, 1, slot, 2)], &store)
            .await
            .expect("aggregates");

        let (fork, list) = node.published_aggregates().remove(0);
        assert_eq!(fork, ForkName::Electra);
        let entry = &list[0];
        assert_eq!(entry.message.aggregator_index, 1);

        let root = context().aggregate_and_proof_signing_root(entry.message.hash_tree_root(), slot);
        let pk = PublicKey::from_bytes(&pubkey.0).expect("valid pubkey");
        let sig = Signature::from_bytes(&entry.signature.0).expect("valid signature");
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

    /// The selection proof published must be the same signature the selection
    /// was decided by. A beacon node re-derives the decision from it, so a
    /// different one would be rejected.
    #[tokio::test]
    async fn the_published_proof_is_the_one_selection_was_decided_by() {
        let (store, pubkey, slot, _) = fixture().await;
        let node = Arc::new(MockBeaconNode::new().with_aggregate(data(slot)));

        AggregationService::new(node.clone(), context())
            .aggregate(slot, &data(slot), &[duty(&pubkey, 1, slot, 2)], &store)
            .await
            .expect("aggregates");

        let (_, list) = node.published_aggregates().remove(0);

        let expected = context()
            .sign_selection_proof(&store, &pubkey, slot)
            .await
            .expect("signs");
        assert_eq!(list[0].message.selection_proof, expected);
        assert!(
            is_aggregator(128, &list[0].message.selection_proof),
            "the published proof must be one that actually selects"
        );
    }

    /// A node with nothing to fold answers 404, which the specification treats
    /// as ordinary. One committee's missing aggregate must not stop another's.
    #[tokio::test]
    async fn a_committee_with_no_aggregate_does_not_stop_the_others() {
        let (store, pubkey, slot, _) = fixture().await;
        let node = Arc::new(MockBeaconNode::new()); // no aggregate set: every fetch 404s
        let service = AggregationService::new(node.clone(), context());

        let published = service
            .aggregate(slot, &data(slot), &[duty(&pubkey, 1, slot, 2)], &store)
            .await
            .expect("a missing aggregate is not an error for the slot");

        assert_eq!(published, 0);
        assert!(node.published_aggregates().is_empty());
    }

    #[tokio::test]
    async fn no_duties_means_no_work() {
        let (store, _, slot, _) = fixture().await;
        let node = Arc::new(MockBeaconNode::new().with_aggregate(data(slot)));

        let published = AggregationService::new(node.clone(), context())
            .aggregate(slot, &data(slot), &[], &store)
            .await
            .expect("no-op");
        assert_eq!(published, 0);
        assert!(node.aggregate_requests().is_empty());
    }

    fn gloas_context() -> Arc<SigningContext> {
        Arc::new(SigningContext::new(
            Config::mainnet().with_fork_epoch(ForkName::Gloas, 100),
            Root::ZERO,
        ))
    }

    /// A slot in the gloas era at which this key is selected under the gloas
    /// fork version, found rather than written down for the reason `slots` is.
    async fn gloas_selected_slot(pubkey: &BlsPubkey, store: &RwLock<ValidatorStore>) -> Slot {
        let context = gloas_context();
        for slot in 3_200..3_600 {
            let proof = context
                .sign_selection_proof(store, pubkey, slot)
                .await
                .expect("signs");
            if is_aggregator(128, &proof) {
                return slot;
            }
        }
        panic!("some slot selects this key")
    }

    /// At a gloas slot the aggregate is gloas's container, and the wrapper is
    /// signed over the gloas `AggregateAndProof`'s root, not electra's: the two
    /// attestations hash differently, so the wrong root signs a message no node
    /// can verify.
    #[tokio::test]
    async fn a_gloas_aggregate_is_wrapped_signed_and_published_as_gloas() {
        use blst::min_pk::{PublicKey, Signature};

        let (store, pubkey) = store();
        let slot = gloas_selected_slot(&pubkey, &store).await;
        let node = Arc::new(MockBeaconNode::new().with_gloas_aggregate(data(slot)));

        let published = AggregationService::new(node.clone(), gloas_context())
            .aggregate(slot, &data(slot), &[duty(&pubkey, 1, slot, 2)], &store)
            .await
            .expect("aggregates");
        assert_eq!(published, 1);

        assert!(
            node.published_aggregates().is_empty(),
            "not the electra form"
        );
        let (fork, list) = node.published_gloas_aggregates().remove(0);
        assert_eq!(fork, ForkName::Gloas);
        let entry = &list[0];
        assert_eq!(entry.message.aggregator_index, 1);

        let root =
            gloas_context().aggregate_and_proof_signing_root(entry.message.hash_tree_root(), slot);
        let pk = PublicKey::from_bytes(&pubkey.0).expect("valid pubkey");
        let sig = Signature::from_bytes(&entry.signature.0).expect("valid signature");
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

        // The same wrapper built from electra's container hashes differently.
        let as_electra = electra::AggregateAndProof {
            aggregator_index: 1,
            aggregate: electra::Attestation::try_from(&entry.message.aggregate).expect("converts"),
            selection_proof: entry.message.selection_proof,
        };
        assert_ne!(as_electra.hash_tree_root(), entry.message.hash_tree_root());
    }
}
