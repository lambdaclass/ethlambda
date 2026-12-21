//! Producing and publishing this slot's attestations.

use std::collections::HashSet;
use std::sync::Arc;

use ethlambda_types::beacon::containers::shared::AttestationData;
use ethlambda_types::beacon::primitives::{BlsPubkey, Slot};
use ethlambda_types::beacon::signing::compute_epoch_at_slot;
use tokio::sync::RwLock;
use tracing::{error, info, warn};

use crate::beacon_node::dto::{
    AttestationDataOutDto, AttesterDutyDto, SingleAttestationDto, encode_hex, parse_pubkey,
};
use crate::beacon_node::{BeaconNodeApi, validate_attestation_data};
use crate::error::Result;
use crate::keys::ValidatorStore;
use crate::performance::{Batch, Duty, Performance};
use crate::signing::{SigningContext, sign_all};
use crate::slashing_protection::SharedProtection;
use crate::slot_clock::SlotClock;

/// What one slot's attestation duty produced.
///
/// The data is carried out alongside the count because the aggregation duty
/// later in the same slot needs it, and needs *this* one: it identifies the
/// aggregate covering the votes these validators just cast. Re-fetching it
/// there would ask the beacon node again, and a head that moved in between
/// would give different data whose aggregate contains none of them. See
/// [`crate::aggregation`].
#[derive(Debug, Clone)]
pub struct Attested {
    /// How many attestations the beacon node accepted.
    pub published: usize,
    /// How many of the slot's duties slashing protection withheld: judged
    /// unsafe to sign, or, when the record could not be written, the whole
    /// batch, since nothing may be signed then. Kept apart from `published`
    /// so that a slot with nothing published can be told from a slot with
    /// nothing to publish, which an `Ok` with a count of zero alone cannot.
    /// The cause is logged, and counted, where it is decided.
    pub refused: usize,
    /// The slot's attestation data, which any attestation of it is signed
    /// over, or `None` when there was no duty to fetch it for. Not a record of
    /// what was signed: `published` and `refused` are.
    ///
    /// An `Option` rather than a zeroed default, because a caller handed a
    /// default would ask for the aggregate of an attestation nobody made. It is
    /// `Some` whenever the fetch succeeded, even if nothing was published:
    /// aggregation is a duty over the *whole committee's* votes, so it is still
    /// owed when this client's own signatures were refused.
    pub data: Option<AttestationData>,
}

pub struct AttestationService<B> {
    beacon_node: Arc<B>,
    context: Arc<SigningContext>,
    /// What every validator has signed, shared with the proposal service and
    /// the keymanager. See [`crate::slashing_protection`].
    protection: SharedProtection,
    /// The slot clock each accepted vote's delay is measured from, when the
    /// client gave one (see [`Self::with_clock`]).
    clock: Option<SlotClock>,
    /// Where each validator's outcome is counted. `None` counts nothing.
    performance: Option<Arc<Performance>>,
}

impl<B: BeaconNodeApi> AttestationService<B> {
    pub fn new(
        beacon_node: Arc<B>,
        context: Arc<SigningContext>,
        protection: SharedProtection,
    ) -> Self {
        Self {
            beacon_node,
            context,
            protection,
            clock: None,
            performance: None,
        }
    }

    /// Measure each accepted vote's delay from the start of its slot
    /// (`ethlambda_validator_attestation_vote_delay_seconds`).
    pub fn with_clock(mut self, clock: SlotClock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Count each duty's outcome per validator in `performance`.
    pub fn with_performance(mut self, performance: Arc<Performance>) -> Self {
        self.performance = Some(performance);
        self
    }

    /// Sign and publish every duty held for `slot`.
    ///
    /// One `attestation_data` fetch is shared by every validator attesting at
    /// this slot, and every signature goes out in one submission: the data does
    /// not depend on the validator, and the beacon node's pool endpoint takes a
    /// list. From PQ the votes go out in several submissions instead, each as
    /// soon as it is signed, since a leanXMSS signature is far too slow to hold
    /// the batch for (see `publish_pq_as_signed`).
    ///
    /// Returns how many attestations were published, and the data they were
    /// signed over, which this slot's aggregation duty needs.
    ///
    /// # Do not retry this call within a slot
    ///
    /// On a submission failure every signature in the batch has already been
    /// produced. Calling this again re-fetches the attestation data, and if the
    /// head moved in between it signs a *different* message for the same
    /// validator and slot. Slashing protection refuses it, since the first call
    /// already recorded that target, so a retry here publishes nothing: the
    /// attestations are lost rather than doubled.
    ///
    /// A caller that wants to retry must resubmit the batch this call already
    /// built, not call this again. Today's duty loop does neither: it logs the
    /// failure and waits for the next slot, which is the safe default.
    ///
    /// The `Eth-Consensus-Version` header is derived here from the fetched
    /// attestation data's target epoch, rather than taken from the caller: a
    /// caller-supplied fork name could be stale across a fork boundary with
    /// nothing to catch it, whereas the target epoch is what the signing
    /// domain is already keyed on for this same message.
    pub async fn attest(
        &self,
        slot: Slot,
        duties: &[AttesterDutyDto],
        store: &RwLock<ValidatorStore>,
    ) -> Result<Attested> {
        if duties.is_empty() {
            return Ok(Attested {
                published: 0,
                refused: 0,
                data: None,
            });
        }
        // Counted from before the data is fetched: a fetch that fails, or one
        // the duty loop drops at the end of the slot (a hung node), counts
        // every duty failed.
        let outcomes = self.batch(slot, duties);
        let data = self.attestation_data(slot).await?;
        self.attest_counted(slot, duties, store, data, outcomes)
            .await
    }

    /// The beacon node's attestation data for `slot`, checked as [`Self::attest`]
    /// checks it, with nothing recorded and nothing signed.
    ///
    /// For a caller that must look at the data before committing to it: the
    /// duty loop's early trigger signs only data that names the block a head
    /// event announced, and otherwise leaves the duty to its deadline (see
    /// [`crate::head_monitor`]). Whatever it decides, it makes one call to
    /// [`Self::attest_with`] or [`Self::attest`] for the slot, never both.
    pub async fn attestation_data(&self, slot: Slot) -> Result<AttestationData> {
        let slot_fork = self
            .context
            .config()
            .fork_at_epoch(compute_epoch_at_slot(slot));
        let data = self.beacon_node.attestation_data(slot, slot_fork).await?;
        validate_attestation_data(slot, slot_fork, &data)?;
        Ok(data)
    }

    /// [`Self::attest`], over `data` already fetched for `slot` with
    /// [`Self::attestation_data`] instead of fetching it here.
    ///
    /// The same rule holds: one call of this or [`Self::attest`] per slot.
    pub async fn attest_with(
        &self,
        slot: Slot,
        duties: &[AttesterDutyDto],
        store: &RwLock<ValidatorStore>,
        data: AttestationData,
    ) -> Result<Attested> {
        let outcomes = self.batch(slot, duties);
        self.attest_counted(slot, duties, store, data, outcomes)
            .await
    }

    /// Where `duties`' outcomes at `slot` are counted.
    fn batch(&self, slot: Slot, duties: &[AttesterDutyDto]) -> Batch {
        Batch::new(
            self.performance.as_ref(),
            Duty::Attestation,
            slot,
            duties.iter().map(|duty| duty.validator_index),
        )
    }

    /// [`Self::attest_with`], counting into `outcomes`, which the caller
    /// created for `duties` before it fetched `data`. Each duty counts once,
    /// published or failed, however this call ends: an early `?` or the duty
    /// loop's deadline counts it failed.
    async fn attest_counted(
        &self,
        slot: Slot,
        duties: &[AttesterDutyDto],
        store: &RwLock<ValidatorStore>,
        data: AttestationData,
        mut outcomes: Batch,
    ) -> Result<Attested> {
        // The fork of the slot, by this client's own schedule, decides which
        // `index` the answer may carry: from gloas it is the payload signal.
        // It is signed as received, never reset to zero.
        let slot_fork = self
            .context
            .config()
            .fork_at_epoch(compute_epoch_at_slot(slot));

        // Checked again here, having already been checked by the
        // implementation this call went through (see the contract on
        // `BeaconNodeApi::attestation_data`). Not redundant: the trait is
        // public, so this is the last point at which a wrong answer from an
        // implementation that failed to honour its contract can be stopped
        // before it becomes a signature.
        //
        // This is *not* where failover happens, and an earlier comment here
        // wrongly said it was. `FallbackBeaconNode` wraps the call above, so by
        // the time this runs a node's answer has already been accepted and
        // returned; failing here loses the slot rather than trying the next
        // node. That is why the same check now lives in the implementation,
        // where an `Err` is something failover can act on.
        validate_attestation_data(slot, slot_fork, &data)?;

        // Consistent with the check just above: `data.target.epoch` is now
        // known to equal `expected_target_epoch`, so this is the fork this
        // attestation actually signs under.
        let fork_name = self
            .context
            .config()
            .fork_at_epoch(data.target.epoch)
            .as_str();

        let data_dto = AttestationDataOutDto::from(&data);
        let is_pq = self.context.config().fork_at_epoch(data.target.epoch)
            == ethlambda_types::beacon::fork::ForkName::Pq;

        let candidates: Vec<(&AttesterDutyDto, BlsPubkey)> = duties
            .iter()
            .filter_map(|duty| match parse_pubkey(&duty.pubkey) {
                Ok(pubkey) => Some((duty, pubkey)),
                Err(err) => {
                    error!(%slot, validator = duty.validator_index, %err, "Duty carried an unreadable pubkey");
                    None
                }
            })
            .collect();

        // Only keys this client holds. A duty can name one the keymanager
        // deleted since the schedule was fetched; recording it would burn its
        // watermark for nothing, or, on a persisted record, refuse it as
        // unregistered and count a refusal that was never going to be a
        // signature. A snapshot, so the read guard is gone before the write;
        // a key deleted between it and the signing below fails there as
        // unknown, and its watermark stays advanced, which only costs a key
        // on its way out.
        let held: HashSet<BlsPubkey> = store.read().await.pubkeys().into_iter().collect();
        let candidates: Vec<(&AttesterDutyDto, BlsPubkey)> = candidates
            .into_iter()
            .filter(|(duty, pubkey)| {
                let held = held.contains(pubkey);
                if !held {
                    outcomes.skip(duty.validator_index);
                    tracing::debug!(
                        %slot,
                        validator = duty.validator_index,
                        "Duty names a key this client no longer holds; skipped"
                    );
                }
                held
            })
            .collect();

        if candidates.is_empty() {
            // Nothing to record or sign; the data still names the aggregate.
            return Ok(Attested {
                published: 0,
                refused: 0,
                data: Some(data),
            });
        }

        // From PQ the keys are leanXMSS ones, whose leaves are taken in the
        // same write as their targets: see `attest_pq`.
        if is_pq {
            return self
                .attest_pq(slot, candidates, data, &data_dto, fork_name, outcomes)
                .await;
        }

        // Check and durably record the whole batch before any signature exists:
        // a signature that exists is a signature that can escape, whatever the
        // code after it intended. One write for the slot, off the executor,
        // and with no guard on the store held, so the disk flush never holds
        // up a keymanager writer queued behind it.
        let pubkeys: Vec<BlsPubkey> = candidates.iter().map(|(_, pubkey)| *pubkey).collect();
        let verdicts = crate::slashing_protection::blocking(&self.protection, move |protection| {
            protection.check_and_record_attestations(&pubkeys, &data)
        })
        .await;
        let verdicts = match verdicts {
            Ok(verdicts) => verdicts,
            Err(err) => {
                // Nothing may be signed. Nothing was recorded either, except
                // after a rename whose directory flush failed, where the target
                // is on disk and in memory and a retry is refused (see
                // `SlashingProtection::check_and_record_attestations`).
                error!(%slot, %err, "Slashing protection could not record this slot's attestations; refusing to sign any");
                crate::metrics::inc_attestations_refused_by(candidates.len() as u64);
                return Ok(Attested {
                    published: 0,
                    refused: candidates.len(),
                    data: Some(data),
                });
            }
        };

        // Every duty the record let through is signed together below.
        let mut to_sign = Vec::with_capacity(candidates.len());
        let mut refused = 0;
        for ((duty, pubkey), verdict) in candidates.into_iter().zip(verdicts) {
            if let Err(refusal) = verdict {
                warn!(
                    %slot,
                    validator = duty.validator_index,
                    %refusal,
                    "Refusing to sign: slashing protection judged this attestation unsafe"
                );
                crate::metrics::inc_attestations_refused();
                refused += 1;
                continue;
            }
            to_sign.push((duty, pubkey));
        }

        // Signed concurrently rather than one after another. A local key
        // signs in microseconds either way; a remote signer costs a round
        // trip per signature, and a hundred validators behind one signer
        // must not pay a hundred of them in series inside one slot. Each
        // signature takes the store's read guard for its own lookup only
        // (see `SigningContext::sign`), so nothing here holds it across an
        // await: `tokio::sync::RwLock` is write-preferring, and a keymanager
        // import queuing for the write lock would otherwise stall every read
        // behind it for as long as the guard was held.
        //
        // Each signature gets `SIGNING_BUDGET` and no more, so a hung signer
        // loses only its own keys' votes: the batch below goes out with
        // every signature that arrived, rather than the slot's deadline
        // dropping the whole batch, local keys included, while it waits. It
        // does go out late, though. The batch is published whole, so while
        // a signer hangs every vote in it, a local key's too, is published
        // the full budget after the attestation offset (see
        // `SIGNING_BUDGET` for what that leaves before aggregation).
        let signatures: Vec<std::result::Result<String, String>> =
            {
                let _timing = crate::metrics::time_signing();
                sign_all(to_sign.iter().map(|(_, pubkey)| {
                    (*pubkey, self.context.sign_attestation(store, pubkey, &data))
                }))
                .await
                .into_iter()
                .map(|signature| {
                    signature
                        .map(|signature| encode_hex(&signature.0))
                        .map_err(|err| err.to_string())
                })
                .collect()
            };

        let mut attestations = Vec::with_capacity(to_sign.len());
        for ((duty, _), signature) in to_sign.iter().zip(signatures) {
            // One validator failing must not cost the others their attestation.
            let signature = match signature {
                Ok(signature) => signature,
                Err(err) => {
                    error!(%slot, validator = duty.validator_index, %err, "Failed to sign attestation");
                    crate::metrics::inc_signing_failures();
                    continue;
                }
            };
            attestations.push(SingleAttestationDto {
                committee_index: duty.committee_index,
                attester_index: duty.validator_index,
                data: data_dto.clone(),
                signature,
            });
        }

        if attestations.is_empty() {
            return Ok(Attested {
                published: 0,
                refused,
                data: Some(data),
            });
        }

        let submitted = attestations.len();
        let published = self
            .beacon_node
            .submit_attestations(&attestations, fork_name)
            .await?;
        let sent: Vec<_> = attestations.iter().map(|a| a.attester_index).collect();
        outcomes.submitted(&sent, published);
        if published < submitted {
            warn!(
                %slot,
                published,
                submitted,
                "Some attestations in this slot's batch were rejected by the beacon node"
            );
        }
        info!(%slot, count = published, "Published attestations");
        crate::metrics::inc_attestations_published(published as u64);
        self.observe_vote_delays(slot, published);
        Ok(Attested {
            published,
            refused,
            data: Some(data),
        })
    }

    /// The PQ fork's half of [`Self::attest_with`], from the keys this client
    /// holds on: each key is looked up to sign first, then one write of the
    /// record checks and records the slot's targets and takes, for every key
    /// it lets through, the leaf its attestation is signed at, so no
    /// signature exists before both its target and its leaf are on disk. A
    /// key that cannot sign (unknown, or held back by doppelganger
    /// protection) is not recorded at all; a key the record refuses takes no
    /// leaf.
    async fn attest_pq(
        &self,
        slot: Slot,
        candidates: Vec<(&AttesterDutyDto, BlsPubkey)>,
        data: AttestationData,
        data_dto: &AttestationDataOutDto,
        fork_name: &str,
        outcomes: Batch,
    ) -> Result<Attested> {
        let pubkeys: Vec<BlsPubkey> = candidates.iter().map(|(_, pubkey)| *pubkey).collect();
        let prepared = crate::pq::prepare(&self.context, &pubkeys);
        let mut ready = Vec::with_capacity(candidates.len());
        for ((duty, pubkey), prepared) in candidates.into_iter().zip(prepared) {
            match prepared {
                Ok(prepared) => ready.push((duty, pubkey, prepared)),
                // One validator failing must not cost the others their
                // attestation.
                Err(err) => {
                    error!(%slot, validator = duty.validator_index, %err, "Failed to sign attestation");
                    crate::metrics::inc_signing_failures();
                }
            }
        }
        if ready.is_empty() {
            return Ok(Attested {
                published: 0,
                refused: 0,
                data: Some(data),
            });
        }

        let spending: Vec<(BlsPubkey, crate::slashing_protection::LeafClaim)> = ready
            .iter()
            .map(|(_, pubkey, prepared)| (*pubkey, prepared.claim()))
            .collect();
        let verdicts = crate::slashing_protection::blocking(&self.protection, move |protection| {
            protection.check_and_record_attestations_spending(&spending, &data)
        })
        .await;
        let verdicts = match verdicts {
            Ok(verdicts) => verdicts,
            Err(err) => {
                // Nothing may be signed, as at a BLS slot; no leaf was taken
                // either, but for the exception that has the targets on disk
                // too (see `SlashingProtection::check_and_record_attestations`).
                error!(%slot, %err, "Slashing protection could not record this slot's attestations; refusing to sign any");
                crate::metrics::inc_attestations_refused_by(ready.len() as u64);
                return Ok(Attested {
                    published: 0,
                    refused: ready.len(),
                    data: Some(data),
                });
            }
        };

        let mut to_sign = Vec::with_capacity(ready.len());
        let mut refused = 0;
        for ((duty, _, prepared), verdict) in ready.into_iter().zip(verdicts) {
            match verdict {
                Err(refusal) => {
                    warn!(
                        %slot,
                        validator = duty.validator_index,
                        %refusal,
                        "Refusing to sign: slashing protection judged this attestation unsafe"
                    );
                    crate::metrics::inc_attestations_refused();
                    refused += 1;
                }
                Ok(Err(exhausted)) => {
                    let err = crate::pq::PqSignError::from(exhausted);
                    error!(%slot, validator = duty.validator_index, %err, "Failed to sign attestation");
                    crate::metrics::inc_signing_failures();
                }
                Ok(Ok(leaf)) => to_sign.push((duty, prepared.at(leaf))),
            }
        }
        self.publish_pq_as_signed(slot, to_sign, data, data_dto, fork_name, refused, outcomes)
            .await
    }

    /// Signs `to_sign`'s attestations with leanXMSS, each at the leaf the
    /// record took for it with its target ([`Self::attest_pq`]), and
    /// publishes each as soon as its signature exists.
    ///
    /// Not once the batch is signed. The keys sign in parallel, so a batch
    /// is normally a few signatures' time away, but a key that has to build a
    /// bottom tree first takes seconds, and a vote held for it misses the
    /// aggregators' cutoff with it: pq-devnet-0's clients published five to
    /// ten seconds into the slot that way. A signature goes out with whatever
    /// else was signed by the time it is picked up, so the requests are as
    /// few as the signing is fast, and none waits for a slower key or for an
    /// earlier request's answer.
    ///
    /// Failing every request is the error the batch's one request used to
    /// be; failing some is logged, and the rest count as published. Each
    /// request's answer is counted into `outcomes` for the validators it
    /// carried; a validator whose request failed, or that was never signed,
    /// counts failed when `outcomes` is dropped.
    #[allow(clippy::too_many_arguments)]
    async fn publish_pq_as_signed(
        &self,
        slot: Slot,
        to_sign: Vec<(&AttesterDutyDto, crate::pq::Claimed)>,
        data: AttestationData,
        data_dto: &AttestationDataOutDto,
        fork_name: &str,
        refused: usize,
        mut outcomes: Batch,
    ) -> Result<Attested> {
        use futures_util::stream::{FuturesUnordered, StreamExt as _};

        let root = self.context.attestation_signing_root(&data);
        let duties: Vec<&AttesterDutyDto> = to_sign.iter().map(|(duty, _)| *duty).collect();
        let batch = to_sign
            .into_iter()
            .map(|(_, claimed)| (claimed, root))
            .collect();
        // Observed when the last signature is in, as the batch's timing was.
        let mut timing = Some(crate::metrics::time_signing());
        let mut signed = crate::pq::sign_claimed_each(batch);
        let mut requests_out = FuturesUnordered::new();
        let (mut answered, mut submitted, mut published) = (0usize, 0usize, 0usize);
        let mut failure = None;
        loop {
            tokio::select! {
                next = signed.recv(), if timing.is_some() => {
                    let Some(first) = next else {
                        timing = None;
                        continue;
                    };
                    let mut ready = vec![first];
                    while let Ok(more) = signed.try_recv() {
                        ready.push(more);
                    }
                    answered += ready.len();
                    let attestations: Vec<SingleAttestationDto> = ready
                        .into_iter()
                        .filter_map(|(position, signature)| {
                            let duty = duties[position];
                            // One validator failing must not cost the others
                            // their attestation.
                            let signature = signature
                                .inspect_err(|err| {
                                    error!(%slot, validator = duty.validator_index, %err, "Failed to sign attestation");
                                    crate::metrics::inc_signing_failures();
                                })
                                .ok()?;
                            Some(SingleAttestationDto {
                                committee_index: duty.committee_index,
                                attester_index: duty.validator_index,
                                data: data_dto.clone(),
                                signature: encode_hex(&signature.0),
                            })
                        })
                        .collect();
                    if attestations.is_empty() {
                        continue;
                    }
                    submitted += attestations.len();
                    let sent: Vec<_> = attestations.iter().map(|a| a.attester_index).collect();
                    requests_out.push(async move {
                        let answer = self
                            .beacon_node
                            .submit_attestations(&attestations, fork_name)
                            .await;
                        (sent, answer)
                    });
                }
                Some((sent, answer)) = requests_out.next(), if !requests_out.is_empty() => match answer {
                    Ok(count) => {
                        published += count;
                        outcomes.submitted(&sent, count);
                        self.observe_vote_delays(slot, count);
                    }
                    Err(err) => {
                        warn!(%slot, %err, "Failed to publish some of this slot's attestations");
                        failure = Some(err);
                    }
                },
                else => break,
            }
        }
        if answered < duties.len() {
            // The signing task died before answering for these.
            let unsigned = duties.len() - answered;
            error!(%slot, unsigned, "The PQ signing task ended before signing every attestation");
            crate::metrics::inc_signing_failures_by(unsigned as u64);
        }
        if submitted == 0 {
            return Ok(Attested {
                published: 0,
                refused,
                data: Some(data),
            });
        }
        if published == 0
            && let Some(err) = failure
        {
            return Err(err);
        }
        if published < submitted {
            warn!(
                %slot,
                published,
                submitted,
                "Some attestations in this slot's batch were rejected by the beacon node"
            );
        }
        info!(%slot, count = published, "Published attestations");
        crate::metrics::inc_attestations_published(published as u64);
        Ok(Attested {
            published,
            refused,
            data: Some(data),
        })
    }

    /// One delay observation per vote the node accepted just now, from the
    /// start of `slot`, when the service has a clock.
    fn observe_vote_delays(&self, slot: Slot, votes: usize) {
        let Some(clock) = &self.clock else {
            return;
        };
        let elapsed = std::time::SystemTime::now()
            .duration_since(clock.start_of(slot))
            .unwrap_or_default();
        crate::metrics::observe_vote_publication_delay(elapsed.as_secs_f64(), votes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Used by the tests only: the signing path itself no longer constructs an
    // error, since `validate_attestation_data` produces them now.
    use crate::beacon_node::mock::MockBeaconNode;
    use crate::error::Error;
    use crate::slashing_protection::SlashingProtection;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::shared::{AttestationData, Checkpoint};
    use ethlambda_types::beacon::preset;
    use ethlambda_types::beacon::primitives::Root;

    fn secret() -> [u8; 32] {
        hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
            .expect("valid hex")
            .try_into()
            .expect("32 bytes")
    }

    /// A second, unrelated key.
    ///
    /// Tests that exercise two duties in one slot need two *validators*, not
    /// one key used twice. A pubkey resolves to exactly one validator index on
    /// chain, and `ValidatorStore` is keyed by pubkey so a duplicate collapses,
    /// so one key under two indices is a shape that cannot occur. It also now
    /// trips slashing protection, correctly: two duties for one validator in
    /// one epoch is the double-vote shape it exists to refuse.
    fn other_secret() -> [u8; 32] {
        let mut bytes = secret();
        // Perturb a low byte: still a valid scalar, comfortably below the
        // curve order, and a different key from `secret()`.
        bytes[31] ^= 0x01;
        bytes
    }

    fn context() -> Arc<SigningContext> {
        Arc::new(SigningContext::new(Config::mainnet(), Root::ZERO))
    }

    fn duty(
        pubkey: &str,
        validator_index: u64,
        slot: u64,
        committee_index: u64,
    ) -> AttesterDutyDto {
        AttesterDutyDto {
            pubkey: pubkey.to_string(),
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

    #[tokio::test]
    async fn signs_and_submits_one_attestation_per_duty() {
        let mut store = ValidatorStore::new();
        let first = store.insert_secret("test", &secret()).expect("inserts");
        let second = store
            .insert_secret("test-2", &other_secret())
            .expect("inserts");

        let node = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let service =
            AttestationService::new(node.clone(), context(), SlashingProtection::in_memory());

        let duties = vec![
            duty(&encode_hex(&first.0), 1337, 96, 3),
            duty(&encode_hex(&second.0), 1338, 96, 3),
        ];
        let store = RwLock::new(store);
        let published = service.attest(96, &duties, &store).await.expect("attests");

        assert_eq!(published.published, 2);
        let submitted = node.submitted();
        assert_eq!(submitted.len(), 2);
        assert_eq!(submitted[0].attester_index, 1337);
        assert_eq!(submitted[1].attester_index, 1338);
        assert_eq!(submitted[0].committee_index, 3);
        assert_eq!(
            node.attestation_data_call_count(),
            1,
            "the data must be fetched once and shared"
        );
    }

    /// Slashing protection engaging in the real signing path, not just in isolation.
    ///
    /// This is the backward-clock-step shape: the duty loop derives its slot
    /// from the wall clock, so an NTP correction can re-enter a slot already
    /// attested and call `attest` again for it. The first call must publish;
    /// the second must publish nothing and must not reach the beacon node with
    /// a second signature.
    #[tokio::test]
    async fn attesting_the_same_slot_twice_publishes_only_once() {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");

        let node = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let service =
            AttestationService::new(node.clone(), context(), SlashingProtection::in_memory());

        let duties = vec![duty(&encode_hex(&pubkey.0), 1337, 96, 3)];
        let store = RwLock::new(store);

        let first = service.attest(96, &duties, &store).await.expect("attests");
        let second = service
            .attest(96, &duties, &store)
            .await
            .expect("the second call is not an error, it simply signs nothing");

        assert_eq!((first.published, first.refused), (1, 0));
        assert_eq!(second.published, 0, "the second attempt must be refused");
        assert_eq!(second.refused, 1, "and reported as refused, not as absent");
        assert_eq!(
            node.submitted().len(),
            1,
            "only one signature may ever reach the beacon node"
        );
    }

    /// A record kept in `dir`, with every key in `keys` registered.
    fn persisted(
        dir: &std::path::Path,
        keys: &[ethlambda_types::beacon::primitives::BlsPubkey],
    ) -> SharedProtection {
        let protection = SlashingProtection::open(dir, Root::ZERO, keys, true).expect("opens");
        crate::slashing_protection::SharedProtection::new(protection)
    }

    /// The restart shape the old in-memory guard could not cover: a fresh
    /// service over the same directory still refuses the double vote, and
    /// reaches the beacon node with nothing.
    #[tokio::test]
    async fn a_restart_does_not_forget_what_was_attested() {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let store = RwLock::new(store);
        let duties = vec![duty(&encode_hex(&pubkey.0), 1337, 96, 3)];
        let dir = tempfile::tempdir().expect("temp dir");

        let node = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let first =
            AttestationService::new(node.clone(), context(), persisted(dir.path(), &[pubkey]))
                .attest(96, &duties, &store)
                .await
                .expect("attests");
        assert_eq!(first.published, 1);

        // The first service, and with it the lock on the record, is gone.
        let node_again = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let second = AttestationService::new(
            node_again.clone(),
            context(),
            persisted(dir.path(), &[pubkey]),
        )
        .attest(96, &duties, &store)
        .await
        .expect("not an error, simply signs nothing");
        assert_eq!(
            second.published, 0,
            "the double vote must be refused after a restart"
        );
        assert!(node_again.submitted().is_empty());
    }

    /// A record that cannot be written means nothing is signed: the write is
    /// what makes a signature safe to exist.
    #[tokio::test]
    async fn a_record_that_cannot_be_written_signs_nothing() {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let store = RwLock::new(store);
        let dir = tempfile::tempdir().expect("temp dir");
        let protection = persisted(dir.path(), &[pubkey]);

        // A record SQLite refuses to write makes the write fail.
        protection.lock().expect("not poisoned").refuse_writes();
        let node = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let attested = AttestationService::new(node.clone(), context(), protection)
            .attest(96, &[duty(&encode_hex(&pubkey.0), 1337, 96, 3)], &store)
            .await;

        let attested = attested.expect("not an error");
        assert_eq!(attested.published, 0);
        assert_eq!(
            attested.refused, 1,
            "a record that could not be written refuses the whole batch, visibly"
        );
        assert!(
            node.submitted().is_empty(),
            "nothing may reach the beacon node"
        );
    }

    /// The mid-epoch schedule replacement shape: the same validator moved to a
    /// different slot within one epoch. Both slots are in epoch 3, so the
    /// second is a double vote even though the slot differs.
    #[tokio::test]
    async fn attesting_a_second_slot_in_one_epoch_is_refused() {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let pubkey_hex = encode_hex(&pubkey.0);

        // 96 and 101 are both in epoch 3 (96 / 32 == 101 / 32 == 3).
        let node = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let service =
            AttestationService::new(node.clone(), context(), SlashingProtection::in_memory());
        let store = RwLock::new(store);

        let first = service
            .attest(96, &[duty(&pubkey_hex, 1337, 96, 3)], &store)
            .await
            .expect("attests");
        assert_eq!(first.published, 1);

        let node_again = Arc::new(MockBeaconNode::new().with_attestation_data(101));
        // Same slashing-protection record; a new mock only because the mock
        // pins one slot's data at a time.
        let service = AttestationService {
            beacon_node: node_again.clone(),
            context: context(),
            protection: service.protection,
            clock: None,
            performance: None,
        };
        let second = service
            .attest(101, &[duty(&pubkey_hex, 1337, 101, 3)], &store)
            .await
            .expect("not an error, simply signs nothing");

        assert_eq!(
            second.published, 0,
            "a second slot in one target epoch must be refused"
        );
        assert!(node_again.submitted().is_empty());
    }

    /// Distinct from the test above: both duties there share one committee
    /// index, so it cannot tell "each duty's own committee index is
    /// forwarded" apart from "the shared attestation data leaked its index
    /// into every output". Here the two duties disagree, which only the
    /// former explains.
    #[tokio::test]
    async fn each_duty_keeps_its_own_committee_index() {
        let mut store = ValidatorStore::new();
        let first = store.insert_secret("test", &secret()).expect("inserts");
        let second = store
            .insert_secret("test-2", &other_secret())
            .expect("inserts");

        let node = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let service =
            AttestationService::new(node.clone(), context(), SlashingProtection::in_memory());

        let duties = vec![
            duty(&encode_hex(&first.0), 1337, 96, 3),
            duty(&encode_hex(&second.0), 1338, 96, 5),
        ];
        let store = RwLock::new(store);
        let published = service.attest(96, &duties, &store).await.expect("attests");

        assert_eq!(published.published, 2);
        let submitted = node.submitted();
        assert_eq!(submitted[0].committee_index, 3);
        assert_eq!(submitted[1].committee_index, 5);
        assert_eq!(
            node.attestation_data_call_count(),
            1,
            "the data must still be fetched once and shared"
        );
    }

    #[tokio::test]
    async fn a_validator_without_a_key_does_not_block_the_others() {
        let mut store = ValidatorStore::new();
        let known = store.insert_secret("test", &secret()).expect("inserts");

        let node = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let service =
            AttestationService::new(node.clone(), context(), SlashingProtection::in_memory());

        let duties = vec![
            duty(&encode_hex(&[0x99; 48]), 1, 96, 3),
            duty(&encode_hex(&known.0), 1337, 96, 3),
        ];
        let store = RwLock::new(store);
        let published = service.attest(96, &duties, &store).await.expect("attests");

        assert_eq!(published.published, 1);
        assert_eq!(node.submitted()[0].attester_index, 1337);
    }

    #[tokio::test]
    async fn nothing_is_submitted_when_every_validator_failed_to_sign() {
        // Distinct from `no_duties_means_no_request_at_all`: that test hits
        // the early `duties.is_empty()` guard before any fetch happens. This
        // one has duties, so the fetch does happen, and exercises the guard
        // after the signing loop, where the loop produced nothing to send.
        let store = RwLock::new(ValidatorStore::new());
        let node = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let service =
            AttestationService::new(node.clone(), context(), SlashingProtection::in_memory());

        let duties = vec![
            duty(&encode_hex(&[0x99; 48]), 1, 96, 3),
            duty(&encode_hex(&[0x88; 48]), 2, 96, 3),
        ];
        let published = service.attest(96, &duties, &store).await.expect("attests");

        assert_eq!(published.published, 0);
        assert!(node.submitted().is_empty());
        assert_eq!(
            node.attestation_data_call_count(),
            1,
            "the fetch still happens; only the submission is skipped"
        );
    }

    /// The aggregation duty later in the slot asks for the aggregate covering
    /// exactly this data, so it has to come back from here rather than be
    /// re-fetched: a head that moved in between would give different data
    /// whose aggregate contains none of these votes.
    #[tokio::test]
    async fn the_attested_data_is_handed_back_for_aggregation() {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let store = RwLock::new(store);
        let node = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let service = AttestationService::new(node, context(), SlashingProtection::in_memory());

        let attested = service
            .attest(96, &[duty(&encode_hex(&pubkey.0), 1337, 96, 3)], &store)
            .await
            .expect("attests");

        let data = attested.data.expect("the fetched data must come back");
        assert_eq!(data.slot, 96);
        assert_eq!(data.target.epoch, 3);
    }

    /// At a PQ slot each attestation is published as soon as it is signed:
    /// every one exactly once, however many requests that took, with a
    /// leanXMSS signature, and a validator whose signature fails costs only
    /// its own vote.
    #[tokio::test]
    async fn pq_attestations_are_each_published_once_and_a_failure_costs_one_vote() {
        use ethlambda_types::beacon::fork::ForkName;

        let mut keyless_secret = secret();
        keyless_secret[31] ^= 0x02;
        // Not `secret()`, whose key the keymanager tests delete.
        // A delete unregisters the key's PQ key from the process-wide registry.
        let mut first_secret = secret();
        first_secret[31] ^= 0x04;
        let mut store = ValidatorStore::new();
        let first = store
            .insert_secret("first", &first_secret)
            .expect("inserts");
        let second = store
            .insert_secret("second", &other_secret())
            .expect("inserts");
        let keyless = store
            .insert_secret("keyless", &keyless_secret)
            .expect("inserts");
        // A PQ client derives a leanXMSS key for each local key at startup.
        // The third never got one, so its signature fails.
        crate::pq::tests::register_test_key(first, &first_secret);
        crate::pq::tests::register_test_key(second, &other_secret());
        let store = RwLock::new(store);

        let config = Config::mainnet().with_fork_epoch(ForkName::Pq, 0);
        let context = Arc::new(SigningContext::new(config, Root::ZERO));
        let node = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let service =
            AttestationService::new(node.clone(), context, SlashingProtection::in_memory());
        let duties = [
            duty(&encode_hex(&first.0), 11, 96, 3),
            duty(&encode_hex(&second.0), 12, 96, 3),
            duty(&encode_hex(&keyless.0), 13, 96, 3),
        ];

        let attested = service.attest(96, &duties, &store).await.expect("attests");

        assert_eq!(attested.published, 2);
        assert_eq!(attested.data.expect("data").slot, 96);
        let submitted = node.submitted();
        let mut attesters: Vec<u64> = submitted.iter().map(|vote| vote.attester_index).collect();
        attesters.sort_unstable();
        assert_eq!(
            attesters,
            vec![11, 12],
            "each signed vote once, the unsigned one never"
        );
        let hex_len = 2 + 2 * ethlambda_types::beacon::constants::XMSS_SIGNATURE_SIZE;
        assert!(submitted.iter().all(|vote| vote.signature.len() == hex_len));
        assert_eq!(node.last_submitted_fork_name().as_deref(), Some("pq"));
    }

    /// With no duty there is nothing to fetch, so there is no data either.
    /// A zeroed default here would have the aggregation duty ask for the
    /// aggregate of an attestation nobody made.
    #[tokio::test]
    async fn no_duties_means_no_data_to_aggregate_against() {
        let service = AttestationService::new(
            Arc::new(MockBeaconNode::new()),
            context(),
            SlashingProtection::in_memory(),
        );
        let attested = service
            .attest(96, &[], &RwLock::new(ValidatorStore::new()))
            .await
            .expect("no-op");
        assert!(attested.data.is_none());
    }

    #[tokio::test]
    async fn no_duties_means_no_request_at_all() {
        let node = Arc::new(MockBeaconNode::new());
        let service =
            AttestationService::new(node.clone(), context(), SlashingProtection::in_memory());
        let published = service
            .attest(96, &[], &RwLock::new(ValidatorStore::new()))
            .await
            .expect("no-op");
        assert_eq!(published.published, 0);
        assert_eq!(node.attestation_data_call_count(), 0);
    }

    #[tokio::test]
    async fn a_failing_attestation_data_fetch_is_reported() {
        let node = Arc::new(MockBeaconNode::new());
        let service = AttestationService::new(node, context(), SlashingProtection::in_memory());
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let store = RwLock::new(store);
        let err = service
            .attest(96, &[duty(&encode_hex(&pubkey.0), 1, 96, 0)], &store)
            .await
            .expect_err("must fail");
        assert!(err.to_string().contains("no attestation data"), "got {err}");
    }

    /// The regression test for the missing check this finding is about: a
    /// beacon node primed for slot 96 answers a request for slot 97 with
    /// that stale data, `data.slot` (96) disagreeing with the requested slot
    /// (97). Before the fix in `attest`, nothing compared the two and the
    /// mismatched data was signed and submitted anyway.
    #[tokio::test]
    async fn attestation_data_for_the_wrong_slot_is_rejected() {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let store = RwLock::new(store);
        let pubkey_hex = encode_hex(&pubkey.0);

        // A node that breaks the trait's contract and hands the stale data
        // back unchecked, so the refusal below is `attest`'s own, the last
        // one before a signature, and not the implementation's.
        let node = Arc::new(
            MockBeaconNode::new()
                .with_attestation_data(96)
                .without_attestation_data_check(),
        );
        let service =
            AttestationService::new(node.clone(), context(), SlashingProtection::in_memory());

        let duties = vec![duty(&pubkey_hex, 1337, 97, 3)];
        let err = service
            .attest(97, &duties, &store)
            .await
            .expect_err("must reject data answering for a different slot");

        assert!(matches!(err, Error::InconsistentResponse(_)), "got {err:?}");
        assert!(
            node.submitted().is_empty(),
            "a mismatched response must never be signed or submitted"
        );
    }

    /// Distinct from the slot check above: here the slot the node answers
    /// with matches what was asked for, but the target checkpoint's epoch
    /// does not correspond to that slot. Since the signing domain is chosen
    /// from `data.target.epoch`, this is an independent way a broken node
    /// could get a signature out of this client that it should not.
    #[tokio::test]
    async fn attestation_data_with_a_target_epoch_inconsistent_with_its_slot_is_rejected() {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let store = RwLock::new(store);
        let pubkey_hex = encode_hex(&pubkey.0);

        // Unchecked by the node, so `attest`'s own check is what refuses.
        let mut node = MockBeaconNode::new().without_attestation_data_check();
        node.attestation_data = Some(AttestationData {
            slot: 96,
            index: 0,
            beacon_block_root: Root::ZERO,
            source: Checkpoint {
                epoch: 0,
                root: Root::ZERO,
            },
            // Slot 96 belongs to epoch 3 (96 / 32); 999 is deliberately wrong.
            target: Checkpoint {
                epoch: 999,
                root: Root::ZERO,
            },
        });
        let node = Arc::new(node);
        let service =
            AttestationService::new(node.clone(), context(), SlashingProtection::in_memory());

        let duties = vec![duty(&pubkey_hex, 1337, 96, 3)];
        let err = service
            .attest(96, &duties, &store)
            .await
            .expect_err("must reject an internally inconsistent target epoch");

        assert!(matches!(err, Error::InconsistentResponse(_)), "got {err:?}");
        assert!(node.submitted().is_empty());
    }

    /// A liveness check rather than a slashing one: an index that cannot be
    /// valid at the slot's fork is refused before anything is recorded, so
    /// the validator's one vote for the epoch is not spent on an attestation
    /// every peer would reject, and a correct answer for the same slot is
    /// still signed. `context()` is mainnet's schedule, where slot 96 is long
    /// before gloas, so 1 is not an index a vote there can carry.
    ///
    /// The node hands its answer back unchecked, so what refuses it is
    /// `attest`'s own check, under the fork `attest` derives for the slot:
    /// with that check gone, or run under gloas, the first call would sign.
    #[tokio::test]
    async fn an_index_invalid_at_the_slots_fork_is_refused_and_records_nothing() {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let duties = vec![duty(&encode_hex(&pubkey.0), 1337, 96, 3)];
        let store = RwLock::new(store);
        let protection = SlashingProtection::in_memory();

        let wrong = Arc::new(
            MockBeaconNode::new()
                .with_attestation_data(96)
                .with_attestation_index(1)
                .without_attestation_data_check(),
        );
        let err = AttestationService::new(wrong.clone(), context(), protection.clone())
            .attest(96, &duties, &store)
            .await
            .expect_err("must reject an index of 1 before gloas");
        assert!(matches!(err, Error::InconsistentResponse(_)), "got {err:?}");
        assert!(wrong.submitted().is_empty(), "nothing may be signed");

        let right = Arc::new(MockBeaconNode::new().with_attestation_data(96));
        let attested = AttestationService::new(right.clone(), context(), protection)
            .attest(96, &duties, &store)
            .await
            .expect("attests");
        assert_eq!(
            (attested.published, attested.refused),
            (1, 0),
            "the refused answer must not have recorded the target"
        );
    }

    /// The regression test for why `attest` derives the `Eth-Consensus-Version`
    /// header from `data.target.epoch` rather than accepting it from the
    /// caller: the two slots below are one epoch apart and straddle mainnet's
    /// altair boundary, so if the header were derived from anything else (a
    /// cached value, the wrong epoch, an off-by-one), at least one assertion
    /// here would fail. A case where the two epochs' forks agree would not
    /// tell them apart.
    #[tokio::test]
    async fn the_consensus_version_header_tracks_the_target_epochs_fork() {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let pubkey_hex = encode_hex(&pubkey.0);
        let store = RwLock::new(store);

        let altair_fork_epoch = Config::mainnet().altair_fork_epoch;
        let last_phase0_slot = altair_fork_epoch * preset::slots_per_epoch() - 1;
        let first_altair_slot = altair_fork_epoch * preset::slots_per_epoch();

        let phase0_node = Arc::new(MockBeaconNode::new().with_attestation_data(last_phase0_slot));
        AttestationService::new(
            phase0_node.clone(),
            context(),
            SlashingProtection::in_memory(),
        )
        .attest(
            last_phase0_slot,
            &[duty(&pubkey_hex, 1337, last_phase0_slot, 3)],
            &store,
        )
        .await
        .expect("attests");

        let altair_node = Arc::new(MockBeaconNode::new().with_attestation_data(first_altair_slot));
        AttestationService::new(
            altair_node.clone(),
            context(),
            SlashingProtection::in_memory(),
        )
        .attest(
            first_altair_slot,
            &[duty(&pubkey_hex, 1337, first_altair_slot, 3)],
            &store,
        )
        .await
        .expect("attests");

        assert_eq!(
            phase0_node.last_submitted_fork_name().as_deref(),
            Some("phase0")
        );
        assert_eq!(
            altair_node.last_submitted_fork_name().as_deref(),
            Some("altair")
        );
    }

    fn gloas_context() -> Arc<SigningContext> {
        Arc::new(SigningContext::new(
            Config::mainnet().with_fork_epoch(ethlambda_types::beacon::fork::ForkName::Gloas, 10),
            Root::ZERO,
        ))
    }

    /// From gloas `data.index` is the payload signal, so a node answering 1
    /// must see it submitted as 1 and signed as 1: resetting it to zero, as
    /// the electra rule would suggest, signs a vote the node never made.
    #[tokio::test]
    async fn a_gloas_index_of_one_is_submitted_and_signed_unchanged() {
        use blst::min_pk::{PublicKey, Signature};
        use ethlambda_types::beacon::fork::ForkName;

        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let pubkey_hex = encode_hex(&pubkey.0);
        let store = RwLock::new(store);

        let slot = 10 * preset::slots_per_epoch() + 3;
        let node = Arc::new(
            MockBeaconNode::new()
                .with_attestation_data(slot)
                .with_attestation_index(1),
        );
        let attested = AttestationService::new(
            node.clone(),
            gloas_context(),
            SlashingProtection::in_memory(),
        )
        .attest(slot, &[duty(&pubkey_hex, 1337, slot, 3)], &store)
        .await
        .expect("attests");

        assert_eq!(attested.data.expect("data").index, 1);
        let submitted = node.submitted();
        assert_eq!(submitted.len(), 1);
        assert_eq!(submitted[0].data.index, 1, "the index must pass through");
        assert_eq!(node.last_submitted_fork_name().as_deref(), Some("gloas"));
        assert_eq!(node.attestation_data_forks(), vec![ForkName::Gloas]);

        // The signature is over the data with index 1, not over a zeroed copy.
        let mut signed_over = node.attestation_data.expect("set");
        assert_eq!(signed_over.index, 1);
        let root = gloas_context().attestation_signing_root(&signed_over);
        let signature_bytes: [u8; 96] =
            hex::decode(submitted[0].signature.trim_start_matches("0x"))
                .expect("hex")
                .try_into()
                .expect("96 bytes");
        let pk = PublicKey::from_bytes(&pubkey.0).expect("valid pubkey");
        let sig = Signature::from_bytes(&signature_bytes).expect("valid signature");
        let verify = |root: Root| {
            sig.verify(
                true,
                root.as_slice(),
                b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_",
                &[],
                &pk,
                true,
            )
        };
        assert_eq!(verify(root), blst::BLST_ERROR::BLST_SUCCESS);

        signed_over.index = 0;
        assert_ne!(
            verify(gloas_context().attestation_signing_root(&signed_over)),
            blst::BLST_ERROR::BLST_SUCCESS,
            "a vote for index 0 is a different message"
        );
    }

    /// Slots before gloas are asked about under their own fork, so the answer
    /// is held to that fork's `index` rule (0 only), not gloas's.
    #[tokio::test]
    async fn a_pre_gloas_slot_is_asked_about_under_its_own_fork() {
        use ethlambda_types::beacon::fork::ForkName;

        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        let pubkey_hex = encode_hex(&pubkey.0);
        let store = RwLock::new(store);

        let slot = 9 * preset::slots_per_epoch() + 3;
        let node = Arc::new(MockBeaconNode::new().with_attestation_data(slot));
        AttestationService::new(
            node.clone(),
            gloas_context(),
            SlashingProtection::in_memory(),
        )
        .attest(slot, &[duty(&pubkey_hex, 1337, slot, 3)], &store)
        .await
        .expect("attests");
        assert_eq!(node.attestation_data_forks(), vec![ForkName::Phase0]);
    }
}
