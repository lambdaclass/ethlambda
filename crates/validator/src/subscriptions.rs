//! Telling the beacon node which attestation subnets to find peers on.
//!
//! Without this the beacon node has no reason to be on the subnet an
//! attestation is published to, and the attestation reaches nobody. The
//! specification also makes this the signal by which a node learns which
//! validators are attached to it, which is why one entry is sent per validator
//! per duty even when several share a committee.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use crate::aggregation_selection::selection_for;
use crate::beacon_node::BeaconNodeApi;
use ethlambda_types::beacon::primitives::Epoch;

use crate::beacon_node::dto::{
    AttesterDutyDto, CommitteeSubscriptionDto, SyncCommitteeSubscriptionDto, SyncDutyDto,
    parse_pubkey,
};
use crate::error::{Error, Result};
use crate::keys::ValidatorStore;
use crate::signing::{SigningContext, sign_all_within};

/// How long the selection proofs of one round of subscriptions may take.
///
/// Longer than a duty's `SIGNING_BUDGET`, because what stands behind the two
/// differs. A duty has a slot deadline and publishes what it has. This runs
/// in a task of its own that nothing waits on, and a proof that misses the
/// budget is a duty subscribed without the aggregator role: the beacon node
/// then does not keep the subnet for it, and if the aggregation tick finds
/// the validator was selected after all, it has little or nothing to
/// aggregate. Proofs are remembered, so in steady state a round asks for
/// about one new proof per key and any budget fits. It is at startup, with
/// two epochs of duties all new, or with thousands of remote keys behind a
/// slow link, that the proofs queue for the signer's request slots and a
/// duty's two seconds would send several hundred duties out without the
/// role. One request's own timeout is the natural bound: a signer that has
/// not answered in that long is not going to.
///
/// The subscriptions go out together, after the last proof, so a signer
/// that hangs holds every one of them back this long. That is affordable
/// here: the schedule covers this epoch and the next, so the duties that are
/// near were subscribed an epoch ago.
pub const SUBSCRIPTION_SIGNING_BUDGET: Duration = Duration::from_secs(8);

/// Send one subscription per held duty, claiming the aggregator role for the
/// duties this client was selected for.
///
/// `is_aggregator` is not a preference. It is the answer
/// [`crate::aggregation_selection`] computes from a signature over the slot,
/// and the beacon node checks the same thing when the aggregate arrives, so
/// there is nothing here to decide. What the flag does is tell the node to keep
/// the subnet subscribed for the whole slot and collect the votes this client
/// will ask it to fold, which is why it has to be sent ahead of time rather
/// than discovered when the aggregation duty runs.
///
/// A duty whose selection cannot be computed is sent with the flag clear rather
/// than dropped. The subscription is what puts the beacon node on the subnet at
/// all, so losing it would cost that validator its plain attestation as well as
/// its aggregate.
pub async fn subscribe<B: BeaconNodeApi>(
    beacon_node: &Arc<B>,
    duties: &[AttesterDutyDto],
    store: &RwLock<ValidatorStore>,
    context: &SigningContext,
) -> Result<()> {
    if duties.is_empty() {
        return Ok(());
    }

    // Every selection proof is asked for at once, each within this call's
    // own budget: one request per duty in series would cost a slow or
    // unreachable signer as many round trips as there are duties before any
    // subscription went out. Bounded this way it costs
    // `SUBSCRIPTION_SIGNING_BUDGET` at most, and the proofs that did arrive
    // are remembered for the aggregation tick (see
    // `SigningContext::sign_selection_proof`). With distributed mode on,
    // nothing is signed here: the role comes from the middleware's combined
    // proofs held so far, and a duty with none subscribes without it, to be
    // sent again with the role once `crate::distributed` has a proof that
    // selects it. The duty loop runs this from a task of its own, after the
    // slot's block, so that budget is never spent ahead of a proposal, or of
    // any other duty.
    let mut is_aggregator = vec![false; duties.len()];
    let mut keyed = Vec::with_capacity(duties.len());
    for (position, duty) in duties.iter().enumerate() {
        // At a PQ slot the node names the aggregators (the aggregation
        // committee); there is no selection proof to sign.
        if let Some(pq_aggregator) = duty.is_aggregator {
            is_aggregator[position] = pq_aggregator;
            continue;
        }
        match parse_pubkey(&duty.pubkey) {
            Ok(pubkey) => keyed.push((position, duty, pubkey)),
            Err(err) => warn!(
                slot = duty.slot,
                validator = duty.validator_index,
                %err,
                "Duty carried an unreadable pubkey; subscribing without the role"
            ),
        }
    }
    let selections = sign_all_within(
        SUBSCRIPTION_SIGNING_BUDGET,
        keyed
            .iter()
            .map(|(_, duty, pubkey)| (*pubkey, selection_for(context, store, duty))),
    )
    .await;
    for ((position, duty, _), selection) in keyed.into_iter().zip(selections) {
        match selection {
            Ok(selection) => is_aggregator[position] = selection.is_some(),
            // A key the keymanager deleted since the schedule was fetched:
            // nothing failed to sign, so nothing is counted. Its subscription
            // still goes out, without the role, like any other it cannot
            // claim one for.
            Err(Error::UnknownValidator(_)) => debug!(
                slot = duty.slot,
                validator = duty.validator_index,
                "Duty names a key this client no longer holds; subscribing without the role"
            ),
            Err(err) => {
                warn!(
                    slot = duty.slot,
                    validator = duty.validator_index,
                    %err,
                    "Could not compute aggregator selection; subscribing without the role"
                );
                crate::metrics::inc_signing_failures();
            }
        }
    }

    let subscriptions: Vec<CommitteeSubscriptionDto> = duties
        .iter()
        .zip(is_aggregator)
        .map(|(duty, is_aggregator)| CommitteeSubscriptionDto {
            validator_index: duty.validator_index,
            committee_index: duty.committee_index,
            committees_at_slot: duty.committees_at_slot,
            slot: duty.slot,
            is_aggregator,
        })
        .collect();

    let aggregating = subscriptions
        .iter()
        .filter(|entry| entry.is_aggregator)
        .count();
    info!(
        count = subscriptions.len(),
        aggregating, "Subscribing to attestation subnets"
    );
    beacon_node.subscribe_committees(&subscriptions).await
}

/// Tell the node which sync committee seats this client holds, so it joins
/// their subnets until `until_epoch` (exclusive). One entry per duty.
///
/// Re-sent every epoch by the caller, since a node forgets on restart.
pub async fn subscribe_sync<B: BeaconNodeApi>(
    beacon_node: &Arc<B>,
    duties: &[SyncDutyDto],
    until_epoch: Epoch,
) -> Result<()> {
    if duties.is_empty() {
        return Ok(());
    }
    let subscriptions: Vec<SyncCommitteeSubscriptionDto> = duties
        .iter()
        .map(|duty| SyncCommitteeSubscriptionDto {
            validator_index: duty.validator_index,
            sync_committee_indices: duty.validator_sync_committee_indices.clone(),
            until_epoch,
        })
        .collect();
    info!(
        count = subscriptions.len(),
        until_epoch, "Subscribing to sync committee subnets"
    );
    beacon_node.subscribe_sync_committees(&subscriptions).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregation_selection::is_aggregator;
    use crate::beacon_node::dto::encode_hex;
    use crate::beacon_node::mock::MockBeaconNode;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::primitives::{BlsPubkey, Root};

    fn secret() -> [u8; 32] {
        hex::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
            .expect("valid hex")
            .try_into()
            .expect("32 bytes")
    }

    fn context() -> SigningContext {
        SigningContext::new(Config::mainnet(), Root::ZERO)
    }

    fn store() -> (RwLock<ValidatorStore>, BlsPubkey) {
        let mut store = ValidatorStore::new();
        let pubkey = store.insert_secret("test", &secret()).expect("inserts");
        (RwLock::new(store), pubkey)
    }

    fn duty(
        pubkey: &BlsPubkey,
        validator_index: u64,
        slot: u64,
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

    #[tokio::test]
    async fn one_subscription_is_sent_per_duty() {
        let node = Arc::new(MockBeaconNode::new());
        let (store, pubkey) = store();
        let duties = vec![
            duty(&pubkey, 1, 96, 2),
            duty(&pubkey, 2, 96, 2),
            duty(&pubkey, 3, 97, 5),
        ];
        subscribe(&node, &duties, &store, &context())
            .await
            .expect("subscribes");

        let sent = node.subscriptions();
        assert_eq!(
            sent.len(),
            3,
            "validators sharing a committee must not be deduplicated"
        );
        assert_eq!(sent[0].validator_index, 1);
        assert_eq!(sent[2].slot, 97);
    }

    #[tokio::test]
    async fn one_sync_subscription_is_sent_per_duty() {
        let node = Arc::new(MockBeaconNode::new());
        let duties = vec![
            SyncDutyDto {
                pubkey: "0x00".to_string(),
                validator_index: 1,
                validator_sync_committee_indices: vec![3, 130],
            },
            SyncDutyDto {
                pubkey: "0x00".to_string(),
                validator_index: 2,
                validator_sync_committee_indices: vec![400],
            },
        ];
        subscribe_sync(&node, &duties, 256).await.expect("sends");
        subscribe_sync(&node, &[], 256).await.expect("no-op");

        let sent = node.sync_subscriptions();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].sync_committee_indices, vec![3, 130]);
        assert_eq!(sent[1].until_epoch, 256);
    }

    #[tokio::test]
    async fn nothing_is_sent_when_there_are_no_duties() {
        let node = Arc::new(MockBeaconNode::new());
        let (store, _) = store();
        subscribe(&node, &[], &store, &context())
            .await
            .expect("no-op");
        assert!(node.subscriptions().is_empty());
    }

    /// The flag must be the selection rule's answer, not a constant either way.
    /// Asserted against the rule itself rather than against a hardcoded
    /// expectation, since which slots select this key is a property of SHA-256
    /// that would be meaningless to write down.
    #[tokio::test]
    async fn the_aggregator_flag_is_the_selection_rules_answer() {
        let node = Arc::new(MockBeaconNode::new());
        let (store, pubkey) = store();
        let context = context();

        let duties: Vec<AttesterDutyDto> =
            (96..128).map(|slot| duty(&pubkey, 1, slot, 2)).collect();
        subscribe(&node, &duties, &store, &context)
            .await
            .expect("subscribes");

        for (duty, sent) in duties.iter().zip(node.subscriptions()) {
            let proof = context
                .sign_selection_proof(&store, &pubkey, duty.slot)
                .await
                .expect("signs");
            assert_eq!(
                sent.is_aggregator,
                is_aggregator(duty.committee_length, &proof),
                "slot {} disagreed with the selection rule",
                duty.slot
            );
        }
    }

    /// Over a full epoch of slots the flag must be set for some and clear for
    /// others. Without this, a bug that always answered one way would satisfy
    /// the test above, which only checks agreement with the same computation.
    #[tokio::test]
    async fn the_role_is_claimed_for_some_slots_and_not_others() {
        let node = Arc::new(MockBeaconNode::new());
        let (store, pubkey) = store();

        let duties: Vec<AttesterDutyDto> = (0..64).map(|slot| duty(&pubkey, 1, slot, 2)).collect();
        subscribe(&node, &duties, &store, &context())
            .await
            .expect("subscribes");

        let claimed = node
            .subscriptions()
            .iter()
            .filter(|entry| entry.is_aggregator)
            .count();
        assert!(
            claimed > 0 && claimed < duties.len(),
            "expected a mix over 64 slots, got {claimed}"
        );
    }

    /// A duty this client cannot sign for still has to be subscribed. The
    /// subscription is what puts the beacon node on the subnet, so dropping it
    /// would cost that validator its plain attestation too.
    #[tokio::test]
    async fn a_duty_for_an_unknown_validator_is_still_subscribed_without_the_role() {
        let node = Arc::new(MockBeaconNode::new());
        let (store, _) = store();
        let stranger = BlsPubkey([9; 48]);

        subscribe(&node, &[duty(&stranger, 1, 96, 2)], &store, &context())
            .await
            .expect("subscribes");

        let sent = node.subscriptions();
        assert_eq!(sent.len(), 1, "the subscription must still be sent");
        assert!(!sent[0].is_aggregator);
    }
}
