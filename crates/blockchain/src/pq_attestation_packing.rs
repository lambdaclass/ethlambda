//! The attestations a PQ block packs and their proofs merged into the block's
//! one `proof`, prepared ahead of the slot when this node proposes it.
//!
//! # Why ahead of the slot
//!
//! The merge folds the selected aggregates' proofs into one, a leanVM proof
//! made in process: about 0.6 s for two children on pq-devnet-0's sidecar,
//! and up to about 2 s in pq-devnet-1's first hours. Block production used to
//! run it when the validator client asked for the block, at the slot's start,
//! so every block this node proposed waited for it. On pq-devnet-0 its blocks
//! reached the network at about 1.0 to 1.2 s, against 0.15 to 0.4 s for
//! Prysm's, Teku's, Lighthouse's and Silver's, which carry the same merged
//! proof; Prysm merges about 9.6 s into the slot before.
//!
//! Nothing the merge reads is new at the slot. A block at slot `S` packs
//! aggregates from `S - MIN_ATTESTATION_INCLUSION_DELAY_PQ` (two slots) and
//! earlier, which this node has held since about half way through `S - 2`,
//! and the state they are selected against is the head's, advanced to `S`. So
//! when the chain actor starts `S`'s payload build, a third of a slot ahead
//! (`crate::payload_attributes`), it starts packing `S`'s attestations too
//! ([`PreparedPqAttestations::start`]). Block production takes the result
//! when it is for the head it builds on and the pool still holds what it was
//! packed from, waiting for a packing still running up to its merge budget
//! ([`PreparedPqAttestations::take`]). A packing production does not use is
//! abandoned.
//!
//! Anything else packs at production, as before: another head (the parent
//! arrived after the preparation started, or a reorg), aggregates that
//! arrived or changed since, a preparation that did not pack everything it
//! selected, or none at all.
//!
//! # One merge at a time
//!
//! leanVM proves one request after another, so the merges share one permit
//! ([`MERGE_PERMIT`]). A packing replaced by another (the head moved) is
//! abandoned and does not start its merge; one already merging finishes,
//! unheard. A packing ahead of the slot waits for the permit, having seconds
//! to spare; production tries it once and packs one committee's attestation
//! when it is held, as it always has.
//!
//! The node's own aggregates prove on the same leanVM, at each aggregator
//! seat's cutoff (`rpc`'s `pq_aggregation`), and the last seat's cutoff is
//! before a third of a slot ahead. So the slot's aggregate proofs have
//! normally all started when a packing asks for leanVM: on pq-devnet-1 each
//! takes about 0.7 s, and the last ends about 8 s into the slot. One still
//! waiting for leanVM then may be proved after the packing's merge, since
//! nothing orders the two.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ethlambda_state_transition::beacon::fork_choice::get_attestation_due_ms;
use ethlambda_state_transition::beacon::pq_block_production::{PqPacked, select_pq_attestations};
use ethlambda_storage::Store;
use ethlambda_storage::pools::PooledPqAggregate;
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::containers::{BeaconState, pq};
use ethlambda_types::beacon::preset::MIN_ATTESTATION_INCLUSION_DELAY_PQ;
use ethlambda_types::beacon::primitives::Slot;
use ethlambda_types::beacon::signing::compute_epoch_at_slot;
use ethlambda_types::primitives::H256;
use tokio::sync::{Semaphore, SemaphorePermit, watch};
use tracing::{debug, info, warn};

use crate::metrics;
use crate::payload_attributes::advance_for_proposal;

/// A merge's measurement record, emitted as a success when its result is
/// installed for its consumer ([`PackedAttestations::installed`], or the send
/// to the prepared slot), as `cancelled` when its consumer gave it up, or as
/// `discarded_late` when the last copy of an uninstalled result is dropped.
/// The pending record and the `ready_kind` it closes as.
type PendingRecord = (
    ethlambda_telemetry::pq_events::proof::Completion,
    &'static str,
);

#[derive(Clone, Default)]
struct Installation(Option<Arc<std::sync::Mutex<Option<PendingRecord>>>>);

impl Installation {
    /// The pending record, taken once whichever copy asks first.
    fn take(&self) -> Option<PendingRecord> {
        self.0
            .as_ref()?
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

impl std::fmt::Debug for Installation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Installation")
    }
}

/// What a PQ block packs: its attestations and the proof of all of them.
#[derive(Debug, Clone, Default)]
pub struct PackedAttestations {
    pub attestations: Vec<pq::Attestation>,
    pub proof: Vec<u8>,
    /// Whether this is everything the selection picked. `false` when the
    /// merge was skipped, failed or ran out of time and one committee's
    /// attestation was packed alone, or when nothing could be selected: a
    /// prepared result like that is not used, and production packs again.
    pub complete: bool,
    /// The pool's candidates the selection ran over, held so production can
    /// tell whether the pool changed since: by identity, and holding them
    /// keeps an address from being reused in between.
    candidates: Vec<Arc<PooledPqAggregate>>,
    /// The merge's pending measurement record, if it merged.
    installation: Installation,
}

impl PackedAttestations {
    fn new(
        attestations: Vec<pq::Attestation>,
        proof: Vec<u8>,
        complete: bool,
        candidates: Vec<Arc<PooledPqAggregate>>,
    ) -> Self {
        Self {
            attestations,
            proof,
            complete,
            candidates,
            installation: Installation::default(),
        }
    }

    /// The result is installed for its consumer: block production about to
    /// use it, or the prepared slot that production reads. Closes the merge's
    /// measurement record as a success then, and not before.
    pub fn installed(&self) {
        if let Some((completion, kind)) = self.installation.take()
            && let Some(operation) = completion.ready(kind)
        {
            ethlambda_telemetry::pq_events::duty::remember_result(&self.proof, operation);
        }
    }

    /// Whether the pool's `current` candidates are the ones this was packed
    /// from.
    fn packed_from(&self, current: &[Arc<PooledPqAggregate>]) -> bool {
        same_aggregates(&self.candidates, current)
    }
}

/// Whether `a` and `b` hold the same pooled aggregates, in any order.
fn same_aggregates(a: &[Arc<PooledPqAggregate>], b: &[Arc<PooledPqAggregate>]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let addresses = |held: &[Arc<PooledPqAggregate>]| {
        let mut addresses: Vec<usize> = held
            .iter()
            .map(|aggregate| Arc::as_ptr(aggregate) as usize)
            .collect();
        addresses.sort_unstable();
        addresses
    };
    addresses(a) == addresses(b)
}

/// One merge at a time: leanVM proves one request after another, so a
/// second merge started while one runs would only push both past their
/// deadlines. A merge that missed its deadline keeps the permit until it
/// ends. Shared by the merge ahead of the slot and the one at production.
static MERGE_PERMIT: Semaphore = Semaphore::const_new(1);

/// How [`pack_attestations`] gets the merge permit.
#[derive(Debug, Clone, Copy)]
pub enum PermitWait<'a> {
    /// Try once and pack one committee's attestation when it is held: block
    /// production, which must not hold the block back for another merge.
    TryOnce,
    /// Wait for it within the merge budget, giving up first if `abandoned`
    /// is set: a packing ahead of the slot.
    Wait { abandoned: &'a AtomicBool },
}

impl PermitWait<'_> {
    /// The `phase` label the merge metrics record this packing under.
    fn phase(self) -> &'static str {
        match self {
            Self::TryOnce => "production",
            Self::Wait { .. } => "ahead",
        }
    }
}

/// The pool's candidates for a block at `slot`: aggregates from
/// `slot - MIN_ATTESTATION_INCLUSION_DELAY_PQ` and earlier.
fn candidates_for(store: &Store, slot: Slot) -> Vec<Arc<PooledPqAggregate>> {
    let latest = slot.saturating_sub(MIN_ATTESTATION_INCLUSION_DELAY_PQ);
    store.pq_aggregate_pool().candidates(latest)
}

/// The attestations a PQ block at `state`'s slot packs and the merged proof
/// of their aggregates. Empty when there are none or the selection fails;
/// one committee's attestation alone when the merge misses its deadline
/// ([`merge_budget`]), fails, or does not get the merge permit.
pub async fn pack_attestations(
    store: &Store,
    state: &BeaconState,
    config: &Config,
    permit_wait: PermitWait<'_>,
) -> PackedAttestations {
    let slot = state.slot();
    let candidates = candidates_for(store, slot);
    if candidates.is_empty() {
        return PackedAttestations::new(Vec::new(), Vec::new(), true, candidates);
    }
    let selected = {
        let (store, state, selected_from) = (store.clone(), state.clone(), candidates.clone());
        tokio::task::spawn_blocking(move || {
            select_pq_attestations(&state, selected_from, &store.committee_cache())
        })
        .await
    };
    let packed = match selected {
        Ok(Ok(packed)) => packed,
        Ok(Err(err)) => {
            warn!(%slot, %err, "Selecting the PQ attestations failed");
            return PackedAttestations::new(Vec::new(), Vec::new(), false, candidates);
        }
        Err(err) => {
            warn!(%slot, %err, "The PQ attestation selection task failed");
            return PackedAttestations::new(Vec::new(), Vec::new(), false, candidates);
        }
    };
    if packed.attestations.is_empty() {
        return PackedAttestations::new(Vec::new(), Vec::new(), true, candidates);
    }
    // One child's proof is the block's as it is; more must be merged.
    let fallback = packed.first_unmerged();
    if packed.children.len() == 1 {
        return unmerged(slot, packed, true, candidates);
    }
    let children = packed.children.len();
    let phase = permit_wait.phase();
    // `outcome` is the merge's, as `metrics::inc_pq_merges` counts it.
    let fall_back = |outcome: &str, reason: &str| {
        metrics::inc_pq_merges(phase, outcome);
        warn!(%slot, children, reason, "Packing one PQ attestation instead of merging every proof");
        match fallback.clone() {
            Some(single) => unmerged(slot, single, false, candidates.clone()),
            None => PackedAttestations::new(Vec::new(), Vec::new(), false, candidates.clone()),
        }
    };
    let Some(remaining) = merge_budget(config, slot) else {
        return fall_back("skipped", "no time left to merge");
    };
    // The merge's inputs are fixed here, and handed to its executor: the
    // permit wait and the blocking pool come next.
    let queued = ethlambda_telemetry::pq_events::point();
    let permit = match merge_permit(permit_wait, remaining).await {
        Ok(permit) => permit,
        // Nobody reads it: no fallback to pack, nothing to warn about.
        Err(NoPermit::Abandoned) => {
            debug!(%slot, "A PQ attestation packing was abandoned before its merge");
            return PackedAttestations::new(Vec::new(), Vec::new(), false, candidates);
        }
        Err(NoPermit::Refused(reason)) => return fall_back("skipped", reason),
    };
    // The wait for the permit came out of the budget.
    let Some(remaining) = merge_budget(config, slot) else {
        return fall_back("skipped", "no time left to merge");
    };
    let budget_ms = remaining.as_millis() as u64;
    let state_for_plan = state.clone();
    let job = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let duty_key = ethlambda_telemetry::pq_events::duty::proposal_key(slot);
        let duty_ref = ethlambda_telemetry::pq_events::duty::get(&duty_key);
        let plan = if ethlambda_telemetry::pq_events::is_enabled() {
            let recorder = ethlambda_telemetry::pq_events::global();
            let seq = ethlambda_telemetry::pq_events::duty::sequence(&duty_key)
                .or_else(|| recorder.map(|r| r.reference()));
            let mut vote_slots: Vec<u64> =
                packed.attestations.iter().map(|a| a.data.slot).collect();
            vote_slots.sort_unstable();
            vote_slots.dedup();
            let mut workload = if duty_ref.is_some() {
                serde_json::json!({
                    "kind": "merge",
                    "purpose": "proposal_preparation",
                    "proposal_slot": slot,
                    "vote_slots": vote_slots,
                })
            } else {
                serde_json::json!({
                    "kind": "merge",
                    "purpose": "reusable_preparation",
                    "vote_slots": vote_slots,
                })
            };
            if let Some(seq) = seq {
                workload["sequence"] = serde_json::json!(seq);
            }
            let plan = ethlambda_telemetry::pq_events::proof::Plan::new(
                ethlambda_telemetry::pq_events::Mode::Production,
                workload,
                duty_ref.clone(),
            );
            if let Some(ref p) = plan {
                if let Some(queued) = queued {
                    p.queued_at(queued);
                }
                use ethlambda_state_transition::beacon::helpers::accessors::get_domain;
                use ethlambda_types::{
                    beacon::{constants::DOMAIN_BEACON_ATTESTER, signing::compute_signing_root},
                    primitives::HashTreeRoot as _,
                };
                let msg_slots = packed.attestations.iter().map(|att| {
                    let domain = get_domain(
                        &state_for_plan,
                        DOMAIN_BEACON_ATTESTER,
                        Some(att.data.target.epoch),
                    );
                    let root = compute_signing_root(att.data.hash_tree_root(), domain);
                    (root.0, att.data.slot)
                });
                p.messages(msg_slots);
            }
            plan
        } else {
            None
        };
        let started = Instant::now();
        let proof = packed.merge().map_err(|err| err.to_string());
        let took = started.elapsed();
        // Recorded and logged when it ends, deadline or not: what a merge
        // costs here, how big it was and how much of the budget it used.
        metrics::observe_pq_merge(phase, took, children, proof.as_ref().ok().map(Vec::len));
        let signatures: usize = packed
            .children
            .iter()
            .flat_map(|(statements, _)| statements)
            .map(|statement| statement.pubkeys.len())
            .sum();
        // No `claims`: they are optional, and counting unique claims would be
        // work done for telemetry alone; the merge itself never counts them.
        let completion = plan.as_ref().and_then(|p| p.take_completion());
        let has_duty = duty_ref.is_some();
        info!(
            %slot,
            attestations = packed.attestations.len(),
            children,
            signatures,
            proof_bytes = proof.as_ref().map_or(0, Vec::len),
            took_ms = took.as_millis() as u64,
            budget_ms,
            ok = proof.is_ok(),
            "Merged PQ attestation proofs"
        );
        proof.map(|proof| (packed, proof, completion, has_duty))
    });
    match tokio::time::timeout(remaining, job).await {
        Ok(Ok(Ok((packed, proof, completion, has_duty)))) => {
            metrics::inc_pq_merges(phase, "merged");
            info!(
                %slot,
                attestations = packed.attestations.len(),
                children,
                proof_bytes = proof.len(),
                "Packed PQ attestations"
            );
            let mut result = PackedAttestations::new(packed.attestations, proof, true, candidates);
            let kind = if has_duty { "proposal" } else { "reusable" };
            result.installation = Installation(
                completion
                    .map(|completion| Arc::new(std::sync::Mutex::new(Some((completion, kind))))),
            );
            result
        }
        Ok(Ok(Err(err))) => fall_back("failed", &format!("the merge failed: {err}")),
        Ok(Err(err)) => fall_back("failed", &format!("the merge task failed: {err}")),
        Err(_) => fall_back(
            "late",
            &format!("the merge missed its {} ms budget", remaining.as_millis()),
        ),
    }
}

/// Why [`merge_permit`] gave no permit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoPermit {
    /// The packing was replaced or given up on: nobody reads its result.
    Abandoned,
    /// The merge cannot run now; the block packs one committee's attestation.
    Refused(&'static str),
}

/// The merge permit, as `permit_wait` says to get it, or why not.
async fn merge_permit(
    permit_wait: PermitWait<'_>,
    budget: Duration,
) -> Result<SemaphorePermit<'static>, NoPermit> {
    match permit_wait {
        PermitWait::TryOnce => MERGE_PERMIT
            .try_acquire()
            .map_err(|_| NoPermit::Refused("a merge is still running")),
        PermitWait::Wait { abandoned } => {
            if abandoned.load(Ordering::Acquire) {
                return Err(NoPermit::Abandoned);
            }
            let permit = tokio::time::timeout(budget, MERGE_PERMIT.acquire())
                .await
                .map_err(|_| NoPermit::Refused("no merge permit within the budget"))?
                .map_err(|_| NoPermit::Refused("the merge permit is closed"))?;
            // Abandoned while it waited: leave the permit to whoever needs it.
            if abandoned.load(Ordering::Acquire) {
                return Err(NoPermit::Abandoned);
            }
            Ok(permit)
        }
    }
}

/// `packed` with its one child's proof as the block's, nothing merged:
/// everything selected when `complete`, a fallback otherwise.
fn unmerged(
    slot: Slot,
    packed: PqPacked,
    complete: bool,
    candidates: Vec<Arc<PooledPqAggregate>>,
) -> PackedAttestations {
    match packed.merge() {
        Ok(proof) => {
            info!(
                %slot,
                attestations = packed.attestations.len(),
                proof_bytes = proof.len(),
                "Packed PQ attestations"
            );
            PackedAttestations::new(packed.attestations, proof, complete, candidates)
        }
        Err(err) => {
            warn!(%slot, %err, "A single PQ proof would not pass through the merge");
            PackedAttestations::new(Vec::new(), Vec::new(), false, candidates)
        }
    }
}

/// How long a merge for a block at `slot` may take: until three quarters of
/// the slot's attestation deadline, so the block still reaches the attesters
/// in time. `None` once that point has passed. A merge started ahead of the
/// slot gets the same deadline, and so the whole lead on top.
pub fn merge_budget(config: &Config, slot: Slot) -> Option<Duration> {
    let due_ms = get_attestation_due_ms(compute_epoch_at_slot(slot), config);
    let deadline_ms = config
        .genesis_time
        .saturating_mul(1000)
        .saturating_add(slot.saturating_mul(config.slot_duration_ms))
        .saturating_add(due_ms.saturating_mul(3) / 4);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64);
    deadline_ms
        .checked_sub(now_ms)
        .filter(|&left| left > 0)
        .map(Duration::from_millis)
}

/// The packing the chain actor started ahead of the next PQ proposal of this
/// node, shared with block production. Holds one: the latest started.
#[derive(Clone, Default)]
pub struct PreparedPqAttestations(Arc<Mutex<Option<Prepared>>>);

struct Prepared {
    slot: Slot,
    head_root: H256,
    /// `None` until the packing ends. Closed without a value when it could
    /// not start (no head state, or it would not advance to the slot).
    packed: watch::Receiver<Option<Arc<PackedAttestations>>>,
    /// Set when another packing replaces this one, so it does not take the
    /// merge permit from it.
    abandoned: Arc<AtomicBool>,
}

/// What [`PreparedPqAttestations::claim`] hands the packing it registers.
struct Claim {
    packed: watch::Sender<Option<Arc<PackedAttestations>>>,
    abandoned: Arc<AtomicBool>,
}

impl PreparedPqAttestations {
    /// Start packing, off the caller, the attestations of a block at `slot`
    /// on `head_root`. Nothing happens when the same packing is already under
    /// way or done; a packing for another slot or head is replaced and
    /// abandoned (one already merging finishes, unheard).
    pub fn start(&self, store: Store, head_root: H256, slot: Slot) {
        let Some(claim) = self.claim(slot, head_root) else {
            return;
        };
        let prepared = self.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let config = store.config();
            let advanced = {
                let (store, config) = (store.clone(), config.clone());
                tokio::task::spawn_blocking(move || {
                    let head_state = store
                        .get_state(&head_root)
                        .map_err(|err| err.to_string())?
                        .ok_or_else(|| "the head state is not held".to_string())?;
                    advance_for_proposal(&store, head_root, &head_state, slot, &config)
                        .map_err(|err| err.to_string())
                })
                .await
                .map_err(|err| err.to_string())
                .flatten()
            };
            let state = match advanced {
                Ok(state) => state,
                Err(err) => {
                    warn!(%slot, %err, "Could not advance the head state to pack the next PQ block's attestations ahead");
                    // So a later start for the same slot and head can try
                    // again rather than find this one registered.
                    prepared.release(&claim.abandoned);
                    return;
                }
            };
            let wait = PermitWait::Wait {
                abandoned: &claim.abandoned,
            };
            let packed = pack_attestations(&store, &state, &config, wait).await;
            if claim.abandoned.load(Ordering::Acquire) {
                // Never installed: the packing was given up for another head,
                // a later slot, or a production that stopped waiting.
                if let Some((completion, _)) = packed.installation.take() {
                    completion.discard("cancelled", "other");
                }
                debug!(%slot, head_root = %ShortRoot(&head_root.0), "Abandoned the next PQ block's attestation packing");
                return;
            }
            info!(
                %slot,
                head_root = %ShortRoot(&head_root.0),
                attestations = packed.attestations.len(),
                complete = packed.complete,
                took_ms = started.elapsed().as_millis() as u64,
                "Packed the next PQ block's attestations ahead of its slot"
            );
            // Installed by the send, if it reaches the prepared slot: the
            // record closes on that. The proof is linked to its operation
            // before the send, which can wake a production that reads the
            // link at once, and keyed beforehand so the result goes out as
            // the only copy.
            let pending = packed.installation.take();
            if let Some((completion, _)) = &pending
                && let Some(operation) = completion.operation()
                && let Some(proof_key) =
                    ethlambda_telemetry::pq_events::duty::proof_key(&packed.proof)
            {
                ethlambda_telemetry::pq_events::duty::remember_result_key(proof_key, operation);
            }
            let sent = claim.packed.send(Some(Arc::new(packed)));
            if let Some((completion, kind)) = pending {
                if sent.is_err() {
                    completion.discard("cancelled", "other");
                } else {
                    let _ = completion.ready(kind);
                }
            }
        });
    }

    /// Takes the attestations packed ahead of a block at `slot` on
    /// `head_root`, waiting up to `budget` for a packing still under way.
    /// `None` when none was started for that slot and head, it did not pack
    /// everything it selected, the pool's candidates changed since, or it did
    /// not end in time: block production packs them itself then.
    ///
    /// Taken once either way, as [`crate::PreparedPayloads::take`] is. A
    /// packing production does not use (for this slot on another head, for an
    /// earlier slot, or one it gave up waiting for) is abandoned as it goes,
    /// so it does not take the merge permit production may need next.
    pub async fn take(
        &self,
        store: &Store,
        slot: Slot,
        head_root: H256,
        budget: Duration,
    ) -> Option<PackedAttestations> {
        let (mut receiver, abandoned) = {
            let mut held = self
                .0
                .lock()
                .expect("prepared PQ attestations lock poisoned");
            // One for a later slot is the next proposal's: left alone.
            if held.as_ref()?.slot > slot {
                return None;
            }
            let prepared = held.take()?;
            if prepared.slot != slot || prepared.head_root != head_root {
                prepared.abandoned.store(true, Ordering::Release);
                return None;
            }
            (prepared.packed, prepared.abandoned)
        };
        let ready = match tokio::time::timeout(budget, receiver.wait_for(Option::is_some)).await {
            Ok(Ok(ready)) => ready.clone()?,
            // Gave up waiting, or it never started.
            _ => {
                abandoned.store(true, Ordering::Release);
                return None;
            }
        };
        // The last holder but this one, once the receiver goes: the sender
        // dropped after sending.
        drop(receiver);
        let packed = Arc::try_unwrap(ready).unwrap_or_else(|shared| (*shared).clone());
        (packed.complete && packed.packed_from(&candidates_for(store, slot))).then_some(packed)
    }

    /// Register a packing for `slot` on `head_root` and hand back what it
    /// sends its result through, or `None` when one for those is already
    /// registered. The packing it replaces, if any, is abandoned.
    fn claim(&self, slot: Slot, head_root: H256) -> Option<Claim> {
        let mut held = self
            .0
            .lock()
            .expect("prepared PQ attestations lock poisoned");
        if let Some(prepared) = held.as_ref() {
            if prepared.slot == slot && prepared.head_root == head_root {
                return None;
            }
            prepared.abandoned.store(true, Ordering::Release);
        }
        let (packed, receiver) = watch::channel(None);
        let abandoned = Arc::new(AtomicBool::new(false));
        *held = Some(Prepared {
            slot,
            head_root,
            packed: receiver,
            abandoned: abandoned.clone(),
        });
        Some(Claim { packed, abandoned })
    }

    /// Forget the packing `abandoned` belongs to, when it is still the one
    /// held.
    fn release(&self, abandoned: &Arc<AtomicBool>) {
        let mut held = self
            .0
            .lock()
            .expect("prepared PQ attestations lock poisoned");
        if held
            .as_ref()
            .is_some_and(|prepared| Arc::ptr_eq(&prepared.abandoned, abandoned))
        {
            *held = None;
        }
    }

    /// Whether a packing for `slot` on `head_root` is registered.
    #[cfg(test)]
    fn holds(&self, slot: Slot, head_root: H256) -> bool {
        self.0
            .lock()
            .expect("prepared PQ attestations lock poisoned")
            .as_ref()
            .is_some_and(|prepared| prepared.slot == slot && prepared.head_root == head_root)
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::containers::pq::{AggregationBits, Attestation};
    use ethlambda_types::beacon::containers::shared::AttestationData;

    use super::*;

    fn aggregate() -> Arc<PooledPqAggregate> {
        Arc::new(PooledPqAggregate {
            attestation: Attestation {
                aggregation_bits: AggregationBits::default(),
                data: AttestationData::default(),
                committee_bits: Default::default(),
            },
            committee_index: 0,
            attesting_indices: Vec::new(),
            signers: Vec::new(),
            proof: Default::default(),
        })
    }

    fn packing(complete: bool) -> PackedAttestations {
        PackedAttestations::new(Vec::new(), vec![1, 2, 3], complete, Vec::new())
    }

    /// A preparation holding `packed` (still under way when `None`) for
    /// `slot` on `head_root`, the sender a packing would answer through, and
    /// the packing's abandoned flag.
    fn held(
        slot: Slot,
        head_root: H256,
        packed: Option<PackedAttestations>,
    ) -> (
        PreparedPqAttestations,
        watch::Sender<Option<Arc<PackedAttestations>>>,
        Arc<AtomicBool>,
    ) {
        let (sender, receiver) = watch::channel(packed.map(Arc::new));
        let abandoned = Arc::new(AtomicBool::new(false));
        let prepared = PreparedPqAttestations(Arc::new(Mutex::new(Some(Prepared {
            slot,
            head_root,
            packed: receiver,
            abandoned: abandoned.clone(),
        }))));
        (prepared, sender, abandoned)
    }

    fn empty_pool_store() -> Store {
        crate::tests::beacon_store(0, 0)
    }

    #[test]
    fn candidates_are_the_same_by_identity_in_any_order() {
        let (a, b) = (aggregate(), aggregate());
        assert!(same_aggregates(
            &[a.clone(), b.clone()],
            &[b.clone(), a.clone()]
        ));
        assert!(
            !same_aggregates(std::slice::from_ref(&a), std::slice::from_ref(&b)),
            "equal content, another aggregate"
        );
        assert!(!same_aggregates(std::slice::from_ref(&a), &[a.clone(), b]));
        assert!(same_aggregates(&[], &[]));
    }

    #[tokio::test]
    async fn a_complete_packing_is_taken_once_for_its_own_slot_and_head() {
        let root = H256::repeat_byte(1);
        let store = empty_pool_store();
        let budget = Duration::from_millis(50);
        let (prepared, _sender, abandoned) = held(10, root, Some(packing(true)));
        let taken = prepared.take(&store, 10, root, budget).await;
        assert_eq!(taken.map(|packed| packed.proof), Some(vec![1, 2, 3]));
        assert!(!abandoned.load(Ordering::Acquire));
        assert!(
            prepared.take(&store, 10, root, budget).await.is_none(),
            "taken once"
        );
        assert!(
            PreparedPqAttestations::default()
                .take(&store, 10, root, budget)
                .await
                .is_none()
        );
    }

    /// A packing production does not use is dropped and abandoned, so it
    /// does not take the merge permit production may need: one for this slot
    /// on another head, one for an earlier slot, and one it gave up waiting
    /// for. The next proposal's is left alone.
    #[tokio::test]
    async fn a_packing_production_does_not_use_is_abandoned() {
        let (root, other) = (H256::repeat_byte(1), H256::repeat_byte(2));
        let store = empty_pool_store();
        let budget = Duration::from_millis(20);

        let (prepared, _sender, abandoned) = held(10, root, None);
        assert!(prepared.take(&store, 10, other, budget).await.is_none());
        assert!(abandoned.load(Ordering::Acquire), "another head");
        assert!(!prepared.holds(10, root));

        let (prepared, _sender, abandoned) = held(10, root, None);
        assert!(prepared.take(&store, 11, root, budget).await.is_none());
        assert!(abandoned.load(Ordering::Acquire), "an earlier slot");

        let (prepared, _sender, abandoned) = held(10, root, None);
        assert!(prepared.take(&store, 10, root, budget).await.is_none());
        assert!(abandoned.load(Ordering::Acquire), "gave up waiting");

        let (prepared, _sender, abandoned) = held(11, root, None);
        assert!(prepared.take(&store, 10, root, budget).await.is_none());
        assert!(!abandoned.load(Ordering::Acquire), "the next proposal's");
        assert!(prepared.holds(11, root));
    }

    /// A packing that fell back to one committee's attestation is left to
    /// production, which may yet merge everything.
    #[tokio::test]
    async fn a_partial_packing_is_not_taken() {
        let root = H256::repeat_byte(1);
        let (prepared, _sender, _) = held(10, root, Some(packing(false)));
        let taken = prepared
            .take(&empty_pool_store(), 10, root, Duration::from_millis(50))
            .await;
        assert!(taken.is_none());
    }

    /// A packing made from other candidates than the pool's now is stale: an
    /// aggregate arrived or was replaced since, so production packs again.
    #[tokio::test]
    async fn a_packing_from_other_candidates_is_not_taken() {
        let root = H256::repeat_byte(1);
        let mut stale = packing(true);
        stale.candidates = vec![aggregate()];
        let (prepared, _sender, _) = held(10, root, Some(stale));
        let taken = prepared
            .take(&empty_pool_store(), 10, root, Duration::from_millis(50))
            .await;
        assert!(taken.is_none(), "the pool is empty now");
    }

    /// A packing still under way is waited for, up to the budget.
    #[tokio::test]
    async fn a_packing_under_way_is_waited_for_up_to_the_budget() {
        let root = H256::repeat_byte(1);
        let store = empty_pool_store();
        let (prepared, sender, abandoned) = held(10, root, None);
        let waiting = {
            let (prepared, store) = (prepared.clone(), store.clone());
            tokio::spawn(async move {
                prepared
                    .take(&store, 10, root, Duration::from_secs(5))
                    .await
            })
        };
        sender.send(Some(Arc::new(packing(true)))).unwrap();
        let taken = waiting.await.unwrap();
        assert_eq!(taken.map(|packed| packed.proof), Some(vec![1, 2, 3]));
        assert!(!abandoned.load(Ordering::Acquire));
    }

    /// A packing that never started (its sender gone without a value) gives
    /// nothing at once rather than holding production to its budget.
    #[tokio::test]
    async fn a_packing_that_never_started_gives_nothing_at_once() {
        let root = H256::repeat_byte(1);
        let (prepared, sender, _) = held(10, root, None);
        drop(sender);
        let started = Instant::now();
        let taken = prepared
            .take(&empty_pool_store(), 10, root, Duration::from_secs(5))
            .await;
        assert!(taken.is_none());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    /// A packing is claimed once per slot and head. Another head or slot
    /// replaces it and abandons it, and one released after failing to start
    /// can be claimed again.
    #[test]
    fn a_packing_is_claimed_once_per_slot_and_head() {
        let (root, other) = (H256::repeat_byte(1), H256::repeat_byte(2));
        let prepared = PreparedPqAttestations::default();
        let first = prepared.claim(10, root).expect("first claim");
        assert!(prepared.claim(10, root).is_none(), "already under way");
        assert!(prepared.holds(10, root));

        let second = prepared.claim(10, other).expect("another head");
        assert!(first.abandoned.load(Ordering::Acquire), "replaced");
        assert!(!second.abandoned.load(Ordering::Acquire));
        assert!(prepared.holds(10, other) && !prepared.holds(10, root));

        // A replaced packing's release leaves its replacement alone.
        prepared.release(&first.abandoned);
        assert!(prepared.holds(10, other));
        prepared.release(&second.abandoned);
        assert!(!prepared.holds(10, other));
        assert!(prepared.claim(10, other).is_some(), "claimable again");
    }

    /// An abandoned packing gives the merge permit up without taking it.
    /// A network aggregate of every member of `committee` at `data`'s slot.
    fn full_aggregate(
        state: &BeaconState,
        store: &Store,
        data: AttestationData,
        committee: u64,
    ) -> PooledPqAggregate {
        use ethlambda_state_transition::beacon::helpers::accessors::CommitteeCacheExt as _;
        let members = store
            .committee_cache()
            .committees(state, data.target.epoch)
            .committee(data.slot, committee)
            .unwrap()
            .to_vec();
        let mut aggregation_bits = AggregationBits::with_length(members.len());
        for position in 0..members.len() {
            aggregation_bits.set(position, true).unwrap();
        }
        let mut committee_bits = pq::CommitteeBits::new();
        committee_bits.set(committee as usize, true).unwrap();
        let signers = members.clone();
        let mut attesting_indices = members;
        attesting_indices.sort_unstable();
        PooledPqAggregate {
            attestation: Attestation {
                aggregation_bits,
                data,
                committee_bits,
            },
            committee_index: committee,
            attesting_indices,
            signers,
            proof: vec![committee as u8; 4].try_into().unwrap(),
        }
    }

    /// A packing with two proofs to merge and no time left for it packs
    /// without them, and `/metrics` counts the merge as skipped under the
    /// packing's phase: ahead of the slot, or at production.
    #[tokio::test]
    async fn a_merge_with_no_time_left_is_counted_as_skipped_by_phase() {
        use ethlambda_metrics::series_value;
        use ethlambda_state_transition::beacon::helpers::accessors::{
            get_block_root, get_block_root_at_slot,
        };
        use ethlambda_state_transition::beacon::helpers::test_state::with_validators_at;
        use ethlambda_types::beacon::containers::shared::Checkpoint;
        use ethlambda_types::beacon::fork::ForkName;
        use ethlambda_types::beacon::preset;

        // Two committees per slot under either preset.
        let validators = 2 * preset::slots_per_epoch() * preset::target_committee_size();
        let state = with_validators_at(ForkName::Pq, validators as usize);
        let store = empty_pool_store();
        let data_slot = state.slot() - MIN_ATTESTATION_INCLUSION_DELAY_PQ;
        let epoch = compute_epoch_at_slot(data_slot);
        let data = AttestationData {
            slot: data_slot,
            index: 0,
            beacon_block_root: get_block_root_at_slot(&state, data_slot).unwrap(),
            source: state.current_justified_checkpoint(),
            target: Checkpoint {
                epoch,
                root: get_block_root(&state, epoch).unwrap(),
            },
        };
        for committee in 0..2 {
            let aggregate = full_aggregate(&state, &store, data, committee);
            store.pq_aggregate_pool().insert(aggregate);
        }
        // Genesis at the UNIX epoch: the state's slot ended long ago.
        let mut config = Config::mainnet();
        config.genesis_time = 0;
        assert!(merge_budget(&config, state.slot()).is_none());

        let skipped = |phase: &str| {
            let series =
                format!(r#"lean_beacon_pq_merges_total{{outcome="skipped",phase="{phase}"}}"#);
            series_value(&series).unwrap_or(0.0)
        };
        let abandoned = AtomicBool::new(false);
        let waits = [
            ("production", PermitWait::TryOnce),
            (
                "ahead",
                PermitWait::Wait {
                    abandoned: &abandoned,
                },
            ),
        ];
        for (phase, wait) in waits {
            let before = skipped(phase);
            let packed = pack_attestations(&store, &state, &config, wait).await;
            assert!(!packed.complete, "{phase}");
            assert!(packed.proof.is_empty(), "{phase}");
            assert_eq!(skipped(phase) - before, 1.0, "{phase}");
        }
    }

    #[tokio::test]
    async fn an_abandoned_packing_does_not_take_the_merge_permit() {
        let abandoned = AtomicBool::new(true);
        let wait = PermitWait::Wait {
            abandoned: &abandoned,
        };
        let refused = merge_permit(wait, Duration::from_secs(1)).await.err();
        assert_eq!(refused, Some(NoPermit::Abandoned));
        assert_eq!(MERGE_PERMIT.available_permits(), 1);
    }
}
