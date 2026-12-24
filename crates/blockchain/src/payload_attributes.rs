//! Beacon payload attributes: what a block at a slot asks the execution client
//! to build, for both block production and the `payload_attributes` event.
//!
//! Two halves share this module so that they cannot disagree:
//!
//! - **Preparation**, used by the Beacon API's `produceBlockV3`/`produceBlockV4`
//!   and by the event: advancing the head state to the proposal slot, the
//!   gloas parent-payload choice, the fee recipient, and the
//!   `PayloadAttributesV3`/`V4` built from them.
//! - **The event**, published by the chain actor. A third of a slot before
//!   each slot (Lighthouse's default `--prepare-payload-lookahead`), the actor
//!   computes the next slot's attributes on a blocking worker and publishes
//!   them on the bus, then again whenever an input to them changes before the
//!   slot: the head, on gloas the parent payload branch (the head's payload
//!   arriving, or the PTC's votes on it) and the proposer's signed
//!   preferences, and the fee recipient `prepare_beacon_proposer` names
//!   ([`AttributesKey`]). It publishes only when someone is subscribed, and
//!   only for a proposer a validator client registered through
//!   `prepare_beacon_proposer`, unless `--always-prepare-payload` asks for
//!   every slot. External block builders (buildoor, for one) build from this
//!   stream.
//!
//! The same computation starts the payload build ahead of the slot, as every
//! other consensus client does (lambdaclass/ethlambda#894): with an execution
//! client configured, the actor holds the build to ride on the ordered
//! forkchoice sender task's next `forkchoiceUpdated` for that head, and the
//! sender task keeps the payload id in [`PreparedPayloads`]. `produceBlockV3`
//! and `produceBlockV4` collect that build when their own attributes match, at
//! once when it started at least `PAYLOAD_BUILD_WINDOW` before (the execution
//! client has then had seconds to fill it), and otherwise ask the sender task
//! to start one themselves. This runs for the same proposers as the event,
//! whether or not anyone is subscribed to it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ethlambda_engine::ForkchoiceStateV1;
use ethlambda_engine::building::{PayloadAttributesV3, PayloadAttributesV4, PayloadId};
use ethlambda_state_transition::beacon::block_production::{
    PayloadInputs, advance_to_slot, payload_inputs,
};
use ethlambda_state_transition::beacon::builder_market::SharedBuilderMarket;
use ethlambda_state_transition::beacon::fork_choice::{
    advance_to_epoch_start, get_head_node, should_build_on_full,
};
use ethlambda_state_transition::beacon::gloas_block_production::{
    GloasPayloadInputs, gloas_payload_inputs,
};
use ethlambda_state_transition::beacon::gossip::proposer_preferences::dependent_root_at;
use ethlambda_state_transition::beacon::helpers::accessors::get_beacon_proposer_index;
use ethlambda_state_transition::beacon::helpers::fulu::lookahead_proposer;
use ethlambda_state_transition::beacon::helpers::misc::compute_start_slot_at_epoch;
use ethlambda_storage::{CacheKey, Chain, PubkeyIndexCache, Store};
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::containers::{
    BeaconState, SignedBeaconBlock,
    gloas::{ExecutionRequests, SignedProposerPreferences},
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::fork_choice::{ForkChoiceNode, PayloadStatus};
use ethlambda_types::beacon::primitives::{ExecutionAddress, Slot, ValidatorIndex};
use ethlambda_types::beacon::signing::compute_epoch_at_slot;
use ethlambda_types::primitives::H256;
use spawned_concurrency::message::Message;
use spawned_concurrency::tasks::{Context, Handler, send_after};
use tracing::{debug, warn};

use crate::BlockChainServer;
use crate::beacon_payloads::{checkpoint_hash, get_safe_execution_block_hash};
use crate::events::{
    PayloadAttributesEvent, PayloadAttributesEventData, PayloadAttributesEventV3,
    PayloadAttributesEventV4,
};
use crate::forkchoice_updates::HeldBuild;

// ---------------------------------------------------------------------------
// Preparation, shared with block production
// ---------------------------------------------------------------------------

/// Each validator's execution-layer fee recipient, as its validator client
/// last named it through `prepare_beacon_proposer` (or a builder
/// registration), plus the operator's `--fallback-fee-recipient` for a
/// proposer no validator client named one for.
///
/// Read by block production, which puts the proposer's into the payload
/// attributes, and by the chain actor, which publishes `payload_attributes`
/// for the proposers named here. The map is in memory only: a validator
/// client repeats the call (ethlambda's and Lighthouse's every slot), so a
/// restarted node relearns it from its next one. Clones share the map.
#[derive(Clone, Debug, Default)]
pub struct FeeRecipients {
    prepared: Arc<Mutex<HashMap<ValidatorIndex, ExecutionAddress>>>,
    fallback: Option<ExecutionAddress>,
}

impl FeeRecipients {
    /// An empty map that falls back to `fallback` (`--fallback-fee-recipient`)
    /// for a proposer it does not name.
    pub fn with_fallback(fallback: Option<ExecutionAddress>) -> Self {
        Self {
            prepared: Arc::default(),
            fallback,
        }
    }

    /// Records the fee recipient a validator client named for `validator`
    /// (`prepare_beacon_proposer` or a builder registration), replacing any
    /// earlier one.
    pub fn insert(&self, validator: ValidatorIndex, recipient: ExecutionAddress) {
        self.map().insert(validator, recipient);
    }

    /// The fee recipient a validator client named for `proposer`, never the
    /// fallback: a `Some` means a validator client registered the proposer,
    /// which is what decides whether the node prepares payload attributes for
    /// it. [`Self::for_proposer`] is the address a payload pays.
    pub fn prepared(&self, proposer: ValidatorIndex) -> Option<ExecutionAddress> {
        self.map().get(&proposer).copied()
    }

    /// Whether a validator client named a fee recipient for any validator.
    /// The fallback does not count.
    pub fn any_prepared(&self) -> bool {
        !self.map().is_empty()
    }

    fn map(&self) -> MutexGuard<'_, HashMap<ValidatorIndex, ExecutionAddress>> {
        self.prepared.lock().expect("fee recipient lock poisoned")
    }

    /// The fee recipient a locally built payload for `proposer` pays when no
    /// signed preferences name one: `prepare_beacon_proposer`'s, else
    /// `--fallback-fee-recipient`, else the zero address.
    pub fn for_proposer(&self, proposer: ValidatorIndex) -> (ExecutionAddress, FeeRecipientSource) {
        if let Some(recipient) = self.prepared(proposer) {
            return (recipient, FeeRecipientSource::Prepared);
        }
        match self.fallback {
            Some(recipient) => (recipient, FeeRecipientSource::Fallback),
            None => (ExecutionAddress::ZERO, FeeRecipientSource::Unknown),
        }
    }
}

/// What the chain actor reads to publish `payload_attributes`: the same fee
/// recipients and builder market block production reads, and whether to
/// prepare for every slot rather than only registered proposers'.
#[derive(Clone, Default)]
pub struct PayloadPreparation {
    pub fee_recipients: FeeRecipients,
    pub builder_market: SharedBuilderMarket,
    /// `--always-prepare-payload`.
    pub always_prepare: bool,
    /// The payload builds the actor started ahead of their slots, shared
    /// with block production.
    pub prepared_payloads: PreparedPayloads,
}

/// The attributes a payload build was started with: fulu's
/// `PayloadAttributesV3` or gloas's `PayloadAttributesV4`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildAttributes {
    V3(PayloadAttributesV3),
    V4(PayloadAttributesV4),
}

/// Payload builds started ahead of their slot, by the payload id the
/// execution client gave each.
///
/// The chain actor fills it once it sends `forkchoiceUpdated` with the next
/// slot's attributes. Block production takes the entry its own attributes
/// match and collects that build with `getPayload` (once it has had
/// `PAYLOAD_BUILD_WINDOW` to fill, which a build started seconds ahead has),
/// rather than start a build at the slot. A build is named by its parent
/// payload and its attributes, which is what the execution client derives its
/// payload id from. The safe and finalized hashes are left out: they do not
/// change what is built, and they can move between the two calls, at an
/// epoch boundary for one.
#[derive(Clone, Default)]
pub struct PreparedPayloads(Arc<Mutex<Vec<PreparedPayload>>>);

#[derive(Debug, Clone)]
struct PreparedPayload {
    slot: Slot,
    parent_hash: H256,
    attributes: BuildAttributes,
    build: PreparedBuild,
}

/// A build [`PreparedPayloads::take`] hands out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparedBuild {
    pub payload_id: PayloadId,
    /// When the execution client answered the `forkchoiceUpdated` that
    /// started the build: a build restarted moments before the slot has had
    /// no time to fill yet.
    pub started: Instant,
}

/// The most builds held at once. One slot has more than one only when the
/// head or an attribute changed after the first, and each insert drops the
/// builds for earlier slots.
const MAX_PREPARED_PAYLOADS: usize = 8;

impl PreparedPayloads {
    /// Records the build the execution client started for `slot`, on the
    /// payload `parent_hash`, with `attributes`. Drops the builds for earlier
    /// slots, and an older build with the same inputs. When that older build
    /// has the same payload id, the execution client kept building it rather
    /// than starting over, so its start time stays.
    pub fn insert(
        &self,
        slot: Slot,
        parent_hash: H256,
        attributes: BuildAttributes,
        payload_id: PayloadId,
    ) {
        let mut held = self.0.lock().expect("prepared payloads lock poisoned");
        let mut started = Instant::now();
        held.retain(|build| {
            let same_inputs = build.slot == slot
                && build.parent_hash == parent_hash
                && build.attributes == attributes;
            if same_inputs && build.build.payload_id == payload_id {
                started = build.build.started;
            }
            build.slot >= slot && !same_inputs
        });
        held.push(PreparedPayload {
            slot,
            parent_hash,
            attributes,
            build: PreparedBuild {
                payload_id,
                started,
            },
        });
        // `held` stays in insertion order (`take` keeps it), so the first is
        // the oldest.
        if held.len() > MAX_PREPARED_PAYLOADS {
            held.remove(0);
        }
    }

    /// Takes the build started for `slot` on `parent_hash` with exactly
    /// `attributes`. A build is taken once: an execution client may stop
    /// building once `getPayload` has served it.
    pub fn take(
        &self,
        slot: Slot,
        parent_hash: H256,
        attributes: &BuildAttributes,
    ) -> Option<PreparedBuild> {
        let mut held = self.0.lock().expect("prepared payloads lock poisoned");
        let index = held.iter().position(|build| {
            build.slot == slot
                && build.parent_hash == parent_hash
                && build.attributes == *attributes
        })?;
        Some(held.remove(index).build)
    }
}

/// `head_state` (the post-state of `head_root`) advanced to `slot`.
///
/// When the advance crosses into `slot`'s epoch, it starts from the store's
/// memoized epoch-start state, the [`CacheKey::CheckpointState`] entry the
/// epoch precompute fills, and records that state on a miss, flushed and
/// hashed as the precompute leaves it. So a proposal at an epoch's first slot
/// does not repeat the epoch transition the precompute already ran, and a
/// precompute that runs after this finds its work done.
pub fn advance_for_proposal(
    store: &Store,
    head_root: H256,
    head_state: &BeaconState,
    slot: Slot,
    config: &Config,
) -> ethlambda_state_transition::beacon::error::Result<BeaconState> {
    let epoch = compute_epoch_at_slot(slot);
    if head_state.slot() >= compute_start_slot_at_epoch(epoch) {
        return advance_to_slot(head_state, slot, config);
    }
    let key = CacheKey::CheckpointState {
        epoch,
        root: head_root,
    };
    let epoch_start = match store.cached_state(key) {
        Some(state) => state,
        None => {
            let state = Arc::new(advance_to_epoch_start(head_state, epoch, config)?);
            store.cache_state(key, Arc::clone(&state));
            state
        }
    };
    advance_to_slot(&epoch_start, slot, config)
}

/// The forkchoice state a payload build on the block `head_root` is started
/// with, `head_block_hash` being the payload the build extends: the safe and
/// finalized hashes the head's own `forkchoiceUpdated` sends (the Fast
/// Confirmation Rule's confirmed block and the finalized checkpoint's block,
/// `beacon_payloads::forkchoice_plan`), so a build never moves the execution
/// client's safe block back to the justified one.
///
/// The confirmed block is safe only on the chain it was checked against, the
/// stored head's. A caller read `head_root` some time ago (production first
/// advances the state to the slot), so when the stored head is no longer
/// `head_root`, before or after the safe hash is read, the finalized block
/// stands in: the execution client refuses a safe block that is not an
/// ancestor of the head (`-38002`), and that would lose the proposal.
pub fn building_forkchoice_state(
    store: &Store,
    head_root: H256,
    head_block_hash: H256,
) -> ForkchoiceStateV1 {
    let finalized_block_hash = checkpoint_hash(store, store.beacon_finalized_checkpoint().root);
    let on_build_head = || store.head().is_ok_and(|head| head == head_root);
    let safe_block_hash = match on_build_head().then(|| get_safe_execution_block_hash(store)) {
        Some(safe) if on_build_head() => safe,
        _ => finalized_block_hash,
    };
    ForkchoiceStateV1 {
        head_block_hash,
        safe_block_hash,
        finalized_block_hash,
    }
}

/// `PayloadAttributesV3` for a block on `head_root` (before gloas).
pub fn payload_attributes_v3(
    inputs: &PayloadInputs,
    fee_recipient: ExecutionAddress,
    head_root: H256,
) -> PayloadAttributesV3 {
    PayloadAttributesV3 {
        timestamp: inputs.timestamp,
        prev_randao: inputs.prev_randao,
        suggested_fee_recipient: fee_recipient,
        withdrawals: inputs.withdrawals.clone(),
        parent_beacon_block_root: head_root,
    }
}

/// Everything a gloas block at a slot builds on, read from the store and the
/// head state advanced to the slot.
pub struct GloasProposal {
    /// The head state advanced to the proposal slot.
    pub state: BeaconState,
    /// The payload inputs, with the target gas limit the proposer's
    /// preferences name when this node holds them.
    pub inputs: GloasPayloadInputs,
    pub proposer: ValidatorIndex,
    pub head_root: H256,
    pub head_slot: Slot,
    /// The head's payload status at preparation time, read directly from the
    /// store so the ordered forkchoice sender task can refuse a build if an
    /// `Empty -> Full` transition happened while preparing.
    pub head_payload_status: Option<PayloadStatus>,
    /// The parent envelope's requests when building on its full payload and
    /// the parent is gloas; empty otherwise.
    pub parent_requests: ExecutionRequests,
    /// The proposer's signed preferences for the slot, when this node holds
    /// them under the slot's dependent root.
    pub preferences: Option<SignedProposerPreferences>,
    /// The store's shared pubkey table.
    pub pubkey_indices: Arc<PubkeyIndexCache>,
}

/// Why a gloas proposal could not be prepared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalError {
    /// The slot is not after the head block.
    NotAfterHead,
    /// The proposal builds on the head's full payload, and this node does not
    /// hold the head's envelope.
    ParentEnvelopeMissing,
    /// Fork choice, the store or the state transition failed.
    Internal(&'static str),
}

/// Where a locally built payload's fee recipient came from. `Preferences` is
/// gloas-only ([`gloas_fee_recipient`]); [`FeeRecipients::for_proposer`]
/// answers one of the other three.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeRecipientSource {
    /// The proposer's signed preferences.
    Preferences,
    /// `prepare_beacon_proposer`.
    Prepared,
    /// `--fallback-fee-recipient`.
    Fallback,
    /// None of the above: the zero address.
    Unknown,
}

/// The fee recipient a self-built gloas payload pays: the proposer's signed
/// `preferences`', else `prepare_beacon_proposer`'s, else
/// `--fallback-fee-recipient`, else the zero address.
pub fn gloas_fee_recipient(
    fee_recipients: &FeeRecipients,
    proposer: ValidatorIndex,
    preferences: Option<&SignedProposerPreferences>,
) -> (ExecutionAddress, FeeRecipientSource) {
    if let Some(preferences) = preferences {
        return (
            preferences.message.fee_recipient,
            FeeRecipientSource::Preferences,
        );
    }
    fee_recipients.for_proposer(proposer)
}

/// `PayloadAttributesV4` for a gloas block with `inputs`, paying
/// `fee_recipient`.
pub fn payload_attributes_v4(
    inputs: &GloasPayloadInputs,
    fee_recipient: ExecutionAddress,
) -> PayloadAttributesV4 {
    PayloadAttributesV4 {
        v3: PayloadAttributesV3 {
            timestamp: inputs.timestamp,
            prev_randao: inputs.prev_randao,
            suggested_fee_recipient: fee_recipient,
            withdrawals: inputs.withdrawals.clone(),
            parent_beacon_block_root: inputs.parent_beacon_block_root,
        },
        slot_number: inputs.slot_number,
        target_gas_limit: inputs.target_gas_limit,
    }
}

fn head_payload_status_for_proposal(store: &Store) -> Result<PayloadStatus, ProposalError> {
    match store.head_payload_status() {
        Some(status) => Ok(status),
        None => Ok(get_head_node(store, &store.config())
            .map_err(|_| ProposalError::Internal("fork choice could not name the head"))?
            .payload_status),
    }
}

/// Whether a gloas proposal at `slot` on `head_root` extends the head's
/// payload rather than building on its empty branch: [`should_build_on_full`]
/// for the head node, whose payload status is the one fork choice recorded,
/// or, when none is recorded for this head yet, a fresh walk's.
pub fn parent_builds_on_full(
    store: &Store,
    head_root: H256,
    slot: Slot,
) -> Result<bool, ProposalError> {
    let payload_status = head_payload_status_for_proposal(store)?;
    builds_on_full(store, head_root, payload_status, slot)
}

/// [`should_build_on_full`] for the head node `(head_root, payload_status)`.
/// Reads the PTC's votes on the head, so its answer can change while the head
/// and its status do not.
fn builds_on_full(
    store: &Store,
    head_root: H256,
    payload_status: PayloadStatus,
    slot: Slot,
) -> Result<bool, ProposalError> {
    let node = ForkChoiceNode {
        root: head_root,
        payload_status,
    };
    let build_on_full = should_build_on_full(store, node, slot).map_err(|_| {
        ProposalError::Internal("could not decide which parent payload to build on")
    })?;
    debug_assert_ne!(payload_status, PayloadStatus::Pending);
    Ok(build_on_full)
}

/// The chain-side half of a gloas proposal at `slot` on `head_root`: pick the
/// parent payload branch, advance the head state to `slot`, and derive the
/// payload inputs from it.
pub fn prepare_gloas_proposal(
    store: &Store,
    market: &SharedBuilderMarket,
    head_root: H256,
    head_state: &BeaconState,
    slot: Slot,
) -> Result<GloasProposal, ProposalError> {
    if slot <= head_state.slot() {
        return Err(ProposalError::NotAfterHead);
    }
    let status = head_payload_status_for_proposal(store)?;
    let build_on_full = builds_on_full(store, head_root, status, slot)?;
    prepare_gloas_proposal_on(
        store,
        market,
        head_root,
        head_state,
        slot,
        build_on_full,
        Some(status),
    )
}

/// [`prepare_gloas_proposal`] with the parent payload branch already chosen,
/// for the event, which chose it when it decided to publish.
fn prepare_gloas_proposal_on(
    store: &Store,
    market: &SharedBuilderMarket,
    head_root: H256,
    head_state: &BeaconState,
    slot: Slot,
    build_on_full: bool,
    head_payload_status: Option<PayloadStatus>,
) -> Result<GloasProposal, ProposalError> {
    let config = store.config();
    let head_slot = head_state.slot();
    if slot <= head_slot {
        return Err(ProposalError::NotAfterHead);
    }

    let head_is_gloas = matches!(
        store.get_signed_block(&head_root),
        Ok(Some(SignedBeaconBlock::Gloas(_)))
    );
    let parent_requests = if build_on_full && head_is_gloas {
        store
            .get_execution_payload_envelope(&head_root)
            .map_err(|_| ProposalError::Internal("store read failed"))?
            .ok_or(ProposalError::ParentEnvelopeMissing)?
            .message
            .execution_requests
    } else {
        ExecutionRequests::default()
    };

    let state =
        advance_for_proposal(store, head_root, head_state, slot, &config).map_err(|err| {
            warn!(%slot, %err, "Advancing the head state to the proposal slot failed");
            ProposalError::Internal("advancing the head state failed")
        })?;
    let proposer = get_beacon_proposer_index(&state)
        .map_err(|_| ProposalError::Internal("no proposer for the slot"))?;
    let pubkey_indices = store.pubkey_index_cache();
    let mut inputs = gloas_payload_inputs(
        &state,
        build_on_full,
        &parent_requests,
        &config,
        &pubkey_indices,
    )
    .map_err(|_| ProposalError::Internal("computing the payload attributes failed"))?;

    // The proposer's signed preferences for this slot, under the dependent root
    // the head's chain gives it. They name the fee recipient and gas target the
    // bids on the slot were judged against, so the self-build follows them too.
    let preferences = dependent_root_at(head_state, head_root, slot)
        .and_then(|dependent_root| market.preferences(slot, dependent_root))
        .filter(|signed| signed.message.validator_index == proposer);
    if let Some(preferences) = &preferences {
        inputs.target_gas_limit = preferences.message.target_gas_limit;
    }
    Ok(GloasProposal {
        state,
        inputs,
        proposer,
        head_root,
        head_slot,
        head_payload_status,
        parent_requests,
        preferences,
        pubkey_indices,
    })
}

// ---------------------------------------------------------------------------
// The event
// ---------------------------------------------------------------------------

/// A payload build to start ahead of its slot: the forkchoice state and the
/// attributes `forkchoiceUpdated` is sent with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PayloadBuild {
    pub(crate) forkchoice: ForkchoiceStateV1,
    pub(crate) attributes: BuildAttributes,
}

/// What a worker computed for the next slot's proposal: the
/// `payload_attributes` event, and the payload build to start ahead of the
/// slot, both from the same attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NextPayload {
    pub(crate) event: PayloadAttributesEvent,
    pub(crate) build: PayloadBuild,
}

/// The `payload_attributes` event for a block at `proposal_slot` on
/// `head_root`, or `None` when the slot's proposer is not one this node
/// prepares for (or the slot's fork has no block production here).
#[cfg(test)]
pub(crate) fn payload_attributes_event(
    store: &Store,
    preparation: &PayloadPreparation,
    head_root: H256,
    head_state: &BeaconState,
    proposal_slot: Slot,
    build_on_full: Option<bool>,
) -> Result<Option<PayloadAttributesEvent>, String> {
    next_payload(
        store,
        preparation,
        head_root,
        head_state,
        proposal_slot,
        build_on_full,
    )
    .map(|next| next.map(|next| next.event))
}

/// What the next slot's proposal asks the execution client for, when the
/// proposer is one this node prepares for (`None` otherwise, or when the
/// slot's fork has no block production here): the `payload_attributes` event
/// and the build to start ahead of the slot.
///
/// The attributes are the ones `produceBlockV3`/`produceBlockV4` would send
/// for that block, from the same preparation. On gloas, `build_on_full` is the
/// parent payload branch the worker was keyed on ([`AttributesKey`]), so the
/// result describes exactly that branch; `None` leaves the choice to
/// [`parent_builds_on_full`]. Runs a state transition to the proposal slot,
/// so it belongs on a blocking thread.
pub(crate) fn next_payload(
    store: &Store,
    preparation: &PayloadPreparation,
    head_root: H256,
    head_state: &BeaconState,
    proposal_slot: Slot,
    build_on_full: Option<bool>,
) -> Result<Option<NextPayload>, String> {
    let config = store.config();
    let fork = config.fork_at_epoch(compute_epoch_at_slot(proposal_slot));
    let prepares_for = |proposer| {
        preparation.always_prepare || preparation.fee_recipients.prepared(proposer).is_some()
    };
    let (data, build) = match fork {
        ForkName::Fulu => {
            let state = advance_for_proposal(store, head_root, head_state, proposal_slot, &config)
                .map_err(|err| format!("advancing the head state failed: {err}"))?;
            let proposer = get_beacon_proposer_index(&state)
                .map_err(|err| format!("no proposer for the slot: {err}"))?;
            if !prepares_for(proposer) {
                return Ok(None);
            }
            let inputs = payload_inputs(&state, &config)
                .map_err(|err| format!("computing the payload inputs failed: {err}"))?;
            let (fee_recipient, _) = preparation.fee_recipients.for_proposer(proposer);
            let attributes = payload_attributes_v3(&inputs, fee_recipient, head_root);
            let data = PayloadAttributesEventData::V3(PayloadAttributesEventV3 {
                proposer_index: proposer,
                proposal_slot,
                parent_block_number: inputs.parent_block_number,
                parent_block_root: head_root,
                parent_block_hash: inputs.parent_hash,
                payload_attributes: (&attributes).into(),
            });
            let build = PayloadBuild {
                forkchoice: building_forkchoice_state(store, head_root, inputs.parent_hash),
                attributes: BuildAttributes::V3(attributes),
            };
            (data, build)
        }
        ForkName::Gloas => {
            let build_on_full = match build_on_full {
                Some(build_on_full) => build_on_full,
                None => parent_builds_on_full(store, head_root, proposal_slot)
                    .map_err(|err| format!("choosing the parent payload failed: {err:?}"))?,
            };
            let head_payload_status = store.head_payload_status();
            let proposal = prepare_gloas_proposal_on(
                store,
                &preparation.builder_market,
                head_root,
                head_state,
                proposal_slot,
                build_on_full,
                head_payload_status,
            )
            .map_err(|err| format!("preparing the proposal failed: {err:?}"))?;
            if !prepares_for(proposal.proposer) {
                return Ok(None);
            }
            let (fee_recipient, _) = gloas_fee_recipient(
                &preparation.fee_recipients,
                proposal.proposer,
                proposal.preferences.as_ref(),
            );
            let attributes = payload_attributes_v4(&proposal.inputs, fee_recipient);
            let forkchoice =
                building_forkchoice_state(store, head_root, proposal.inputs.head_block_hash);
            let data = PayloadAttributesEventData::V4(PayloadAttributesEventV4 {
                proposer_index: proposal.proposer,
                proposal_slot,
                parent_block_root: head_root,
                parent_block_hash: forkchoice.head_block_hash,
                safe_block_hash: forkchoice.safe_block_hash,
                finalized_block_hash: forkchoice.finalized_block_hash,
                payload_attributes: (&attributes).into(),
            });
            let build = PayloadBuild {
                forkchoice,
                attributes: BuildAttributes::V4(attributes),
            };
            (data, build)
        }
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb
        | ForkName::Electra
        | ForkName::Lean => return Ok(None),
    };
    Ok(Some(NextPayload {
        event: PayloadAttributesEvent::new(fork, data),
        build,
    }))
}

/// How far into a slot the next slot's attributes are first published: a
/// third of a slot before it ends, Lighthouse's default lookahead.
pub(crate) fn lookahead_start(slot_duration_ms: u64) -> Duration {
    Duration::from_millis(slot_duration_ms - slot_duration_ms / 3)
}

/// Whether this moment may prepare at all: someone would use the result (an
/// event subscriber, or an execution client to start the build on), the node
/// is not syncing (its head is not the chain's), and the wall clock is past
/// [`lookahead_start`]. Asked before anything reads the head, the cheap check
/// first, since every payload attestation asks.
pub(crate) fn may_publish(
    has_subscribers: bool,
    syncing: bool,
    past_lookahead: impl FnOnce() -> bool,
) -> bool {
    has_subscribers && !syncing && past_lookahead()
}

/// What one publication is for: everything the event is built from that can
/// change between the lookahead point and the proposal slot. Two moments with
/// the same key would publish the same event, so a key is published once, and
/// a worker's result is published only while its key is still the current one
/// ([`attributes_key`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AttributesKey {
    pub(crate) proposal_slot: Slot,
    pub(crate) head_root: H256,
    /// The slot's proposer, when the head state's proposer lookahead names
    /// it without a state transition.
    pub(crate) proposer: Option<ValidatorIndex>,
    /// The fee recipient `prepare_beacon_proposer` recorded for `proposer`.
    pub(crate) fee_recipient: Option<ExecutionAddress>,
    /// Gloas: whether the proposal extends the head's payload. It follows the
    /// head's payload status and, for a head at the previous slot, the PTC's
    /// votes on that payload, so either can change it. `None` before gloas,
    /// and while no status is recorded for the head, in which case the worker
    /// chooses.
    pub(crate) build_on_full: Option<bool>,
    /// Gloas: the fee recipient and gas target of the proposer's signed
    /// preferences for the slot, once this node holds them.
    pub(crate) preferences: Option<(ExecutionAddress, u64)>,
}

/// The key for a publication at `proposal_slot` on `head_root`, whose
/// post-state is `head_state`. Reads no more than a few locks and the head's
/// PTC votes, since a payload attestation asks for it hundreds of times a
/// slot; the expensive part, the advance to the slot, is the worker's.
pub(crate) fn attributes_key(
    store: &Store,
    preparation: &PayloadPreparation,
    head_root: H256,
    head_state: &BeaconState,
    proposal_slot: Slot,
) -> AttributesKey {
    let proposer = lookahead_proposer(head_state, proposal_slot);
    let fee_recipient = proposer.and_then(|proposer| preparation.fee_recipients.prepared(proposer));
    let fork = store
        .config()
        .fork_at_epoch(compute_epoch_at_slot(proposal_slot));
    let (build_on_full, preferences) = if fork == ForkName::Gloas {
        // No walk here when the status is missing (see the field).
        let build_on_full = store
            .head_payload_status()
            .and_then(|status| builds_on_full(store, head_root, status, proposal_slot).ok());
        let preferences = dependent_root_at(head_state, head_root, proposal_slot)
            .and_then(|root| preparation.builder_market.preferences(proposal_slot, root))
            .map(|signed| {
                (
                    signed.message.fee_recipient,
                    signed.message.target_gas_limit,
                )
            });
        (build_on_full, preferences)
    } else {
        (None, None)
    };
    AttributesKey {
        proposal_slot,
        head_root,
        proposer,
        fee_recipient,
        build_on_full,
        preferences,
    }
}

/// How many workers may fail on one key before it is given up. A failure is
/// retried on the next event that re-checks, not at once, so a persistent one
/// costs this many state transitions rather than one per payload attestation.
const MAX_ATTEMPTS: u8 = 3;

/// The chain actor's publication state. Empty (and inert) on lean, which
/// has no `PayloadPreparation`.
#[derive(Default)]
pub(crate) struct PayloadAttributesPublisher {
    preparation: Option<PayloadPreparation>,
    /// The last key whose worker finished while it was current, having
    /// started its build and published its event (or held it, with nobody
    /// subscribed), or found no proposer to prepare for. Governs the worker,
    /// and so the build; the event has its own record below.
    published: Option<AttributesKey>,
    /// The event a worker computed for this key while nobody was subscribed
    /// (with an execution client it runs for the build regardless), held for
    /// the first re-check that finds a subscriber ([`Self::held_event`]).
    unsent: Option<(AttributesKey, PayloadAttributesEvent)>,
    /// The last key whose event went out, so a key's event is sent once
    /// however many times it is computed, as when a worker runs for its build
    /// again.
    event_sent: Option<AttributesKey>,
    /// The key a worker is running for now. At most one runs.
    in_flight: Option<AttributesKey>,
    /// The last key a worker failed on, and how many have.
    failed: Option<(AttributesKey, u8)>,
    /// The early payload build held to ride on the ordered sender task's next
    /// `forkchoiceUpdated` for its key. Dropped as soon as the current key
    /// differs or an `INVALID` verdict moves the head
    /// ([`BlockChainServer::hold_payload_build`]).
    held: Option<(AttributesKey, HeldBuild)>,
    /// Monotonic id assigned to each [`HeldBuild`], so the sender task and
    /// actor agree on whether a build has already been attempted.
    next_build_id: u64,
    /// The last [`HeldBuild`] id the sender task reported attempting.
    attempted: Option<u64>,
}

impl PayloadAttributesPublisher {
    pub(crate) fn new(preparation: PayloadPreparation) -> Self {
        Self {
            preparation: Some(preparation),
            ..Self::default()
        }
    }

    pub(crate) fn prepared_payloads(&self) -> PreparedPayloads {
        self.preparation
            .as_ref()
            .map(|preparation| preparation.prepared_payloads.clone())
            .unwrap_or_default()
    }

    pub(crate) fn next_build_id(&mut self) -> u64 {
        self.next_build_id += 1;
        self.next_build_id
    }

    pub(crate) fn record_build_attempted(&mut self, id: u64) {
        self.attempted = Some(id);
    }

    /// Drops any held early build, resetting `published` when the build was
    /// never attempted so returning to its key builds again.
    pub(crate) fn clear_held_build(&mut self) {
        if let Some((building, held)) = self.held.take()
            && self.attempted != Some(held.id)
            && self.published == Some(building)
        {
            self.published = None;
        }
    }

    /// Returns a clone of the held early build if it still matches `head_root`,
    /// `next_slot`, has not already been attempted by the sender task, and on
    /// gloas still matches `builds_on_full` for the store's current head
    /// payload status (so an `Empty` build never rides a newly `Full` head
    /// while a valid `build_on_full == Some(false)` build stays eligible).
    pub(crate) fn build_for(
        &self,
        store: &Store,
        head_root: H256,
        next_slot: Slot,
    ) -> Option<HeldBuild> {
        let (key, held) = self.held.as_ref()?;
        if key.head_root != head_root
            || key.proposal_slot != next_slot
            || self.attempted == Some(held.id)
        {
            return None;
        }
        if let (Some(expected), Some(status)) = (key.build_on_full, store.head_payload_status())
            && builds_on_full(store, head_root, status, next_slot).ok() != Some(expected)
        {
            return None;
        }
        Some(held.clone())
    }

    /// Whether to start a worker for `key`.
    ///
    /// Not for a key already published, nor for one [`MAX_ATTEMPTS`] workers
    /// failed on, nor while a worker for the same proposal slot runs: that one
    /// re-checks when it finishes, so a key that changed meanwhile is picked
    /// up then. A worker for an earlier slot no longer blocks, so one that
    /// never reports back costs a slot, not every slot after it.
    pub(crate) fn wants(&self, key: AttributesKey) -> bool {
        self.in_flight
            .is_none_or(|running| running.proposal_slot < key.proposal_slot)
            && self.published != Some(key)
            && self
                .failed
                .is_none_or(|(failed, attempts)| failed != key || attempts < MAX_ATTEMPTS)
    }

    /// Records that a worker for `key` finished. `current` says whether `key`
    /// is still the one the node would publish now, `ok` whether the worker
    /// succeeded. Returns whether to re-check at once.
    pub(crate) fn finish(&mut self, key: AttributesKey, current: bool, ok: bool) -> bool {
        if self.in_flight == Some(key) {
            self.in_flight = None;
        }
        if ok {
            if current {
                self.published = Some(key);
            }
            if self.failed.is_some_and(|(failed, _)| failed == key) {
                self.failed = None;
            }
            return true;
        }
        let attempts = match self.failed {
            Some((failed, attempts)) if failed == key => attempts.saturating_add(1),
            _ => 1,
        };
        self.failed = Some((key, attempts));
        // A key that still holds is retried on the next event that re-checks,
        // not now; one that no longer holds gives way to the current key.
        !current
    }

    /// A current worker's `event` for `key`, `listening` saying whether
    /// anyone is subscribed. Returns it when it is to go out now: someone
    /// listens and `key`'s event has not gone out yet. With nobody listening
    /// it is held for [`Self::held_event`] instead, replacing any older one.
    pub(crate) fn event_computed(
        &mut self,
        key: AttributesKey,
        event: PayloadAttributesEvent,
        listening: bool,
    ) -> Option<PayloadAttributesEvent> {
        if !listening {
            self.unsent = Some((key, event));
            return None;
        }
        self.unsent = None;
        self.send_once(key, event)
    }

    /// The held event for `key`, the current key, once someone listens: what
    /// a worker computed for the build while nobody was subscribed, and what
    /// a node that only publishes would have computed at this re-check
    /// instead. Taken once, and never for a key whose event already went out.
    pub(crate) fn held_event(
        &mut self,
        key: AttributesKey,
        listening: bool,
    ) -> Option<PayloadAttributesEvent> {
        if !listening || self.unsent.as_ref().is_none_or(|(held, _)| *held != key) {
            return None;
        }
        let (_, event) = self.unsent.take()?;
        self.send_once(key, event)
    }

    fn send_once(
        &mut self,
        key: AttributesKey,
        event: PayloadAttributesEvent,
    ) -> Option<PayloadAttributesEvent> {
        if self.event_sent == Some(key) {
            return None;
        }
        self.event_sent = Some(key);
        Some(event)
    }
}

/// Self-message armed at a slot's start, delivered at its lookahead point.
pub(crate) struct PayloadAttributesCheck;
impl Message for PayloadAttributesCheck {
    type Result = ();
}

/// A worker's result, sent back to the actor, which publishes its event and
/// starts its build.
pub(crate) struct PayloadAttributesComputed {
    key: AttributesKey,
    result: Result<Option<NextPayload>, String>,
}
impl Message for PayloadAttributesComputed {
    type Result = ();
}

impl BlockChainServer {
    /// Arm the lookahead check for `slot`, from the once-per-slot tick at its
    /// start: the delay is the lookahead point less whatever of the slot the
    /// tick has already consumed.
    pub(crate) fn arm_payload_attributes_check(&self, slot: u64, ctx: &Context<Self>) {
        if self.store.chain() != Chain::Beacon || self.payload_attributes.preparation.is_none() {
            return;
        }
        let slot_duration_ms = self.store.config().slot_duration_ms;
        let into_slot = Duration::from_millis(self.ms_into_slot(slot).max(0) as u64);
        let delay = lookahead_start(slot_duration_ms).saturating_sub(into_slot);
        send_after(delay, ctx.clone(), PayloadAttributesCheck);
    }

    /// The current key for a publication at `proposal_slot`, with the head's
    /// post-state it was read from.
    fn current_attributes_key(
        &self,
        preparation: &PayloadPreparation,
        proposal_slot: Slot,
    ) -> Option<(AttributesKey, Arc<BeaconState>)> {
        let (_, head_root) = self.store.beacon_head()?;
        let head_state = self.store.get_state(&head_root).ok()??;
        let key = attributes_key(
            &self.store,
            preparation,
            head_root,
            &head_state,
            proposal_slot,
        );
        Some((key, head_state))
    }

    /// Withdraw a held early payload build whose key no longer matches `key`.
    ///
    /// Re-announces only when the watch channel still carries that exact build
    /// id, preserving any arrival [`FcuTag`](crate::forkchoice_updates::FcuTag)
    /// already attached to the watch entry.
    pub(crate) fn withdraw_superseded_held_build(&mut self, key: AttributesKey) {
        if self
            .payload_attributes
            .held
            .as_ref()
            .is_some_and(|(building, _)| *building != key)
            && let Some((building, held)) = self.payload_attributes.held.take()
            && self.payload_attributes.attempted != Some(held.id)
        {
            if self.payload_attributes.published == Some(building) {
                self.payload_attributes.published = None;
            }
            let withdraw_arrival = self.forkchoice.as_ref().and_then(|tx| {
                let current = tx.borrow();
                let ann = current.as_ref()?;
                let carries_held = ann.build.as_ref().is_some_and(|b| b.id == held.id);
                carries_held.then_some(ann.arrival)
            });
            if let Some(arrival) = withdraw_arrival {
                self.announce_forkchoice(arrival);
            }
        }
    }

    /// Start a worker for the next slot's attributes on the current head, if
    /// the moment allows one, the publisher
    /// [`wants`](PayloadAttributesPublisher::wants) the current key, and the
    /// slot's proposer is one this node prepares for.
    ///
    /// Called at the lookahead point and after anything that can change the
    /// key: the tick, an import (a block, an envelope, or the columns a held
    /// one waited for), a payload attestation, and proposer preferences.
    pub(crate) fn maybe_prepare_payload_attributes(&mut self, ctx: &Context<Self>) {
        if self.store.chain() != Chain::Beacon {
            return;
        }
        let Some(preparation) = self.payload_attributes.preparation.clone() else {
            return;
        };
        let current_slot = self.wall_clock_slot();
        let past_lookahead = || {
            let ms_into_slot = self.ms_into_slot(current_slot).max(0) as u64;
            Duration::from_millis(ms_into_slot)
                >= lookahead_start(self.store.config().slot_duration_ms)
        };
        // With an ordered forkchoice sender the worker also prepares the early
        // payload build, so a proposal is prepared whether or not anyone
        // listens. Only when this node prepares for some proposer, though:
        // otherwise `wanted` below refuses every key, and a follower with no
        // validator client would read the key on every payload attestation for
        // nothing.
        let builds = self.forkchoice.is_some()
            && (preparation.always_prepare || preparation.fee_recipients.any_prepared());
        if !may_publish(
            self.events.listens_for_payload_attributes() || builds,
            self.sync_status.is_syncing(),
            past_lookahead,
        ) {
            return;
        }
        let Some((key, head_state)) = self.current_attributes_key(&preparation, current_slot + 1)
        else {
            return;
        };
        // A held build for other inputs (an older head, a flipped gloas branch,
        // or a new fee recipient) is superseded whether or not a newer build
        // follows: withdraw it from the watch channel immediately so the sender
        // task never attaches it. If it was never attempted, its key is no
        // longer counted as done: should the inputs return to it, it builds
        // again.
        self.withdraw_superseded_held_build(key);
        // A subscriber that arrived after this key's worker ran for the build
        // (nobody listening then) gets the event now, whether or not the
        // worker below runs.
        let listening = self.events.listens_for_payload_attributes();
        if let Some(event) = self.payload_attributes.held_event(key, listening) {
            debug!(
                proposal_slot = key.proposal_slot,
                head_root = %ShortRoot(&key.head_root.0),
                "Publishing payload attributes computed before anyone subscribed"
            );
            self.events.publish_payload_attributes(event);
        }
        if !self.payload_attributes.wants(key) {
            return;
        }
        // The cheap answer first: the head state's proposer lookahead names
        // the proposer without a state transition, so a slot nobody here
        // proposes costs no worker. When it cannot (a head epochs behind, or
        // one from before fulu), the worker decides on the advanced state.
        let wanted = preparation.always_prepare
            || match key.proposer {
                Some(_) => key.fee_recipient.is_some(),
                None => preparation.fee_recipients.any_prepared(),
            };
        if !wanted {
            self.payload_attributes.published = Some(key);
            return;
        }

        self.payload_attributes.in_flight = Some(key);
        let store = self.store.clone();
        let actor = ctx.actor_ref();
        tokio::task::spawn_blocking(move || {
            let result = next_payload(
                &store,
                &preparation,
                key.head_root,
                &head_state,
                key.proposal_slot,
                key.build_on_full,
            );
            let _ = actor.send(PayloadAttributesComputed { key, result });
        });
    }

    /// Hold the next slot's payload build so it rides on the ordered
    /// forkchoice sender task's next `forkchoiceUpdated` for this head, and
    /// push an announcement now.
    ///
    /// Bounded by the proposal slot's start (`deadline`), and dropped as soon
    /// as the current key differs (`maybe_prepare_payload_attributes`) or an
    /// `INVALID` verdict moves the head.
    fn hold_payload_build(&mut self, key: AttributesKey, build: PayloadBuild) {
        if self.forkchoice.is_none() || build.forkchoice.head_block_hash.is_zero() {
            return;
        }
        let until_slot = Duration::from_millis(self.ms_until_slot_start(key.proposal_slot));
        let held = HeldBuild {
            id: self.payload_attributes.next_build_id(),
            proposal_slot: key.proposal_slot,
            parent_hash: build.forkchoice.head_block_hash,
            build_on_full: key.build_on_full,
            attributes: build.attributes,
            deadline: Instant::now() + until_slot,
        };
        self.payload_attributes.held = Some((key, held));
        self.announce_forkchoice(None);
    }
}

impl Handler<PayloadAttributesCheck> for BlockChainServer {
    async fn handle(&mut self, _msg: PayloadAttributesCheck, ctx: &Context<Self>) {
        self.maybe_prepare_payload_attributes(ctx);
    }
}

impl Handler<PayloadAttributesComputed> for BlockChainServer {
    async fn handle(&mut self, msg: PayloadAttributesComputed, ctx: &Context<Self>) {
        let PayloadAttributesComputed { key, result } = msg;
        // Published only while its key is still the one the node would
        // publish now: the next slot's block, on the same head, payload
        // branch, fee recipient and preferences. Anything else is dropped,
        // and the re-check below starts the current key's worker.
        let current = self.wall_clock_slot() + 1 == key.proposal_slot
            && self
                .payload_attributes
                .preparation
                .as_ref()
                .and_then(|preparation| self.current_attributes_key(preparation, key.proposal_slot))
                .is_some_and(|(now, _)| now == key);
        let recheck = self.payload_attributes.finish(key, current, result.is_ok());
        match result {
            // Only while still current, so a stale worker's build never
            // names an old head to the execution client; the held build is
            // dropped at the slot's start or once the key changes.
            Ok(Some(NextPayload { event, build })) if current => {
                // With nobody subscribed the event is held for the first
                // re-check that finds a subscriber; the build is held either
                // way.
                let listening = self.events.listens_for_payload_attributes();
                if let Some(event) = self
                    .payload_attributes
                    .event_computed(key, event, listening)
                {
                    debug!(
                        proposal_slot = key.proposal_slot,
                        head_root = %ShortRoot(&key.head_root.0),
                        "Publishing payload attributes"
                    );
                    self.events.publish_payload_attributes(event);
                }
                self.hold_payload_build(key, build);
            }
            Ok(_) => {}
            Err(err) => warn!(
                proposal_slot = key.proposal_slot,
                head_root = %ShortRoot(&key.head_root.0),
                %err,
                "Computing payload attributes failed"
            ),
        }
        if recheck {
            self.maybe_prepare_payload_attributes(ctx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ChainEvent;
    use crate::events::BeaconPayloadAttributesV3;
    use ethlambda_state_transition::beacon::helpers::{
        altair::get_next_sync_committee, fulu::initialize_proposer_lookahead,
        test_state::with_signing_validators_at,
    };
    use ethlambda_storage::{ForkCheckpoints, backend::InMemoryBackend};
    use ethlambda_types::beacon::containers::capella::Withdrawal;
    use ethlambda_types::checkpoint::Checkpoint;

    /// A store anchored at a fulu head whose proposer lookahead and sync
    /// committee are filled in, under a schedule that puts every slot at
    /// fulu. The head's root and post-state come back with it.
    fn fulu_store() -> (Store, H256, Arc<BeaconState>) {
        let mut state = with_signing_validators_at(ForkName::Fulu, 64);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let sync_committee = get_next_sync_committee(&state).unwrap();
        let BeaconState::Fulu(inner) = &mut state else {
            unreachable!("built as fulu")
        };
        inner.proposer_lookahead = lookahead.try_into().unwrap();
        inner.current_sync_committee = sync_committee.clone();
        inner.next_sync_committee = sync_committee;
        let slot = state.slot();
        let block = crate::tests::bare_block(slot, H256::ZERO);
        let root = block.message_hash_tree_root();
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            1_606_824_023,
            Config::mainnet().with_fork_epoch(ForkName::Fulu, 0),
            root,
            Checkpoint { root, slot },
            slot,
        );
        store.insert_signed_block(root, block).unwrap();
        store.insert_state(root, state).unwrap();
        store
            .update_checkpoints(ForkCheckpoints::head_only(root))
            .unwrap();
        let head_state = store.get_state(&root).unwrap().unwrap();
        (store, root, head_state)
    }

    fn preparation(always_prepare: bool) -> PayloadPreparation {
        PayloadPreparation {
            always_prepare,
            ..PayloadPreparation::default()
        }
    }

    #[test]
    fn a_registered_proposer_gets_the_attributes_block_production_would_send() {
        let (store, head_root, head_state) = fulu_store();
        let config = store.config();
        let proposal_slot = head_state.slot() + 1;
        let advanced = advance_to_slot(&head_state, proposal_slot, &config).unwrap();
        let proposer = get_beacon_proposer_index(&advanced).unwrap();
        let inputs = payload_inputs(&advanced, &config).unwrap();
        let fee_recipient = ExecutionAddress::repeat_byte(0xab);
        let preparation = preparation(false);
        preparation.fee_recipients.insert(proposer, fee_recipient);

        let event = payload_attributes_event(
            &store,
            &preparation,
            head_root,
            &head_state,
            proposal_slot,
            None,
        )
        .unwrap()
        .expect("the proposer is registered");

        assert_eq!(event.version, ForkName::Fulu.as_str());
        let expected = payload_attributes_v3(&inputs, fee_recipient, head_root);
        assert_eq!(
            event.data,
            PayloadAttributesEventData::V3(PayloadAttributesEventV3 {
                proposer_index: proposer,
                proposal_slot,
                parent_block_number: inputs.parent_block_number,
                parent_block_root: head_root,
                parent_block_hash: inputs.parent_hash,
                payload_attributes: (&expected).into(),
            })
        );
    }

    #[test]
    fn an_unregistered_proposer_gets_nothing_unless_every_slot_is_prepared() {
        let (store, head_root, head_state) = fulu_store();
        let proposal_slot = head_state.slot() + 1;

        let event = payload_attributes_event(
            &store,
            &preparation(false),
            head_root,
            &head_state,
            proposal_slot,
            None,
        )
        .unwrap();
        assert_eq!(event, None);

        let event = payload_attributes_event(
            &store,
            &preparation(true),
            head_root,
            &head_state,
            proposal_slot,
            None,
        )
        .unwrap()
        .expect("every slot is prepared");
        let PayloadAttributesEventData::V3(data) = event.data else {
            panic!("a fulu slot carries V3 attributes");
        };
        assert_eq!(
            data.payload_attributes.suggested_fee_recipient,
            ExecutionAddress::ZERO
        );
    }

    /// `--fallback-fee-recipient` pays for an unregistered proposer's payload,
    /// but does not on its own make the node prepare for that proposer.
    #[test]
    fn the_fallback_pays_an_unregistered_proposer_without_registering_it() {
        let (store, head_root, head_state) = fulu_store();
        let proposal_slot = head_state.slot() + 1;
        let fallback = ExecutionAddress::repeat_byte(0xfe);
        let with_fallback = |always_prepare| PayloadPreparation {
            fee_recipients: FeeRecipients::with_fallback(Some(fallback)),
            always_prepare,
            ..PayloadPreparation::default()
        };

        let event = payload_attributes_event(
            &store,
            &with_fallback(false),
            head_root,
            &head_state,
            proposal_slot,
            None,
        )
        .unwrap();
        assert_eq!(event, None);

        let event = payload_attributes_event(
            &store,
            &with_fallback(true),
            head_root,
            &head_state,
            proposal_slot,
            None,
        )
        .unwrap()
        .expect("every slot is prepared");
        let PayloadAttributesEventData::V3(data) = event.data else {
            panic!("a fulu slot carries V3 attributes");
        };
        assert_eq!(data.payload_attributes.suggested_fee_recipient, fallback);
    }

    #[test]
    fn a_prepared_recipient_wins_over_the_fallback_which_wins_over_zero() {
        let fallback = ExecutionAddress::repeat_byte(0xfe);
        let prepared = ExecutionAddress::repeat_byte(0xab);

        let none = FeeRecipients::default();
        assert_eq!(
            none.for_proposer(3),
            (ExecutionAddress::ZERO, FeeRecipientSource::Unknown)
        );

        let recipients = FeeRecipients::with_fallback(Some(fallback));
        assert_eq!(
            recipients.for_proposer(3),
            (fallback, FeeRecipientSource::Fallback)
        );
        // The fallback is not an entry: nothing registered the validator.
        assert_eq!(recipients.prepared(3), None);
        assert!(!recipients.any_prepared());

        // A clone shares the map, so a later registration is seen by both.
        recipients.clone().insert(3, prepared);
        assert_eq!(
            recipients.for_proposer(3),
            (prepared, FeeRecipientSource::Prepared)
        );
        assert_eq!(
            gloas_fee_recipient(&recipients, 4, None),
            (fallback, FeeRecipientSource::Fallback)
        );
    }

    /// Crossing into the next epoch starts from the memoized epoch-start
    /// state, records it for the precompute, and lands where a plain advance
    /// does.
    #[test]
    fn an_advance_across_an_epoch_records_the_epoch_start_state() {
        let (store, head_root, head_state) = fulu_store();
        let config = store.config();
        let next_epoch = compute_epoch_at_slot(head_state.slot()) + 1;
        let slot = compute_start_slot_at_epoch(next_epoch) + 1;
        let key = CacheKey::CheckpointState {
            epoch: next_epoch,
            root: head_root,
        };
        assert!(store.cached_state(key).is_none());

        let mut advanced =
            advance_for_proposal(&store, head_root, &head_state, slot, &config).unwrap();

        let mut expected = advance_to_slot(&head_state, slot, &config).unwrap();
        advanced.apply_pending_mutations();
        expected.apply_pending_mutations();
        assert_eq!(advanced.hash_tree_root(), expected.hash_tree_root());
        let cached = store.cached_state(key).expect("recorded on the miss");
        assert_eq!(cached.slot(), compute_start_slot_at_epoch(next_epoch));
    }

    #[test]
    fn the_v3_event_serializes_as_the_beacon_api_names_it() {
        let event = ChainEvent::BeaconPayloadAttributes(Box::new(PayloadAttributesEvent::new(
            ForkName::Fulu,
            PayloadAttributesEventData::V3(PayloadAttributesEventV3 {
                proposer_index: 123,
                proposal_slot: 10,
                parent_block_number: 9,
                parent_block_root: H256::repeat_byte(1),
                parent_block_hash: H256::repeat_byte(2),
                payload_attributes: BeaconPayloadAttributesV3 {
                    timestamp: 123_456,
                    prev_randao: H256::repeat_byte(3),
                    suggested_fee_recipient: ExecutionAddress::repeat_byte(4),
                    withdrawals: vec![Withdrawal {
                        index: 5,
                        validator_index: 10,
                        address: ExecutionAddress::repeat_byte(6),
                        amount: 15_640,
                    }],
                    parent_beacon_block_root: H256::repeat_byte(1),
                },
            }),
        )));
        assert_eq!(event.topic(), crate::Topic::PayloadAttributes);
        let hex = |byte: u8, len: usize| format!("0x{}", format!("{byte:02x}").repeat(len));
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            serde_json::json!({
                "version": "fulu",
                "data": {
                    "proposer_index": "123",
                    "proposal_slot": "10",
                    "parent_block_number": "9",
                    "parent_block_root": hex(1, 32),
                    "parent_block_hash": hex(2, 32),
                    "payload_attributes": {
                        "timestamp": "123456",
                        "prev_randao": hex(3, 32),
                        "suggested_fee_recipient": hex(4, 20),
                        "withdrawals": [{
                            "index": "5",
                            "validator_index": "10",
                            "address": hex(6, 20),
                            "amount": "15640",
                        }],
                        "parent_beacon_block_root": hex(1, 32),
                    },
                },
            })
        );
    }

    /// beacon-APIs' gloas example: no `parent_block_number`, the forkchoice
    /// state's safe and finalized hashes, and V4's two extra fields.
    #[test]
    fn the_v4_event_serializes_as_the_beacon_api_names_it() {
        let attributes = PayloadAttributesV4 {
            v3: PayloadAttributesV3 {
                timestamp: 123_456,
                prev_randao: H256::repeat_byte(3),
                suggested_fee_recipient: ExecutionAddress::ZERO,
                withdrawals: Vec::new(),
                parent_beacon_block_root: H256::repeat_byte(1),
            },
            slot_number: 10,
            target_gas_limit: 60_000_000,
        };
        let event = PayloadAttributesEvent::new(
            ForkName::Gloas,
            PayloadAttributesEventData::V4(PayloadAttributesEventV4 {
                proposer_index: 123,
                proposal_slot: 10,
                parent_block_root: H256::repeat_byte(1),
                parent_block_hash: H256::repeat_byte(2),
                safe_block_hash: H256::repeat_byte(7),
                finalized_block_hash: H256::repeat_byte(8),
                payload_attributes: (&attributes).into(),
            }),
        );
        let hex = |byte: u8| format!("0x{}", format!("{byte:02x}").repeat(32));
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            serde_json::json!({
                "version": "gloas",
                "data": {
                    "proposer_index": "123",
                    "proposal_slot": "10",
                    "parent_block_root": hex(1),
                    "parent_block_hash": hex(2),
                    "safe_block_hash": hex(7),
                    "finalized_block_hash": hex(8),
                    "payload_attributes": {
                        "timestamp": "123456",
                        "prev_randao": hex(3),
                        "suggested_fee_recipient": format!("0x{}", "00".repeat(20)),
                        "withdrawals": [],
                        "parent_beacon_block_root": hex(1),
                        "slot_number": "10",
                        "target_gas_limit": "60000000",
                    },
                },
            })
        );
    }

    /// On a fulu slot the key names the lookahead's proposer and its prepared
    /// fee recipient, so a registration after the lookahead point is a new
    /// key; the gloas-only fields stay empty.
    #[test]
    fn a_fulu_key_follows_the_proposers_registration() {
        let (store, head_root, head_state) = fulu_store();
        let proposal_slot = head_state.slot() + 1;
        let preparation = preparation(false);
        let before = attributes_key(&store, &preparation, head_root, &head_state, proposal_slot);
        let proposer = lookahead_proposer(&head_state, proposal_slot).expect("in the lookahead");
        assert_eq!(
            before,
            AttributesKey {
                proposal_slot,
                head_root,
                proposer: Some(proposer),
                fee_recipient: None,
                build_on_full: None,
                preferences: None,
            }
        );

        let fee_recipient = ExecutionAddress::repeat_byte(0xab);
        preparation.fee_recipients.insert(proposer, fee_recipient);
        let after = attributes_key(&store, &preparation, head_root, &head_state, proposal_slot);
        assert_eq!(after.fee_recipient, Some(fee_recipient));
        assert_ne!(after, before);
    }

    fn key(proposal_slot: Slot) -> AttributesKey {
        AttributesKey {
            proposal_slot,
            head_root: H256([7; 32]),
            proposer: Some(3),
            fee_recipient: Some(ExecutionAddress::repeat_byte(1)),
            build_on_full: Some(true),
            preferences: None,
        }
    }

    /// A publisher whose last publication was for the previous slot.
    fn idle_publisher() -> PayloadAttributesPublisher {
        PayloadAttributesPublisher {
            published: Some(key(9)),
            ..PayloadAttributesPublisher::default()
        }
    }

    #[test]
    fn nothing_is_published_without_a_subscriber_while_syncing_or_early() {
        assert!(may_publish(true, false, || true));
        assert!(!may_publish(false, false, || true));
        assert!(!may_publish(true, true, || true));
        assert!(!may_publish(true, false, || false));
        // The clock is not read once the subscriber check has answered.
        assert!(!may_publish(false, false, || unreachable!()));
    }

    #[test]
    fn a_new_key_is_wanted_and_a_published_one_is_not() {
        let mut publisher = idle_publisher();
        assert!(publisher.wants(key(10)));
        publisher.published = Some(key(10));
        assert!(!publisher.wants(key(10)));
    }

    /// Every input the event is built from that can change after the
    /// lookahead point: the head, the parent payload branch (a payload
    /// arriving, or the PTC voting it late), the proposer's preferences and
    /// its prepared fee recipient.
    #[test]
    fn any_changed_input_is_a_new_key() {
        let publisher = PayloadAttributesPublisher {
            published: Some(key(10)),
            ..PayloadAttributesPublisher::default()
        };
        let changed = [
            AttributesKey {
                head_root: H256([8; 32]),
                ..key(10)
            },
            AttributesKey {
                build_on_full: Some(false),
                ..key(10)
            },
            AttributesKey {
                preferences: Some((ExecutionAddress::repeat_byte(2), 60_000_000)),
                ..key(10)
            },
            AttributesKey {
                fee_recipient: Some(ExecutionAddress::repeat_byte(2)),
                ..key(10)
            },
        ];
        for key in changed {
            assert!(publisher.wants(key), "{key:?}");
        }
    }

    #[test]
    fn a_running_worker_blocks_a_second_one_for_its_slot() {
        let mut publisher = idle_publisher();
        publisher.in_flight = Some(key(10));
        assert!(!publisher.wants(key(10)));
        assert!(!publisher.wants(AttributesKey {
            head_root: H256([8; 32]),
            ..key(10)
        }));
    }

    #[test]
    fn a_worker_for_an_earlier_slot_does_not_block() {
        let mut publisher = idle_publisher();
        publisher.in_flight = Some(key(9));
        assert!(publisher.wants(key(10)));
    }

    #[test]
    fn a_current_result_is_published_and_rechecked() {
        let mut publisher = idle_publisher();
        publisher.in_flight = Some(key(10));
        assert!(publisher.finish(key(10), true, true));
        assert_eq!(publisher.in_flight, None);
        assert_eq!(publisher.published, Some(key(10)));
        assert!(!publisher.wants(key(10)));
    }

    /// A worker whose key changed while it ran (the head's payload arrived,
    /// say) is not recorded as published, and the re-check starts the
    /// current key's worker.
    #[test]
    fn a_stale_result_is_dropped_and_the_current_key_rechecked() {
        let mut publisher = idle_publisher();
        publisher.in_flight = Some(key(10));
        assert!(publisher.finish(key(10), false, true));
        assert_eq!(publisher.published, Some(key(9)));
        assert!(publisher.wants(AttributesKey {
            build_on_full: Some(false),
            ..key(10)
        }));
        // And should the inputs swing back, the dropped key is not mistaken
        // for one already published.
        assert!(publisher.wants(key(10)));
    }

    /// A failure leaves its key wanted, for the next event that re-checks
    /// rather than straight away, until [`MAX_ATTEMPTS`] workers failed on
    /// it; a success clears the count.
    #[test]
    fn a_failed_key_is_retried_later_up_to_the_cap() {
        let mut publisher = idle_publisher();
        for attempt in 1..=MAX_ATTEMPTS {
            assert!(publisher.wants(key(10)), "attempt {attempt}");
            publisher.in_flight = Some(key(10));
            assert!(!publisher.finish(key(10), true, false));
            assert_eq!(publisher.published, Some(key(9)));
        }
        assert!(!publisher.wants(key(10)));
        // Another key is not held back by this one's failures.
        let other = AttributesKey {
            head_root: H256([8; 32]),
            ..key(10)
        };
        assert!(publisher.wants(other));
        assert!(publisher.finish(other, true, true));
        assert_eq!(publisher.failed, Some((key(10), MAX_ATTEMPTS)));

        let mut publisher = idle_publisher();
        publisher.finish(key(10), true, false);
        publisher.finish(key(10), true, true);
        assert_eq!(publisher.failed, None);
        assert_eq!(publisher.published, Some(key(10)));
    }

    /// A worker that failed on a key no longer current gives way to the
    /// current key at once.
    #[test]
    fn a_failure_on_a_stale_key_rechecks_at_once() {
        let mut publisher = idle_publisher();
        assert!(publisher.finish(key(10), false, false));
    }

    fn event(proposal_slot: Slot) -> PayloadAttributesEvent {
        PayloadAttributesEvent::new(
            ForkName::Fulu,
            PayloadAttributesEventData::V3(PayloadAttributesEventV3 {
                proposer_index: 3,
                proposal_slot,
                parent_block_number: 9,
                parent_block_root: H256([7; 32]),
                parent_block_hash: H256::repeat_byte(2),
                payload_attributes: BeaconPayloadAttributesV3 {
                    timestamp: 12 * proposal_slot,
                    prev_randao: H256::repeat_byte(3),
                    suggested_fee_recipient: ExecutionAddress::repeat_byte(1),
                    withdrawals: Vec::new(),
                    parent_beacon_block_root: H256([7; 32]),
                },
            }),
        )
    }

    /// With an execution client the worker runs for the payload build while
    /// nobody is subscribed. A subscriber that arrives later in the window
    /// (buildoor reconnecting, say) still gets the slot's event, from the
    /// first re-check after it subscribed, and only once; the build is not
    /// run again for it.
    #[test]
    fn an_event_computed_before_anyone_subscribed_goes_out_at_the_next_recheck() {
        let mut publisher = idle_publisher();
        publisher.in_flight = Some(key(10));
        assert!(publisher.finish(key(10), true, true));
        assert_eq!(publisher.event_computed(key(10), event(10), false), None);
        // The worker is done with the key: its build started.
        assert!(!publisher.wants(key(10)));

        // Still nobody listening, or the inputs moved on: nothing goes out.
        assert_eq!(publisher.held_event(key(10), false), None);
        let moved = AttributesKey {
            build_on_full: Some(false),
            ..key(10)
        };
        assert_eq!(publisher.held_event(moved, true), None);

        // A subscriber appears: the next re-check publishes the event, once.
        assert_eq!(publisher.held_event(key(10), true), Some(event(10)));
        assert_eq!(publisher.held_event(key(10), true), None);
        // A worker run again for the key (its build aborted, say) does not
        // send it a second time.
        assert_eq!(publisher.event_computed(key(10), event(10), true), None);
    }

    /// The guards read only a `payload_attributes` listener: a subscriber to
    /// other topics alone neither starts a worker that would only publish
    /// (no build needs one) nor releases an event held for a listener. A
    /// subscription naming the topic does both, and so does an every-event
    /// receiver; a listener gone is no listener.
    #[test]
    fn only_a_payload_attributes_listener_opens_the_guards() {
        use crate::events::{ChainEvents, EventBus, Topic};
        let (store, _, _) = fulu_store();
        let bus = EventBus::new(8);
        let events = ChainEvents::new(bus.clone(), &store);
        let mut publisher = idle_publisher();
        publisher.in_flight = Some(key(10));
        assert!(publisher.finish(key(10), true, true));
        let listening = events.listens_for_payload_attributes();
        assert!(!listening);
        assert_eq!(
            publisher.event_computed(key(10), event(10), listening),
            None
        );

        let others = bus.subscribe_topics(&[Topic::Head, Topic::Block, Topic::Attestation]);
        assert!(bus.has_subscribers(), "something is subscribed");
        let listening = events.listens_for_payload_attributes();
        assert!(!listening, "but not to payload_attributes");
        assert!(!may_publish(listening, false, || true), "no worker");
        assert_eq!(publisher.held_event(key(10), listening), None, "held");

        let listener = bus.subscribe_topics(&[Topic::PayloadAttributes]);
        let listening = events.listens_for_payload_attributes();
        assert!(listening);
        assert!(may_publish(listening, false, || true));
        assert_eq!(
            publisher.held_event(key(10), listening),
            Some(event(10)),
            "released to the listener"
        );

        drop(listener);
        assert!(!events.listens_for_payload_attributes(), "gone");
        let everything = bus.subscribe();
        assert!(events.listens_for_payload_attributes(), "every event");
        drop((everything, others));
    }

    /// With a subscriber, the event goes out as soon as it is computed and is
    /// not held; a key that comes back after another one's event went out is
    /// published again, as a fresh computation for it would be.
    #[test]
    fn an_event_computed_with_a_subscriber_goes_out_at_once() {
        let mut publisher = idle_publisher();
        assert_eq!(
            publisher.event_computed(key(10), event(10), true),
            Some(event(10))
        );
        assert_eq!(publisher.held_event(key(10), true), None);

        let other = AttributesKey {
            build_on_full: Some(false),
            ..key(10)
        };
        assert_eq!(
            publisher.event_computed(other, event(10), true),
            Some(event(10))
        );
        assert_eq!(
            publisher.event_computed(key(10), event(10), true),
            Some(event(10))
        );
    }

    /// The build the actor starts for a fulu proposal asks for exactly what
    /// `produceBlockV3` asks for on the same head, so production finds it:
    /// `payload_attributes_v3` on the same inputs, on the head's payload.
    #[test]
    fn a_fulu_proposal_is_prepared_with_the_attributes_production_asks_for() {
        let (store, head_root, head_state) = fulu_store();
        let config = store.config();
        let proposal_slot = head_state.slot() + 1;
        let advanced = advance_to_slot(&head_state, proposal_slot, &config).unwrap();
        let proposer = get_beacon_proposer_index(&advanced).unwrap();
        let inputs = payload_inputs(&advanced, &config).unwrap();
        let fee_recipient = ExecutionAddress::repeat_byte(0xab);
        let preparation = preparation(false);
        preparation.fee_recipients.insert(proposer, fee_recipient);

        let next = next_payload(
            &store,
            &preparation,
            head_root,
            &head_state,
            proposal_slot,
            None,
        )
        .unwrap()
        .expect("the proposer is registered");

        assert_eq!(
            next.build,
            PayloadBuild {
                forkchoice: building_forkchoice_state(&store, head_root, inputs.parent_hash),
                attributes: BuildAttributes::V3(payload_attributes_v3(
                    &inputs,
                    fee_recipient,
                    head_root
                )),
            }
        );
    }

    fn attributes(slot: Slot) -> BuildAttributes {
        BuildAttributes::V4(PayloadAttributesV4 {
            v3: PayloadAttributesV3 {
                timestamp: 12 * slot,
                prev_randao: H256::repeat_byte(3),
                suggested_fee_recipient: ExecutionAddress::repeat_byte(4),
                withdrawals: Vec::new(),
                parent_beacon_block_root: H256::repeat_byte(1),
            },
            slot_number: slot,
            target_gas_limit: 60_000_000,
        })
    }

    /// Production collects a build only when it asks for exactly what was
    /// prepared: the slot, the parent payload and every attribute.
    #[test]
    fn a_prepared_build_is_taken_only_for_its_own_inputs() {
        let prepared = PreparedPayloads::default();
        let parent = H256::repeat_byte(9);
        prepared.insert(10, parent, attributes(10), PayloadId([1; 8]));

        assert_eq!(prepared.take(11, parent, &attributes(10)), None);
        assert_eq!(
            prepared.take(10, H256::repeat_byte(8), &attributes(10)),
            None
        );
        let BuildAttributes::V4(v4) = attributes(10) else {
            unreachable!("built as V4")
        };
        let other_recipient = BuildAttributes::V4(PayloadAttributesV4 {
            v3: PayloadAttributesV3 {
                suggested_fee_recipient: ExecutionAddress::repeat_byte(5),
                ..v4.v3.clone()
            },
            ..v4.clone()
        });
        assert_eq!(prepared.take(10, parent, &other_recipient), None);
        // The same fields asked as fulu's V3 are a different build.
        assert_eq!(prepared.take(10, parent, &BuildAttributes::V3(v4.v3)), None);

        assert_eq!(
            prepared
                .take(10, parent, &attributes(10))
                .map(|build| build.payload_id),
            Some(PayloadId([1; 8]))
        );
        // Once: the execution client may stop building after serving it.
        assert_eq!(prepared.take(10, parent, &attributes(10)), None);
    }

    /// A slot can hold a build per head or payload branch, the newest id
    /// replaces an older one with the same inputs, and a build for a later
    /// slot drops the earlier slots'.
    #[test]
    fn builds_are_kept_per_inputs_and_dropped_once_their_slot_passed() {
        let prepared = PreparedPayloads::default();
        let (first, second) = (H256::repeat_byte(1), H256::repeat_byte(2));
        prepared.insert(10, first, attributes(10), PayloadId([1; 8]));
        prepared.insert(10, second, attributes(10), PayloadId([2; 8]));
        prepared.insert(10, first, attributes(10), PayloadId([3; 8]));
        assert_eq!(
            prepared
                .take(10, first, &attributes(10))
                .map(|build| build.payload_id),
            Some(PayloadId([3; 8]))
        );

        prepared.insert(11, first, attributes(11), PayloadId([4; 8]));
        assert_eq!(prepared.take(10, second, &attributes(10)), None);
        assert_eq!(
            prepared
                .take(11, first, &attributes(11))
                .map(|build| build.payload_id),
            Some(PayloadId([4; 8]))
        );
    }

    /// Past the cap the oldest build goes, also after a `take` from the
    /// middle: the newest is the one production is likeliest to ask for.
    #[test]
    fn the_oldest_build_is_dropped_past_the_cap() {
        let prepared = PreparedPayloads::default();
        let parent = |n: u8| H256::repeat_byte(n);
        for n in 1..=MAX_PREPARED_PAYLOADS as u8 {
            prepared.insert(10, parent(n), attributes(10), PayloadId([n; 8]));
        }
        assert!(prepared.take(10, parent(1), &attributes(10)).is_some());
        let newest = MAX_PREPARED_PAYLOADS as u8;
        prepared.insert(10, parent(newest + 1), attributes(10), PayloadId([0xf0; 8]));
        prepared.insert(10, parent(newest + 2), attributes(10), PayloadId([0xf1; 8]));

        assert_eq!(prepared.take(10, parent(2), &attributes(10)), None);
        assert_eq!(
            prepared
                .take(10, parent(newest), &attributes(10))
                .map(|build| build.payload_id),
            Some(PayloadId([newest; 8]))
        );
    }

    /// The same inputs answered with the same payload id are the build the
    /// execution client kept running, so production does not wait on it
    /// again; a new payload id is a build started over.
    #[test]
    fn a_repeated_build_keeps_its_start_time() {
        let prepared = PreparedPayloads::default();
        let parent = H256::repeat_byte(9);
        prepared.insert(10, parent, attributes(10), PayloadId([1; 8]));
        let between = Instant::now();
        prepared.insert(10, parent, attributes(10), PayloadId([1; 8]));
        let kept = prepared.take(10, parent, &attributes(10)).unwrap();
        assert!(kept.started <= between);

        prepared.insert(10, parent, attributes(10), PayloadId([1; 8]));
        let between = Instant::now();
        prepared.insert(10, parent, attributes(10), PayloadId([2; 8]));
        let restarted = prepared.take(10, parent, &attributes(10)).unwrap();
        assert_eq!(restarted.payload_id, PayloadId([2; 8]));
        assert!(restarted.started >= between);
    }

    #[test]
    fn the_lookahead_starts_a_third_of_a_slot_before_the_next() {
        assert_eq!(lookahead_start(12_000), Duration::from_millis(8_000));
        assert_eq!(lookahead_start(6_000), Duration::from_millis(4_000));
    }

    /// On gloas, `build_for` drops a held `Empty` build once the head flips to
    /// `Full` and `should_build_on_full` turns `true`, while preserving a valid
    /// `build_on_full == Some(false)` build on a `Full` head when the PTC
    /// voted the payload not timely.
    #[test]
    fn gloas_build_for_drops_stale_empty_build_on_full_head_and_preserves_valid_empty_branch() {
        use ethlambda_types::beacon::containers::gloas;
        use ethlambda_types::beacon::preset;

        let block = SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot: 10,
                parent_root: H256::ZERO,
                body: gloas::BeaconBlockBody {
                    signed_execution_payload_bid: gloas::SignedExecutionPayloadBid {
                        message: gloas::ExecutionPayloadBid {
                            parent_block_hash: H256::repeat_byte(0x10),
                            block_hash: H256::repeat_byte(0x11),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            signature: Default::default(),
        });
        let head_root = block.message_hash_tree_root();
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::default()),
            1_606_824_023,
            Config::mainnet().with_fork_epoch(ForkName::Gloas, 0),
            head_root,
            Checkpoint {
                root: head_root,
                slot: 10,
            },
            10,
        );
        store.insert_signed_block(head_root, block).unwrap();
        store
            .update_checkpoints(ForkCheckpoints::head_only(head_root))
            .unwrap();
        let payload = gloas::ExecutionPayload {
            parent_hash: Default::default(),
            fee_recipient: Default::default(),
            state_root: Default::default(),
            receipts_root: Default::default(),
            logs_bloom: ethlambda_types::beacon::containers::bellatrix::LogsBloom::try_from(vec![
                0u8;
                preset::BYTES_PER_LOGS_BLOOM
            ])
            .expect("built at exactly BYTES_PER_LOGS_BLOOM"),
            prev_randao: Default::default(),
            block_number: 0,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Default::default(),
            base_fee_per_gas: Default::default(),
            block_hash: H256::repeat_byte(0x11),
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: 10,
        };
        let envelope = gloas::SignedExecutionPayloadEnvelope {
            message: gloas::ExecutionPayloadEnvelope {
                payload,
                execution_requests: Default::default(),
                builder_index: 0,
                beacon_block_root: head_root,
                parent_beacon_block_root: H256::ZERO,
            },
            signature: Default::default(),
        };
        store.insert_verified_payload(10, &envelope);
        store.set_payload_timeliness_vote(head_root, Vec::new());
        store.set_payload_data_availability_vote(head_root, Vec::new());
        store.set_head_payload_status(head_root, PayloadStatus::Empty);

        let mut publisher = PayloadAttributesPublisher::default();
        let held_id = publisher.next_build_id();
        let empty_key = AttributesKey {
            proposal_slot: 11,
            head_root,
            proposer: Some(3),
            fee_recipient: Some(ExecutionAddress::repeat_byte(1)),
            build_on_full: Some(false),
            preferences: None,
        };
        publisher.held = Some((
            empty_key,
            HeldBuild {
                id: held_id,
                proposal_slot: 11,
                parent_hash: H256::repeat_byte(0x10),
                build_on_full: Some(false),
                attributes: attributes(11),
                deadline: Instant::now() + Duration::from_secs(10),
            },
        ));

        // While head is Empty, `builds_on_full` is false: build matches.
        assert!(publisher.build_for(&store, head_root, 11).is_some());

        // Head flips Empty -> Full with no negative PTC votes: `builds_on_full`
        // turns true, so the stale Empty build must not ride on this announcement.
        store.set_head_payload_status(head_root, PayloadStatus::Full);
        assert!(publisher.build_for(&store, head_root, 11).is_none());

        // With > threshold negative PTC timeliness votes, `builds_on_full` is
        // false even on a Full head: the `build_on_full == Some(false)` build
        // remains valid and is preserved.
        store.set_payload_timeliness_vote(
            head_root,
            vec![Some(false); preset::payload_timely_threshold() as usize + 1],
        );
        assert!(publisher.build_for(&store, head_root, 11).is_some());

        // Once the sender reports attempting this build id, it is not re-attached.
        publisher.record_build_attempted(held_id);
        assert!(publisher.build_for(&store, head_root, 11).is_none());
    }

    /// Withdrawing a superseded `HeldBuild` skips re-announcing when a newer
    /// head already replaced the watch entry (preserving its arrival `FcuTag`
    /// without emitting a duplicate FCU), and preserves the arrival tag when
    /// withdrawing a build still sitting on the watch channel.
    #[test]
    fn withdrawing_superseded_held_build_preserves_arrival_tag_without_duplicate_fcu() {
        let mut store = crate::tests::beacon_store(0, 0);
        store
            .insert_pending_block(H256::ZERO, crate::tests::fulu_block(H256::ZERO, 0, 0))
            .unwrap();
        let block_1 = crate::tests::fulu_block(H256::ZERO, 1, 0);
        let root_1 = block_1.message_hash_tree_root();
        let block_2 = crate::tests::fulu_block(H256::ZERO, 2, 0);
        let root_2 = block_2.message_hash_tree_root();
        store.insert_pending_block(root_1, block_1).unwrap();
        store.insert_pending_block(root_2, block_2).unwrap();
        store.insert_beacon_el_block_hash(root_1, 1, H256::repeat_byte(0x11));
        store.insert_beacon_el_block_hash(root_2, 2, H256::repeat_byte(0x22));
        store
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(root_1))
            .unwrap();

        let (watch_tx, watch_rx) = tokio::sync::watch::channel(None);
        let mut server = crate::tests::beacon_server(store);
        server.forkchoice = Some(watch_tx);

        let test_key = |proposal_slot, head_root, fee_recipient| AttributesKey {
            proposal_slot,
            head_root,
            proposer: None,
            fee_recipient,
            build_on_full: None,
            preferences: None,
        };
        let hold = |server: &mut BlockChainServer, key: AttributesKey, parent_hash: H256| {
            let id = server.payload_attributes.next_build_id();
            server.payload_attributes.held = Some((
                key,
                HeldBuild {
                    id,
                    proposal_slot: key.proposal_slot,
                    parent_hash,
                    build_on_full: None,
                    attributes: attributes(key.proposal_slot),
                    deadline: Instant::now() + Duration::from_secs(30),
                },
            ));
        };

        // Hold an unattempted build on `root_1` and announce it.
        let next_slot = server.wall_clock_slot() + 1;
        hold(
            &mut server,
            test_key(next_slot, root_1, None),
            H256::repeat_byte(0x11),
        );
        server.announce_forkchoice(None);
        assert!(watch_rx.borrow().as_ref().unwrap().build.is_some());

        // Move head to `root_2` and announce with an arrival FcuTag (as `on_block` does).
        let mut store_mut = server.store.clone();
        store_mut
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(root_2))
            .unwrap();
        let tag = crate::forkchoice_updates::FcuTag {
            source: "gossip",
            row: Some((2, root_2)),
        };
        server.announce_forkchoice(Some(tag));
        let ann_after_head_move = watch_rx.borrow().clone().unwrap();
        assert_eq!(ann_after_head_move.head_root, root_2);
        assert_eq!(ann_after_head_move.arrival, Some(tag));
        assert!(ann_after_head_move.build.is_none());

        // Withdrawing the superseded `root_1` build must not overwrite watch.
        server.withdraw_superseded_held_build(test_key(next_slot + 1, root_2, None));
        let ann_after_withdraw = watch_rx.borrow().clone().unwrap();
        assert_eq!(ann_after_withdraw.seq, ann_after_head_move.seq);
        assert_eq!(ann_after_withdraw.arrival, Some(tag));

        // Hold a build on `root_2` and announce it WITH `tag`, then supersede
        // its fee recipient on the same head: watch STILL carries that build
        // id, so withdraw must re-announce without the build while keeping `tag`.
        hold(
            &mut server,
            test_key(next_slot, root_2, Some(ExecutionAddress::repeat_byte(1))),
            H256::repeat_byte(0x22),
        );
        server.announce_forkchoice(Some(tag));
        let ann_with_build = watch_rx.borrow().clone().unwrap();
        assert!(ann_with_build.build.is_some());
        server.withdraw_superseded_held_build(test_key(
            next_slot,
            root_2,
            Some(ExecutionAddress::repeat_byte(2)),
        ));
        let ann_withdrawn = watch_rx.borrow().clone().unwrap();
        assert_eq!(ann_withdrawn.seq, ann_with_build.seq + 1);
        assert!(ann_withdrawn.build.is_none());
        assert_eq!(ann_withdrawn.arrival, Some(tag));
    }
}
