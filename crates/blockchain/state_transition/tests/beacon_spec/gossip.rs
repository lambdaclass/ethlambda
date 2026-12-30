//! The `networking/gossip_*` runners: the specification's gossip validation
//! vectors (`tests/formats/networking/gossip_validation.md` in
//! consensus-specs), run against `beacon::gossip`.
//!
//! These used to come from a separate, newer-release fixture tree of their
//! own; since v1.7.0-beta.2 the main tree ships the same vectors under
//! `networking/gossip_*` alongside every other runner, so they are collected
//! from there like any other handler (see [`super::collect`]). `networking.rs`
//! filters these same directories out of its own collection, so the two
//! runners partition the tree rather than both claiming it.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use ethlambda_state_transition::beacon::ForkName;
use ethlambda_state_transition::beacon::builder_market::BuilderMarket;
use ethlambda_state_transition::beacon::config::Config;
use ethlambda_state_transition::beacon::containers::{
    BeaconState, Checkpoint, DataColumnSidecar, PayloadAttestationMessage, SignedAggregateAndProof,
    SignedBeaconBlock, SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
    SignedProposerPreferences, altair, electra, gloas, phase0, pq,
};
use ethlambda_state_transition::beacon::fork_choice::{
    self, DataAvailability, PayloadStatusEnum, PayloadValidity, Store,
};
use ethlambda_state_transition::beacon::gossip::operations::SeenOperations;
use ethlambda_state_transition::beacon::gossip::{
    self as rules, Outcome, SeenAggregates, SeenAttestations, SeenBlockColumns, SeenBlocks,
    SeenColumns, SeenEnvelopes, SeenPayloadAttestations, SeenSyncCommitteeMessages,
    SeenSyncContributions,
};
use ethlambda_state_transition::beacon::helpers::accessors::CommitteeCache;
use ethlambda_state_transition::beacon::primitives::{HashTreeRoot as _, Root};
use ethlambda_state_transition::beacon::stf::ExecutionEngine;
use ethlambda_storage::{CacheKey, ForkCheckpoints};
use ethlambda_types::beacon::containers::{capella, shared};
use ethlambda_types::beacon::operation::BeaconOperation;
use libssz::SszDecode;
use libtest_mimic::{Failed, Trial};

use super::{Case, collect, collect_all_handlers, preset};

/// The handlers this runner covers, and runs.
const HANDLERS: &[&str] = &[
    "gossip_beacon_block",
    "gossip_data_column_sidecar",
    "gossip_beacon_aggregate_and_proof",
    "gossip_beacon_attestation",
    "gossip_execution_payload_envelope",
    "gossip_payload_attestation_message",
    "gossip_execution_payload_bid",
    "gossip_proposer_preferences",
    "gossip_voluntary_exit",
    "gossip_proposer_slashing",
    "gossip_attester_slashing",
    "gossip_bls_to_execution_change",
    "gossip_sync_committee_message",
    "gossip_sync_committee_contribution_and_proof",
];

/// The forks each of [`HANDLERS`] validates. A case from any other fork is
/// reported as ignored rather than run, the same "known gap, not a silent one"
/// treatment `case.in_scope()` gives a fork past `HIGHEST_IMPLEMENTED_FORK`.
///
/// `case.in_scope()` alone would pass every fork up to heze, since the state
/// transition handles them all; the gossip rules do not. The block rules
/// (`beacon::gossip::block`) and the column rules (`beacon::gossip::column`)
/// have both fulu's and gloas's, and so do the aggregate and attestation
/// rules (`beacon::gossip::{aggregate, attestation}`): electra's, which fulu
/// keeps, and gloas's payload-flag modification of them. Heze modifies no
/// gossip rule, so every topic that runs gloas's vectors runs heze's too, and
/// PQ (Izar) has rules for every topic it keeps.
fn validated_forks(handler: &str) -> &'static [ForkName] {
    match handler {
        "gossip_data_column_sidecar" | "gossip_beacon_block" => &[
            ForkName::Fulu,
            ForkName::Gloas,
            ForkName::Heze,
            ForkName::Pq,
        ],
        // PQ has no aggregates.
        "gossip_beacon_aggregate_and_proof" => &[ForkName::Fulu, ForkName::Gloas, ForkName::Heze],
        "gossip_beacon_attestation" => &[
            ForkName::Fulu,
            ForkName::Gloas,
            ForkName::Heze,
            ForkName::Pq,
        ],
        "gossip_execution_payload_envelope"
        | "gossip_payload_attestation_message"
        | "gossip_execution_payload_bid"
        | "gossip_proposer_preferences" => &[ForkName::Gloas, ForkName::Heze, ForkName::Pq],
        // Phase0's and capella's rules as electra leaves them (its
        // `AttesterSlashing`, its exit domain and its pending-withdrawal exit
        // rule), which neither fulu, gloas nor heze changes beyond gloas's
        // `AttesterSlashing` container. `gossip::operations` takes an
        // electra, fulu, gloas or heze head, so all four forks' vectors run.
        "gossip_voluntary_exit" | "gossip_bls_to_execution_change" => &[
            ForkName::Electra,
            ForkName::Fulu,
            ForkName::Gloas,
            ForkName::Heze,
        ],
        // The two PQ keeps, with leanXMSS signatures.
        "gossip_proposer_slashing" | "gossip_attester_slashing" => &[
            ForkName::Electra,
            ForkName::Fulu,
            ForkName::Gloas,
            ForkName::Heze,
            ForkName::Pq,
        ],
        // Altair's rules, which neither fulu, gloas nor heze changes.
        "gossip_sync_committee_message" | "gossip_sync_committee_contribution_and_proof" => {
            &[ForkName::Fulu, ForkName::Gloas, ForkName::Heze]
        }
        other => panic!("{other} is not in HANDLERS, so it has no validated forks"),
    }
}

/// Every other `gossip_*` handler the fixture tree ships, none of which this
/// node validates yet: the topics it neither subscribes to nor has a
/// validator for. Reported as ignored, named individually, rather than left
/// for `HANDLERS` to silently not mention, so the gap is visible in the test
/// list instead of inferred from an absence. [`trials`]'s accounting test
/// fails if a fixture release adds a `gossip_*` handler that is in neither
/// list, the same way [`super::UNMODELED_FORKS`] forces a decision on a new
/// fork directory.
///
/// Gloas's own topics (EIP-7732 ePBS) are all in [`HANDLERS`] now: the
/// envelope, the payload attestation, the builder's bid and the proposer's
/// preferences.
const IGNORED_HANDLERS: &[&str] = &["gossip_blob_sidecar", "gossip_partial_data_column_sidecar"];

/// The topics whose vectors need [`rebase_stale_header`].
const OPERATION_TOPICS: &[&str] = &[
    "voluntary_exit",
    "proposer_slashing",
    "attester_slashing",
    "bls_to_execution_change",
];

/// Vectors that disagree with a deliberate deviation, by case name.
const SKIPPED: &[(&str, &str)] = &[
    (
        "gossip_beacon_block__reject_parent_consensus_failed_execution_not_verified",
        "a parent seen without a post-state is queued, not rejected, until a bad-block cache exists",
    ),
    (
        "gossip_beacon_block__reject_parent_failed_validation",
        "a parent seen without a post-state is queued, not rejected, until a bad-block cache exists",
    ),
    (
        "gossip_data_column_sidecar__reject_parent_failed_validation",
        "a parent seen without a post-state is queued, not rejected, until a bad-block cache exists",
    ),
    (
        "gossip_data_column_sidecar__reject_block_failed_validation",
        "a block seen without a post-state is queued, not rejected, until a bad-block cache exists",
    ),
    (
        "gossip_beacon_aggregate_and_proof__reject_block_failed_validation",
        "a vote block seen without a post-state is ignored, not rejected, until a bad-block cache exists",
    ),
    (
        "gossip_beacon_attestation__reject_block_failed_validation",
        "a vote block seen without a post-state is ignored, not rejected, until a bad-block cache exists",
    ),
    (
        "gossip_execution_payload_envelope__reject_block_failed_validation",
        "a block seen without a post-state is queued, not rejected, until a bad-block cache exists",
    ),
    (
        "gossip_payload_attestation_message__reject_block_failed_validation",
        "a vote block seen without a post-state is ignored, not rejected, until a bad-block cache exists",
    ),
];

/// Capacity for a case's seen caches. A case sends a handful of messages.
const SEEN_CAPACITY: usize = 64;

#[derive(serde::Deserialize)]
struct Meta {
    topic: String,
    #[serde(default)]
    blocks: Vec<StoreBlock>,
    finalized_checkpoint: Option<FinalizedOverride>,
    messages: Vec<GossipMessage>,
}

impl Meta {
    fn is_operation_topic(&self) -> bool {
        OPERATION_TOPICS.contains(&self.topic.as_str())
    }
}

#[derive(serde::Deserialize)]
struct StoreBlock {
    block: String,
    #[serde(default)]
    failed: bool,
    #[serde(default)]
    pending: bool,
    payload_status: Option<String>,
    /// The block's execution payload envelope, delivered once the block is
    /// imported so `is_payload_verified` answers true for its root.
    payload: Option<String>,
    /// Received after its slot's attestation deadline; every other block is
    /// timely. See [`build_store`].
    #[serde(default)]
    late: bool,
}

#[derive(serde::Deserialize)]
struct FinalizedOverride {
    epoch: u64,
    root: Option<String>,
    block: Option<String>,
}

#[derive(serde::Deserialize)]
struct GossipMessage {
    /// The Unix time in milliseconds the message arrives at. Present exactly
    /// when the specification's validation function takes `current_time_ms`;
    /// see [`GossipMessage::arrival_ms`] for the others.
    current_time_ms: Option<u64>,
    subnet_id: Option<u64>,
    message: String,
    expected: String,
    reason: Option<String>,
}

impl GossipMessage {
    /// The Unix time in milliseconds the message arrives at.
    ///
    /// A message whose specification rule takes no time (the envelope, the
    /// proposer slashing and, before fulu's EIP-8560 rule, the attester
    /// slashing, as of v1.7.4) names none, yet every rule here
    /// takes one, so it arrives at `store_ms`, the clock [`build_store`] left
    /// the store at. Nothing that rule checks depends on the reading.
    fn arrival_ms(&self, store_ms: u64) -> u64 {
        self.current_time_ms.unwrap_or(store_ms)
    }
}

fn parse_root(hex_root: &str) -> Root {
    let stripped = hex_root.strip_prefix("0x").unwrap_or(hex_root);
    let bytes = hex::decode(stripped).expect("the fixture's root is valid hex");
    Root::from_slice(&bytes)
}

fn decode_block(case: &Case, name: &str) -> Result<SignedBeaconBlock, String> {
    SignedBeaconBlock::from_ssz(case.fork, &case.ssz_bytes(name))
        .map_err(|err| format!("decoding {name}: {err:?}"))
}

/// `SignedAggregateAndProof` has no `from_ssz(fork, bytes)` of its own (it
/// carries no state, unlike a block or a state, so nothing else in this crate
/// needed one yet): every fork through deneb shares phase0's shape, and
/// electra and fulu share electra's, exactly the split
/// [`SignedAggregateAndProof`]'s own doc describes for
/// [`SignedBeaconBlock::Fulu`]. Gloas has its own, progressive one.
fn decode_signed_aggregate(case: &Case, name: &str) -> Result<SignedAggregateAndProof, String> {
    let bytes = case.ssz_bytes(name);
    match case.fork {
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb => Ok(SignedAggregateAndProof::Phase0(
            phase0::SignedAggregateAndProof::from_ssz_bytes(&bytes)
                .map_err(|err| format!("decoding {name}: {err:?}"))?,
        )),
        ForkName::Electra | ForkName::Fulu => Ok(SignedAggregateAndProof::Electra(
            electra::SignedAggregateAndProof::from_ssz_bytes(&bytes)
                .map_err(|err| format!("decoding {name}: {err:?}"))?,
        )),
        // Heze keeps gloas's container.
        ForkName::Gloas | ForkName::Heze => Ok(SignedAggregateAndProof::Gloas(
            gloas::SignedAggregateAndProof::from_ssz_bytes(&bytes)
                .map_err(|err| format!("decoding {name}: {err:?}"))?,
        )),
        // PQ has no aggregates, and lean no beacon ones.
        ForkName::Pq | ForkName::Lean => {
            Err(format!("no aggregate shape for fork {:?}", case.fork))
        }
    }
}

/// [`super::case_config`], plus this suite's own `genesis_time` override.
///
/// The vectors that pin a non-default blob schedule ship a full
/// `config.yaml` alongside their blocks and state, which the compiled-in
/// preset config does not share; [`super::case_config`] is what reads it (or
/// falls back) and corrects `seconds_per_slot`. Gossip validation additionally
/// checks timestamps against the wall clock relative to `state.genesis_time`,
/// which no case's `config.yaml` carries (every one of them was generated
/// under [`super::PRESET`]'s own preset default), so this suite alone
/// overrides it from the decoded state rather than trusting whatever
/// `case_config` returned.
fn case_config(case: &Case, state: &BeaconState) -> Config {
    let mut config = super::case_config(case);
    config.genesis_time = state.genesis_time();
    config
}

/// Delivers `entry`'s execution payload envelope, if it lists one, so
/// `is_payload_verified` answers true for its block.
///
/// `trusted` records the envelope the way the specification's own bid and
/// preferences generators do (`store.payloads[root] = envelope.message`, no
/// verification): their gas-limit cases deliberately give the head an envelope
/// whose payload gas limit differs from the block's bid, which
/// `verify_execution_payload_envelope` would refuse.
fn deliver_payload(
    store: &mut Store,
    case: &Case,
    entry: &StoreBlock,
    config: &Config,
    trusted: bool,
) -> Result<(), String> {
    let Some(name) = &entry.payload else {
        return Ok(());
    };
    let envelope = SignedExecutionPayloadEnvelope::from_ssz(case.fork, &case.ssz_bytes(name))
        .map_err(|err| format!("decoding {name}: {err:?}"))?;
    if trusted {
        fork_choice::accept_execution_payload_envelope(store, &envelope);
        return Ok(());
    }
    // No sampled columns are named, so the empty retrieval reads as available,
    // as in the fork-choice runner's envelope step.
    fork_choice::on_execution_payload_envelope(
        store,
        &envelope,
        config,
        &[],
        &ExecutionEngine::valid(),
    )
    .map_err(|err| format!("delivering {name}: {err:?}"))
}

/// The two topics whose cases share one store setup and one market.
fn is_builder_market_topic(topic: &str) -> bool {
    matches!(topic, "execution_payload_bid" | "proposer_preferences")
}

/// The topics whose rules read the fork-choice head: the builder market's,
/// the operations' and the sync committee's (each against the head state),
/// and the payload attestation's (the head state's PTC window).
fn rule_reads_head(topic: &str) -> bool {
    is_builder_market_topic(topic)
        || OPERATION_TOPICS.contains(&topic)
        || matches!(
            topic,
            "sync_committee"
                | "sync_committee_contribution_and_proof"
                | "payload_attestation_message"
        )
}

/// The operation vectors build their anchor pair loosely: the state's
/// `latest_block_header` need not describe the anchor block (different slot,
/// proposer, parent or body), and the block's `state_root` is simply the
/// state's root.
///
/// The specification's `get_forkchoice_store` asserts only
/// `anchor_block.state_root == hash_tree_root(anchor_state)`, which these
/// vectors satisfy. `fork_choice::get_forkchoice_store` runs a different
/// check on purpose (a checkpoint-synced anchor state can be past its block,
/// where the spec's condition fails): it asserts
/// `hash_tree_root(anchor_state.latest_block_header) ==
/// hash_tree_root(anchor_block.message)`, after filling the header's
/// `state_root`. That is looser for a state advanced past its block, but these
/// vectors' stale headers fail it. Rewriting is safe for these four topics
/// because their rules read only the state's slot, validators, fork and
/// `genesis_validators_root`, never its header or the anchor block's contents. So the header is made to name
/// the anchor block with the state root left for the store to fill in, and the
/// block's `state_root` is the root of the state so amended.
fn rebase_stale_header(state: &mut BeaconState, anchor: &mut SignedBeaconBlock) {
    use ethlambda_state_transition::beacon::containers::BeaconBlockHeader;

    // The header that names `message`, with the state root left for the store.
    macro_rules! header_of {
        ($message:expr) => {
            BeaconBlockHeader {
                slot: $message.slot,
                proposer_index: $message.proposer_index,
                parent_root: $message.parent_root,
                state_root: Root::ZERO,
                body_root: $message.body.hash_tree_root(),
            }
        };
    }
    let header = match anchor {
        SignedBeaconBlock::Electra(block) => header_of!(block.message),
        SignedBeaconBlock::Fulu(block) => header_of!(block.message),
        SignedBeaconBlock::Gloas(block) => header_of!(block.message),
        SignedBeaconBlock::Heze(block) => header_of!(block.message),
        SignedBeaconBlock::Pq(block) => header_of!(block.message),
        _ => return,
    };
    if state.slot() != header.slot {
        return;
    }
    *state.latest_block_header_mut() = header;
    let state_root = state.hash_tree_root();
    match anchor {
        SignedBeaconBlock::Electra(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Fulu(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Gloas(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Heze(block) => block.message.state_root = state_root,
        SignedBeaconBlock::Pq(block) => block.message.state_root = state_root,
        _ => unreachable!("returned above for every other fork"),
    }
}

/// Whether `state` sits in `anchor`'s slot without having recorded it: its
/// `latest_block_header` is an earlier block's.
fn has_stale_header(state: &BeaconState, anchor: &SignedBeaconBlock) -> bool {
    state.slot() == anchor.slot() && state.latest_block_header().slot < anchor.slot()
}

/// The store of a PQ attestation vector whose anchor pair is loose the way
/// [`rebase_stale_header`] describes.
///
/// These votes are signed over the anchor's root, so the block cannot be
/// rewritten, and `get_forkchoice_store` refuses the pair as shipped. The store
/// is seeded by hand instead, with the rows the attestation rules read: the
/// block, its state, and both checkpoints on it. The state's header names the
/// block, with the block's own `state_root` filled in, so that advancing the
/// state records the root the votes name.
fn store_on_unrecorded_anchor(
    mut state: BeaconState,
    anchor: SignedBeaconBlock,
    config: &Config,
) -> Result<Store, String> {
    let (root, slot, state_root) = (
        anchor.message_hash_tree_root(),
        anchor.slot(),
        anchor.state_root(),
    );
    let mut rebased = anchor.clone();
    rebase_stale_header(&mut state, &mut rebased);
    state.latest_block_header_mut().state_root = state_root;
    if state.latest_block_header().hash_tree_root() != root {
        return Err("the rebased header does not name the anchor".into());
    }

    let checkpoint = Checkpoint {
        epoch: slot / ethlambda_state_transition::beacon::preset::slots_per_epoch(),
        root,
    };
    let mut store = Store::init_beacon(
        Arc::new(ethlambda_storage::backend::InMemoryBackend::new()),
        state.genesis_time(),
        config.clone(),
        root,
        Store::beacon_checkpoint_as_stored(checkpoint),
        slot,
    );
    let seed = |store: &mut Store| -> Result<(), ethlambda_storage::Error> {
        store.set_time_ms(config.genesis_time_ms() + slot * config.slot_duration_ms)?;
        store.insert_signed_block(root, anchor)?;
        store.index_beacon_anchor(root)?;
        store.insert_state(root, state)
    };
    seed(&mut store).map_err(|err| format!("seeding the anchor: {err}"))?;
    Ok(store)
}

/// The store the case describes: its anchor, then each listed block.
fn build_store(
    case: &Case,
    meta: &Meta,
    state: BeaconState,
    config: &Config,
) -> Result<Store, String> {
    let (anchor, rest) = meta
        .blocks
        .split_first()
        .ok_or("a gossip case lists at least its anchor block")?;
    let mut anchor_block = decode_block(case, &anchor.block)?;
    let mut state = state;
    if meta.is_operation_topic() {
        if !rest.is_empty() {
            return Err(
                "an operation vector lists blocks after its anchor, which the \
                 rebased anchor could not be their parent"
                    .into(),
            );
        }
        rebase_stale_header(&mut state, &mut anchor_block);
    }
    let mut store = if case.fork == ForkName::Pq
        && meta.topic == "beacon_attestation"
        && has_stale_header(&state, &anchor_block)
    {
        store_on_unrecorded_anchor(state, anchor_block, config)?
    } else {
        let backend = Arc::new(ethlambda_storage::backend::InMemoryBackend::new());
        fork_choice::get_forkchoice_store(backend, state, anchor_block, config)
            .map_err(|err| format!("get_forkchoice_store: {err:?}"))?
    };
    let builder_market = is_builder_market_topic(&meta.topic);
    let trusted = builder_market;
    let mut imported = Vec::new();

    // The store's clock starts at the anchor's slot, where
    // `get_forkchoice_store` put it. The format records no clock of its own
    // (every timed message carries its own reading), only whether each block
    // arrived after its slot's attestation deadline, so each block is
    // imported at its slot's start, timely, unless it is `late`: then past
    // every deadline its slot has, where `on_block` records it late the way
    // the generators' `record_block_in_store(late=True)` writes `[False,
    // False]`. The clock never moves back, and the blocks are oldest first.
    let mut clock_s = store
        .time_ms()
        .map_err(|err| format!("reading the store's clock: {err}"))?
        / 1000;
    deliver_payload(&mut store, case, anchor, config, trusted)?;

    for entry in rest {
        let block = decode_block(case, &entry.block)?;
        let root = block.message_hash_tree_root();
        let block_slot = block.slot();
        let block_start_ms = config.genesis_time_ms() + block.slot() * config.slot_duration_ms;
        // The slot's last whole second: `on_tick` takes seconds, and every
        // deadline in a slot falls before it.
        let arrival_ms = if entry.late {
            block_start_ms + config.slot_duration_ms - 1000
        } else {
            block_start_ms
        };
        if arrival_ms / 1000 > clock_s {
            clock_s = arrival_ms / 1000;
            fork_choice::on_tick(&mut store, clock_s, config);
        }
        // From gloas on, `payload_status` is the verdict on the block's
        // envelope, not on the block, which is imported regardless; it feeds
        // the attestation rules' `block_payload_statuses` instead.
        let gloas = case.fork.has_payload_envelopes();
        // Seen without a post-state. A pre-gloas `INVALIDATED` payload lands
        // here too: this store never keeps a post-state for one, since
        // `on_block` fails it and invalidates the branch.
        if entry.failed
            || entry.pending
            || (!gloas && entry.payload_status.as_deref() == Some("INVALIDATED"))
        {
            store
                .insert_pending_block(root, block)
                .map_err(|err| format!("storing {}: {err}", entry.block))?;
            continue;
        }
        let validity = match entry.payload_status.as_deref() {
            _ if gloas => PayloadValidity::NotRequired,
            None => PayloadValidity::NotRequired,
            Some("VALID") => PayloadValidity::Validated,
            Some("NOT_VALIDATED") => PayloadValidity::Optimistic,
            Some(other) => return Err(format!("unknown payload_status {other}")),
        };
        fork_choice::on_block(
            &mut store,
            block,
            config,
            &DataAvailability::NotRequired,
            &validity,
            &CommitteeCache::default(),
        )
        .map_err(|err| format!("importing {}: {err:?}", entry.block))?;
        deliver_payload(&mut store, case, entry, config, trusted)?;
        imported.push(root);
        if gloas && let Some(status) = entry.payload_status.as_deref() {
            let status = match status {
                "VALID" => PayloadStatusEnum::Valid,
                "NOT_VALIDATED" => PayloadStatusEnum::Syncing,
                "INVALIDATED" => PayloadStatusEnum::Invalid,
                other => return Err(format!("unknown payload_status {other}")),
            };
            store.insert_beacon_block_payload_status(root, block_slot, status);
        }
    }

    if let Some(finalized) = &meta.finalized_checkpoint {
        let root = match (&finalized.root, &finalized.block) {
            (Some(hex), None) => parse_root(hex),
            (None, Some(name)) => decode_block(case, name)?.message_hash_tree_root(),
            _ => return Err("finalized_checkpoint names exactly one of root and block".into()),
        };
        let checkpoint = Store::beacon_checkpoint_as_stored(Checkpoint {
            epoch: finalized.epoch,
            root,
        });
        let head = store
            .head()
            .map_err(|err| format!("reading the head: {err}"))?;
        // The builder market cases walk the head next, from the justified
        // root, and moving finality prunes `LiveChain` below the finalized
        // block, so a justified checkpoint left behind the override would
        // start that walk from a pruned row. A store's justified checkpoint is
        // never behind its finalized one, so it moves up with the override.
        let justified = (builder_market
            && store.beacon_justified_checkpoint().epoch < finalized.epoch)
            .then_some(checkpoint);
        store
            .update_checkpoints(ForkCheckpoints::new(head, justified, Some(checkpoint)))
            .map_err(|err| format!("overriding the finalized checkpoint: {err}"))?;
        if builder_market {
            // The bid generators activate their builders by finalizing epoch 1
            // in the store *and* in the head's post-state (a replayed chain of
            // empty blocks never finalizes), and say so through this override.
            for block_root in &imported {
                let Some(state) = store
                    .get_state(block_root)
                    .map_err(|err| format!("reading a state: {err}"))?
                else {
                    continue;
                };
                let mut state = (*state).clone();
                *state.finalized_checkpoint_mut() = Checkpoint {
                    epoch: finalized.epoch,
                    root,
                };
                store
                    .insert_state(*block_root, state)
                    .map_err(|err| format!("overriding a state's finalized checkpoint: {err}"))?;
            }
        }
    }

    Ok(store)
}

/// `valid` is Accept, `reject` is Reject, `ignore` is Ignore or Queue (both
/// are IGNORE to gossipsub).
fn check(message: &GossipMessage, outcome: Outcome) -> Result<(), String> {
    let matches = match message.expected.as_str() {
        "valid" => outcome == Outcome::Accept,
        "ignore" => matches!(outcome, Outcome::Ignore(_) | Outcome::Queue(_)),
        "reject" => matches!(outcome, Outcome::Reject(_)),
        other => return Err(format!("unknown expected result {other}")),
    };
    if matches {
        return Ok(());
    }
    Err(format!(
        "{}: expected {} ({}), got {outcome:?}",
        message.message,
        message.expected,
        message.reason.as_deref().unwrap_or("no reason given"),
    ))
}

/// A valid aggregate whose vote block's post-state has left the state cache
/// gets it back from storage: `recheck_with_evicted_state`, which the p2p
/// recheck runs for such an aggregate, finds the state stored, passes its
/// gates for a real aggregator's signatures, keeps the state in the store's
/// read-back slot (never the state cache) and accepts the aggregate from it.
/// One whose aggregator signatures do not verify (`should_load` false) gets
/// nothing read back. The state is restored to the cache afterwards, so the
/// validation that follows sees the store as the vector built it.
///
/// The gates name the aggregator from a state that is still cached. These
/// vectors' stores hold one block, the head and the vote block at once, so
/// evicting its state would leave none; a running node keeps the justified
/// checkpoint's state cached for fork choice, and that is set up here, under
/// its own key, for the length of the check.
fn check_evicted_vote_state_reload(
    store: &Store,
    aggregate: &SignedAggregateAndProof,
    should_load: bool,
) -> Result<(), String> {
    let root = aggregate.data().beacon_block_root;
    let key = CacheKey::BlockState(root);
    let Some(vote_state) = store.cached_state(key) else {
        // Nothing to evict: the vote block's state is not one this node
        // would read back.
        return Ok(());
    };
    if !store.has_state(&root).unwrap_or(false) {
        return Ok(());
    }
    // An earlier message of the case already had it read back, so this one
    // would find it held whatever its signatures.
    if store.gossip_loaded_state(&root).is_some() {
        return Ok(());
    }
    let justified = store.beacon_justified_checkpoint();
    let justified_key = CacheKey::CheckpointState {
        epoch: justified.epoch,
        root: justified.root,
    };
    let added_justified = store.cached_state(justified_key).is_none();
    if added_justified {
        store.cache_state(justified_key, Arc::clone(&vote_state));
    }

    store.uncache_state(key);
    let rechecked =
        rules::aggregate::recheck_with_evicted_state(store, aggregate, Duration::ZERO).is_ok();
    let kept = store.gossip_loaded_state(&root).is_some();
    let cached = store.cached_state(key).is_some();
    if added_justified {
        store.uncache_state(justified_key);
    }
    store.cache_state(key, Arc::clone(&vote_state));
    match (should_load, rechecked, kept, cached) {
        (_, _, _, true) => Err("a read-back vote state was put into the state cache".into()),
        (true, true, true, false) | (false, false, false, false) => Ok(()),
        (true, false, ..) => {
            Err("a valid aggregate failed its recheck on the read-back state".into())
        }
        (true, true, false, _) => Err("the vote state was read back but not kept".into()),
        (false, ..) => Err("an aggregate with a bad aggregator signature read a state back".into()),
    }
}

/// The four operation topics share one verdict-then-record shape.
fn validate_operation(
    seen: &mut SeenOperations,
    store: &Store,
    operation: BeaconOperation,
    now_ms: u64,
) -> Outcome {
    let outcome = rules::operations::validate(seen, store, &operation, now_ms);
    if outcome == Outcome::Accept {
        seen.record(&operation);
    }
    outcome
}

fn run_case(case: &Case) -> Result<(), String> {
    let meta: Meta = case.yaml("meta");
    let state = BeaconState::from_ssz(case.fork, &case.ssz_bytes("state"))
        .map_err(|err| format!("decoding state: {err:?}"))?;
    let config = case_config(case, &state);
    let mut store = build_store(case, &meta, state, &config)?;
    // `on_block` records no head, and the rules that read `get_head(store)`
    // read the recorded one, which the chain actor keeps current. Without
    // this it stays at the anchor, which the
    // `missed_period_boundary_slot` vectors tell apart: their head is a block
    // a sync committee period past the anchor. Only for those topics: a case
    // for another may override finality with a root the store does not hold,
    // which no head walk can start from.
    // PQ's attestation rule reads its committees off the head state too, and
    // with no block after the anchor the head is the anchor already.
    let pq_vote = case.fork == ForkName::Pq && meta.topic == "beacon_attestation";
    if rule_reads_head(&meta.topic) || (pq_vote && meta.blocks.len() > 1) {
        fork_choice::get_head(&mut store, &config)
            .map_err(|err| format!("computing the head: {err:?}"))?;
    }
    let market = BuilderMarket::default();
    let capacity = NonZeroUsize::new(SEEN_CAPACITY).expect("non-zero");
    let mut seen_blocks = SeenBlocks::new(capacity);
    let mut seen_columns = SeenColumns::new(capacity);
    let mut seen_block_columns = SeenBlockColumns::new(capacity);
    let mut seen_aggregates = SeenAggregates::new(capacity, capacity);
    let mut seen_attestations = SeenAttestations::new(capacity);
    let mut seen_envelopes = SeenEnvelopes::new(capacity);
    let mut seen_payload_attestations = SeenPayloadAttestations::new(capacity);
    let mut seen_operations = SeenOperations::default();
    let mut seen_sync_messages = SeenSyncCommitteeMessages::new(capacity);
    let mut seen_sync_contributions = SeenSyncContributions::new(capacity, capacity);

    let store_ms = store
        .time_ms()
        .map_err(|err| format!("reading the store's clock: {err}"))?;
    for (index, message) in meta.messages.iter().enumerate() {
        let now_ms = message.arrival_ms(store_ms);
        let outcome = match meta.topic.as_str() {
            "beacon_block" => {
                let block = decode_block(case, &message.message)?;
                let outcome = rules::block::validate(&seen_blocks, &store, &block, now_ms);
                if outcome == Outcome::Accept {
                    let root = block.message_hash_tree_root();
                    seen_blocks.record(block.slot(), block.proposer_index(), root);
                }
                outcome
            }
            "data_column_sidecar" => {
                let sidecar =
                    DataColumnSidecar::from_ssz(case.fork, &case.ssz_bytes(&message.message))
                        .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                let subnet_id = message
                    .subnet_id
                    .ok_or("a data_column_sidecar message names its subnet")?;
                match sidecar {
                    DataColumnSidecar::Fulu(sidecar) => {
                        let outcome = rules::column::validate(
                            &seen_columns,
                            &store,
                            &sidecar,
                            subnet_id,
                            now_ms,
                        );
                        if outcome == Outcome::Accept {
                            let header = &sidecar.signed_block_header.message;
                            seen_columns.record(header.slot, header.proposer_index, sidecar.index);
                        }
                        outcome
                    }
                    DataColumnSidecar::Gloas(sidecar) => {
                        let outcome = rules::column::validate_gloas(
                            &seen_block_columns,
                            &store,
                            &sidecar,
                            subnet_id,
                            now_ms,
                        );
                        if outcome == Outcome::Accept {
                            seen_block_columns.record(sidecar.beacon_block_root, sidecar.index);
                        }
                        outcome
                    }
                }
            }
            "beacon_aggregate_and_proof" => {
                let aggregate = decode_signed_aggregate(case, &message.message)?;
                let bad_aggregator_signature = matches!(
                    message.reason.as_deref(),
                    Some("invalid selection proof signature" | "invalid aggregator signature")
                );
                if message.expected == "valid" || bad_aggregator_signature {
                    let should_load = !bad_aggregator_signature;
                    check_evicted_vote_state_reload(&store, &aggregate, should_load)?;
                }
                let outcome = match rules::aggregate::validate(
                    &seen_aggregates,
                    &store,
                    &aggregate,
                    now_ms,
                ) {
                    Ok(_) => Outcome::Accept,
                    Err(outcome) => outcome,
                };
                if outcome == Outcome::Accept {
                    seen_aggregates.record(&aggregate);
                }
                outcome
            }
            "beacon_attestation" if case.fork == ForkName::Pq => {
                let attestation =
                    pq::SingleAttestation::from_ssz_bytes(&case.ssz_bytes(&message.message))
                        .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                let subnet_id = message
                    .subnet_id
                    .ok_or("a beacon_attestation message names its subnet")?;
                let outcome = rules::pq_attestation::validate(
                    &seen_attestations,
                    &store,
                    &attestation,
                    subnet_id,
                    now_ms,
                );
                if outcome == Outcome::Accept {
                    seen_attestations
                        .record_vote(attestation.data.target.epoch, attestation.attester_index);
                }
                outcome
            }
            "beacon_attestation" => {
                let attestation =
                    electra::SingleAttestation::from_ssz_bytes(&case.ssz_bytes(&message.message))
                        .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                let subnet_id = message
                    .subnet_id
                    .ok_or("a beacon_attestation message names its subnet")?;
                let outcome = rules::attestation::validate(
                    &seen_attestations,
                    &store,
                    &attestation,
                    subnet_id,
                    now_ms,
                );
                if outcome == Outcome::Accept {
                    seen_attestations.record(&attestation);
                }
                outcome
            }
            "execution_payload" => {
                let envelope = SignedExecutionPayloadEnvelope::from_ssz(
                    case.fork,
                    &case.ssz_bytes(&message.message),
                )
                .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                let outcome = rules::envelope::validate(&seen_envelopes, &store, &envelope);
                if outcome == Outcome::Accept {
                    seen_envelopes.record(envelope.beacon_block_root(), envelope.builder_index());
                }
                outcome
            }
            "payload_attestation_message" => {
                let attestation = PayloadAttestationMessage::from_ssz(
                    case.fork,
                    &case.ssz_bytes(&message.message),
                )
                .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                let outcome = rules::payload_attestation::validate(
                    &seen_payload_attestations,
                    &store,
                    &attestation,
                    now_ms,
                );
                if outcome == Outcome::Accept {
                    seen_payload_attestations
                        .record(attestation.data().slot, attestation.validator_index());
                }
                outcome
            }
            // The bid cases mix three message types under one topic (the
            // preferences and envelope a bid depends on arrive in order, and
            // share the case's seen state), so the message's own name says
            // which rule judges it.
            "execution_payload_bid" | "proposer_preferences" => run_builder_market_message(
                case,
                &store,
                &market,
                &mut seen_envelopes,
                message,
                now_ms,
                &config,
            )?,
            "voluntary_exit" => {
                let bytes = case.ssz_bytes(&message.message);
                let exit = shared::SignedVoluntaryExit::from_ssz_bytes(&bytes)
                    .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                validate_operation(
                    &mut seen_operations,
                    &store,
                    BeaconOperation::VoluntaryExit(exit),
                    now_ms,
                )
            }
            "proposer_slashing" if case.fork == ForkName::Pq => {
                let slashing =
                    pq::ProposerSlashing::from_ssz_bytes(&case.ssz_bytes(&message.message))
                        .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                validate_operation(
                    &mut seen_operations,
                    &store,
                    BeaconOperation::PqProposerSlashing(Box::new(slashing)),
                    now_ms,
                )
            }
            "proposer_slashing" => {
                let bytes = case.ssz_bytes(&message.message);
                let slashing = shared::ProposerSlashing::from_ssz_bytes(&bytes)
                    .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                validate_operation(
                    &mut seen_operations,
                    &store,
                    BeaconOperation::ProposerSlashing(slashing),
                    now_ms,
                )
            }
            "attester_slashing" if case.fork == ForkName::Pq => {
                let slashing =
                    pq::AttesterSlashing::from_ssz_bytes(&case.ssz_bytes(&message.message))
                        .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                validate_operation(
                    &mut seen_operations,
                    &store,
                    BeaconOperation::PqAttesterSlashing(Box::new(slashing)),
                    now_ms,
                )
            }
            "attester_slashing" => {
                let bytes = case.ssz_bytes(&message.message);
                let decoding = |err| format!("decoding {}: {err:?}", message.message);
                // Gloas's container (heze keeps it), carried in electra's
                // shape as gossip hands it over (see `BeaconOperation`).
                let slashing = if case.fork.has_payload_envelopes() {
                    let slashing =
                        gloas::AttesterSlashing::from_ssz_bytes(&bytes).map_err(decoding)?;
                    electra::AttesterSlashing::from(&slashing)
                } else {
                    electra::AttesterSlashing::from_ssz_bytes(&bytes).map_err(decoding)?
                };
                validate_operation(
                    &mut seen_operations,
                    &store,
                    BeaconOperation::AttesterSlashing(slashing),
                    now_ms,
                )
            }
            "bls_to_execution_change" => {
                let bytes = case.ssz_bytes(&message.message);
                let change = capella::SignedBLSToExecutionChange::from_ssz_bytes(&bytes)
                    .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                validate_operation(
                    &mut seen_operations,
                    &store,
                    BeaconOperation::BlsToExecutionChange(change),
                    now_ms,
                )
            }
            "sync_committee" => {
                let sync_message =
                    altair::SyncCommitteeMessage::from_ssz_bytes(&case.ssz_bytes(&message.message))
                        .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                let subnet_id = message
                    .subnet_id
                    .ok_or("a sync_committee message names its subnet")?;
                let outcome = match rules::sync_committee::validate_message(
                    &seen_sync_messages,
                    &store,
                    &sync_message,
                    subnet_id,
                    now_ms,
                ) {
                    Ok(_) => Outcome::Accept,
                    Err(outcome) => outcome,
                };
                if outcome == Outcome::Accept {
                    seen_sync_messages.record(
                        sync_message.slot,
                        sync_message.validator_index,
                        subnet_id,
                    );
                }
                outcome
            }
            "sync_committee_contribution_and_proof" => {
                let signed = altair::SignedContributionAndProof::from_ssz_bytes(
                    &case.ssz_bytes(&message.message),
                )
                .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
                let outcome = rules::sync_committee::validate_contribution(
                    &seen_sync_contributions,
                    &store,
                    &signed,
                    now_ms,
                );
                if outcome == Outcome::Accept {
                    seen_sync_contributions.record(&signed);
                }
                outcome
            }
            other => return Err(format!("topic {other} has no runner")),
        };
        check(message, outcome).map_err(|err| format!("message {index}: {err}"))?;
    }
    Ok(())
}

/// One message of a `execution_payload_bid` or `proposer_preferences` case.
fn run_builder_market_message(
    case: &Case,
    store: &Store,
    market: &BuilderMarket,
    seen_envelopes: &mut SeenEnvelopes,
    message: &GossipMessage,
    now_ms: u64,
    config: &Config,
) -> Result<Outcome, String> {
    let bytes = case.ssz_bytes(&message.message);
    if message.message.starts_with("proposer_preferences_") {
        let preferences = SignedProposerPreferences::from_ssz(case.fork, &bytes)
            .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
        let outcome = rules::proposer_preferences::validate(market, store, &preferences, now_ms);
        if outcome == Outcome::Accept {
            let wall_slot =
                now_ms.saturating_sub(config.genesis_time_ms()) / config.slot_duration_ms;
            market.record_preferences(preferences, wall_slot);
        }
        Ok(outcome)
    } else if message.message.starts_with("execution_payload_envelope_") {
        let envelope = SignedExecutionPayloadEnvelope::from_ssz(case.fork, &bytes)
            .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
        let outcome = rules::envelope::validate(seen_envelopes, store, &envelope);
        if outcome == Outcome::Accept {
            seen_envelopes.record(envelope.beacon_block_root(), envelope.builder_index());
            market.record_signed_envelope(&envelope);
        }
        Ok(outcome)
    } else if message.message.starts_with("execution_payload_bid_") {
        let bid = SignedExecutionPayloadBid::from_ssz(case.fork, &bytes)
            .map_err(|err| format!("decoding {}: {err:?}", message.message))?;
        let outcome = rules::execution_payload_bid::validate(market, store, &bid, now_ms);
        if outcome == Outcome::Accept {
            market.record_bid(bid);
        }
        Ok(outcome)
    } else {
        Err(format!("{} is of no known message type", message.message))
    }
}

pub fn trials() -> Vec<Trial> {
    let mut trials = Vec::new();
    for handler in HANDLERS {
        let cases = collect(preset(), "networking", handler);
        trials.push(super::discovery_trial(
            &format!("gossip/{handler}"),
            cases.len(),
        ));
        for case in cases {
            // A fork the handler's rules do not cover is ignored rather than
            // run; see [`validated_forks`].
            let ignored = !case.in_scope()
                || (case.fork == ForkName::Pq && super::izar_cases_are_stale())
                || !validated_forks(handler).contains(&case.fork)
                || SKIPPED.iter().any(|(name, _)| *name == case.name);
            trials.push(super::case_trial("gossip", case, run_case).with_ignored_flag(ignored));
        }
    }

    // Every other `gossip_*` handler and fork this fixture tree ships: named
    // and ignored rather than left for the loop above to never mention, and
    // `unknown` is what makes a fixture release adding a handler neither run
    // nor listed here fail loudly instead of vanishing. Mirrors
    // `fixture_fork_trials`'s treatment of `UNMODELED_FORKS`.
    let mut unknown: BTreeSet<String> = BTreeSet::new();
    for (handler, case) in collect_all_handlers(preset(), "networking") {
        if !handler.starts_with("gossip_") || HANDLERS.contains(&handler.as_str()) {
            continue;
        }
        if !IGNORED_HANDLERS.contains(&handler.as_str()) {
            unknown.insert(handler);
            continue;
        }
        let name = format!("gossip/{}", case.id());
        trials.push(Trial::test(name, || Ok(())).with_ignored_flag(true));
    }

    trials.push(Trial::test(
        "gossip/every_handler_is_accounted_for",
        move || {
            if unknown.is_empty() {
                return Ok(());
            }
            Err(Failed::from(format!(
                "the fixture release ships gossip_* handlers this runner neither runs nor lists \
                 in IGNORED_HANDLERS, so every case under them is skipped without appearing \
                 anywhere in the output: {}",
                unknown.into_iter().collect::<Vec<_>>().join(", ")
            )))
        },
    ));

    trials
}
