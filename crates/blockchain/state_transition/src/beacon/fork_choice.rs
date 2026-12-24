//! The fork choice store: LMD GHOST, with FFG-derived justification and
//! finalization gating which branches are even eligible to be head.
//!
//! Implements `specs/phase0/fork-choice.md`, which is also every later fork's
//! fork choice through at least altair: none of them change anything here.
//! `Store` therefore accepts a block from any fork this module implements,
//! even though the algorithm applied to it is unconditionally phase0's.
//! `Store` tracks the block tree, attester votes, and the checkpoints fork
//! choice reasons about; the handlers at the bottom of this file
//! ([`on_tick`], [`on_block`], [`on_attestation`], [`on_attester_slashing`],
//! and, from gloas on, [`on_execution_payload_envelope`] and
//! [`on_payload_attestation_message`]) are the ones the specification lists as
//! sole ways to change it, matching its own framing: "Invalid calls to
//! handlers must not modify `store`." Most other functions in this file take
//! `&Store`; the exceptions are [`get_head`] (records the head it just
//! computed; see its own documentation for why that write belongs there
//! rather than in a caller), [`notify_ptc_messages`] (a helper of
//! [`on_block`] that applies payload attestations through
//! [`on_payload_attestation_message`]), and `update_proposer_boost_root`,
//! which writes `store.proposer_boost_root` on [`on_block`]'s behalf:
//! [`on_block`] is its only caller.
//!
//! # Units: one millisecond clock
//!
//! The specification's store keeps `time_ms` and `genesis_time_ms` since
//! consensus-specs #5667/#5668 (v1.7.0-beta.3), and [`on_tick_ms`] and
//! [`on_tick_per_slot_ms`] take Unix milliseconds the way its `on_tick` and
//! `on_tick_per_slot` do. The store underneath keeps that one clock,
//! [`Store::time_ms`](ethlambda_storage::Store::time_ms), and nothing else in
//! this module writes the row: `get_slots_since_genesis` and
//! `get_current_slot` reduce to
//! [`Store::current_slot`](ethlambda_storage::Store::current_slot), and the
//! handlers that place a moment *within* the current slot against the
//! basis-point deadlines (`get_attestation_due_ms` and friends) read
//! [`Store::ms_since_genesis`](ethlambda_storage::Store::ms_since_genesis).
//! [`on_tick`] takes seconds, for the fixture formats, whose `tick` steps the
//! generators still write in seconds.
//!
//! The lean chain shares that row and those derivations, and reads it on a
//! third grid of its own, `Store::intervals_since_genesis`, which nothing here
//! touches.
//!
//! # Why `Store::block_index` never needs to be a `BTreeMap`
//!
//! The places this file iterates every block the store holds are the one-pass
//! parent-to-children map builds over
//! [`Store::block_index`](ethlambda_storage::Store::block_index)
//! (`get_filtered_block_tree`, `walk_head`, `invalidate_subtree`), and
//! [`compute_head`]'s scan of the tree `filter_block_tree` already filtered
//! down. The node filter (`filter_node_tree_with`) visits every child too and
//! returns a set. A child map's `Vec`s hold the children in whatever order the map
//! yielded them, and every reader either visits all of them or reduces them
//! to a single winner via an explicit, fully-ordered sort key
//! (`(weight, root)`, with `root` breaking ties the same way Python compares
//! two `bytes` values, since [`Root`]'s `Ord` compares its bytes in the same
//! order). Two distinct blocks never share a root, so that key never actually
//! ties, and the winner is the same regardless of which order the underlying
//! map happened to yield its entries in. Nothing else in this file examines a
//! map's keys as a whole, so `block_index` never needs an order of its own.
//!
//! # Signed blocks, not the specification's unsigned ones
//!
//! The specification's `store.blocks: Dict[Root, BeaconBlock]` holds the
//! unsigned message.
//! [`Store::insert_signed_block`](ethlambda_storage::Store::insert_signed_block)/
//! [`Store::get_signed_block`](ethlambda_storage::Store::get_signed_block)
//! hold [`SignedBeaconBlock`] instead: it is what every caller already has in
//! hand (a fixture case, a gossiped block, a `BlocksByRoot` response), the
//! extra signature is small next to a full body, and storage keys on the
//! *unsigned* message's root ([`SignedBeaconBlock::message_hash_tree_root`]),
//! so nothing about lookup or ancestry changes. [`get_forkchoice_store`]'s
//! `anchor_block` is signed for the same reason, even though a trusted
//! anchor's own signature is never actually checked.
//!
//! Holding the fork-generic enum here, rather than a concrete per-fork
//! struct, is what lets [`on_block`] accept a block from any fork this module
//! implements: every place in this file that reads a field off a block in hand
//! goes through the enum's shared accessors (`slot()`, `parent_root()`, and
//! so on) rather than a phase0-specific field. A block already *stored* is
//! read through [`Store::block_entry`](ethlambda_storage::Store::block_entry)
//! instead, which answers the only two fields this file ever wants of one
//! without decoding its body at all.
//!
//! # `on_block`'s execution engine
//!
//! [`stf::state_transition`] takes an [`stf::ExecutionEngine`] from bellatrix
//! on, for the one call a real client would route to its execution layer.
//! [`on_block`] derives that engine from the [`PayloadValidity`] its caller
//! hands it: an `INVALIDATED` verdict makes `verify_and_notify_new_payload`
//! answer false and the transition fail from inside
//! `process_execution_payload`, which is where the specification puts that
//! failure; every other verdict answers true.
//!
//! No released `fork_choice` fixture, at any fork or preset, ships an
//! `execution.yaml` or an `on_payload_info` step, so that whole suite passes
//! [`PayloadValidity::NotRequired`] and behaves exactly as it did before the
//! verdict existed. The suite that does exercise a standing registry keyed by
//! execution block hash is `sync/optimistic`, which keeps it on the store
//! rather than in a parameter, because it is updated over the course of a case
//! rather than fixed at construction time.
//!
//! # [`Attestation`] and [`AttesterSlashing`]: a second fork-generic enum
//!
//! [`phase0::Attestation`] and [`phase0::AttesterSlashing`] keep the same
//! shape from phase0 through deneb, so [`on_attestation`] and
//! [`on_attester_slashing`] could stay phase0-typed through every fork this
//! crate implemented before electra. EIP-7549 breaks that: electra widens
//! `aggregation_bits` from one committee's worth to a whole slot's and adds
//! `committee_bits`, so [`electra::Attestation`] (and, following from it,
//! [`electra::IndexedAttestation`] and [`electra::AttesterSlashing`]) is a
//! different concrete type, not just a wider bound on the same one.
//!
//! [`Attestation`] and [`AttesterSlashing`] mirror [`SignedBeaconBlock`]'s own
//! answer to that problem: an enum over the shapes, with one variant per
//! shape rather than one per fork: a fork that leaves a container unchanged
//! reuses the earlier one, as [`SignedBeaconBlock::Fulu`] wraps electra's.
//! But fork choice reads far less out of an attestation than a block:
//! `data.slot`, `data.target`, `data.beacon_block_root`, and the attesting
//! indices, per the module documentation above. `AttestationData`
//! (`crate::beacon::containers::shared`) is already fork-invariant, so every
//! function below except the two enums' own methods reads it directly rather
//! than matching on a fork tag it does not need: [`validate_on_attestation`]
//! and [`update_latest_messages`] take `AttestationData` and a resolved
//! `&[ValidatorIndex]`, not an [`Attestation`]. Gloas gives `data.index` a
//! meaning and orders votes by slot, so those two also take a [`ForkRules`]
//! value, which [`Attestation::rules`] derives from the variant. The one place
//! a fork's own shape otherwise matters is resolving an [`Attestation`] into
//! the attesters it names and checking their aggregate signature, which needs
//! the fork-specific `get_indexed_attestation`/`is_valid_indexed_attestation`
//! pair ([`crate::beacon::helpers::attestation`] for phase0,
//! [`crate::beacon::helpers::electra`] for electra,
//! [`crate::beacon::helpers::gloas`] for gloas);
//! [`Attestation::verified_attesting_indices`] and
//! [`AttesterSlashing::verified_attesting_indices`] are where that dispatch
//! happens, once, so [`on_attestation`] and [`on_attester_slashing`]
//! themselves never match on a fork at all.
//!
//! # Bellatrix's merge check, and data availability from deneb on
//!
//! [`on_block`] gains two more fork-conditional steps beyond `phase0/fork-
//! choice.md`, both because a later fork's own `fork-choice.md` modifies
//! `on_block` directly rather than leaving it to state transition:
//!
//! - Bellatrix requires a transitioning block's parent execution payload to
//!   sit on a valid terminal PoW block ([`validate_merge_block`]), checked
//!   against [`get_pow_block`] rather than a real execution client, the
//!   same way [`stf::ExecutionEngine`] stands in for one elsewhere in this
//!   crate. Capella's own `fork-choice.md` removes this check outright
//!   ("deletion of the verification of merge transition block conditions"),
//!   so it applies to bellatrix alone.
//! - Deneb, electra, and fulu each require `is_data_available` to hold
//!   before a block with blob commitments is even considered
//!   ([`is_data_available_blobs`] for deneb/electra's blob-and-proof shape,
//!   [`is_data_available_columns`] for fulu's column-sidecar shape). Both
//!   read `retrieve_blobs_and_proofs`/`retrieve_column_sidecars`'s answer out
//!   of [`DataAvailability`], a parameter on [`on_block`] rather than a
//!   `Store` field: unlike a PoW block, this evidence is scoped to the one
//!   block being considered right now, not a registry looked up by hash
//!   later. Both helpers are also "implementation and context dependent" in
//!   the specification's own words, exactly the class of thing
//!   [`stf::ExecutionEngine`] already collapses to whatever the fixture
//!   suites supply directly.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ethlambda_storage::beacon_api_index::ExecutionVerdict;
use ethlambda_storage::fork_choice_snapshot::NodeExecutionHashes;
use ethlambda_storage::{
    BeaconAnchor, CacheKey, CheckpointMoves, ForkCheckpoints, ImportedBlock, ProtoArrayError,
    StorageBackend, TargetBalances, WeightRules,
};
use ethlambda_types::ShortRoot;
use tracing::{debug, error, warn};

use crate::beacon::config::Config;
use crate::beacon::constants;
use crate::beacon::containers::shared::Validator;
use crate::beacon::containers::{AttestationData, BeaconState, Checkpoint, SignedBeaconBlock};
use crate::beacon::containers::{bellatrix, deneb, electra, fulu, gloas, phase0};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::fork::ForkName;
use crate::beacon::helpers::accessors::{
    ActiveBalanceCacheExt, CommitteeCache, CommitteeCacheExt, get_active_validator_indices,
    get_block_root, get_current_epoch,
};
use crate::beacon::helpers::attestation as phase0_attestation;
use crate::beacon::helpers::electra as electra_helpers;
use crate::beacon::helpers::gloas as gloas_helpers;
use crate::beacon::helpers::misc::{
    compute_epoch_at_slot, compute_start_slot_at_epoch, is_valid_merkle_branch,
};
use crate::beacon::helpers::predicates::{is_active_validator, is_slashable_attestation_data};
use crate::beacon::helpers::target_balances::{
    TargetBalanceDelta, compute_target_balances, totals_from_parent, tracks_epoch,
};
use crate::beacon::kzg;
use crate::beacon::lean_boundary::{lean_block_unreachable, lean_fork_unreachable};
use crate::beacon::light_client::fork_at_slot;
use crate::beacon::preset;
use crate::beacon::primitives::{
    Epoch, ExecutionBlockHash, Gwei, HashTreeRoot as _, KzgCommitment, KzgProof, Root, Slot,
    ValidatorIndex,
};
use crate::beacon::stf;
use crate::beacon::stf::epoch::justification::JustificationState;
use crate::metrics;

// ---------------------------------------------------------------------------
// LatestMessage, PowBlock, PayloadStatusV1, ForkChoiceNode, PayloadStatus
// ---------------------------------------------------------------------------

// All of these live in `ethlambda-types` rather than here, because
// `ethlambda-storage` persists them and cannot depend on this crate.
// Re-exported at the paths they had when they were defined here, so [`Store`]
// and its callers are unchanged. `ForkChoiceNode` and `PayloadStatus` are new
// with gloas, but join them here for the same reason: `Store::block_index`'s
// sibling accessors, this crate's own way of walking the block tree, are all
// keyed on plain `Root`s, and nothing about either type needs storage of its
// own beyond what `BeaconScratch` already keeps.
pub use ethlambda_types::beacon::fork_choice::{
    BlockPayloadLink, ForkChoiceNode, JustifiedBalances, LatestMessage, PayloadStatus,
    PayloadStatusEnum, PayloadStatusV1, PowBlock,
};

// ---------------------------------------------------------------------------
// Attestation, AttesterSlashing
// ---------------------------------------------------------------------------

/// An attestation, in whichever fork's shape it currently has. See the module
/// documentation for why this exists and what it lets the rest of this file
/// stay generic over.
///
/// Three variants, not one per fork: every fork through deneb shares
/// [`phase0::Attestation`] outright, and fulu shares [`electra::Attestation`]
/// the same way [`SignedBeaconBlock::Fulu`] shares
/// [`electra::SignedBeaconBlock`]. Gloas has its own, since EIP-7688 makes its
/// `aggregation_bits` unbounded, which is a different Rust type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attestation {
    Phase0(phase0::Attestation),
    Electra(electra::Attestation),
    Gloas(gloas::Attestation),
}

/// Which fork's handler rules apply: to an attestation's `data.index` and to
/// the order of an attester's votes, and to a block or anchor's gloas-only
/// state.
///
/// Before gloas, `data.index` is a committee index (zero from electra on) and
/// votes are compared by target epoch. Gloas repurposes `index` as the payload
/// flag (`0` for the empty branch or a same-slot vote, `1` for the full
/// branch), and its `LatestMessage` is compared by slot. For attesters who do
/// not equivocate, the slot order and the epoch order agree.
///
/// Every value comes from an exhaustive match on a fork or a container
/// ([`ForkRules::of`], [`Attestation::rules`]), so a fork added after gloas has
/// to be given its rules there rather than falling into the pre-gloas ones. An
/// attestation's rules follow its own container, not the store's clock: an
/// attestation carried by a gloas block is a [`gloas::Attestation`] even when
/// its slot is in the last pre-gloas epoch. Such a vote has `index == 0`, which
/// both rule sets accept, and is then ordered the way gloas's own
/// `update_latest_messages` orders it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkRules {
    /// Phase0 through fulu.
    PreGloas,
    /// Gloas (EIP-7732).
    Gloas,
}

impl ForkRules {
    /// The rules a value of `fork` (a block, a state, or an anchor) is handled
    /// under. Names every fork, so the next one has to be placed here.
    pub fn of(fork: ForkName) -> Self {
        match fork {
            ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu => ForkRules::PreGloas,
            ForkName::Gloas => ForkRules::Gloas,
            ForkName::Lean => lean_fork_unreachable("ForkRules::of"),
        }
    }

    /// The [`BlockPayloadLink`] of a block handled under these rules, given
    /// the parent payload branch it builds on where the rules record one. The
    /// one place the rules' payload shape is stated: a pre-gloas block is a
    /// single FULL node whose payload ran inside it, so it has no payload
    /// branch of its parent to choose, and `parent_status` is ignored.
    fn payload_link(self, parent_status: Option<PayloadStatus>) -> BlockPayloadLink {
        match self {
            ForkRules::PreGloas => BlockPayloadLink::PreGloas,
            ForkRules::Gloas => BlockPayloadLink::Gloas { parent_status },
        }
    }
}

impl Attestation {
    /// The fork-invariant half of an attestation: everything
    /// [`validate_on_attestation`] and [`update_latest_messages`] need, which
    /// is why neither of them takes an [`Attestation`] at all.
    pub fn data(&self) -> AttestationData {
        match self {
            Attestation::Phase0(attestation) => attestation.data,
            Attestation::Electra(attestation) => attestation.data,
            Attestation::Gloas(attestation) => attestation.data,
        }
    }

    /// The rules [`validate_on_attestation`] and [`update_latest_messages`]
    /// apply to this attestation; see [`ForkRules`].
    pub fn rules(&self) -> ForkRules {
        match self {
            Attestation::Phase0(_) | Attestation::Electra(_) => ForkRules::PreGloas,
            Attestation::Gloas(_) => ForkRules::Gloas,
        }
    }

    /// The attesters this attestation names, once its aggregate signature and
    /// index ordering have both been checked against `state`.
    ///
    /// The one place this enum's shapes actually matter: building the
    /// indexed form and checking it needs the fork-specific
    /// `get_indexed_attestation`/`is_valid_indexed_attestation` pair, so this
    /// dispatches once here rather than leaving that match to every caller.
    pub fn verified_attesting_indices(
        &self,
        state: &BeaconState,
        committees: &CommitteeCache,
    ) -> Result<Vec<ValidatorIndex>> {
        self.indices(state, true, committees)
    }

    /// The attesters this attestation names, taking `state`'s word for the
    /// committees and checking nothing else.
    ///
    /// Only sound for an attestation that has already been through
    /// `process_block`, which is why [`on_block_attestation`] is its only
    /// caller: `process_attestation` runs the same `get_indexed_attestation`
    /// and the same `is_valid_indexed_attestation` the verifying sibling above
    /// does, so for a block's own attestations that verdict is already in hand
    /// and re-reaching it is the expensive part of the import.
    pub fn attesting_indices(
        &self,
        state: &BeaconState,
        committees: &CommitteeCache,
    ) -> Result<Vec<ValidatorIndex>> {
        self.indices(state, false, committees)
    }

    /// The body both accessors above share: the one place this enum's
    /// shapes actually matter, since building the indexed form and checking it
    /// needs the fork-specific
    /// `get_indexed_attestation`/`is_valid_indexed_attestation` pair. Kept as
    /// one dispatch so a new attestation shape cannot be added to the
    /// verifying path and forgotten on the other.
    fn indices(
        &self,
        state: &BeaconState,
        verify_signature: bool,
        committees: &CommitteeCache,
    ) -> Result<Vec<ValidatorIndex>> {
        match self {
            Attestation::Phase0(attestation) => {
                let indexed =
                    phase0_attestation::get_indexed_attestation(state, attestation, committees)?;
                if verify_signature {
                    verify(
                        phase0_attestation::is_valid_indexed_attestation(state, &indexed),
                        "is_valid_indexed_attestation(target_state, indexed_attestation)",
                    )?;
                }
                Ok(indexed.attesting_indices.into_inner())
            }
            Attestation::Electra(attestation) => {
                let indexed =
                    electra_helpers::get_indexed_attestation(state, attestation, committees)?;
                if verify_signature {
                    verify(
                        electra_helpers::is_valid_indexed_attestation(state, &indexed),
                        "is_valid_indexed_attestation(target_state, indexed_attestation)",
                    )?;
                }
                Ok(indexed.attesting_indices.into_inner())
            }
            Attestation::Gloas(attestation) => {
                let indexed =
                    gloas_helpers::get_indexed_attestation(state, attestation, committees)?;
                if verify_signature {
                    verify(
                        gloas_helpers::is_valid_indexed_attestation(state, &indexed),
                        "is_valid_indexed_attestation(target_state, indexed_attestation)",
                    )?;
                }
                Ok(indexed.attesting_indices.iter().copied().collect())
            }
        }
    }
}

/// Evidence that a set of validators made two conflicting attestations, in
/// whichever fork's shape it currently has. See [`Attestation`] for why this
/// has the same variants and no more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttesterSlashing {
    Phase0(phase0::AttesterSlashing),
    Electra(electra::AttesterSlashing),
    Gloas(gloas::AttesterSlashing),
}

impl AttesterSlashing {
    /// The fork-invariant half of both attestations `self` accuses of
    /// equivocating: what [`on_attester_slashing`] needs to check
    /// [`is_slashable_attestation_data`] before it looks at either half's
    /// attesters at all.
    pub fn data(&self) -> (AttestationData, AttestationData) {
        match self {
            AttesterSlashing::Phase0(slashing) => {
                (slashing.attestation_1.data, slashing.attestation_2.data)
            }
            AttesterSlashing::Electra(slashing) => {
                (slashing.attestation_1.data, slashing.attestation_2.data)
            }
            AttesterSlashing::Gloas(slashing) => {
                (slashing.attestation_1.data, slashing.attestation_2.data)
            }
        }
    }

    /// The attesting indices of both halves, once each has been checked as
    /// an individually valid indexed attestation against `state`. See
    /// [`Attestation::verified_attesting_indices`] for why this is where the
    /// fork-specific dispatch happens.
    pub fn verified_attesting_indices(
        &self,
        state: &BeaconState,
    ) -> Result<(Vec<ValidatorIndex>, Vec<ValidatorIndex>)> {
        match self {
            AttesterSlashing::Phase0(slashing) => {
                verify(
                    phase0_attestation::is_valid_indexed_attestation(
                        state,
                        &slashing.attestation_1,
                    ),
                    "is_valid_indexed_attestation(state, attestation_1)",
                )?;
                verify(
                    phase0_attestation::is_valid_indexed_attestation(
                        state,
                        &slashing.attestation_2,
                    ),
                    "is_valid_indexed_attestation(state, attestation_2)",
                )?;
                Ok((
                    slashing
                        .attestation_1
                        .attesting_indices
                        .iter()
                        .copied()
                        .collect(),
                    slashing
                        .attestation_2
                        .attesting_indices
                        .iter()
                        .copied()
                        .collect(),
                ))
            }
            AttesterSlashing::Electra(slashing) => {
                verify(
                    electra_helpers::is_valid_indexed_attestation(state, &slashing.attestation_1),
                    "is_valid_indexed_attestation(state, attestation_1)",
                )?;
                verify(
                    electra_helpers::is_valid_indexed_attestation(state, &slashing.attestation_2),
                    "is_valid_indexed_attestation(state, attestation_2)",
                )?;
                Ok((
                    slashing
                        .attestation_1
                        .attesting_indices
                        .iter()
                        .copied()
                        .collect(),
                    slashing
                        .attestation_2
                        .attesting_indices
                        .iter()
                        .copied()
                        .collect(),
                ))
            }
            AttesterSlashing::Gloas(slashing) => {
                verify(
                    gloas_helpers::is_valid_indexed_attestation(state, &slashing.attestation_1),
                    "is_valid_indexed_attestation(state, attestation_1)",
                )?;
                verify(
                    gloas_helpers::is_valid_indexed_attestation(state, &slashing.attestation_2),
                    "is_valid_indexed_attestation(state, attestation_2)",
                )?;
                Ok((
                    slashing
                        .attestation_1
                        .attesting_indices
                        .iter()
                        .copied()
                        .collect(),
                    slashing
                        .attestation_2
                        .attesting_indices
                        .iter()
                        .copied()
                        .collect(),
                ))
            }
        }
    }
}

/// The attestations and attester slashings carried in `block`'s body, each
/// wrapped in the fork-generic shape [`on_block_attestation`] and
/// [`on_attester_slashing`] take.
///
/// Lives here, beside the two enums it builds, because the fork-to-shape
/// mapping is theirs: phase0 through deneb share
/// [`phase0::Attestation`]/[`phase0::AttesterSlashing`], electra and fulu the
/// `electra` pair, and gloas its own. Both consumers of a block's own
/// operations, the chain actor and the `fork_choice` fixture runner, read it
/// from here, so a new fork reshaping `body.attestations` cannot be handled in
/// one and forgotten in the other.
pub fn block_operations(block: &SignedBeaconBlock) -> (Vec<Attestation>, Vec<AttesterSlashing>) {
    match block {
        SignedBeaconBlock::Phase0(block) => wrap_operations(
            block.message.body.attestations.iter(),
            block.message.body.attester_slashings.iter(),
            Attestation::Phase0,
            AttesterSlashing::Phase0,
        ),
        SignedBeaconBlock::Altair(block) => wrap_operations(
            block.message.body.attestations.iter(),
            block.message.body.attester_slashings.iter(),
            Attestation::Phase0,
            AttesterSlashing::Phase0,
        ),
        SignedBeaconBlock::Bellatrix(block) => wrap_operations(
            block.message.body.attestations.iter(),
            block.message.body.attester_slashings.iter(),
            Attestation::Phase0,
            AttesterSlashing::Phase0,
        ),
        SignedBeaconBlock::Capella(block) => wrap_operations(
            block.message.body.attestations.iter(),
            block.message.body.attester_slashings.iter(),
            Attestation::Phase0,
            AttesterSlashing::Phase0,
        ),
        SignedBeaconBlock::Deneb(block) => wrap_operations(
            block.message.body.attestations.iter(),
            block.message.body.attester_slashings.iter(),
            Attestation::Phase0,
            AttesterSlashing::Phase0,
        ),
        SignedBeaconBlock::Electra(block) => wrap_operations(
            block.message.body.attestations.iter(),
            block.message.body.attester_slashings.iter(),
            Attestation::Electra,
            AttesterSlashing::Electra,
        ),
        SignedBeaconBlock::Fulu(block) => wrap_operations(
            block.message.body.attestations.iter(),
            block.message.body.attester_slashings.iter(),
            Attestation::Electra,
            AttesterSlashing::Electra,
        ),
        SignedBeaconBlock::Gloas(block) => wrap_operations(
            block.message.body.attestations.iter(),
            block.message.body.attester_slashings.iter(),
            Attestation::Gloas,
            AttesterSlashing::Gloas,
        ),
        SignedBeaconBlock::Lean(_) => lean_block_unreachable("fork_choice::block_operations"),
    }
}

/// Wraps one fork's attestations and slashings in the fork-generic enums, given
/// the two variant constructors for that fork's shape.
///
/// Takes iterators rather than the lists themselves: each fork's body names
/// its own list type and bound, so a parameter typed on the list would need one
/// generic per bound, and `.iter()` erases exactly that difference.
fn wrap_operations<'a, A: Clone + 'a, S: Clone + 'a>(
    attestations: impl Iterator<Item = &'a A>,
    slashings: impl Iterator<Item = &'a S>,
    wrap_attestation: fn(A) -> Attestation,
    wrap_slashing: fn(S) -> AttesterSlashing,
) -> (Vec<Attestation>, Vec<AttesterSlashing>) {
    (
        attestations.cloned().map(wrap_attestation).collect(),
        slashings.cloned().map(wrap_slashing).collect(),
    )
}

// ---------------------------------------------------------------------------
// DataAvailability
// ---------------------------------------------------------------------------

/// What [`on_block`] needs from `retrieve_blobs_and_proofs` (deneb, electra)
/// or `retrieve_column_sidecars` (fulu) to decide `is_data_available`.
///
/// Both are "implementation and context dependent" in the specification's
/// own words, exactly like [`stf::ExecutionEngine`]'s execution-payload
/// validity call; this collapses the same way, to whatever the fixture
/// suites supply directly for the one block being considered right now. A
/// `Store` field would be the wrong shape for that: unlike [`PowBlock`],
/// this evidence is never looked up again by some other hash later, so
/// [`on_block`] takes it as a parameter instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataAvailability {
    /// The block carries no blob commitments, or predates deneb: nothing for
    /// [`on_block`]'s data-availability check to do.
    NotRequired,
    /// Deneb and electra's shape: every blob and its proof, in
    /// `block.body.blob_kzg_commitments`'s own order. A length mismatch
    /// against the block's own commitments is not checked here; it is
    /// exactly what [`is_data_available_blobs`] rejects.
    Blobs {
        blobs: Vec<deneb::Blob>,
        proofs: Vec<KzgProof>,
    },
    /// Fulu's shape: the column sidecars sampled for this block.
    ///
    /// [`is_data_available_columns`] runs the specification's full check on
    /// every one of them, KZG batch included. This is what the fixture suites
    /// supply, so they keep exercising the real check.
    Columns(Vec<fulu::DataColumnSidecar>),
    /// Fulu's shape, when the caller has already verified every sampled column
    /// for this block and holds no sidecars to show for it.
    ///
    /// Constructing this is a promise: each sidecar this node samples for the
    /// block passed [`verify_data_column_sidecar`], the inclusion proof and
    /// [`verify_data_column_sidecar_kzg_proofs`], and was stored under the
    /// block's own root. Only a caller that gates every write of those
    /// sidecars on those checks may make it (the chain actor does, by storing
    /// only what the p2p layer's column checks accepted and its own proposal's
    /// columns, which [`crate::beacon::data_columns::verified_sidecars`]
    /// checked before they were published), since
    /// [`is_data_available_columns`] takes it on trust and runs nothing. It
    /// exists so import does not decode every stored sidecar and repeat the
    /// KZG batch the sidecar already paid for on arrival; a caller with
    /// unchecked sidecars must pass [`Self::Columns`] instead.
    ColumnsVerified,
}

/// What an execution client said about the payload of the block being imported
/// right now.
///
/// A parameter on [`on_block`] rather than a `Store` field, for the same reason
/// [`DataAvailability`] is one: it is evidence about this one block, not a
/// registry looked up by some other hash later. The fixture-seeded registry
/// keyed by execution block hash is the other half of that split and does live
/// on the store, next to [`PowBlock`].
///
/// [`Validated`](Self::Validated) and [`NotRequired`](Self::NotRequired) both
/// let a block in, and the difference is what gets recorded, not whether the
/// import succeeds: a `NotRequired` block was never the subject of a question,
/// so answering it "valid" would be a claim nobody made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadValidity {
    /// Nothing to ask: the block predates bellatrix and carries no payload, or
    /// no execution client is configured. Today's behaviour before any engine
    /// existed, and what every `fork_choice` fixture case still gets.
    NotRequired,
    /// `VALID`. The block and every ancestor leave `optimistic_roots`.
    Validated,
    /// `SYNCING` or `ACCEPTED`, `optimistic-sync.md`'s `NOT_VALIDATED` alias.
    /// The block is imported and joins `optimistic_roots`.
    Optimistic,
    /// `INVALID` or `INVALID_BLOCK_HASH`, its `INVALIDATED` alias. The import
    /// fails, and `latest_valid_hash` decides how much of the branch dies with
    /// it. `None` is the specification's `null`.
    Invalidated {
        latest_valid_hash: Option<ExecutionBlockHash>,
    },
}

impl PayloadValidity {
    /// The execution engine [`on_block`]'s state transition consults for a
    /// block with this verdict, the one place the verdict reaches the
    /// transition.
    ///
    /// The engine's answer is read the way the specification reads it: an
    /// `INVALIDATED` verdict makes `verify_and_notify_new_payload` return false,
    /// and everything else makes it return true. It is also what decides
    /// whether a [`SpeculativeTransition`], computed with `valid()`, may stand
    /// in for that transition, so the two cannot disagree.
    pub fn execution_engine(&self) -> stf::ExecutionEngine {
        match self {
            Self::Invalidated { .. } => stf::ExecutionEngine::invalid(),
            Self::NotRequired | Self::Validated | Self::Optimistic => stf::ExecutionEngine::valid(),
        }
    }
}

/// Reads an execution client's status as the verdict [`on_block`] takes.
///
/// One function for both sources of a status: the real client's JSON-RPC answer
/// and the fixture runner's seeded registry. Keeping the mapping here rather
/// than at each call site is what lets the `sync/optimistic` suite prove the
/// production reading of `optimistic-sync.md`'s two aliases rather than a
/// test's own copy of it.
pub fn payload_validity(status: &PayloadStatusV1) -> PayloadValidity {
    if status.status.is_invalidated() {
        return PayloadValidity::Invalidated {
            latest_valid_hash: status.latest_valid_hash,
        };
    }
    if status.status.is_not_validated() {
        return PayloadValidity::Optimistic;
    }
    PayloadValidity::Validated
}

/// The block an `INVALID` verdict actually condemns, per `optimistic-sync.md`'s
/// `latestValidHash` table.
///
/// | `latest_valid_hash` | result |
/// |---|---|
/// | an execution hash found on this chain | the child of the block carrying it |
/// | all zeroes | the deepest indexed ancestor carrying a payload |
/// | `None`, or a hash not on this chain | `block_root` itself |
///
/// Walked up the rejected block's own ancestry rather than looked up in an index
/// over every block, because the specification scopes it that way: "the *child*
/// of a block with `body.execution_payload.block_hash == latestValidHash` **in
/// the chain containing the block with payload in question**". Two branches can
/// share a parent whose payload is the last valid one, and only the branch that
/// was rejected may die.
///
/// `parent_root` is a parameter rather than read out of `index`, because
/// `block_root` is not in `index`: an `INVALID` verdict arrives before the block
/// is imported, so the store has no row for it. That also makes the `None` and
/// unfindable cases self-enforcing: they answer `block_root`, and
/// [`invalidate_subtree`] on an unindexed root removes nothing, which is exactly
/// "only the block in question dies" for a block that never joined the tree.
///
/// The unfindable case is the specification's own instruction, not a
/// convenience: "When `latestValidHash` is a meaningful execution block hash but
/// consensus engine cannot find a block satisfying
/// `body.execution_payload.block_hash == latestValidHash`, consensus engine
/// SHOULD behave the same as if `latestValidHash` was `null`." A
/// checkpoint-synced follower meets this whenever the named block is below its
/// anchor.
pub fn resolve_invalid_block(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    block_root: Root,
    parent_root: Root,
    latest_valid_hash: Option<ExecutionBlockHash>,
) -> Root {
    let Some(latest_valid_hash) = latest_valid_hash else {
        return block_root;
    };

    // All zeroes: every payload-carrying block on this chain is condemned, so
    // the answer is the earliest ancestor this store still indexes that carries
    // one. The walk moves toward genesis, so each step reaches a *shallower*
    // block, and the last one it can reach is the whole branch's root.
    if latest_valid_hash.is_zero() {
        let mut earliest_execution_block = block_root;
        let mut cursor = parent_root;
        while store.beacon_el_block_hash(cursor).is_some() {
            earliest_execution_block = cursor;
            let Some((_slot, parent)) = index.get(&cursor).copied() else {
                break;
            };
            cursor = parent;
        }
        return earliest_execution_block;
    }

    // Walk up from the parent, carrying the block we came from. The first
    // ancestor whose own payload hash matches is the last valid block, so the
    // child we arrived from is the first invalid one.
    let mut child = block_root;
    let mut cursor = parent_root;
    loop {
        if store.beacon_el_block_hash(cursor) == Some(latest_valid_hash) {
            return child;
        }
        let Some((_slot, parent)) = index.get(&cursor).copied() else {
            // Ran off the top of what this store indexes without finding it.
            return block_root;
        };
        child = cursor;
        cursor = parent;
    }
}

/// Removes `invalid_root` and every descendant from fork choice, returning how
/// many blocks were removed.
///
/// Removes nothing, and returns `0`, for a root at or below finality: see the
/// finality floor in the body for why that verdict is refused rather than
/// obeyed.
///
/// `optimistic-sync.md`: "a block deemed `INVALIDATED` at any point MUST NOT be
/// included in the canonical chain and the weights from those `INVALIDATED`
/// blocks MUST NOT be applied to any `VALID` or `NOT_VALIDATED` ancestors."
/// Deleting the `LiveChain` rows satisfies both halves at once, because
/// `Store::block_index` is the only source fork choice reads:
/// [`compute_node_weights`] folds a subtree total only into parents it finds in
/// that index and gates the proposer-boost walk on the same membership, so a
/// vote naming a removed root seeds an entry that is never folded anywhere;
/// [`filter_block_tree`] and [`walk_head`] are index-derived too.
///
/// One index scan builds the whole child map rather than rescanning per level:
/// the descendants of one root are a tiny fraction of the tree, but finding
/// them at all means knowing every block's parent.
///
/// # A dangling vote this can create
///
/// Unlike the beacon arm of
/// [`Store::update_checkpoints`](ethlambda_storage::Store::update_checkpoints),
/// which only ever prunes below the finalized block's own slot, this removes
/// rows from the *live* window, so a validator whose freshest vote named a
/// branch the execution layer has since rejected keeps pointing at a root no
/// longer in the index, until it attests again.
///
/// [`compute_node_weights`] already drops such a vote rather than raising, and
/// so do the cached weights [`get_head`] reads (the removal makes the store
/// rebuild them), so [`get_head`] is unaffected. [`get_weight`] deliberately
/// does not: it is the
/// specification's own version, and
/// `tests::a_vote_for_a_pruned_block_weighs_nothing_instead_of_failing` pins
/// that divergence on purpose. Nothing on this node's paths calls it today
/// ([`get_proposer_head`] has no callers outside this file), but wiring up a
/// beacon proposer duty would make it reachable, and it should get
/// `compute_node_weights`' treatment first.
///
/// Panics on a block index or a finalized checkpoint that does not read back;
/// [`on_block`], which can report one, reads both itself.
pub fn invalidate_subtree(store: &mut Store, invalid_root: Root) -> usize {
    let index = store.block_index();
    let finalized = store.beacon_finalized_checkpoint();
    invalidate_indexed_subtree(store, &index, finalized, invalid_root)
}

/// [`invalidate_subtree`] on the block `index` and `finalized` checkpoint the
/// caller read.
fn invalidate_indexed_subtree(
    store: &mut Store,
    index: &HashMap<Root, (Slot, Root)>,
    finalized: Checkpoint,
    invalid_root: Root,
) -> usize {
    // A condemned root at or below finality means the execution client and this
    // node disagree about finalized history, which is an operator emergency, not
    // something to resolve by emptying fork choice. Obeying it would delete every
    // `LiveChain` row from the finalized block upward, after which [`get_head`]
    // fails its "block_root in store.blocks" check on every call and the node
    // only logs that it cannot compute a head until its database is rebuilt.
    //
    // Reachable without any disagreement about a *specific* block: EIP-3675 lets
    // an execution client answer `INVALID` with `latestValidHash = 0x00..0`,
    // meaning every payload on this chain is invalid, and
    // [`resolve_invalid_block`]'s zero branch then walks to the earliest ancestor
    // whose hash this store still caches, which the cache's own finality bound
    // keeps down to the finalized block.
    let finalized_slot = compute_start_slot_at_epoch(finalized.epoch);
    let at_or_below_finality = index
        .get(&invalid_root)
        .is_some_and(|(slot, _parent)| *slot <= finalized_slot);
    if invalid_root == finalized.root || at_or_below_finality {
        error!(
            condemned = %ShortRoot(&invalid_root.0),
            finalized_slot,
            finalized_root = %ShortRoot(&finalized.root.0),
            "The execution client condemned a finalized block; refusing to invalidate. \
             The execution and consensus layers disagree about finalized history and \
             this node needs operator attention"
        );
        return 0;
    }

    let mut children: HashMap<Root, Vec<Root>> = HashMap::new();
    for (&root, &(_slot, parent_root)) in index {
        children.entry(parent_root).or_default().push(root);
    }

    let mut doomed: Vec<(Slot, Root)> = Vec::new();
    let mut stack = vec![invalid_root];
    while let Some(root) = stack.pop() {
        let Some(&(slot, _parent_root)) = index.get(&root) else {
            continue;
        };
        doomed.push((slot, root));
        if let Some(kids) = children.get(&root) {
            stack.extend(kids.iter().copied());
        }
    }

    if doomed.is_empty() {
        return 0;
    }

    for (_slot, root) in &doomed {
        // No longer merely unvalidated: it is refused. `optimistic_roots` holds
        // only blocks still awaiting an answer.
        store.remove_beacon_optimistic_root(*root);
        store.record_execution_verdict(*root, ExecutionVerdict::Invalid);
    }
    store.delete_live_chain_entries(&doomed);
    doomed.len()
}

/// Clears `root` and every optimistic ancestor from `optimistic_roots`.
///
/// `optimistic-sync.md`: "when a block transitions from `NOT_VALIDATED` to
/// `VALID`, all *ancestors* of the block MUST also transition". One walk up the
/// index clears the whole prefix, stopping at the first ancestor that is not
/// optimistic, because everything above it was already cleared when that one
/// was.
///
/// Reached from two places, which is why it is a function rather than an inline
/// walk: [`on_block`], when `engine_newPayloadV4` answers `VALID`, and the
/// actor's `forkchoiceUpdated` handler, which is how a block imported on
/// `SYNCING` eventually becomes validated.
///
/// Panics on a block index that does not read back.
pub fn mark_validated(store: &mut Store, root: Root) {
    mark_validated_with(store, root, |store| Cow::Owned(store.block_index()));
}

/// [`mark_validated`] with the block index supplied by the caller, asked for
/// only when the walk needs it: [`on_block`] already holds one.
fn mark_validated_with<'a>(
    store: &mut Store,
    root: Root,
    block_index: impl FnOnce(&Store) -> Cow<'a, HashMap<Root, (Slot, Root)>>,
) {
    store.remove_beacon_optimistic_root(root);
    // The Beacon API's durable record of the verdict, which outlives the
    // optimistic set's finality prune; consensus never reads it.
    store.record_execution_verdict(root, ExecutionVerdict::Valid);

    // With a healthy execution client nothing is optimistic, and the walk below
    // would exit on its own first iteration. Ask that before paying for
    // `block_index`, which is an uncached prefix scan of the whole `LiveChain`
    // table plus a map build, on a path that runs once per imported block and
    // once per `forkchoiceUpdated`. The table holds the unfinalized window
    // (each finalization advance prunes it below the finalized block's own
    // slot), which still grows with every block for as long as finality
    // stalls.
    let mut cursor = root;
    if store.has_beacon_optimistic_roots() {
        let index = block_index(store);
        while let Some((_slot, parent)) = index.get(&cursor).copied() {
            if !store.is_beacon_optimistic(parent) {
                break;
            }
            store.remove_beacon_optimistic_root(parent);
            store.record_execution_verdict(parent, ExecutionVerdict::Valid);
            cursor = parent;
        }
    }
    // The walk above ends where the optimistic set and the index do, at the
    // finalized window. An ancestor imported optimistically and pruned below
    // it keeps only the Beacon API's record, which is carried on from here
    // (two point reads when the next ancestor is already `Valid`).
    store.promote_durable_ancestors(cursor);
}

/// Whether a block may be imported before its payload has been validated.
///
/// `optimistic-sync.md`'s function of the same name. Two ways to qualify:
///
/// 1. The parent already has execution enabled. Any descendant of a merge block
///    is fair game, since the poisoning attack the horizon guards against needs
///    a *transition* block with a junk parent hash.
/// 2. The block is at least `safe_slots` behind the wall clock, so an honest
///    chain has had time to justify around any poison.
///
/// Reads `is_execution_block(parent)` off the cached execution hash rather than
/// decoding the parent block: the cache is populated for exactly the blocks
/// that have one (at import, for the checkpoint anchor in
/// [`get_forkchoice_store`], and on resume for the stored unfinalized window),
/// so its absence is the answer.
///
/// `safe_slots` is a parameter rather than the constant read directly, because
/// the specification requires the value to be operator-configurable.
pub fn is_optimistic_candidate_block(
    store: &Store,
    current_slot: Slot,
    block_slot: Slot,
    parent_root: Root,
    safe_slots: u64,
) -> bool {
    if store.beacon_el_block_hash(parent_root).is_some() {
        return true;
    }
    block_slot.saturating_add(safe_slots) <= current_slot
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// The fork choice store: the DB-backed store the lean chain already runs on,
/// rather than a struct defined in this file.
///
/// Every field the specification's own `Store` names has a home here:
/// checkpoints and the clock live in `Metadata`, blocks in the block tables,
/// unrealized justifications in their own table, and the per-slot/per-epoch
/// scratch (`proposer_boost_root`, `block_timeliness`, `equivocating_indices`,
/// `latest_messages`, `pow_blocks`) in an in-memory struct cheap enough to
/// rebuild after a restart rather than worth persisting; the exceptions are
/// a gloas block's timeliness and verified payload, which are also stored
/// and reloaded on resume. See
/// [`ethlambda_storage::Store`]'s own documentation for the full
/// field-by-field accounting; this module reads and writes it exclusively
/// through its public accessors.
///
/// The specification's `checkpoint_states` cache lives in
/// [`ethlambda_storage::Store::state_cache`], the same bounded LRU that
/// memoizes plain block states: [`checkpoint_state`] is what keys it by
/// [`CacheKey::CheckpointState`] and fills it on a miss; see its own
/// documentation.
pub use ethlambda_storage::Store;

/// The state advanced to the first slot of `checkpoint`'s epoch.
///
/// Checks the store's bounded state cache first, keyed by
/// [`CacheKey::CheckpointState`] (epoch and root both, since a checkpoint's
/// root is the last block at or before its boundary slot and so can serve
/// more than one epoch). A hit returns the same `Arc` with no reconstruction
/// and no `stf::process_slots` replay. A miss derives the value and records
/// it before returning; a miss is never an error, which is what makes the
/// cache a pure speed trade with no correctness stake. Nothing here may
/// become a consensus input: a decision that changed with cache residency
/// would be a bug, not a tuning choice.
///
/// Takes `&Store`, not `&mut Store`: it reads the checkpoint's state via
/// [`Store::get_state`](ethlambda_storage::Store::get_state), which is itself
/// `&self`, and advances only a local `BeaconState` clone through
/// `stf::process_slots` on a miss. Storage's state-cache accessors are
/// `&self` by design, using interior mutability, which is what lets this
/// read-only helper record a derived value on a miss without widening to
/// `&mut Store`.
///
/// Public so the Beacon API can take attestation data's source checkpoint
/// from the same cached, advanced state fork choice uses.
pub fn checkpoint_state(
    store: &Store,
    checkpoint: &Checkpoint,
    config: &Config,
) -> Result<Arc<BeaconState>> {
    let key = CacheKey::CheckpointState {
        epoch: checkpoint.epoch,
        root: checkpoint.root,
    };
    if let Some(state) = store.cached_state(key) {
        return Ok(state);
    }

    let state = read_state(store, checkpoint.root)?
        .ok_or(Error::SpecAssert("checkpoint.root in store.block_states"))?;

    let target_slot = compute_start_slot_at_epoch(checkpoint.epoch);
    let state = if state.slot() < target_slot {
        let mut advanced = (*state).clone();
        stf::process_slots(&mut advanced, target_slot, config)?;
        Arc::new(advanced)
    } else {
        state
    };

    store.cache_state(key, state.clone());
    Ok(state)
}

/// The error for a state of `root` the store holds but cannot read back, such
/// as a diff row cut short at rest, so a damaged directory fails the head (or
/// a resume) rather than panicking the node. The error is the assertion that
/// did not hold; the storage error behind it is logged here, naming the state.
fn unreadable_state(root: Root, err: ethlambda_storage::Error) -> Error {
    error!(%err, root = %ShortRoot(&root.0), "A block's post-state does not read back");
    Error::SpecAssert("store.block_states[root] reads back")
}

/// [`unreadable_state`] for the block stored under `root`: a row that does
/// not decode or a read that fails, read cold by the head computation (a
/// payload link a restart lost, the boost gate's blocks).
fn unreadable_block(root: Root, err: ethlambda_storage::Error) -> Error {
    error!(%err, root = %ShortRoot(&root.0), "A stored block does not read back");
    Error::SpecAssert("store.blocks[root] reads back")
}

/// [`unreadable_state`] for `root`'s unrealized justification, which the
/// voting source of a leaf from an earlier epoch reads cold after a restart.
fn unreadable_unrealized_justification(root: Root, err: ethlambda_storage::Error) -> Error {
    error!(%err, root = %ShortRoot(&root.0), "A block's unrealized justification does not read back");
    Error::SpecAssert("store.unrealized_justifications[root] reads back")
}

/// [`unreadable_state`] for the store's clock, its head and its checkpoints,
/// each a metadata row of its own.
fn unreadable_metadata(err: ethlambda_storage::Error) -> Error {
    error!(%err, "The store's clock, its head or a checkpoint does not read back");
    Error::SpecAssert("store.time and store's checkpoints read back")
}

/// [`unreadable_state`] for the block index, the `LiveChain` table.
fn unreadable_index(err: ethlambda_storage::Error) -> Error {
    error!(%err, "The block index does not read back");
    Error::SpecAssert("store.blocks reads back")
}

// The store reads of this module that a damaged row, or a backend that fails
// a read, can fail. Every function here that returns a `Result` reads through
// them, never through the store's panicking accessors, so such a row fails the
// one call: a resume (`main`) is refused, a head computation leaves the head
// where it is and a block is not imported.

/// The post-state of the block `root`, `store.block_states.get(root)`.
fn read_state(store: &Store, root: Root) -> Result<Option<Arc<BeaconState>>> {
    store
        .get_state(&root)
        .map_err(|err| unreadable_state(root, err))
}

/// The block `root`, `store.blocks.get(root)`.
fn read_block(store: &Store, root: Root) -> Result<Option<SignedBeaconBlock>> {
    store
        .get_signed_block(&root)
        .map_err(|err| unreadable_block(root, err))
}

/// The slot and parent root of the block `root`
/// ([`Store::try_block_entry`](ethlambda_storage::Store::try_block_entry)).
fn read_block_entry(store: &Store, root: Root) -> Result<Option<(Slot, Root)>> {
    store
        .try_block_entry(&root)
        .map_err(|err| unreadable_block(root, err))
}

/// Whether the store holds the block `root`, `root in store.blocks`.
fn holds_block(store: &Store, root: Root) -> Result<bool> {
    store
        .try_has_block(&root)
        .map_err(|err| unreadable_block(root, err))
}

/// [`Store::block_index`], for a caller that can report a failed scan.
fn read_block_index(store: &Store) -> Result<HashMap<Root, (Slot, Root)>> {
    store.try_block_index().map_err(unreadable_index)
}

/// `store.justified_checkpoint`.
fn read_justified_checkpoint(store: &Store) -> Result<Checkpoint> {
    store
        .try_beacon_justified_checkpoint()
        .map_err(unreadable_metadata)
}

/// `store.finalized_checkpoint`.
fn read_finalized_checkpoint(store: &Store) -> Result<Checkpoint> {
    store
        .try_beacon_finalized_checkpoint()
        .map_err(unreadable_metadata)
}

/// [`get_current_slot`], for a caller that can report a clock that does not
/// read.
fn read_current_slot(store: &Store, _config: &Config) -> Result<Slot> {
    let slots_since_genesis = store.try_current_slot().map_err(unreadable_metadata)?;
    Ok(constants::GENESIS_SLOT + slots_since_genesis)
}

/// [`get_current_store_epoch`], as [`read_current_slot`] is of
/// [`get_current_slot`].
fn read_current_epoch(store: &Store, config: &Config) -> Result<Epoch> {
    read_current_slot(store, config).map(compute_epoch_at_slot)
}

/// How far into its slot the store's clock reads, in milliseconds.
fn read_time_into_slot_ms(store: &Store, config: &Config) -> Result<u64> {
    let since_genesis = store.try_ms_since_genesis().map_err(unreadable_metadata)?;
    Ok(since_genesis % config.slot_duration_ms)
}

/// The state of `parent_root` advanced to the first slot of `epoch`, computed
/// without the store.
///
/// What [`checkpoint_state`] derives on a miss, taking the checkpoint block's
/// post-state as an argument so a worker thread can run it off the actor.
/// Hashes the result after flushing buffered writes, so the import that later
/// resumes from a clone of it finds the tree nodes' hashes already memoized
/// and pays only for the flat fields. A state already at or past the epoch's
/// first slot comes back unchanged, as `checkpoint_state` returns it.
pub fn advance_to_epoch_start(
    parent_state: &BeaconState,
    epoch: Epoch,
    config: &Config,
) -> Result<BeaconState> {
    let target_slot = compute_start_slot_at_epoch(epoch);
    let mut state = parent_state.clone();
    if state.slot() < target_slot {
        stf::process_slots(&mut state, target_slot, config)?;
    }
    state.apply_pending_mutations();
    let _ = state.hash_tree_root();
    Ok(state)
}
/// Applies `signed_block` to a copy of its parent's post-state, resuming from
/// the precomputed epoch-boundary state when the block crosses into an epoch
/// and one is cached.
///
/// Returns the post-state, or the error and no state: a failed transition
/// leaves its copy partly applied (the operations before the failing check,
/// and the attestations and sync aggregate whose signatures were deferred to
/// the end of the block; see `stf::signatures`), and dropping it here is what
/// keeps any caller from reading one. Both starting points reach the same
/// post-state: the precomputed one is what `process_slots` would produce from
/// the parent. Either way the copy is independent, so a failing block cannot
/// corrupt a cached entry.
///
/// This is also where the epoch-boundary balances of a crossing block are
/// built (see [`cache_boundary_balances`]): a block with empty slots between
/// its parent and its epoch's first slot makes `(epoch, parent_root)` an
/// epoch-boundary checkpoint, and the boundary state is right here. A
/// precompute hit builds from the precomputed state; a miss advances the
/// parent's copy to the epoch start once, builds from that, and carries on
/// from there to the block's slot, so `process_slots` still runs each slot
/// once. The balances come before the block is validated, which is harmless:
/// the boundary state is a function of the parent alone, so an invalid block
/// cannot make the entry wrong, and the key names a real parent either way.
#[allow(clippy::too_many_arguments)]
fn transition_block(
    store: &Store,
    parent_state: &BeaconState,
    parent_root: Root,
    signed_block: &SignedBeaconBlock,
    validate_result: bool,
    config: &Config,
    engine: &stf::ExecutionEngine,
    caches: stf::BlockCaches<'_>,
    options: stf::block::BlockProcessingOptions,
) -> Result<BeaconState> {
    // Every STF phase observed below is the import's, and none of it belongs
    // to the epoch precompute worker, which runs `process_epoch` on its own
    // thread at the same time and so never sees this guard. See
    // `metrics::StfContext` for why the series is split by caller.
    let _import_context = metrics::import_context();

    let block_slot = signed_block.slot();
    let epoch = compute_epoch_at_slot(block_slot);
    let epoch_start = compute_start_slot_at_epoch(epoch);
    // The epoch's first slot (or more) was empty: the parent is the epoch's
    // checkpoint block. A block *at* the first slot is its own, cached from
    // its post-state by the caller.
    let crosses_with_empty_slots = parent_state.slot() < epoch_start && epoch_start < block_slot;
    let boundary = Checkpoint {
        epoch,
        root: parent_root,
    };

    let Some(precomputed) =
        precomputed_epoch_state(store, parent_state.slot(), parent_root, block_slot)
    else {
        let mut state = parent_state.clone();
        if !crosses_with_empty_slots {
            stf::state_transition_with_options(
                &mut state,
                signed_block,
                validate_result,
                config,
                engine,
                caches,
                options,
            )?;
            return Ok(state);
        }
        // The same `process_slots` steps `state_transition` would run, split
        // at the epoch start so the boundary state can be read in between.
        stf::process_slots(&mut state, epoch_start, config)?;
        cache_boundary_balances(store, boundary, &state);
        stf::process_slots(&mut state, block_slot, config)?;
        stf::apply_block_with_options(
            &mut state,
            signed_block,
            validate_result,
            config,
            engine,
            caches,
            options,
        )?;
        return Ok(state);
    };

    if crosses_with_empty_slots {
        cache_boundary_balances(store, boundary, &precomputed);
    }
    let mut state = (*precomputed).clone();
    // Only the slots skipped past the boundary are left to advance; none when
    // the block sits on the boundary itself.
    if state.slot() < block_slot {
        stf::process_slots(&mut state, block_slot, config)?;
    }
    stf::apply_block_with_options(
        &mut state,
        signed_block,
        validate_result,
        config,
        engine,
        caches,
        options,
    )?;
    Ok(state)
}

/// The precomputed epoch-boundary state an import can resume from, if any.
///
/// Applies to a block that crosses into a new epoch: its parent's post-state
/// is before the first slot of the block's epoch, and the block is at or after
/// that slot. The precompute worker stores it under the key
/// [`checkpoint_state`] uses for `(block_epoch, parent_root)`, since the two
/// name the same state.
///
/// Counts a hit or a miss each time a transition of such a block runs, which is
/// not always once per import: a speculation the chain actor computed while the
/// execution client was asked (see [`speculate_transition`]) counts even when it
/// is discarded, so an `INVALIDATED` epoch-crossing block, whose transition
/// runs again under `invalid()`, counts twice, and so does a used speculation in
/// a build with debug assertions, which re-runs the transition to check it.
fn precomputed_epoch_state(
    store: &Store,
    parent_slot: Slot,
    parent_root: Root,
    block_slot: Slot,
) -> Option<Arc<BeaconState>> {
    let epoch = compute_epoch_at_slot(block_slot);
    let epoch_start = compute_start_slot_at_epoch(epoch);
    if !(parent_slot < epoch_start && epoch_start <= block_slot) {
        return None;
    }
    let cached = store.cached_state(CacheKey::CheckpointState {
        epoch,
        root: parent_root,
    });
    crate::metrics::inc_epoch_precompute_lookups(if cached.is_some() { "hit" } else { "miss" });
    cached
}

// ---------------------------------------------------------------------------
// get_forkchoice_store
// ---------------------------------------------------------------------------

/// Refuses an anchor pair whose forks cannot belong together: what
/// [`get_forkchoice_store`] asks of them, and what checkpoint sync asks of the
/// pair a provider served.
///
/// The specification's `BeaconState` and `BeaconBlock` are already one fork's
/// own types, so a mismatch between them cannot even be expressed there; here
/// both are enums, so the invariant is enforced by hand, the same way
/// `stf::state_transition` does for every later block. A lean state or block
/// is no beacon anchor at all.
///
/// The two forks differ in one legitimate case. `process_slots` upgrades a
/// state at a fork's first slot whether or not a block is proposed there, so
/// when the slots from the activation epoch's start on are empty, the state has
/// moved on to a fork its latest block is older than. That pair is accepted
/// only when `config` puts each of the two at its own slot's fork, so a pair no
/// upgrade explains is still refused.
pub fn verify_anchor_forks(
    state: &BeaconState,
    block: &SignedBeaconBlock,
    config: &Config,
) -> Result<()> {
    let state_fork = state.fork_name();
    let block_fork = block.fork_name();
    verify(
        state_fork != ForkName::Lean && block_fork != ForkName::Lean,
        "anchor is a beacon fork",
    )?;
    if state_fork == block_fork {
        return Ok(());
    }
    verify(
        block.slot() < state.slot()
            && block_fork < state_fork
            && fork_at_slot(block.slot(), config) == block_fork
            && fork_at_slot(state.slot(), config) == state_fork,
        "anchor_block's fork matches anchor_state's, or anchor_state was upgraded past it",
    )
}

/// Fills in `state`'s latest block header's `state_root` when `state` is still
/// in that block's own slot, and leaves a later state's as it is.
///
/// In the block's own slot that field is the state's own root, which the
/// specification leaves zero there (`process_block_header`) and fills in as the
/// slot moves on (`process_slot`); substituting it is what
/// `get_latest_block_root` does upstream. Computed from the state with the
/// field cleared rather than trusting what is there, as [`get_forkchoice_store`]
/// computes an anchor's: a stored state can be damaged.
fn fill_latest_header_state_root(state: &mut BeaconState) {
    if state.slot() != state.latest_block_header().slot {
        return;
    }
    state.latest_block_header_mut().state_root = Root::ZERO;
    let state_root = state.hash_tree_root();
    state.latest_block_header_mut().state_root = state_root;
}

/// Checks that `state` is the post-state of the block `root`: that `root` is the
/// root of its latest block header, with the state's own root as that header's
/// `state_root`.
///
/// The rule [`get_forkchoice_store`] holds an anchor to, for a resume to hold
/// the states its fork choice starts from to: a state can decode and still not
/// be the one its block committed to.
///
/// In its block's own slot the header's `state_root` is zero, which the
/// specification leaves there until the slot moves on, or that root filled in,
/// as [`on_block`] stores it. Either way it is computed here, so every byte of
/// the state counts. The state root is not computed for a state in a later
/// slot than its block's, whose header carries the block's own: its root says
/// which block the state descends from and nothing about its bytes. Only an
/// anchor is such a state, one advanced past its block through empty slots, so
/// any other is refused unless `allow_advanced_slot`. Even then a header whose
/// `state_root` was never filled in is refused, whatever the block commits to.
///
/// Hashes the whole state, on a copy, since a shared state cannot have the
/// field cleared.
pub fn verify_post_state(root: Root, state: &BeaconState, allow_advanced_slot: bool) -> Result<()> {
    let (state_slot, header_slot) = (state.slot(), state.latest_block_header().slot);
    verify(
        state_slot == header_slot || (allow_advanced_slot && state_slot > header_slot),
        "state.slot == state.latest_block_header.slot",
    )?;
    let stored_state_root = state.latest_block_header().state_root;
    let mut state = state.clone();
    fill_latest_header_state_root(&mut state);
    let header = state.latest_block_header();
    // Any value but zero is what `process_slot` takes for the state's root
    // without computing it.
    verify(
        stored_state_root.is_zero() || stored_state_root == header.state_root,
        "state.latest_block_header.state_root == hash_tree_root(state)",
    )?;
    verify(
        !header.state_root.is_zero(),
        "state.latest_block_header.state_root != Root::ZERO when state advanced past its block",
    )?;
    verify(
        header.hash_tree_root() == root,
        "hash_tree_root(state.latest_block_header) == root",
    )
}

/// Builds the initial store from a trusted anchor state and block.
///
/// "Trusted" means fork choice will never roll back past this point: a full
/// client anchors at genesis, and a checkpoint-syncing client anchors at
/// whatever finalized state and block it fetched instead.
///
/// A gloas anchor is accepted and seeds the three gloas-only tables the way
/// gloas's own `get_forkchoice_store` does: both block timeliness deadlines
/// met, an empty payload-attestation vote vector for each of the two vote
/// kinds, and no verified payload. Whether a node can *follow* a gloas chain
/// from there is the caller's question, not this function's: the live follower
/// refuses a gloas anchor at startup, since its node wiring cannot deliver
/// payload envelopes yet.
///
/// Everything is checked before `backend` is touched, and written to it in one
/// batch ([`Store::init_beacon_anchor`]): a refused anchor or a failed write
/// leaves it as it was, the latter as [`Error::Storage`].
pub fn get_forkchoice_store(
    backend: Arc<dyn StorageBackend>,
    mut anchor_state: BeaconState,
    anchor_block: SignedBeaconBlock,
    config: &Config,
) -> Result<Store> {
    verify_anchor_forks(&anchor_state, &anchor_block, config)?;

    let anchor_root = anchor_block.message_hash_tree_root();
    // The block's fork, which an upgraded state can be past: what the rules
    // record for the anchor is about the block.
    let anchor_rules = ForkRules::of(anchor_block.fork_name());
    let anchor_slot = anchor_block.slot();

    // The specification asserts `anchor_block.state_root ==
    // hash_tree_root(anchor_state)`, which holds only when the anchor state is
    // the block's own post-state. A checkpoint-synced anchor is not: the
    // Beacon API's finalized state is the state at
    // `finalized_checkpoint.epoch.start_slot()`, and when that slot was empty
    // the state has been advanced past its own `latest_block_header`.
    //
    // So the header is validated instead: the block's root must be the root
    // of the state's `latest_block_header` (with that header's `state_root`
    // filled in). That names exactly one block, and inside the block's own
    // slot it covers the whole state too. Past it, only the header is checked:
    // the advanced state's other fields rest on whoever served the anchor.
    //
    // While the state is inside its block's own slot the header's `state_root`
    // is this state's own root, which the specification leaves zero;
    // substituting it is what `get_latest_block_root` does upstream. Cached
    // back into the state too, the way `on_block` does for every later block
    // and `Store::init_store` does for a lean anchor. Computed from the state
    // with the field cleared rather than trusting what a provider sent: an
    // anchor arriving with it populated is not a shape the specification
    // produces, and the value would land unchecked in `state_roots` a slot
    // later.
    //
    // Past that slot `process_slot` has filled the field in with the block's
    // real post-state root, which is used unchanged. A zero there, or a header
    // ahead of its state, is a state the state transition never produces: both
    // are refused even when the block commits to exactly that header.
    let mut header = anchor_state.latest_block_header().clone();
    match anchor_state.slot().cmp(&header.slot) {
        std::cmp::Ordering::Less => {
            verify(
                false,
                "anchor_state.slot >= anchor_state.latest_block_header.slot",
            )?;
        }
        std::cmp::Ordering::Equal => {
            anchor_state.latest_block_header_mut().state_root = Root::ZERO;
            let anchor_state_root = anchor_state.hash_tree_root();
            anchor_state.latest_block_header_mut().state_root = anchor_state_root;
            header.state_root = anchor_state_root;
        }
        std::cmp::Ordering::Greater => {
            verify(
                header.state_root != Root::ZERO,
                "anchor_state.latest_block_header.state_root != Root::ZERO when state advanced past its block",
            )?;
        }
    }
    verify(
        header.hash_tree_root() == anchor_root,
        "hash_tree_root(anchor_state.latest_block_header) == hash_tree_root(anchor_block.message)",
    )?;

    // The anchor is the store's first head and its justified and finalized
    // checkpoint at once, unrealized ones included. The specification gives
    // finality the same starting value as justification: a trusted anchor is
    // finalized by fiat, not by having actually gone through the FFG rules.
    let checkpoint = Checkpoint {
        epoch: get_current_epoch(&anchor_state),
        root: anchor_root,
    };

    // `SECONDS_PER_SLOT * anchor_state.slot` is arithmetic over values that
    // ultimately come from an externally supplied anchor, so this fails
    // loudly on overflow rather than silently wrapping the store's clock. The
    // same goes for the milliseconds the store keeps both times in: genesis,
    // which every tick is measured from, and the clock itself.
    anchor_state
        .genesis_time()
        .checked_mul(1_000)
        .ok_or(Error::ArithmeticOverflow(
            "anchor_state.genesis_time in milliseconds",
        ))?;
    let time = config
        .seconds_per_slot
        .checked_mul(anchor_state.slot())
        .and_then(|slot_seconds| slot_seconds.checked_add(anchor_state.genesis_time()))
        .ok_or(Error::ArithmeticOverflow(
            "anchor_state.genesis_time + SECONDS_PER_SLOT * anchor_state.slot",
        ))?;
    let time_ms = time
        .checked_mul(1_000)
        .ok_or(Error::ArithmeticOverflow("store.time in milliseconds"))?;

    let anchor_el_hash = anchor_block.execution_block_hash_if_execution_block();
    // What the Beacon API's fork-choice debug snapshot reports for the
    // anchor, read before the block and state move into the store.
    let anchor_node_hashes = NodeExecutionHashes::of(&anchor_block);
    let anchor_node_checkpoints = (
        anchor_state.current_justified_checkpoint(),
        anchor_state.finalized_checkpoint(),
    );

    // The specification stores the anchor state under both `block_states` and
    // `checkpoint_states` (`copy(anchor_state)` in each). `checkpoint_state`
    // derives that second copy on demand instead of caching it, so the anchor
    // is written once.
    let anchor = BeaconAnchor {
        root: anchor_root,
        block: anchor_block,
        state: anchor_state,
        checkpoint,
        time_ms,
        gloas_timeliness: match anchor_rules {
            ForkRules::Gloas => Some([true, true]),
            ForkRules::PreGloas => None,
        },
    };
    let mut store = Store::init_beacon_anchor(backend, config.clone(), anchor)
        .map_err(|err| Error::Storage(Box::new(err)))?;

    // Only the hash, not a verdict: the specification's `is_execution_block`
    // reads the block body, and the anchor is the one block that never goes
    // through `on_block`, which is what fills this cache. Without it the first
    // child's parent would look pre-merge, so `is_optimistic_candidate_block`
    // would hold it until it is `safe_slots` old, and `forkchoiceUpdated`'s
    // finalized and safe hashes would be zero for the anchor.
    if let Some(hash) = anchor_el_hash {
        store.insert_beacon_el_block_hash(anchor_root, anchor_slot, hash);
    }

    // [New in Gloas:EIP7732] `block_timeliness={anchor_root: [True, True]}`
    // (persisted, so written with the anchor above), both vote vectors seeded
    // with `[None] * PTC_SIZE`, and `payloads={}` (nothing to insert: the
    // anchor's own payload is not verified until an envelope arrives for it).
    // Earlier forks record none of these for the anchor, and nothing reads
    // them there.
    //
    // The anchor's payload link is recorded here as well. Its parent is not in
    // this store, so a gloas anchor has no parent status to compare bids for;
    // nothing reads one, since the head walk only asks for a status when the
    // parent is indexed.
    store.set_payload_link(anchor_root, anchor_slot, anchor_rules.payload_link(None));
    store.record_fork_choice_node(
        anchor_root,
        anchor_slot,
        anchor_node_hashes,
        Some(anchor_node_checkpoints),
    );
    match anchor_rules {
        ForkRules::Gloas => {
            store.set_payload_timeliness_vote(anchor_root, vec![None; preset::ptc_size()]);
            store.set_payload_data_availability_vote(anchor_root, vec![None; preset::ptc_size()]);
        }
        ForkRules::PreGloas => {}
    }

    Ok(store)
}

// ---------------------------------------------------------------------------
// Time and slot helpers
// ---------------------------------------------------------------------------

/// How many whole slots have elapsed since genesis, as of `store.time`.
///
/// Through [`Store::current_slot`](ethlambda_storage::Store::current_slot),
/// the slot derivation both chains share, rather than a second copy of the
/// arithmetic here. Two reasons beyond not repeating it. The genesis time this
/// must measure from is the store's own, written at bootstrap off the anchor
/// state, and not necessarily the `genesis_time` of the `config` value a
/// caller happens to be holding; reading one field from each was a way for the
/// two to disagree. And a store's clock never reads earlier than its own
/// genesis, so the saturation that guarded against it belongs with the field
/// it guards.
pub fn get_slots_since_genesis(store: &Store, _config: &Config) -> u64 {
    store.current_slot()
}

/// The slot `store.time` currently falls in.
pub fn get_current_slot(store: &Store, config: &Config) -> Slot {
    constants::GENESIS_SLOT + get_slots_since_genesis(store, config)
}

/// The epoch `store.time` currently falls in.
pub fn get_current_store_epoch(store: &Store, config: &Config) -> Epoch {
    compute_epoch_at_slot(get_current_slot(store, config))
}

/// How many slots into its epoch `slot` is, `0` for the epoch's first slot.
pub fn compute_slots_since_epoch_start(slot: Slot) -> Slot {
    slot - compute_start_slot_at_epoch(compute_epoch_at_slot(slot))
}

/// The ancestor of `root` at `slot`: the block on `root`'s chain whose own
/// slot is at or before `slot`, found by walking parent links.
///
/// The specification defines this recursively; implemented here as a loop
/// instead (in [`get_ancestor_or_missing`], which this wraps), so that a long
/// unfinalized suffix cannot risk a stack overflow. An unknown `root` is
/// exactly the "unhandled exception" case the specification calls out as
/// invalid (`store.blocks[root]` would raise `KeyError` in the reference
/// implementation), so it becomes a `SpecAssert` here rather than a panic.
///
/// Takes `index` (`root -> (slot, parent_root)`, [`Store::block_index`]'s own
/// shape) rather than `&Store`: a caller in a per-validator loop
/// ([`get_weight`]) walks this once per active validator, so a point lookup
/// per hop here would multiply a scan the specification already writes as
/// naive by a backend round trip. Every caller builds `index` once, outside
/// its own loop, and threads it down.
pub fn get_ancestor(index: &HashMap<Root, (Slot, Root)>, root: Root, slot: Slot) -> Result<Root> {
    get_ancestor_or_missing(index, root, slot)
        .map_err(|_missing| Error::SpecAssert("root in store.blocks"))
}

/// [`get_ancestor`], except that a walk falling off `index` names the root it
/// could not look up: `root` itself, or the parent of the last block it
/// found.
///
/// The specification has no use for that root, so [`get_ancestor`] drops it.
/// A caller asking *why* the walk failed does: `LiveChain` loses rows both to
/// finality pruning and to `invalidate_subtree`, and the missing block's own
/// slot is what tells the two apart. `gossip::finalized_ancestry` asks that
/// of `Store::live_chain_ancestor`, the same walk by point reads, which a
/// gossip rule takes so that one message never costs a scan of every row.
pub fn get_ancestor_or_missing(
    index: &HashMap<Root, (Slot, Root)>,
    root: Root,
    slot: Slot,
) -> std::result::Result<Root, Root> {
    let mut root = root;
    loop {
        let &(block_slot, parent_root) = index.get(&root).ok_or(root)?;
        if block_slot > slot {
            root = parent_root;
        } else {
            return Ok(root);
        }
    }
}

// ---------------------------------------------------------------------------
// Committee-relative weight helpers
// ---------------------------------------------------------------------------

/// A committee's share of the effective balance of `state`'s active, unslashed
/// validators, scaled by `committee_percent` out of one hundred.
///
/// Slashed validators are left out of the total, as consensus-specs #5679
/// (v1.7.0-beta.4) defines it: fork choice weighs none of their votes, so a
/// total that kept them would size the proposer boost and the reorg
/// thresholds against votes that can no longer be cast. It is therefore not
/// `get_total_active_balance`, which the state transition still uses.
///
/// `committee_percent` is a plain percentage, not basis points: unlike the
/// `*_due_bps` configuration values (fractions of [`Config::slot_duration_ms`]
/// out of [`constants::BASIS_POINTS`]), the specification writes this
/// divisor as a bare `100` with no name of its own, since
/// [`Config::proposer_score_boost`] and the two `Config::reorg_*_threshold`
/// values it is called with are themselves already expressed on a 0-100
/// scale.
pub fn calculate_committee_fraction(state: &BeaconState, committee_percent: u64) -> Gwei {
    let epoch = get_current_epoch(state);
    let total_balance = state
        .iter_validators()
        .map(|validator| vote_balance(validator, epoch))
        .fold(0, Gwei::saturating_add);
    committee_fraction(
        total_balance.max(preset::EFFECTIVE_BALANCE_INCREMENT),
        committee_percent,
    )
}

/// The arithmetic of [`calculate_committee_fraction`], for a caller that
/// already holds the total (the [`JustifiedBalances`] snapshot's own).
pub fn committee_fraction(total_balance: Gwei, committee_percent: u64) -> Gwei {
    let committee_weight = total_balance / preset::slots_per_epoch();
    committee_weight.saturating_mul(committee_percent) / 100
}

/// The weight fork choice gives `validator`'s vote at `epoch`: its effective
/// balance while it is active and unslashed, zero otherwise. Both the per-vote
/// weights and the committee total sum this, so the two cannot disagree on
/// which validators count.
fn vote_balance(validator: &Validator, epoch: Epoch) -> Gwei {
    if is_active_validator(validator, epoch) && !validator.slashed {
        validator.effective_balance
    } else {
        0
    }
}

/// The checkpoint block for `epoch`, on `root`'s chain: the ancestor of `root`
/// at that epoch's first slot. See [`get_ancestor`] for why this takes the
/// block index rather than `&Store`.
pub fn get_checkpoint_block(
    index: &HashMap<Root, (Slot, Root)>,
    root: Root,
    epoch: Epoch,
) -> Result<Root> {
    get_ancestor(index, root, compute_start_slot_at_epoch(epoch))
}

/// The extra weight a timely, uncontested block gets over its competitors,
/// scaled to deter a "balancing" attack that splits votes right at a slot
/// boundary.
///
/// See [`calculate_committee_fraction`] for why this divides by a bare
/// `100` rather than [`constants::BASIS_POINTS`].
pub fn get_proposer_score(store: &Store, config: &Config) -> Result<Gwei> {
    let balances = justified_balances(store, config)?;
    Ok(committee_fraction(
        balances.total_balance(),
        config.proposer_score_boost,
    ))
}

/// The flat balances of the store's justified checkpoint state, looked up in
/// the store's per-checkpoint cache.
///
/// Block import normally filled it already ([`cache_boundary_balances`] and
/// [`cache_first_slot_balances`]), so the tick that moves the justified
/// checkpoint costs a lookup and a head computation reads no state. A miss,
/// after a restart or for a checkpoint whose boundary import this node never
/// saw, builds it from [`checkpoint_state`] and caches the result.
///
/// Keyed by the checkpoint itself, which every writer of the justified
/// checkpoint (`update_checkpoints` from three handlers, store construction,
/// restart) already changes, so none of them needs a hook. Both sources build
/// from the state [`checkpoint_state`] returns, the one `get_weight` reads, so
/// the snapshot is exactly what the specification's per-root definition sees;
/// a later post-state of the same epoch would not be, since `slashed` can
/// differ. A failed `checkpoint_state` fails the call, as it does for every
/// other fork-choice reader, and the head stays where it is.
pub fn justified_balances(store: &Store, config: &Config) -> Result<Arc<JustifiedBalances>> {
    let checkpoint = read_justified_checkpoint(store)?;
    if let Some(balances) = store.justified_balances(&checkpoint) {
        metrics::inc_justified_balances_lookups("hit");
        return Ok(balances);
    }
    metrics::inc_justified_balances_lookups("miss");
    let state = checkpoint_state(store, &checkpoint, config)?;
    let balances = Arc::new(build_justified_balances(checkpoint, &state)?);
    store.insert_justified_balances(Arc::clone(&balances));
    Ok(balances)
}

/// Caches the balances of the epoch-boundary checkpoint `checkpoint` from
/// `state`, the checkpoint's state at the epoch's first slot, unless the cache
/// has them. A state no snapshot can be taken of is left out: whoever needs
/// its balances builds them again and reports why it cannot.
fn cache_boundary_balances(store: &Store, checkpoint: Checkpoint, state: &BeaconState) {
    if store.justified_balances(&checkpoint).is_none()
        && let Ok(balances) = build_justified_balances(checkpoint, state)
    {
        store.insert_justified_balances(Arc::new(balances));
    }
}

/// A block at its epoch's first slot is its own epoch-boundary block, and its
/// post-state is what [`checkpoint_state`] returns for `(epoch, block_root)`
/// (no advance needed): cache the balances from it.
fn cache_first_slot_balances(store: &Store, post_state: &BeaconState, block_root: Root) {
    let slot = post_state.slot();
    let epoch = compute_epoch_at_slot(slot);
    if slot != compute_start_slot_at_epoch(epoch) {
        return;
    }
    let checkpoint = Checkpoint {
        epoch,
        root: block_root,
    };
    cache_boundary_balances(store, checkpoint, post_state);
}

/// The flat balances of `checkpoint`'s state, from the same per-checkpoint
/// cache [`justified_balances`] reads, built from [`checkpoint_state`] and
/// cached on a miss.
///
/// For the Fast Confirmation Rule, whose balance sources are checkpoint
/// states too (the observed justified checkpoints and the current target):
/// reading them here means a registry pass once per checkpoint, usually
/// already paid at the boundary import, rather than once per run. Not counted
/// in the justified-balances lookup metric, which is about the head's reads.
pub fn checkpoint_balances(
    store: &Store,
    checkpoint: &Checkpoint,
    config: &Config,
) -> Result<Arc<JustifiedBalances>> {
    if let Some(balances) = store.justified_balances(checkpoint) {
        return Ok(balances);
    }
    let state = checkpoint_state(store, checkpoint, config)?;
    let balances = Arc::new(build_justified_balances(*checkpoint, &state)?);
    store.insert_justified_balances(Arc::clone(&balances));
    Ok(balances)
}

/// Checks that fork choice can weigh votes by `state`: that every validator's
/// effective balance is one a state transition of its fork leaves
/// ([`effective_balance_increments`]) and that their sums fit a `u64`.
///
/// For a start to ask before it writes anything, of a state it did not compute
/// itself: a checkpoint provider's, or one read back from a data directory.
/// Accepted, a state that fails this would leave every head computation that
/// weighs votes by it failing.
pub fn verify_effective_balances(state: &BeaconState) -> Result<()> {
    let epoch = get_current_epoch(state);
    let validators = state.iter_validators();
    sum_balances(state.fork_name(), epoch, validators, |_, _| {}).map(|_| ())
}

/// The largest effective balance a state of `fork` gives `validator`:
/// `MAX_EFFECTIVE_BALANCE` before electra, and electra's
/// `get_max_effective_balance` from it on, which allows
/// `MAX_EFFECTIVE_BALANCE_ELECTRA` to a compounding withdrawal credential
/// alone.
fn max_effective_balance(fork: ForkName, validator: &Validator) -> Gwei {
    match fork {
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb => preset::MAX_EFFECTIVE_BALANCE,
        ForkName::Electra | ForkName::Fulu | ForkName::Gloas => {
            electra_helpers::get_max_effective_balance(validator)
        }
        ForkName::Lean => lean_fork_unreachable("fork_choice::max_effective_balance"),
    }
}

/// `validator`'s effective balance in increments, in a state of `fork`.
///
/// The state transition leaves a whole number of increments no larger than
/// [`max_effective_balance`], at most 2,048 of them; anything else is an error.
fn effective_balance_increments(fork: ForkName, validator: &Validator) -> Result<u16> {
    let balance = validator.effective_balance;
    verify(
        balance.is_multiple_of(preset::EFFECTIVE_BALANCE_INCREMENT),
        "validator.effective_balance % EFFECTIVE_BALANCE_INCREMENT == 0",
    )?;
    const WITHIN_CAP: &str = "validator.effective_balance <= get_max_effective_balance(validator)";
    verify(
        balance <= max_effective_balance(fork, validator),
        WITHIN_CAP,
    )?;
    u16::try_from(balance / preset::EFFECTIVE_BALANCE_INCREMENT)
        .map_err(|_| Error::SpecAssert(WITHIN_CAP))
}

/// The two sums [`JustifiedBalances`] keeps.
struct BalanceTotals {
    /// Of the active, unslashed validators' effective balances
    /// ([`vote_balance`]), before the floor of one increment.
    voting: Gwei,
    /// Of the active validators', slashed or not.
    active: Gwei,
}

/// Sums the effective balances of `validators`, a registry of `fork` at
/// `epoch`, calling `each` on every validator in order with its balance in
/// increments. An error, for a balance [`effective_balance_increments`] refuses
/// or a sum past `u64::MAX`, ends the pass where it is met.
fn sum_balances<'a>(
    fork: ForkName,
    epoch: Epoch,
    validators: impl Iterator<Item = &'a Validator>,
    mut each: impl FnMut(&Validator, u16),
) -> Result<BalanceTotals> {
    let add = |total: Gwei, balance: Gwei, total_name: &'static str| {
        total
            .checked_add(balance)
            .ok_or(Error::ArithmeticOverflow(total_name))
    };
    let mut totals = BalanceTotals {
        voting: 0,
        active: 0,
    };
    for validator in validators {
        let increments = effective_balance_increments(fork, validator)?;
        if is_active_validator(validator, epoch) {
            totals.active = add(
                totals.active,
                validator.effective_balance,
                "the total active balance",
            )?;
        }
        totals.voting = add(
            totals.voting,
            vote_balance(validator, epoch),
            "the total balance of active, unslashed validators",
        )?;
        each(validator, increments);
    }
    Ok(totals)
}

/// One in-order pass over `state`'s registry: each validator's vote weight
/// (zero if inactive or slashed), its raw effective balance in increments, and,
/// in the same pass, the sum of the vote weights, which is the total
/// [`calculate_committee_fraction`] divides (floored at one increment), plus
/// the active set's own figures: the active validators the vote weight zeroes
/// for being slashed, and the total active balance.
///
/// An effective balance no state transition leaves
/// ([`effective_balance_increments`]) and a sum past `u64::MAX` are errors
/// rather than a panic or a saturated total: `state` can be a state row damaged
/// at rest, or one a checkpoint provider served. [`verify_effective_balances`]
/// asks the same of a state before a node starts from it.
pub(crate) fn build_justified_balances(
    checkpoint: Checkpoint,
    state: &BeaconState,
) -> Result<JustifiedBalances> {
    let _timing = metrics::time_justified_balances_build();
    // Activity at the state's own epoch, as `get_weight` reads it; not asserted
    // equal to `checkpoint.epoch`, which the unit-test stores do not keep.
    let epoch = get_current_epoch(state);
    let mut balances: Vec<Gwei> = Vec::new();
    let mut increments: Vec<u16> = Vec::new();
    let mut active_slashed: Vec<ValidatorIndex> = Vec::new();
    let totals = sum_balances(
        state.fork_name(),
        epoch,
        state.iter_validators(),
        |validator, held| {
            if validator.slashed && is_active_validator(validator, epoch) {
                active_slashed.push(increments.len() as ValidatorIndex);
            }
            increments.push(held);
            balances.push(vote_balance(validator, epoch));
        },
    )?;
    Ok(JustifiedBalances::new(
        checkpoint,
        balances.into(),
        totals.voting.max(preset::EFFECTIVE_BALANCE_INCREMENT),
        increments.into(),
        active_slashed.into(),
        totals.active,
    ))
}

/// The effective balance of every non-equivocating, active, unslashed
/// validator in `state` whose latest vote descends through `root`: the
/// attestation half of [`get_weight`], without the proposer boost.
///
/// Takes `index` rather than building it, the way [`filter_block_tree`] does,
/// and reuses it for every [`get_ancestor`] call this makes: one per active
/// validator. See [`get_ancestor`]'s documentation for why that matters.
///
/// Split out of [`get_weight`] so [`is_head_weak`] and [`is_parent_strong`]
/// can score a root against the justified state without also asking whether
/// the proposer boost applies to it; the specification makes the same split,
/// since neither of those checks the boost.
///
/// **Implementation choice, not spec text**: a voter's last message counts
/// only when the ancestor walk from its root succeeds and lands on `root`;
/// a walk that meets a root missing from `index` (its own, or an ancestor
/// pruned below the finalized slot) contributes nothing, where
/// [`get_ancestor`] would raise `Error::SpecAssert`. [`compute_weights`]'s
/// own doc gives the reasoning this mirrors: pruning removes only index
/// entries below the finalized slot, and every root scored here is indexed
/// at or above it, so a walk that leaves the index cannot descend from, or
/// equal, the scored root, and the specification's own contribution for
/// such a vote is `0` too. This function is not only
/// [`get_weight`]'s own attestation half; [`is_head_weak`] and
/// [`is_parent_strong`] call it too, [`is_head_weak`] underneath the public
/// [`should_apply_proposer_boost`] and [`is_parent_strong`] underneath
/// [`get_proposer_head`]. The head walk does not: it reads the same scores
/// from [`cached_node_weights`], which drops such a vote too, as its reference
/// [`compute_node_weights`] does.
pub fn get_attestation_score(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    root: Root,
    state: &BeaconState,
) -> Result<Gwei> {
    let current_epoch = get_current_epoch(state);
    let block_slot = index
        .get(&root)
        .ok_or(Error::SpecAssert("root in store.blocks"))?
        .0;

    let mut attestation_score: Gwei = 0;
    for validator_index in get_active_validator_indices(state, current_epoch) {
        let validator = state.validator(validator_index)?;
        if validator.slashed || store.is_equivocating(validator_index) {
            continue;
        }
        let Some(message) = store.latest_message(validator_index) else {
            continue;
        };
        if matches!(get_ancestor(index, message.root, block_slot), Ok(ancestor) if ancestor == root)
        {
            attestation_score = attestation_score.saturating_add(validator.effective_balance);
        }
    }
    Ok(attestation_score)
}

/// [`get_attestation_score`] read from the justified-balances snapshot instead
/// of the justified state: the same sum, since the snapshot holds a zero for
/// exactly the validators the state version skips (inactive, slashed), and
/// equivocators are dropped by the store. Reads no state, so the head path and
/// the reorg checks never need the justified checkpoint's.
fn snapshot_attestation_score(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    root: Root,
    balances: &JustifiedBalances,
) -> Result<Gwei> {
    let block_slot = index
        .get(&root)
        .ok_or(Error::SpecAssert("root in store.blocks"))?
        .0;
    let mut attestation_score: Gwei = 0;
    // Nothing that reads the store's own scratch may run inside the closure:
    // see `for_each_non_equivocating_latest_message`. `get_ancestor` reads only
    // `index`.
    store.for_each_non_equivocating_latest_message(|validator_index, message| {
        let balance = balances.get(validator_index);
        if balance == 0 {
            return;
        }
        if matches!(get_ancestor(index, message.root, block_slot), Ok(ancestor) if ancestor == root)
        {
            attestation_score = attestation_score.saturating_add(balance);
        }
    });
    Ok(attestation_score)
}

// spec-ref: phase0/fork-choice.md#get_weight
/// The LMD GHOST weight of `root`: [`get_attestation_score`] against the
/// justified checkpoint's state, plus the proposer boost if it applies.
///
/// The specification's own per-root definition, kept as written. [`get_head`]
/// weighs with [`compute_node_weights`] instead, which produces the same
/// numbers for the whole tree at once; this is what [`compute_weights`], its
/// pre-gloas reference, is tested against.
pub fn get_weight(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    root: Root,
    config: &Config,
) -> Result<Gwei> {
    let justified_checkpoint = read_justified_checkpoint(store)?;
    let state = checkpoint_state(store, &justified_checkpoint, config)?;
    let attestation_score = get_attestation_score(store, index, root, &state)?;

    let proposer_boost_root = store.proposer_boost_root();
    if proposer_boost_root.is_zero() {
        return Ok(attestation_score);
    }

    let block_slot = index
        .get(&root)
        .ok_or(Error::SpecAssert("root in store.blocks"))?
        .0;
    let mut proposer_score: Gwei = 0;
    if get_ancestor(index, proposer_boost_root, block_slot)? == root {
        proposer_score = get_proposer_score(store, config)?;
    }
    Ok(attestation_score.saturating_add(proposer_score))
}

/// Every indexed block's LMD GHOST weight, in one pass over the votes.
///
/// [`get_weight`] is the specification's definition and is per-root, so a head
/// descent that calls it once per candidate re-walks every validator's vote at
/// every step: on mainnet that is a two-million-entry registry scan and a
/// parent walk per voter, repeated for each of the tens of blocks between the
/// justified checkpoint and the head. Measured on a live mainnet follower at
/// 2.36M validators, that walk was 62% of the whole process's CPU, more than
/// half of it inside `SipHash` on the block index's own keys, and imports ran
/// at 14 s against 12 s slots so the follower lost ground every slot.
///
/// The same numbers fall out of one bottom-up accumulation, because a vote
/// counts for a root exactly when the voted block descends from it: sum each
/// vote at its own block, then fold every block's total into its parent,
/// walking blocks from the highest slot down so a child is complete before its
/// parent reads it. A parent link always points at a strictly earlier slot, so
/// that order is a valid topological one. That is one index lookup per voter
/// rather than one per voter per level, over a map small enough to stay in
/// cache, and no registry scan at all.
///
/// A vote for a block no longer in `index` is dropped rather than raising.
/// The beacon arm of
/// [`Store::update_checkpoints`](ethlambda_storage::Store::update_checkpoints)
/// prunes the block index below the finalized block's own slot on every
/// finalization advance, and a validator whose freshest recorded vote is for a
/// block down there keeps that vote until it attests again. Such a vote cannot
/// distinguish between candidates above the justified checkpoint (all of them
/// descend from the finalized block it voted below), so it weighs nothing, and
/// the alternative is what a live node actually hit: one stale voter aborting
/// the whole head computation with `SpecAssert("root in store.blocks")` and
/// pinning the head for as long as it stayed stale.
pub fn compute_weights(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    config: &Config,
) -> Result<HashMap<Root, Gwei>> {
    let justified_checkpoint = read_justified_checkpoint(store)?;
    let balances = justified_balances(store, config)?;

    // Keyed on the voted block itself; the fold below turns these into subtree
    // totals in place.
    let mut weights: HashMap<Root, Gwei> = HashMap::new();
    // Equivocators are filtered by the store itself: see
    // `for_each_non_equivocating_latest_message` for why asking it per voter
    // from in here would deadlock.
    store.for_each_non_equivocating_latest_message(|validator_index, message| {
        // An index past the snapshot is a validator that did not exist at the
        // justified checkpoint, and an inactive or slashed one is zero in it:
        // both are a skip rather than an error.
        let balance = balances.get(validator_index);
        if balance == 0 {
            return;
        }
        let entry = weights.entry(message.root).or_default();
        *entry = entry.saturating_add(balance);
    });

    // Highest slot first: see above for why that is a topological order.
    let mut blocks: Vec<(Root, Slot, Root)> = index
        .iter()
        .map(|(root, (slot, parent_root))| (*root, *slot, *parent_root))
        .collect();
    blocks.sort_unstable_by(|left, right| right.1.cmp(&left.1).then(right.0.cmp(&left.0)));

    for (root, _slot, parent_root) in &blocks {
        let subtree_weight = weights.get(root).copied().unwrap_or_default();
        if subtree_weight == 0 {
            continue;
        }
        // Only into a parent that is still indexed: the anchor's own parent is
        // below the retained window, and there is nothing there to weigh.
        if index.contains_key(parent_root) {
            let entry = weights.entry(*parent_root).or_default();
            *entry = entry.saturating_add(subtree_weight);
        }
    }

    let boost_root = store.proposer_boost_root();
    if !boost_root.is_zero() && index.contains_key(&boost_root) {
        // The specification gives the boost to every root the boosted block
        // descends from, which is every block on its ancestor walk. Ends at the
        // justified checkpoint: `get_head` never descends below it, and below
        // it the walk would leave the retained window.
        let justified_slot = index
            .get(&justified_checkpoint.root)
            .map_or(0, |(slot, _)| *slot);
        let proposer_score =
            committee_fraction(balances.total_balance(), config.proposer_score_boost);
        let mut cursor = boost_root;
        while let Some((slot, parent_root)) = index.get(&cursor).copied() {
            let entry = weights.entry(cursor).or_default();
            *entry = entry.saturating_add(proposer_score);
            if slot <= justified_slot {
                break;
            }
            cursor = parent_root;
        }
    }

    Ok(weights)
}

/// The checkpoint a block would cast as its FFG source if it were canonical
/// head right now.
///
/// A block from a strictly earlier epoch than the store's current one has its
/// vote "pulled up" to the unrealized justification [`compute_pulled_up_tip`]
/// computed for it, rather than to whatever its own post-state's
/// `current_justified_checkpoint` happened to be at the time it was
/// processed; a block from the current epoch has no unrealized value to pull
/// up to yet, so its own post-state's checkpoint is used directly.
///
/// A missing unrealized justification is the specification's "unhandled
/// exception" case. An import stores a block with its own
/// ([`Store::commit_beacon_block`](ethlambda_storage::Store::commit_beacon_block)),
/// but an older build wrote it after the block, so a directory it left at a
/// crash can hold a block without one, which `has_state` skips re-importing on
/// resume. Rather than raise here (which would freeze
/// `get_head` on that one leaf for as long as it stays a leaf), this falls
/// back to `store.beacon_justified_checkpoint()`. That value is always viable in
/// `filter_block_tree` (`voting_source.epoch == store.justified.epoch`), so
/// the fallback can only ever make a block *more* likely to survive
/// filtering, never change what weight it casts once it does: this function
/// answers "does this leaf count", not "how much".
pub fn get_voting_source(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    block_root: Root,
    config: &Config,
) -> Result<Checkpoint> {
    let (block_slot, _) = *index
        .get(&block_root)
        .ok_or(Error::SpecAssert("block_root in store.blocks"))?;
    let current_epoch = read_current_epoch(store, config)?;
    let block_epoch = compute_epoch_at_slot(block_slot);

    if current_epoch > block_epoch {
        let unrealized = store
            .try_unrealized_justification(&block_root)
            .map_err(|err| unreadable_unrealized_justification(block_root, err))?;
        if let Some(checkpoint) = unrealized {
            return Ok(checkpoint);
        }
        let justified = read_justified_checkpoint(store)?;
        // debug, not warn: get_head runs every tick, so a miss that persists
        // while the block stays a leaf would otherwise repeat every tick
        // until it is pruned or wins the head.
        debug!(
            block_root = %ShortRoot(&block_root.0),
            block_slot,
            justified_epoch = justified.epoch,
            justified_root = %ShortRoot(&justified.root.0),
            "No unrealized justification for a prior-epoch block; \
             falling back to the store's justified checkpoint"
        );
        Ok(justified)
    } else {
        let head_state = read_state(store, block_root)?
            .ok_or(Error::SpecAssert("block_root in store.block_states"))?;
        Ok(head_state.current_justified_checkpoint())
    }
}

// ---------------------------------------------------------------------------
// Filtering the block tree
// ---------------------------------------------------------------------------

/// Walks `block_root`'s subtree, adding every block on a viable branch to
/// `blocks`, and reporting whether `block_root` itself sits on one.
///
/// *Note*: callers must pass `store.justified_checkpoint.root` for
/// `block_root`, as [`get_filtered_block_tree`], the only one, does. The
/// specification passes other roots only from its own recursive calls, which
/// the walk below replaces.
///
/// The specification recurses once per child. This visits the same blocks in
/// the same order, failing at the same block, but keeps its own stack of the
/// path from `block_root` to the block in hand. That path is as long as the
/// chain below the justified checkpoint: short while the chain justifies, but
/// a block longer every slot for as long as it does not, and the chain actor
/// runs this on a thread with the default-sized stack. Recursing, the walk
/// overflowed that stack once a stall had left a few thousand blocks below the
/// justified one, and a stack overflow aborts the whole process.
///
/// Takes `index`, the [`Store::block_index`] its caller already holds, read
/// throughout the walk rather than re-scanning the store's blocks at each
/// node, and `children_of`, the parent-to-children map
/// [`get_filtered_block_tree`] builds from `index` in one pass. The
/// specification finds a block's children by scanning every block in the
/// store; doing that here at every node visited made the walk quadratic in
/// the live window, which is what a finality stall or a range catch-up
/// grows. `blocks`' value is `index`'s own `(slot, parent_root)` shape rather
/// than a whole [`SignedBeaconBlock`], since [`get_head`], the only reader of
/// this function's output, never needs more than that.
pub fn filter_block_tree(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    children_of: &HashMap<Root, Vec<Root>>,
    block_root: Root,
    blocks: &mut HashMap<Root, (Slot, Root)>,
    config: &Config,
) -> Result<bool> {
    /// A block on the path from `block_root` to the block in hand: which of
    /// its children is next, and whether any visited so far is viable.
    struct Frame<'a> {
        root: Root,
        entry: (Slot, Root),
        children: &'a [Root],
        next_child: usize,
        any_viable: bool,
    }

    /// Enters `root`, where the specification's recursive call would: its
    /// `block_root in store.blocks` assertion included, which is what fails
    /// the walk when the justified block's row is gone.
    fn enter<'a>(
        index: &HashMap<Root, (Slot, Root)>,
        children_of: &'a HashMap<Root, Vec<Root>>,
        root: Root,
    ) -> Result<Frame<'a>> {
        let entry = *index
            .get(&root)
            .ok_or(Error::SpecAssert("block_root in store.blocks"))?;
        let children = children_of.get(&root).map(Vec::as_slice).unwrap_or(&[]);
        Ok(Frame {
            root,
            entry,
            children,
            next_child: 0,
            any_viable: false,
        })
    }

    let mut path = vec![enter(index, children_of, block_root)?];
    loop {
        let top = path
            .last_mut()
            .expect("the walk returns once the path is empty");
        // A block with children is viable if any child branch contains the
        // expected finalized/justified checkpoints; a leaf, if its own do.
        let viable = if top.children.is_empty() {
            is_viable_leaf(store, index, top.root, config)?
        } else if let Some(&child) = top.children.get(top.next_child) {
            top.next_child += 1;
            path.push(enter(index, children_of, child)?);
            continue;
        } else {
            top.any_viable
        };

        // Add it to the filtered block-tree if viable, and signal viability
        // to its parent.
        let done = path.pop().expect("`top` was on the path");
        if viable {
            blocks.insert(done.root, done.entry);
        }
        match path.last_mut() {
            Some(parent) => parent.any_viable |= viable,
            None => return Ok(viable),
        }
    }
}

/// Whether the leaf `block_root` is viable: its voting source is the store's
/// justified checkpoint or recent enough, it descends from the store's
/// finalized checkpoint, and it is on the weak subjectivity checkpoint's
/// chain while finality has not reached that checkpoint's epoch
/// ([`Store::weak_subjectivity_checkpoint`]). The leaf case of
/// [`filter_block_tree`], and through [`filter_node_tree_with`] of every head
/// computation, before gloas and after.
///
/// On the weak subjectivity checkpoint's chain means, for a leaf at or after
/// its epoch's first slot, that its checkpoint block at that epoch is the
/// checkpoint's root; for an earlier leaf, that it is the checkpoint's block
/// itself once that block is indexed, since no other block before the
/// epoch's first slot can lead there (one that descends from it is refused
/// at import, [`verify_weak_subjectivity_ancestry`]). Before the checkpoint's
/// block arrives an earlier leaf is not judged, as nothing can tell yet which
/// branch leads to it.
fn is_viable_leaf(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    block_root: Root,
    config: &Config,
) -> Result<bool> {
    let current_epoch = read_current_epoch(store, config)?;
    let voting_source = get_voting_source(store, index, block_root, config)?;

    // The voting source should be either at the same height as the store's
    // justified checkpoint or not more than two epochs ago.
    let justified_checkpoint = read_justified_checkpoint(store)?;
    let correct_justified = justified_checkpoint.epoch == constants::GENESIS_EPOCH
        || voting_source.epoch == justified_checkpoint.epoch
        || voting_source.epoch.saturating_add(2) >= current_epoch;

    let finalized_checkpoint = read_finalized_checkpoint(store)?;
    let finalized_checkpoint_block =
        get_checkpoint_block(index, block_root, finalized_checkpoint.epoch)?;

    let correct_finalized = finalized_checkpoint.epoch == constants::GENESIS_EPOCH
        || finalized_checkpoint.root == finalized_checkpoint_block;

    let correct_weak_subjectivity = match enforced_weak_subjectivity(store, &finalized_checkpoint)?
    {
        None => true,
        Some((ws, ws_slot)) => {
            let &(leaf_slot, _) = index
                .get(&block_root)
                .ok_or(Error::SpecAssert("block_root in store.blocks"))?;
            if leaf_slot >= ws_slot {
                get_checkpoint_block(index, block_root, ws.epoch)? == ws.root
            } else if index.contains_key(&ws.root) {
                block_root == ws.root
            } else {
                true
            }
        }
    };

    Ok(correct_justified && correct_finalized && correct_weak_subjectivity)
}

/// The filtered block tree: every block, from the justified checkpoint down,
/// whose leaf state's justified/finalized info agrees with `store`'s own.
///
/// One index scan builds the whole child map before the walk starts, the way
/// [`invalidate_subtree`] and [`walk_head`] do, so [`filter_block_tree`] does
/// a lookup per node rather than a scan per node.
pub fn get_filtered_block_tree(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    config: &Config,
) -> Result<HashMap<Root, (Slot, Root)>> {
    let mut children_of: HashMap<Root, Vec<Root>> = HashMap::new();
    for (&root, &(_, parent_root)) in index {
        children_of.entry(parent_root).or_default().push(root);
    }
    let base = read_justified_checkpoint(store)?.root;
    let mut blocks = HashMap::new();
    filter_block_tree(store, index, &children_of, base, &mut blocks, config)?;
    Ok(blocks)
}

/// The specification's `filter_node_tree` from `base`: every node on a branch
/// whose leaf passes `leaf_viable`, `base` included when any does.
/// consensus-specs #5509 (v1.7.0-beta.3) moved the filter from blocks to
/// nodes, so under gloas a block's EMPTY and FULL variants are judged apart:
/// a variant with no child is a leaf of its own, and one whose children are
/// all unviable is dropped even when its sibling stays.
///
/// Before gloas a block has one node per root and the node filter is the
/// block filter ([`filter_block_tree`]), which the pre-gloas reference
/// [`compute_head`] keeps. A PENDING node is never a leaf here, since every
/// block has a payload node below it.
///
/// `children` supplies [`get_node_children`]'s answer (the head walk answers
/// it from the payload links, the spec-literal reference by decoding), and
/// `leaf_viable` the leaf rule, [`is_viable_leaf`]. Iterative for the reason
/// [`filter_block_tree`] is: the path is as long as the chain below the
/// justified block.
fn filter_node_tree_with(
    base: ForkChoiceNode,
    mut children: impl FnMut(ForkChoiceNode) -> Result<Vec<ForkChoiceNode>>,
    mut leaf_viable: impl FnMut(Root) -> Result<bool>,
) -> Result<HashSet<ForkChoiceNode>> {
    /// A node on the path from `base` to the node in hand: its children, which
    /// of them is next, and whether any visited so far is viable.
    struct Frame {
        node: ForkChoiceNode,
        children: Vec<ForkChoiceNode>,
        next_child: usize,
        any_viable: bool,
    }

    let mut viable = HashSet::new();
    let mut path = vec![Frame {
        node: base,
        children: children(base)?,
        next_child: 0,
        any_viable: false,
    }];
    // The leaf rule reads only the root, and a block's EMPTY and FULL
    // variants can both be leaves.
    let mut leaf_verdicts: HashMap<Root, bool> = HashMap::new();
    loop {
        let top = path
            .last_mut()
            .expect("the walk returns once the path is empty");
        let is_viable = if top.children.is_empty() {
            let root = top.node.root;
            match leaf_verdicts.get(&root) {
                Some(&verdict) => verdict,
                None => {
                    let verdict = leaf_viable(root)?;
                    leaf_verdicts.insert(root, verdict);
                    verdict
                }
            }
        } else if let Some(&child) = top.children.get(top.next_child) {
            top.next_child += 1;
            let grandchildren = children(child)?;
            path.push(Frame {
                node: child,
                children: grandchildren,
                next_child: 0,
                any_viable: false,
            });
            continue;
        } else {
            top.any_viable
        };

        let done = path.pop().expect("`top` was on the path");
        if is_viable {
            viable.insert(done.node);
        }
        match path.last_mut() {
            Some(parent) => parent.any_viable |= is_viable,
            None => return Ok(viable),
        }
    }
}

/// The specification's `get_filtered_node_tree` (gloas `fork-choice.md`,
/// modified): [`filter_node_tree_with`] from the justified root's PENDING
/// node, over [`get_node_children`] on the whole block index.
///
/// **A reference, not the node's head computation**: [`get_node_children`]
/// decodes a block per node. [`walk_head`] filters the same tree from the
/// payload links. The fork-choice fixture harness reads this for
/// `viable_for_head_roots_and_weights`, and [`gloas_get_head`] descends
/// through it.
pub fn get_filtered_node_tree(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    config: &Config,
) -> Result<HashSet<ForkChoiceNode>> {
    let base = read_justified_checkpoint(store)?.root;
    if !index.contains_key(&base) {
        return Err(Error::SpecAssert("block_root in store.blocks"));
    }
    filter_node_tree_with(
        ForkChoiceNode {
            root: base,
            payload_status: PayloadStatus::Pending,
        },
        |node| get_node_children(store, index, node),
        |root| is_viable_leaf(store, index, root, config),
    )
}

/// The head when no node is viable: gloas's `get_head` returns the justified
/// root's EMPTY node rather than its PENDING one (consensus-specs #5509), so a
/// PENDING head is never reported. A pre-gloas justified block, under either
/// rules, is the single FULL node this crate models it as; before gloas that
/// is also what the walk reached when nothing was viable.
fn head_without_viable_nodes(tree: PayloadTree, justified_root: Root) -> Result<ForkChoiceNode> {
    let payload_status = if tree.link(justified_root)?.is_gloas() {
        PayloadStatus::Empty
    } else {
        PayloadStatus::Full
    };
    Ok(ForkChoiceNode {
        root: justified_root,
        payload_status,
    })
}

/// Checks that `justified_root`, the head every head computation falls back
/// to when no leaf is viable ([`walk_head`], [`compute_head`],
/// [`gloas_get_head`]), is on the weak subjectivity checkpoint's chain while
/// fork choice holds the chain to it ([`enforced_weak_subjectivity`]).
///
/// The leaf filter ([`is_viable_leaf`]) keeps every head off that chain
/// from being picked, but a justified checkpoint off it (a resumed
/// directory's, or one a block before the checkpoint's epoch justified)
/// leaves every leaf below it unviable, and the fallback would then report
/// the justified root itself. On the chain means, for a root at or after the
/// checkpoint epoch's first slot, that its checkpoint block at that epoch is
/// the checkpoint's root; for an earlier one, once the checkpoint's block is
/// indexed, that it is that block's ancestor at its own slot (one past the
/// block finds the block itself there, never that root). An earlier root is
/// not judged before that block arrives, as [`is_viable_leaf`] does not
/// judge an earlier leaf then either.
///
/// A root off the chain is an error rather than a head: the node keeps the
/// head it has instead of reporting one the checkpoint contradicts.
fn verify_fallback_head_weak_subjectivity(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    justified_root: Root,
) -> Result<()> {
    let Some((ws, ws_slot)) =
        enforced_weak_subjectivity(store, &read_finalized_checkpoint(store)?)?
    else {
        return Ok(());
    };
    let &(justified_slot, _) = index
        .get(&justified_root)
        .ok_or(Error::SpecAssert("block_root in store.blocks"))?;
    if justified_slot >= ws_slot {
        return verify(
            get_checkpoint_block(index, justified_root, ws.epoch)? == ws.root,
            "with no viable leaf, the justified root's checkpoint block at the weak subjectivity \
             epoch is weak_subjectivity_checkpoint.root",
        );
    }
    if index.contains_key(&ws.root) {
        return verify(
            get_ancestor(index, ws.root, justified_slot)? == justified_root,
            "with no viable leaf, the justified root leads to weak_subjectivity_checkpoint.root",
        );
    }
    Ok(())
}

/// The pre-gloas LMD GHOST head: starting from the justified checkpoint,
/// repeatedly step to the child with the greatest weight until a leaf is
/// reached.
///
/// **A reference, not the node's head computation.** [`get_head_node`] runs
/// [`walk_head`] for every fork, and on a pre-gloas tree the two agree; this
/// is kept, public, as the independent [`compute_weights`] algorithm the walk
/// is tested against (the fork-choice fixture harness and the randomized
/// differential test both call it).
///
/// The children scan in the loop below reads `blocks`, [`get_filtered_block_tree`]'s
/// already-filtered, already in-memory result, not [`Store::block_index`]
/// itself: it is the specification's own whole-`Dict` scan, kept literal here
/// because this is the reference, and it never costs a backend round trip.
///
/// Takes `&Store` rather than `&mut Store`: nothing here records the head it
/// finds. No node code calls it; only tests do.
///
/// Takes `index` rather than building it, matching [`get_filtered_block_tree`]
/// and [`compute_weights`], which this hands the same one to.
pub fn compute_head(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    config: &Config,
) -> Result<Root> {
    let blocks = get_filtered_block_tree(store, index, config)?;
    // Every candidate's weight at once: see `compute_weights` for why the
    // specification's per-root `get_weight` is not what the descent calls.
    let weights = compute_weights(store, index, config)?;
    let mut head = read_justified_checkpoint(store)?.root;
    if blocks.is_empty() {
        verify_fallback_head_weak_subjectivity(store, index, head)?;
    }
    loop {
        let children: Vec<Root> = blocks
            .iter()
            .filter(|&(_, &(_, parent_root))| parent_root == head)
            .map(|(&root, _)| root)
            .collect();
        if children.is_empty() {
            break;
        }

        // Sort by latest attesting balance with ties broken lexicographically,
        // favoring the higher root: pairing the weight with the root itself as
        // the sort key gives exactly that, and `Root`'s derived `Ord` compares
        // its bytes in order, matching Python's default comparison of a
        // `bytes` root.
        let mut ranked = Vec::with_capacity(children.len());
        for root in children {
            ranked.push((weights.get(&root).copied().unwrap_or_default(), root));
        }
        head = ranked
            .into_iter()
            .max()
            .expect("children is non-empty, checked above")
            .1;
    }

    Ok(head)
}

// ---------------------------------------------------------------------------
// The head computation: one bottom-up walk for every fork
// ---------------------------------------------------------------------------
//
// One weight table and one descent serve both kinds of block. Every block is
// a `PENDING` node with two payload nodes under it (`EMPTY`, and `FULL` once
// its payload is verified), and a child block hangs off whichever of those its
// bid says it builds on. A pre-gloas block is the degenerate case: its only
// payload node is `FULL` (its payload ran inside the block), and every child
// builds on it. That is the fulu-to-gloas rule this crate decided on, stated
// once, in [`BlockPayloadLink`], instead of being repeated in a second head
// algorithm.
//
// # Why one pass over the votes gives the specification's weight
//
// The specification's `get_attestation_score(node)` adds the balance of every
// vote whose supported node `is_ancestor` of `node` matches: the chain from
// the supported node up through `get_ancestor`, where the wildcard `PENDING`
// ancestor matches either payload branch.
//
// Follow that chain from a vote's supported node `S = (r, s)`. `get_ancestor`
// at the slot of `node.root` returns `S` itself while `r`'s slot is at or
// below it, so `S` matches `node` exactly when `node.root == r` and either the
// statuses agree or `node` is `PENDING`. When `r`'s slot is above it, the
// descent replaces `S` by `(parent(r), status of r's parent payload)` and
// asks again. So the nodes a vote counts for are exactly those on this chain,
// in the node tree of the section above:
//
// ```text
//   S = (r, s)  ->  PENDING(r)  ->  (parent(r), ps(r))  ->  PENDING(parent(r)) -> ...
// ```
//
// where `ps(r)` is `get_parent_payload_status` of `r`, the first arrow exists
// only for `s` of `EMPTY` or `FULL`, and `PENDING(r)` is the last node of `r`
// on the chain (a vote for `PENDING(r)` counts for no `EMPTY` or `FULL` node of
// `r`, since the statuses differ and `node` is not the wildcard). The score of
// a node is therefore the sum, over the votes whose chain contains it, of the
// voter's balance; adding each vote at `S` and folding every node's total into
// the next node on its chain, children before parents, computes that sum for
// every node at once. `compute_weights` does the same for the pre-gloas tree,
// where the chain is the block chain.
//
// Children before parents needs a topological order, and processing blocks
// from the highest slot down gives one: a parent is at a strictly earlier
// slot, and a block's own `EMPTY` and `FULL` nodes are complete before its
// `PENDING` node reads them, since everything folded into them comes from a
// later slot.
//
// The proposer boost is the same sum with one extra voter at `PENDING(boost)`:
// `is_ancestor(PENDING(boost), node)` holds for exactly the nodes on that
// node's chain. It cannot be folded with the votes, because whether it applies
// depends on the parent's attestation score, which the fold produces; it is
// added along the chain afterwards.

/// How a head computation reads a block's payload dimension.
///
/// From `GLOAS_FORK_EPOCH` on, every block's payload dimension is read from
/// its [`BlockPayloadLink`]. Before it, no payload dimension exists: every
/// block is a single `FULL` node, whatever its bytes are, exactly as the
/// pre-gloas head algorithm treated it. Reading the links would change
/// nothing on a real chain (a gloas block cannot exist before the fork epoch),
/// but a store holding one anyway must give the answer the pre-gloas rules
/// give, so the rules, not the block, decide.
#[derive(Clone, Copy)]
struct PayloadTree<'a> {
    store: &'a Store,
    rules: ForkRules,
}

impl PayloadTree<'_> {
    /// `root`'s payload link under this tree's rules.
    fn link(&self, root: Root) -> Result<BlockPayloadLink> {
        match self.rules {
            ForkRules::PreGloas => Ok(self.rules.payload_link(None)),
            ForkRules::Gloas => block_payload_link(self.store, root)?
                .ok_or(Error::SpecAssert("root in store.blocks")),
        }
    }

    /// Which of its parent's payload branches `root` builds on.
    fn parent_status(&self, root: Root) -> Result<PayloadStatus> {
        self.link(root)?
            .parent_status()
            .ok_or(Error::SpecAssert("block.parent_root in store.blocks"))
    }
}

/// Every node's LMD GHOST weight, from one pass over the votes and one over the
/// blocks; see the section documentation above for why this equals the
/// specification's per-node `get_weight`.
///
/// Two producers fill the same table. The head walk reads
/// [`cached_node_weights`], whose vote weights the store keeps current as votes
/// arrive, so a head computation costs the blocks in the window and not the
/// voters. [`compute_node_weights`] tallies them from every latest message on
/// each call; it is kept as the reference the cached path is tested against.
/// The rest of this paragraph describes the tally's cost.
///
/// Work is proportional to the number of latest messages plus the number of
/// indexed blocks at or above the finalized block (times two lookups each),
/// which is the unfinalized window, not the history since the anchor (see
/// [`compute_node_weights`]'s bound), against the specification's
/// messages times candidate nodes, each with block decodes along the ancestor
/// walk. Once the payload links are recorded, the only decodes left are the
/// equivocation scan under a weak previous-slot parent and the one-time
/// derivation of a link that was never recorded (after a restart); see
/// `docs/spec_deviations.md`.
///
/// A vote for a block no longer in `index` is dropped rather than raising, the
/// tolerance [`compute_weights`] documents; a missing `block_timeliness` entry
/// reads as not timely, the one [`should_apply_proposer_boost`] documents.
#[derive(Debug)]
pub struct NodeWeights {
    rules: ForkRules,
    current_slot: Slot,
    weights: HashMap<ForkChoiceNode, Gwei>,
}

/// Equal when every node weighs the same under the same rules and slot: a
/// node absent from one table and present with `0` in the other is the same
/// weight, since [`NodeWeights::raw`] reads absence as `0`. What the tests
/// compare [`cached_node_weights`] with [`compute_node_weights`] by.
impl PartialEq for NodeWeights {
    fn eq(&self, other: &Self) -> bool {
        let nonzero = |weights: &NodeWeights| -> HashMap<ForkChoiceNode, Gwei> {
            weights
                .weights
                .iter()
                .filter(|&(_, &weight)| weight != 0)
                .map(|(&node, &weight)| (node, weight))
                .collect()
        };
        self.rules == other.rules
            && self.current_slot == other.current_slot
            && nonzero(self) == nonzero(other)
    }
}

impl NodeWeights {
    /// `node`'s weight, `block_slot` being its block's slot.
    ///
    /// Under gloas rules a `EMPTY` or `FULL` node of the previous slot's block
    /// weighs `0`: its votes are still arriving, so only the tiebreaker
    /// decides between the two (`is_previous_slot_payload_decision`). The
    /// pre-gloas rules have no such node.
    pub fn weight(&self, node: ForkChoiceNode, block_slot: Slot) -> Gwei {
        if self.rules == ForkRules::Gloas
            && is_payload_decision_at(block_slot, node.payload_status, self.current_slot)
        {
            return 0;
        }
        self.raw(node)
    }

    /// `node`'s weight before the previous-slot rule, the value the votes and
    /// the boost add up to.
    fn raw(&self, node: ForkChoiceNode) -> Gwei {
        self.weights.get(&node).copied().unwrap_or_default()
    }

    fn set(&mut self, node: ForkChoiceNode, weight: Gwei) {
        self.weights.insert(node, weight);
    }

    fn add(&mut self, node: ForkChoiceNode, amount: Gwei) {
        let entry = self.weights.entry(node).or_default();
        *entry = entry.saturating_add(amount);
    }
}

/// The node a block's own `PENDING` total is folded into: the parent block's
/// payload node that this block builds on.
fn parent_node(parent_root: Root, parent_status: PayloadStatus) -> ForkChoiceNode {
    ForkChoiceNode {
        root: parent_root,
        payload_status: parent_status,
    }
}

/// Whether the proposer boost on `boost_root` can reach a node the head
/// descent compares: whether `boost_root` is `justified_root` or a block under
/// it in `index`.
///
/// The boost adds weight to the boosted block and its ancestors only, and the
/// descent compares only blocks under the justified root, so a boosted block
/// outside that subtree changes no comparison, whatever the gloas gate would
/// answer. Such a block can hold the boost: the boost rule asks only that it
/// share the pre-import head's shuffling dependent root, which can sit below
/// the justified block, and a finalization advance later in the same slot can
/// leave it off the finalized chain, its parent pruned from `index`. Skipping
/// it keeps the gate from reading that parent, which would raise and fail the
/// head computation until the next slot clears the boost. A boosted block
/// whose own row is gone (`invalidate_subtree`) is skipped the same way.
///
/// A justified root missing from `index` answers `true`, leaving the boost to
/// its own rules: on a consistent store the justified block sits at or above
/// the finalized one and keeps its row, and the descent could not start from
/// it anyway.
fn boost_reaches_the_descent(
    index: &HashMap<Root, (Slot, Root)>,
    justified_root: Root,
    boost_root: Root,
) -> bool {
    let Some(&(justified_slot, _)) = index.get(&justified_root) else {
        return true;
    };
    get_ancestor_or_missing(index, boost_root, justified_slot) == Ok(justified_root)
}

/// The lowest slot [`compute_node_weights`] weighs: the least of the finalized
/// block's slot, the justified block's slot and, when a proposer boost root is
/// set and indexed, its parent's slot. All three come from `index`.
///
/// A root that is not indexed gives `0` for the finalized and justified
/// blocks, which weighs everything. Why each term is there, and why the least
/// is the finalized block's slot on a live node, is argued once, in
/// [`compute_node_weights`]'s `# The bound` section.
///
/// The Fast Confirmation Rule reads the cached weights over the same window,
/// which holds every block it scores (all at or above the finalized one), and
/// which the head's own read has just shown readable.
pub(crate) fn walk_bound(store: &Store, index: &HashMap<Root, (Slot, Root)>) -> Result<Slot> {
    let slot_of = |root: Root| index.get(&root).map_or(0, |&(slot, _)| slot);
    let mut bound = slot_of(read_finalized_checkpoint(store)?.root)
        .min(slot_of(read_justified_checkpoint(store)?.root));
    let boost_root = store.proposer_boost_root();
    if let Some(&(_, parent_root)) = index.get(&boost_root)
        && let Some(&(parent_slot, _)) = index.get(&parent_root)
    {
        bound = bound.min(parent_slot);
    }
    Ok(bound)
}

/// [`NodeWeights`] for `rules`, on the block tree `index`.
///
/// **A reference, not the node's head computation.** [`walk_head`] reads
/// [`cached_node_weights`], which gives the same table from the store's cached
/// vote weights instead of this pass over every latest message. This tally is
/// kept, public, as what that cache is tested against: on random trees, as
/// votes, blocks and equivocations arrive, and at every `head` check of every
/// fork-choice fixture.
///
/// `rules` selects the two fork-dependent rules: how a block's payload
/// dimension is read (see [`PayloadTree`]) and whether the proposer boost is
/// gated by `should_apply_proposer_boost` (gloas) or applies whenever a boost
/// root is set (pre-gloas). Under either, a boosted block outside the justified
/// subtree gets no boost at all; see [`boost_reaches_the_descent`].
///
/// # The bound
///
/// Vote placement, the fold and the boost chain all stop at [`walk_bound`]'s
/// slot: a block below it gets no weight and is never read, so a head
/// computation covers the unfinalized window, not the history since the
/// anchor. (Finality pruning drops the index rows below the finalized block's
/// own slot, so on a live node the index already starts there; the bound
/// holds the walk to that window whatever the index still keeps below it,
/// such as the rows of a prune skipped for a finalized root with no block
/// entry.) The bound is the least of the finalized block's slot, the
/// justified block's slot and the boosted block's parent's slot, and it
/// changes no answer the head reads, whichever of the three is least:
/// - The descent compares only descendants of the justified root, so every
///   node it weighs is at or above the justified block's slot, hence at or
///   above the bound.
/// - A vote for a block below the bound supports only nodes at or below that
///   block, since a vote counts for the nodes on its chain toward the root, so
///   it adds nothing to a node at or above the bound.
/// - The boost chain from a block adds to that block's ancestors, and it is
///   walked down to the bound, so every node at or above the bound gets what
///   the specification gives it. The gloas gate reads only the boosted block's
///   parent's score, and that parent is at or above the bound by
///   construction.
///
/// On a live node the least of the three is the finalized block's slot: the
/// justified block is at or above it, and a boost applies only to a block
/// under the justified root (a current-slot block, so never that root itself),
/// whose parent is therefore at or above the justified block too. That is
/// what keeps the walk to the unfinalized window.
///
/// The weight of a node below the bound is not computed, and reads as `0`.
pub fn compute_node_weights(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    config: &Config,
    committees: &CommitteeCache,
    rules: ForkRules,
) -> Result<NodeWeights> {
    let tree = PayloadTree { store, rules };
    // The vote loop, the boost score and the gloas boost gate all read the
    // justified checkpoint's snapshot, so a head walk reads no justified state:
    // on a hit (the usual case, since import builds it) not even a lookup of
    // one. The gate's committees come from the head and parent *block* states.
    let balances = justified_balances(store, config)?;
    let bound = walk_bound(store, index)?;
    let in_window = |root: &Root| index.get(root).is_some_and(|&(slot, _)| slot >= bound);

    // Votes, summed by what determines the node they support. Nothing that
    // reads the store's own scratch may run inside the closure: see
    // `for_each_non_equivocating_latest_message` for why asking it per voter
    // from in here would deadlock, and a payload link is such a read.
    let mut votes: HashMap<(Root, Slot, bool), Gwei> = HashMap::new();
    store.for_each_non_equivocating_latest_message(|validator_index, message| {
        // An index past the snapshot is a validator that did not exist at the
        // justified checkpoint, and an inactive or slashed one is zero in it:
        // both are a skip rather than an error, as is a zero balance, which
        // adds nothing either way.
        let balance = balances.get(validator_index);
        if balance == 0 {
            return;
        }
        let entry = votes
            .entry((message.root, message.slot, message.payload_present))
            .or_default();
        *entry = entry.saturating_add(balance);
    });

    let mut weights = NodeWeights {
        rules,
        current_slot: read_current_slot(store, config)?,
        weights: HashMap::new(),
    };
    for ((root, message_slot, payload_present), balance) in votes {
        let Some(&(block_slot, _)) = index.get(&root) else {
            continue;
        };
        if block_slot < bound {
            continue;
        }
        // `get_supported_node`: a vote made after its block's own slot names
        // one of the block's payload branches, and a pre-gloas block has only
        // the full one.
        let payload_status = if block_slot < message_slot {
            if !tree.link(root)?.is_gloas() || payload_present {
                PayloadStatus::Full
            } else {
                PayloadStatus::Empty
            }
        } else {
            PayloadStatus::Pending
        };
        weights.add(
            ForkChoiceNode {
                root,
                payload_status,
            },
            balance,
        );
    }

    // Fold, highest slot first. A block's total is its own votes plus what its
    // two payload nodes gathered from later blocks; it then moves into the
    // payload node of its parent that it builds on.
    let mut blocks: Vec<(Slot, Root, Root)> = index
        .iter()
        .filter(|&(_, &(slot, _))| slot >= bound)
        .map(|(root, (slot, parent_root))| (*slot, *root, *parent_root))
        .collect();
    blocks.sort_unstable_by_key(|block| std::cmp::Reverse(block.0));
    for &(_slot, root, parent_root) in &blocks {
        let pending = ForkChoiceNode {
            root,
            payload_status: PayloadStatus::Pending,
        };
        let total = [
            pending,
            ForkChoiceNode {
                root,
                payload_status: PayloadStatus::Empty,
            },
            ForkChoiceNode {
                root,
                payload_status: PayloadStatus::Full,
            },
        ]
        .into_iter()
        .fold(0, |sum: Gwei, node| sum.saturating_add(weights.raw(node)));
        if total == 0 {
            continue;
        }
        weights.set(pending, total);
        // Only into a parent that is still indexed and at or above the bound:
        // the finalized block's own parent is below it, and the anchor's is
        // below the retained window; there is nothing there to weigh.
        if in_window(&parent_root) {
            let parent_status = tree.parent_status(root)?;
            weights.add(parent_node(parent_root, parent_status), total);
        }
    }

    add_proposer_boost(
        store,
        index,
        config,
        committees,
        rules,
        &balances,
        bound,
        &mut weights,
    )?;
    Ok(weights)
}

/// The proposer boost, added to `weights` that hold the vote weights alone:
/// the last step of [`compute_node_weights`], shared with
/// [`cached_node_weights`], which reads the vote weights from the store's
/// cache instead of tallying them. The boost depends on the clock (it moves
/// every slot) and, under gloas, on the boosted block's parent's score, so it
/// is never cached.
///
/// Gloas asks `should_apply_proposer_boost`, fed the parent's score from
/// `weights`; before gloas the boost applies whenever a boost root is set and
/// still indexed, the tolerance `compute_weights` documents. Neither runs for a
/// boosted block outside the justified subtree, which no node the descent
/// compares would gain from. The chain stops at `bound`, for the reasons
/// [`compute_node_weights`]' `# The bound` section gives.
#[allow(clippy::too_many_arguments)]
fn add_proposer_boost(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    config: &Config,
    committees: &CommitteeCache,
    rules: ForkRules,
    balances: &JustifiedBalances,
    bound: Slot,
    weights: &mut NodeWeights,
) -> Result<()> {
    let tree = PayloadTree { store, rules };
    let in_window = |root: &Root| index.get(root).is_some_and(|&(slot, _)| slot >= bound);
    let boost_root = store.proposer_boost_root();
    let justified_root = read_justified_checkpoint(store)?.root;
    let boost_applies = boost_reaches_the_descent(index, justified_root, boost_root)
        && match rules {
            ForkRules::PreGloas => !boost_root.is_zero() && in_window(&boost_root),
            ForkRules::Gloas => should_apply_proposer_boost_with(
                store,
                config,
                committees,
                index,
                balances,
                |parent| {
                    Ok(weights.raw(ForkChoiceNode {
                        root: parent,
                        payload_status: PayloadStatus::Pending,
                    }))
                },
            )?,
        };
    if boost_applies {
        let proposer_score = get_proposer_score(store, config)?;
        let mut root = boost_root;
        loop {
            weights.add(
                ForkChoiceNode {
                    root,
                    payload_status: PayloadStatus::Pending,
                },
                proposer_score,
            );
            let Some(&(_, parent_root)) = index.get(&root) else {
                break;
            };
            if !in_window(&parent_root) {
                break;
            }
            let parent_status = tree.parent_status(root)?;
            weights.add(parent_node(parent_root, parent_status), proposer_score);
            root = parent_root;
        }
    }
    Ok(())
}

/// [`compute_node_weights`]' answer, with the vote weights read from the
/// store's cached fork-choice weights ([`Store::proto_array_weights`]) instead
/// of tallied from every latest message: the head walk's weights.
///
/// The cache moves a validator's weight when its vote arrives
/// ([`update_latest_messages`] is one batch), so a head computation no longer
/// pays a pass over every voter. What depends on the clock stays here: the
/// boost ([`add_proposer_boost`], the same code the reference runs) and the
/// previous-slot rule ([`NodeWeights::weight`]). The tests hold this equal to
/// [`compute_node_weights`] on random trees, on every fork-choice fixture's
/// `head` check, and as votes, blocks and equivocations arrive.
///
/// Under the gloas rules the cache places votes and weight by each block's
/// payload link, so the links of the blocks at or above the bound are
/// recorded first (decoding a block only after a restart lost its link, as
/// the tally did on first use). A block whose link cannot be derived fails the
/// computation only where the tally would: when something at or above the
/// bound needs that link, and then with the derivation's own error.
pub fn cached_node_weights(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    config: &Config,
    committees: &CommitteeCache,
    rules: ForkRules,
) -> Result<NodeWeights> {
    let balances = justified_balances(store, config)?;
    let bound = walk_bound(store, index)?;
    let mut link_errors: HashMap<Root, Error> = HashMap::new();
    let weight_rules = match rules {
        ForkRules::PreGloas => WeightRules::PreGloas,
        ForkRules::Gloas => {
            for (&root, &(slot, _)) in index {
                if slot >= bound
                    && let Err(err) = ensure_payload_link(store, root)
                {
                    link_errors.insert(root, err);
                }
            }
            WeightRules::Gloas
        }
    };
    let weights = store
        .try_proto_array_weights(index, &balances, bound, weight_rules)
        .map_err(unreadable_index)?
        .map_err(|err| match err {
            ProtoArrayError::MissingLink(root) => link_errors
                .remove(&root)
                .unwrap_or(Error::SpecAssert("root in store.blocks")),
            ProtoArrayError::MissingParentStatus(_) => {
                Error::SpecAssert("block.parent_root in store.blocks")
            }
        })?;
    let mut weights = NodeWeights {
        rules,
        current_slot: read_current_slot(store, config)?,
        weights,
    };
    add_proposer_boost(
        store,
        index,
        config,
        committees,
        rules,
        &balances,
        bound,
        &mut weights,
    )?;
    Ok(weights)
}

/// The nodes directly under `node` in the payload-aware tree, for the head
/// walk's filter and descent: [`get_node_children`], answered from
/// `children_of` (the block index's parent-to-children map) and the payload
/// links instead of decoding every block it touches.
fn walk_children(
    tree: PayloadTree,
    children_of: &HashMap<Root, Vec<Root>>,
    node: ForkChoiceNode,
) -> Result<Vec<ForkChoiceNode>> {
    if node.payload_status == PayloadStatus::Pending {
        if !tree.link(node.root)?.is_gloas() {
            return Ok(vec![ForkChoiceNode {
                root: node.root,
                payload_status: PayloadStatus::Full,
            }]);
        }
        let mut children = vec![ForkChoiceNode {
            root: node.root,
            payload_status: PayloadStatus::Empty,
        }];
        if tree.store.has_verified_payload(&node.root) {
            children.push(ForkChoiceNode {
                root: node.root,
                payload_status: PayloadStatus::Full,
            });
        }
        return Ok(children);
    }
    let mut children = Vec::new();
    for &child in children_of.get(&node.root).into_iter().flatten() {
        if tree.parent_status(child)? == node.payload_status {
            children.push(ForkChoiceNode {
                root: child,
                payload_status: PayloadStatus::Pending,
            });
        }
    }
    Ok(children)
}

/// The LMD GHOST head as a [`ForkChoiceNode`], for `rules`: the descent from
/// the justified checkpoint that both [`compute_head`] and [`gloas_get_head`]
/// perform, over the one weight table of [`cached_node_weights`].
///
/// At every step the heaviest child wins, ties going to the higher root and
/// then to [`get_payload_status_tiebreaker`], the key gloas's `get_head` sorts
/// by. Before gloas a step has one payload node and siblings always differ by
/// root, so neither of the last two keys can decide, and the answer is the
/// pre-gloas head, reported as `(root, Full)`.
///
/// The candidates are the viable nodes of [`filter_node_tree_with`]
/// (consensus-specs #5509), filtered over the payload-aware tree: before gloas
/// that is the block filter, and from gloas on a payload variant whose own
/// branch is unviable is skipped even when its block's other variant is not.
///
/// Takes `index` rather than building it, like [`get_filtered_block_tree`]:
/// [`on_block`] already holds one.
fn walk_head(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    config: &Config,
    committees: &CommitteeCache,
    rules: ForkRules,
) -> Result<ForkChoiceNode> {
    let tree = PayloadTree { store, rules };
    let justified_root = read_justified_checkpoint(store)?.root;
    // The filter's own assertion, first, as the block filter did: an
    // invalidated justified checkpoint fails the head here.
    if !index.contains_key(&justified_root) {
        return Err(Error::SpecAssert("block_root in store.blocks"));
    }
    // Before the filter: under gloas this records the payload links it reads.
    let weights = cached_node_weights(store, index, config, committees, rules)?;
    let current_slot = read_current_slot(store, config)?;

    let mut children_of: HashMap<Root, Vec<Root>> = HashMap::new();
    for (&root, &(_, parent_root)) in index {
        children_of.entry(parent_root).or_default().push(root);
    }
    let block_entry = |root: Root| index.get(&root).copied();

    // The viable nodes (consensus-specs #5509): each payload variant is
    // filtered on its own, so the descent never steps onto a variant whose
    // branch ends only in unviable leaves.
    let mut head = ForkChoiceNode {
        root: justified_root,
        payload_status: PayloadStatus::Pending,
    };
    let viable = filter_node_tree_with(
        head,
        |node| walk_children(tree, &children_of, node),
        |root| is_viable_leaf(store, index, root, config),
    )?;
    if viable.is_empty() {
        verify_fallback_head_weak_subjectivity(store, index, justified_root)?;
        return head_without_viable_nodes(tree, justified_root);
    }
    loop {
        let mut children = walk_children(tree, &children_of, head)?;
        children.retain(|child| viable.contains(child));
        if children.len() <= 1 {
            let Some(only) = children.first() else {
                return Ok(head);
            };
            head = *only;
            continue;
        }

        let mut best: Option<((Gwei, Root, u8), ForkChoiceNode)> = None;
        for child in children {
            let (block_slot, _) =
                block_entry(child.root).ok_or(Error::SpecAssert("node.root in store.blocks"))?;
            let tiebreak = match rules {
                ForkRules::Gloas => payload_status_tiebreaker_with(
                    store,
                    child,
                    current_slot,
                    |root| Ok(block_entry(root)),
                    proposer_parent_is_full_from_link,
                )?,
                ForkRules::PreGloas => child.payload_status as u8,
            };
            let key = (weights.weight(child, block_slot), child.root, tiebreak);
            if best.is_none_or(|(best_key, _)| key > best_key) {
                best = Some((key, child));
            }
        }
        head = best.expect("more than one child, checked above").1;
    }
}

/// The LMD GHOST head as a full [`ForkChoiceNode`] rather than just a root,
/// from the one bottom-up walk ([`cached_node_weights`] and the descent over
/// it) that serves every fork.
///
/// The current slot's own fork, via [`Config::fork_at_epoch`], not the head's
/// or the justified checkpoint's, selects the two rules that differ by fork
/// (see [`walk_head`]): from `GLOAS_FORK_EPOCH` on, blocks carry the payload
/// dimension their bids give them and the proposer boost is gated by
/// `should_apply_proposer_boost`, so the payload-aware rules take over as soon
/// as the chain could hold a gloas block at all, rather than waiting for a
/// block, or justification, to actually reach one. Before that epoch every
/// block is a single full node and the boost applies whenever it is set,
/// which is the head algorithm every pre-gloas fork uses.
///
/// [`gloas_get_head`] is the spec-literal algorithm this walk replaced, and
/// [`compute_head`] the [`compute_weights`] fold kept as the pre-gloas
/// reference. Neither is on the node's path any more: they are the references
/// its tests compare it with, at every `head` check of every fork-choice
/// fixture and on randomized trees.
///
/// A pre-gloas block has no payload dimension of its own: this crate treats
/// it as a single-variant node whose status is always
/// [`PayloadStatus::Full`] (its payload ran inside the block, with no
/// separate reveal to attest to), so a pre-gloas head is reported as
/// `(root, Full)` rather than `Pending`. That is a decided rule, not
/// something the specification states: gloas's own `fork-choice.md` only
/// ever describes a gloas-anchored `Store` and says nothing about a
/// pre-gloas parent, or a mixed tree that still has one in it (see
/// [`gloas_bid`]'s own doc for the matching gap one level down, at a single
/// block's own parent, and the module documentation's "Gloas: payload-aware
/// fork choice" section for the rule in full). consensus-specs PR
/// ethereum/consensus-specs#5125 (open, unmerged as of this writing) answers
/// a pre-gloas parent with the existing `PENDING` status instead of a new
/// one; our FULL rule differs from it. Adopt PENDING here if that PR lands.
///
/// Committees are read through the store's shared [`Store::committee_cache`],
/// the cache `on_block` and the gossip checks use: gloas's boost gate reads
/// the committees of a weak parent's slot, and this runs every slot, so a
/// cache of its own would recompute every committee on every call.
pub fn get_head_node(store: &Store, config: &Config) -> Result<ForkChoiceNode> {
    get_head_node_with_index(store, config, &read_block_index(store)?)
}

/// [`get_head_node`] over an `index` the caller built
/// ([`Store::block_index`]), so a caller that needs the index again afterwards
/// (the Fast Confirmation Rule, run right after the head) scans `LiveChain`
/// once.
pub fn get_head_node_with_index(
    store: &Store,
    config: &Config,
    index: &HashMap<Root, (Slot, Root)>,
) -> Result<ForkChoiceNode> {
    let current_slot = read_current_slot(store, config)?;
    let rules = ForkRules::of(config.fork_at_epoch(compute_epoch_at_slot(current_slot)));
    let committees = store.committee_cache();
    walk_head(store, index, config, &committees, rules)
}

/// [`get_head_node`], recorded as the store's own head.
///
/// Takes `&mut Store`, unlike most functions in this file: it records the head
/// it just found through
/// [`Store::update_checkpoints`](ethlambda_storage::Store::update_checkpoints),
/// the head-and-checkpoint writer both chains share, so a restarted node has
/// something to answer from immediately rather than replaying this whole walk
/// on its first tick. That writer also keeps the canonical `BlockRoots` index
/// in step with the branch fork choice just picked.
///
/// The head node's payload status is recorded too ([`Store::head_payload_status`]):
/// the root alone cannot say which payload branch of a gloas block was picked.
///
/// Written unconditionally on every call, not only when the head changes: a
/// value written once and then left alone is a second source of truth a bug
/// can let drift, and the write is one small metadata row plus an index diff
/// that is empty whenever the head did not move, set against a whole weighted
/// tree walk.
pub fn get_head(store: &mut Store, config: &Config) -> Result<Root> {
    let index = read_block_index(store)?;
    get_head_with_index(store, config, &index)
}

/// [`get_head`] over an `index` the caller built; see
/// [`get_head_node_with_index`].
pub fn get_head_with_index(
    store: &mut Store,
    config: &Config,
    index: &HashMap<Root, (Slot, Root)>,
) -> Result<Root> {
    let head = get_head_node_with_index(store, config, index)?;
    // Recorded with its root, so a reader can tell which head the status is
    // for whichever of the two writes it sees first.
    store.set_head_payload_status(head.root, head.payload_status);
    store
        .update_checkpoints(ForkCheckpoints::head_only(head.root))
        .map_err(unrecorded_checkpoints)?;
    Ok(head.root)
}

/// [`unreadable_state`] for a head or checkpoint update the store refused: a
/// row it reads before writing (a block row between the two heads, the
/// finalized block's) that is missing or does not read back, or a checkpoint
/// whose epoch has no first slot. Nothing was written, so the head and the
/// checkpoints are what they were.
fn unrecorded_checkpoints(err: ethlambda_storage::Error) -> Error {
    error!(%err, "The store did not record the head or its checkpoints");
    Error::SpecAssert("store records its head and checkpoints")
}

// ---------------------------------------------------------------------------
// Checkpoint bookkeeping
// ---------------------------------------------------------------------------

/// Advances `store`'s justified and finalized checkpoints to `justified` and
/// `finalized`, if each is more recent than what is already recorded.
///
/// Justification and finalization only ever move forward: a lower-epoch
/// checkpoint arriving later (as can happen while replaying blocks out of
/// order) must not roll a more advanced view back.
///
/// Fails, with nothing written, when a row it reads does not read back, when
/// the store does not hold the block it would finalize, or when a checkpoint's
/// epoch has no first slot.
pub fn update_checkpoints(
    store: &mut Store,
    justified: Checkpoint,
    finalized: Checkpoint,
) -> Result<()> {
    // Through the same `Store::update_checkpoints` lean advances: an epoch is
    // stored as its own start slot, so the two chains' checkpoints share one
    // row and one writer. The head is passed through unchanged, since this
    // moves only the checkpoints; `get_head` is what moves the head.
    let justified =
        (justified.epoch > read_justified_checkpoint(store)?.epoch).then_some(justified);
    let finalized =
        (finalized.epoch > read_finalized_checkpoint(store)?.epoch).then_some(finalized);
    if justified.is_none() && finalized.is_none() {
        return Ok(());
    }
    let head = store.head().map_err(unreadable_metadata)?;
    let as_stored = |checkpoint: Option<Checkpoint>| {
        checkpoint
            .map(Store::try_beacon_checkpoint_as_stored)
            .transpose()
            .map_err(unrecorded_checkpoints)
    };
    let checkpoints = ForkCheckpoints::new(head, as_stored(justified)?, as_stored(finalized)?);
    store
        .update_checkpoints(checkpoints)
        .map_err(unrecorded_checkpoints)
}

/// What importing a block with post-state checkpoints `justified` and
/// `finalized`, which `pulled_up` are what they would be at the next epoch
/// boundary, moves the store's checkpoints to: [`update_checkpoints`] with the
/// post-state's, [`update_unrealized_checkpoints`] with `pulled_up`, and, when
/// `realize` (a block from an epoch before the clock's), [`update_checkpoints`]
/// with those too, all at once and without writing any of it.
///
/// Each only ever moves to a later epoch, and the first of two at the same
/// epoch stands, as when they are applied one after the other.
fn imported_checkpoint_moves(
    store: &Store,
    (justified, finalized): (Checkpoint, Checkpoint),
    pulled_up: (Checkpoint, Checkpoint),
    realize: bool,
) -> Result<CheckpointMoves> {
    let advance = |held: Checkpoint, reached: [Option<Checkpoint>; 2]| {
        let newest = reached
            .into_iter()
            .flatten()
            .fold(held, |newest, checkpoint| {
                if checkpoint.epoch > newest.epoch {
                    checkpoint
                } else {
                    newest
                }
            });
        (newest.epoch > held.epoch).then_some(newest)
    };
    let (unrealized_justified, unrealized_finalized) = read_unrealized_checkpoints(store)?;
    Ok(CheckpointMoves {
        justified: advance(
            read_justified_checkpoint(store)?,
            [Some(justified), realize.then_some(pulled_up.0)],
        ),
        finalized: advance(
            read_finalized_checkpoint(store)?,
            [Some(finalized), realize.then_some(pulled_up.1)],
        ),
        unrealized_justified: advance(unrealized_justified, [Some(pulled_up.0), None]),
        unrealized_finalized: advance(unrealized_finalized, [Some(pulled_up.1), None]),
    })
}

/// The unrealized-checkpoint counterpart to [`update_checkpoints`].
pub fn update_unrealized_checkpoints(
    store: &mut Store,
    unrealized_justified: Checkpoint,
    unrealized_finalized: Checkpoint,
) -> Result<()> {
    let (justified, finalized) = read_unrealized_checkpoints(store)?;
    store.set_beacon_unrealized_checkpoints(
        (unrealized_justified.epoch > justified.epoch).then_some(unrealized_justified),
        (unrealized_finalized.epoch > finalized.epoch).then_some(unrealized_finalized),
    );
    Ok(())
}

/// `store.unrealized_justified_checkpoint` and
/// `store.unrealized_finalized_checkpoint`.
fn read_unrealized_checkpoints(store: &Store) -> Result<(Checkpoint, Checkpoint)> {
    let justified = store.try_beacon_unrealized_justified_checkpoint();
    let finalized = store.try_beacon_unrealized_finalized_checkpoint();
    Ok((
        justified.map_err(unreadable_metadata)?,
        finalized.map_err(unreadable_metadata)?,
    ))
}

// ---------------------------------------------------------------------------
// Millisecond time helpers
// ---------------------------------------------------------------------------
//
// See the module documentation for how these relate to `Store.time`, which
// stays in seconds throughout.

/// Converts `seconds` to milliseconds, saturating at [`constants::UINT64_MAX`]
/// instead of wrapping.
pub fn seconds_to_milliseconds(seconds: u64) -> u64 {
    seconds.checked_mul(1000).unwrap_or(constants::UINT64_MAX)
}

/// The duration, in milliseconds, that `basis_points` out of
/// [`constants::BASIS_POINTS`] of a slot spans, rounded to the nearest
/// millisecond (half up) since consensus-specs #5756 (v1.7.0-beta.5), which
/// truncated before. The validator client's `SlotClock::offset_into` computes
/// the same and must stay equal to it.
pub fn get_slot_component_duration_ms(basis_points: u64, config: &Config) -> u64 {
    basis_points
        .saturating_mul(config.slot_duration_ms)
        .saturating_add(constants::BASIS_POINTS / 2)
        / constants::BASIS_POINTS
}

/// How far into a slot, in milliseconds, an attestation is due.
///
/// Gloas modifies the function (`fork-choice.md`'s "Modified
/// `get_attestation_due_ms`"): its deadline is the earlier
/// `ATTESTATION_DUE_BPS_GLOAS`, leaving room in the same slot for the payload
/// and payload attestation deadlines that follow.
///
/// Implementation choice, not spec text: the specification's function takes no
/// argument and each fork has its own. `epoch` is how this crate picks the
/// fork's rule, so one function serves both sides of the boundary.
pub fn get_attestation_due_ms(epoch: Epoch, config: &Config) -> u64 {
    let basis_points = match ForkRules::of(config.fork_at_epoch(epoch)) {
        ForkRules::PreGloas => config.attestation_due_bps,
        ForkRules::Gloas => config.attestation_due_bps_gloas,
    };
    get_slot_component_duration_ms(basis_points, config)
}

/// How far into a slot, in milliseconds, a proposer must stop attempting a
/// late-block reorg. Gloas does not modify this deadline.
pub fn get_proposer_reorg_cutoff_ms(config: &Config) -> u64 {
    get_slot_component_duration_ms(config.proposer_reorg_cutoff_bps, config)
}

// ---------------------------------------------------------------------------
// Proposer head and reorg helpers
// ---------------------------------------------------------------------------
//
// The specification marks implementing these as optional, but a proposer
// that skips them simply always builds on `get_head`'s result rather than
// ever reorging out a late block; this module implements them so a validator
// client built on it can make that choice instead of having it made for it.

/// Whether `head_root`'s block arrived after the attestation deadline of the
/// slot it was imported in.
///
/// Gloas widens `store.block_timeliness[root]` to two deadlines (see
/// [`Store::block_timeliness`](ethlambda_storage::Store::block_timeliness));
/// this reads only [`constants::ATTESTATION_TIMELINESS_INDEX`], the one
/// deadline this function ever checked, so its own behaviour is unchanged by
/// that widening.
pub fn is_head_late(store: &Store, head_root: Root) -> Result<bool> {
    let timely = store
        .block_timeliness(&head_root)
        .ok_or(Error::SpecAssert("head_root in store.block_timeliness"))?;
    Ok(!timely[constants::ATTESTATION_TIMELINESS_INDEX])
}

/// Whether `slot` is not the first slot of its epoch, i.e. the proposer
/// shuffling in effect for it cannot change from reorging one slot.
pub fn is_shuffling_stable(slot: Slot) -> bool {
    !slot.is_multiple_of(preset::slots_per_epoch())
}

/// Whether `head_root` and `parent_root` would cast the same FFG vote if
/// either were head, so that reorging one for the other costs nothing on the
/// justification side.
///
/// Unlike [`get_voting_source`], a miss here still raises: only the spec
/// tests reach this function, through `get_proposer_head`/
/// `should_override_forkchoice_update`, neither of which any production path
/// calls yet.
pub fn is_ffg_competitive(store: &Store, head_root: Root, parent_root: Root) -> Result<bool> {
    let unrealized = |root: Root| {
        store
            .try_unrealized_justification(&root)
            .map_err(|err| unreadable_unrealized_justification(root, err))
    };
    let head = unrealized(head_root)?.ok_or(Error::SpecAssert(
        "head_root in store.unrealized_justifications",
    ))?;
    let parent = unrealized(parent_root)?.ok_or(Error::SpecAssert(
        "parent_root in store.unrealized_justifications",
    ))?;
    Ok(head == parent)
}

/// Whether the chain has finalized recently enough that a reorg is still
/// worth risking: reorgs are a liveness optimization, and this bounds how
/// much finality progress they may put at stake to pursue it.
pub fn is_finalization_ok(store: &Store, slot: Slot, config: &Config) -> Result<bool> {
    let epochs_since_finalization =
        compute_epoch_at_slot(slot).saturating_sub(read_finalized_checkpoint(store)?.epoch);
    Ok(epochs_since_finalization <= config.reorg_max_epochs_since_finalization)
}

/// Whether `store.time` is early enough in the current slot that a proposer
/// building now still counts as on time.
pub fn is_proposing_on_time(store: &Store, config: &Config) -> Result<bool> {
    let time_into_slot_ms = read_time_into_slot_ms(store, config)?;
    Ok(time_into_slot_ms <= get_proposer_reorg_cutoff_ms(config))
}

/// Whether `head_root` has few enough votes to be overpowered by the
/// proposer's own boost, i.e. reorging it out would not be fighting an
/// already-decisive lead.
///
/// Counts an equivocating validator's effective balance toward `head_root`'s
/// weight whenever that validator sits in one of the head slot's committees,
/// on top of [`get_attestation_score`]'s own vote-based count. Without this,
/// the weight this reads could only fall as more equivocation evidence
/// arrived (an attester's vote stops counting once it is known to have
/// equivocated), so a head could flip from "weak" to "not weak" to "weak"
/// again as evidence trickled in; adding the equivocators' balance back in
/// keeps the total monotonic, so once a head is not weak it cannot become weak
/// again from something that was already true when it was imported.
///
/// `committees` derives the head slot's committees off `head_root`'s own
/// post-state, per bci's committee cache (`helpers/accessors.rs`), rather than
/// recomputing the shuffling by hand.
pub fn is_head_weak(
    store: &Store,
    head_root: Root,
    config: &Config,
    committees: &CommitteeCache,
) -> Result<bool> {
    let balances = justified_balances(store, config)?;
    let index = read_block_index(store)?;
    let attestation_score = snapshot_attestation_score(store, &index, head_root, &balances)?;
    let &(head_slot, _) = index
        .get(&head_root)
        .ok_or(Error::SpecAssert("head_root in store.blocks"))?;
    is_head_weak_with(
        store,
        head_root,
        head_slot,
        config,
        committees,
        &balances,
        attestation_score,
    )
}

/// [`is_head_weak`], given `head_root`'s [`get_attestation_score`] and its slot
/// instead of computing them.
///
/// The score is the one piece of [`is_head_weak`] that walks every vote, and
/// the head computation already holds it for every node in its weight table,
/// so [`should_apply_proposer_boost_with`] hands it in rather than paying for a
/// second pass over the votes. The slot comes from the same block index, which
/// spares the block decode that
/// [`Store::block_entry`](ethlambda_storage::Store::block_entry) costs on a
/// beacon store.
fn is_head_weak_with(
    store: &Store,
    head_root: Root,
    head_slot: Slot,
    config: &Config,
    committees: &CommitteeCache,
    balances: &JustifiedBalances,
    attestation_score: Gwei,
) -> Result<bool> {
    let reorg_threshold =
        committee_fraction(balances.total_balance(), config.reorg_head_weight_threshold);
    let mut head_weight = attestation_score;

    let head_state = read_state(store, head_root)?
        .ok_or(Error::SpecAssert("head_root in store.block_states"))?;
    let epoch = compute_epoch_at_slot(head_slot);
    let epoch_committees = committees.committees(&head_state, epoch);
    for committee_index in 0..epoch_committees.committees_per_slot() {
        for &validator_index in epoch_committees.committee(head_slot, committee_index)? {
            if store.is_equivocating(validator_index) {
                // The raw effective balance at the justified state: the
                // snapshot's vote weight is zero for a slashed validator, and
                // an equivocator often is.
                head_weight =
                    head_weight.saturating_add(balances.effective_balance(validator_index));
            }
        }
    }

    Ok(head_weight < reorg_threshold)
}

/// Whether `root`'s parent already has enough votes of its own that the
/// missing votes are assigned to it rather than being hoarded elsewhere.
///
/// Takes `root`, not the parent directly: the specification derives
/// `parent_root` from `store.blocks[root].parent_root` inside this function,
/// so a caller (`get_proposer_head`) that already looked up the parent for
/// its own purposes and this function's own lookup cannot disagree about
/// which block that is.
pub fn is_parent_strong(store: &Store, root: Root, config: &Config) -> Result<bool> {
    let balances = justified_balances(store, config)?;
    let parent_threshold = committee_fraction(
        balances.total_balance(),
        config.reorg_parent_weight_threshold,
    );
    let (_, parent_root) =
        read_block_entry(store, root)?.ok_or(Error::SpecAssert("root in store.blocks"))?;
    let index = read_block_index(store)?;
    let parent_weight = snapshot_attestation_score(store, &index, parent_root, &balances)?;
    Ok(parent_weight > parent_threshold)
}

/// Whether `root`'s proposer has published more than one block for its slot.
///
/// The specification scans every known block for one sharing `root`'s slot
/// and proposer. `index` must hold at least every live block at `root`'s
/// slot: the whole [`Store::block_index`], or just
/// [`Store::block_index_at_slot`] for that slot, which the bid gossip rule
/// passes so that an unauthenticated message never costs a full `LiveChain`
/// scan. Either way this answers the slot half with no scan of its own, and
/// pays for [`Store::get_signed_block`] only on the handful of blocks that
/// actually compete at that one slot, not the whole indexed history.
pub fn is_proposer_equivocation(
    store: &Store,
    index: &HashMap<Root, (Slot, Root)>,
    root: Root,
) -> Result<bool> {
    let block = read_block(store, root)?.ok_or(Error::SpecAssert("root in store.blocks"))?;
    let proposer_index = block.proposer_index();
    let slot = block.slot();

    let mut matching_roots = 0usize;
    for (&candidate_root, &(candidate_slot, _)) in index {
        if candidate_slot != slot {
            continue;
        }
        if read_block(store, candidate_root)?
            .is_some_and(|candidate| candidate.proposer_index() == proposer_index)
        {
            matching_roots += 1;
        }
    }

    Ok(matching_roots > 1)
}

/// The block a proposer at `slot` should build on: `head_root`'s parent
/// instead of `head_root` itself, if every reorg condition holds, and
/// `head_root` otherwise.
///
/// *Note*: the ordering of conditions here is the specification's suggested
/// order, not a requirement; an implementation may reorder or short-circuit
/// for performance.
///
/// Fulu (EIP-7917) drops the `shuffling_stable` requirement: `shuffling_stable`
/// is folded into `true` rather than left out of the `&&` chain, which reads
/// the same as the specification's own two near-identical copies of this
/// function without keeping two Rust copies to drift apart. Every fork through
/// fulu shares that one copy. Gloas modifies the function and has no version
/// here, since this node proposes on no gloas slot.
pub fn get_proposer_head(
    store: &Store,
    head_root: Root,
    slot: Slot,
    config: &Config,
    committees: &CommitteeCache,
) -> Result<Root> {
    // Read once and reused for `head_slot`/`parent_root` below and for the
    // fulu gate just after: `Store::block_entry` decodes the same signed
    // block internally on a beacon directory anyway (see its own
    // documentation), so this pays for one decode rather than two.
    let head_block =
        read_block(store, head_root)?.ok_or(Error::SpecAssert("head_root in store.blocks"))?;
    let head_slot = head_block.slot();
    let parent_root = head_block.parent_root();
    let (parent_slot, _) = read_block_entry(store, parent_root)?
        .ok_or(Error::SpecAssert("parent_root in store.blocks"))?;

    // Only re-org the head block if it arrived later than the attestation
    // deadline.
    let head_late = is_head_late(store, head_root)?;
    // Do not re-org on an epoch boundary where the proposer shuffling could
    // change. [Modified in Fulu:EIP7917] The proposer lookahead fixes
    // assignments before the epoch boundary, so this is no longer a
    // requirement once the head being reorged is itself a fulu-or-later
    // block. Read off `head_block`'s own fork rather than
    // `Config::fork_at_epoch`: the config's schedule is the chain's real
    // activation epochs, which a small-slot fixture case never reaches, while
    // the block in hand already carries the fork that produced it.
    let shuffling_stable = head_block.fork_name() >= ForkName::Fulu || is_shuffling_stable(slot);
    // Ensure that the FFG information of the new head will be competitive
    // with the current head.
    let ffg_competitive = is_ffg_competitive(store, head_root, parent_root)?;
    // Do not re-org if the chain is not finalizing with acceptable frequency.
    let finalization_ok = is_finalization_ok(store, slot, config)?;
    // Only re-org if we are proposing on-time.
    let proposing_on_time = is_proposing_on_time(store, config)?;

    // Only re-org a single slot at most.
    let parent_slot_ok = parent_slot.checked_add(1) == Some(head_slot);
    let current_time_ok = head_slot.checked_add(1) == Some(slot);
    let single_slot_reorg = parent_slot_ok && current_time_ok;

    // Check that the head has few enough votes to be overpowered by our
    // proposer boost.
    verify(
        store.proposer_boost_root() != head_root,
        "store.proposer_boost_root != head_root",
    )?;
    let head_weak = is_head_weak(store, head_root, config, committees)?;

    // Check that the missing votes are assigned to the parent and not being
    // hoarded.
    let parent_strong = is_parent_strong(store, head_root, config)?;

    // Re-org more aggressively if there is a proposer equivocation in the
    // previous slot.
    let index = read_block_index(store)?;
    let proposer_equivocation = is_proposer_equivocation(store, &index, head_root)?;

    if head_late
        && shuffling_stable
        && ffg_competitive
        && finalization_ok
        && proposing_on_time
        && single_slot_reorg
        && head_weak
        && parent_strong
    {
        // We can re-org the current head by building upon its parent block.
        Ok(parent_root)
    } else if head_weak && current_time_ok && proposer_equivocation {
        Ok(parent_root)
    } else {
        Ok(head_root)
    }
}

// ---------------------------------------------------------------------------
// Gloas: payload-aware fork choice
// ---------------------------------------------------------------------------
//
// EIP-7732 (ePBS) splits a block into two branches fork choice must weigh
// separately: the block may end up *empty* (no payload revealed, or the
// payload was not attested to as timely and available) or *full* (its
// builder's payload was revealed and attested to on time). A gloas
// [`ForkChoiceNode`] names both the block and which branch, where a pre-gloas
// one is a bare [`Root`] (see [`ForkChoiceNode`]'s own doc for why).
//
// Nodes are not stored: a `(root, PayloadStatus)` node is derived, on every
// call, from the block tree ([`Store::block_index`]), each block's own
// execution payload bid, and the set of verified payloads
// ([`is_payload_verified`]), exactly as [`get_node_children`] does. That
// mirrors the specification's own `Store`, which keeps `blocks` and
// `payloads` as the source of truth and builds a `ForkChoiceNode` on demand
// wherever one is needed, never as a third, separately maintained index.
//
// The specification's own gloas `fork-choice.md` only ever describes a
// gloas-anchored `Store`: `get_parent_payload_status` reads a parent's own
// execution payload bid, which a fulu (or earlier) parent does not have, and
// says nothing about the fulu-to-gloas boundary a real chain has to cross to
// ever reach a gloas-anchored store in the first place. This crate resolves
// that gap with a decided rule: a pre-gloas block is a single-variant node
// whose payload status is unconditionally FULL, since its payload ran inside
// the block itself and never had a separate empty branch to weigh against.
// Concretely: [`get_parent_payload_status`] of a gloas block with a
// pre-gloas parent answers FULL; a pre-gloas block's only child
// ([`get_node_children`]) is its FULL node; a vote for a pre-gloas block
// ([`get_supported_node`]) supports that FULL node whatever its own
// `payload_present` carries; [`gloas_get_ancestor`] stepping onto a
// pre-gloas block lands on FULL; a pre-gloas payload reads as already
// verified, timely and available ([`is_payload_verified`],
// [`payload_timeliness`], [`payload_data_availability`]), since it ran
// inside the block with no separate reveal to judge; and a pre-gloas head
// ([`get_head_node`]) is reported as `(root, Full)`. consensus-specs PR
// ethereum/consensus-specs#5125 (open, unmerged as of this writing) answers
// a pre-gloas parent with the existing `PENDING` status instead of a new
// one; our FULL rule differs from it. Adopt PENDING here if that PR lands.
//
// Functions here are named exactly as the specification names them, with a
// `gloas_` prefix only where a pre-gloas function of the same name already
// exists in this file and the two cannot be one function: `gloas_get_ancestor`,
// `gloas_get_weight`, `gloas_get_head`, `gloas_verify_data_column_sidecar` and
// `gloas_verify_data_column_sidecar_kzg_proofs`. The functions the specification
// modifies in a way one function can dispatch on (`get_attestation_due_ms`
// reads the fork of its `epoch`) are not split at all. Two further functions
// (`gloas_bid`, `gloas_get_attestation_score`) are private and have no name
// of their own in the specification at all; they stay `gloas_`-prefixed for
// the same reason, since both exist only to bind gloas's own semantics
// (a block's bid, an ancestor check with a payload dimension) into either a
// projection this crate needs or spec-unmodified text (`get_attestation_score`)
// that the specification's own per-fork composition binds differently per
// fork. `is_head_weak` needs no gloas copy at all: see its call site below
// for why the pre-gloas function already answers gloas's question. Every
// other function below is new to this file, pre-gloas and gloas alike, and
// keeps the specification's bare name.

/// `block`'s own execution payload bid, projected out of the fork-generic
/// [`SignedBeaconBlock`] enum.
///
/// Every function in this section assumes `block` is itself gloas-shaped,
/// which does not hold at the fulu-to-gloas boundary on its own: the first
/// gloas block's own parent is a fulu block with no bid at all.
/// [`parent_payload_status_of`] (behind both [`get_parent_payload_status`]
/// and [`derive_payload_link`]) and [`on_execution_payload_envelope`] call
/// this. The first never reaches here for a pre-gloas parent though: it
/// answers [`PayloadStatus::Full`] for one directly, per this crate's decided
/// rule for that boundary (see the module documentation's "Gloas:
/// payload-aware fork choice" section). A non-gloas block still reaching here
/// is therefore a caller bug, reported by name rather than assumed away, the
/// same projection `helpers::gloas::gloas_state_ref` gives a state.
fn gloas_bid(block: &SignedBeaconBlock) -> Result<&gloas::ExecutionPayloadBid> {
    match block {
        SignedBeaconBlock::Gloas(inner) => {
            Ok(&inner.message.body.signed_execution_payload_bid.message)
        }
        other => Err(Error::UnsupportedForFork {
            function: "gloas_bid",
            fork: other.fork_name(),
        }),
    }
}

/// Whether `root` names a block this store holds and that block is
/// pre-gloas: the one bit every function in this section needs to tell a
/// real payload-bearing block from a pre-gloas one whose payload ran inside
/// the block itself (this crate's decided rule for the fulu-to-gloas
/// boundary; see the module documentation's "Gloas: payload-aware fork
/// choice" section).
///
/// `false` for a root this store has never heard of, not `true`: a `None`
/// from [`Store::get_signed_block`](ethlambda_storage::Store::get_signed_block)
/// answers `Some(block) if ...` the same as a gloas one would, so callers
/// fall through to their own gloas-shaped behavior rather than assuming an
/// unknown root is pre-gloas, which would answer, say,
/// [`is_payload_verified`] `true` for a root the specification would never
/// call verified.
///
/// Needs only the block's fork, so it reads the recorded [`BlockPayloadLink`]
/// when there is one and otherwise decodes the block, without deriving (or
/// recording) the parent comparison a full link needs. A block row that does
/// not read back is an error.
fn is_known_pre_gloas_block(store: &Store, root: Root) -> Result<bool> {
    if let Some(link) = store.payload_link(&root) {
        return Ok(!link.is_gloas());
    }
    Ok(read_block(store, root)?.is_some_and(|block| is_pre_gloas(&block)))
}

/// `block`'s [`BlockPayloadLink`], derived from the block and, for a gloas
/// block, its parent's bid through [`parent_payload_status_of`].
///
/// The parent's status is `None` only when the parent block is not in the
/// store. A gloas block that is not the anchor always has its parent there
/// (`on_block` refuses it otherwise), and `on_block` records the link with the
/// status [`get_parent_payload_status`] returned, so the two agree by
/// construction; `the_recorded_payload_links_match_the_specifications_parent_status`
/// checks that they do.
fn derive_payload_link(store: &Store, block: &SignedBeaconBlock) -> Result<BlockPayloadLink> {
    let rules = ForkRules::of(block.fork_name());
    let parent_status = match rules {
        ForkRules::PreGloas => None,
        ForkRules::Gloas => read_block(store, block.parent_root())?
            .map(|parent| parent_payload_status_of(block, &parent))
            .transpose()?,
    };
    Ok(rules.payload_link(parent_status))
}

/// `root`'s [`BlockPayloadLink`]: the entry `on_block` recorded, or, for a
/// block imported before the last restart (the scratch is in memory only) or
/// whose entry was pruned, one derived by decoding the block and recorded for
/// next time.
///
/// `None` when the store does not hold `root` at all. A link whose parent
/// status is unknown is recorded like any other: it is the anchor's, whose
/// parent is not in the store by construction, and re-deriving it on every
/// read would decode two blocks each time. A block persisted ahead of its
/// parent is not read here before `on_block` imports it, and `on_block`
/// records its own link over whatever is there.
fn block_payload_link(store: &Store, root: Root) -> Result<Option<BlockPayloadLink>> {
    if let Some(link) = store.payload_link(&root) {
        return Ok(Some(link));
    }
    let Some(block) = read_block(store, root)? else {
        return Ok(None);
    };
    let link = derive_payload_link(store, &block)?;
    store.set_payload_link(root, block.slot(), link);
    Ok(Some(link))
}

/// Makes sure `root`'s [`BlockPayloadLink`] is recorded, deriving it by
/// decoding the block if it is not (after a restart, which loses the scratch).
///
/// For the actor to call before pruning links at the finalized block, whose
/// own link the prune keys its bound on. Costs at most one derivation for a
/// finalized root that was imported before the restart.
pub fn ensure_payload_link(store: &Store, root: Root) -> Result<()> {
    block_payload_link(store, root).map(|_| ())
}

/// Whether `block` is handled under the pre-gloas rules, from an exhaustive
/// match on [`ForkRules`], so a fork added after gloas has to be placed there
/// rather than being read as "not gloas, therefore pre-gloas" by each caller.
fn is_pre_gloas(block: &SignedBeaconBlock) -> bool {
    match ForkRules::of(block.fork_name()) {
        ForkRules::PreGloas => true,
        ForkRules::Gloas => false,
    }
}

/// `is_payload_verified` (gloas `fork-choice.md`): whether `root`'s execution
/// payload envelope has been locally delivered and verified via
/// [`on_execution_payload_envelope`], the only caller of
/// [`Store::insert_verified_payload`](ethlambda_storage::Store::insert_verified_payload).
///
/// A pre-gloas block has no envelope to deliver at all: its payload ran
/// inside the block itself, so this answers `true` for one unconditionally,
/// per this crate's decided rule for the fulu-to-gloas boundary (see the
/// module documentation's "Gloas: payload-aware fork choice" section).
///
/// A block row that does not read back is an error.
pub fn is_payload_verified(store: &Store, root: Root) -> Result<bool> {
    Ok(store.has_verified_payload(&root) || is_known_pre_gloas_block(store, root)?)
}

/// The execution verdict gloas's attestation gossip rules read for `root`'s
/// payload, as the specification's `block_payload_statuses`.
///
/// A pre-gloas block's payload ran inside the block, so its verdict is the
/// block's own: `NOT_VALIDATED` while it sits in the optimistic set, `VALID`
/// otherwise (an invalidated block is dropped from the store, so is never
/// asked about). This keeps an honest gloas-slot vote for the last pre-gloas
/// block, which this node's boundary rule treats as FULL, from being ignored as
/// optimistic. A gloas root reads [`Store::beacon_block_payload_status`].
///
/// A block row that does not read back is an error, never a verdict.
pub fn block_payload_status(store: &Store, root: Root) -> Result<PayloadStatusEnum> {
    Ok(if !is_known_pre_gloas_block(store, root)? {
        store.beacon_block_payload_status(root)
    } else if store.is_beacon_optimistic(root) {
        PayloadStatusEnum::Syncing
    } else {
        PayloadStatusEnum::Valid
    })
}

/// `payload_timeliness` (gloas `fork-choice.md`): whether `root`'s payload is
/// considered `timely` (or not, when `timely` is `false`), taking into
/// account both local availability and the payload timeliness committee's
/// votes.
///
/// A pre-gloas block has no payload timeliness committee vote to read at
/// all, since the committee did not exist yet, and no separate reveal to
/// judge the timeliness of: it answers `timely` back unconditionally
/// (matching [`payload_data_availability`]'s own `available`), part of this
/// crate's decided rule for the fulu-to-gloas boundary (see the module
/// documentation's "Gloas: payload-aware fork choice" section). Checked
/// before the vote lookup below, not after: a pre-gloas root was never
/// registered in [`Store::payload_timeliness_vote`](ethlambda_storage::Store::payload_timeliness_vote)
/// in the first place, so reading it first would raise
/// `Error::SpecAssert` rather than ever reach the fallback that answers it.
pub fn payload_timeliness(store: &Store, root: Root, timely: bool) -> Result<bool> {
    if is_known_pre_gloas_block(store, root)? {
        return Ok(timely);
    }

    let vote = store
        .payload_timeliness_vote(&root)
        .ok_or(Error::SpecAssert("root in store.payload_timeliness_vote"))?;

    // If the payload is not locally available, it is not considered
    // available regardless of the PTC vote.
    if !store.has_verified_payload(&root) {
        return Ok(!timely);
    }

    let votes: Vec<bool> = vote.into_iter().flatten().collect();
    let matching = votes.iter().filter(|&&v| v == timely).count() as u64;
    Ok(matching > preset::payload_timely_threshold())
}

/// `payload_data_availability` (gloas `fork-choice.md`): whether `root`'s
/// blob data is considered `available` (or not, when `available` is
/// `false`), the sibling check of [`payload_timeliness`].
///
/// A pre-gloas block's data availability was never a separate question
/// either: see [`payload_timeliness`]'s own doc for the matching reasoning
/// and why the check below runs before the vote lookup.
pub fn payload_data_availability(store: &Store, root: Root, available: bool) -> Result<bool> {
    if is_known_pre_gloas_block(store, root)? {
        return Ok(available);
    }

    let vote = store
        .payload_data_availability_vote(&root)
        .ok_or(Error::SpecAssert(
            "root in store.payload_data_availability_vote",
        ))?;

    if !store.has_verified_payload(&root) {
        return Ok(!available);
    }

    let votes: Vec<bool> = vote.into_iter().flatten().collect();
    let matching = votes.iter().filter(|&&v| v == available).count() as u64;
    Ok(matching > preset::data_availability_timely_threshold())
}

/// `get_parent_payload_status` (gloas `fork-choice.md`): whether `block`
/// builds on its parent's full payload branch or its empty one, found by
/// comparing the two blocks' own bids.
///
/// A pre-gloas parent has no bid to compare against, and no empty branch of
/// its own to have built one against: it answers FULL unconditionally, per
/// this crate's decided rule for the fulu-to-gloas boundary (see the module
/// documentation's "Gloas: payload-aware fork choice" section).
///
/// Takes `block: &SignedBeaconBlock`, not the specification's unsigned
/// `BeaconBlock`: see the module documentation's "Signed blocks" section for
/// why every function in this file does.
pub fn get_parent_payload_status(
    store: &Store,
    block: &SignedBeaconBlock,
) -> Result<PayloadStatus> {
    let parent = read_block(store, block.parent_root())?
        .ok_or(Error::SpecAssert("block.parent_root in store.blocks"))?;
    parent_payload_status_of(block, &parent)
}

/// [`get_parent_payload_status`]'s comparison, given the parent block: the one
/// place a child's bid is read against its parent's, shared with
/// [`derive_payload_link`] so a recorded link cannot disagree with the
/// specification's function.
fn parent_payload_status_of(
    block: &SignedBeaconBlock,
    parent: &SignedBeaconBlock,
) -> Result<PayloadStatus> {
    if is_pre_gloas(parent) {
        return Ok(PayloadStatus::Full);
    }
    let parent_block_hash = gloas_bid(block)?.parent_block_hash;
    let message_block_hash = gloas_bid(parent)?.block_hash;
    Ok(if parent_block_hash == message_block_hash {
        PayloadStatus::Full
    } else {
        PayloadStatus::Empty
    })
}

/// `is_parent_node_full` (gloas `fork-choice.md`).
pub fn is_parent_node_full(store: &Store, block: &SignedBeaconBlock) -> Result<bool> {
    Ok(get_parent_payload_status(store, block)? == PayloadStatus::Full)
}

/// `get_ancestor` (gloas `fork-choice.md`, modified): `node`'s ancestor at
/// `slot`, carrying the payload status of each parent step the descent
/// passes through.
///
/// A loop rather than the specification's recursion, matching pre-gloas
/// [`get_ancestor`] for the same reason: a long unfinalized suffix must not
/// risk a stack overflow.
///
/// The descent picks each next root by `block.slot` alone, so the payload
/// status threaded through it never changes which root it lands on, only the
/// label a caller may then discard. That is why the specification's
/// `get_checkpoint_block`, which is this walk from a `Pending` node keeping
/// only `.root`, has no gloas function here: it answers what the pre-gloas,
/// index-only [`get_checkpoint_block`] does on any chain both could answer.
/// Every caller of [`get_checkpoint_block`] in this file
/// ([`is_viable_leaf`], `validate_on_attestation_indexed` and [`on_block`];
/// [`get_voting_source`] never calls it) therefore keeps calling the
/// pre-gloas version, and the leaf check doing so is what lets the node
/// filter ([`get_filtered_node_tree`], the head walk's own) judge a gloas
/// leaf with no per-block fetch.
pub fn gloas_get_ancestor(
    store: &Store,
    node: ForkChoiceNode,
    slot: Slot,
) -> Result<ForkChoiceNode> {
    let mut node = node;
    loop {
        let block =
            read_block(store, node.root)?.ok_or(Error::SpecAssert("node.root in store.blocks"))?;
        if block.slot() > slot {
            let payload_status = get_parent_payload_status(store, &block)?;
            node = ForkChoiceNode {
                root: block.parent_root(),
                payload_status,
            };
        } else {
            return Ok(node);
        }
    }
}

/// `is_ancestor` (gloas `fork-choice.md`, modified): whether `ancestor` is on
/// `node`'s chain, with `ancestor.payload_status ==
/// PayloadStatus::Pending` acting as a wildcard that matches either branch.
///
/// No pre-gloas counterpart exists in this file: a pre-gloas `ForkChoiceNode`
/// is a bare root (see that type's own doc), so every pre-gloas call this
/// question would need instead compares two roots directly.
///
/// Against a `Pending` `ancestor`, the wildcard above makes this reduce to
/// `gloas_get_ancestor(node, ancestor_slot).root == ancestor.root`, and
/// `gloas_get_ancestor`'s own descent picks its next root by `block.slot`
/// alone (see [`gloas_get_ancestor`]'s own doc), so that root is
/// exactly what the pre-gloas, index-only [`get_ancestor`] would answer for
/// the same walk. The specification's `is_head_weak` and `is_parent_strong`
/// always score a `Pending` node (a bare block root), so the attestation
/// score they need takes this reduction and equals the pre-gloas,
/// root-based one; that is what lets `should_apply_proposer_boost` call the
/// pre-gloas [`is_head_weak`] directly rather than keep a gloas copy of it.
/// `gloas_get_weight` also scores `Empty` and `Full` nodes, which do not
/// reduce this way, so it keeps its own attestation score.
pub fn is_ancestor(store: &Store, node: ForkChoiceNode, ancestor: ForkChoiceNode) -> Result<bool> {
    let (ancestor_slot, _) = read_block_entry(store, ancestor.root)?
        .ok_or(Error::SpecAssert("ancestor.root in store.blocks"))?;
    let node_ancestor = gloas_get_ancestor(store, node, ancestor_slot)?;
    if node_ancestor.root != ancestor.root {
        return Ok(false);
    }
    Ok(node_ancestor.payload_status == ancestor.payload_status
        || ancestor.payload_status == PayloadStatus::Pending)
}

/// `get_supported_node` (gloas `fork-choice.md`): the node `message`
/// supports, full or empty once its slot has passed the block's own, pending
/// otherwise.
///
/// A vote for a pre-gloas block always supports its FULL node, whatever
/// `message.payload_present` carries: every pre-gloas attestation leaves
/// that field `false` (see [`LatestMessage::payload_present`]'s own doc),
/// which would otherwise read as a vote for an empty branch a pre-gloas
/// block never had. Part of this crate's decided rule for the
/// fulu-to-gloas boundary; see the module documentation's "Gloas:
/// payload-aware fork choice" section.
///
/// One [`Store::get_signed_block`](ethlambda_storage::Store::get_signed_block)
/// read answers both `block_slot` and the fork-shape check above, rather
/// than the cheaper [`Store::block_entry`](ethlambda_storage::Store::block_entry)
/// for the slot and a second decode for the shape: this runs once per voter
/// in [`gloas_get_attestation_score`]'s own per-candidate walk, so a second
/// decode there is not free.
pub fn get_supported_node(store: &Store, message: LatestMessage) -> Result<ForkChoiceNode> {
    let block = read_block(store, message.root)?
        .ok_or(Error::SpecAssert("message.root in store.blocks"))?;
    Ok(ForkChoiceNode {
        root: message.root,
        payload_status: supported_payload_status(block.slot(), is_pre_gloas(&block), &message),
    })
}

/// [`get_supported_node`]'s payload status, given the voted-for block's slot
/// and whether it is pre-gloas, for a caller that already has both and should
/// not decode the block to get them.
pub fn supported_payload_status(
    block_slot: Slot,
    block_is_pre_gloas: bool,
    message: &LatestMessage,
) -> PayloadStatus {
    if block_slot < message.slot {
        if block_is_pre_gloas || message.payload_present {
            PayloadStatus::Full
        } else {
            PayloadStatus::Empty
        }
    } else {
        PayloadStatus::Pending
    }
}

/// `is_previous_slot_payload_decision` (gloas `fork-choice.md`): whether
/// `node` is the still-undecided empty/full choice for a block from the
/// previous slot, the one case [`gloas_get_weight`] cannot yet settle by
/// weight.
pub fn is_previous_slot_payload_decision(
    store: &Store,
    node: ForkChoiceNode,
    config: &Config,
) -> Result<bool> {
    let (block_slot, _) = read_block_entry(store, node.root)?
        .ok_or(Error::SpecAssert("node.root in store.blocks"))?;
    Ok(is_payload_decision_at(
        block_slot,
        node.payload_status,
        read_current_slot(store, config)?,
    ))
}

/// [`is_previous_slot_payload_decision`]'s test, with the block's slot and the
/// current slot already in hand, for the head computation that reads the slot
/// from its block index instead of decoding the block.
fn is_payload_decision_at(
    block_slot: Slot,
    payload_status: PayloadStatus,
    current_slot: Slot,
) -> bool {
    let is_previous_slot = block_slot.checked_add(1) == Some(current_slot);
    let is_payload_decision = matches!(payload_status, PayloadStatus::Empty | PayloadStatus::Full);
    is_previous_slot && is_payload_decision
}

/// `should_build_on_full` (gloas `fork-choice.md`): whether a proposer at
/// `slot` should build on `head`'s full payload branch rather than its empty
/// one.
pub fn should_build_on_full(store: &Store, head: ForkChoiceNode, slot: Slot) -> Result<bool> {
    verify(
        head.payload_status != PayloadStatus::Pending,
        "head.payload_status != PAYLOAD_STATUS_PENDING",
    )?;
    let (head_slot, _) = read_block_entry(store, head.root)?
        .ok_or(Error::SpecAssert("head.root in store.blocks"))?;
    if head_slot.checked_add(1) != Some(slot) {
        return Ok(head.payload_status == PayloadStatus::Full);
    }
    if head.payload_status == PayloadStatus::Empty {
        return Ok(false);
    }
    if payload_timeliness(store, head.root, false)? {
        return Ok(false);
    }
    if payload_data_availability(store, head.root, false)? {
        return Ok(false);
    }
    Ok(true)
}

/// `should_extend_payload` (gloas `fork-choice.md`): whether a proposer
/// building on `root`'s (previous-slot) payload should extend it rather than
/// build empty, favoring extension unless the PTC view is against it and the
/// current proposer-boosted block itself chose empty.
pub fn should_extend_payload(store: &Store, root: Root, config: &Config) -> Result<bool> {
    should_extend_payload_with(
        store,
        root,
        read_current_slot(store, config)?,
        |block_root| read_block_entry(store, block_root),
        proposer_parent_is_full_from_blocks,
    )
}

/// [`should_extend_payload`] with the current slot, a block's
/// `(slot, parent_root)` lookup and the answer to the specification's
/// `is_parent_node_full` for the proposer-boosted block supplied by the
/// caller. The head computation answers both from its block index and the
/// payload links rather than decoding blocks
/// ([`proposer_parent_is_full_from_link`]); the public function keeps the
/// specification's own decode ([`proposer_parent_is_full_from_blocks`]), so
/// a test comparing the two does not compare the walk with itself on that leg.
fn should_extend_payload_with(
    store: &Store,
    root: Root,
    current_slot: Slot,
    block_entry: impl Fn(Root) -> Result<Option<(Slot, Root)>>,
    proposer_parent_is_full: impl Fn(&Store, Root) -> Result<bool>,
) -> Result<bool> {
    let (block_slot, _) = block_entry(root)?.ok_or(Error::SpecAssert("root in store.blocks"))?;
    verify(
        block_slot.checked_add(1) == Some(current_slot),
        "store.blocks[root].slot + 1 == get_current_slot(store)",
    )?;
    if !is_payload_verified(store, root)? {
        return Ok(false);
    }
    let proposer_root = store.proposer_boost_root();
    let payload_is_timely = payload_timeliness(store, root, true)?;
    let payload_data_is_available = payload_data_availability(store, root, true)?;
    if payload_is_timely && payload_data_is_available {
        return Ok(true);
    }
    if proposer_root.is_zero() {
        return Ok(true);
    }
    let (_, proposer_parent_root) = block_entry(proposer_root)?.ok_or(Error::SpecAssert(
        "store.proposer_boost_root in store.blocks",
    ))?;
    if proposer_parent_root != root {
        return Ok(true);
    }
    proposer_parent_is_full(store, proposer_root)
}

/// `is_parent_node_full(store, store.blocks[proposer_root])`, the
/// specification's own call: both blocks decoded.
fn proposer_parent_is_full_from_blocks(store: &Store, proposer_root: Root) -> Result<bool> {
    let proposer_block = read_block(store, proposer_root)?.ok_or(Error::SpecAssert(
        "store.proposer_boost_root in store.blocks",
    ))?;
    is_parent_node_full(store, &proposer_block)
}

/// The same answer from the block's [`BlockPayloadLink`], which records what
/// [`is_parent_node_full`] would compute; see [`derive_payload_link`].
fn proposer_parent_is_full_from_link(store: &Store, proposer_root: Root) -> Result<bool> {
    let link = block_payload_link(store, proposer_root)?.ok_or(Error::SpecAssert(
        "store.proposer_boost_root in store.blocks",
    ))?;
    let parent_status = link
        .parent_status()
        .ok_or(Error::SpecAssert("block.parent_root in store.blocks"))?;
    Ok(parent_status == PayloadStatus::Full)
}

/// `get_payload_status_tiebreaker` (gloas `fork-choice.md`): [`gloas_get_head`]'s
/// tiebreaker between a block's full and empty branches, once their weights
/// alone cannot decide (their weight is `0` while
/// [`is_previous_slot_payload_decision`] holds; see [`gloas_get_weight`]).
pub fn get_payload_status_tiebreaker(
    store: &Store,
    node: ForkChoiceNode,
    config: &Config,
) -> Result<u8> {
    let current_slot = read_current_slot(store, config)?;
    payload_status_tiebreaker_with(
        store,
        node,
        current_slot,
        |root| read_block_entry(store, root),
        proposer_parent_is_full_from_blocks,
    )
}

/// [`get_payload_status_tiebreaker`] with the current slot and the block
/// lookup supplied by the caller; see [`should_extend_payload_with`].
fn payload_status_tiebreaker_with(
    store: &Store,
    node: ForkChoiceNode,
    current_slot: Slot,
    block_entry: impl Fn(Root) -> Result<Option<(Slot, Root)>>,
    proposer_parent_is_full: impl Fn(&Store, Root) -> Result<bool>,
) -> Result<u8> {
    let (block_slot, _) =
        block_entry(node.root)?.ok_or(Error::SpecAssert("node.root in store.blocks"))?;
    if is_payload_decision_at(block_slot, node.payload_status, current_slot) {
        if node.payload_status == PayloadStatus::Empty {
            return Ok(1);
        }
        if should_extend_payload_with(
            store,
            node.root,
            current_slot,
            &block_entry,
            proposer_parent_is_full,
        )? {
            return Ok(2);
        }
        Ok(0)
    } else {
        Ok(node.payload_status as u8)
    }
}

/// `should_apply_proposer_boost` (gloas `fork-choice.md`): whether the
/// current proposer-boosted block still deserves its boost. Applies
/// unconditionally unless the parent is exactly one slot behind it and
/// weak; even then, the boost is withheld only when a same-slot sibling of
/// the parent, sharing its proposer and itself timely by the PTC deadline
/// (an early equivocation), exists. With no such sibling, the boost still
/// applies.
///
/// **Implementation choice, not spec text**: a candidate with no recorded
/// [`Store::block_timeliness`](ethlambda_storage::Store::block_timeliness)
/// entry reads as not timely by either deadline, rather than raising
/// `Error::SpecAssert`. A gloas block's entry is stored and reloaded on
/// resume, so a gap is a block with no entry at all; reading it as "not an
/// early equivocation" rather than aborting the whole weight computation is the
/// conservative answer (it can only ever miss withholding a boost, never
/// wrongly withhold one), the same shape of tolerance
/// [`gloas_get_attestation_score`]'s own doc gives for a pruned vote.
pub fn should_apply_proposer_boost(
    store: &Store,
    config: &Config,
    committees: &CommitteeCache,
) -> Result<bool> {
    if store.proposer_boost_root().is_zero() {
        return Ok(false);
    }
    let balances = justified_balances(store, config)?;
    let index = read_block_index(store)?;
    should_apply_proposer_boost_with(
        store,
        config,
        committees,
        &index,
        &balances,
        |parent_root| snapshot_attestation_score(store, &index, parent_root, &balances),
    )
}

/// [`should_apply_proposer_boost`] with the block index, the justified state
/// and the parent's attestation score supplied by the caller.
///
/// The decision does not depend on which node is being weighed, and its only
/// expensive input is the parent's attestation score. The head computation
/// already holds that score for every node it weighs, so it passes a lookup
/// into its own table here, where the specification's per-node `get_weight`
/// recomputes it from the votes on every call.
///
/// `parent_score` is called at most once, with the parent's root, and only
/// when the parent is from the previous slot. It must return the same number
/// [`get_attestation_score`] does for that root.
fn should_apply_proposer_boost_with(
    store: &Store,
    config: &Config,
    committees: &CommitteeCache,
    index: &HashMap<Root, (Slot, Root)>,
    balances: &JustifiedBalances,
    parent_score: impl FnOnce(Root) -> Result<Gwei>,
) -> Result<bool> {
    let proposer_boost_root = store.proposer_boost_root();
    if proposer_boost_root.is_zero() {
        return Ok(false);
    }

    let &(slot, parent_root) = index.get(&proposer_boost_root).ok_or(Error::SpecAssert(
        "store.proposer_boost_root in store.blocks",
    ))?;
    let &(parent_slot, _) = index
        .get(&parent_root)
        .ok_or(Error::SpecAssert("parent_root in store.blocks"))?;

    // Apply proposer boost if `parent` is not from the previous slot.
    if parent_slot.checked_add(1).is_some_and(|next| next < slot) {
        return Ok(true);
    }
    // Apply proposer boost if `parent` is not weak. Scored through the
    // pre-gloas `is_head_weak`, not a gloas copy: see `is_ancestor`'s own
    // doc for why a `Pending` node's score is the same either way.
    let parent_attestation_score = parent_score(parent_root)?;
    if !is_head_weak_with(
        store,
        parent_root,
        parent_slot,
        config,
        committees,
        balances,
        parent_attestation_score,
    )? {
        return Ok(true);
    }

    // If `parent` is weak and from the previous slot, apply proposer boost
    // if there are no early equivocations.
    let parent_block =
        read_block(store, parent_root)?.ok_or(Error::SpecAssert("parent_root in store.blocks"))?;
    let mut has_equivocation = false;
    for (&candidate_root, &(candidate_slot, _)) in index {
        if candidate_root == parent_root {
            continue;
        }
        if candidate_slot.checked_add(1) != Some(slot) {
            continue;
        }
        let timely = store
            .block_timeliness(&candidate_root)
            .unwrap_or([false; constants::NUM_BLOCK_TIMELINESS_DEADLINES]);
        if !timely[constants::PTC_TIMELINESS_INDEX] {
            continue;
        }
        let candidate_block =
            read_block(store, candidate_root)?.ok_or(Error::SpecAssert("root in store.blocks"))?;
        if candidate_block.proposer_index() == parent_block.proposer_index() {
            has_equivocation = true;
            break;
        }
    }

    Ok(!has_equivocation)
}

/// [`gloas_get_weight`]'s attestation half: unmodified spec text (phase0
/// `fork-choice.md`'s own `get_attestation_score`), bound here to gloas's own
/// [`is_ancestor`] and [`get_supported_node`] the way the specification's own
/// per-fork composition binds it, rather than to the collapsed
/// root-comparison the pre-gloas [`get_attestation_score`] uses (sound only
/// because a pre-gloas `ForkChoiceNode` is a bare root; see that function's
/// own doc).
///
/// **Implementation choice, not spec text**: a voter's last message is
/// skipped when its own root is not in the store at all, rather than
/// raising `Error::SpecAssert` the way [`get_supported_node`] otherwise
/// would, so one stale voter cannot abort the whole head computation. A
/// block pruned from the fork-choice index is still in the store, so a
/// vote for it passes this check and walks the block table, which is safe
/// and contributes nothing (it cannot descend from a scored node, the
/// reasoning [`compute_weights`]'s own doc gives); the skip fires only for
/// a root the store never held. Checked with `store.has_block`, not
/// [`Store::block_entry`](ethlambda_storage::Store::block_entry): the latter
/// decodes the whole block on a beacon store to answer two fields this
/// check does not even need, which would spend a decode on every voter just
/// to maybe skip [`get_supported_node`]'s own.
fn gloas_get_attestation_score(
    store: &Store,
    node: ForkChoiceNode,
    state: &BeaconState,
) -> Result<Gwei> {
    let current_epoch = get_current_epoch(state);
    let mut attestation_score: Gwei = 0;
    for validator_index in get_active_validator_indices(state, current_epoch) {
        let validator = state.validator(validator_index)?;
        if validator.slashed || store.is_equivocating(validator_index) {
            continue;
        }
        let Some(message) = store.latest_message(validator_index) else {
            continue;
        };
        if !holds_block(store, message.root)? {
            continue;
        }
        let supported = get_supported_node(store, message)?;
        if is_ancestor(store, supported, node)? {
            attestation_score = attestation_score.saturating_add(validator.effective_balance);
        }
    }
    Ok(attestation_score)
}

/// `get_weight` (gloas `fork-choice.md`, modified).
///
/// **A reference, not the node's weight.** The node weighs with
/// [`compute_node_weights`], one bottom-up pass; this stays spec-literal, as the
/// per-node definition that table is tested against (the fork-choice harness
/// compares every `viable_for_head_roots_and_weights` leaf, and the randomized
/// differential test every node). Its costs are why the node does not call it:
/// - every latest message is walked afresh for every node visited;
/// - each [`gloas_get_ancestor`] hop decodes two signed blocks, and
///   [`get_supported_node`] a third, once per voter;
/// - telling a pre-gloas root from a gloas one is itself a decode;
/// - [`should_apply_proposer_boost`] reruns a full [`is_head_weak`] score on
///   every call, although its answer does not depend on `node`.
///
/// A vote for a block this store has pruned below its finalized anchor does not
/// abort the computation with `Error::SpecAssert`, the failure
/// [`compute_weights`]'s own doc describes pre-gloas `get_weight` having:
/// [`gloas_get_attestation_score`]'s own doc has the direct fix, and
/// [`get_attestation_score`]'s the one reached through
/// [`should_apply_proposer_boost`] into [`is_head_weak`].
pub fn gloas_get_weight(
    store: &Store,
    node: ForkChoiceNode,
    config: &Config,
    committees: &CommitteeCache,
) -> Result<Gwei> {
    if is_previous_slot_payload_decision(store, node, config)? {
        return Ok(0);
    }

    let justified_checkpoint = read_justified_checkpoint(store)?;
    let state = checkpoint_state(store, &justified_checkpoint, config)?;
    let attestation_score = gloas_get_attestation_score(store, node, &state)?;

    if !should_apply_proposer_boost(store, config, committees)? {
        // Return only attestation score if proposer boost should not apply.
        return Ok(attestation_score);
    }

    // Calculate proposer score if proposer boost should apply.
    let proposer_boost_node = ForkChoiceNode {
        root: store.proposer_boost_root(),
        payload_status: PayloadStatus::Pending,
    };
    // Boost is applied if `node` is an ancestor of `proposer_boost_node`.
    let proposer_score = if is_ancestor(store, proposer_boost_node, node)? {
        get_proposer_score(store, config)?
    } else {
        0
    };

    Ok(attestation_score.saturating_add(proposer_score))
}

/// `get_node_children` (gloas `fork-choice.md`, modified): the children of
/// `node` in the payload-aware tree, either its own empty/full branches (when
/// `node` is still `Pending`) or the next blocks that agree with `node`'s own
/// payload status about their shared parent.
///
/// A pre-gloas `node` has no empty branch of its own: its only child is its
/// FULL node, per this crate's decided rule for the fulu-to-gloas boundary
/// (see the module documentation's "Gloas: payload-aware fork choice"
/// section). The specification's own gloas `fork-choice.md` never describes
/// this case, since it only ever anchors a gloas `Store`.
///
/// **A reference, not the node's descent.** Telling a pre-gloas `node` apart
/// from a gloas one costs a full block decode here, on every `Pending` node.
/// The head walk answers the same question from `walk_children`, which reads
/// the payload links instead; see [`gloas_get_weight`] for the rest.
///
/// `blocks` is [`Store::block_index`]'s own shape, not the specification's
/// `Dict[Root, BeaconBlock]`: see the section documentation above for why
/// nodes, and the trees built from them, are derived rather than stored.
pub fn get_node_children(
    store: &Store,
    blocks: &HashMap<Root, (Slot, Root)>,
    node: ForkChoiceNode,
) -> Result<Vec<ForkChoiceNode>> {
    if node.payload_status == PayloadStatus::Pending {
        let block =
            read_block(store, node.root)?.ok_or(Error::SpecAssert("node.root in store.blocks"))?;
        if is_pre_gloas(&block) {
            return Ok(vec![ForkChoiceNode {
                root: node.root,
                payload_status: PayloadStatus::Full,
            }]);
        }
        let mut children = vec![ForkChoiceNode {
            root: node.root,
            payload_status: PayloadStatus::Empty,
        }];
        // `store.has_verified_payload` directly, not `is_payload_verified`:
        // `block` above already confirmed this is a gloas node, so
        // `is_payload_verified`'s own fork-shape check would only redecode
        // the same block to reach the answer this already has in hand.
        if store.has_verified_payload(&node.root) {
            children.push(ForkChoiceNode {
                root: node.root,
                payload_status: PayloadStatus::Full,
            });
        }
        Ok(children)
    } else {
        let mut children = Vec::new();
        for (&root, &(_, parent_root)) in blocks {
            if parent_root != node.root {
                continue;
            }
            let block = read_block(store, root)?.ok_or(Error::SpecAssert("root in blocks"))?;
            if node.payload_status == get_parent_payload_status(store, &block)? {
                children.push(ForkChoiceNode {
                    root,
                    payload_status: PayloadStatus::Pending,
                });
            }
        }
        Ok(children)
    }
}

// spec-ref: gloas/fork-choice.md#get_head
/// `get_head` (gloas `fork-choice.md`, modified): the LMD GHOST head as a
/// full [`ForkChoiceNode`], breaking a weight tie between a block's full and
/// empty branches with [`get_payload_status_tiebreaker`] rather than weight
/// alone.
///
/// The candidates are [`get_filtered_node_tree`]'s viable nodes, and with
/// none the head is the justified root's EMPTY node, never its PENDING one
/// (consensus-specs #5509, v1.7.0-beta.3), and only once
/// [`verify_fallback_head_weak_subjectivity`] finds it on the weak
/// subjectivity checkpoint's chain. A pre-gloas justified block is the
/// single FULL node [`get_node_children`] models it as.
///
/// **A reference, not the node's head computation.** [`get_head_node`] runs
/// [`walk_head`], which reaches the same node from one bottom-up weight table;
/// this is the spec-literal transcription its tests compare it with.
pub fn gloas_get_head(
    store: &Store,
    config: &Config,
    committees: &CommitteeCache,
) -> Result<ForkChoiceNode> {
    let index = read_block_index(store)?;
    let nodes = get_filtered_node_tree(store, &index, config)?;
    let justified_root = read_justified_checkpoint(store)?.root;
    if nodes.is_empty() {
        verify_fallback_head_weak_subjectivity(store, &index, justified_root)?;
        let justified_block = read_block(store, justified_root)?
            .ok_or(Error::SpecAssert("block_root in store.blocks"))?;
        let payload_status = if is_pre_gloas(&justified_block) {
            PayloadStatus::Full
        } else {
            PayloadStatus::Empty
        };
        return Ok(ForkChoiceNode {
            root: justified_root,
            payload_status,
        });
    }
    let mut head = ForkChoiceNode {
        root: justified_root,
        payload_status: PayloadStatus::Pending,
    };
    loop {
        let mut children = get_node_children(store, &index, head)?;
        children.retain(|child| nodes.contains(child));
        if children.is_empty() {
            return Ok(head);
        }

        // Sort by latest attesting balance with ties broken lexicographically
        // by root, then by the payload-status tiebreaker: the same key the
        // specification's own `max` sorts by.
        let mut ranked = Vec::with_capacity(children.len());
        for child in children {
            let weight = gloas_get_weight(store, child, config, committees)?;
            let tiebreak = get_payload_status_tiebreaker(store, child, config)?;
            ranked.push(((weight, child.root, tiebreak), child));
        }
        head = ranked
            .into_iter()
            .max_by_key(|(key, _)| *key)
            .expect("children is non-empty, checked above")
            .1;
    }
}

/// `get_payload_attestation_due_ms` (gloas `fork-choice.md`): how far into a
/// slot, in milliseconds, the payload timeliness committee's votes are due.
pub fn get_payload_attestation_due_ms(config: &Config) -> u64 {
    get_slot_component_duration_ms(config.payload_attestation_due_bps, config)
}

/// `get_payload_due_ms` (gloas `fork-choice.md`): how far into a slot, in
/// milliseconds, an execution payload envelope must have been seen for the
/// payload timeliness committee to vote `payload_present`.
pub fn get_payload_due_ms(config: &Config) -> u64 {
    get_slot_component_duration_ms(config.payload_due_bps, config)
}

/// When `slot`'s envelope is due, in milliseconds past genesis: the slot's
/// start plus [`get_payload_due_ms`]. An envelope seen before it is on time
/// for the committee's `payload_present`. The chain actor records arrivals
/// against it and `GET payload_attestation_data` judges them by it, so the two
/// share this one deadline.
pub fn payload_due_ms_since_genesis(slot: Slot, config: &Config) -> u64 {
    slot.saturating_mul(config.slot_duration_ms)
        .saturating_add(get_payload_due_ms(config))
}

// ---------------------------------------------------------------------------
// Merge transition helpers (bellatrix)
// ---------------------------------------------------------------------------

/// Looks up a PoW block by hash, matching the specification's own
/// `get_pow_block`. See [`PowBlock`]'s documentation for why this reads
/// [`Store::beacon_pow_block`] rather than calling out to a real execution
/// client.
pub fn get_pow_block(store: &Store, hash: Root) -> Option<PowBlock> {
    store.beacon_pow_block(hash)
}

/// Records `pow_block` so later [`get_pow_block`] lookups by its own hash can
/// find it. Not one of the handlers at the bottom of this file: there is
/// no validity condition to check first, since this only ever adds data a
/// fixture suite's `on_merge_block` step already trusts.
pub fn insert_pow_block(store: &mut Store, pow_block: PowBlock) {
    store.insert_beacon_pow_block(pow_block);
}

/// Whether `block` is the one PoW block where this chain's proof-of-work
/// history ends and its proof-of-stake history begins: its own total
/// difficulty has crossed [`Config::terminal_total_difficulty`], but its
/// parent's had not yet.
pub fn is_valid_terminal_pow_block(block: &PowBlock, parent: &PowBlock, config: &Config) -> bool {
    let is_total_difficulty_reached = block.total_difficulty >= config.terminal_total_difficulty;
    let is_parent_total_difficulty_valid =
        parent.total_difficulty < config.terminal_total_difficulty;
    is_total_difficulty_reached && is_parent_total_difficulty_valid
}

/// Checks that a bellatrix block's parent execution payload really does sit
/// on a valid terminal PoW block, the one condition [`on_block`] adds for
/// bellatrix and never again afterward: capella's own `fork-choice.md` drops
/// it outright ("deletion of the verification of merge transition block
/// conditions").
///
/// [`Config::terminal_block_hash`] is an emergency override that, if ever
/// set, replaces the PoW-chain lookup with a direct hash comparison; every
/// network that shipped the Merge left it unset, so the common path is the
/// `get_pow_block` chain below.
pub fn validate_merge_block(
    store: &Store,
    block: &bellatrix::BeaconBlock,
    config: &Config,
) -> Result<()> {
    let parent_hash = block.body.execution_payload.parent_hash;

    if !config.terminal_block_hash.is_zero() {
        verify(
            compute_epoch_at_slot(block.slot) >= config.terminal_block_hash_activation_epoch,
            "compute_epoch_at_slot(block.slot) >= TERMINAL_BLOCK_HASH_ACTIVATION_EPOCH",
        )?;
        verify(
            parent_hash == config.terminal_block_hash,
            "block.body.execution_payload.parent_hash == TERMINAL_BLOCK_HASH",
        )?;
        return Ok(());
    }

    let pow_block = get_pow_block(store, parent_hash).ok_or(Error::SpecAssert(
        "get_pow_block(block.body.execution_payload.parent_hash) is not None",
    ))?;
    // The proof-of-work genesis block has no parent (consensus-specs #5952).
    if pow_block.parent_hash.is_zero() {
        return verify(
            pow_block.total_difficulty >= config.terminal_total_difficulty,
            "pow_block.total_difficulty >= TERMINAL_TOTAL_DIFFICULTY",
        );
    }
    let pow_parent = get_pow_block(store, pow_block.parent_hash).ok_or(Error::SpecAssert(
        "get_pow_block(pow_block.parent_hash) is not None",
    ))?;
    verify(
        is_valid_terminal_pow_block(&pow_block, &pow_parent, config),
        "is_valid_terminal_pow_block(pow_block, pow_parent)",
    )
}

// ---------------------------------------------------------------------------
// Data availability helpers (deneb, electra, fulu)
// ---------------------------------------------------------------------------

/// The specification's `is_data_available` for deneb and electra
/// (`specs/deneb/fork-choice.md`): every commitment the block claims must
/// come with a blob and a proof that verify against it.
///
/// `retrieve_blobs_and_proofs` is "implementation and context dependent"
/// there; [`DataAvailability::Blobs`] is what a caller supplies in its place.
/// A length mismatch between `commitments` and the evidence's own blobs or
/// proofs is not checked separately here: `kzg::verify_blob_kzg_proof_batch`
/// already rejects it, which is exactly what deneb's own
/// `invalid_wrong_blobs_length`/`invalid_wrong_proofs_length` fixture cases
/// exercise.
pub fn is_data_available_blobs(
    commitments: &[KzgCommitment],
    evidence: &DataAvailability,
) -> Result<bool> {
    let (blobs, proofs) = match evidence {
        DataAvailability::Blobs { blobs, proofs } => (blobs.as_slice(), proofs.as_slice()),
        DataAvailability::NotRequired => (&[][..], &[][..]),
        DataAvailability::Columns(_) | DataAvailability::ColumnsVerified => {
            return Err(Error::SpecAssert(
                "a deneb or electra block's data availability is judged on blobs",
            ));
        }
    };
    let blob_slices: Vec<&[u8]> = blobs.iter().map(|blob| &blob[..]).collect();
    kzg::verify_blob_kzg_proof_batch(&blob_slices, commitments, proofs)
}

/// The specification's `verify_data_column_sidecar`
/// (`specs/fulu/p2p-interface.md`): the structural checks a column sidecar
/// must pass before its KZG proofs are even worth checking.
pub fn verify_data_column_sidecar(sidecar: &fulu::DataColumnSidecar, config: &Config) -> bool {
    // The sidecar index must be within the valid range.
    if sidecar.index as usize >= preset::NUMBER_OF_COLUMNS {
        return false;
    }
    // A sidecar for zero blobs is invalid.
    if sidecar.kzg_commitments.is_empty() {
        return false;
    }
    // Check that the sidecar respects the blob limit.
    let epoch = compute_epoch_at_slot(sidecar.signed_block_header.message.slot);
    if sidecar.kzg_commitments.len() as u64 > config.max_blobs_per_block(epoch) {
        return false;
    }
    // The column length must be equal to the number of commitments/proofs.
    sidecar.column.len() == sidecar.kzg_commitments.len()
        && sidecar.column.len() == sidecar.kzg_proofs.len()
}

/// The specification's `verify_data_column_sidecar_kzg_proofs`
/// (`specs/fulu/p2p-interface.md`): batch-verifies every cell in `sidecar`'s
/// column against its own commitment and proof. Every cell shares
/// `sidecar.index` as its cell index, since a column names one cell position
/// across every blob in the block.
///
/// Never an `Err`: malformed input (a commitment or proof that is not a G1
/// point, a cell holding a field element at or above the BLS modulus, lengths
/// that disagree) fails verification, as consensus-specs #5904 makes the
/// specification's function answer `False` where the KZG library raises.
pub fn verify_data_column_sidecar_kzg_proofs(sidecar: &fulu::DataColumnSidecar) -> Result<bool> {
    verify_column_cells(
        sidecar.index,
        &sidecar.column,
        &sidecar.kzg_commitments,
        &sidecar.kzg_proofs,
    )
}

/// The batch check both forks' `verify_data_column_sidecar_kzg_proofs` run:
/// [`verify_column_cells_batch`] over this one column, so a column checked on
/// its own and one checked beside others go through the same code.
///
/// The one thing that differs between them is where `commitments` comes from:
/// fulu's sidecar carries them, and gloas's takes them from the bid of the
/// block it names. The cell check itself is the same, so it takes the four
/// slices and nothing about either container.
///
/// Malformed input is `Ok(false)` rather than the batch's `Err`
/// (consensus-specs #5904), so neither fork's function, nor the
/// `is_data_available` built on it, raises where the specification's answers
/// `False`.
fn verify_column_cells(
    index: u64,
    column: &[fulu::Cell],
    commitments: &[KzgCommitment],
    proofs: &[KzgProof],
) -> Result<bool> {
    let verified = verify_column_cells_batch(&[ColumnCells {
        index,
        column,
        commitments,
        proofs,
    }]);
    Ok(verified.unwrap_or(false))
}

/// One column's worth of input to [`verify_column_cells_batch`]: the cell
/// position every cell of the column sits at, the cells, and the commitments
/// and proofs they are checked against.
pub struct ColumnCells<'a> {
    pub index: u64,
    pub column: &'a [fulu::Cell],
    pub commitments: &'a [KzgCommitment],
    pub proofs: &'a [KzgProof],
}

/// [`verify_column_cells`] over several columns at once: one
/// `verify_cell_kzg_proof_batch` call whose entries are every cell of every
/// column, in order.
///
/// `Ok(true)` means every cell of every column verifies. Anything else (a
/// cell that fails, or a malformed entry) does not say which column is at
/// fault, so a caller that must tell them apart verifies the columns one by
/// one afterwards.
///
/// A column whose cells, commitments and proofs differ in length is an `Err`,
/// as c-kzg makes it for one column on its own. Checked here, column by
/// column, because once the columns are concatenated only the totals could be
/// compared: a short column beside a long one would pair a cell of one with a
/// commitment of the other, and could verify. [`verify_data_column_sidecar`]
/// and its gloas counterpart already refuse such a sidecar, so this guards a
/// caller that skipped them.
pub fn verify_column_cells_batch(columns: &[ColumnCells<'_>]) -> Result<bool> {
    let total: usize = columns.iter().map(|column| column.column.len()).sum();
    let mut cell_indices = Vec::with_capacity(total);
    let mut cells = Vec::with_capacity(total);
    let mut commitments = Vec::with_capacity(total);
    let mut proofs = Vec::with_capacity(total);
    for column in columns {
        let cell_count = column.column.len();
        if column.commitments.len() != cell_count || column.proofs.len() != cell_count {
            return Err(Error::SpecAssert(
                "len(cells) == len(commitments) == len(proofs)",
            ));
        }
        cell_indices.extend(std::iter::repeat_n(column.index, column.column.len()));
        for cell in column.column {
            cells.push(
                c_kzg::Cell::from_bytes(&cell[..])
                    .map_err(|_| Error::SpecAssert("len(cell) == BYTES_PER_CELL"))?,
            );
        }
        commitments.extend_from_slice(column.commitments);
        proofs.extend_from_slice(column.proofs);
    }
    kzg::verify_cell_kzg_proof_batch(&commitments, &cell_indices, &cells, &proofs)
}

/// `verify_data_column_sidecar` (gloas `p2p-interface.md`, modified): the
/// structural checks a gloas column sidecar must pass before its KZG proofs
/// are worth checking, against `kzg_commitments` from the bid of the block the
/// sidecar names.
///
/// Fulu's version reads the commitments off the sidecar and bounds their count
/// by the blob schedule. Gloas's does neither: the commitments are the
/// caller's, so the length checks compare the column against them directly.
pub fn gloas_verify_data_column_sidecar(
    sidecar: &gloas::DataColumnSidecar,
    kzg_commitments: &[KzgCommitment],
) -> bool {
    // The sidecar index must be within the valid range.
    if sidecar.index as usize >= preset::NUMBER_OF_COLUMNS {
        return false;
    }
    // A sidecar for zero blobs is invalid.
    if sidecar.column.is_empty() {
        return false;
    }
    // The column length must be equal to the number of commitments and proofs.
    sidecar.column.len() == kzg_commitments.len()
        && sidecar.column.len() == sidecar.kzg_proofs.len()
}

/// `verify_data_column_sidecar_kzg_proofs` (gloas `p2p-interface.md`,
/// modified): [`verify_data_column_sidecar_kzg_proofs`] with `kzg_commitments`
/// supplied by the caller rather than carried by the sidecar. Malformed input
/// fails verification here too (consensus-specs #5904).
pub fn gloas_verify_data_column_sidecar_kzg_proofs(
    sidecar: &gloas::DataColumnSidecar,
    kzg_commitments: &[KzgCommitment],
) -> Result<bool> {
    verify_column_cells(
        sidecar.index,
        &sidecar.column,
        kzg_commitments,
        &sidecar.kzg_proofs,
    )
}

/// Where `blob_kzg_commitments` sits among `BeaconBlockBody`'s fields, as an
/// index into the leaves of the body's merkle tree.
///
/// Fulu's body's field count rounds up to two to the
/// `KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH`th power leaves, and this is a
/// position within them rather than a generalized index; the fixture suite
/// states the generalized index, which is this plus the leaf offset. Nothing
/// derives it from the container, because nothing here can: SSZ field order is
/// declaration order, and a field added to the body would move this silently.
/// `the_commitments_subtree_index_is_the_bodys_own_position` only pins this
/// constant against the fixture's stated generalized index, so it is a typo
/// guard, not a schema-change guard: it never touches `BeaconBlockBody`. What
/// actually catches a field shifting this position is the `merkle_proof`
/// fixtures' end-to-end check, which decodes a real `BeaconBlockBody`,
/// recomputes its `hash_tree_root()`, and drives it through
/// `verify_data_column_sidecar_inclusion_proof`.
pub const BLOB_KZG_COMMITMENTS_SUBTREE_INDEX: u64 = 11;

/// The specification's `verify_data_column_sidecar_inclusion_proof`
/// (`specs/fulu/p2p-interface.md`): the commitments a sidecar carries are the
/// ones the block it names actually committed to.
///
/// The third of the sidecar checks, and the one that ties a sidecar to a
/// block. Without it a peer could pair a valid column with any block header it
/// liked, and the KZG check would still pass, since that only compares cells
/// against the commitments in the same sidecar.
///
/// Every sidecar of one block proves the same list against the same body root,
/// so a caller checking many sidecars of one block may cache the result on
/// `(kzg_commitments, kzg_commitments_inclusion_proof, signed_block_header)`;
/// the specification says as much. Nothing caches it yet.
pub fn verify_data_column_sidecar_inclusion_proof(sidecar: &fulu::DataColumnSidecar) -> bool {
    is_valid_merkle_branch(
        sidecar.kzg_commitments.hash_tree_root(),
        &sidecar.kzg_commitments_inclusion_proof,
        preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH as u64,
        BLOB_KZG_COMMITMENTS_SUBTREE_INDEX,
        sidecar.signed_block_header.message.body_root,
    )
}

/// The specification's `is_data_available` for fulu
/// (`specs/fulu/fork-choice.md`): every column sidecar sampled for the block
/// at `beacon_block_root` must be individually valid and must belong to that
/// block.
///
/// Unlike deneb's version, this takes no commitments of its own: fulu's
/// `is_data_available` does not either, since sampling checks each sidecar
/// against the commitment list it itself carries
/// ([`verify_data_column_sidecar`]) rather than the caller cross-checking a
/// separate list. That list is tied to the block by the two checks
/// consensus-specs #5765 (v1.7.0-beta.5) added here: the sidecar's header
/// must hash to `beacon_block_root`, and its inclusion proof must place the
/// commitments under that header's body root. Without them a valid sidecar of
/// any other block passed, KZG batch and all.
///
/// An evidence value with no sidecars is vacuously available, matching the
/// specification's `all(... for ... in column_sidecars)` over an empty
/// sequence; a caller simulating "not all required columns have been sampled"
/// must reject the block itself rather than relying on this to do it, since
/// nothing about an empty list is distinguishable here from "this block
/// needed no sampling at all".
///
/// [`DataAvailability::ColumnsVerified`] is accepted without running anything:
/// its constructor promised the same checks already ran on each sidecar.
pub fn is_data_available_columns(
    beacon_block_root: Root,
    evidence: &DataAvailability,
    config: &Config,
) -> Result<bool> {
    let sidecars = match evidence {
        DataAvailability::Columns(sidecars) => sidecars,
        DataAvailability::NotRequired | DataAvailability::ColumnsVerified => return Ok(true),
        DataAvailability::Blobs { .. } => {
            return Err(Error::SpecAssert(
                "a fulu block's data availability is judged on column sidecars",
            ));
        }
    };
    for sidecar in sidecars {
        if !(sidecar.signed_block_header.message.hash_tree_root() == beacon_block_root
            && verify_data_column_sidecar(sidecar, config)
            && verify_data_column_sidecar_inclusion_proof(sidecar)
            && verify_data_column_sidecar_kzg_proofs(sidecar)?)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `is_data_available` (gloas `fork-choice.md`, modified): every column
/// sidecar sampled for the payload must be individually valid against
/// `kzg_commitments`, the commitments on the bid of the block the payload
/// belongs to.
///
/// `sidecars` and `kzg_commitments` are the two values the specification's
/// `retrieve_column_sidecars_and_kzg_commitments` returns. The caller reads
/// the commitments off the stored block instead, since the store already holds
/// that bid. An empty `sidecars` is that retrieval returning none, and
/// `all()` over an empty list holds, so a live caller must not pass an empty
/// slice for a payload it has not sampled. That is the only encoding of "no
/// sidecars": gloas evidence has no variant of [`DataAvailability`], so
/// neither an older fork's check nor this one can read the other's evidence.
pub fn is_data_available_gloas_columns(
    sidecars: &[gloas::DataColumnSidecar],
    kzg_commitments: &[KzgCommitment],
) -> Result<bool> {
    for sidecar in sidecars {
        if !(gloas_verify_data_column_sidecar(sidecar, kzg_commitments)
            && gloas_verify_data_column_sidecar_kzg_proofs(sidecar, kzg_commitments)?)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// Pull-up tip helper
// ---------------------------------------------------------------------------

/// Eagerly computes what `block_root`'s post-state's justification and
/// finality *would* become at the next epoch boundary, without waiting for an
/// actual block at that boundary to realize it on-chain.
///
/// This is what lets [`get_voting_source`] treat a block from a prior epoch as
/// already having the checkpoint its own chain is clearly heading towards,
/// rather than being stuck with whatever its post-state's
/// `current_justified_checkpoint` was at the moment it was imported.
///
/// The specification's function, over a block already in the store. [`on_block`]
/// does not call it: it computes the same checkpoints
/// ([`pulled_up_checkpoints`]) from the post-state it still holds, so that they
/// can refuse the block, and stores them with it
/// ([`Store::commit_beacon_block`](ethlambda_storage::Store::commit_beacon_block)).
/// This is what gives them to a block a test stores without `on_block`.
///
/// `target_totals` is the block's unslashed target balances when the caller
/// has them; `None` makes this scan the registry once. Either way the totals
/// are cached under `block_root`.
pub fn compute_pulled_up_tip(
    store: &mut Store,
    block_root: Root,
    block_slot: Slot,
    config: &Config,
    target_totals: Option<TargetBalances>,
) -> Result<()> {
    let state = read_state(store, block_root)?
        .ok_or(Error::SpecAssert("block_root in store.block_states"))?;

    let (current_justified, finalized) =
        pulled_up_checkpoints(store, &state, block_root, config, target_totals)?;

    store.set_unrealized_justification(block_root, block_slot, current_justified);
    update_unrealized_checkpoints(store, current_justified, finalized)?;

    // If the block is from a prior epoch, apply the realized values. `block_slot`
    // is passed in rather than read back, which would decode a whole stored
    // block to recover a field the caller has.
    let block_epoch = compute_epoch_at_slot(block_slot);
    let current_epoch = read_current_epoch(store, config)?;
    if block_epoch < current_epoch {
        update_checkpoints(store, current_justified, finalized)?;
    }
    Ok(())
}

/// The `(current_justified, finalized)` checkpoints `state` heads towards, the
/// specification's `process_justification_and_finalization` run on a copy.
///
/// From altair on this clones nothing: the step reads and writes a handful of
/// fields, so it runs on a [`JustificationState`] extracted from `state` and
/// reads the total active balance from the store's cache. `target_totals` is the
/// block's unslashed target balances when the caller has them: derived from its
/// parent's cached totals (see [`totals_from_parent`]), or scanned while the
/// execution client was asked (see [`speculate_transition`]). The registry is
/// scanned only without them, and either way they are cached under
/// `block_root`. Phase0 keeps the specification's own shape, since it replays
/// stored pending attestations instead of reading flags.
///
/// In debug builds every call also runs the full path and asserts it agrees,
/// totals included, so the fork choice fixtures check the incremental ones on
/// each block.
fn pulled_up_checkpoints(
    store: &Store,
    state: &BeaconState,
    block_root: Root,
    config: &Config,
    target_totals: Option<TargetBalances>,
) -> Result<(Checkpoint, Checkpoint)> {
    if state.fork_name() == ForkName::Phase0 {
        return full_pulled_up_checkpoints(state, config);
    }

    let mut justification = JustificationState::from_state(state);
    if tracks_epoch(justification.current_epoch) {
        let totals = match target_totals {
            Some(totals) => {
                // Only a total the caller brought is checked (extended, or
                // scanned during the speculation): one scanned here would be
                // compared with a second copy of the same scan.
                #[cfg(debug_assertions)]
                assert_eq!(
                    totals,
                    compute_target_balances(state)?,
                    "incremental target balances diverged from a full scan"
                );
                totals
            }
            None => compute_target_balances(state)?,
        };
        store.target_balance_cache().insert(block_root, totals);

        // Floored exactly as `ParticipationTotals` floors its three totals;
        // the cached total active balance is floored already.
        let floor = |total: Gwei| total.max(preset::EFFECTIVE_BALANCE_INCREMENT);
        let total_active_balance = store.active_balance_cache().total_active_balance(state)?;
        justification.weigh(
            total_active_balance,
            floor(totals.previous),
            floor(totals.current),
            |epoch| get_block_root(state, epoch),
        )?;
    }

    let outcome = (
        justification.current_justified_checkpoint,
        justification.finalized_checkpoint,
    );
    #[cfg(debug_assertions)]
    assert_eq!(
        outcome,
        full_pulled_up_checkpoints(state, config)?,
        "state-free pulled-up tip diverged from the specification's copy"
    );
    Ok(outcome)
}

/// [`pulled_up_checkpoints`] the way the specification states it: advance a
/// copy of `state` through `process_justification_and_finalization`.
///
/// `get_state` hands back a shared `Arc`, so the copy matches the
/// specification's own `.copy()`: the store's cached entry for the block must
/// be left exactly as the block itself produced it. Through the
/// fork-dispatching wrapper rather than phase0's version directly: altair
/// rewrote this step to read participation flags instead of replaying stored
/// attestations, so calling phase0's against an altair or later state fails
/// outright, which is what made every `fork_choice` case that crosses an epoch
/// boundary fail.
fn full_pulled_up_checkpoints(
    state: &BeaconState,
    config: &Config,
) -> Result<(Checkpoint, Checkpoint)> {
    let mut state = state.clone();
    stf::epoch::process_justification_and_finalization(&mut state, config)?;
    Ok((
        state.current_justified_checkpoint(),
        state.finalized_checkpoint(),
    ))
}

// ---------------------------------------------------------------------------
// on_block helpers
// ---------------------------------------------------------------------------

/// `record_block_timeliness`'s verdict for a block at `block_slot`: whether it
/// arrived before each of its slot's two deadlines,
/// `[ATTESTATION_TIMELINESS_INDEX, PTC_TIMELINESS_INDEX]`, which is the value
/// [`on_block`] then stores as
/// [`Store::block_timeliness`](ethlambda_storage::Store::block_timeliness) for
/// [`update_proposer_boost_root`] and [`is_head_late`] to read back.
///
/// Split from the write so [`on_block`] can gate the (otherwise unconditional)
/// proposer-boost head computation on the same answer *before* the block joins
/// the store, and take the slot from the block it already holds rather than
/// decoding it back out of the store (`Store::block_entry` decodes the whole
/// signed block on a beacon directory).
///
/// Before gloas there is one deadline, the attestation one, so both entries
/// repeat its verdict: nothing before gloas tells a PTC deadline apart, and
/// [`is_head_late`] only reads the attestation entry. Gloas modifies the
/// function: a block is timely for a deadline only if it arrived in its own
/// slot and before that deadline, and the two deadlines are gloas's own
/// attestation deadline ([`get_attestation_due_ms`]) and the payload
/// timeliness committee's ([`get_payload_attestation_due_ms`]).
///
/// The attestation deadline is chosen by the clock's epoch and the PTC entry
/// by the block's own `rules`; they can disagree only when the block is not
/// from the current slot, where every entry is `false` either way.
fn block_timeliness(
    store: &Store,
    block_slot: Slot,
    rules: ForkRules,
    config: &Config,
) -> Result<[bool; 2]> {
    let time_into_slot_ms = read_time_into_slot_ms(store, config)?;
    let current_slot = read_current_slot(store, config)?;
    let is_current_slot = current_slot == block_slot;
    let epoch = compute_epoch_at_slot(current_slot);
    let attestation_threshold_ms = get_attestation_due_ms(epoch, config);
    Ok(match rules {
        ForkRules::PreGloas => {
            let is_timely = is_current_slot && time_into_slot_ms < attestation_threshold_ms;
            [is_timely, is_timely]
        }
        ForkRules::Gloas => {
            let ptc_threshold_ms = get_payload_attestation_due_ms(config);
            [
                is_current_slot && time_into_slot_ms < attestation_threshold_ms,
                is_current_slot && time_into_slot_ms < ptc_threshold_ms,
            ]
        }
    })
}

/// The first slot of the lookahead window `epoch`'s proposer shuffling opens
/// in: `MIN_SEED_LOOKAHEAD` epochs before `epoch` itself starts.
pub fn compute_shuffling_lookahead_start_slot(epoch: Epoch) -> Slot {
    let lookahead_epoch = epoch.saturating_sub(preset::MIN_SEED_LOOKAHEAD);
    compute_start_slot_at_epoch(lookahead_epoch)
}

/// The last slot before `epoch`'s proposer shuffling could still change: one
/// before [`compute_shuffling_lookahead_start_slot`].
pub fn compute_shuffling_dependent_slot(epoch: Epoch) -> Slot {
    compute_shuffling_lookahead_start_slot(epoch).saturating_sub(1)
}

/// Like [`get_ancestor`], but stops at the lowest indexed ancestor on
/// `root`'s chain instead of failing when the walk would need to step past
/// it.
///
/// The specification's own `get_ancestor` never needs this: a full node's
/// earliest block is genesis, at slot 0, so a walk toward any real target
/// slot always terminates there. A checkpoint-synced node's anchor is not
/// slot 0, and its `parent_root` is a real historical root this store never
/// held, so [`get_ancestor`] would raise `SpecAssert("root in store.blocks")`
/// stepping past it. [`get_shuffling_dependent_root`] is the one caller that
/// can ask for a slot below the anchor (shortly after sync, the dependent
/// slot for the current epoch can still be that low), so it uses this
/// instead: the lowest indexed ancestor is the anchor itself for every chain
/// this store holds, since everything in it descends from that one root, so
/// two different chains asking this the same question both land on it and
/// answer the same way `get_ancestor` would once genesis, rather than the
/// anchor, is the floor.
fn get_ancestor_or_lowest_indexed(
    index: &HashMap<Root, (Slot, Root)>,
    root: Root,
    slot: Slot,
) -> Root {
    let mut current = root;
    loop {
        let Some(&(block_slot, parent_root)) = index.get(&current) else {
            // `current` is not itself indexed. Every caller starts this walk
            // from an indexed root, so this only happens after stepping to a
            // `parent_root` the loop below already checked is indexed, which
            // makes this branch unreachable; kept as a safe fallback rather
            // than an `expect`, since returning wherever the walk got to is
            // still a sound answer even if that invariant ever slipped.
            return current;
        };
        if block_slot <= slot || !index.contains_key(&parent_root) {
            return current;
        }
        current = parent_root;
    }
}

/// The block that fixed `epoch`'s proposer shuffling on `root`'s chain: the
/// ancestor of `root` at [`compute_shuffling_dependent_slot`], or the lowest
/// indexed ancestor on `root`'s chain if that slot is not covered; see
/// [`get_ancestor_or_lowest_indexed`] for why the second case is sound.
///
/// Serves gloas unchanged. Gloas's `get_shuffling_dependent_root` walks from a
/// `PENDING` node with its payload-aware `get_ancestor` and returns the root of
/// the node it lands on; that walk picks each step by `block.slot` alone (see
/// [`gloas_get_ancestor`]), so the root is the one this index walk
/// answers, and the payload status the gloas walk threads through is
/// discarded.
pub fn get_shuffling_dependent_root(
    index: &HashMap<Root, (Slot, Root)>,
    root: Root,
    epoch: Epoch,
) -> Root {
    get_ancestor_or_lowest_indexed(index, root, compute_shuffling_dependent_slot(epoch))
}

/// Boosts `root`'s weight, if it is the first block seen for its slot, arrived
/// on time, and shares `head`'s proposer shuffling.
///
/// The shuffling check is what `v1.7.0` added over the boost's original rule
/// (timely and first, full stop): a block whose proposer shuffling has already
/// diverged from the chain fork choice currently follows is not boosted, so
/// the boost cannot itself be the thing that drags the head onto a branch with
/// a different, no-longer-relevant view of who was supposed to propose it.
///
/// `head` must be the head [`walk_head`] found *before* `root` joined the
/// store: [`on_block`] is this
/// function's only caller, and it passes exactly that. `index` should include
/// `root`'s own entry (`on_block` extends its own pre-insertion index with it
/// rather than re-scanning `LiveChain`), or the walk below falls back to
/// whatever the closest indexed ancestor answers, per
/// [`get_ancestor_or_lowest_indexed`].
///
/// `epoch` is the store's current one, which [`on_block`] reads before it
/// writes anything, so nothing here can fail once the block is stored.
///
/// `pub(crate)`, not `pub`: this one's `index` parameter is this crate's own
/// adaptation, not a transcription, and [`on_block`] is its only caller.
pub(crate) fn update_proposer_boost_root(
    store: &mut Store,
    index: &HashMap<Root, (Slot, Root)>,
    head: Root,
    root: Root,
    epoch: Epoch,
) {
    let is_first_block = store.proposer_boost_root().is_zero();
    let is_timely = store
        .block_timeliness(&root)
        .expect("on_block records the block's timeliness before this runs, on the same root")
        [constants::ATTESTATION_TIMELINESS_INDEX];
    let head_dependent_root = get_shuffling_dependent_root(index, head, epoch);
    let block_dependent_root = get_shuffling_dependent_root(index, root, epoch);
    let is_same_dependent_root = head_dependent_root == block_dependent_root;

    if is_timely && is_first_block && is_same_dependent_root {
        store.set_proposer_boost_root(root);
    }
}

// ---------------------------------------------------------------------------
// on_tick helpers
// ---------------------------------------------------------------------------

/// The specification's `on_tick_per_slot(store, time_ms)`: advances `store`
/// to `time_ms` (Unix milliseconds), one slot boundary at a time from where
/// it was.
///
/// [`on_tick_ms`] is what actually calls this in a loop to catch up more than
/// one slot at once; called directly, `time_ms` must already be at most one
/// slot ahead of `store`'s current slot for the "new slot" resets below to
/// fire at the right boundary.
///
/// Returns nothing, as the specification's does, so checkpoints that do not
/// move at an epoch's start because a row does not read back are logged and
/// left as they were, for the next import or epoch to move. The clock itself
/// must read: a resume checks that before the node runs
/// ([`Store::verify_fork_choice_metadata`](ethlambda_storage::Store::verify_fork_choice_metadata)).
pub fn on_tick_per_slot_ms(store: &mut Store, time_ms: u64, config: &Config) {
    let previous_slot = get_current_slot(store, config);

    store.set_time_ms(time_ms).expect("set time");

    let current_slot = get_current_slot(store, config);

    // If this is a new slot, reset store.proposer_boost_root.
    if current_slot > previous_slot {
        store.set_proposer_boost_root(Root::ZERO);
    }

    // If a new epoch, pull-up justification and finalization from previous
    // epoch.
    if current_slot > previous_slot && compute_slots_since_epoch_start(current_slot) == 0 {
        let realized = read_unrealized_checkpoints(store)
            .and_then(|(justified, finalized)| update_checkpoints(store, justified, finalized));
        if let Err(err) = realized {
            error!(%err, current_slot, "The checkpoints were not pulled up at the epoch's start");
        }
    }
}

// ---------------------------------------------------------------------------
// on_attestation helpers
// ---------------------------------------------------------------------------

/// Rejects an attestation whose target is not the current or previous epoch,
/// relative to `store`'s own clock.
///
/// Only checked for attestations arriving directly (not inside a block):
/// a block-borne attestation may target an epoch that has since passed, since
/// the block itself is being processed after the fact.
///
/// Takes `data` directly rather than an [`Attestation`]: this and
/// [`validate_on_attestation`] read nothing from an attestation besides its
/// fork-invariant `data`, so neither needs to know which of
/// [`Attestation`]'s shapes the caller actually has. See the module
/// documentation.
pub fn validate_target_epoch_against_current_time(
    store: &Store,
    data: AttestationData,
    config: &Config,
) -> Result<()> {
    let target = data.target;
    let current_epoch = read_current_epoch(store, config)?;
    // Use GENESIS_EPOCH for previous when genesis to avoid underflow.
    let previous_epoch = if current_epoch > constants::GENESIS_EPOCH {
        current_epoch - 1
    } else {
        constants::GENESIS_EPOCH
    };
    verify(
        target.epoch == current_epoch || target.epoch == previous_epoch,
        "target.epoch in [current_epoch, previous_epoch]",
    )
}

/// Every check `on_attestation` requires before it may look up or update
/// anything in `store`. See [`validate_target_epoch_against_current_time`]
/// for why this takes `data` rather than an [`Attestation`].
///
/// `rules` selects gloas's `data.index` rules where the attestation is a gloas
/// one; see [`ForkRules`].
pub fn validate_on_attestation(
    store: &Store,
    data: AttestationData,
    rules: ForkRules,
    is_from_block: bool,
    config: &Config,
) -> Result<()> {
    validate_on_attestation_indexed(
        store,
        data,
        rules,
        is_from_block,
        config,
        &read_block_index(store)?,
    )
}

/// [`validate_on_attestation`] against an already-built block index.
///
/// Takes `index` (`root -> (slot, parent_root)`, [`Store::block_index`]'s own
/// shape) for the reason [`filter_block_tree`] does: a caller validating every
/// attestation carried in one block ([`on_block_attestation`]) would otherwise
/// re-scan `Table::LiveChain` once per attestation, and that table holds a
/// row per imported block in the unfinalized window: the beacon arm of
/// [`Store::update_checkpoints`](ethlambda_storage::Store::update_checkpoints)
/// prunes it below the finalized block's own slot on each finalization
/// advance, so its size follows the distance from the finalized block to the
/// head, and grows with every block while finality stalls.
fn validate_on_attestation_indexed(
    store: &Store,
    data: AttestationData,
    rules: ForkRules,
    is_from_block: bool,
    config: &Config,
    index: &HashMap<Root, (Slot, Root)>,
) -> Result<()> {
    let target = data.target;

    // If the given attestation is not from a beacon block message, we have to
    // check the target epoch scope.
    if !is_from_block {
        validate_target_epoch_against_current_time(store, data, config)?;
    }

    // Check that the epoch number and slot number are matching.
    verify(
        target.epoch == compute_epoch_at_slot(data.slot),
        "target.epoch == compute_epoch_at_slot(attestation.data.slot)",
    )?;

    // Attestation target must be for a known block. If target block is
    // unknown, delay consideration until block is found.
    verify(
        holds_block(store, target.root)?,
        "target.root in store.blocks",
    )?;

    // Attestations must be for a known block. If block is unknown, delay
    // consideration until the block is found.
    let (head_block_slot, _) = *index.get(&data.beacon_block_root).ok_or(Error::SpecAssert(
        "attestation.data.beacon_block_root in store.blocks",
    ))?;
    // Attestations must not be for blocks in the future. If not, the
    // attestation should not be considered.
    verify(
        head_block_slot <= data.slot,
        "store.blocks[attestation.data.beacon_block_root].slot <= attestation.data.slot",
    )?;

    // [New in Gloas:EIP7732] `index` is the payload flag, not a committee index.
    if rules == ForkRules::Gloas {
        verify(data.index <= 1, "attestation.data.index in [0, 1]")?;
        if head_block_slot == data.slot {
            verify(
                data.index == 0,
                "attestation.data.index == 0 for a same-slot vote",
            )?;
        }
        // If attesting for a full node, the payload must be known.
        if data.index == 1 {
            verify(
                is_payload_verified(store, data.beacon_block_root)?,
                "is_payload_verified(store, attestation.data.beacon_block_root)",
            )?;
        }
    }

    // LMD vote must be consistent with FFG vote target. Gloas's own
    // `get_checkpoint_block` answers the same root through a payload-aware walk
    // (see [`gloas_get_ancestor`]), so the index-only walk serves both
    // forks and spares a gloas attestation one block decode per hop.
    let checkpoint_block = get_checkpoint_block(index, data.beacon_block_root, target.epoch)?;
    verify(
        target.root == checkpoint_block,
        "target.root == get_checkpoint_block(store, attestation.data.beacon_block_root, target.epoch)",
    )?;

    // Attestations can only affect the fork choice of subsequent slots. Delay
    // consideration in the fork choice until their slot is in the past.
    verify(
        read_current_slot(store, config)? >= data.slot.saturating_add(1),
        "get_current_slot(store) >= attestation.data.slot + 1",
    )?;

    Ok(())
}

/// Records an attestation as each attester's latest message, for every
/// attesting index that is not a known equivocator.
///
/// Before gloas, an attester's latest message only ever moves to a later
/// target epoch: an attestation for an epoch already superseded by that
/// attester's own later vote is simply not the freshest thing known about
/// them anymore. Gloas orders by the attestation's slot instead, and records
/// whether the vote is for the block's full payload (`data.index == 1`); see
/// [`ForkRules`].
///
/// Takes `attesting_indices` and `data` rather than an [`Attestation`]: by
/// the time [`on_attestation`] calls this, [`Attestation::verified_attesting_indices`]
/// has already resolved the one fork-specific fact this needed out of it.
///
/// One attestation is one vote batch for the store's cached fork-choice
/// weights: [`Store::record_latest_messages`] records every attester's message
/// and moves their weight under one lock, which is what keeps
/// [`get_head`] from tallying every latest message again.
pub fn update_latest_messages(
    store: &mut Store,
    attesting_indices: &[ValidatorIndex],
    data: AttestationData,
    rules: ForkRules,
) {
    let target = data.target;
    let message = LatestMessage {
        epoch: target.epoch,
        slot: data.slot,
        root: data.beacon_block_root,
        payload_present: rules == ForkRules::Gloas && data.index == 1,
    };
    store.record_latest_messages(attesting_indices, message, |existing| match rules {
        ForkRules::PreGloas => target.epoch > existing.epoch,
        ForkRules::Gloas => data.slot > existing.slot,
    });
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------
//
// These six are the only functions in this file the specification itself
// lists as the sole ways to change `store`; each validates before it mutates
// anything, so a rejected call leaves `store` exactly as it found it, matching
// its requirement that "invalid calls to handlers must not modify store".
// One non-handler also takes `&mut Store`. [`get_head`], above, records the
// head it just computed, which is not a validity-gated mutation a rejected
// call would need rolled back, just a derived value kept in sync with every
// call.

/// The specification's `on_tick(store, time_ms)`: advances `store` to
/// `time_ms` (Unix milliseconds), running [`on_tick_per_slot_ms`] once per
/// slot boundary crossed so that none of them are skipped even if `time_ms`
/// jumps forward by more than one slot since the last call.
///
/// Milliseconds since consensus-specs #5667/#5668 (v1.7.0-beta.3), which
/// moved `Store.time` and `Store.genesis_time` to `time_ms` and
/// `genesis_time_ms`: the sub-slot deadlines (block timeliness, the proposer
/// reorg cutoff, gloas's payload deadlines) are judged on the millisecond an
/// event arrived at, not the second. Slot boundaries are
/// `compute_time_at_slot_ms`, so a slot need not last a whole number of
/// seconds.
pub fn on_tick_ms(store: &mut Store, time_ms: u64, config: &Config) {
    let genesis_time_ms = seconds_to_milliseconds(store.config().genesis_time);
    let tick_slot = time_ms.saturating_sub(genesis_time_ms) / config.slot_duration_ms;
    while get_current_slot(store, config) < tick_slot {
        let next_slot = get_current_slot(store, config).saturating_add(1);
        let next_slot_time_ms =
            genesis_time_ms.saturating_add(next_slot.saturating_mul(config.slot_duration_ms));
        on_tick_per_slot_ms(store, next_slot_time_ms, config);
    }
    on_tick_per_slot_ms(store, time_ms, config);
}

/// [`on_tick_ms`] at `time`, in Unix seconds: the unit the fixture formats'
/// `tick` steps still write (the generators convert with
/// `milliseconds_to_seconds`), and what this crate's tests tick in.
pub fn on_tick(store: &mut Store, time: u64, config: &Config) {
    on_tick_ms(store, seconds_to_milliseconds(time), config);
}

/// Validates and applies `signed_block`, adding it and its resulting
/// post-state to `store`.
///
/// Takes `signed_block` by value rather than by reference (a departure from
/// the specification's own signature, which makes no such distinction in
/// Python): every fork's block carries its whole body, and taking ownership
/// lets it move directly into
/// [`Store::insert_signed_block`](ethlambda_storage::Store::insert_signed_block)
/// on success instead of being cloned there. A caller that still needs its
/// own copy afterward clones before calling, same as the store's own state
/// entries do explicitly inside this function.
///
/// `blob_evidence` is this module's own addition, beyond the specification's
/// two-argument `on_block(store, signed_block)`: see [`DataAvailability`]'s
/// documentation for why deneb, electra, and fulu's data-availability check
/// needs one. A pre-deneb block, or one with no blob commitments, never
/// reads it; [`DataAvailability::NotRequired`] is the right value to pass in
/// that case.
///
/// `payload_validity` is this module's second such addition: what an execution
/// client said about this block's payload, or [`PayloadValidity::NotRequired`]
/// when there was nothing to ask. See its own documentation, and the module
/// documentation's "`on_block`'s execution engine", for how it reaches
/// [`stf::state_transition`] and what it records.
pub fn on_block(
    store: &mut Store,
    signed_block: SignedBeaconBlock,
    config: &Config,
    blob_evidence: &DataAvailability,
    payload_validity: &PayloadValidity,
    committees: &CommitteeCache,
) -> Result<()> {
    on_block_speculative(
        store,
        signed_block,
        config,
        blob_evidence,
        payload_validity,
        committees,
        None,
    )
}

/// The state transition of one block, computed ahead of [`on_block`]: while the
/// execution client is asked about its payload, when there is one to ask
/// about, and on its own otherwise, which keeps the import's store writes a
/// step of their own (the chain actor's `cl` and `store` sections).
///
/// Opaque on purpose: the only thing a holder can do with one is hand it to
/// [`on_block_speculative`], which decides whether it may stand in for the
/// transition `on_block` would otherwise run. Until then it is a local value:
/// the block, its post-state and its fork choice records have not reached the
/// store, and dropping it costs only the work. Computing it may still write
/// content-keyed cache entries, the checkpoint balances an epoch-crossing or
/// epoch-first block brings (see [`speculate_transition`]), which are the
/// entries `on_block` would write and are correct whether or not the block
/// imports.
///
/// # Why it is the transition `on_block` would run
///
/// `on_block` reads the verdict in one place,
/// [`PayloadValidity::execution_engine`], to pick the [`stf::ExecutionEngine`]
/// the transition consults: `invalid()` for [`PayloadValidity::Invalidated`],
/// `valid()` for every other verdict (`NotRequired`, `Validated` and
/// `Optimistic` alike). So a transition run with `valid()` is byte for byte the
/// one `on_block` runs for every verdict except `Invalidated`, and for that one
/// the speculation is simply not used. [`Self::stands_in_for`] asks that same
/// function rather than naming the verdicts again, so a change to which engine
/// a verdict selects changes which speculations are used along with it.
///
/// The inputs are the same too. [`transition_block`] takes the store by shared
/// reference and reads two things off it: the epoch-boundary state the
/// precompute worker cached, and, through [`cache_boundary_balances`], the
/// boundary balance cache it fills. Both are keyed by content (a checkpoint,
/// that is an epoch and a block root), so what they hold does not depend on
/// when they are consulted. Everything else is the parent's post-state, the
/// block, the config and the committee and active-balance caches, which are
/// content-keyed as well. The chain actor handles one message at a time, so
/// nothing mutates the store between this computation and `on_block`'s own.
///
/// That last sentence is an argument, not something the types enforce, so
/// builds with debug assertions (the test suite's `release-fast` included)
/// check it: whenever [`on_block_speculative`] uses a speculation it also runs
/// the transition itself and panics unless both agree on the outcome and, for
/// a success, on the post-state root and the target-balance delta.
pub struct SpeculativeTransition {
    block_root: Root,
    parent_root: Root,
    /// The engine it was computed with, always `valid()`. Kept so
    /// [`Self::stands_in_for`] compares it with the one `on_block` would pick
    /// rather than restating which verdicts that is.
    engine: stf::ExecutionEngine,
    /// What [`transition_block`] returned: the post-state, or the error alone.
    transition: Result<BeaconState>,
    /// What the transition's attestations added to the unslashed target
    /// balances, which the import reads after the transition to extend the
    /// parent's cached totals (see `helpers::target_balances`). A used
    /// speculation's transition never runs again, so its delta has to come
    /// with it.
    target_delta: TargetBalanceDelta,
    /// The post-state's unslashed target balances, which
    /// [`compute_pulled_up_tip`] weighs justification with: the parent's
    /// cached totals plus `target_delta` when they extend, or else one
    /// registry scan, made here so it overlaps the execution client's answer
    /// (see [`speculated_target_totals`]). `None` where the import reads no
    /// totals, or the scan failed, which leaves it to `on_block`.
    target_totals: Option<TargetBalances>,
}

impl SpeculativeTransition {
    /// Whether this was computed for the block with this root and parent root.
    pub fn is_for(&self, block_root: Root, parent_root: Root) -> bool {
        self.block_root == block_root && self.parent_root == parent_root
    }

    /// Whether this may stand in for the transition [`on_block`] runs for the
    /// block with this root and parent root under `payload_validity`: computed
    /// for that block, and with the engine that verdict makes `on_block`
    /// consult ([`PayloadValidity::execution_engine`]).
    ///
    /// [`on_block_speculative`] decides with this, and a caller counting what
    /// became of a speculation asks the same question, so the count cannot
    /// call a speculation used that `on_block` dropped.
    pub fn stands_in_for(
        &self,
        block_root: Root,
        parent_root: Root,
        payload_validity: &PayloadValidity,
    ) -> bool {
        self.is_for(block_root, parent_root)
            && self.engine.execution_valid == payload_validity.execution_engine().execution_valid
    }

    /// Panics unless `fresh`, the transition `on_block` computed itself, agrees
    /// with this speculation: the same outcome and, when it succeeded, the same
    /// post-state root and the same target-balance delta (`fresh_delta`, what
    /// that transition collected).
    ///
    /// Outcomes are compared through their `Debug` rendering, since the error
    /// type carries no `PartialEq`, and roots and deltas only on success, since
    /// a failed transition has no state. Debug builds only: it doubles the
    /// transition, which is the cost the speculation exists to hide.
    #[cfg(debug_assertions)]
    fn assert_agrees_with(&self, fresh: &Result<BeaconState>, fresh_delta: &TargetBalanceDelta) {
        let outcome = |transition: &Result<BeaconState>| format!("{:?}", transition.as_ref().err());
        assert_eq!(
            outcome(&self.transition),
            outcome(fresh),
            "the speculative transition disagrees with on_block's own on the outcome"
        );
        if let (Ok(speculated), Ok(fresh)) = (&self.transition, fresh) {
            assert_eq!(
                speculated.hash_tree_root(),
                fresh.hash_tree_root(),
                "the speculative transition disagrees with on_block's own on the post-state root"
            );
            assert_eq!(
                &self.target_delta, fresh_delta,
                "the speculative transition disagrees with on_block's own on the target-balance delta"
            );
        }
    }
}

/// [New in Gloas:EIP8560] The check [`on_block`] makes first, once the block is
/// known not to be imported already: a block subject to EIP-8560, one whose
/// slot's epoch is at or after `GLOAS_FORK_EPOCH` on a node enforcing it
/// ([`Store::eip_8560_applies`]), carries no attester slashing.
///
/// The state transition is unchanged (EIP-8560 is a soft fork), so the block
/// is refused here, ahead of it, and its slashings never reach
/// [`on_attester_slashing`]: the chain actor runs that only for a block
/// `on_block` imported. A block from before the fork is never subject to it,
/// whenever it is imported. One function for both callers, so
/// [`speculate_transition`] refuses exactly the blocks `on_block` would refuse
/// here.
fn check_eip_8560(store: &Store, signed_block: &SignedBeaconBlock) -> Result<()> {
    let applies = store.eip_8560_applies(compute_epoch_at_slot(signed_block.slot()));
    verify(
        !(applies && signed_block.has_attester_slashings()),
        "EIP-8560: len(block.body.attester_slashings) == 0",
    )
}

/// [New in Gloas:EIP7732] The check [`on_block`] makes right after finding the
/// parent's post-state: a gloas block that builds on its parent's full payload
/// needs that payload verified by `on_execution_payload_envelope`. Returns the
/// parent's payload status for a gloas block and `None` before gloas.
///
/// One function for both callers, so [`speculate_transition`] refuses exactly
/// the blocks `on_block` would refuse here.
fn check_parent_payload(
    store: &Store,
    signed_block: &SignedBeaconBlock,
    parent_root: Root,
    rules: ForkRules,
) -> Result<Option<PayloadStatus>> {
    match rules {
        ForkRules::Gloas => {
            let parent_status = get_parent_payload_status(store, signed_block)?;
            if parent_status == PayloadStatus::Full {
                verify(
                    is_payload_verified(store, parent_root)?,
                    "is_payload_verified(store, block.parent_root)",
                )?;
            }
            Ok(Some(parent_status))
        }
        ForkRules::PreGloas => Ok(None),
    }
}

/// The checks [`on_block`] makes between finding the parent's post-state and
/// the data-availability check: the block is not from the future, it is later
/// than the finalized epoch's first slot, its parent descends from the
/// finalized checkpoint, and, while finality has not passed the store's weak
/// subjectivity checkpoint, it is on that checkpoint's chain
/// ([`verify_weak_subjectivity_ancestry`]).
///
/// One function for both callers, so [`speculate_transition`] refuses exactly
/// the blocks `on_block` would refuse here, before either runs a transition.
/// `index` is the `LiveChain` snapshot `on_block` goes on using after these
/// checks, which is why it is a parameter.
fn check_timely_and_on_the_finalized_chain(
    store: &Store,
    signed_block: &SignedBeaconBlock,
    parent_root: Root,
    config: &Config,
    index: &HashMap<Root, (Slot, Root)>,
) -> Result<()> {
    // Blocks cannot be in the future. If they are, their consideration must
    // be delayed until they are in the past.
    verify(
        read_current_slot(store, config)? >= signed_block.slot(),
        "get_current_slot(store) >= block.slot",
    )?;

    // Check that block is later than the finalized epoch slot (optimization
    // to reduce calls to get_ancestor).
    let finalized_checkpoint = read_finalized_checkpoint(store)?;
    let finalized_slot = compute_start_slot_at_epoch(finalized_checkpoint.epoch);
    verify(
        signed_block.slot() > finalized_slot,
        "block.slot > finalized_slot",
    )?;
    // Check block is a descendant of the finalized block at the checkpoint
    // finalized slot. A single-call index: see `get_ancestor`'s documentation
    // for why a per-hop lookup would be the wrong trade, which does not apply
    // to this one walk.
    let finalized_checkpoint_block =
        get_checkpoint_block(index, parent_root, finalized_checkpoint.epoch)?;
    verify(
        finalized_checkpoint.root == finalized_checkpoint_block,
        "store.finalized_checkpoint.root == finalized_checkpoint_block",
    )?;
    match enforced_weak_subjectivity(store, &finalized_checkpoint)? {
        Some((ws, ws_slot)) => {
            verify_weak_subjectivity_ancestry(signed_block, parent_root, index, ws, ws_slot)
        }
        None => Ok(()),
    }
}

/// The weak subjectivity checkpoint fork choice holds the chain to
/// ([`Store::weak_subjectivity_checkpoint`], phase0 `weak-subjectivity.md`'s
/// sync procedure), with its epoch's first slot, while `finalized`, the
/// store's finalized checkpoint, is not past its epoch.
///
/// Past it the checkpoint is held by finality: the finalized checkpoint
/// moved there from the post-state of a block this check let in, so it
/// descends from the checkpoint's block, and every later block must descend
/// from it in turn. A walk to the checkpoint's epoch would also fail from
/// then on, since `LiveChain`, the index walked, is pruned to the finalized
/// block's slot.
fn enforced_weak_subjectivity(
    store: &Store,
    finalized: &Checkpoint,
) -> Result<Option<(Checkpoint, Slot)>> {
    let Some(ws) = store.weak_subjectivity_checkpoint() else {
        return Ok(None);
    };
    if finalized.epoch > ws.epoch {
        return Ok(None);
    }
    let ws_slot =
        ws.epoch
            .checked_mul(preset::slots_per_epoch())
            .ok_or(Error::ArithmeticOverflow(
                "weak_subjectivity_checkpoint.epoch * SLOTS_PER_EPOCH",
            ))?;
    Ok(Some((ws, ws_slot)))
}

/// Whether `signed_block`, building on `parent_root`, can be on the chain
/// whose block at `ws`'s epoch is `ws.root`, `ws_slot` being that epoch's
/// first slot:
///
/// - at `ws_slot`, it must be that block;
/// - after it, its epoch-`ws.epoch` checkpoint block, through its parent,
///   must be;
/// - before it, it must not build on that block once the block is indexed:
///   a block between the checkpoint's block and `ws_slot` would become that
///   epoch's checkpoint block in its place, for it and every descendant.
///
/// A block before `ws_slot` on another branch is let in: until the
/// checkpoint's block arrives nothing tells which branch leads to it, and
/// [`is_viable_leaf`] keeps such a branch from the head once it has.
fn verify_weak_subjectivity_ancestry(
    signed_block: &SignedBeaconBlock,
    parent_root: Root,
    index: &HashMap<Root, (Slot, Root)>,
    ws: Checkpoint,
    ws_slot: Slot,
) -> Result<()> {
    let slot = signed_block.slot();
    if slot == ws_slot {
        return verify(
            signed_block.message_hash_tree_root() == ws.root,
            "the block at the weak subjectivity epoch's first slot is weak_subjectivity_checkpoint.root",
        );
    }
    if slot > ws_slot {
        let ws_checkpoint_block = get_checkpoint_block(index, parent_root, ws.epoch)?;
        return verify(
            ws_checkpoint_block == ws.root,
            "weak_subjectivity_checkpoint.root == the block's checkpoint block at its epoch",
        );
    }
    if let Some(&(ws_block_slot, _)) = index.get(&ws.root)
        && slot > ws_block_slot
    {
        verify(
            get_ancestor(index, parent_root, ws_block_slot)? != ws.root,
            "no block between weak_subjectivity_checkpoint.root and its epoch's first slot",
        )?;
    }
    Ok(())
}

/// Runs `signed_block`'s state transition against its parent's post-state with
/// the execution engine assumed valid, without importing anything.
///
/// It also makes the two registry passes `on_block` would otherwise make after
/// the transition, since both read the post-state alone and so need no
/// verdict: at an epoch's first slot, the balances of the checkpoint the block
/// is ([`cache_first_slot_balances`]), and, when the parent's cached totals do
/// not extend to the block, its unslashed target balances
/// ([`speculated_target_totals`]). Both cost a pass over the registry, which on
/// mainnet is tens of milliseconds, and made here they overlap the execution
/// client's answer instead of following it. Done for a block that never
/// imports (an `INVALID` verdict, a block held), the work is wasted, and the
/// first leaves one entry nothing will read in a bounded cache.
///
/// The store is only read, with two exceptions, both keyed by a checkpoint
/// and so right whatever becomes of the block: an epoch-crossing block's
/// transition caches its boundary checkpoint's balances
/// ([`cache_boundary_balances`]) and counts a precomputed-state lookup, exactly
/// as `on_block`'s own transition would, and an epoch's first block caches its
/// own checkpoint's balances, as `on_block` would after the transition.
///
/// `None` when the parent has no post-state, the same condition under which
/// `on_block` fails with `block.parent_root in store.block_states`; the caller
/// then gets that failure from `on_block` itself. Also `None` when reading the
/// parent's state fails: this is optional work on the chain actor's thread, so
/// a storage error must not panic it here, and `on_block` meets the same error
/// on its own lookup and reports it there.
///
/// Also `None` for a block `on_block` would refuse before its own transition:
/// one that already has a post-state, one EIP-8560 refuses (see
/// [`check_eip_8560`]), a gloas block whose parent's full
/// payload is not verified (see [`check_parent_payload`]), one from the
/// future, one at or before the finalized epoch's first slot, one whose
/// parent does not descend from the finalized checkpoint, or one off the weak
/// subjectivity checkpoint's chain (see
/// [`check_timely_and_on_the_finalized_chain`]); both functions are the ones
/// `on_block` runs. A block arriving over req/resp carries no gossip-checked
/// signature, and the transition checks it only after advancing the parent's
/// state to the block's slot, so without this a block `on_block` rejects for
/// free could make the actor run that advance first. One of `on_block`'s
/// guards is left to the caller, since it cannot fire for a block the actor
/// speculates on: data availability, which `process_block` checks before it
/// gets here. An error the store reports for any of these reads is `None` too,
/// for the reason above.
///
/// `on_block`'s own checks still run, unchanged and in the same order, when the
/// speculation is handed to [`on_block_speculative`]; the ones here only decide
/// whether a transition is worth computing ahead of them.
pub fn speculate_transition(
    store: &Store,
    signed_block: &SignedBeaconBlock,
    config: &Config,
    committees: &CommitteeCache,
) -> Option<SpeculativeTransition> {
    let block_root = signed_block.message_hash_tree_root();
    let parent_root = signed_block.parent_root();
    if !matches!(
        store.has_state_at(signed_block.slot(), &block_root),
        Ok(false)
    ) {
        return None;
    }
    check_eip_8560(store, signed_block).ok()?;
    let parent_state = store.get_state(&parent_root).ok().flatten()?;
    let rules = ForkRules::of(signed_block.fork_name());
    check_parent_payload(store, signed_block, parent_root, rules).ok()?;
    let index = read_block_index(store).ok()?;
    check_timely_and_on_the_finalized_chain(store, signed_block, parent_root, config, &index)
        .ok()?;
    // The store's own tables, as `on_block_speculative` passes them.
    let active_balances = store.active_balance_cache();
    let pubkey_indices = store.pubkey_index_cache();
    let caches = stf::BlockCaches {
        committees,
        active_balances: &active_balances,
        pubkey_indices: &pubkey_indices,
    };
    let engine = stf::ExecutionEngine::valid();
    // Collected as `on_block_speculative`'s own transition would, since the
    // import reads it after the transition whichever one ran.
    let target_delta = TargetBalanceDelta::default();
    let transition = transition_block(
        store,
        &parent_state,
        parent_root,
        signed_block,
        true,
        config,
        &engine,
        caches,
        stf::block::BlockProcessingOptions {
            target_delta: Some(&target_delta),
            ..Default::default()
        },
    );
    let target_totals = transition.as_ref().ok().and_then(|post_state| {
        cache_first_slot_balances(store, post_state, block_root);
        speculated_target_totals(store, signed_block, &target_delta, post_state)
    });
    Some(SpeculativeTransition {
        block_root,
        parent_root,
        engine,
        transition,
        target_delta,
        target_totals,
    })
}

/// The unslashed target balances of `post_state`, `block`'s post-state, as
/// [`compute_pulled_up_tip`] would find them: the parent's cached totals plus
/// `delta` when they extend to the block ([`totals_from_parent`]), and
/// otherwise one scan of the registry. The scan is what an epoch's first block
/// costs, since its parent's totals belong to the epoch before.
///
/// `None` where [`pulled_up_checkpoints`] reads no totals (phase0, and the
/// first two epochs, see [`tracks_epoch`]), and when the scan fails: that is
/// optional work done ahead of the import, so the import repeats the scan and
/// reports the failure itself.
fn speculated_target_totals(
    store: &Store,
    block: &SignedBeaconBlock,
    delta: &TargetBalanceDelta,
    post_state: &BeaconState,
) -> Option<TargetBalances> {
    let parent_root = block.parent_root();
    let extended = totals_from_parent(&store.target_balance_cache(), &parent_root, block, delta);
    if extended.is_some() {
        return extended;
    }
    let reads_totals =
        post_state.fork_name() != ForkName::Phase0 && tracks_epoch(get_current_epoch(post_state));
    if !reads_totals {
        return None;
    }
    compute_target_balances(post_state).ok()
}

/// [`on_block`] with an optional transition computed ahead of time.
///
/// Every check `on_block` makes runs unchanged and in the same order. The only
/// difference is the one `transition_block` call: when `speculation` was
/// computed for this block's own root and parent root, with the engine this
/// verdict makes `on_block` consult ([`SpeculativeTransition::stands_in_for`];
/// today that is every verdict but `Invalidated`), its result stands in for
/// that call. In every other case it
/// is dropped and the transition runs here as it always has, so the
/// invalidation path in particular is the one `on_block` has today.
///
/// With debug assertions on, a speculation that is used is also checked
/// against the transition run here (see [`SpeculativeTransition`]).
pub fn on_block_speculative(
    store: &mut Store,
    signed_block: SignedBeaconBlock,
    config: &Config,
    blob_evidence: &DataAvailability,
    payload_validity: &PayloadValidity,
    committees: &CommitteeCache,
    speculation: Option<SpeculativeTransition>,
) -> Result<()> {
    let block_root = signed_block.message_hash_tree_root();
    let parent_root = signed_block.parent_root();

    // Return early if the block already has a post-state: a re-delivery must
    // not re-run `set_block_timeliness`/`update_proposer_boost_root` below
    // on a block already fully imported. The chain actor's own import cascade
    // already deduplicates a known root before ever reaching here
    // (`Store::has_state_at`, which also skips re-running `state_transition`;
    // see its own call site's documentation for the cost of not having that
    // check), so in practice this rarely fires from that path; it is the
    // specification's own guard, for every caller, mapped onto what
    // `store.blocks` membership means here.
    //
    // `Store::has_state_at`, not `Store::has_block`: the specification's
    // `store.blocks` only gains a root at the very end of `on_block`, once a
    // post-state has been computed for it, so membership there is really "has
    // been imported". This store's own `blocks` table does not line up with
    // that: a block the actor is holding for missing data columns is
    // persisted *before* import (`holding_a_block_persists_it_and_records_its_root`),
    // so `has_block` answers true for a root that has never actually run
    // `state_transition`. Guarding on it instead of `has_state` made this
    // function answer `Ok(())` for a held block without importing it, which
    // starved every later delivery naming it as an ancestor: none of them
    // could see a post-state either, so each walked back to this root, found
    // it "already known", and gave up without importing anything, forever.
    let known = store
        .has_state_at(signed_block.slot(), &block_root)
        .map_err(|err| unreadable_state(block_root, err))?;
    if known {
        return Ok(());
    }

    // [New in Gloas:EIP8560] A block from `GLOAS_FORK_EPOCH` on carries no attester
    // slashing, on a node enforcing it. Ahead of every read below and of the
    // state transition, which EIP-8560 leaves unchanged.
    check_eip_8560(store, &signed_block)?;

    // Parent block must be known. `get_state` hands back a shared `Arc`, which
    // both checks the parent is known and gives the value to clone the copy
    // `state_transition` below mutates from: `state_transition` must not be
    // able to corrupt the parent's own cached post-state if this block turns
    // out to be invalid partway through applying it, and it can't, since this
    // is already an independent clone rather than a borrow of the store's own
    // cached entry.
    let parent_state = read_state(store, parent_root)?
        .ok_or(Error::SpecAssert("block.parent_root in store.block_states"))?;

    // [New in Gloas:EIP7732] If this block builds on its parent's full payload,
    // that payload must have been verified by `on_execution_payload_envelope`.
    // A pre-gloas parent is a full node whose payload is verified by
    // definition (see `is_payload_verified`), so the first gloas block passes.
    //
    // The parent status is also what the head computation needs to place this
    // block in the payload tree, so it is kept as this block's payload link
    // (recorded once the block is stored, below) rather than decoded again on
    // every head computation.
    let rules = ForkRules::of(signed_block.fork_name());
    let parent_status = check_parent_payload(store, &signed_block, parent_root, rules)?;
    let payload_link = rules.payload_link(parent_status);

    // `mut`, and kept alive for the rest of this function: the finalized-chain
    // check just below, the pre-import head computation and the
    // proposer-boost shuffling check further down all want this same
    // pre-insertion snapshot of `LiveChain` (`walk_head` takes it as a
    // parameter, matching `get_filtered_block_tree`), so it is built once here
    // rather than three times over. Once `block_root` itself joins the store
    // below, one `insert` keeps this index in step with it instead of
    // re-scanning for that alone.
    let mut index = read_block_index(store)?;
    // Not from the future, later than the finalized epoch's first slot, and on
    // the finalized chain. Shared with `speculate_transition`, so a block
    // refused here never got a transition there either.
    check_timely_and_on_the_finalized_chain(store, &signed_block, parent_root, config, &index)?;

    // [New in Deneb/Electra] Check if blob data is available. [New in Fulu]
    // The same check, over column sidecars instead of blobs. Both run before
    // `state_transition`, matching the specification's own ordering: an
    // unavailable block is not even worth transitioning.
    //
    // The same match hands back the block's payload attestations, which only a
    // gloas body carries, so the one place that names every fork also decides
    // whether there is anything to notify the store about below.
    let payload_attestations: Option<&[gloas::PayloadAttestation]> = match &signed_block {
        SignedBeaconBlock::Deneb(block) => {
            verify(
                is_data_available_blobs(&block.message.body.blob_kzg_commitments, blob_evidence)?,
                "is_data_available(hash_tree_root(block), block.body.blob_kzg_commitments)",
            )?;
            None
        }
        SignedBeaconBlock::Electra(block) => {
            verify(
                is_data_available_blobs(&block.message.body.blob_kzg_commitments, blob_evidence)?,
                "is_data_available(hash_tree_root(block), block.body.blob_kzg_commitments)",
            )?;
            None
        }
        SignedBeaconBlock::Fulu(_) => {
            verify(
                is_data_available_columns(block_root, blob_evidence, config)?,
                "is_data_available(hash_tree_root(block))",
            )?;
            None
        }
        SignedBeaconBlock::Phase0(_)
        | SignedBeaconBlock::Altair(_)
        | SignedBeaconBlock::Bellatrix(_)
        | SignedBeaconBlock::Capella(_) => None,
        // [Modified in Gloas:EIP7732] The block itself is not gated on data
        // availability: the blob data arrives with the payload, so the check
        // moves to `on_execution_payload_envelope`, which is where a gloas
        // payload becomes usable. A block whose data never arrives is still
        // imported, and its full payload branch stays unreachable, since
        // building on it requires `is_payload_verified` above.
        SignedBeaconBlock::Gloas(block) => Some(&block.message.body.payload_attestations),
        SignedBeaconBlock::Lean(_) => lean_block_unreachable("fork_choice::on_block"),
    };

    // Check the block is valid and compute the post-state, with the engine the
    // verdict selects (see `PayloadValidity::execution_engine`). Running the
    // transition even when the verdict is already `Invalidated` is deliberate.
    // It costs a merkleization on a path that should never run, and it buys the
    // failure arriving from inside `process_execution_payload`, which is where
    // the specification puts it and where a reviewer checks this code against
    // it.
    let engine = payload_validity.execution_engine();
    //
    // An epoch-crossing block starts from the precomputed boundary state when
    // one is cached, and from the parent's own post-state otherwise. Both reach
    // the same post-state: the precomputed one is exactly what `process_slots`
    // would have produced from the parent (a gloas parent included: a gloas
    // block's post-state never holds its own payload, which only the child
    // applies, after `process_slots`, so no second parent state exists).
    // Either way `state` is an independent clone, so a failing block cannot
    // corrupt a cached entry.
    // The store's own tables: every block of this chain shares one total
    // active balance per epoch (see `ActiveBalanceCacheExt`), and one pubkey
    // table, shared across forks since every hit is verified against the state
    // in hand (see `PubkeyIndexCacheExt`).
    let active_balances = store.active_balance_cache();
    let pubkey_indices = store.pubkey_index_cache();
    let caches = stf::BlockCaches {
        committees,
        active_balances: &active_balances,
        pubkey_indices: &pubkey_indices,
    };
    let usable = speculation
        .filter(|speculation| speculation.stands_in_for(block_root, parent_root, payload_validity));
    // `target_delta` collects what the block's attestations add to the
    // unslashed target balances; with the parent's cached totals it spares
    // `compute_pulled_up_tip` a registry scan. See `helpers::target_balances`.
    let fresh_transition = |target_delta: &TargetBalanceDelta| {
        transition_block(
            store,
            &parent_state,
            parent_root,
            &signed_block,
            true,
            config,
            &engine,
            caches,
            stf::block::BlockProcessingOptions {
                target_delta: Some(target_delta),
                ..Default::default()
            },
        )
    };
    // A used speculation brings the delta its own transition collected, and
    // the totals it worked out from it (scanned, at an epoch's first block).
    let (transition, target_delta, speculated_totals) = match usable {
        Some(speculation) => {
            #[cfg(debug_assertions)]
            {
                let fresh_delta = TargetBalanceDelta::default();
                speculation.assert_agrees_with(&fresh_transition(&fresh_delta), &fresh_delta);
            }
            (
                speculation.transition,
                speculation.target_delta,
                speculation.target_totals,
            )
        }
        None => {
            let target_delta = TargetBalanceDelta::default();
            let transition = fresh_transition(&target_delta);
            (transition, target_delta, None)
        }
    };

    // `optimistic-sync.md`: a block deemed `INVALIDATED` MUST NOT be included
    // in the canonical chain. That is stated here, on the verdict, rather than
    // left to `transition` having failed, because the transition only fails for
    // forks whose `process_execution_payload` consults the `ExecutionEngine` at
    // all: bellatrix gates that step on `is_execution_enabled`, and phase0 and
    // altair have no such step. A condemned block on one of those would
    // otherwise transition cleanly and be imported with nothing recorded.
    //
    // The transition still runs above, and its own error is still what this
    // returns when there is one. That is what keeps the failure arriving from
    // inside `process_execution_payload`, where the specification puts it and
    // where a reviewer checks this code against it, and what keeps the
    // `sync/optimistic` fixture exercising that path rather than this guard.
    //
    // The invalidation must land even though the import fails. The
    // `sync/optimistic` fixture's last step carries `valid: false` for the
    // rejected block while still requiring its whole branch to disappear, so it
    // cannot be deferred to a success path that never runs.
    if let PayloadValidity::Invalidated { latest_valid_hash } = payload_validity {
        // `block_root` is not in `index`: this block never imported, which is
        // why `resolve_invalid_block` takes `parent_root` separately and starts
        // the walk there. The `None` and unfindable cases answer `block_root`,
        // and invalidating an unindexed root removes nothing, which is exactly
        // "only the block in question dies" for a block that never joined the
        // tree.
        let condemned =
            resolve_invalid_block(store, &index, block_root, parent_root, *latest_valid_hash);
        let finalized = read_finalized_checkpoint(store)?;
        let removed = invalidate_indexed_subtree(store, &index, finalized, condemned);
        warn!(
            block_root = %ShortRoot(&block_root.0),
            condemned = %ShortRoot(&condemned.0),
            removed,
            "Execution layer rejected a payload; invalidated its branch"
        );
        return Err(transition.err().unwrap_or(Error::SpecAssert(
            "the execution layer rejected this block's payload",
        )));
    }

    let mut state = transition?;

    // The block's target balances: the speculation's, or, when its parent's
    // are cached for this epoch and the block slashes no one, those extended.
    // Read before `signed_block` moves into the store.
    let target_totals = speculated_totals.or_else(|| {
        totals_from_parent(
            &store.target_balance_cache(),
            &parent_root,
            &signed_block,
            &target_delta,
        )
    });

    // A block at its epoch's first slot is its own epoch-boundary block: its
    // post-state is the checkpoint state. Cached at import so the tick that
    // justifies it finds the balances built; see `justified_balances`. A used
    // speculation built them already, which makes this a lookup.
    cache_first_slot_balances(store, &state, block_root);

    // Cache the state root in the latest block header. Sound because the
    // `true` above means `state_transition` checked it against the root it
    // computed; see `BeaconState::compute_state_root`.
    state.latest_block_header_mut().state_root = signed_block.state_root();

    // [New in Bellatrix] Check the merge transition block conditions.
    // Capella's own `fork-choice.md` removes this check outright, so it
    // applies to bellatrix alone. Judged on `parent_state` rather than
    // `state`: it is still exactly the parent's own post-state, since
    // `state_transition` above mutated the independent copy this function made
    // of it.
    if let SignedBeaconBlock::Bellatrix(block) = &signed_block
        && stf::bellatrix::is_merge_transition_block(
            &parent_state,
            &block.message.body.execution_payload,
        )?
    {
        validate_merge_block(store, &block.message, config)?;
    }

    // Read the post-state's checkpoints out before `state` moves into the
    // store: unlike a map entry, an owned value can't be re-borrowed once
    // moved, and copying two `Checkpoint`s out is cheaper than reading the
    // whole state back from storage afterward.
    let current_justified = state.current_justified_checkpoint();
    let finalized = state.finalized_checkpoint();
    // A post-state that finalizes the weak subjectivity checkpoint's epoch
    // must finalize its block. The ancestry check above already implies it
    // for every block that gets here; checked again before anything is
    // written, so a refusal leaves the store as it was.
    if let Some(ws) = store.weak_subjectivity_checkpoint()
        && finalized.epoch == ws.epoch
    {
        verify(
            finalized.root == ws.root,
            "a post-state finalizing the weak subjectivity epoch finalizes weak_subjectivity_checkpoint.root",
        )?;
    }

    // [New in v1.7.0] Whether this block can even be a candidate for the
    // proposer boost, decided *before* it joins the store, so that a failure
    // here leaves the store exactly as it was. `update_proposer_boost_root`'s own gate is
    // `is_timely and is_first_block and <same shuffling as the pre-import
    // head>`; the first two conditions are cheap and already decide most
    // blocks, especially every block a follower receives while syncing, which
    // is never timely. Computing that head (`walk_head`: a filtered-tree walk
    // over every block, reading vote weights the store keeps cached) is not
    // worth paying for on a block the shuffling check could not change the
    // answer for anyway.
    //
    // Gloas gates on its own attestation deadline. The head is computed by the
    // one walk under the block's own rules; when it is computed, its failing
    // fails the import. The head is only computed for a block that is timely,
    // which puts it in the current slot, so `get_head_node`'s choice of rules
    // by the current slot's fork would be the same here; calling the walk
    // directly reuses `committees` and `index` instead of building them.
    let block_slot = signed_block.slot();
    let timeliness = block_timeliness(store, block_slot, rules, config)?;
    let is_timely = timeliness[constants::ATTESTATION_TIMELINESS_INDEX];
    let is_first_block = store.proposer_boost_root().is_zero();
    let pre_block_head = if is_timely && is_first_block {
        Some(walk_head(store, &index, config, committees, rules)?.root)
    } else {
        None
    };

    // The clock, the head and the checkpoints, read back while a damaged one
    // still refuses the block with nothing written.
    store
        .verify_fork_choice_metadata()
        .map_err(unreadable_metadata)?;
    let current_epoch = read_current_epoch(store, config)?;

    // Eagerly compute unrealized justification and finality, the
    // specification's `compute_pulled_up_tip`, from the post-state in hand
    // rather than once the block is stored: every checkpoint this import moves
    // is settled here, where a step that fails still refuses the block, and
    // goes to disk with it. That takes in whether the store holds the block
    // finality moves to.
    //
    // Flushed first, as `insert_state` does: the pulled-up checkpoints read the
    // state's block roots and registry.
    state.apply_pending_mutations();
    let pulled_up = pulled_up_checkpoints(store, &state, block_root, config, target_totals)?;
    let realize = compute_epoch_at_slot(block_slot) < current_epoch;
    let moves =
        imported_checkpoint_moves(store, (current_justified, finalized), pulled_up, realize)?;
    let checkpoints = store
        .plan_checkpoint_moves(moves)
        .map_err(unrecorded_checkpoints)?;

    // [New in Gloas:EIP7732] The votes the payload attestations the block
    // carries leave in the store, worked out before the block joins it, unlike
    // the specification, so that one that fails its checks refuses the block
    // with none of them recorded. They are for the parent
    // (`process_payload_attestation` pins `data.beacon_block_root` to
    // `parent_root`), so nothing here reads the block being imported. No
    // failure is expected after a valid transition:
    // `process_payload_attestation` already ran the same `get_ptc` and
    // membership checks, and the parent's vote vectors always exist.
    let ptc_votes = match payload_attestations {
        Some(payload_attestations) => {
            notify_ptc_messages(store, &state, payload_attestations, config)?
        }
        None => Vec::new(),
    };

    // Nothing below refuses the block: the reads it needs are done, and a
    // write that fails stops the node, as everywhere in the store.
    for votes in ptc_votes {
        votes.write(store);
    }

    // Add new block to the store, and the new state for this block to the
    // store. Its node in the cached fork-choice weights goes in first, so a
    // head computation on another thread never finds the block's index row
    // without one (which would cost it a full rebuild).
    let signed_block_el_hash = signed_block.execution_block_hash_if_execution_block();
    // What the Beacon API's fork-choice debug snapshot reports for the block:
    // its execution hashes and its post-state's checkpoints, both in hand
    // here and never again without a state read.
    store.record_fork_choice_node(
        block_root,
        block_slot,
        NodeExecutionHashes::of(&signed_block),
        Some((current_justified, finalized)),
    );
    store.insert_fork_choice_node(block_root, block_slot, parent_root, payload_link);
    // The block, its timeliness, whether the execution layer has yet to vouch
    // for it, and every checkpoint it moves, in one batch (`update_checkpoints`
    // and `compute_pulled_up_tip` of the specification's `on_block`): a crash
    // leaves all of it or none.
    let imported = ImportedBlock {
        root: block_root,
        block: signed_block,
        unrealized_justification: pulled_up.0,
        optimistic: matches!(payload_validity, PayloadValidity::Optimistic),
        timeliness,
    };
    let finality = store.commit_beacon_block(imported, checkpoints);
    store.insert_state(block_root, state).expect("insert");
    store.set_payload_link(block_root, block_slot, payload_link);
    // [New in Gloas:EIP7732] A new payload timeliness committee vote for this
    // block, for each of the two questions it votes on.
    match rules {
        ForkRules::Gloas => {
            store.set_payload_timeliness_vote(block_root, vec![None; preset::ptc_size()]);
            store.set_payload_data_availability_vote(block_root, vec![None; preset::ptc_size()]);
        }
        ForkRules::PreGloas => {}
    }
    // Keep `index` in step with the one block that changed, rather than
    // re-scanning `LiveChain` for it: see this function's earlier comment on
    // `index` for who below still needs it.
    index.insert(block_root, (block_slot, parent_root));

    // Cache this block's own execution hash for `forkchoiceUpdated` and for the
    // `latestValidHash` walk, and record it if the execution layer has actually
    // vouched for it. That it has not went to disk with the block above.
    //
    // A zero hash is not cached, because the presence of an entry is what
    // [`is_optimistic_candidate_block`] reads as the specification's
    // `is_execution_block`, and that predicate is "the payload is not the
    // fork's own empty one", not "the container has a payload field". A
    // pre-merge bellatrix block carries a payload field whose every byte is
    // zero (see `stf::bellatrix::default_execution_payload`), and caching that
    // would make its children look like descendants of a merge block and skip
    // the age horizon that exists precisely to guard the merge transition.
    // The rule lives in `SignedBeaconBlock::execution_block_hash_if_execution_block`.
    if let Some(el_block_hash) = signed_block_el_hash {
        store.insert_beacon_el_block_hash(block_root, block_slot, el_block_hash);
    }
    match payload_validity {
        PayloadValidity::Validated => {
            mark_validated_with(store, block_root, |_| Cow::Borrowed(&index));
        }
        PayloadValidity::Optimistic
        | PayloadValidity::NotRequired
        | PayloadValidity::Invalidated { .. } => {}
    }

    // Boost the block's score if it is timely, first, and shares the
    // pre-import head's proposer shuffling. Infallible, and the store has
    // already been mutated above.
    if let Some(pre_block_head) = pre_block_head {
        update_proposer_boost_root(store, &index, pre_block_head, block_root, current_epoch);
    }

    // Last, once nothing here reads what lies below the finalized block.
    if let Some(finality) = finality {
        store.prune_to_finality(finality);
    }

    Ok(())
}

/// `notify_ptc_messages` (gloas `fork-choice.md`): applies the payload
/// attestations a block carries as [`on_payload_attestation_message`] does, one
/// message per attester, and returns the votes they leave for [`on_block`] to
/// record ([`PtcVotes::write`]) once nothing can refuse the block any more. The
/// specification records each as it goes.
///
/// `state` is the block's own post-state, which names the attesters through
/// `get_indexed_payload_attestation`, and the attestations are taken as
/// already verified by `process_block`, so neither their slot nor their
/// signature is checked. Each message is judged against the state of the block
/// its attestation names (the specification's
/// `store.block_states[data.beacon_block_root]`), read once per payload
/// attestation rather than once per attester.
fn notify_ptc_messages(
    store: &Store,
    state: &BeaconState,
    payload_attestations: &[gloas::PayloadAttestation],
    config: &Config,
) -> Result<Vec<PtcVotes>> {
    let mut votes: Vec<PtcVotes> = Vec::new();
    for payload_attestation in payload_attestations {
        let data = &payload_attestation.data;
        let indexed =
            gloas_helpers::get_indexed_payload_attestation(state, payload_attestation, config)?;
        if indexed.attesting_indices.is_empty() {
            continue;
        }
        let attested_state = read_state(store, data.beacon_block_root)?.ok_or(
            Error::SpecAssert("data.beacon_block_root in store.block_states"),
        )?;
        for &validator_index in indexed.attesting_indices.iter() {
            let Some(seats) = ptc_seats(&attested_state, data, validator_index, config)? else {
                continue;
            };
            let held = votes
                .iter()
                .position(|votes| votes.root == data.beacon_block_root);
            let index = match held {
                Some(index) => index,
                None => {
                    votes.push(PtcVotes::read(store, data.beacon_block_root)?);
                    votes.len() - 1
                }
            };
            votes[index].record(&seats, data)?;
        }
    }
    Ok(votes)
}

/// A block's payload timeliness committee votes, `payload_timeliness_vote` and
/// `payload_data_availability_vote`, read from the store to be changed and
/// written back whole.
struct PtcVotes {
    root: Root,
    timeliness: Vec<Option<bool>>,
    data_availability: Vec<Option<bool>>,
}

impl PtcVotes {
    fn read(store: &Store, root: Root) -> Result<Self> {
        Ok(Self {
            root,
            timeliness: store
                .payload_timeliness_vote(&root)
                .ok_or(Error::SpecAssert(
                    "data.beacon_block_root in store.payload_timeliness_vote",
                ))?,
            data_availability: store.payload_data_availability_vote(&root).ok_or(
                Error::SpecAssert("data.beacon_block_root in store.payload_data_availability_vote"),
            )?,
        })
    }

    /// Records the vote `data` in each of `seats`.
    fn record(&mut self, seats: &[usize], data: &gloas::PayloadAttestationData) -> Result<()> {
        let answers = [
            (&mut self.timeliness, data.payload_present),
            (&mut self.data_availability, data.blob_data_available),
        ];
        for (votes, answer) in answers {
            let len = votes.len();
            for &index in seats {
                *votes
                    .get_mut(index)
                    .ok_or(Error::IndexOutOfBounds { index, len })? = Some(answer);
            }
        }
        Ok(())
    }

    fn write(self, store: &mut Store) {
        store.set_payload_timeliness_vote(self.root, self.timeliness);
        store.set_payload_data_availability_vote(self.root, self.data_availability);
    }
}

/// The seats `validator_index` holds in the payload timeliness committee of
/// `state`, the post-state of the block `data` votes on: where its vote is
/// recorded. An error for a validator with none, and `None` for a vote at
/// another slot than the block's, which changes nothing.
fn ptc_seats(
    state: &BeaconState,
    data: &gloas::PayloadAttestationData,
    validator_index: ValidatorIndex,
    config: &Config,
) -> Result<Option<Vec<usize>>> {
    // PTC votes can only change the vote for their assigned beacon block,
    // return early otherwise.
    if data.slot != state.slot() {
        return Ok(None);
    }

    // Get all positions of the attester in the PTC.
    let ptc = gloas_helpers::get_ptc(state, data.slot, config)?;
    let seats: Vec<usize> = ptc
        .iter()
        .enumerate()
        .filter(|&(_, &member)| member == validator_index)
        .map(|(ptc_index, _)| ptc_index)
        .collect();

    // Check that the attester is from the PTC.
    verify(!seats.is_empty(), "len(ptc_indices) > 0")?;
    Ok(Some(seats))
}

/// `on_payload_attestation_message` (gloas `fork-choice.md`): records a
/// payload timeliness committee member's vote on whether a block's payload was
/// revealed on time and its blob data is available.
///
/// `is_from_block` marks a vote carried inside a block, already verified with
/// it ([`notify_ptc_messages`] is what [`on_block`] applies those through); a
/// vote received directly must be for the current slot and carry a valid
/// signature.
///
/// A member can hold more than one seat in the committee (it is drawn with
/// replacement), and the vote lands in every one of them. Every check runs
/// before either vote vector is written, so a rejected message changes
/// nothing.
pub fn on_payload_attestation_message(
    store: &mut Store,
    ptc_message: &gloas::PayloadAttestationMessage,
    is_from_block: bool,
    config: &Config,
) -> Result<()> {
    // PTC attestation must be for a known block. If block is unknown, delay
    // consideration until the block is found.
    let state = read_state(store, ptc_message.data.beacon_block_root)?.ok_or(Error::SpecAssert(
        "data.beacon_block_root in store.block_states",
    ))?;
    let source = if is_from_block {
        PtcMessageSource::Block
    } else {
        PtcMessageSource::Wire
    };
    apply_payload_attestation_message(store, &state, ptc_message, source, config)
}

/// [`on_payload_attestation_message`] for a message that
/// `ethlambda-p2p`'s `payload_attestation_message` gossip validation already
/// accepted: the same store-state checks (the block's state is known, the
/// vote is for the current slot, the validator holds a seat in the block's
/// committee, which also locates the seats to write), without the signature
/// check and the indexed-attestation validation behind it, which cost a BLS
/// verification per vote on the chain actor.
///
/// Only a gossip-verified message may call this. A message from anywhere else
/// (a block's payload attestations go through [`notify_ptc_messages`], which
/// has its own verified path) would be applied unauthenticated.
pub fn apply_verified_payload_attestation(
    store: &mut Store,
    ptc_message: &gloas::PayloadAttestationMessage,
    config: &Config,
) -> Result<()> {
    let state = read_state(store, ptc_message.data.beacon_block_root)?.ok_or(Error::SpecAssert(
        "data.beacon_block_root in store.block_states",
    ))?;
    apply_payload_attestation_message(
        store,
        &state,
        ptc_message,
        PtcMessageSource::VerifiedWire,
        config,
    )
}

/// Where a payload attestation message came from, which decides what
/// [`apply_payload_attestation_message`] still has to check.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PtcMessageSource {
    /// Inside a block, already verified with it: no slot or signature check.
    Block,
    /// Straight off the wire: current slot, then the signature.
    Wire,
    /// Off the wire and already signature-verified by gossip validation:
    /// current slot only.
    VerifiedWire,
}

/// The body of [`on_payload_attestation_message`] after its state read, given
/// `state`, the state of the block `ptc_message` names.
fn apply_payload_attestation_message(
    store: &mut Store,
    state: &BeaconState,
    ptc_message: &gloas::PayloadAttestationMessage,
    source: PtcMessageSource,
    config: &Config,
) -> Result<()> {
    let data = ptc_message.data;
    let Some(seats) = ptc_seats(state, &data, ptc_message.validator_index, config)? else {
        return Ok(());
    };

    // Verify the signature and check that it is for the current slot if it is
    // coming from the wire.
    if source != PtcMessageSource::Block {
        verify(
            data.slot == read_current_slot(store, config)?,
            "data.slot == get_current_slot(store)",
        )?;
    }
    if source == PtcMessageSource::Wire {
        let indexed = gloas::IndexedPayloadAttestation {
            attesting_indices: gloas::PayloadTimelinessCommitteeIndices::try_from(vec![
                ptc_message.validator_index,
            ])?,
            data,
            signature: ptc_message.signature,
        };
        verify(
            gloas_helpers::is_valid_indexed_payload_attestation(state, &indexed),
            "is_valid_indexed_payload_attestation(state, indexed_payload_attestation)",
        )?;
    }

    // Update the votes for the block.
    let mut votes = PtcVotes::read(store, data.beacon_block_root)?;
    votes.record(&seats, &data)?;
    votes.write(store);
    Ok(())
}

// spec-ref: gloas/fork-choice.md#on_execution_payload_envelope
/// `on_execution_payload_envelope` (gloas `fork-choice.md`): verifies a
/// builder's payload envelope against the block it belongs to and, if it
/// holds, records the payload as verified, which is what lets a block build
/// on its full branch (see [`on_block`]) and a vote name it.
///
/// `sidecars` is what the specification's implementation-dependent
/// `retrieve_column_sidecars_and_kzg_commitments` returns for the block: the
/// sampled column sidecars. The commitments they are checked against are the
/// block's bid's own, read from the store. An empty slice reads as available;
/// see [`is_data_available_gloas_columns`]. `engine` answers the execution
/// layer's part of `verify_execution_payload_envelope`.
///
/// Every check runs before the payload is recorded, so a rejected envelope
/// changes nothing. An envelope delivered again for a payload already
/// verified is checked again and recorded again, which is idempotent.
pub fn on_execution_payload_envelope(
    store: &mut Store,
    signed_envelope: &gloas::SignedExecutionPayloadEnvelope,
    config: &Config,
    sidecars: &[gloas::DataColumnSidecar],
    engine: &stf::ExecutionEngine,
) -> Result<()> {
    check_execution_payload_envelope(store, signed_envelope, config, sidecars, engine)?;
    accept_execution_payload_envelope(store, signed_envelope)
}

/// Every check of [`on_execution_payload_envelope`], without recording the
/// payload.
///
/// Split out so a caller whose execution engine answers over the network can
/// run the pure consensus checks first, ask the engine only about an envelope
/// that passed them, and record the payload with
/// [`accept_execution_payload_envelope`] once the answer allows it. The
/// `engine` argument still answers the engine's part of
/// `verify_execution_payload_envelope`; such a caller passes
/// [`stf::ExecutionEngine::valid`] and consults the real engine itself.
///
/// The chain actor is such a caller, but holds no sidecars to pass: the
/// sampled columns it stores were verified before they were stored, so it
/// calls [`check_execution_payload_envelope_columns_verified`] instead. This
/// one is for a caller with sidecars nothing has checked yet, which is what
/// the fixture runner hands [`on_execution_payload_envelope`].
pub fn check_execution_payload_envelope(
    store: &Store,
    signed_envelope: &gloas::SignedExecutionPayloadEnvelope,
    config: &Config,
    sidecars: &[gloas::DataColumnSidecar],
    engine: &stf::ExecutionEngine,
) -> Result<()> {
    check_envelope(store, signed_envelope, config, Some(sidecars), engine)
}

/// [`check_execution_payload_envelope`] for a caller that has already verified
/// every sampled column of the block, and so holds no sidecars to pass.
///
/// The caller promises what [`DataAvailability::ColumnsVerified`] promises,
/// against the commitments of this block's bid: each sampled sidecar passed
/// the gloas structural check and the KZG batch, and is stored under the
/// block's own root. Everything else is checked exactly as in
/// [`check_execution_payload_envelope`]; only the data-availability step is
/// taken on trust, so the KZG batch is not repeated on every envelope.
pub fn check_execution_payload_envelope_columns_verified(
    store: &Store,
    signed_envelope: &gloas::SignedExecutionPayloadEnvelope,
    config: &Config,
    engine: &stf::ExecutionEngine,
) -> Result<()> {
    check_envelope(store, signed_envelope, config, None, engine)
}

/// The body of both public checks. `sidecars` is `None` when the caller has
/// vouched for every sampled column, which skips only the availability step.
fn check_envelope(
    store: &Store,
    signed_envelope: &gloas::SignedExecutionPayloadEnvelope,
    config: &Config,
    sidecars: Option<&[gloas::DataColumnSidecar]>,
    engine: &stf::ExecutionEngine,
) -> Result<()> {
    let envelope = &signed_envelope.message;
    let block_root = envelope.beacon_block_root;

    // The corresponding beacon block root needs to be known.
    let state = read_state(store, block_root)?.ok_or(Error::SpecAssert(
        "envelope.beacon_block_root in store.block_states",
    ))?;

    // Check if blob data is available. If not, this payload MAY be queued and
    // subsequently considered when blob data becomes available.
    let block = read_block(store, block_root)?.ok_or(Error::SpecAssert(
        "envelope.beacon_block_root in store.blocks",
    ))?;
    if let Some(sidecars) = sidecars {
        let kzg_commitments = &gloas_bid(&block)?.blob_kzg_commitments;
        verify(
            is_data_available_gloas_columns(sidecars, kzg_commitments)?,
            "is_data_available(envelope.beacon_block_root)",
        )?;
    }

    // Verify the execution payload envelope.
    stf::gloas::verify_execution_payload_envelope(&state, signed_envelope, config, engine)?;

    Ok(())
}

/// The recording half of [`on_execution_payload_envelope`]: adds a checked
/// envelope to the store. Persisted, so a restarted follower keeps the full
/// branch of this block.
///
/// The caller must have run [`check_execution_payload_envelope`] or
/// [`check_execution_payload_envelope_columns_verified`] on the same envelope;
/// a block the store does not hold, or whose row does not read back, is the
/// only case this refuses. Nothing is recorded then, so the caller must not go
/// on to treat the payload as verified.
pub fn accept_execution_payload_envelope(
    store: &mut Store,
    signed_envelope: &gloas::SignedExecutionPayloadEnvelope,
) -> Result<()> {
    let block_root = signed_envelope.message.beacon_block_root;
    let (slot, _parent) = read_block_entry(store, block_root)?.ok_or(Error::SpecAssert(
        "envelope.beacon_block_root in store.blocks",
    ))?;
    store.insert_verified_payload(slot, signed_envelope);
    Ok(())
}

/// Validates `attestation` and, if valid, records it as each attester's
/// latest message.
///
/// `is_from_block` marks an attestation carried inside a block rather than
/// received directly over gossip: [`validate_on_attestation`] skips the
/// current/previous-epoch target check for those, since a block can carry an
/// attestation for an epoch that has since passed.
pub fn on_attestation(
    store: &mut Store,
    attestation: &Attestation,
    is_from_block: bool,
    config: &Config,
    committees: &CommitteeCache,
) -> Result<()> {
    let data = attestation.data();
    let rules = attestation.rules();
    validate_on_attestation(store, data, rules, is_from_block, config)?;

    // The state at the `target` to fully validate attestation against.
    // `checkpoint_state` hands back an owned value now, so there is no borrow
    // of `store` left to release before `update_latest_messages` needs it
    // mutably below, unlike when this cached state lived behind a reference
    // into `store` itself.
    let target_state = checkpoint_state(store, &data.target, config)?;
    let attesting_indices = attestation.verified_attesting_indices(&target_state, committees)?;

    // Update latest messages for attesting indices.
    update_latest_messages(store, &attesting_indices, data, rules);

    Ok(())
}

/// [`on_attestation`] for an attestation carried inside a block, given the
/// post-state of the block that carried it.
///
/// Has the same effect on `store` as `on_attestation(store, attestation, true,
/// config)`, and reaches it without materializing the target checkpoint's
/// state. Two things make that equivalent rather than merely cheaper:
///
/// * The aggregate signature does not need checking again. `process_block`
///   ran `process_attestation` over this exact attestation on the way to
///   producing `block_state`, and that runs the same
///   `is_valid_indexed_attestation` the verifying path here would. A block
///   whose attestation failed it never became a block; one that is in the
///   store carries a verdict this node reached itself.
/// * `block_state` names the same committees the target checkpoint's state
///   would. `get_beacon_committee` for a slot in epoch `E` reads the active
///   validator set at `E` and the seed at `E`, and that seed is the randao mix
///   from `E - MIN_SEED_LOOKAHEAD - 1`, fixed before `E` began. The target
///   checkpoint is an ancestor of this block by
///   [`validate_on_attestation`]'s own LMD/FFG consistency check, so both
///   states share that history. It is the same equivalence `process_attestation`
///   relies on when it validates a previous-epoch attestation against the
///   current state.
///
/// What it buys: a target checkpoint's root is the last block at or before
/// the boundary *on the attester's branch*, so an attester whose view lagged
/// names a mid-epoch block. Once that block's post-state falls out of the
/// recency cache, [`checkpoint_state`] rebuilds a ~350MB state by replaying
/// every block since the last pinned boundary, and the attestation is not
/// even the reason the import is happening. Observed on a mainnet follower:
/// one import at 78.9s against a 3.6s steady state, on a 23-block replay for
/// a target 16 blocks behind the head.
/// `index` is [`Store::block_index`], built once for the whole block rather
/// than per attestation: it is a full `Table::LiveChain` scan, and that table
/// carries a row for every block this node ever imported.
pub fn on_block_attestation(
    store: &mut Store,
    attestation: &Attestation,
    block_state: &BeaconState,
    config: &Config,
    index: &HashMap<Root, (Slot, Root)>,
    committees: &CommitteeCache,
) -> Result<()> {
    let data = attestation.data();
    let rules = attestation.rules();
    validate_on_attestation_indexed(store, data, rules, true, config, index)?;

    let attesting_indices = attestation.attesting_indices(block_state, committees)?;
    update_latest_messages(store, &attesting_indices, data, rules);

    Ok(())
}

/// Apply an aggregate that reached the chain actor after
/// `ethlambda-p2p`'s beacon gossip validation already accepted it.
///
/// Every condition `beacon_aggregate_and_proof`'s own gossip rules add over a
/// plain attestation, the committee lookups, `is_aggregator`, committee
/// membership, and all three BLS checks, ran once in
/// `ethlambda_state_transition::beacon::gossip::aggregate` before this was
/// called, on the state that attestation's own target checkpoint names. This
/// function must not repeat any of it: doing so would be the reviewed defect
/// this replaced, committees rebuilt and signatures re-verified once per
/// aggregate on the chain actor's single thread.
///
/// What is left is exactly [`on_attestation`]'s own validity check and its
/// bookkeeping, since neither is gossip's to answer: [`validate_on_attestation_indexed`]
/// catches a target this node has since finalized past or a vote whose own
/// slot has not passed yet, both of which can change between p2p's verdict
/// and the chain actor picking the aggregate up, and [`update_latest_messages`]
/// records it against `attesting_indices`, resolved by the caller's gossip
/// validation rather than recomputed here.
///
/// The rules are those of the vote's own fork, read off `data.slot`: under
/// gloas `data.index` is the payload flag that [`update_latest_messages`]
/// records, and the electra-shaped callers that reach here (a gloas aggregate
/// has its own container but yields the same `AttestationData`) do not say
/// which fork they came from.
///
/// `is_from_block` is fixed at `false`, matching [`on_attestation`]'s call for
/// this topic: an aggregate here is by definition not carried in a block, so
/// the current-or-previous-epoch target check applies.
///
/// `index` is [`Store::block_index`], taken as a parameter rather than built
/// here so a caller applying several aggregates at once (the chain actor's
/// deferral queue, drained once per tick) pays for the full `Table::LiveChain`
/// scan once for the whole drain rather than once per aggregate.
pub fn apply_verified_aggregate(
    store: &mut Store,
    data: AttestationData,
    attesting_indices: &[ValidatorIndex],
    config: &Config,
    index: &HashMap<Root, (Slot, Root)>,
) -> Result<()> {
    let rules = ForkRules::of(config.fork_at_epoch(compute_epoch_at_slot(data.slot)));
    validate_on_attestation_indexed(store, data, rules, false, config, index)?;
    update_latest_messages(store, attesting_indices, data, rules);
    Ok(())
}

/// Records every validator common to both halves of `attester_slashing` as
/// equivocating, once both halves are confirmed to actually be slashable and
/// individually valid.
///
/// *Note*: the specification calls for maintaining the equivocation set from
/// at least the latest finalized checkpoint onward while syncing, which this
/// function does not enforce on its own; a caller replaying history is
/// responsible for calling this for every attester slashing it encounters
/// rather than only recent ones.
pub fn on_attester_slashing(store: &mut Store, attester_slashing: &AttesterSlashing) -> Result<()> {
    let (data_1, data_2) = attester_slashing.data();

    verify(
        is_slashable_attestation_data(&data_1, &data_2),
        "is_slashable_attestation_data(attestation_1.data, attestation_2.data)",
    )?;

    // `get_state` already hands back an owned value, so there is no borrow of
    // `store` left to release before `insert_equivocating_index` needs it
    // mutably below.
    let justified_root = read_justified_checkpoint(store)?.root;
    let state = read_state(store, justified_root)?.ok_or(Error::SpecAssert(
        "store.justified_checkpoint.root in store.block_states",
    ))?;
    let (indices_1, indices_2) = attester_slashing.verified_attesting_indices(&state)?;

    let indices_1: HashSet<ValidatorIndex> = indices_1.into_iter().collect();
    for index in indices_2 {
        if indices_1.contains(&index) {
            store.insert_equivocating_index(index);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use ethlambda_storage::backend::InMemoryBackend;

    use super::*;
    use crate::beacon::bls;
    use crate::beacon::containers::BeaconBlockHeader;
    use crate::beacon::helpers::accessors;
    use crate::beacon::helpers::misc::compute_signing_root;
    use crate::beacon::helpers::test_state;
    use crate::beacon::primitives::{BlsSignature, Uint256};

    /// A store backed by a fresh in-memory backend, with every checkpoint at
    /// its default (genesis) value and no anchor block or state written.
    /// Tests populate only what the function under test actually reads.
    fn empty_store() -> Store {
        store_anchored_at(Root::ZERO)
    }

    /// A fresh store whose head and both realized checkpoints name `root` in
    /// the genesis epoch.
    ///
    /// Seeded at bootstrap rather than written afterwards, because the writer
    /// that moves a checkpoint moves the head with it and diffs the
    /// `BlockRoots` index across the two, so a store cannot be pointed at a
    /// root whose block it does not hold yet.
    fn store_anchored_at(root: Root) -> Store {
        store_anchored_at_on(Arc::new(InMemoryBackend::new()), root)
    }

    /// [`store_anchored_at`] over a backend the caller supplies, for tests
    /// that watch what the store reads.
    fn store_anchored_at_on(backend: Arc<dyn StorageBackend>, root: Root) -> Store {
        let anchor = Checkpoint {
            epoch: constants::GENESIS_EPOCH,
            root,
        };
        Store::init_beacon(
            backend,
            0,
            Config::active(),
            root,
            Store::beacon_checkpoint_as_stored(anchor),
            0,
        )
    }

    /// A signed block with an empty body and a zero signature, for tests that
    /// only care about `slot` and `parent_root`. Phase0-shaped since nothing
    /// under test here reads anything fork-specific.
    fn block(slot: Slot, parent_root: Root) -> SignedBeaconBlock {
        SignedBeaconBlock::Phase0(phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: Root::ZERO,
                body: phase0::BeaconBlockBody {
                    randao_reveal: Default::default(),
                    eth1_data: Default::default(),
                    graffiti: Root::ZERO,
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                },
            },
            signature: Default::default(),
        })
    }

    /// [`block`], with an explicit proposer index rather than the default
    /// `0`, for tests that care about which proposer a block names.
    fn block_with_proposer(
        slot: Slot,
        parent_root: Root,
        proposer_index: ValidatorIndex,
    ) -> SignedBeaconBlock {
        let SignedBeaconBlock::Phase0(mut inner) = block(slot, parent_root) else {
            unreachable!("`block` builds a phase0 signed block");
        };
        inner.message.proposer_index = proposer_index;
        SignedBeaconBlock::Phase0(inner)
    }

    /// A gloas signed block with an empty body and a zero signature, and an
    /// explicit bid `parent_block_hash`/`block_hash` pair: the gloas fork
    /// choice tests below name their blocks' payload dimension entirely
    /// through these two fields, per [`get_parent_payload_status`].
    fn gloas_block(
        slot: Slot,
        parent_root: Root,
        parent_block_hash: ExecutionBlockHash,
        block_hash: ExecutionBlockHash,
    ) -> SignedBeaconBlock {
        SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: Root::ZERO,
                body: gloas::BeaconBlockBody {
                    signed_execution_payload_bid: gloas::SignedExecutionPayloadBid {
                        message: gloas::ExecutionPayloadBid {
                            parent_block_hash,
                            block_hash,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    ..Default::default()
                },
            },
            signature: Default::default(),
        })
    }

    /// An envelope for the block `root`, everything else in it zero.
    fn zero_envelope(root: Root) -> gloas::SignedExecutionPayloadEnvelope {
        let payload = gloas::ExecutionPayload {
            parent_hash: Default::default(),
            fee_recipient: Default::default(),
            state_root: Default::default(),
            receipts_root: Default::default(),
            logs_bloom: crate::beacon::containers::bellatrix::LogsBloom::try_from(vec![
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
            block_hash: Default::default(),
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: 0,
        };
        gloas::SignedExecutionPayloadEnvelope {
            message: gloas::ExecutionPayloadEnvelope {
                payload,
                execution_requests: Default::default(),
                builder_index: 0,
                beacon_block_root: root,
                parent_beacon_block_root: Root::ZERO,
            },
            signature: Default::default(),
        }
    }

    /// Marks `root`'s payload verified by storing a default envelope for it.
    /// The block must already be in the store: the envelope's row is keyed by
    /// the block's slot.
    fn verify_payload(store: &mut Store, root: Root) {
        let envelope = zero_envelope(root);
        let slot = store
            .get_signed_block(&root)
            .expect("get")
            .expect("the block is in the store")
            .slot();
        store.insert_verified_payload(slot, &envelope);
    }

    /// A fulu signed block with an empty body and a zero signature, for the
    /// fulu-to-gloas boundary tests below, which need a pre-gloas block
    /// genuinely of fulu's own fork rather than the phase0-shaped [`block`]
    /// stand-in. Wraps [`electra::SignedBeaconBlock`], the same shape
    /// [`SignedBeaconBlock::Fulu`] itself wraps (see that variant's own doc).
    fn fulu_block(slot: Slot, parent_root: Root) -> SignedBeaconBlock {
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: Root::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        })
    }

    /// An exact anchor pair: `state` is `block`'s own post-state.
    ///
    /// Built as a fixed point, the way the state transition produces one. The
    /// state's `latest_block_header` names the block with a zero `state_root`,
    /// which is how the specification leaves it inside the block's own slot;
    /// the state's root is then computed against that, and written back into
    /// the block. `BeaconBlock` and `BeaconBlockHeader` merkleize identically,
    /// five fields with the body's root standing in for the body, so the
    /// header root and the block root agree once the zero is substituted.
    fn anchor_pair() -> (BeaconState, SignedBeaconBlock) {
        anchor_pair_with(4)
    }

    /// [`anchor_pair`] over a registry of `count` validators, for the weight
    /// tests, which name a voter per validator index.
    fn anchor_pair_with(count: usize) -> (BeaconState, SignedBeaconBlock) {
        anchor_pair_from(test_state::with_validators(count))
    }

    /// [`anchor_pair`] over a caller-built `state`, for tests that need a
    /// registry with slashed or inactive validators in it.
    fn anchor_pair_from(mut state: BeaconState) -> (BeaconState, SignedBeaconBlock) {
        let parent_root = state.latest_block_header().parent_root;
        let mut signed = block(state.slot(), parent_root);

        let SignedBeaconBlock::Phase0(inner) = &signed else {
            unreachable!("`block` builds a phase0 signed block");
        };
        *state.latest_block_header_mut() = BeaconBlockHeader {
            slot: inner.message.slot,
            proposer_index: inner.message.proposer_index,
            parent_root,
            state_root: Root::ZERO,
            body_root: inner.message.body.hash_tree_root(),
        };

        let state_root = state.hash_tree_root();
        let SignedBeaconBlock::Phase0(inner) = &mut signed else {
            unreachable!("`block` builds a phase0 signed block");
        };
        inner.message.state_root = state_root;

        (state, signed)
    }

    /// Advance a state one empty slot by hand, the way `process_slot` does:
    /// fill in the header's `state_root`, then move the slot on. The state is
    /// then past its own anchor block, which is the shape a checkpoint-synced
    /// anchor arrives in when the finalized epoch boundary was empty.
    fn advance_one_empty_slot(state: &mut BeaconState) {
        let root = state.hash_tree_root();
        state.latest_block_header_mut().state_root = root;
        *state.slot_mut() += 1;
    }

    /// A block index from `(root, slot, parent_root)` triples, the shape
    /// `Store::block_index` hands fork choice.
    fn index(entries: &[(Root, Slot, Root)]) -> HashMap<Root, (Slot, Root)> {
        entries
            .iter()
            .map(|&(root, slot, parent_root)| (root, (slot, parent_root)))
            .collect()
    }

    /// A store anchored on `count` validators, plus the anchor's own root and
    /// slot.
    ///
    /// The anchor is what `checkpoint_state` resolves the justified checkpoint
    /// to, which is the one thing both weight functions need from a real store.
    fn anchored_store(count: usize) -> (Store, Root, Slot) {
        anchored_store_from(test_state::with_validators(count))
    }

    /// [`anchored_store`] over a caller-built state.
    fn anchored_store_from(state: BeaconState) -> (Store, Root, Slot) {
        let (anchor_state, anchor_block) = anchor_pair_from(state);
        let anchor_slot = anchor_state.slot();
        let anchor_root = anchor_block.message_hash_tree_root();
        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            anchor_state,
            anchor_block,
            &Config::active(),
        )
        .expect("the pair matches");
        (store, anchor_root, anchor_slot)
    }

    /// A `count`-validator state (`count >= 9`) whose registry has every kind
    /// of validator the weight paths must tell apart, at the state's own epoch:
    /// validator 6 is slashed but active, 7 activates one epoch later, 8 exited
    /// at this epoch, and the rest are plain active ones.
    fn state_with_slashed_and_inactive_validators(count: usize) -> BeaconState {
        let mut state = test_state::with_validators(count);
        let epoch = get_current_epoch(&state);
        state.validator_mut(6).expect("registered").slashed = true;
        state.validator_mut(7).expect("registered").activation_epoch = epoch + 1;
        state.validator_mut(8).expect("registered").exit_epoch = epoch;
        state.apply_pending_mutations();
        state
    }

    /// The proof-of-work genesis block has no parent to look up, so it is a
    /// terminal block on its own difficulty alone (consensus-specs #5952).
    #[test]
    fn a_merge_block_may_build_on_the_pow_genesis_block() {
        let mut store = empty_store();
        let mut config = Config::mainnet();
        let ttd = 100;
        config.terminal_total_difficulty = Uint256::from_u128(ttd);
        let mut accepts = |hash: u8, parent_hash: Root, total_difficulty: u128| {
            insert_pow_block(
                &mut store,
                PowBlock {
                    block_hash: Root::repeat_byte(hash),
                    parent_hash,
                    total_difficulty: Uint256::from_u128(total_difficulty),
                },
            );
            let mut body = bellatrix::BeaconBlockBody::empty();
            body.execution_payload.parent_hash = Root::repeat_byte(hash);
            let block = bellatrix::BeaconBlock {
                slot: 1,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body,
            };
            validate_merge_block(&store, &block, &config).is_ok()
        };
        assert!(accepts(1, Root::ZERO, ttd));
        assert!(!accepts(2, Root::ZERO, ttd - 1));
        // Any other block still needs its parent.
        assert!(!accepts(3, Root::repeat_byte(9), ttd));
    }

    /// `compute_weights` is the specification's `get_weight` for every root at
    /// once, so the two have to agree root by root: over a fork, over voters
    /// spread across both branches, and with the proposer boost applied.
    #[test]
    fn the_single_pass_weights_match_the_specifications_per_root_weight() {
        let config = Config::active();
        // Validators 6 (slashed), 7 (not yet active) and 8 (exited) vote below
        // and must weigh nothing; validator 40 is past the registry.
        let (mut store, anchor_root, anchor_slot) =
            anchored_store_from(state_with_slashed_and_inactive_validators(12));

        // anchor -> a -> {b, c}: a fork whose two leaves split the vote, so a
        // wrong fold shows up as a leaf carrying its sibling's balance.
        let a_root = Root::repeat_byte(0xa1);
        let b_root = Root::repeat_byte(0xb2);
        let c_root = Root::repeat_byte(0xc3);
        let index = index(&[
            (anchor_root, anchor_slot, Root::ZERO),
            (a_root, anchor_slot + 1, anchor_root),
            (b_root, anchor_slot + 2, a_root),
            (c_root, anchor_slot + 2, a_root),
        ]);

        // Three voters on `b`, one on `c`, one on the anchor itself (a vote
        // that counts for no candidate above it), and one equivocator whose
        // vote must not count at all.
        for (validator_index, root) in [(0, b_root), (1, b_root), (2, b_root), (3, c_root)] {
            store.set_latest_message(
                validator_index,
                LatestMessage {
                    epoch: 0,
                    slot: 0,
                    root,
                    payload_present: false,
                },
            );
        }
        store.set_latest_message(
            4,
            LatestMessage {
                epoch: 0,
                slot: 0,
                root: anchor_root,
                payload_present: false,
            },
        );
        store.set_latest_message(
            5,
            LatestMessage {
                epoch: 0,
                slot: 0,
                root: b_root,
                payload_present: false,
            },
        );
        store.insert_equivocating_index(5);
        for (validator_index, root) in [(6, c_root), (7, c_root), (8, c_root), (40, c_root)] {
            store.set_latest_message(
                validator_index,
                LatestMessage {
                    epoch: 0,
                    slot: 0,
                    root,
                    payload_present: false,
                },
            );
        }
        store.set_proposer_boost_root(b_root);

        let weights = compute_weights(&store, &index, &config).expect("the anchor state is there");

        for root in [anchor_root, a_root, b_root, c_root] {
            assert_eq!(
                weights.get(&root).copied().unwrap_or_default(),
                get_weight(&store, &index, root, &config).expect("every root is indexed"),
                "the two weights disagree at {root}"
            );
        }
        assert!(
            weights[&b_root] > weights[&c_root],
            "three voters and the boost must outweigh one voter"
        );
        assert_eq!(
            weights[&c_root],
            preset::MAX_EFFECTIVE_BALANCE,
            "only validator 3 counts on c: the slashed, inactive, exited and unknown voters weigh nothing"
        );
        assert_eq!(
            weights[&b_root],
            3 * preset::MAX_EFFECTIVE_BALANCE
                + get_proposer_score(&store, &config).expect("the anchor state is there"),
        );
    }

    /// The boost's committee weight divides the balance of the active,
    /// unslashed validators (consensus-specs #5679), so it leaves out a
    /// slashed validator that is still active, as well as one that is not
    /// active yet or already exited.
    #[test]
    fn the_proposer_score_leaves_out_a_slashed_but_active_validator() {
        let config = Config::active();
        let (store, _anchor_root, _anchor_slot) =
            anchored_store_from(state_with_slashed_and_inactive_validators(12));

        // 12 validators: 7 and 8 are inactive, and the active 6 is slashed.
        let expected = committee_fraction(
            9 * preset::MAX_EFFECTIVE_BALANCE,
            config.proposer_score_boost,
        );
        assert_eq!(
            get_proposer_score(&store, &config).expect("the anchor state is there"),
            expected
        );
        assert_ne!(
            expected,
            committee_fraction(
                10 * preset::MAX_EFFECTIVE_BALANCE,
                config.proposer_score_boost
            ),
            "a total that kept the slashed validator would differ"
        );
        // And the snapshot's total is the one the reorg thresholds divide.
        let state = checkpoint_state(&store, &store.beacon_justified_checkpoint(), &config)
            .expect("the anchor state is there");
        assert_eq!(
            expected,
            calculate_committee_fraction(&state, config.proposer_score_boost),
        );
    }

    #[test]
    fn building_the_snapshot_handles_activation_exit_slashing_and_an_empty_set() {
        let mut state = test_state::with_validators(6);
        let epoch = get_current_epoch(&state);
        state.validator_mut(1).expect("registered").activation_epoch = epoch;
        state.validator_mut(2).expect("registered").activation_epoch = epoch + 1;
        state.validator_mut(3).expect("registered").exit_epoch = epoch;
        state.validator_mut(4).expect("registered").slashed = true;
        state.apply_pending_mutations();
        let checkpoint = Checkpoint {
            epoch,
            root: Root::repeat_byte(1),
        };

        let snapshot = build_justified_balances(checkpoint, &state).unwrap();
        let full = preset::MAX_EFFECTIVE_BALANCE;
        // Activation at the epoch counts; exit at the epoch does not; a slashed
        // but active validator weighs zero, as a voter and in the total.
        assert_eq!(
            [0, 1, 2, 3, 4, 5].map(|index| snapshot.get(index)),
            [full, full, 0, 0, 0, full]
        );
        assert_eq!(snapshot.total_balance(), 3 * full);
        assert_ne!(
            snapshot.total_balance(),
            accessors::get_total_active_balance(&state).expect("total"),
            "the state transition's total still counts the slashed validator"
        );
        assert_eq!(snapshot.get(6), 0, "past the registry reads zero");
        assert_eq!(snapshot.checkpoint(), checkpoint);

        // No active validator at all: the total is floored like the spec's.
        for index in 0..6 {
            state.validator_mut(index).expect("registered").exit_epoch = epoch;
        }
        state.apply_pending_mutations();
        let empty = build_justified_balances(checkpoint, &state).unwrap();
        assert_eq!(empty.total_balance(), preset::EFFECTIVE_BALANCE_INCREMENT);
        assert_eq!(
            empty.total_balance(),
            accessors::get_total_active_balance(&state).expect("total")
        );
        assert_eq!(empty.get(0), 0);
    }

    /// A validator's effective balance is capped by its fork and, from electra
    /// on, by its withdrawal credential: 32 ETH before electra whatever the
    /// credential, and after it 2,048 ETH for a compounding (0x02) one and 32
    /// ETH for every other. The cap itself is taken and one increment more is
    /// not, by the balances snapshot and by the check a start makes alike.
    #[test]
    fn an_effective_balance_past_its_forks_cap_is_an_error() {
        let eth = preset::EFFECTIVE_BALANCE_INCREMENT;
        for fork in ForkName::ALL {
            for credential in 0x00..=0x03u8 {
                let compounds = fork >= ForkName::Electra && credential == 0x02;
                let cap = if compounds { 2_048 } else { 32 };
                for (balance, taken) in [(cap, true), (cap + 1, false), (2_049, false)] {
                    let mut state = test_state::with_validators_at(fork, 2);
                    let validator = state.validator_mut(1).unwrap();
                    validator.withdrawal_credentials.0[0] = credential;
                    validator.effective_balance = balance * eth;
                    state.apply_pending_mutations();
                    let case = format!("{fork}, credential {credential:#04x}, {balance} ETH");
                    let checkpoint = Checkpoint::default();
                    let built = build_justified_balances(checkpoint, &state);
                    let verified = verify_effective_balances(&state);
                    if taken {
                        assert_eq!(built.expect(&case).get(1), balance * eth, "{case}");
                        verified.expect(&case);
                        continue;
                    }
                    for refused in [built.map(|_| ()), verified] {
                        assert!(
                            matches!(
                                refused,
                                Err(Error::SpecAssert(what)) if what.contains("get_max_effective_balance")
                            ),
                            "{case}: {refused:?}"
                        );
                    }
                }
            }
        }
    }

    /// The sums fork choice weighs votes against are exact or an error, never a
    /// total that stopped at `u64::MAX`: enough validators at the largest
    /// balance there is take one past it. The registry is one validator
    /// repeated, since no state in memory holds that many.
    #[test]
    fn a_total_balance_past_u64_is_an_error() {
        let mut state = test_state::with_validators_at(ForkName::Electra, 1);
        let epoch = get_current_epoch(&state);
        let validator = state.validator_mut(0).unwrap();
        validator.withdrawal_credentials.0[0] = constants::COMPOUNDING_WITHDRAWAL_PREFIX;
        validator.effective_balance = preset::MAX_EFFECTIVE_BALANCE_ELECTRA;
        state.apply_pending_mutations();
        let validator = state.iter_validators().next().unwrap();
        assert!(is_active_validator(validator, epoch));

        let fits = u64::MAX / preset::MAX_EFFECTIVE_BALANCE_ELECTRA;
        let sum = |count: u64| {
            let registry = std::iter::repeat_n(validator, count as usize);
            sum_balances(ForkName::Electra, epoch, registry, |_, _| {})
        };
        let totals = sum(fits).expect("every one of them counted");
        assert_eq!(totals.active, fits * preset::MAX_EFFECTIVE_BALANCE_ELECTRA);
        assert_eq!(totals.voting, totals.active);
        assert!(matches!(
            sum(fits + 1).map(|_| ()),
            Err(Error::ArithmeticOverflow(_))
        ));
    }

    /// A justified state whose effective balance no transition leaves, part of
    /// an increment or past what an increment count holds, has no balances
    /// snapshot. It can only be a row damaged at rest or a checkpoint
    /// provider's, and fails the head computation that needs it with an error,
    /// never a panic.
    #[test]
    fn an_impossible_effective_balance_fails_the_head_without_a_panic() {
        let config = Config::active();
        for balance in [
            preset::MAX_EFFECTIVE_BALANCE + 1,
            preset::EFFECTIVE_BALANCE_INCREMENT * (Gwei::from(u16::MAX) + 1),
            u64::MAX,
        ] {
            let mut state = test_state::with_validators(1);
            state.validator_mut(0).unwrap().effective_balance = balance;
            state.apply_pending_mutations();
            let (store, ..) = anchored_store_from(state);
            let head = get_head_node(&store, &config);
            assert!(
                matches!(head, Err(Error::SpecAssert(what)) if what.contains("effective_balance")),
                "{balance}: {head:?}"
            );
        }
    }

    #[test]
    fn a_new_justified_checkpoint_rebuilds_the_snapshot() {
        let config = Config::active();
        let (mut store, anchor_root, _anchor_slot) = anchored_store(8);

        let first = justified_balances(&store, &config).expect("the anchor state is there");
        let again = justified_balances(&store, &config).expect("cached");
        assert!(
            Arc::ptr_eq(&first, &again),
            "same checkpoint, same snapshot"
        );
        assert_eq!(first.get(0), preset::MAX_EFFECTIVE_BALANCE);

        // A later justified checkpoint over a state with different balances,
        // planted where `checkpoint_state` finds it.
        let next = Checkpoint {
            epoch: first.checkpoint().epoch + 1,
            root: Root::repeat_byte(0x77),
        };
        let mut state = test_state::with_validators(8);
        *state.slot_mut() = compute_start_slot_at_epoch(next.epoch);
        state
            .validator_mut(0)
            .expect("registered")
            .effective_balance = 5 * preset::EFFECTIVE_BALANCE_INCREMENT;
        state.validator_mut(1).expect("registered").slashed = true;
        state.apply_pending_mutations();
        store.cache_state(
            CacheKey::CheckpointState {
                epoch: next.epoch,
                root: next.root,
            },
            Arc::new(state),
        );
        let finalized = store.beacon_finalized_checkpoint();
        update_checkpoints(&mut store, next, finalized).unwrap();
        assert_ne!(store.beacon_justified_checkpoint().root, anchor_root);

        let rebuilt = justified_balances(&store, &config).expect("planted state");
        assert!(!Arc::ptr_eq(&first, &rebuilt));
        assert_eq!(rebuilt.checkpoint(), next);
        assert_eq!(rebuilt.get(0), 5 * preset::EFFECTIVE_BALANCE_INCREMENT);
        assert_eq!(rebuilt.get(1), 0, "slashed in the new state");
        assert_eq!(rebuilt.get(2), preset::MAX_EFFECTIVE_BALANCE);
    }

    /// A checkpoint whose state is nowhere in the store, with the snapshot for
    /// it already cached, as block import leaves it. Every head-path reader
    /// must answer from the snapshot: any `checkpoint_state` for it fails.
    fn store_with_only_a_justified_snapshot(
        state: &BeaconState,
    ) -> (Store, Checkpoint, Root, CommitteeCache) {
        let (mut store, anchor_root, _) = anchored_store_from(state.clone());
        let next = Checkpoint {
            epoch: store.beacon_justified_checkpoint().epoch + 1,
            root: Root::repeat_byte(0x77),
        };
        let finalized = store.beacon_finalized_checkpoint();
        update_checkpoints(&mut store, next, finalized).unwrap();
        store.insert_justified_balances(Arc::new(build_justified_balances(next, state).unwrap()));
        (store, next, anchor_root, CommitteeCache::default())
    }

    #[test]
    fn a_snapshot_hit_reads_no_justified_state_on_any_head_path() {
        let config = Config::active();
        let state = state_with_slashed_and_inactive_validators(12);
        let (store, next, anchor_root, committees) = store_with_only_a_justified_snapshot(&state);
        assert!(
            checkpoint_state(&store, &next, &config).is_err(),
            "the justified state is not anywhere to be found"
        );

        let snapshot = justified_balances(&store, &config).expect("a hit");
        assert_eq!(snapshot.checkpoint(), next);
        let index = store.block_index();
        compute_weights(&store, &index, &config).expect("pre-gloas weights");
        for rules in [ForkRules::PreGloas, ForkRules::Gloas] {
            compute_node_weights(&store, &index, &config, &committees, rules)
                .unwrap_or_else(|err| panic!("{rules:?} head walk: {err:?}"));
        }
        get_proposer_score(&store, &config).expect("boost score");
        is_head_weak(&store, anchor_root, &config, &committees).expect("is_head_weak");
        assert!(!should_apply_proposer_boost(&store, &config, &committees).expect("no boost root"));
    }

    /// The snapshot keeps what `is_head_weak` needs of a slashed equivocator
    /// (its raw effective balance, though its vote weighs zero), and the
    /// snapshot-based decision equals the specification's state-based one.
    #[test]
    fn a_slashed_equivocator_still_counts_toward_head_weakness_from_the_snapshot() {
        let config = Config::active();
        let mut state = test_state::with_validators(preset::slots_per_epoch() as usize);
        for index in 0..preset::slots_per_epoch() {
            state.validator_mut(index).expect("registered").slashed = true;
        }
        state.apply_pending_mutations();
        let (mut store, anchor_root, anchor_slot) = anchored_store_from(state);
        let committees = CommitteeCache::default();

        // The specification's `is_head_weak`, read off the justified state.
        let reference = |store: &Store| -> bool {
            let justified_state =
                checkpoint_state(store, &store.beacon_justified_checkpoint(), &config)
                    .expect("justified state");
            let index = store.block_index();
            let mut weight =
                get_attestation_score(store, &index, anchor_root, &justified_state).expect("score");
            let head_state = store.get_state(&anchor_root).expect("get").expect("state");
            let epoch_committees =
                committees.committees(&head_state, compute_epoch_at_slot(anchor_slot));
            for committee_index in 0..epoch_committees.committees_per_slot() {
                for &validator in epoch_committees
                    .committee(anchor_slot, committee_index)
                    .expect("committee")
                {
                    if store.is_equivocating(validator) {
                        weight += justified_state
                            .validator(validator)
                            .expect("registered")
                            .effective_balance;
                    }
                }
            }
            let threshold =
                calculate_committee_fraction(&justified_state, config.reorg_head_weight_threshold);
            weight < threshold
        };

        assert!(is_head_weak(&store, anchor_root, &config, &committees).unwrap());
        assert_eq!(
            is_head_weak(&store, anchor_root, &config, &committees).unwrap(),
            reference(&store)
        );

        let head_state = store.get_state(&anchor_root).expect("get").expect("state");
        let equivocator = committees
            .committees(&head_state, compute_epoch_at_slot(anchor_slot))
            .committee(anchor_slot, 0)
            .expect("committee 0")[0];
        store.insert_equivocating_index(equivocator);

        let snapshot = justified_balances(&store, &config).expect("snapshot");
        assert_eq!(snapshot.get(equivocator), 0, "slashed: no vote weight");
        assert_eq!(
            snapshot.effective_balance(equivocator),
            preset::MAX_EFFECTIVE_BALANCE,
            "but its effective balance is still kept"
        );
        assert!(!is_head_weak(&store, anchor_root, &config, &committees).unwrap());
        assert_eq!(
            is_head_weak(&store, anchor_root, &config, &committees).unwrap(),
            reference(&store)
        );
    }

    // ---- balances built at import ----

    /// Importing past empty first slots makes `(epoch, parent)` an
    /// epoch-boundary checkpoint, and the balances cached for it are what
    /// `checkpoint_state` for that key yields, on a precompute miss and on a
    /// hit alike, with the block's post-state unchanged by the split.
    #[test]
    fn a_crossing_import_caches_the_boundary_balances_for_the_parent() {
        let config = Config::mainnet();
        let parent = last_slot_parent();
        let parent_root = Root::repeat_byte(0x42);
        let epoch = 2;
        let boundary = Checkpoint {
            epoch,
            root: parent_root,
        };
        let expected = build_justified_balances(
            boundary,
            &advance_to_epoch_start(&parent, epoch, &config).expect("boundary state"),
        )
        .unwrap();
        let first_slot = compute_start_slot_at_epoch(epoch);

        for slot in [first_slot + 1, first_slot + 3] {
            let (block, committed) = block_on(&parent, slot);
            let miss_store = empty_store();
            let hit_store = store_with_precompute(&parent, parent_root, epoch);
            for (store, label) in [(&miss_store, "miss"), (&hit_store, "hit")] {
                assert!(store.justified_balances(&boundary).is_none());
                let root = post_state_root(store, &parent, parent_root, &block);
                assert_eq!(root, committed, "slot {slot} {label}: state root verifies");
                let cached = store
                    .justified_balances(&boundary)
                    .unwrap_or_else(|| panic!("slot {slot} {label}: boundary balances cached"));
                assert_eq!(*cached, expected, "slot {slot} {label}");
            }
        }
    }

    /// A block exactly at the epoch's first slot is its own boundary block:
    /// nothing is cached for its parent, and its post-state's balances are
    /// cached under `(epoch, block_root)`, equal to what `checkpoint_state`
    /// then derives.
    #[test]
    fn a_first_slot_import_caches_balances_from_its_own_post_state() {
        let config = Config::mainnet();
        let parent = last_slot_parent();
        let parent_root = Root::repeat_byte(0x42);
        let block_root = Root::repeat_byte(0x99);
        let epoch = 2;
        let first_slot = compute_start_slot_at_epoch(epoch);
        let (signed, _) = block_on(&parent, first_slot);

        let mut store = empty_store();
        let mut post = transition_block(
            &store,
            &parent,
            parent_root,
            &signed,
            false,
            &config,
            &stf::ExecutionEngine::valid(),
            stf::OwnedBlockCaches::default().caches(),
            Default::default(),
        )
        .expect("applies");
        post.apply_pending_mutations();
        assert!(
            store
                .justified_balances(&Checkpoint {
                    epoch,
                    root: parent_root
                })
                .is_none(),
            "the parent is not this epoch's boundary block"
        );

        cache_first_slot_balances(&store, &post, block_root);
        let key = Checkpoint {
            epoch,
            root: block_root,
        };
        let cached = store.justified_balances(&key).expect("cached");

        store
            .insert_signed_block(block_root, block(first_slot, parent_root))
            .expect("insert block");
        store.insert_state(block_root, post).expect("insert state");
        let derived = checkpoint_state(&store, &key, &config).expect("checkpoint state");
        assert_eq!(*cached, build_justified_balances(key, &derived).unwrap());

        // Any other slot of the epoch is not a boundary.
        let other = Root::repeat_byte(0x55);
        let mut later = (*derived).clone();
        stf::process_slots(&mut later, first_slot + 1, &config).expect("advance");
        cache_first_slot_balances(&store, &later, other);
        assert!(
            store
                .justified_balances(&Checkpoint { epoch, root: other })
                .is_none()
        );
    }

    /// The failure a live mainnet follower hit: the beacon arm of
    /// `Store::update_checkpoints` prunes the block index below the finalized
    /// block's own slot, and any validator whose freshest vote was for a block
    /// down there kept pointing at it. Both
    /// [`get_weight`] (through [`get_attestation_score`]'s own decided rule;
    /// see its doc) and [`compute_weights`] (its own independent bottom-up
    /// fold, which never called `get_attestation_score` and so never shared
    /// this bug) skip such a vote rather than raising, and agree on the
    /// weight it leaves behind.
    #[test]
    fn a_vote_for_a_pruned_block_weighs_nothing_instead_of_failing() {
        let config = Config::active();
        let (mut store, anchor_root, anchor_slot) = anchored_store(8);
        let a_root = Root::repeat_byte(0xa1);
        let index = index(&[
            (anchor_root, anchor_slot, Root::ZERO),
            (a_root, anchor_slot + 1, anchor_root),
        ]);

        store.set_latest_message(
            0,
            LatestMessage {
                epoch: 0,
                slot: 0,
                root: a_root,
                payload_present: false,
            },
        );
        store.set_latest_message(
            1,
            LatestMessage {
                epoch: 0,
                slot: 0,
                // Below the anchor, so no longer indexed.
                root: Root::repeat_byte(0xde),
                payload_present: false,
            },
        );

        let per_root_weight = get_weight(&store, &index, a_root, &config)
            .expect("a pruned vote is skipped, not fatal, in the per-root version either");
        assert!(per_root_weight > 0, "the live vote still counts");

        let weights = compute_weights(&store, &index, &config).expect("a pruned vote is not fatal");

        let one_validator_balance = weights[&a_root];
        assert!(one_validator_balance > 0, "the live vote still counts");
        assert_eq!(
            one_validator_balance, per_root_weight,
            "the per-root and bottom-up versions must agree"
        );
        assert_eq!(
            weights[&anchor_root], one_validator_balance,
            "and it counts exactly once, for a_root and everything it descends from"
        );
    }

    #[test]
    fn get_ancestor_walks_past_an_empty_slot_gap() {
        let genesis_root = Root::repeat_byte(1);
        let a_root = Root::repeat_byte(2);
        let b_root = Root::repeat_byte(3);

        let mut index = HashMap::new();
        index.insert(genesis_root, (0, Root::ZERO));
        index.insert(a_root, (1, genesis_root));
        // Slot 2 is empty: b's parent is a, two slots later.
        index.insert(b_root, (3, a_root));

        // At b's own slot, b is its own ancestor.
        assert_eq!(get_ancestor(&index, b_root, 3).unwrap(), b_root);
        // Querying the empty slot, or a's own slot, must land on a rather
        // than on b, since b's slot is strictly after both.
        assert_eq!(get_ancestor(&index, b_root, 2).unwrap(), a_root);
        assert_eq!(get_ancestor(&index, b_root, 1).unwrap(), a_root);
        // Querying before a's slot must walk one hop further, to genesis.
        assert_eq!(get_ancestor(&index, b_root, 0).unwrap(), genesis_root);
    }

    #[test]
    fn get_ancestor_rejects_an_unknown_root() {
        let index = HashMap::new();
        // The specification's own KeyError-on-unknown-root is exactly the
        // "unhandled exception" case it calls invalid, so this must be an
        // error rather than a panic.
        assert!(get_ancestor(&index, Root::repeat_byte(9), 0).is_err());
    }

    /// A checkpoint-synced anchor's own `parent_root` names real history this
    /// store never held, so it is never indexed. `get_shuffling_dependent_root`
    /// asking for a dependent slot below such an anchor (which the import
    /// benchmark's `replay.rs` hits on its very first block: the clock is set
    /// to that block's own slot, so the current epoch can be as little as one
    /// past the anchor's) must not walk into that gap the way plain
    /// `get_ancestor` would.
    #[test]
    fn get_shuffling_dependent_root_stops_at_a_non_genesis_anchor() {
        let anchor_root = Root::repeat_byte(1);
        let anchor_slot = 100;
        let unindexed_parent = Root::repeat_byte(0xff);

        let mut index = HashMap::new();
        index.insert(anchor_root, (anchor_slot, unindexed_parent));

        // One epoch past the anchor's own: still low enough that the
        // dependent slot (`MIN_SEED_LOOKAHEAD` epochs, minus one, before it)
        // falls before `anchor_slot`.
        let epoch = compute_epoch_at_slot(anchor_slot) + 1;
        assert!(
            compute_shuffling_dependent_slot(epoch) < anchor_slot,
            "the scenario this test exists for requires a dependent slot \
             below the anchor"
        );

        assert_eq!(
            get_shuffling_dependent_root(&index, anchor_root, epoch),
            anchor_root,
            "the walk must stop at the lowest indexed ancestor rather than \
             stepping into `unindexed_parent`"
        );
    }

    #[test]
    fn get_ancestor_or_missing_names_the_root_the_walk_could_not_look_up() {
        let pruned_root = Root::repeat_byte(1);
        let a_root = Root::repeat_byte(2);
        let b_root = Root::repeat_byte(3);

        // `pruned_root` has no row of its own, as after finality pruning.
        let mut index = HashMap::new();
        index.insert(a_root, (5, pruned_root));
        index.insert(b_root, (7, a_root));

        // A walk that stops before the gap is unaffected by it.
        assert_eq!(get_ancestor_or_missing(&index, b_root, 5), Ok(a_root));
        // One that has to cross it names the parent it could not find, not
        // the root it started from.
        assert_eq!(get_ancestor_or_missing(&index, b_root, 4), Err(pruned_root));
        // A starting root with no row is itself the missing one.
        let unknown = Root::repeat_byte(9);
        assert_eq!(get_ancestor_or_missing(&index, unknown, 0), Err(unknown));
    }

    /// The scenario `Store::update_checkpoints`' beacon arm exists for: the
    /// finalized checkpoint names epoch 1, whose start slot nobody built a
    /// block for, so the finalized block itself sits at the slot before. Once
    /// finalization advances (a real `update_checkpoints` call, which prunes
    /// `LiveChain` as a side effect), the leaf check's (`is_viable_leaf`)
    /// `get_checkpoint_block(index, ..., 1)` must still resolve to that block
    /// rather than fail: `on_block` and `get_head` both call it on every
    /// leaf, and either one erroring here is `get_head` freezing on a live
    /// follower.
    ///
    /// Reproduces the bug this fixes: pruning to the epoch's start slot
    /// instead of the finalized block's own slot (the one before it) would
    /// delete that block's row along with genesis', and this same call would
    /// return `Err(SpecAssert("root in store.blocks"))` instead.
    ///
    /// Every slot is derived from the preset's epoch length: under the
    /// minimal preset, slots hardcoded for mainnet name a finalized block in
    /// a later epoch than its checkpoint, and the walk to epoch 1 then runs
    /// into the pruned anchor.
    #[test]
    fn get_checkpoint_block_succeeds_after_pruning_past_an_empty_epoch_boundary() {
        let genesis_root = Root::repeat_byte(1);
        let mut store = store_anchored_at(genesis_root);
        store
            .insert_signed_block(genesis_root, block(0, Root::ZERO))
            .unwrap();

        // The finalized-block-to-be: the last block before epoch 1's start
        // slot, which is never built.
        let boundary = compute_start_slot_at_epoch(1);
        let finalized_root = Root::repeat_byte(2);
        store
            .insert_signed_block(finalized_root, block(boundary - 1, genesis_root))
            .unwrap();

        // The current head, one slot past the empty boundary.
        let head_root = Root::repeat_byte(3);
        store
            .insert_signed_block(head_root, block(boundary + 1, finalized_root))
            .unwrap();

        let finalized = Checkpoint {
            epoch: 1,
            root: finalized_root,
        };
        update_checkpoints(&mut store, finalized, finalized).unwrap();
        assert_eq!(
            store.beacon_finalized_checkpoint(),
            finalized,
            "the checkpoint must have actually advanced for pruning to run"
        );

        let index = store.block_index();
        assert!(
            !index.contains_key(&genesis_root),
            "the anchor is below the finalized block's own slot and must be pruned"
        );
        assert_eq!(
            get_checkpoint_block(&index, head_root, 1).unwrap(),
            finalized_root,
            "the walk from head must still reach the finalized block across the empty boundary slot"
        );
    }

    #[test]
    fn compute_slots_since_epoch_start_counts_from_the_epoch_boundary() {
        let epoch_start = compute_start_slot_at_epoch(3);
        assert_eq!(compute_slots_since_epoch_start(epoch_start), 0);
        assert_eq!(compute_slots_since_epoch_start(epoch_start + 1), 1);
        assert_eq!(
            compute_slots_since_epoch_start(epoch_start + preset::slots_per_epoch() - 1),
            preset::slots_per_epoch() - 1
        );
    }

    #[test]
    fn get_head_breaks_equal_weight_ties_by_higher_root() {
        let config = Config::active();
        let genesis_root = Root::repeat_byte(1);
        let low_root = Root::repeat_byte(2);
        let high_root = Root::repeat_byte(3);

        // Both checkpoints sit at the genesis epoch, which is what makes
        // `filter_block_tree` accept any leaf unconditionally (both of its
        // "correct_justified"/"correct_finalized" checks have a
        // `== GENESIS_EPOCH` escape hatch): the point of this test is the
        // weight tie-break in `get_head`, not the filtering rules.
        let mut store = store_anchored_at(genesis_root);

        store
            .insert_signed_block(genesis_root, block(0, Root::ZERO))
            .unwrap();
        store
            .insert_signed_block(low_root, block(1, genesis_root))
            .unwrap();
        store
            .insert_signed_block(high_root, block(1, genesis_root))
            .unwrap();

        // `get_weight` derives the justified checkpoint's state (now that
        // there is no cache to seed) from `store.get_state(&genesis_root)`,
        // only to enumerate active validators; with no latest messages
        // recorded, neither child gets any attesting balance, so both are
        // weight zero and the root comparison is all that can decide between
        // them.
        let state = crate::beacon::helpers::test_state::with_validators(1);
        store.insert_state(genesis_root, state.clone()).unwrap();
        // `get_voting_source` needs a post-state for each leaf, since both
        // children are in the store's current epoch (its clock is left at
        // the default of slot zero) and so take the "not pulled up" branch.
        store.insert_state(low_root, state.clone()).unwrap();
        store.insert_state(high_root, state).unwrap();

        let head = get_head(&mut store, &config).unwrap();
        assert_eq!(
            head, high_root,
            "a weight tie must be broken by the lexicographically higher root"
        );
    }

    #[test]
    fn is_proposer_equivocation_true_for_two_blocks_from_the_same_proposer_and_slot() {
        let a_root = Root::repeat_byte(2);
        let b_root = Root::repeat_byte(3);
        let mut store = empty_store();
        store
            .insert_signed_block(a_root, block_with_proposer(1, Root::ZERO, 7))
            .unwrap();
        store
            .insert_signed_block(b_root, block_with_proposer(1, Root::ZERO, 7))
            .unwrap();
        let index = index(&[(a_root, 1, Root::ZERO), (b_root, 1, Root::ZERO)]);

        assert!(
            is_proposer_equivocation(&store, &index, a_root).unwrap(),
            "two blocks sharing a slot and a proposer must be an equivocation"
        );
    }

    #[test]
    fn is_proposer_equivocation_false_for_two_blocks_same_slot_different_proposers() {
        let a_root = Root::repeat_byte(2);
        let b_root = Root::repeat_byte(3);
        let mut store = empty_store();
        store
            .insert_signed_block(a_root, block_with_proposer(1, Root::ZERO, 7))
            .unwrap();
        store
            .insert_signed_block(b_root, block_with_proposer(1, Root::ZERO, 8))
            .unwrap();
        let index = index(&[(a_root, 1, Root::ZERO), (b_root, 1, Root::ZERO)]);

        assert!(
            !is_proposer_equivocation(&store, &index, a_root).unwrap(),
            "sharing a slot alone, with different proposers, is not an \
             equivocation"
        );
    }

    #[test]
    fn is_head_weak_counts_an_equivocating_validators_balance_from_the_head_slot_committees() {
        let config = Config::active();
        // Exactly `SLOTS_PER_EPOCH` active validators and one committee per
        // slot puts exactly one validator in the anchor's own slot's
        // committee 0, so which index the shuffle picks does not matter to
        // this test: it asks the same cache `is_head_weak` will.
        let (mut store, anchor_root, anchor_slot) =
            anchored_store(preset::slots_per_epoch() as usize);
        let committees = CommitteeCache::default();

        assert!(
            is_head_weak(&store, anchor_root, &config, &committees).unwrap(),
            "a head with no votes and no equivocators must be weak"
        );

        let head_state = store
            .get_state(&anchor_root)
            .expect("get")
            .expect("state exists");
        let epoch = compute_epoch_at_slot(anchor_slot);
        let equivocator = committees
            .committees(&head_state, epoch)
            .committee(anchor_slot, 0)
            .expect("committee 0 of the anchor's own slot")[0];
        store.insert_equivocating_index(equivocator);

        assert!(
            !is_head_weak(&store, anchor_root, &config, &committees).unwrap(),
            "the equivocator's own effective balance must count toward the \
             head's weight, clearing the reorg threshold on its own"
        );
    }

    #[test]
    fn get_proposer_head_reorgs_a_weak_timely_head_on_proposer_equivocation() {
        let config = Config::active();
        let genesis_root = Root::repeat_byte(1);
        let parent_root = Root::repeat_byte(2);
        let head_root = Root::repeat_byte(3);
        let twin_root = Root::repeat_byte(4);
        let committees = CommitteeCache::default();

        let mut store = store_anchored_at(genesis_root);
        store
            .insert_signed_block(genesis_root, block(0, Root::ZERO))
            .unwrap();
        store
            .insert_signed_block(parent_root, block(1, genesis_root))
            .unwrap();
        store
            .insert_signed_block(head_root, block_with_proposer(2, parent_root, 9))
            .unwrap();
        // A second block for `head_root`'s own slot and proposer: the new
        // `is_proposer_equivocation` condition this test exercises.
        store
            .insert_signed_block(twin_root, block_with_proposer(2, parent_root, 9))
            .unwrap();

        let state = test_state::with_validators(1);
        store.insert_state(genesis_root, state.clone()).unwrap();
        store.insert_state(parent_root, state.clone()).unwrap();
        store.insert_state(head_root, state).unwrap();

        // Timely: `is_head_late` answers `false`, which alone keeps the main
        // reorg branch (`head_late && ...`) from firing, so a `parent_root`
        // result below can only come from the new `head_weak &&
        // current_time_ok && proposer_equivocation` branch.
        store.set_block_timeliness(head_root, [true, true]);

        // `is_ffg_competitive` needs both roots to already have an
        // unrealized justification on record; its value is irrelevant to the
        // branch under test as long as both calls succeed.
        let checkpoint = Checkpoint {
            epoch: 0,
            root: genesis_root,
        };
        store.set_unrealized_justification(head_root, 2, checkpoint);
        store.set_unrealized_justification(parent_root, 1, checkpoint);

        // One slot past `head_root`'s own slot (2): `current_time_ok`.
        let proposer_head = get_proposer_head(&store, head_root, 3, &config, &committees)
            .expect("every condition this test sets up should let this succeed");

        assert_eq!(
            proposer_head, parent_root,
            "a weak, timely head with a second block from its own proposer \
             must still be reorged out"
        );
    }

    #[test]
    fn get_voting_source_pulls_up_a_prior_epoch_blocks_vote() {
        let config = Config::active();
        let mut store = empty_store();
        // Put the store's clock two epochs ahead of the block below, so
        // `get_voting_source` takes the pulled-up branch
        // (`current_epoch > block_epoch`) rather than reading the block's own
        // post-state directly.
        store
            .set_time_ms(seconds_to_milliseconds(
                config.seconds_per_slot * preset::slots_per_epoch() * 2,
            ))
            .unwrap();

        let block_root = Root::repeat_byte(5);
        store
            .insert_signed_block(block_root, block(0, Root::ZERO))
            .unwrap();

        let unrealized = Checkpoint {
            epoch: 1,
            root: Root::repeat_byte(6),
        };
        let realized = Checkpoint {
            epoch: 0,
            root: Root::repeat_byte(7),
        };
        assert_ne!(
            unrealized, realized,
            "the test must exercise two different values"
        );

        store.set_unrealized_justification(block_root, 0, unrealized);

        let mut state = crate::beacon::helpers::test_state::with_validators(1);
        *state.current_justified_checkpoint_mut() = realized;
        store.insert_state(block_root, state).unwrap();

        let voting_source =
            get_voting_source(&store, &store.block_index(), block_root, &config).unwrap();
        assert_eq!(
            voting_source, unrealized,
            "a block from a prior epoch must vote its pulled-up (unrealized) checkpoint"
        );
    }

    /// The crash-window fallback: no `set_unrealized_justification` call was
    /// ever made for `block_root`, which is what a `SpecAssert` here used to
    /// raise on. `get_voting_source` must instead answer exactly
    /// `store.beacon_justified_checkpoint()`, not some other computed value.
    #[test]
    fn get_voting_source_falls_back_to_the_justified_checkpoint_on_a_miss() {
        let config = Config::active();
        let mut store = empty_store();
        // Same clock skew as
        // `get_voting_source_pulls_up_a_prior_epoch_blocks_vote`, so this
        // takes the same `current_epoch > block_epoch` branch.
        store
            .set_time_ms(seconds_to_milliseconds(
                config.seconds_per_slot * preset::slots_per_epoch() * 2,
            ))
            .unwrap();

        let block_root = Root::repeat_byte(5);
        store
            .insert_signed_block(block_root, block(0, Root::ZERO))
            .unwrap();
        assert_eq!(
            store.unrealized_justification(&block_root),
            None,
            "the test must exercise a genuine miss"
        );

        let voting_source =
            get_voting_source(&store, &store.block_index(), block_root, &config).unwrap();
        assert_eq!(voting_source, store.beacon_justified_checkpoint());
    }

    #[test]
    fn get_head_persists_the_head_it_computed() {
        let config = Config::active();

        // Both checkpoints at the genesis epoch, so `filter_block_tree`
        // accepts the genesis leaf unconditionally; the point of this test is
        // the persistence side effect, not the filtering rules.
        let genesis_root = Root::repeat_byte(1);
        let mut store = store_anchored_at(genesis_root);

        store
            .insert_signed_block(genesis_root, block(0, Root::ZERO))
            .unwrap();
        let state = crate::beacon::helpers::test_state::with_validators(1);
        store.insert_state(genesis_root, state).unwrap();

        let head = get_head(&mut store, &config).expect("get_head");

        // Written on every call, so the stored value cannot drift from what a
        // fresh computation produces.
        let (slot, root) = store.beacon_head().expect("head recorded");
        assert_eq!(root, head);
        assert_eq!(slot, store.block_entry(&head).expect("head block").0);
    }

    /// Imports `block` with `post_state` as its post-state through the part
    /// of [`on_block`] fork choice later reads back: the block and state rows,
    /// then [`compute_pulled_up_tip`], the only production writer of a
    /// non-anchor block's unrealized justification. `state_transition` is
    /// skipped, since it would need properly signed blocks and nothing here
    /// depends on it.
    fn import_unchecked(
        store: &mut Store,
        block: SignedBeaconBlock,
        mut post_state: BeaconState,
        config: &Config,
    ) -> Root {
        let root = block.message_hash_tree_root();
        let slot = block.slot();
        *post_state.slot_mut() = slot;
        // The state is keyed by its block's slot, which is the header's.
        post_state.latest_block_header_mut().slot = slot;
        store.insert_signed_block(root, block).unwrap();
        store.insert_state(root, post_state).unwrap();
        compute_pulled_up_tip(store, root, slot, config, None).expect("pulled-up tip");
        root
    }

    /// A post-state for a block building on `anchor_root` in the anchor's
    /// own epoch, whose justified checkpoint is that anchor: the shape every
    /// block in the anchor epoch has, and one that keeps every leaf below
    /// viable (`voting_source.epoch == justified.epoch`) whatever the clock
    /// reads, so a failure can only come from the lookup, not the filter.
    fn post_state_over(anchor_state: &BeaconState, anchor_root: Root) -> BeaconState {
        let mut state = anchor_state.clone();
        *state.current_justified_checkpoint_mut() = Checkpoint {
            epoch: compute_epoch_at_slot(anchor_state.slot()),
            root: anchor_root,
        };
        state
    }

    /// The resume path `fetch_initial_beacon_state` takes: reopen the
    /// directory, check the anchor states, repair the head. Nothing else
    /// happens to the store before the chain actor starts ticking it.
    fn resume(backend: Arc<dyn StorageBackend>) -> Store {
        let mut store = Store::from_db_state(backend)
            .expect("same version")
            .expect("a beacon directory");
        store
            .verify_anchor_states()
            .expect("anchor states persisted");
        store.repair_head().expect("head has a state");
        store
    }

    /// The store clock two epochs past the anchor's, the first tick a node
    /// restarted into a later epoch runs.
    fn two_epochs_past(anchor_slot: Slot, config: &Config) -> u64 {
        (anchor_slot + 2 * preset::slots_per_epoch()) * config.seconds_per_slot
    }

    /// Reproduces the unrealized-justification loss on resume: the
    /// pre-restart head is a leaf from an epoch older than the store's clock,
    /// so `get_voting_source` needs its entry, and a reopened store used to
    /// have none.
    ///
    /// Failed before `Table::BeaconUnrealizedJustifications` existed, with
    /// `SpecAssert("block_root in store.unrealized_justifications")`; passes
    /// now that the entry is persisted rather than living only in
    /// `BeaconScratch`.
    #[test]
    fn get_head_survives_a_restart_over_a_pre_restart_leaf() {
        let config = Config::active();
        let (anchor_state, anchor_block) = anchor_pair();
        let anchor_slot = anchor_state.slot();
        let anchor_root = anchor_block.message_hash_tree_root();
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store =
            get_forkchoice_store(backend.clone(), anchor_state.clone(), anchor_block, &config)
                .expect("the pair matches");

        // anchor -> a -> b, all in the anchor's epoch.
        let post_state = post_state_over(&anchor_state, anchor_root);
        let a = import_unchecked(
            &mut store,
            block(anchor_slot + 1, anchor_root),
            post_state.clone(),
            &config,
        );
        let b = import_unchecked(&mut store, block(anchor_slot + 2, a), post_state, &config);

        // Before the restart, with the clock already past b's epoch, the map
        // answers b's lookup and b is the head.
        on_tick(&mut store, two_epochs_past(anchor_slot, &config), &config);
        assert_eq!(get_head(&mut store, &config).expect("pre-restart"), b);

        // Restart: the writer flushes on drop, then the directory reopens.
        drop(store);
        let mut resumed = resume(backend);
        assert_eq!(resumed.beacon_head().map(|(_, root)| root), Some(b));
        assert!(
            resumed.unrealized_justification(&b).is_some(),
            "the persisted entry must survive the restart, before the in-memory \
             cache has been refilled by anything"
        );

        // The first tick after the restart: same time, same tree, same head
        // expected.
        on_tick(&mut resumed, two_epochs_past(anchor_slot, &config), &config);
        let head = get_head(&mut resumed, &config).map_err(|err| format!("{err:?}"));
        assert_eq!(
            head,
            Ok(b),
            "a restart must not change what get_head can compute"
        );
    }

    /// The same loss, but for a stale fork leaf rather than the head: a
    /// block imported after the restart extends the head (so the head is no
    /// longer a leaf and has a fresh entry), yet a pre-restart sibling branch
    /// is still a leaf above the justified root, and its persisted entry must
    /// still answer, from before the restart, with nothing having recomputed
    /// it since.
    ///
    /// Failed before like [`get_head_survives_a_restart_over_a_pre_restart_leaf`].
    #[test]
    fn get_head_survives_a_restart_past_a_pre_restart_fork_leaf() {
        let config = Config::active();
        let (anchor_state, anchor_block) = anchor_pair();
        let anchor_slot = anchor_state.slot();
        let anchor_root = anchor_block.message_hash_tree_root();
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store =
            get_forkchoice_store(backend.clone(), anchor_state.clone(), anchor_block, &config)
                .expect("the pair matches");

        // anchor -> a -> {b, f}: f is the branch the network did not build on.
        let post_state = post_state_over(&anchor_state, anchor_root);
        let a = import_unchecked(
            &mut store,
            block(anchor_slot + 1, anchor_root),
            post_state.clone(),
            &config,
        );
        let b = import_unchecked(
            &mut store,
            block(anchor_slot + 2, a),
            post_state.clone(),
            &config,
        );
        let f = import_unchecked(
            &mut store,
            block(anchor_slot + 3, a),
            post_state.clone(),
            &config,
        );
        on_tick(&mut store, two_epochs_past(anchor_slot, &config), &config);
        get_head(&mut store, &config).expect("pre-restart");

        drop(store);
        let mut resumed = resume(backend);
        on_tick(&mut resumed, two_epochs_past(anchor_slot, &config), &config);

        // The chain moves on from b after the restart; c gets a fresh entry.
        let c = import_unchecked(&mut resumed, block(anchor_slot + 4, b), post_state, &config);
        assert!(resumed.unrealized_justification(&c).is_some());
        assert!(
            resumed.unrealized_justification(&f).is_some(),
            "f's entry was persisted before the restart and nothing has pruned it"
        );

        let head = get_head(&mut resumed, &config).map_err(|err| format!("{err:?}"));
        assert!(
            head.as_ref().is_ok_and(|head| *head == c || *head == f),
            "a stale pre-restart fork leaf must not stop get_head: {head:?}"
        );
    }

    /// A state the head computation reads that the store holds but cannot
    /// read back, such as a row cut short at rest, fails the head with an
    /// error rather than panicking: the justified checkpoint's, read first
    /// for the justified balances, or that of `a`, a leaf in the clock's
    /// epoch, read for its voting source. The directory is reopened with no
    /// anchor check and nothing cached, after the anchor's state row, or
    /// `a`'s, is cut to two bytes.
    #[test]
    fn a_state_that_does_not_read_back_fails_the_head_without_a_panic() {
        use ethlambda_storage::Table;

        for cut in ["leaf", "justified"] {
            let config = Config::active();
            let (anchor_state, anchor_block) = anchor_pair();
            let anchor_slot = anchor_state.slot();
            let anchor_root = anchor_block.message_hash_tree_root();
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let mut store =
                get_forkchoice_store(backend.clone(), anchor_state.clone(), anchor_block, &config)
                    .expect("the pair matches");
            let post_state = post_state_over(&anchor_state, anchor_root);
            let a = import_unchecked(
                &mut store,
                block(anchor_slot + 1, anchor_root),
                post_state,
                &config,
            );
            drop(store);

            let (slot, root) = match cut {
                "leaf" => (anchor_slot + 1, a),
                _ => (anchor_slot, anchor_root),
            };
            let mut key = slot.to_be_bytes().to_vec();
            key.extend_from_slice(&root.0);
            let view = backend.begin_read().unwrap();
            let tables: Vec<Table> = [Table::States, Table::StateDiffs]
                .into_iter()
                .filter(|&table| view.contains(table, &key).unwrap())
                .collect();
            drop(view);
            assert!(!tables.is_empty(), "{cut}: the state has a row to cut");
            let mut batch = backend.begin_write().unwrap();
            for table in tables {
                let cut_row = vec![(key.clone(), vec![0xab, 0xcd])];
                batch.put_batch(table, cut_row).unwrap();
            }
            batch.commit().unwrap();

            let reopened = Store::from_db_state(backend)
                .expect("same version")
                .expect("a beacon directory");
            assert!(reopened.get_state(&root).is_err(), "{cut}: the row is cut");
            assert_eq!(
                get_current_store_epoch(&reopened, &config),
                compute_epoch_at_slot(anchor_slot + 1),
                "{cut}: a is in the clock's epoch"
            );
            let justified = reopened.beacon_justified_checkpoint();
            assert_eq!(justified.root, anchor_root, "{cut}");
            if cut == "justified" {
                let state = checkpoint_state(&reopened, &justified, &config);
                assert!(
                    matches!(
                        state,
                        Err(Error::SpecAssert("store.block_states[root] reads back"))
                    ),
                    "{cut}: {:?}",
                    state.map(|_| ())
                );
            }
            let head = get_head_node(&reopened, &config);
            assert!(
                matches!(
                    head,
                    Err(Error::SpecAssert("store.block_states[root] reads back"))
                ),
                "{cut}: {head:?}"
            );
        }
    }

    /// A row the head computation reads cold after a restart that the store
    /// holds but cannot read back fails the head with an error rather than
    /// panicking, under the gloas rules, which read every block's payload
    /// link: the block row of `a`, a child of the anchor, read for its link;
    /// the row of a gloas anchor's parent, read to derive the anchor's link;
    /// `a`'s unrealized justification, read for its voting source once the
    /// clock is two epochs on; and a `LiveChain` row, read by the weight
    /// cache's rebuild after the caller's own index read. Each row is damaged
    /// after the directory is reopened, so the reopen, which reads the window's
    /// blocks and keys, reads them whole.
    #[test]
    fn a_cold_row_that_does_not_read_back_fails_the_head_without_a_panic() {
        use ethlambda_storage::Table;

        let config = Config::active().with_fork_epoch(ForkName::Gloas, 0);
        for cut in ["block", "parent", "unrealized", "live chain"] {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let missing_parent = Root::repeat_byte(0x9e);
            let (anchor_state, anchor_block) = match cut {
                "parent" => {
                    let mut state = test_state::with_validators_at(ForkName::Gloas, 1);
                    let mut signed = gloas_block(
                        state.slot(),
                        missing_parent,
                        ExecutionBlockHash::ZERO,
                        ExecutionBlockHash::ZERO,
                    );
                    let SignedBeaconBlock::Gloas(inner) = &mut signed else {
                        unreachable!("`gloas_block` builds a gloas signed block");
                    };
                    *state.latest_block_header_mut() = BeaconBlockHeader {
                        slot: inner.message.slot,
                        proposer_index: 0,
                        parent_root: missing_parent,
                        state_root: Root::ZERO,
                        body_root: inner.message.body.hash_tree_root(),
                    };
                    inner.message.state_root = state.hash_tree_root();
                    (state, signed)
                }
                _ => anchor_pair(),
            };
            let anchor_slot = anchor_state.slot();
            let anchor_root = anchor_block.message_hash_tree_root();
            let mut store =
                get_forkchoice_store(backend.clone(), anchor_state.clone(), anchor_block, &config)
                    .expect("the pair matches");
            let a = import_unchecked(
                &mut store,
                block(anchor_slot + 1, anchor_root),
                post_state_over(&anchor_state, anchor_root),
                &config,
            );
            if cut == "unrealized" {
                on_tick(&mut store, two_epochs_past(anchor_slot, &config), &config);
            }
            drop(store);

            let reopened = Store::from_db_state(backend.clone())
                .expect("same version")
                .expect("a beacon directory");
            let index = reopened.try_block_index().expect("the index reads");
            let (table, key, value) = match cut {
                "block" => (Table::BlockHeaders, a.0.to_vec(), vec![0xab, 0xcd]),
                "parent" => (
                    Table::BlockHeaders,
                    missing_parent.0.to_vec(),
                    vec![0xab, 0xcd],
                ),
                "unrealized" => (
                    Table::BeaconUnrealizedJustifications,
                    a.0.to_vec(),
                    vec![0xab, 0xcd],
                ),
                _ => (Table::LiveChain, vec![0xab; 39], Root::ZERO.0.to_vec()),
            };
            let mut batch = backend.begin_write().unwrap();
            batch.put_batch(table, vec![(key, value)]).unwrap();
            batch.commit().unwrap();

            let expected = match cut {
                "block" | "parent" => "store.blocks[root] reads back",
                "unrealized" => "store.unrealized_justifications[root] reads back",
                _ => "store.blocks reads back",
            };
            let head = get_head_node_with_index(&reopened, &config, &index);
            assert!(
                matches!(head, Err(Error::SpecAssert(assertion)) if assertion == expected),
                "{cut}: {head:?}"
            );
        }
    }

    /// A block without its unrealized justification, as a build that wrote the
    /// row after the block left one it crashed in between: imported here
    /// normally, its row then dropped by hand
    /// ([`Store::delete_unrealized_justification`]). `get_head` must still
    /// resolve to it once it becomes the only leaf, falling back rather than
    /// failing.
    #[test]
    fn get_head_survives_a_dropped_unrealized_justification() {
        let config = Config::active();
        let (anchor_state, anchor_block) = anchor_pair();
        let anchor_slot = anchor_state.slot();
        let anchor_root = anchor_block.message_hash_tree_root();
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store =
            get_forkchoice_store(backend.clone(), anchor_state.clone(), anchor_block, &config)
                .expect("the pair matches");

        let post_state = post_state_over(&anchor_state, anchor_root);
        let a = import_unchecked(
            &mut store,
            block(anchor_slot + 1, anchor_root),
            post_state,
            &config,
        );
        store.delete_unrealized_justification(a);
        assert_eq!(
            store.unrealized_justification(&a),
            None,
            "the test must exercise a genuine miss, table and cache both"
        );

        on_tick(&mut store, two_epochs_past(anchor_slot, &config), &config);
        let head = get_head(&mut store, &config).map_err(|err| format!("{err:?}"));
        assert_eq!(
            head,
            Ok(a),
            "a dropped unrealized justification must fall back rather than fail get_head: {head:?}"
        );
    }

    /// The specification's assertion cannot hold for a checkpoint-synced
    /// anchor: the finalized state sits at the epoch boundary, so when that
    /// slot was empty it has advanced past its own `latest_block_header` and
    /// `block.state_root` is no longer the state's root. The header root is
    /// what still identifies the pair.
    #[test]
    fn get_forkchoice_store_accepts_a_state_advanced_past_its_anchor_block() {
        let (mut state, block) = anchor_pair();
        advance_one_empty_slot(&mut state);
        assert_ne!(block.state_root(), state.hash_tree_root());

        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state,
            block,
            &Config::active(),
        );

        assert!(store.is_ok(), "{:?}", store.err());
    }

    /// The exact pair, which the specification's own assertion accepts too,
    /// must keep working: a full client anchors at genesis this way.
    #[test]
    fn get_forkchoice_store_accepts_an_exact_anchor_pair() {
        let (state, block) = anchor_pair();

        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state,
            block,
            &Config::active(),
        );

        assert!(store.is_ok(), "{:?}", store.err());
    }

    /// Points `block` at `state_root`, the way a forged pair's block commits to
    /// whatever state comes with it.
    fn commit_block_to(block: &mut SignedBeaconBlock, state_root: Root) {
        let SignedBeaconBlock::Phase0(inner) = block else {
            unreachable!("`anchor_pair` builds a phase0 signed block");
        };
        inner.message.state_root = state_root;
    }

    /// The assertion [`get_forkchoice_store`] refuses this pair on. The store
    /// is not `Debug`, so `expect_err` cannot be called on the result itself.
    fn anchor_refusal(state: BeaconState, block: SignedBeaconBlock) -> &'static str {
        let backend = Arc::new(InMemoryBackend::new());
        match get_forkchoice_store(backend, state, block, &Config::active()).err() {
            Some(Error::SpecAssert(assertion)) => assertion,
            other => panic!("expected a refused assertion, got {other:?}"),
        }
    }

    /// A header can never lead its state. The block commits to the very header
    /// the state carries, so the slots alone are what refuses the pair.
    #[test]
    fn get_forkchoice_store_rejects_a_header_ahead_of_its_state() {
        let (mut state, block) = anchor_pair();
        state.latest_block_header_mut().state_root = block.state_root();
        *state.slot_mut() -= 1;
        assert_eq!(
            state.latest_block_header().hash_tree_root(),
            block.message_hash_tree_root()
        );

        assert_eq!(
            anchor_refusal(state, block),
            "anchor_state.slot >= anchor_state.latest_block_header.slot"
        );
    }

    /// `process_slot` fills the header's `state_root` in as the slot moves on,
    /// so a state past its block whose header still holds zero is refused, even
    /// when the block commits to a zero root and so matches that header.
    #[test]
    fn get_forkchoice_store_rejects_an_advanced_state_with_an_unfilled_header_root() {
        let (mut state, mut block) = anchor_pair();
        *state.slot_mut() += 1;
        commit_block_to(&mut block, Root::ZERO);
        assert_eq!(
            state.latest_block_header().hash_tree_root(),
            block.message_hash_tree_root()
        );

        assert_eq!(
            anchor_refusal(state, block),
            "anchor_state.latest_block_header.state_root != Root::ZERO when state advanced past its block"
        );
    }

    /// Inside the block's slot the header's `state_root` is recomputed, never
    /// read: the block's authentic root cached there cannot vouch for a state
    /// whose other fields were changed.
    #[test]
    fn get_forkchoice_store_rejects_an_altered_same_slot_state_caching_the_authentic_root() {
        let (mut state, block) = anchor_pair();
        state.finalized_checkpoint_mut().root = Root::repeat_byte(0xBB);
        state.latest_block_header_mut().state_root = block.state_root();
        assert_eq!(
            state.latest_block_header().hash_tree_root(),
            block.message_hash_tree_root()
        );

        assert_eq!(
            anchor_refusal(state, block),
            "hash_tree_root(anchor_state.latest_block_header) == hash_tree_root(anchor_block.message)"
        );
    }

    /// A same-slot state whose header already caches its genuine root gives the
    /// same root once that field is cleared, so the pair anchors a store, and
    /// the stored state caches the recomputed root.
    #[test]
    fn get_forkchoice_store_accepts_a_same_slot_state_caching_its_real_root() {
        let (mut state, block) = anchor_pair();
        let state_root = state.hash_tree_root();
        let anchor_root = block.message_hash_tree_root();
        state.latest_block_header_mut().state_root = state_root;

        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state,
            block,
            &Config::active(),
        )
        .expect("the pair matches");

        let stored = store
            .get_state(&anchor_root)
            .expect("the state reads")
            .expect("the anchor state is stored");
        assert_eq!(stored.latest_block_header().state_root, state_root);
    }

    /// Relaxing the state-root check must not accept any block at all: the
    /// header still names exactly one.
    #[test]
    fn get_forkchoice_store_rejects_a_block_the_state_does_not_name() {
        let (state, _) = anchor_pair();
        let unrelated = block(state.slot(), Root::repeat_byte(9));

        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state,
            unrelated,
            &Config::active(),
        );

        assert!(store.is_err());
    }

    /// A lean state or block is refused by name, before anything dispatches on
    /// its fork: the rules this module picks by fork have none for lean, and
    /// panic on it.
    #[test]
    fn get_forkchoice_store_refuses_a_lean_anchor() {
        use ethlambda_types::block::{Block, BlockBody, MultiMessageAggregate, SignedBlock};
        use ethlambda_types::state::State;

        let lean_state = || BeaconState::Lean(State::from_genesis(0, Vec::new()));
        let lean_block = || {
            SignedBeaconBlock::Lean(SignedBlock {
                message: Block {
                    slot: 0,
                    proposer_index: 0,
                    parent_root: Root::ZERO,
                    state_root: Root::ZERO,
                    body: BlockBody::default(),
                },
                proof: MultiMessageAggregate::default(),
            })
        };
        let (state, block) = anchor_pair();

        for (state, block) in [
            (lean_state(), lean_block()),
            (lean_state(), block),
            (state, lean_block()),
        ] {
            assert_eq!(anchor_refusal(state, block), "anchor is a beacon fork");
        }
    }

    /// A phase0 block at the last slot of epoch 0 and the state it leaves,
    /// moved on by the state transition into epoch 1's empty first slot, where
    /// `config` activates altair.
    fn cross_fork_anchor_pair(config: &Config) -> (BeaconState, SignedBeaconBlock) {
        let mut state = test_state::with_validators(4);
        *state.slot_mut() = preset::slots_per_epoch() - 1;
        let (mut state, block) = anchor_pair_from(state);
        stf::process_slots(&mut state, preset::slots_per_epoch(), config)
            .expect("the state advances into the next epoch");
        (state, block)
    }

    /// A fork's first slot can be empty, and the finalized state at that slot
    /// is then on the new fork while its latest block is on the old one. The
    /// block is what the store records rules for, so an anchor block from
    /// before gloas gets none of gloas's vectors, whatever its state's fork.
    #[test]
    fn get_forkchoice_store_accepts_a_state_upgraded_past_its_anchor_block() {
        let config = Config::active().with_fork_epoch(ForkName::Altair, 1);
        let (state, block) = cross_fork_anchor_pair(&config);
        assert_eq!(block.fork_name(), ForkName::Phase0);
        assert_eq!(state.fork_name(), ForkName::Altair);
        let anchor_root = block.message_hash_tree_root();

        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state.clone(),
            block,
            &config,
        )
        .expect("the upgrade explains the two forks");
        let stored = store.get_state(&anchor_root).expect("the state reads");
        assert_eq!(stored.as_deref(), Some(&state));

        // The same boundary at gloas, whose rules do record something.
        let config = Config::active()
            .with_fork_epoch(ForkName::Fulu, 0)
            .with_fork_epoch(ForkName::Gloas, 1);
        // The upgrade picks a payload committee for each slot out of that
        // slot's committees, so no slot of an epoch may be without a member.
        let validators = 2 * preset::slots_per_epoch() as usize;
        let mut state = test_state::with_validators_at(ForkName::Fulu, validators);
        *state.slot_mut() = preset::slots_per_epoch() - 1;
        let el_hash = ExecutionBlockHash::repeat_byte(0xaa);
        let (mut state, block) = fulu_anchor_pair_from(state, el_hash);
        let anchor_root = block.message_hash_tree_root();
        stf::process_slots(&mut state, preset::slots_per_epoch(), &config)
            .expect("the state advances into the next epoch");
        assert_eq!(state.fork_name(), ForkName::Gloas);

        let store = get_forkchoice_store(Arc::new(InMemoryBackend::new()), state, block, &config)
            .expect("the upgrade explains the two forks");
        assert_eq!(store.block_timeliness(&anchor_root), None);
        assert_eq!(store.payload_timeliness_vote(&anchor_root), None);
        assert_eq!(store.payload_data_availability_vote(&anchor_root), None);
        assert_eq!(
            store.payload_link(&anchor_root),
            Some(BlockPayloadLink::PreGloas)
        );
    }

    /// Two forks no upgrade explains are refused, though the header names the
    /// block either way: a pair at one slot, and one whose slots `config` puts
    /// on other forks than the pair's own.
    #[test]
    fn get_forkchoice_store_refuses_forks_the_schedule_does_not_explain() {
        const MISMATCH: &str =
            "anchor_block's fork matches anchor_state's, or anchor_state was upgraded past it";
        let config = Config::active().with_fork_epoch(ForkName::Altair, 1);
        let refusal = |state, block, config: &Config| {
            let backend = Arc::new(InMemoryBackend::new());
            match get_forkchoice_store(backend, state, block, config).err() {
                Some(Error::SpecAssert(assertion)) => assertion,
                other => panic!("expected a refused assertion, got {other:?}"),
            }
        };

        let (state, mut block) = anchor_pair();
        let state = crate::beacon::upgrade::upgrade_state(&state, ForkName::Altair, &config)
            .expect("a phase0 state upgrades");
        commit_block_to(&mut block, state.hash_tree_root());
        assert_eq!(state.slot(), block.slot());
        assert_eq!(refusal(state, block, &config), MISMATCH);

        // Altair already active at the block, not yet active at the state, and
        // superseded by a later fork at the state.
        for other in [
            config.clone().with_fork_epoch(ForkName::Altair, 0),
            config.clone().with_fork_epoch(ForkName::Altair, 2),
            config.clone().with_fork_epoch(ForkName::Bellatrix, 1),
        ] {
            let (state, block) = cross_fork_anchor_pair(&config);
            assert_eq!(refusal(state, block, &other), MISMATCH);
        }
    }

    /// Every row of `backend`, table by table.
    fn all_rows(
        backend: &dyn StorageBackend,
    ) -> Vec<(ethlambda_storage::Table, ethlambda_storage::StorageEntry)> {
        let view = backend.begin_read().expect("read view");
        ethlambda_storage::ALL_TABLES
            .into_iter()
            .flat_map(|table| {
                let rows = view.prefix_iterator(table, &[]).expect("iterator");
                rows.map(move |row| (table, row.expect("row")))
            })
            .collect()
    }

    /// Genesis and the clock are kept in milliseconds, and an anchor whose
    /// seconds do not fit is refused before anything is written, rather than
    /// saturated or wrapped into a clock no slot matches.
    #[test]
    fn get_forkchoice_store_refuses_a_time_past_the_millisecond_range() {
        let largest = u64::MAX / 1_000;
        let config = Config::active();
        let anchored_at = |genesis_time| {
            let mut state = test_state::with_validators(4);
            *state.genesis_time_mut() = genesis_time;
            let (state, block) = anchor_pair_from(state);
            let slot_seconds = config.seconds_per_slot * state.slot();
            let backend = Arc::new(InMemoryBackend::new());
            let store = get_forkchoice_store(backend.clone(), state, block, &config);
            (store, backend, slot_seconds)
        };

        let (_, _, slot_seconds) = anchored_at(0);
        assert_ne!(slot_seconds, 0, "the anchor's clock is past its genesis");

        // The last genesis whose clock still fits.
        let (store, _, _) = anchored_at(largest - slot_seconds);
        let store = store.expect("the clock fits");
        assert_eq!(store.time_ms().expect("time"), largest * 1_000);

        for (genesis_time, overflowing) in [
            (largest - slot_seconds + 1, "store.time in milliseconds"),
            (largest, "store.time in milliseconds"),
            (largest + 1, "anchor_state.genesis_time in milliseconds"),
            (u64::MAX, "anchor_state.genesis_time in milliseconds"),
        ] {
            let (store, backend, _) = anchored_at(genesis_time);
            match store.err() {
                Some(Error::ArithmeticOverflow(what)) => assert_eq!(what, overflowing),
                other => panic!("genesis_time {genesis_time}: {other:?}"),
            }
            assert_eq!(all_rows(backend.as_ref()), [], "{genesis_time}");
        }
    }

    /// Where a [`FailingWrites`] backend refuses a write.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum FailedWrite {
        Begin,
        Put(ethlambda_storage::Table),
        Delete(ethlambda_storage::Table),
        Commit,
    }

    /// A backend that refuses one step of every write, as a full disk would,
    /// and counts the batches it commits.
    struct FailingWrites {
        inner: InMemoryBackend,
        refused: Option<FailedWrite>,
        commits: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl FailingWrites {
        fn new(refused: Option<FailedWrite>) -> Arc<Self> {
            Arc::new(Self {
                inner: InMemoryBackend::new(),
                refused,
                commits: Default::default(),
            })
        }
    }

    struct FailingBatch {
        inner: Box<dyn ethlambda_storage::StorageWriteBatch>,
        refused: Option<FailedWrite>,
        commits: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl StorageBackend for FailingWrites {
        fn begin_read(
            &self,
        ) -> std::result::Result<Box<dyn ethlambda_storage::StorageReadView + '_>, StorageError>
        {
            self.inner.begin_read()
        }

        fn begin_write(
            &self,
        ) -> std::result::Result<
            Box<dyn ethlambda_storage::StorageWriteBatch + 'static>,
            StorageError,
        > {
            if self.refused == Some(FailedWrite::Begin) {
                return Err("the disk is full".into());
            }
            Ok(Box::new(FailingBatch {
                inner: self.inner.begin_write()?,
                refused: self.refused,
                commits: self.commits.clone(),
            }))
        }
    }

    impl ethlambda_storage::StorageWriteBatch for FailingBatch {
        fn put_batch(
            &mut self,
            table: ethlambda_storage::Table,
            batch: Vec<(Vec<u8>, Vec<u8>)>,
        ) -> std::result::Result<(), StorageError> {
            if self.refused == Some(FailedWrite::Put(table)) {
                return Err("the disk is full".into());
            }
            self.inner.put_batch(table, batch)
        }

        fn delete_batch(
            &mut self,
            table: ethlambda_storage::Table,
            keys: Vec<Vec<u8>>,
        ) -> std::result::Result<(), StorageError> {
            if self.refused == Some(FailedWrite::Delete(table)) {
                return Err("the disk is full".into());
            }
            self.inner.delete_batch(table, keys)
        }

        fn delete_range(
            &mut self,
            table: ethlambda_storage::Table,
            from: &[u8],
            to: &[u8],
        ) -> std::result::Result<(), StorageError> {
            self.inner.delete_range(table, from, to)
        }

        fn commit(self: Box<Self>) -> std::result::Result<(), StorageError> {
            if self.refused == Some(FailedWrite::Commit) {
                return Err("the disk is full".into());
            }
            self.commits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.commit()
        }
    }

    /// Whichever write of the anchor the backend refuses, its delete included,
    /// the caller gets the error and the backend keeps exactly the rows it had:
    /// metadata without the block and state it names would be resumed as a
    /// chain. When nothing is refused the anchor goes in whole, in one commit,
    /// the diff an earlier chain left under its state's key goes out with it,
    /// and the directory then resumes.
    #[test]
    fn get_forkchoice_store_writes_the_whole_anchor_or_nothing() {
        use ethlambda_storage::Table;
        let config = Config::active().with_fork_epoch(ForkName::Gloas, 0);
        let (state, block) = gloas_anchor_pair();
        let root = block.message_hash_tree_root();

        // A directory being re-anchored: it holds the anchor's state as a diff,
        // and another block's diff beside it.
        let diff_row = |root: Root, value: Vec<u8>| {
            let key = [&block.slot().to_be_bytes()[..], &root.0].concat();
            let row = (key.into_boxed_slice(), value.into_boxed_slice());
            (Table::StateDiffs, row)
        };
        let stale = diff_row(root, vec![0xff; 3]);
        let unrelated = diff_row(Root::repeat_byte(0xcc), vec![0xee; 5]);
        let re_anchored = |refused| {
            let backend = FailingWrites::new(refused);
            let mut batch = backend.inner.begin_write().expect("write batch");
            for (table, (key, value)) in [&stale, &unrelated] {
                let row = (key.to_vec(), value.to_vec());
                batch.put_batch(*table, vec![row]).expect("put row");
            }
            batch.commit().expect("commit");
            backend
        };

        let refusals = [
            FailedWrite::Begin,
            FailedWrite::Put(Table::Metadata),
            FailedWrite::Put(Table::BlockHeaders),
            FailedWrite::Put(Table::LiveChain),
            FailedWrite::Put(Table::BlockRoots),
            FailedWrite::Put(Table::BeaconBlockHeaders),
            FailedWrite::Delete(Table::StateDiffs),
            FailedWrite::Put(Table::States),
            FailedWrite::Put(Table::BeaconUnrealizedJustifications),
            FailedWrite::Put(Table::BlockTimeliness),
            FailedWrite::Commit,
        ];
        for refused in refusals {
            let backend = re_anchored(Some(refused));
            let before = all_rows(backend.as_ref());
            assert_eq!(before.len(), 2);
            assert!(before.contains(&stale) && before.contains(&unrelated));

            let store =
                get_forkchoice_store(backend.clone(), state.clone(), block.clone(), &config);
            match store.err() {
                Some(Error::Storage(source)) => assert!(
                    source.to_string().contains("the disk is full"),
                    "{refused:?}: {source}"
                ),
                other => panic!("{refused:?}: {other:?}"),
            }
            assert_eq!(all_rows(backend.as_ref()), before, "{refused:?}");
        }

        let backend = re_anchored(None);
        let store = get_forkchoice_store(backend.clone(), state, block, &config)
            .expect("nothing is refused");
        let time_ms = store.time_ms().expect("time");
        // Joins the state writer: whatever it was handed is down too.
        drop(store);
        let commits = backend.commits.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(commits, 1);
        let rows = all_rows(backend.as_ref());
        assert!(!rows.contains(&stale) && rows.contains(&unrelated));

        let resumed = Store::from_db_state(backend)
            .expect("reopen")
            .expect("populated directory");
        assert_eq!(resumed.time_ms().expect("time"), time_ms);
        assert_eq!(resumed.beacon_head().map(|(_, root)| root), Some(root));
        resumed.verify_anchor_states().expect("the state is there");
    }

    /// A store anchored one slot before a genuinely valid child block, with the
    /// clock at that block's slot, and the block itself.
    ///
    /// Valid means correct proposer, RANDAO reveal and state root, all real BLS
    /// signatures over [`test_state::secret_key_for`]'s key, so the real,
    /// signature-checking [`on_block`] accepts it.
    fn store_with_valid_child() -> (Config, Store, SignedBeaconBlock) {
        store_with_valid_child_after(1)
    }

    /// [`store_with_valid_child`] with the child `slots` after the anchor,
    /// so a test can put it at an epoch's first slot.
    fn store_with_valid_child_after(slots: Slot) -> (Config, Store, SignedBeaconBlock) {
        let config = Config::active();
        let (anchor_state, anchor_block) = anchor_pair_with(1);
        let anchor_root = anchor_block.message_hash_tree_root();
        let target_slot = anchor_state.slot() + slots;

        // The proposer and signing domain for `target_slot` only depend on
        // advancing the slot clock, not on the block itself, so these are
        // derived from their own clone ahead of building the block.
        let mut probe_state = anchor_state.clone();
        stf::process_slots(&mut probe_state, target_slot, &config).expect("process_slots");
        let proposer_index =
            accessors::get_beacon_proposer_index(&probe_state).expect("get_beacon_proposer_index");
        let proposer_key = test_state::secret_key_for(proposer_index as usize);
        let proposer_domain =
            accessors::get_domain(&probe_state, constants::DOMAIN_BEACON_PROPOSER, None);
        let randao_domain = accessors::get_domain(&probe_state, constants::DOMAIN_RANDAO, None);
        let randao_epoch = get_current_epoch(&probe_state);
        let randao_reveal = BlsSignature(
            proposer_key
                .sign(
                    compute_signing_root(randao_epoch.hash_tree_root(), randao_domain).as_slice(),
                    bls::DST,
                    &[],
                )
                .to_bytes(),
        );

        let mut draft = block(target_slot, anchor_root);
        let SignedBeaconBlock::Phase0(inner) = &mut draft else {
            unreachable!("`block` builds a phase0 signed block");
        };
        inner.message.proposer_index = proposer_index;
        inner.message.body.randao_reveal = randao_reveal;

        // Learn the real post-state (and so the real state root) by running
        // the transition once, unvalidated, the way a proposer decides
        // everything but the signature and the state root before signing.
        let mut trial_state = anchor_state.clone();
        stf::state_transition(
            &mut trial_state,
            &draft,
            false,
            &config,
            &stf::ExecutionEngine::valid(),
            stf::OwnedBlockCaches::default().caches(),
        )
        .expect("the drafted block must transition cleanly");
        let state_root = trial_state.hash_tree_root();

        let SignedBeaconBlock::Phase0(inner) = &mut draft else {
            unreachable!("still phase0");
        };
        inner.message.state_root = state_root;
        let signing_root = compute_signing_root(draft.message_hash_tree_root(), proposer_domain);
        let SignedBeaconBlock::Phase0(inner) = &mut draft else {
            unreachable!("still phase0");
        };
        inner.signature = BlsSignature(
            proposer_key
                .sign(signing_root.as_slice(), bls::DST, &[])
                .to_bytes(),
        );
        let signed_block = draft;

        // The store holds the child block already, exactly the shape
        // `hold_block_for_columns` leaves it in: one `BlockHeaders` row (so
        // `has_block` is true and the block is readable back by root) but no
        // `LiveChain` entry (so `block_index` does not name it) and no
        // post-state (nothing has imported it yet).
        let mut store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            anchor_state,
            anchor_block,
            &config,
        )
        .expect("the anchor pair matches");
        // `on_block` refuses a block from the future (`get_current_slot(store)
        // >= block.slot`), so the store's clock has to have reached the
        // child's own slot before this test's `on_block` call below. Set to
        // the slot's own start, its first block, so `block_timeliness` is
        // true and `on_block` runs its pre-import `compute_head` call too
        // (see this test's own doc for why that matters).
        store
            .set_time_ms(seconds_to_milliseconds(
                config.seconds_per_slot * target_slot,
            ))
            .expect("set time");
        (config, store, signed_block)
    }

    /// [`on_block`]'s early-return guard must read `Store::has_state`, not
    /// `Store::has_block`: a block the actor is holding for missing data
    /// columns is written with
    /// [`Store::insert_pending_block`](ethlambda_storage::Store::insert_pending_block)
    /// before it ever imports, which stores the whole signed block in one
    /// `BlockHeaders` row (so `has_block` answers true) but writes no
    /// `LiveChain` entry (so [`Store::block_index`](ethlambda_storage::Store::block_index),
    /// a `LiveChain` scan, does not name it). Guarding on `has_block` instead
    /// of `has_state` made `on_block` answer `Ok(())` for a held block
    /// without importing it, so every later delivery naming it as an
    /// ancestor found it "already known" and gave up without importing
    /// anything either -- forever, since nothing ever gave the root a
    /// post-state.
    ///
    /// Delivered timely (the first block for its slot, before the
    /// attestation deadline), so this also proves `on_block`'s pre-import
    /// `compute_head` call (walking `Store::block_index`, for the new
    /// proposer-boost dependent-root gate) tolerates a held block sitting
    /// unindexed in the store: that walk never sees it, being a `LiveChain`
    /// scan, so it is untouched by the held block's absent post-state.
    ///
    /// Builds a genuinely valid child block (correct proposer, RANDAO reveal,
    /// and state root, all real BLS signatures over
    /// [`test_state::secret_key_for`]'s key) rather than the zero-signature
    /// [`block`] helper, since this exercises the real, signature-checking
    /// [`on_block`], not a fixture harness that can skip verification.
    #[test]
    fn on_block_imports_a_block_already_persisted_with_no_post_state() {
        let (config, mut store, signed_block) = store_with_valid_child();
        let block_root = signed_block.message_hash_tree_root();
        store
            .insert_pending_block(block_root, signed_block.clone())
            .expect("insert");
        assert!(store.has_block(&block_root), "persisted above");
        assert!(
            !store.has_state(&block_root).expect("get"),
            "no import has run yet"
        );
        assert!(
            !store.block_index().contains_key(&block_root),
            "a held block carries no LiveChain entry"
        );

        let committees = CommitteeCache::default();
        on_block(
            &mut store,
            signed_block,
            &config,
            &DataAvailability::NotRequired,
            &PayloadValidity::NotRequired,
            &committees,
        )
        .expect("a validly signed, correctly rooted block must still import");

        assert!(
            store.has_state(&block_root).expect("get"),
            "on_block must not mistake a persisted-but-unimported (held) \
             block for an already-imported one"
        );
    }

    /// Imports the valid child with `validity` and `speculation` and reports
    /// everything an import writes that a later reader could tell apart.
    fn import_valid_child(
        validity: &PayloadValidity,
        speculate: impl FnOnce(&Store, &SignedBeaconBlock, &Config) -> Option<SpeculativeTransition>,
    ) -> (Result<()>, Store, Root) {
        let (config, mut store, signed_block) = store_with_valid_child();
        let block_root = signed_block.message_hash_tree_root();
        let committees = CommitteeCache::default();
        let speculation = speculate(&store, &signed_block, &config);
        let result = on_block_speculative(
            &mut store,
            signed_block,
            &config,
            &DataAvailability::NotRequired,
            validity,
            &committees,
            speculation,
        );
        (result, store, block_root)
    }

    fn honest_speculation(
        store: &Store,
        block: &SignedBeaconBlock,
        config: &Config,
    ) -> Option<SpeculativeTransition> {
        speculate_transition(store, block, config, &CommitteeCache::default())
    }

    /// What the store holds after an import, as comparable values.
    fn observed(
        store: &mut Store,
        block_root: Root,
        config: &Config,
    ) -> (
        Option<Root>,
        Option<[bool; constants::NUM_BLOCK_TIMELINESS_DEADLINES]>,
        Root,
        Root,
        Vec<Root>,
    ) {
        let post_state_root = store
            .get_state(&block_root)
            .expect("get")
            .map(|state| state.hash_tree_root());
        let mut roots: Vec<Root> = store.block_index().keys().copied().collect();
        roots.sort();
        (
            post_state_root,
            store.block_timeliness(&block_root),
            store.proposer_boost_root(),
            get_head(store, config).expect("head"),
            roots,
        )
    }

    #[test]
    fn a_matching_speculation_leaves_the_store_as_importing_without_one() {
        let config = Config::active();
        let (plain_result, mut plain, root) =
            import_valid_child(&PayloadValidity::NotRequired, |_, _, _| None);
        plain_result.expect("the plain import succeeds");
        for validity in [
            PayloadValidity::NotRequired,
            PayloadValidity::Validated,
            PayloadValidity::Optimistic,
        ] {
            let (result, mut speculated, speculated_root) =
                import_valid_child(&validity, honest_speculation);
            result.expect("the speculated import succeeds");
            assert_eq!(speculated_root, root);
            assert_eq!(
                observed(&mut speculated, root, &config),
                observed(&mut plain, root, &config),
                "{validity:?}: head, post-state root, timeliness, proposer boost and the \
                 block index must be identical"
            );
        }
    }

    /// An epoch's first block is its own checkpoint, whose balances its import
    /// builds. The speculation builds them, while the execution client is
    /// asked, and the import that uses it finds them cached rather than
    /// building them again, leaving the store as an import without one does.
    #[test]
    fn a_speculation_builds_an_epoch_first_blocks_checkpoint_balances() {
        let config = Config::active();
        let first_slot_child = || store_with_valid_child_after(preset::slots_per_epoch());
        let (_, mut store, block) = first_slot_child();
        let root = block.message_hash_tree_root();
        let epoch = compute_epoch_at_slot(block.slot());
        assert_eq!(
            block.slot(),
            compute_start_slot_at_epoch(epoch),
            "the premise: the block is its epoch's first"
        );
        let checkpoint = Checkpoint { epoch, root };
        assert!(store.justified_balances(&checkpoint).is_none());

        let speculation = honest_speculation(&store, &block, &config).expect("speculated");
        let built = store
            .justified_balances(&checkpoint)
            .expect("the speculation built the checkpoint's balances");
        on_block_speculative(
            &mut store,
            block,
            &config,
            &DataAvailability::NotRequired,
            &PayloadValidity::Validated,
            &CommitteeCache::default(),
            Some(speculation),
        )
        .expect("the speculated import succeeds");
        let cached = store
            .justified_balances(&checkpoint)
            .expect("still cached after the import");
        assert!(
            Arc::ptr_eq(&built, &cached),
            "the import reused the speculation's balances"
        );

        let (_, mut plain, block) = first_slot_child();
        on_block(
            &mut plain,
            block,
            &config,
            &DataAvailability::NotRequired,
            &PayloadValidity::Validated,
            &CommitteeCache::default(),
        )
        .expect("the plain import succeeds");
        assert!(plain.justified_balances(&checkpoint).is_some());
        assert_eq!(
            observed(&mut store, root, &config),
            observed(&mut plain, root, &config)
        );
        assert_eq!(
            store.unrealized_justification(&root),
            plain.unrealized_justification(&root)
        );
    }

    /// The totals a speculation carries are the parent's extended when they
    /// can be, a scan when they cannot, and none where the import reads none.
    #[test]
    fn speculated_target_totals_extend_the_parent_or_scan() {
        let (_, store, _) = store_with_valid_child();
        let tracked_slot = compute_start_slot_at_epoch(2);
        let mut state = test_state::with_validators_at(ForkName::Altair, 4);
        *state.slot_mut() = tracked_slot;
        let delta = TargetBalanceDelta::default();
        delta.record_new_target(true, 5, false);

        // No entry for the parent, as at an epoch's first block: the scan.
        let parent = Root::repeat_byte(0x11);
        let child = block(tracked_slot, parent);
        let scanned = compute_target_balances(&state).expect("the scan succeeds");
        assert_eq!(
            speculated_target_totals(&store, &child, &delta, &state),
            Some(scanned)
        );

        // The parent's totals for the block's own epoch: extended by the delta.
        let parent_totals = TargetBalances {
            epoch: 2,
            previous: 7,
            current: 11,
        };
        store.target_balance_cache().insert(parent, parent_totals);
        assert_eq!(
            speculated_target_totals(&store, &child, &delta, &state),
            Some(TargetBalances {
                current: 16,
                ..parent_totals
            })
        );

        // Where justification weighs no totals: the first two epochs, and
        // phase0, which replays attestations instead.
        let orphan = block(tracked_slot, Root::repeat_byte(0x22));
        let early = test_state::with_validators_at(ForkName::Altair, 4);
        assert!(!tracks_epoch(get_current_epoch(&early)), "the premise");
        assert_eq!(
            speculated_target_totals(&store, &orphan, &delta, &early),
            None
        );
        let mut phase0 = test_state::with_validators(4);
        *phase0.slot_mut() = tracked_slot;
        assert_eq!(
            speculated_target_totals(&store, &orphan, &delta, &phase0),
            None
        );
    }

    /// A speculation whose outcome is a marker nothing else produces, so the
    /// result of the import says whether the speculation or a fresh transition
    /// supplied it.
    const POISON: &str = "poisoned speculation";

    fn poisoned(
        store: &Store,
        block: &SignedBeaconBlock,
        config: &Config,
    ) -> Option<SpeculativeTransition> {
        let mut speculation = honest_speculation(store, block, config)?;
        speculation.transition = Err(Error::SpecAssert(POISON));
        Some(speculation)
    }

    /// Without debug assertions the poisoned outcome is the import's result,
    /// which proves the speculation stood in for the transition. With them
    /// (every test build, `release-fast` included) `on_block_speculative` also
    /// runs the transition and refuses to use a speculation that disagrees, so
    /// the same import is the check that the invariant is enforced.
    #[test]
    #[cfg_attr(
        debug_assertions,
        should_panic(
            expected = "the speculative transition disagrees with on_block's own on the outcome"
        )
    )]
    fn a_matching_speculation_is_the_transition_on_block_uses() {
        let (result, store, root) = import_valid_child(&PayloadValidity::Validated, poisoned);
        assert_eq!(failed_assertion(result), Some(POISON));
        assert!(
            !store.has_state(&root).unwrap(),
            "a failed import writes nothing"
        );
    }

    /// The post-state half of the same check: a speculation that succeeded, as
    /// the real transition does, but holds a different state. Without debug
    /// assertions that state is what the import stores.
    #[test]
    #[cfg_attr(
        debug_assertions,
        should_panic(
            expected = "the speculative transition disagrees with on_block's own on the post-state root"
        )
    )]
    fn a_speculation_with_another_post_state_is_caught_in_debug_builds() {
        let (_, honest_store, root) =
            import_valid_child(&PayloadValidity::Validated, honest_speculation);
        let honest_root = honest_store
            .get_state(&root)
            .expect("get")
            .expect("the honest import succeeds")
            .hash_tree_root();
        let (result, store, _) =
            import_valid_child(&PayloadValidity::Validated, |store, block, config| {
                let mut speculation = honest_speculation(store, block, config)?;
                speculation
                    .transition
                    .as_mut()
                    .expect("the transition succeeds")
                    .latest_block_header_mut()
                    .body_root = Root::repeat_byte(0xab);
                Some(speculation)
            });
        result.expect("the import takes the speculation's outcome");
        let stored = store
            .get_state(&root)
            .expect("get")
            .expect("imported")
            .hash_tree_root();
        assert_ne!(stored, honest_root, "the speculation's state was stored");
    }

    #[test]
    fn a_speculation_for_another_root_or_parent_is_ignored() {
        for tamper in [0u8, 1] {
            let (result, store, root) =
                import_valid_child(&PayloadValidity::NotRequired, |store, block, config| {
                    let mut speculation = poisoned(store, block, config)?;
                    match tamper {
                        0 => speculation.block_root = Root::repeat_byte(0xee),
                        _ => speculation.parent_root = Root::repeat_byte(0xee),
                    }
                    Some(speculation)
                });
            result.expect("the stale speculation is dropped and the real transition runs");
            assert!(store.has_state(&root).unwrap());
        }
    }

    #[test]
    fn an_invalidated_verdict_ignores_the_speculation_and_matches_today() {
        let invalidated = PayloadValidity::Invalidated {
            latest_valid_hash: None,
        };
        let (without, plain_store, root) = import_valid_child(&invalidated, |_, _, _| None);
        let (with_honest, honest_store, _) = import_valid_child(&invalidated, honest_speculation);
        let (with_poison, poison_store, _) = import_valid_child(&invalidated, poisoned);
        let without = format!("{:?}", without.expect_err("an invalidated block fails"));
        assert_eq!(format!("{:?}", with_honest.expect_err("fails")), without);
        assert_eq!(
            format!("{:?}", with_poison.expect_err("fails")),
            without,
            "the speculation must not supply the transition under Invalidated"
        );
        for store in [&plain_store, &honest_store, &poison_store] {
            assert!(!store.has_state(&root).unwrap());
        }
    }

    #[test]
    fn no_speculation_without_a_parent_state() {
        let (config, store, mut block) = store_with_valid_child();
        let SignedBeaconBlock::Phase0(inner) = &mut block else {
            unreachable!("phase0");
        };
        inner.message.parent_root = Root::repeat_byte(0xcd);
        assert!(
            speculate_transition(&store, &block, &config, &CommitteeCache::default()).is_none()
        );
    }

    /// A block `on_block` refuses before its own transition never gets one
    /// computed ahead of it either. Each case would otherwise transition: the
    /// valid child's parent state is there, and the transition itself reads no
    /// clock and no finalized checkpoint.
    #[test]
    fn no_speculation_for_a_block_on_block_refuses_before_its_transition() {
        let speculate = |store: &Store, block: &SignedBeaconBlock, config: &Config| {
            speculate_transition(store, block, config, &CommitteeCache::default())
        };

        // The premise: the same block with nothing in the way is speculated.
        let (config, store, block) = store_with_valid_child();
        assert!(speculate(&store, &block, &config).is_some());

        // From the future: the store's clock one slot short of the block's.
        let (config, mut store, block) = store_with_valid_child();
        store
            .set_time_ms(seconds_to_milliseconds(
                config.seconds_per_slot * (block.slot() - 1),
            ))
            .expect("set time");
        assert!(
            speculate(&store, &block, &config).is_none(),
            "a block from the future"
        );

        // Off the finalized chain: its parent has a post-state, but is not a
        // block the store's `LiveChain` index knows, the shape a retained state
        // of a branch finality abandoned leaves.
        let (config, mut store, mut block) = store_with_valid_child();
        let stray_parent = Root::repeat_byte(0xab);
        let parent_state = store
            .get_state(&block.parent_root())
            .expect("get")
            .expect("the anchor's post-state");
        store
            .insert_state(stray_parent, (*parent_state).clone())
            .expect("insert");
        assert!(
            store.get_state(&stray_parent).expect("get").is_some(),
            "the premise: the stray parent's post-state is readable, so only the \
             finalized-chain check can refuse the block"
        );
        let SignedBeaconBlock::Phase0(inner) = &mut block else {
            unreachable!("phase0");
        };
        inner.message.parent_root = stray_parent;
        assert!(
            speculate(&store, &block, &config).is_none(),
            "a block whose parent is not on the finalized chain"
        );

        // Already imported.
        let (config, mut store, block) = store_with_valid_child();
        on_block(
            &mut store,
            block.clone(),
            &config,
            &DataAvailability::NotRequired,
            &PayloadValidity::NotRequired,
            &CommitteeCache::default(),
        )
        .expect("the valid child imports");
        assert!(
            speculate(&store, &block, &config).is_none(),
            "a block that already has a post-state"
        );
    }

    #[test]
    fn the_commitments_subtree_index_is_the_bodys_own_position() {
        // The generalized index the fixture states, minus the offset of a tree
        // with KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH levels. This only keeps
        // the constant and the fixture's generalized index from drifting
        // apart; it never touches BeaconBlockBody, so a field added there
        // that silently shifts the real position would pass this unchanged.
        // The merkle_proof fixtures' end-to-end check, which decodes a real
        // body, recomputes its hash_tree_root(), and drives it through
        // verify_data_column_sidecar_inclusion_proof, is what catches that.
        let depth = preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH as u32;
        assert_eq!(
            BLOB_KZG_COMMITMENTS_SUBTREE_INDEX + 2u64.pow(depth),
            27,
            "the fixture's generalized index for blob_kzg_commitments"
        );
    }

    #[test]
    fn a_valid_status_becomes_a_validated_verdict() {
        let status = PayloadStatusV1 {
            status: PayloadStatusEnum::Valid,
            latest_valid_hash: Some(ExecutionBlockHash::repeat_byte(1)),
            validation_error: None,
        };
        assert_eq!(payload_validity(&status), PayloadValidity::Validated);
    }

    #[test]
    fn the_not_validated_statuses_become_an_optimistic_verdict() {
        for status in [PayloadStatusEnum::Syncing, PayloadStatusEnum::Accepted] {
            let status = PayloadStatusV1 {
                status,
                latest_valid_hash: None,
                validation_error: None,
            };
            assert_eq!(payload_validity(&status), PayloadValidity::Optimistic);
        }
    }

    #[test]
    fn the_invalidated_statuses_carry_their_latest_valid_hash_through() {
        for status in [
            PayloadStatusEnum::Invalid,
            PayloadStatusEnum::InvalidBlockHash,
        ] {
            let status = PayloadStatusV1 {
                status,
                latest_valid_hash: Some(ExecutionBlockHash::repeat_byte(9)),
                validation_error: Some("invalid".to_string()),
            };
            assert_eq!(
                payload_validity(&status),
                PayloadValidity::Invalidated {
                    latest_valid_hash: Some(ExecutionBlockHash::repeat_byte(9)),
                }
            );
        }
    }

    const BLOCK_0: Root = Root::repeat_byte(10);
    const CHAIN_A0: Root = Root::repeat_byte(11);
    const CHAIN_B0: Root = Root::repeat_byte(20);
    const CHAIN_B1: Root = Root::repeat_byte(21);
    /// The rejected block: never indexed, parented on `CHAIN_B1`.
    const CHAIN_B2: Root = Root::repeat_byte(22);

    /// The fixture's own topology, minus the block that gets rejected:
    ///
    /// ```text
    /// block_0 (el 0xb0) -- a0 (el 0xa0)
    ///                   \- b0 (el 0xc0) -- b1 (el 0xc1)
    /// ```
    ///
    /// The rejected block, `b2`, is deliberately absent: an `INVALID` verdict
    /// arrives before its block is ever indexed.
    fn store_with_two_branches() -> Store {
        let mut store = empty_store();
        // (beacon root, slot, parent root, execution hash)
        let rows = [
            (
                BLOCK_0,
                1u64,
                Root::ZERO,
                ExecutionBlockHash::repeat_byte(0xb0),
            ),
            (CHAIN_A0, 2, BLOCK_0, ExecutionBlockHash::repeat_byte(0xa0)),
            (CHAIN_B0, 2, BLOCK_0, ExecutionBlockHash::repeat_byte(0xc0)),
            (CHAIN_B1, 3, CHAIN_B0, ExecutionBlockHash::repeat_byte(0xc1)),
        ];
        for (root, slot, parent, el_hash) in rows {
            store.insert_live_chain_entry(slot, root, parent);
            store.insert_beacon_el_block_hash(root, slot, el_hash);
        }
        store
    }

    #[test]
    fn a_named_latest_valid_hash_condemns_the_child_of_the_last_valid_block() {
        let store = store_with_two_branches();
        let index = store.block_index();

        // b2 is rejected and block_0's payload is the last valid one. Walking
        // up b2's own chain, the child of block_0 is b0, so b0 and everything
        // under it is condemned.
        let condemned = resolve_invalid_block(
            &store,
            &index,
            CHAIN_B2,
            CHAIN_B1,
            Some(ExecutionBlockHash::repeat_byte(0xb0)),
        );

        assert_eq!(condemned, CHAIN_B0);
    }

    #[test]
    fn the_walk_stays_on_the_rejected_blocks_own_branch() {
        let store = store_with_two_branches();
        let index = store.block_index();

        // a0 is also a child of block_0, and must never be the answer for a
        // block on chain b.
        let condemned = resolve_invalid_block(
            &store,
            &index,
            CHAIN_B2,
            CHAIN_B1,
            Some(ExecutionBlockHash::repeat_byte(0xb0)),
        );

        assert_ne!(condemned, CHAIN_A0);
    }

    #[test]
    fn a_null_latest_valid_hash_condemns_only_the_block_in_question() {
        let store = store_with_two_branches();
        let index = store.block_index();

        let condemned = resolve_invalid_block(&store, &index, CHAIN_B2, CHAIN_B1, None);

        assert_eq!(condemned, CHAIN_B2);
    }

    #[test]
    fn an_unfindable_latest_valid_hash_behaves_as_null() {
        let store = store_with_two_branches();
        let index = store.block_index();

        let condemned = resolve_invalid_block(
            &store,
            &index,
            CHAIN_B2,
            CHAIN_B1,
            Some(ExecutionBlockHash::repeat_byte(0xee)),
        );

        assert_eq!(condemned, CHAIN_B2);
    }

    #[test]
    fn a_zero_latest_valid_hash_condemns_the_whole_execution_branch() {
        let store = store_with_two_branches();
        let index = store.block_index();

        // Every block on this chain carries a payload, so the deepest indexed
        // ancestor is block_0 itself.
        let condemned = resolve_invalid_block(&store, &index, CHAIN_B2, CHAIN_B1, Some(Root::ZERO));

        assert_eq!(condemned, BLOCK_0);
    }

    #[test]
    fn invalidating_a_subtree_removes_it_and_leaves_its_sibling_branch() {
        let mut store = store_with_two_branches();
        store.insert_beacon_optimistic_root(CHAIN_B0, 2);
        store.insert_beacon_optimistic_root(CHAIN_B1, 3);

        let removed = invalidate_subtree(&mut store, CHAIN_B0);

        assert_eq!(removed, 2);

        let index = store.block_index();
        // Chain b is gone.
        assert!(!index.contains_key(&CHAIN_B0));
        assert!(!index.contains_key(&CHAIN_B1));
        // block_0 and chain a survive.
        assert!(index.contains_key(&BLOCK_0));
        assert!(index.contains_key(&CHAIN_A0));
        // And the invalidated roots are no longer merely optimistic.
        assert!(!store.is_beacon_optimistic(CHAIN_B0));
        assert!(!store.is_beacon_optimistic(CHAIN_B1));
    }

    #[test]
    fn invalidating_a_leaf_removes_only_that_leaf() {
        let mut store = store_with_two_branches();

        let removed = invalidate_subtree(&mut store, CHAIN_B1);

        assert_eq!(removed, 1);
        let index = store.block_index();
        assert!(!index.contains_key(&CHAIN_B1));
        assert!(index.contains_key(&CHAIN_B0));
    }

    #[test]
    fn invalidating_a_root_the_index_never_held_removes_nothing() {
        let mut store = store_with_two_branches();

        // The `None`/unfindable `latestValidHash` case condemns the rejected
        // block itself, which never imported and so has no row.
        let removed = invalidate_subtree(&mut store, CHAIN_B2);

        assert_eq!(removed, 0);
        assert_eq!(store.block_index().len(), 4);
    }

    /// The checkpoint root is the last block at *or before* its epoch
    /// boundary, so a skipped boundary slot leaves the finalized block above
    /// the slot its own checkpoint is stored as. The slot comparison alone
    /// would miss it, which is why the floor names the root too.
    #[test]
    fn invalidating_the_finalized_block_itself_is_refused() {
        // Anchored at b0: the finalized checkpoint's root, in the genesis
        // epoch, while its block sits at slot 2.
        let mut store = store_anchored_at(CHAIN_B0);
        store.insert_live_chain_entry(2, CHAIN_B0, BLOCK_0);
        store.insert_live_chain_entry(3, CHAIN_B1, CHAIN_B0);

        let removed = invalidate_subtree(&mut store, CHAIN_B0);

        assert_eq!(
            removed, 0,
            "obeying this would delete every row from finality upward and \
             leave `get_head` nothing to compute a head from"
        );
        let index = store.block_index();
        assert!(index.contains_key(&CHAIN_B0));
        assert!(index.contains_key(&CHAIN_B1));

        // Not a blanket refusal: an unfinalized descendant still goes.
        assert_eq!(invalidate_subtree(&mut store, CHAIN_B1), 1);
    }

    /// An all-zero `latestValidHash` condemns every payload on the chain, and
    /// [`resolve_invalid_block`]'s walk for it stops only where the execution
    /// hash cache does, which finality bounds. So the ancestor it answers can
    /// be finalized history even when no block was named directly.
    #[test]
    fn invalidating_a_block_below_the_finalized_slot_is_refused() {
        let mut store = store_with_two_branches();
        store
            .insert_signed_block(CHAIN_B1, block(3, CHAIN_B0))
            .unwrap();
        let finalized = Checkpoint {
            epoch: 1,
            root: CHAIN_B1,
        };
        update_checkpoints(&mut store, finalized, finalized).unwrap();
        // Finality pruned what is below its block; a row that outlived the
        // prune is below the epoch-1 start slot all the same.
        store.insert_live_chain_entry(2, CHAIN_B0, BLOCK_0);

        let removed = invalidate_subtree(&mut store, CHAIN_B0);

        assert_eq!(removed, 0);
        assert_eq!(store.block_index().len(), 2);
    }

    #[test]
    fn a_child_of_an_execution_block_is_always_an_optimistic_candidate() {
        let store = store_with_two_branches();

        // block_0 carries a payload, so its child may be imported
        // optimistically whatever the clock says.
        assert!(is_optimistic_candidate_block(
            &store,
            /* current_slot */ 2,
            /* block_slot */ 2,
            /* parent_root */ BLOCK_0,
            constants::SAFE_SLOTS_TO_IMPORT_OPTIMISTICALLY,
        ));
    }

    /// An exact fulu anchor pair whose payload carries `el_hash`, built as
    /// `get_forkchoice_store_seeds_a_gloas_anchor_and_leaves_an_earlier_one_alone`
    /// builds its gloas one.
    fn fulu_anchor_pair(el_hash: ExecutionBlockHash) -> (BeaconState, SignedBeaconBlock) {
        fulu_anchor_pair_from(test_state::with_validators_at(ForkName::Fulu, 1), el_hash)
    }

    /// [`fulu_anchor_pair`] over a caller-built fulu `state`.
    fn fulu_anchor_pair_from(
        mut state: BeaconState,
        el_hash: ExecutionBlockHash,
    ) -> (BeaconState, SignedBeaconBlock) {
        let mut signed = fulu_block(state.slot(), Root::ZERO);
        let SignedBeaconBlock::Fulu(inner) = &mut signed else {
            unreachable!("`fulu_block` builds a fulu signed block");
        };
        inner.message.body.execution_payload.block_hash = el_hash;
        *state.latest_block_header_mut() = BeaconBlockHeader {
            slot: inner.message.slot,
            proposer_index: 0,
            parent_root: Root::ZERO,
            state_root: Root::ZERO,
            body_root: inner.message.body.hash_tree_root(),
        };
        inner.message.state_root = state.hash_tree_root();
        (state, signed)
    }

    /// The anchor is the one block `on_block` never sees, so its execution hash
    /// has to be cached when the store is built: otherwise its first child's
    /// parent reads as pre-merge and waits out the age horizon.
    #[test]
    fn a_post_merge_anchor_makes_its_first_child_an_optimistic_candidate() {
        let el_hash = ExecutionBlockHash::repeat_byte(0xaa);
        let (state, block) = fulu_anchor_pair(el_hash);
        let anchor_root = block.message_hash_tree_root();
        let anchor_slot = block.slot();

        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state,
            block,
            &Config::active(),
        )
        .expect("a fulu anchor is accepted");

        assert_eq!(store.beacon_el_block_hash(anchor_root), Some(el_hash));
        assert!(is_optimistic_candidate_block(
            &store,
            anchor_slot + 1,
            anchor_slot + 1,
            anchor_root,
            constants::SAFE_SLOTS_TO_IMPORT_OPTIMISTICALLY,
        ));
    }

    #[test]
    fn an_anchor_with_no_execution_payload_caches_no_hash() {
        // A zero payload hash is the pre-merge shape: not an execution block.
        let (state, block) = fulu_anchor_pair(ExecutionBlockHash::ZERO);
        let anchor_root = block.message_hash_tree_root();
        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state,
            block,
            &Config::active(),
        )
        .unwrap();
        assert_eq!(store.beacon_el_block_hash(anchor_root), None);

        // Phase0 carries no payload at all.
        let (state, block) = anchor_pair();
        let anchor_root = block.message_hash_tree_root();
        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state,
            block,
            &Config::active(),
        )
        .unwrap();
        assert_eq!(store.beacon_el_block_hash(anchor_root), None);
    }

    #[test]
    fn a_block_on_a_payloadless_parent_needs_the_age_horizon() {
        let store = empty_store();
        let parent = Root::repeat_byte(77);
        let safe_slots = constants::SAFE_SLOTS_TO_IMPORT_OPTIMISTICALLY;

        // No cached execution hash for the parent: pre-merge, so only age
        // qualifies it.
        assert!(!is_optimistic_candidate_block(
            &store, 100, 90, parent, safe_slots
        ));
        assert!(is_optimistic_candidate_block(
            &store, 300, 90, parent, safe_slots
        ));
    }

    // ------------------------------------------------------------------
    // Gloas: payload-aware fork choice
    // ------------------------------------------------------------------

    #[test]
    fn get_node_children_offers_the_full_branch_only_once_the_payload_is_verified() {
        let mut store = empty_store();
        let a_root = Root::repeat_byte(0xa1);
        store
            .insert_signed_block(
                a_root,
                gloas_block(
                    1,
                    Root::ZERO,
                    ExecutionBlockHash::ZERO,
                    ExecutionBlockHash::repeat_byte(0xaa),
                ),
            )
            .unwrap();
        let blocks = store.block_index();
        let node = ForkChoiceNode {
            root: a_root,
            payload_status: PayloadStatus::Pending,
        };

        assert_eq!(
            get_node_children(&store, &blocks, node).unwrap(),
            vec![ForkChoiceNode {
                root: a_root,
                payload_status: PayloadStatus::Empty
            }],
            "no verified payload yet: only the empty branch exists"
        );

        verify_payload(&mut store, a_root);
        assert_eq!(
            get_node_children(&store, &blocks, node).unwrap(),
            vec![
                ForkChoiceNode {
                    root: a_root,
                    payload_status: PayloadStatus::Empty
                },
                ForkChoiceNode {
                    root: a_root,
                    payload_status: PayloadStatus::Full
                },
            ],
            "a verified payload adds the full branch alongside the empty one"
        );
    }

    #[test]
    fn get_parent_payload_status_matches_the_childs_bid_against_the_parents_block_hash() {
        let mut store = empty_store();
        let a_hash = ExecutionBlockHash::repeat_byte(0xaa);
        let a_root = Root::repeat_byte(0xa1);
        store
            .insert_signed_block(
                a_root,
                gloas_block(1, Root::ZERO, ExecutionBlockHash::ZERO, a_hash),
            )
            .unwrap();

        let full_root = Root::repeat_byte(0xb1);
        store
            .insert_signed_block(
                full_root,
                // Its bid names `a_root`'s own revealed block hash.
                gloas_block(2, a_root, a_hash, ExecutionBlockHash::repeat_byte(0xb2)),
            )
            .unwrap();
        let empty_root = Root::repeat_byte(0xc1);
        store
            .insert_signed_block(
                empty_root,
                // Its bid names a block hash `a_root` never revealed.
                gloas_block(
                    2,
                    a_root,
                    ExecutionBlockHash::repeat_byte(0xff),
                    ExecutionBlockHash::repeat_byte(0xc2),
                ),
            )
            .unwrap();

        let full_block = store.get_signed_block(&full_root).unwrap().unwrap();
        let empty_block = store.get_signed_block(&empty_root).unwrap().unwrap();

        assert_eq!(
            get_parent_payload_status(&store, &full_block).unwrap(),
            PayloadStatus::Full,
            "the child's bid names the parent's own revealed block hash"
        );
        assert!(is_parent_node_full(&store, &full_block).unwrap());

        assert_eq!(
            get_parent_payload_status(&store, &empty_block).unwrap(),
            PayloadStatus::Empty,
            "the child's bid names a different block hash than the parent revealed"
        );
        assert!(!is_parent_node_full(&store, &empty_block).unwrap());
    }

    /// A wrong ancestor walk that read the wrong child's bid at each step is
    /// caught here: comparing `c_root`'s own bid against `a_root` directly
    /// (skipping the step through `b_root`) would answer `Empty` (`c_root`'s
    /// bid names a different hash than `a_root` revealed), not the correct
    /// `Full` that `b_root`'s own bid (built on `a_root`'s revealed hash)
    /// actually names. The second half below repeats the same shape with a
    /// `b2_root` whose bid misses `a_hash`, so the walk must also come back
    /// empty, not just full.
    #[test]
    fn get_ancestor_carries_the_childs_view_of_the_stepped_over_parents_payload_status() {
        let mut store = empty_store();
        let a_hash = ExecutionBlockHash::repeat_byte(0xaa);
        let a_root = Root::repeat_byte(0xa1);
        store
            .insert_signed_block(
                a_root,
                gloas_block(1, Root::ZERO, ExecutionBlockHash::ZERO, a_hash),
            )
            .unwrap();

        let b_root = Root::repeat_byte(0xb1);
        let b_hash = ExecutionBlockHash::repeat_byte(0xbb);
        store
            .insert_signed_block(b_root, gloas_block(2, a_root, a_hash, b_hash))
            .unwrap();

        let c_root = Root::repeat_byte(0xc1);
        store
            .insert_signed_block(
                c_root,
                gloas_block(3, b_root, b_hash, ExecutionBlockHash::repeat_byte(0xcc)),
            )
            .unwrap();

        let start = ForkChoiceNode {
            root: c_root,
            payload_status: PayloadStatus::Pending,
        };
        let ancestor = gloas_get_ancestor(&store, start, 1).unwrap();

        assert_eq!(
            ancestor,
            ForkChoiceNode {
                root: a_root,
                payload_status: PayloadStatus::Full,
            },
            "b_root's bid names a_root's own revealed block hash, so stepping \
             past it labels a_root full"
        );

        // The same walk, but `b2_root`'s bid misses `a_hash`: stepping past
        // it must label `a_root` empty instead.
        let b2_root = Root::repeat_byte(0xb2);
        let b2_hash = ExecutionBlockHash::repeat_byte(0xee);
        store
            .insert_signed_block(
                b2_root,
                gloas_block(2, a_root, ExecutionBlockHash::repeat_byte(0xff), b2_hash),
            )
            .unwrap();
        let c2_root = Root::repeat_byte(0xc2);
        store
            .insert_signed_block(
                c2_root,
                gloas_block(3, b2_root, b2_hash, ExecutionBlockHash::repeat_byte(0xcc)),
            )
            .unwrap();

        let start2 = ForkChoiceNode {
            root: c2_root,
            payload_status: PayloadStatus::Pending,
        };
        let ancestor2 = gloas_get_ancestor(&store, start2, 1).unwrap();

        assert_eq!(
            ancestor2,
            ForkChoiceNode {
                root: a_root,
                payload_status: PayloadStatus::Empty,
            },
            "b2_root's bid misses a_root's own revealed block hash, so \
             stepping past it labels a_root empty"
        );
    }

    #[test]
    fn get_payload_status_tiebreaker_prefers_empty_then_a_verified_extended_payload() {
        let config = Config::active();
        let mut store = empty_store();

        let a_root = Root::repeat_byte(0xa1);
        let a_slot = 1;
        store
            .insert_signed_block(
                a_root,
                gloas_block(
                    a_slot,
                    Root::ZERO,
                    ExecutionBlockHash::ZERO,
                    ExecutionBlockHash::repeat_byte(0xaa),
                ),
            )
            .unwrap();
        // A previous-slot payload decision: `a_root`'s block is one slot
        // behind the store clock, which is what makes the tiebreaker matter
        // at all (`get_weight` scores it `0` otherwise).
        store
            .set_time_ms((a_slot + 1) * config.slot_duration_ms)
            .unwrap();

        let empty = ForkChoiceNode {
            root: a_root,
            payload_status: PayloadStatus::Empty,
        };
        let full = ForkChoiceNode {
            root: a_root,
            payload_status: PayloadStatus::Full,
        };

        assert_eq!(
            get_payload_status_tiebreaker(&store, empty, &config).unwrap(),
            1,
            "the empty branch always wins its own tiebreaker value"
        );
        assert_eq!(
            get_payload_status_tiebreaker(&store, full, &config).unwrap(),
            0,
            "a payload nobody verified must not be extended, so full loses the tiebreak"
        );

        verify_payload(&mut store, a_root);
        let strong_votes = vec![Some(true); preset::ptc_size()];
        store.set_payload_timeliness_vote(a_root, strong_votes.clone());
        store.set_payload_data_availability_vote(a_root, strong_votes);

        assert_eq!(
            get_payload_status_tiebreaker(&store, full, &config).unwrap(),
            2,
            "a verified, PTC-approved payload must win the tiebreak by extending"
        );
    }

    /// The spec compares with `>`, not `>=`: exactly the threshold's worth of
    /// matching votes must not be enough, only one more than it.
    #[test]
    fn payload_timeliness_and_data_availability_require_strictly_more_than_the_threshold() {
        let mut store = empty_store();
        let a_root = Root::repeat_byte(0xa1);
        store
            .insert_signed_block(
                a_root,
                gloas_block(
                    1,
                    Root::ZERO,
                    ExecutionBlockHash::ZERO,
                    ExecutionBlockHash::repeat_byte(0xaa),
                ),
            )
            .unwrap();
        verify_payload(&mut store, a_root);

        let exactly_threshold = vec![Some(true); preset::payload_timely_threshold() as usize];
        store.set_payload_timeliness_vote(a_root, exactly_threshold.clone());
        assert!(
            !payload_timeliness(&store, a_root, true).unwrap(),
            "exactly the threshold's worth of matching votes must not be enough"
        );
        store.set_payload_timeliness_vote(
            a_root,
            vec![Some(true); preset::payload_timely_threshold() as usize + 1],
        );
        assert!(
            payload_timeliness(&store, a_root, true).unwrap(),
            "one more than the threshold must be enough"
        );

        store.set_payload_data_availability_vote(a_root, exactly_threshold);
        assert!(
            !payload_data_availability(&store, a_root, true).unwrap(),
            "the same strict threshold applies to the data-availability vote"
        );
        store.set_payload_data_availability_vote(
            a_root,
            vec![Some(true); preset::data_availability_timely_threshold() as usize + 1],
        );
        assert!(payload_data_availability(&store, a_root, true).unwrap());
    }

    #[test]
    fn should_extend_payload_follows_the_ptc_vote_once_verified() {
        let config = Config::active();
        let mut store = empty_store();

        let a_root = Root::repeat_byte(0xa1);
        let a_slot = 1;
        let a_hash = ExecutionBlockHash::repeat_byte(0xaa);
        store
            .insert_signed_block(
                a_root,
                gloas_block(a_slot, Root::ZERO, ExecutionBlockHash::ZERO, a_hash),
            )
            .unwrap();

        // The current proposer-boosted block builds on `a_root` and itself
        // chose the empty branch, so neither of `should_extend_payload`'s two
        // other conditions holds: only the PTC's own vote can make it extend.
        let d_root = Root::repeat_byte(0xd1);
        store
            .insert_signed_block(
                d_root,
                gloas_block(
                    a_slot + 1,
                    a_root,
                    ExecutionBlockHash::repeat_byte(0xff), // does not match `a_hash`
                    ExecutionBlockHash::repeat_byte(0xdd),
                ),
            )
            .unwrap();
        store.set_proposer_boost_root(d_root);
        store
            .set_time_ms((a_slot + 1) * config.slot_duration_ms)
            .unwrap();

        assert!(
            !should_extend_payload(&store, a_root, &config).unwrap(),
            "a payload nobody verified must not be extended"
        );

        verify_payload(&mut store, a_root);
        let weak_votes = vec![Some(false); preset::ptc_size()];
        store.set_payload_timeliness_vote(a_root, weak_votes.clone());
        store.set_payload_data_availability_vote(a_root, weak_votes);
        assert!(
            !should_extend_payload(&store, a_root, &config).unwrap(),
            "verified but neither timely nor available, with the \
             proposer-boosted block itself choosing empty: must not extend"
        );

        // Timely but not available: both conditions are required (`&&`, not
        // `||`), so this must not extend either.
        store.set_payload_timeliness_vote(a_root, vec![Some(true); preset::ptc_size()]);
        store.set_payload_data_availability_vote(a_root, vec![Some(false); preset::ptc_size()]);
        assert!(
            !should_extend_payload(&store, a_root, &config).unwrap(),
            "timely alone, without availability, must not extend"
        );

        let strong_votes = vec![Some(true); preset::ptc_size()];
        store.set_payload_timeliness_vote(a_root, strong_votes.clone());
        store.set_payload_data_availability_vote(a_root, strong_votes);
        assert!(
            should_extend_payload(&store, a_root, &config).unwrap(),
            "a verified payload the PTC saw as timely and available must extend"
        );
    }

    #[test]
    fn gloas_get_head_picks_the_more_heavily_voted_payload_branch() {
        let config = Config::active();
        let anchor_root = Root::repeat_byte(1);
        let mut store = store_anchored_at(anchor_root);
        store
            .insert_signed_block(
                anchor_root,
                gloas_block(
                    0,
                    Root::ZERO,
                    ExecutionBlockHash::ZERO,
                    ExecutionBlockHash::ZERO,
                ),
            )
            .unwrap();

        let a_root = Root::repeat_byte(2);
        let a_slot = 1;
        store
            .insert_signed_block(
                a_root,
                gloas_block(
                    a_slot,
                    anchor_root,
                    // Does not match the anchor's own (zero) block hash, so
                    // `a_root` builds on the anchor's empty branch.
                    ExecutionBlockHash::repeat_byte(0xff),
                    ExecutionBlockHash::repeat_byte(0xaa),
                ),
            )
            .unwrap();
        verify_payload(&mut store, a_root);

        let state = test_state::with_validators_at(ForkName::Gloas, 4);
        store.insert_state(anchor_root, state.clone()).unwrap();
        store.insert_state(a_root, state).unwrap();

        // Past `a_root`'s own slot, but not by exactly one:
        // `is_previous_slot_payload_decision` would otherwise zero both
        // branches' weight and leave only the tiebreaker to decide, which is
        // not what this test exercises.
        store.set_time_ms(3 * config.slot_duration_ms).unwrap();

        // Three of four votes go to the empty branch, whose own tiebreaker
        // value (`PayloadStatus::Empty as u8 == 0`) is *lower* than full's
        // (`PayloadStatus::Full as u8 == 1`): a descent that ignored weight
        // and fell back on the tiebreaker alone would pick full here, so
        // this only passes if weight actually decides.
        for validator_index in 0..3 {
            store.set_latest_message(
                validator_index,
                LatestMessage {
                    epoch: 0,
                    slot: a_slot + 1,
                    root: a_root,
                    payload_present: false,
                },
            );
        }
        store.set_latest_message(
            3,
            LatestMessage {
                epoch: 0,
                slot: a_slot + 1,
                root: a_root,
                payload_present: true,
            },
        );

        let committees = CommitteeCache::default();
        let head = gloas_get_head(&store, &config, &committees).expect("known chain");
        assert_eq!(
            head,
            ForkChoiceNode {
                root: a_root,
                payload_status: PayloadStatus::Empty,
            },
            "three of four votes for the empty branch must outweigh the lone \
             vote for full, despite full's higher tiebreak value"
        );
    }

    /// `should_apply_proposer_boost`'s own blocks need no gloas bid at all
    /// (it never calls `gloas_bid`/`get_parent_payload_status`), so the
    /// plain phase0-shaped `block`/`block_with_proposer` helpers serve here.
    #[test]
    fn should_apply_proposer_boost_is_withheld_only_by_an_early_equivocation() {
        let config = Config::active();
        let (mut store, anchor_root, anchor_slot) = anchored_store(1);
        let committees = CommitteeCache::default();

        let b_root = Root::repeat_byte(0xb0);
        store
            .insert_signed_block(b_root, block(anchor_slot + 1, anchor_root))
            .unwrap();
        store.set_proposer_boost_root(b_root);

        // No votes recorded at all, so the parent (the anchor) is trivially
        // weak, per the same reading `is_head_weak_counts_an_equivocating_
        // validators_balance_from_the_head_slot_committees` gives "a head
        // with no votes and no equivocators must be weak". The parent is
        // also exactly one slot behind `b_root`. Neither of
        // `should_apply_proposer_boost`'s two early-return conditions fires,
        // so both checks below reach the equivocation scan.
        assert!(
            should_apply_proposer_boost(&store, &config, &committees).unwrap(),
            "no same-slot, same-proposer, PTC-timely sibling of the parent \
             exists yet, so the boost still applies"
        );

        // A same-slot sibling of the parent, sharing its proposer (both
        // default to index 0) and PTC-timely, is an early equivocation.
        let twin_root = Root::repeat_byte(0xb1);
        store
            .insert_signed_block(twin_root, block(anchor_slot, Root::ZERO))
            .unwrap();
        store.set_block_timeliness(twin_root, [false, true]);

        assert!(
            !should_apply_proposer_boost(&store, &config, &committees).unwrap(),
            "an early equivocation against the parent must withhold the boost"
        );
    }

    // ------------------------------------------------------------------
    // Gloas: the fulu-to-gloas boundary
    // ------------------------------------------------------------------
    //
    // A pre-gloas block is a single-variant node whose payload status is
    // always FULL: its payload ran inside the block, with no separate empty
    // branch to weigh against. The tests below exercise that rule at each of
    // its entry points (`get_parent_payload_status`, `get_node_children`,
    // `gloas_get_ancestor`, `get_supported_node`) and at the two places that
    // compose them (`gloas_get_head`, `get_head_node`'s own dispatch).

    #[test]
    fn mixed_tree_treats_the_fulu_prefix_as_a_single_full_node_at_every_gloas_entry_point() {
        let mut store = empty_store();

        let anchor_root = Root::repeat_byte(0xa0);
        store
            .insert_signed_block(anchor_root, fulu_block(0, Root::ZERO))
            .unwrap();

        let fulu_root = Root::repeat_byte(0xf1);
        store
            .insert_signed_block(fulu_root, fulu_block(1, anchor_root))
            .unwrap();

        // Its own bid never matters to whether it counts as fulu_root's
        // child: a pre-gloas parent is FULL regardless of what a gloas
        // child's bid claims about it.
        let gloas_root = Root::repeat_byte(0x90);
        store
            .insert_signed_block(
                gloas_root,
                gloas_block(
                    2,
                    fulu_root,
                    ExecutionBlockHash::repeat_byte(0xff),
                    ExecutionBlockHash::repeat_byte(0x99),
                ),
            )
            .unwrap();
        let gloas_block_value = store.get_signed_block(&gloas_root).unwrap().unwrap();

        assert_eq!(
            get_parent_payload_status(&store, &gloas_block_value).unwrap(),
            PayloadStatus::Full,
            "the first gloas block's fulu parent is a single-variant FULL node"
        );

        let blocks = store.block_index();
        let pending_fulu = ForkChoiceNode {
            root: fulu_root,
            payload_status: PayloadStatus::Pending,
        };
        assert_eq!(
            get_node_children(&store, &blocks, pending_fulu).unwrap(),
            vec![ForkChoiceNode {
                root: fulu_root,
                payload_status: PayloadStatus::Full,
            }],
            "a fulu block's only child node is its own FULL node, with no \
             empty branch and no dependency on a verified payload"
        );

        let start = ForkChoiceNode {
            root: gloas_root,
            payload_status: PayloadStatus::Pending,
        };
        assert_eq!(
            gloas_get_ancestor(&store, start, 1).unwrap(),
            ForkChoiceNode {
                root: fulu_root,
                payload_status: PayloadStatus::Full,
            },
            "stepping from a gloas node onto a pre-gloas block lands on its \
             FULL node rather than erroring"
        );
    }

    #[test]
    fn get_supported_node_counts_a_pre_gloas_vote_toward_its_full_node() {
        let mut store = empty_store();
        let a_root = Root::repeat_byte(0xa1);
        store
            .insert_signed_block(a_root, fulu_block(1, Root::ZERO))
            .unwrap();

        let message = LatestMessage {
            epoch: 0,
            slot: 2,
            root: a_root,
            // Every real pre-gloas attestation leaves this `false`: there is
            // no payload dimension to vote on before gloas.
            payload_present: false,
        };

        assert_eq!(
            get_supported_node(&store, message).unwrap(),
            ForkChoiceNode {
                root: a_root,
                payload_status: PayloadStatus::Full,
            },
            "a vote for a pre-gloas block supports its single FULL node, \
             whatever payload_present carries"
        );
    }

    #[test]
    fn gloas_get_head_descends_from_a_fulu_justified_root_through_the_boundary_to_the_heaviest_gloas_branch()
     {
        let config = Config::active();
        let anchor_root = Root::repeat_byte(0xa0);
        let mut store = store_anchored_at(anchor_root);
        store
            .insert_signed_block(anchor_root, fulu_block(0, Root::ZERO))
            .unwrap();
        let state = test_state::with_validators_at(ForkName::Fulu, 4);
        store.insert_state(anchor_root, state.clone()).unwrap();

        // Two gloas children of the fulu anchor: both are its FULL children
        // regardless of their own bid, since a pre-gloas parent is always
        // FULL.
        let heavy_root = Root::repeat_byte(0x91);
        store
            .insert_signed_block(
                heavy_root,
                gloas_block(
                    1,
                    anchor_root,
                    ExecutionBlockHash::repeat_byte(0xff),
                    ExecutionBlockHash::repeat_byte(0xaa),
                ),
            )
            .unwrap();
        store.insert_state(heavy_root, state.clone()).unwrap();

        let light_root = Root::repeat_byte(0x92);
        store
            .insert_signed_block(
                light_root,
                gloas_block(
                    1,
                    anchor_root,
                    ExecutionBlockHash::repeat_byte(0xff),
                    ExecutionBlockHash::repeat_byte(0xbb),
                ),
            )
            .unwrap();
        store.insert_state(light_root, state).unwrap();
        store.set_time_ms(2 * config.slot_duration_ms).unwrap();

        // Three votes for the heavier branch, one for the lighter. Neither
        // payload is verified, so once a branch is picked it offers only its
        // empty node next, and only the vote weight decides which branch
        // wins.
        for validator_index in 0..3 {
            store.set_latest_message(
                validator_index,
                LatestMessage {
                    epoch: 0,
                    slot: 2,
                    root: heavy_root,
                    payload_present: false,
                },
            );
        }
        store.set_latest_message(
            3,
            LatestMessage {
                epoch: 0,
                slot: 2,
                root: light_root,
                payload_present: false,
            },
        );

        let committees = CommitteeCache::default();
        let head = gloas_get_head(&store, &config, &committees).expect("known chain");
        assert_eq!(
            head,
            ForkChoiceNode {
                root: heavy_root,
                payload_status: PayloadStatus::Empty,
            },
            "the walk must cross the fulu anchor and pick the heavier gloas \
             branch"
        );
    }

    #[test]
    fn get_head_node_switches_from_the_pre_gloas_algorithm_to_gloas_at_the_fork_epoch() {
        let gloas_fork_epoch = 1;
        let config = Config::active().with_fork_epoch(ForkName::Gloas, gloas_fork_epoch);
        let first_gloas_slot = compute_start_slot_at_epoch(gloas_fork_epoch);

        let anchor_root = Root::repeat_byte(0xa0);
        let mut store = store_anchored_at(anchor_root);
        store
            .insert_signed_block(anchor_root, fulu_block(0, Root::ZERO))
            .unwrap();
        let state = test_state::with_validators_at(ForkName::Fulu, 1);
        store.insert_state(anchor_root, state.clone()).unwrap();

        // An unverified gloas block: gloas's own algorithm only ever offers
        // its EMPTY node as a candidate for one, while the pre-gloas
        // algorithm has no payload dimension at all and treats it as a
        // single, opaque, always-full root.
        let b_root = Root::repeat_byte(0xb0);
        store
            .insert_signed_block(
                b_root,
                gloas_block(
                    first_gloas_slot,
                    anchor_root,
                    ExecutionBlockHash::ZERO,
                    ExecutionBlockHash::repeat_byte(0xbb),
                ),
            )
            .unwrap();
        store.insert_state(b_root, state).unwrap();
        store.set_unrealized_justification(b_root, first_gloas_slot, Checkpoint::default());

        store
            .set_time_ms((first_gloas_slot - 1) * config.slot_duration_ms)
            .unwrap();
        assert_eq!(
            get_head_node(&store, &config).unwrap(),
            ForkChoiceNode {
                root: b_root,
                payload_status: PayloadStatus::Full,
            },
            "one slot before the fork epoch, the pre-gloas algorithm still \
             runs and reports the gloas block as a single, full root"
        );

        store
            .set_time_ms(first_gloas_slot * config.slot_duration_ms)
            .unwrap();
        assert_eq!(
            get_head_node(&store, &config).unwrap(),
            ForkChoiceNode {
                root: b_root,
                payload_status: PayloadStatus::Empty,
            },
            "at its first slot, gloas's own algorithm takes over, and the \
             unverified payload leaves only the empty branch"
        );
    }

    /// The complement of `gloas_get_head_picks_the_more_heavily_voted_
    /// payload_branch`'s 3-empty/1-full case: a `get_supported_node` that
    /// ignored `payload_present` entirely (reading every vote below the
    /// block's own slot as empty) would send all four votes here to empty
    /// too, and empty would win instead of full.
    #[test]
    fn gloas_get_head_picks_full_when_it_has_the_greater_vote_weight() {
        let config = Config::active();
        let anchor_root = Root::repeat_byte(1);
        let mut store = store_anchored_at(anchor_root);
        store
            .insert_signed_block(
                anchor_root,
                gloas_block(
                    0,
                    Root::ZERO,
                    ExecutionBlockHash::ZERO,
                    ExecutionBlockHash::ZERO,
                ),
            )
            .unwrap();

        let a_root = Root::repeat_byte(2);
        let a_slot = 1;
        store
            .insert_signed_block(
                a_root,
                gloas_block(
                    a_slot,
                    anchor_root,
                    ExecutionBlockHash::repeat_byte(0xff),
                    ExecutionBlockHash::repeat_byte(0xaa),
                ),
            )
            .unwrap();
        verify_payload(&mut store, a_root);

        let state = test_state::with_validators_at(ForkName::Gloas, 4);
        store.insert_state(anchor_root, state.clone()).unwrap();
        store.insert_state(a_root, state).unwrap();

        // Past `a_root`'s own slot, but not by exactly one, so weight (not
        // the tiebreaker) decides.
        store.set_time_ms(3 * config.slot_duration_ms).unwrap();

        // Three of four votes go to the full branch, one to the empty
        // branch.
        for validator_index in 0..3 {
            store.set_latest_message(
                validator_index,
                LatestMessage {
                    epoch: 0,
                    slot: a_slot + 1,
                    root: a_root,
                    payload_present: true,
                },
            );
        }
        store.set_latest_message(
            3,
            LatestMessage {
                epoch: 0,
                slot: a_slot + 1,
                root: a_root,
                payload_present: false,
            },
        );

        let committees = CommitteeCache::default();
        let head = gloas_get_head(&store, &config, &committees).expect("known chain");
        assert_eq!(
            head,
            ForkChoiceNode {
                root: a_root,
                payload_status: PayloadStatus::Full,
            },
            "three of four votes for the full branch must outweigh the lone \
             vote for empty"
        );
    }

    #[test]
    fn should_apply_proposer_boost_applies_when_the_parent_is_not_from_the_previous_slot() {
        let config = Config::active();
        let (mut store, anchor_root, anchor_slot) = anchored_store(1);
        let committees = CommitteeCache::default();

        // Two slots ahead of the parent, not one: the first early return
        // fires before `is_head_weak` is ever consulted.
        let b_root = Root::repeat_byte(0xb0);
        store
            .insert_signed_block(b_root, block(anchor_slot + 2, anchor_root))
            .unwrap();
        store.set_proposer_boost_root(b_root);

        // Plant an equivocation the equivocation scan would find, were the
        // first early return missing: with no votes at all, the parent is
        // otherwise trivially weak (falling through to that scan), and a
        // same-proposer, PTC-timely block at `anchor_slot + 1` (one slot
        // behind `b_root`) matches its own condition.
        let poison_root = Root::repeat_byte(0xb2);
        store
            .insert_signed_block(poison_root, block(anchor_slot + 1, Root::ZERO))
            .unwrap();
        store.set_block_timeliness(poison_root, [false, true]);

        assert!(
            should_apply_proposer_boost(&store, &config, &committees).unwrap(),
            "a parent more than one slot behind the boosted block always \
             keeps the boost, even with an equivocation in place that would \
             otherwise withhold it"
        );
    }

    #[test]
    fn should_apply_proposer_boost_applies_when_the_parent_is_not_weak() {
        let config = Config::active();
        let (mut store, anchor_root, anchor_slot) =
            anchored_store(preset::slots_per_epoch() as usize);
        let committees = CommitteeCache::default();

        let b_root = Root::repeat_byte(0xb0);
        store
            .insert_signed_block(b_root, block(anchor_slot + 1, anchor_root))
            .unwrap();
        store.set_proposer_boost_root(b_root);

        // A single committee member's vote for the parent (the anchor) is
        // already enough to clear the reorg threshold, the same reading
        // `is_head_weak_counts_an_equivocating_validators_balance_from_the_
        // head_slot_committees` relies on for its own equivocator.
        store.set_latest_message(
            0,
            LatestMessage {
                epoch: 0,
                slot: anchor_slot,
                root: anchor_root,
                payload_present: false,
            },
        );

        // Also plant a same-slot, same-proposer, PTC-timely sibling of the
        // parent: were the "parent is not weak" early return missing, the
        // equivocation scan below would find this sibling and withhold the
        // boost, flipping the assertion below.
        let twin_root = Root::repeat_byte(0xb1);
        store
            .insert_signed_block(twin_root, block(anchor_slot, Root::ZERO))
            .unwrap();
        store.set_block_timeliness(twin_root, [false, true]);

        assert!(
            should_apply_proposer_boost(&store, &config, &committees).unwrap(),
            "a parent with enough votes to not be weak keeps the boost \
             without ever reaching the equivocation scan"
        );
    }

    #[test]
    fn should_apply_proposer_boost_still_applies_against_a_same_slot_sibling_from_a_different_proposer()
     {
        let config = Config::active();
        let (mut store, anchor_root, anchor_slot) = anchored_store(1);
        let committees = CommitteeCache::default();

        let b_root = Root::repeat_byte(0xb0);
        store
            .insert_signed_block(b_root, block(anchor_slot + 1, anchor_root))
            .unwrap();
        store.set_proposer_boost_root(b_root);

        // A same-slot sibling of the parent, PTC-timely, but proposed by a
        // different validator than the parent's own (default) proposer: not
        // an equivocation, since that requires the same proposer, so the
        // boost still applies.
        let twin_root = Root::repeat_byte(0xb1);
        store
            .insert_signed_block(twin_root, block_with_proposer(anchor_slot, Root::ZERO, 1))
            .unwrap();
        store.set_block_timeliness(twin_root, [false, true]);

        assert!(
            should_apply_proposer_boost(&store, &config, &committees).unwrap(),
            "a same-slot sibling from a different proposer is not an \
             equivocation, so the boost still applies"
        );
    }

    #[test]
    fn is_payload_verified_is_true_for_a_fulu_root() {
        let mut store = empty_store();
        let a_root = Root::repeat_byte(0xa1);
        store
            .insert_signed_block(a_root, fulu_block(1, Root::ZERO))
            .unwrap();

        assert!(
            is_payload_verified(&store, a_root).unwrap(),
            "a pre-gloas block's payload ran inside the block itself, with \
             no separate envelope left to verify"
        );
    }

    #[test]
    fn a_pre_gloas_root_reads_its_own_validity_as_a_payload_status() {
        let mut store = empty_store();
        let root = Root::repeat_byte(0xa1);
        store
            .insert_signed_block(root, fulu_block(1, Root::ZERO))
            .unwrap();
        assert_eq!(
            block_payload_status(&store, root).unwrap(),
            PayloadStatusEnum::Valid
        );

        store.insert_beacon_optimistic_root(root, 1);
        assert_eq!(
            block_payload_status(&store, root).unwrap(),
            PayloadStatusEnum::Syncing
        );
    }

    /// A pre-gloas block imported on `SYNCING` is optimistic across a
    /// restart, to consensus and to the Beacon API's flag alike, and a
    /// `VALID` verdict after the restart clears it.
    #[test]
    fn an_optimistic_pre_gloas_block_stays_optimistic_across_a_restart() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let anchor = Root::repeat_byte(0xa0);
        let child = Root::repeat_byte(0xa1);
        let mut store = store_anchored_at_on(Arc::clone(&backend), anchor);
        store
            .insert_signed_block(anchor, fulu_block(0, Root::ZERO))
            .unwrap();
        store
            .insert_signed_block(child, fulu_block(1, anchor))
            .unwrap();
        store.insert_beacon_optimistic_root(child, 1);
        drop(store);

        let mut reopened = Store::from_db_state(backend)
            .expect("reopen")
            .expect("a populated directory");
        assert!(reopened.is_beacon_optimistic(child));
        assert!(reopened.has_beacon_optimistic_roots());
        assert!(reopened.is_beacon_block_optimistic(child));
        assert_eq!(
            block_payload_status(&reopened, child).unwrap(),
            PayloadStatusEnum::Syncing
        );
        assert!(!reopened.is_beacon_optimistic(anchor));

        mark_validated(&mut reopened, child);
        assert!(!reopened.is_beacon_optimistic(child));
        assert!(!reopened.has_beacon_optimistic_roots());
        assert!(!reopened.is_beacon_block_optimistic(child));
    }

    #[test]
    fn a_root_with_no_recorded_verdict_is_not_validated() {
        let store = empty_store();
        assert!(
            block_payload_status(&store, Root::repeat_byte(0xee))
                .unwrap()
                .is_not_validated(),
            "the specification's default for a root absent from the map"
        );
    }

    #[test]
    fn is_payload_verified_is_false_for_an_unknown_root() {
        let store = empty_store();
        assert!(
            !is_payload_verified(&store, Root::repeat_byte(0xff)).unwrap(),
            "a root this store has never heard of must not be assumed \
             pre-gloas and so already verified"
        );
    }

    #[test]
    fn should_build_on_full_and_should_extend_payload_answer_without_error_for_a_previous_slot_pre_gloas_head()
     {
        let config = Config::active();
        let mut store = empty_store();
        let a_root = Root::repeat_byte(0xa1);
        let a_slot = 1;
        store
            .insert_signed_block(a_root, fulu_block(a_slot, Root::ZERO))
            .unwrap();
        store
            .set_time_ms((a_slot + 1) * config.slot_duration_ms)
            .unwrap();

        // `head` carries this crate's own decided status for a pre-gloas
        // block (Full), per `get_head_node`'s pre-gloas arm.
        let head = ForkChoiceNode {
            root: a_root,
            payload_status: PayloadStatus::Full,
        };
        assert!(
            should_build_on_full(&store, head, a_slot + 1).unwrap(),
            "a pre-gloas head is always FULL and its payload always \
             verified, timely and available, so a proposer one slot later \
             must build on full"
        );
        assert!(
            should_extend_payload(&store, a_root, &config).unwrap(),
            "a pre-gloas payload is always considered verified, timely and \
             available, so it must always be extended"
        );
    }

    /// The gloas-side counterpart of `a_vote_for_a_pruned_block_weighs_
    /// nothing_instead_of_failing`: a stale voter's last message can name a
    /// root pruned below the retained window on a live gloas chain too, and
    /// `gloas_get_attestation_score` must skip it rather than abort the
    /// whole weight computation.
    #[test]
    fn a_gloas_vote_for_a_root_not_in_the_store_weighs_nothing_instead_of_failing() {
        let config = Config::active();
        let anchor_root = Root::repeat_byte(1);
        let mut store = store_anchored_at(anchor_root);
        store
            .insert_signed_block(
                anchor_root,
                gloas_block(
                    0,
                    Root::ZERO,
                    ExecutionBlockHash::ZERO,
                    ExecutionBlockHash::ZERO,
                ),
            )
            .unwrap();

        let a_root = Root::repeat_byte(2);
        let a_slot = 1;
        store
            .insert_signed_block(
                a_root,
                gloas_block(
                    a_slot,
                    anchor_root,
                    ExecutionBlockHash::repeat_byte(0xff),
                    ExecutionBlockHash::repeat_byte(0xaa),
                ),
            )
            .unwrap();

        let state = test_state::with_validators_at(ForkName::Gloas, 2);
        store.insert_state(anchor_root, state.clone()).unwrap();
        store.insert_state(a_root, state).unwrap();
        store.set_time_ms(3 * config.slot_duration_ms).unwrap();

        // A live vote for `a_root`.
        store.set_latest_message(
            0,
            LatestMessage {
                epoch: 0,
                slot: a_slot + 1,
                root: a_root,
                payload_present: false,
            },
        );
        // A vote for a root the store never indexed at all (pruned below
        // the retained window).
        store.set_latest_message(
            1,
            LatestMessage {
                epoch: 0,
                slot: a_slot + 1,
                root: Root::repeat_byte(0xde),
                payload_present: false,
            },
        );

        let committees = CommitteeCache::default();
        let node = ForkChoiceNode {
            root: a_root,
            payload_status: PayloadStatus::Empty,
        };
        let weight = gloas_get_weight(&store, node, &config, &committees)
            .expect("a vote for a root not in the store must not be fatal");
        assert!(weight > 0, "the live vote still counts");
    }

    #[test]
    fn should_apply_proposer_boost_reads_a_missing_block_timeliness_entry_as_not_timely() {
        let config = Config::active();
        let (mut store, anchor_root, anchor_slot) = anchored_store(1);
        let committees = CommitteeCache::default();

        let b_root = Root::repeat_byte(0xb0);
        store
            .insert_signed_block(b_root, block(anchor_slot + 1, anchor_root))
            .unwrap();
        store.set_proposer_boost_root(b_root);

        // A same-slot, same-proposer sibling of the parent that would be an
        // early equivocation if its timeliness were known, but whose
        // `block_timeliness` entry was never recorded. Deliberately no
        // `store.set_block_timeliness(twin_root, ...)` call.
        let twin_root = Root::repeat_byte(0xb1);
        store
            .insert_signed_block(twin_root, block(anchor_slot, Root::ZERO))
            .unwrap();

        assert!(
            should_apply_proposer_boost(&store, &config, &committees).unwrap(),
            "a same-slot, same-proposer sibling with no recorded \
             timeliness must read as not timely, so it is not treated as \
             an equivocation and the boost still applies"
        );
    }

    /// The direct case `get_attestation_score`'s own doc describes: a pruned
    /// vote must not abort `is_head_weak`, which shares this function with
    /// [`get_weight`] and, through `should_apply_proposer_boost`, with
    /// [`gloas_get_weight`] too.
    #[test]
    fn is_head_weak_succeeds_with_a_pruned_vote() {
        let config = Config::active();
        let (mut store, anchor_root, _anchor_slot) =
            anchored_store(preset::slots_per_epoch() as usize);
        let committees = CommitteeCache::default();

        // A vote for a root the store never indexed at all (pruned below
        // the retained window).
        store.set_latest_message(
            0,
            LatestMessage {
                epoch: 0,
                slot: 0,
                root: Root::repeat_byte(0xde),
                payload_present: false,
            },
        );

        assert!(
            is_head_weak(&store, anchor_root, &config, &committees).is_ok(),
            "a pruned vote must not abort is_head_weak"
        );
    }

    /// A vote for a block that is still indexed, on a branch whose parent the
    /// index no longer holds: the ancestor walk leaves the index part-way
    /// down, which must contribute nothing rather than abort `is_head_weak`.
    #[test]
    fn is_head_weak_succeeds_when_a_vote_walks_onto_a_pruned_parent() {
        let config = Config::active();
        let (mut store, anchor_root, anchor_slot) =
            anchored_store(preset::slots_per_epoch() as usize);
        let committees = CommitteeCache::default();

        let orphan_root = Root::repeat_byte(0xd1);
        store
            .insert_signed_block(orphan_root, block(anchor_slot + 1, Root::repeat_byte(0xd0)))
            .unwrap();
        store.set_latest_message(
            0,
            LatestMessage {
                epoch: 0,
                slot: anchor_slot + 1,
                root: orphan_root,
                payload_present: false,
            },
        );

        assert!(
            is_head_weak(&store, anchor_root, &config, &committees).is_ok(),
            "a vote whose ancestor walk meets a pruned parent must not abort is_head_weak"
        );
    }

    /// `gloas_get_weight` reaches pre-gloas `get_attestation_score` too, not
    /// only its own `gloas_get_attestation_score`: it calls
    /// `should_apply_proposer_boost` on every node it weighs, which calls
    /// `is_head_weak` whenever the boosted block's parent is from the
    /// previous slot, the ordinary case rather than a corner one. A pruned
    /// vote reached that way must not abort `gloas_get_weight` or
    /// `gloas_get_head` either.
    #[test]
    fn gloas_get_weight_tolerates_a_pruned_vote_reached_through_should_apply_proposer_boost() {
        let config = Config::active();
        let (mut store, anchor_root, anchor_slot) =
            anchored_store(preset::slots_per_epoch() as usize);
        let committees = CommitteeCache::default();

        let b_root = Root::repeat_byte(0xb0);
        store
            .insert_signed_block(b_root, block(anchor_slot + 1, anchor_root))
            .unwrap();
        store
            .insert_state(
                b_root,
                test_state::with_validators(preset::slots_per_epoch() as usize),
            )
            .unwrap();
        store.set_unrealized_justification(b_root, anchor_slot + 1, Checkpoint::default());
        store.set_proposer_boost_root(b_root);

        // No votes for the anchor (the boosted block's parent, one slot
        // behind it) except a pruned one, so it is trivially weak, the same
        // reading `is_head_weak_counts_an_equivocating_validators_balance_
        // from_the_head_slot_committees` gives, and `should_apply_proposer_
        // boost` reaches `is_head_weak(anchor_root)`.
        store.set_latest_message(
            0,
            LatestMessage {
                epoch: 0,
                slot: 0,
                root: Root::repeat_byte(0xde),
                payload_present: false,
            },
        );

        let node = ForkChoiceNode {
            root: b_root,
            payload_status: PayloadStatus::Full,
        };
        gloas_get_weight(&store, node, &config, &committees)
            .expect("a pruned vote reached through should_apply_proposer_boost must not be fatal");
        gloas_get_head(&store, &config, &committees)
            .expect("the same tolerance must hold through the whole head walk");
    }

    /// A boosted block outside the justified subtree gets no boost under
    /// either fork's rules, and the gloas gate is never asked about it. Its
    /// parent has lost its index row here, as a finalization advance after
    /// the boost was set prunes it, so the gate itself raises: the walk must
    /// not reach it.
    #[test]
    fn a_boost_outside_the_justified_subtree_is_skipped_without_its_gate() {
        let config = Config::active();
        let (mut store, anchor_root, anchor_slot) =
            anchored_store(preset::slots_per_epoch() as usize);
        let committees = CommitteeCache::default();

        // anchor ─┬─ justified (anchor + 1)
        //         └─ parent (anchor + 1, row pruned) ─ boosted (anchor + 2)
        let justified_root = Root::repeat_byte(0xa1);
        let parent_root = Root::repeat_byte(0xa2);
        let boost_root = Root::repeat_byte(0xa3);
        store
            .insert_signed_block(justified_root, block(anchor_slot + 1, anchor_root))
            .unwrap();
        store
            .insert_signed_block(parent_root, block(anchor_slot + 1, anchor_root))
            .unwrap();
        store
            .insert_signed_block(boost_root, block(anchor_slot + 2, parent_root))
            .unwrap();
        store.delete_live_chain_entries(&[(anchor_slot + 1, parent_root)]);

        let justified = Checkpoint {
            epoch: store.beacon_justified_checkpoint().epoch + 1,
            root: justified_root,
        };
        // The weights read the justified checkpoint's state, cached here so
        // that no slot processing is needed to reach it.
        let justified_state = store.get_state(&anchor_root).unwrap().unwrap();
        store.cache_state(
            CacheKey::CheckpointState {
                epoch: justified.epoch,
                root: justified.root,
            },
            justified_state,
        );
        let finalized = store.beacon_finalized_checkpoint();
        update_checkpoints(&mut store, justified, finalized).unwrap();
        store.set_proposer_boost_root(boost_root);

        assert_eq!(
            failed_assertion(should_apply_proposer_boost(&store, &config, &committees)),
            Some("parent_root in store.blocks"),
            "the gate reads the boosted block's parent, which is gone"
        );
        let index = store.block_index();
        let boosted = ForkChoiceNode {
            root: boost_root,
            payload_status: PayloadStatus::Pending,
        };
        for rules in [ForkRules::PreGloas, ForkRules::Gloas] {
            let weights = compute_node_weights(&store, &index, &config, &committees, rules)
                .unwrap_or_else(|err| panic!("{rules:?}: the gate must not be reached: {err:?}"));
            assert_eq!(
                weights.weight(boosted, anchor_slot + 2),
                0,
                "{rules:?}: a block outside the justified subtree gets no boost"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Gloas handlers
    // -----------------------------------------------------------------------

    const UNVERIFIED_PAYLOAD_PARENT: &str = "is_payload_verified(store, block.parent_root)";

    /// The message of the specification assertion `result` failed, or `None`
    /// if it succeeded or failed some other way. `Error` has no `PartialEq`,
    /// and what these tests pin is which assertion fired.
    fn failed_assertion<T>(result: Result<T>) -> Option<&'static str> {
        match result {
            Err(Error::SpecAssert(what)) => Some(what),
            _ => None,
        }
    }

    #[test]
    fn on_block_rejects_a_block_built_on_a_full_parent_whose_payload_is_unverified() {
        let config = Config::active().with_fork_epoch(ForkName::Gloas, 0);
        let anchor_root = Root::repeat_byte(0xa1);
        let anchor_hash = ExecutionBlockHash::repeat_byte(0x11);
        let mut store = store_anchored_at(anchor_root);
        store
            .insert_signed_block(
                anchor_root,
                gloas_block(0, Root::ZERO, ExecutionBlockHash::ZERO, anchor_hash),
            )
            .unwrap();
        store
            .insert_state(
                anchor_root,
                test_state::with_validators_at(ForkName::Gloas, 1),
            )
            .unwrap();
        store.set_time_ms(2 * config.slot_duration_ms).unwrap();

        let import = |store: &mut Store, block: SignedBeaconBlock| {
            on_block(
                store,
                block,
                &config,
                &DataAvailability::NotRequired,
                &PayloadValidity::NotRequired,
                &CommitteeCache::default(),
            )
        };

        // Names the anchor's own block hash as its parent's, so it builds on
        // the anchor's full branch.
        let full_child = gloas_block(
            1,
            anchor_root,
            anchor_hash,
            ExecutionBlockHash::repeat_byte(0x22),
        );
        let full_child_root = full_child.message_hash_tree_root();
        assert_eq!(
            failed_assertion(import(&mut store, full_child.clone())),
            Some(UNVERIFIED_PAYLOAD_PARENT),
            "a full parent whose envelope was never verified must fail the import"
        );
        assert!(
            !store.has_state(&full_child_root).unwrap(),
            "a rejected block leaves no post-state behind"
        );

        // A block on the empty branch needs no envelope, so it gets past this
        // check (and fails later, on the empty body it carries).
        let empty_child = gloas_block(
            1,
            anchor_root,
            ExecutionBlockHash::repeat_byte(0xee),
            ExecutionBlockHash::repeat_byte(0x33),
        );
        let rejected = import(&mut store, empty_child);
        assert!(rejected.is_err());
        assert_ne!(failed_assertion(rejected), Some(UNVERIFIED_PAYLOAD_PARENT));

        // Once the envelope is verified the full child clears the check too.
        verify_payload(&mut store, anchor_root);
        let rejected = import(&mut store, full_child);
        assert!(rejected.is_err());
        assert_ne!(failed_assertion(rejected), Some(UNVERIFIED_PAYLOAD_PARENT));
    }

    fn gloas_attestation_data(slot: Slot, index: u64, root: Root, target: Root) -> AttestationData {
        AttestationData {
            slot,
            index,
            beacon_block_root: root,
            source: Checkpoint::default(),
            target: Checkpoint {
                epoch: 0,
                root: target,
            },
        }
    }

    #[test]
    fn validate_on_attestation_applies_the_gloas_index_rules_only_to_a_gloas_attestation() {
        let config = Config::active().with_fork_epoch(ForkName::Gloas, 0);
        let anchor_root = Root::repeat_byte(0xa1);
        let b_root = Root::repeat_byte(0xb1);
        let mut store = store_anchored_at(anchor_root);
        store
            .insert_signed_block(
                anchor_root,
                gloas_block(
                    0,
                    Root::ZERO,
                    ExecutionBlockHash::ZERO,
                    ExecutionBlockHash::repeat_byte(0x11),
                ),
            )
            .unwrap();
        store
            .insert_signed_block(
                b_root,
                gloas_block(
                    1,
                    anchor_root,
                    ExecutionBlockHash::repeat_byte(0x11),
                    ExecutionBlockHash::repeat_byte(0x22),
                ),
            )
            .unwrap();
        store.set_time_ms(4 * config.slot_duration_ms).unwrap();

        let vote =
            |slot: Slot, index: u64| gloas_attestation_data(slot, index, b_root, anchor_root);

        // `index` is the payload flag: 0 and 1 only.
        let validate = |store: &Store, data: AttestationData, rules: ForkRules| {
            validate_on_attestation(store, data, rules, true, &config)
        };
        assert!(validate(&store, vote(2, 0), ForkRules::Gloas).is_ok());
        assert_eq!(
            failed_assertion(validate(&store, vote(2, 2), ForkRules::Gloas)),
            Some("attestation.data.index in [0, 1]")
        );
        // A vote in the block's own slot cannot name the full branch: the
        // payload is revealed after the block.
        assert_eq!(
            failed_assertion(validate(&store, vote(1, 1), ForkRules::Gloas)),
            Some("attestation.data.index == 0 for a same-slot vote")
        );
        // A later vote for the full branch needs the payload to be verified.
        assert_eq!(
            failed_assertion(validate(&store, vote(2, 1), ForkRules::Gloas)),
            Some("is_payload_verified(store, attestation.data.beacon_block_root)")
        );
        // The same attestations before gloas have no such rules.
        assert!(validate(&store, vote(2, 1), ForkRules::PreGloas).is_ok());
        assert!(validate(&store, vote(2, 2), ForkRules::PreGloas).is_ok());

        verify_payload(&mut store, b_root);
        assert!(validate(&store, vote(2, 1), ForkRules::Gloas).is_ok());
    }

    #[test]
    fn update_latest_messages_orders_gloas_votes_by_slot_and_records_the_payload_flag() {
        let root = Root::repeat_byte(0xb1);
        let mut store = empty_store();
        let vote = |slot: Slot, index: u64| gloas_attestation_data(slot, index, root, root);

        update_latest_messages(&mut store, &[0], vote(5, 0), ForkRules::Gloas);
        // Same target epoch, later slot: gloas replaces it, since it orders by
        // slot, and records that the vote is for the full branch.
        update_latest_messages(&mut store, &[0], vote(6, 1), ForkRules::Gloas);
        let message = store.latest_message(0).unwrap();
        assert_eq!((message.slot, message.payload_present), (6, true));
        // An earlier slot never replaces a later one.
        update_latest_messages(&mut store, &[0], vote(4, 0), ForkRules::Gloas);
        assert_eq!(store.latest_message(0).unwrap().slot, 6);

        // Before gloas the same pair of votes shares a target epoch, so the
        // second does not replace the first, and no vote is for a full branch.
        update_latest_messages(&mut store, &[1], vote(5, 0), ForkRules::PreGloas);
        update_latest_messages(&mut store, &[1], vote(6, 1), ForkRules::PreGloas);
        let message = store.latest_message(1).unwrap();
        assert_eq!((message.slot, message.payload_present), (5, false));

        // An equivocator's vote is dropped under either set of rules.
        store.insert_equivocating_index(2);
        for rules in [ForkRules::Gloas, ForkRules::PreGloas] {
            update_latest_messages(&mut store, &[2], vote(5, 0), rules);
            assert_eq!(store.latest_message(2), None);
        }
    }

    /// A store holding a gloas block at slot 1 whose state seats validator 3
    /// twice in the slot's committee (every other seat is validator 0), with
    /// empty vote vectors.
    fn payload_attestation_store(root: Root) -> Store {
        let mut store = store_anchored_at(root);
        store
            .insert_signed_block(
                root,
                gloas_block(
                    1,
                    Root::ZERO,
                    ExecutionBlockHash::ZERO,
                    ExecutionBlockHash::repeat_byte(0x22),
                ),
            )
            .unwrap();

        // The committee for slot 1 in a state at slot 1 is the window entry
        // `get_ptc` reads one epoch of slots in. Validator 3 is seated twice
        // and every other seat is validator 0.
        let mut state = test_state::with_validators_at(ForkName::Gloas, 4);
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("with_validators_at(Gloas) builds a gloas state");
        };
        inner.slot = 1;
        let mut committee = vec![0; preset::ptc_size()];
        committee[2] = 3;
        committee[7] = 3;
        let window_index = (preset::slots_per_epoch() + 1) as usize;
        inner.ptc_window[window_index] = committee.try_into().unwrap();
        store.insert_state(root, state).unwrap();
        store.set_payload_timeliness_vote(root, vec![None; preset::ptc_size()]);
        store.set_payload_data_availability_vote(root, vec![None; preset::ptc_size()]);
        store
    }

    #[test]
    fn on_payload_attestation_message_writes_every_seat_the_validator_holds() {
        let config = Config::active().with_fork_epoch(ForkName::Gloas, 0);
        let root = Root::repeat_byte(0xb1);
        let mut store = payload_attestation_store(root);

        let message = |validator_index: u64, slot: Slot| gloas::PayloadAttestationMessage {
            validator_index,
            data: gloas::PayloadAttestationData {
                beacon_block_root: root,
                slot,
                payload_present: true,
                blob_data_available: false,
            },
            signature: Default::default(),
        };
        let seats = |votes: Vec<Option<bool>>| -> Vec<(usize, bool)> {
            votes
                .into_iter()
                .enumerate()
                .filter_map(|(seat, vote)| vote.map(|vote| (seat, vote)))
                .collect()
        };

        // A vote for a slot other than the block's own changes nothing.
        on_payload_attestation_message(&mut store, &message(3, 2), true, &config).unwrap();
        assert!(seats(store.payload_timeliness_vote(&root).unwrap()).is_empty());

        // A validator outside the committee is rejected, and writes nothing.
        assert_eq!(
            failed_assertion(on_payload_attestation_message(
                &mut store,
                &message(2, 1),
                true,
                &config
            )),
            Some("len(ptc_indices) > 0")
        );
        assert!(seats(store.payload_timeliness_vote(&root).unwrap()).is_empty());

        // Both seats of validator 3 receive both answers.
        on_payload_attestation_message(&mut store, &message(3, 1), true, &config).unwrap();
        assert_eq!(
            seats(store.payload_timeliness_vote(&root).unwrap()),
            vec![(2, true), (7, true)]
        );
        assert_eq!(
            seats(store.payload_data_availability_vote(&root).unwrap()),
            vec![(2, false), (7, false)]
        );
    }

    fn payload_attestation_message(
        root: Root,
        validator_index: u64,
        slot: Slot,
    ) -> gloas::PayloadAttestationMessage {
        gloas::PayloadAttestationMessage {
            validator_index,
            data: gloas::PayloadAttestationData {
                beacon_block_root: root,
                slot,
                payload_present: true,
                blob_data_available: true,
            },
            signature: Default::default(),
        }
    }

    /// A gossip-verified vote is applied to every seat of its validator
    /// without a signature check (the zero signature here would fail one),
    /// but still only in the slot it is for, and only from a committee member.
    #[test]
    fn apply_verified_payload_attestation_skips_the_signature_but_not_the_slot() {
        let config = Config::active().with_fork_epoch(ForkName::Gloas, 0);
        let root = Root::repeat_byte(0xb1);
        let mut store = payload_attestation_store(root);
        let seated = |store: &Store| -> Vec<usize> {
            store
                .payload_timeliness_vote(&root)
                .unwrap()
                .iter()
                .enumerate()
                .filter_map(|(seat, vote)| vote.map(|_| seat))
                .collect()
        };

        // The store clock reads slot 0: a vote for slot 1 is not current yet.
        assert_eq!(
            failed_assertion(apply_verified_payload_attestation(
                &mut store,
                &payload_attestation_message(root, 3, 1),
                &config
            )),
            Some("data.slot == get_current_slot(store)")
        );
        assert!(seated(&store).is_empty());

        store
            .set_time_ms(config.slot_duration_ms)
            .expect("set the clock to slot 1");
        // A validator outside the committee still writes nothing.
        assert_eq!(
            failed_assertion(apply_verified_payload_attestation(
                &mut store,
                &payload_attestation_message(root, 2, 1),
                &config
            )),
            Some("len(ptc_indices) > 0")
        );
        apply_verified_payload_attestation(
            &mut store,
            &payload_attestation_message(root, 3, 1),
            &config,
        )
        .unwrap();
        assert_eq!(seated(&store), vec![2, 7]);

        // The unverified entry point refuses the same message: its signature
        // is not valid.
        let mut fresh = payload_attestation_store(root);
        fresh
            .set_time_ms(config.slot_duration_ms)
            .expect("set the clock to slot 1");
        assert!(
            on_payload_attestation_message(
                &mut fresh,
                &payload_attestation_message(root, 3, 1),
                false,
                &config
            )
            .is_err()
        );
    }

    /// A restarted follower holds a verified payload (restored from its table)
    /// but no payload-committee votes, which are never persisted. Both the
    /// head walk (`payload_timeliness` on the tiebreaker path) and the first
    /// child's payload attestations (`notify_ptc_messages` ends in this same
    /// vote update) read those vectors, so resume must reseed them empty.
    #[test]
    fn a_resumed_store_walks_the_head_and_takes_payload_attestations() {
        let config = Config::active().with_fork_epoch(ForkName::Gloas, 0);
        let anchor_root = Root::repeat_byte(0xb0);
        let root = Root::repeat_byte(0xb1);
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = store_anchored_at_on(backend.clone(), anchor_root);
        store
            .insert_signed_block(
                anchor_root,
                gloas_block(
                    0,
                    Root::ZERO,
                    ExecutionBlockHash::ZERO,
                    ExecutionBlockHash::ZERO,
                ),
            )
            .unwrap();
        store
            .insert_signed_block(
                root,
                gloas_block(
                    1,
                    anchor_root,
                    ExecutionBlockHash::repeat_byte(0xff),
                    ExecutionBlockHash::repeat_byte(0x22),
                ),
            )
            .unwrap();
        let mut state = test_state::with_validators_at(ForkName::Gloas, 4);
        store.insert_state(anchor_root, state.clone()).unwrap();
        let BeaconState::Gloas(inner) = &mut state else {
            unreachable!("with_validators_at(Gloas) builds a gloas state");
        };
        inner.slot = 1;
        // The state is keyed by its block's slot, which is the header's.
        inner.latest_block_header.slot = 1;
        let mut committee = vec![0; preset::ptc_size()];
        committee[2] = 3;
        let window_index = (preset::slots_per_epoch() + 1) as usize;
        inner.ptc_window[window_index] = committee.try_into().unwrap();
        store.insert_state(root, state).unwrap();
        // What `on_block` records for each gloas block, then the envelope.
        for block_root in [anchor_root, root] {
            store.set_gloas_block_timeliness(block_root, [true, true]);
            store.set_payload_timeliness_vote(block_root, vec![None; preset::ptc_size()]);
            store.set_payload_data_availability_vote(block_root, vec![None; preset::ptc_size()]);
        }
        verify_payload(&mut store, root);
        // Dropping the last handle lets the state writer finish its queue.
        drop(store);

        let mut store = Store::from_db_state(backend)
            .expect("reopen")
            .expect("populated directory");
        assert!(store.has_verified_payload(&root));

        // The slot after the block's own: the head walk asks whether the
        // verified payload is timely, which reads the votes.
        store.set_time_ms(2 * config.slot_duration_ms).unwrap();
        let committees = CommitteeCache::default();
        let walked = gloas_get_head(&store, &config, &committees)
            .expect("a resumed store must walk the head over a verified payload");
        // The actor's own path: `walk_head` with the payload links re-derived
        // (none survive a restart) and the boost and weight helpers.
        let head = get_head_node(&store, &config)
            .expect("the live head walk must succeed on a resumed store");
        assert_eq!(head.root, walked.root);
        assert_eq!(get_head(&mut store, &config).unwrap(), walked.root);
        assert_eq!(store.head_payload_status(), Some(walked.payload_status));

        let message = gloas::PayloadAttestationMessage {
            validator_index: 3,
            data: gloas::PayloadAttestationData {
                beacon_block_root: root,
                slot: 1,
                payload_present: true,
                blob_data_available: true,
            },
            signature: Default::default(),
        };
        on_payload_attestation_message(&mut store, &message, true, &config)
            .expect("the first child's attestations must find the vote vectors");
        assert_eq!(store.payload_timeliness_vote(&root).unwrap()[2], Some(true));
    }

    /// An exact gloas anchor pair, built as [`anchor_pair_with`] builds a phase0
    /// one.
    fn gloas_anchor_pair() -> (BeaconState, SignedBeaconBlock) {
        let mut state = test_state::with_validators_at(ForkName::Gloas, 1);
        let mut signed = gloas_block(
            state.slot(),
            Root::ZERO,
            ExecutionBlockHash::ZERO,
            ExecutionBlockHash::ZERO,
        );
        let SignedBeaconBlock::Gloas(inner) = &mut signed else {
            unreachable!("`gloas_block` builds a gloas signed block");
        };
        *state.latest_block_header_mut() = BeaconBlockHeader {
            slot: inner.message.slot,
            proposer_index: 0,
            parent_root: Root::ZERO,
            state_root: Root::ZERO,
            body_root: inner.message.body.hash_tree_root(),
        };
        inner.message.state_root = state.hash_tree_root();
        (state, signed)
    }

    #[test]
    fn get_forkchoice_store_seeds_a_gloas_anchor_and_leaves_an_earlier_one_alone() {
        let (state, signed) = gloas_anchor_pair();
        let anchor_root = signed.message_hash_tree_root();

        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state,
            signed,
            &Config::active().with_fork_epoch(ForkName::Gloas, 0),
        )
        .expect("a gloas anchor is accepted");
        assert_eq!(store.block_timeliness(&anchor_root), Some([true, true]));
        assert_eq!(
            store.payload_timeliness_vote(&anchor_root),
            Some(vec![None; preset::ptc_size()])
        );
        assert_eq!(
            store.payload_data_availability_vote(&anchor_root),
            Some(vec![None; preset::ptc_size()])
        );
        assert!(!store.has_verified_payload(&anchor_root));
        // A gloas block carries a bid, not a payload: nothing to cache.
        assert_eq!(store.beacon_el_block_hash(anchor_root), None);

        // Earlier forks record none of the three for their anchor.
        let (state, block) = anchor_pair();
        let anchor_root = block.message_hash_tree_root();
        let store = get_forkchoice_store(
            Arc::new(InMemoryBackend::new()),
            state,
            block,
            &Config::active(),
        )
        .unwrap();
        assert_eq!(store.block_timeliness(&anchor_root), None);
        assert_eq!(store.payload_timeliness_vote(&anchor_root), None);
        assert_eq!(store.payload_data_availability_vote(&anchor_root), None);
    }

    #[test]
    fn gloas_data_availability_is_judged_on_gloas_sidecars_only() {
        // No sidecars sampled: `all()` over an empty list holds.
        assert!(is_data_available_gloas_columns(&[], &[]).unwrap());

        // A sidecar for zero blobs is invalid.
        let empty = gloas::DataColumnSidecar::default();
        assert!(!is_data_available_gloas_columns(&[empty], &[]).unwrap());

        // One cell and one proof against no commitments: past the zero-blob
        // rule, and stopped by the length check against the bid.
        let cell = fulu::Cell::try_from(vec![0u8; preset::BYTES_PER_CELL]).unwrap();
        let one_blob = gloas::DataColumnSidecar {
            column: vec![cell].try_into().unwrap(),
            kzg_proofs: vec![KzgProof::default()].try_into().unwrap(),
            ..Default::default()
        };
        assert!(!gloas_verify_data_column_sidecar(&one_blob, &[]));
        assert!(gloas_verify_data_column_sidecar(
            &one_blob,
            &[KzgCommitment::default()]
        ));
        assert!(!is_data_available_gloas_columns(&[one_blob], &[]).unwrap());

        // Gloas evidence has no `DataAvailability` variant, so an older fork's
        // check cannot read it as its own, and each of theirs refuses the
        // other's evidence rather than reading it as available.
        let config = Config::active();
        assert!(
            is_data_available_columns(
                Root::ZERO,
                &DataAvailability::Blobs {
                    blobs: Vec::new(),
                    proofs: Vec::new(),
                },
                &config,
            )
            .is_err()
        );
        assert!(is_data_available_blobs(&[], &DataAvailability::Columns(Vec::new())).is_err());
    }

    // ------------------------------------------------------------------
    // The bottom-up head walk against the spec-literal references
    // ------------------------------------------------------------------

    /// SplitMix64: a seeded generator small enough to live in a test, so the
    /// crate needs no `rand` dependency and a failing seed reproduces.
    struct TestRng(u64);

    impl TestRng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next_u64() % bound
        }

        fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
            self.below(denominator) < numerator
        }

        fn root(&mut self) -> Root {
            let mut bytes = [0u8; 32];
            for chunk in bytes.chunks_mut(8) {
                chunk.copy_from_slice(&self.next_u64().to_le_bytes());
            }
            Root::from_slice(&bytes)
        }
    }

    const TREE_VALIDATORS: usize = 12;

    /// A random block tree over the fulu-to-gloas boundary, written straight
    /// into a store: a fulu prefix, gloas blocks whose bids make each parent
    /// status vary, some verified payloads, PTC votes of every shape, latest
    /// messages with random `payload_present`, equivocators and a boost root.
    ///
    /// Two seeds in three also move the justified checkpoint above the anchor,
    /// with each block's unrealized justification random, so that
    /// `filter_block_tree` has branches to drop once the store is far enough
    /// past them and some votes sit below the justified block. One of those
    /// two also stores blocks beside the anchor (at its slot) that the block
    /// index does not hold, as finality pruning leaves them, and some votes
    /// name them.
    struct RandomTree {
        store: Store,
        config: Config,
        roots: Vec<Root>,
        slots: Vec<Slot>,
        first_gloas_slot: Slot,
        justified_moved: bool,
    }

    fn random_tree(seed: u64, backend: Arc<dyn StorageBackend>) -> RandomTree {
        let mut rng = TestRng(seed);
        let config = Config::active().with_fork_epoch(ForkName::Gloas, 1);
        let first_gloas_slot = compute_start_slot_at_epoch(1);
        let slot_cap = 2 * preset::slots_per_epoch() - 1;
        // The anchor stays at slot 0, the finalized slot every walk stops at;
        // the first block after it jumps to just before the fork epoch, so a
        // short chain crosses the boundary.
        let anchor_slot: Slot = 0;
        let phase = seed % 3;
        let justified_moved = phase != 0;
        let prunes_index = phase == 2;

        let anchor_root = rng.root();
        let mut store = store_anchored_at_on(backend, anchor_root);
        let fulu_state = test_state::with_validators_at(ForkName::Fulu, TREE_VALIDATORS);
        let gloas_state = test_state::with_validators_at(ForkName::Gloas, TREE_VALIDATORS);
        store
            .insert_signed_block(anchor_root, fulu_block(anchor_slot, Root::ZERO))
            .unwrap();
        store.insert_state(anchor_root, fulu_state.clone()).unwrap();
        store.set_unrealized_justification(anchor_root, anchor_slot, Checkpoint::default());

        let mut roots = vec![anchor_root];
        let mut slots: Vec<Slot> = vec![anchor_slot];
        let mut hashes: Vec<Option<ExecutionBlockHash>> = vec![None];
        let mut parent_indices: Vec<usize> = vec![0];
        // The tree is built ancestors first, so a block's parent is always
        // earlier in these vectors.
        let count = 8 + rng.below(12) as usize;
        for i in 0..count {
            // Mostly extend a recent block so the tree reaches the gloas
            // epoch, and now and then add a same-slot sibling of an existing
            // block, which is what an early equivocation looks like.
            let (parent_index, slot) = if roots.len() > 1 && rng.chance(1, 4) {
                let sibling = 1 + rng.below(roots.len() as u64 - 1) as usize;
                (parent_indices[sibling], slots[sibling])
            } else {
                let recent = rng.below(roots.len().min(3) as u64) as usize;
                let parent_index = roots.len() - 1 - recent;
                let slot = if parent_index == 0 {
                    first_gloas_slot - 3 + rng.below(3)
                } else {
                    slots[parent_index] + 1 + rng.below(4)
                };
                (parent_index, slot)
            };
            if slot > slot_cap {
                continue;
            }
            let root = rng.root();
            let parent_root = roots[parent_index];
            if slot >= first_gloas_slot {
                let hash = ExecutionBlockHash::repeat_byte(1 + i as u8);
                let parent_hash = match hashes[parent_index] {
                    Some(parent_hash) if rng.chance(1, 2) => parent_hash,
                    _ => ExecutionBlockHash::repeat_byte(0xf0 + rng.below(8) as u8),
                };
                store
                    .insert_signed_block(root, gloas_block(slot, parent_root, parent_hash, hash))
                    .unwrap();
                store.insert_state(root, gloas_state.clone()).unwrap();
                if rng.chance(1, 2) {
                    verify_payload(&mut store, root);
                }
                for timely_votes in [true, false] {
                    let votes = match rng.below(4) {
                        0 => vec![None; preset::ptc_size()],
                        1 => vec![Some(true); preset::ptc_size()],
                        2 => vec![Some(false); preset::ptc_size()],
                        _ => (0..preset::ptc_size())
                            .map(|_| rng.chance(2, 3).then(|| rng.chance(1, 2)))
                            .collect(),
                    };
                    if timely_votes {
                        store.set_payload_timeliness_vote(root, votes);
                    } else {
                        store.set_payload_data_availability_vote(root, votes);
                    }
                }
                hashes.push(Some(hash));
            } else {
                store
                    .insert_signed_block(root, fulu_block(slot, parent_root))
                    .unwrap();
                store.insert_state(root, fulu_state.clone()).unwrap();
                hashes.push(None);
            }
            let unrealized_epoch = if justified_moved { rng.below(2) } else { 0 };
            store.set_unrealized_justification(
                root,
                slot,
                Checkpoint {
                    epoch: unrealized_epoch,
                    root: Root::ZERO,
                },
            );
            if rng.chance(3, 4) {
                store.set_block_timeliness(root, [rng.chance(1, 2), rng.chance(1, 2)]);
            }
            roots.push(root);
            slots.push(slot);
            parent_indices.push(parent_index);
        }

        // Justified above the anchor: the store follows the justified block's
        // own state, cached under the checkpoint so that no slot processing
        // is needed to reach it.
        if justified_moved && roots.len() > 1 {
            let pick = 1 + rng.below(roots.len() as u64 - 1) as usize;
            let justified = Checkpoint {
                epoch: 1,
                root: roots[pick],
            };
            let justified_state = store.get_state(&justified.root).unwrap().unwrap();
            store.cache_state(
                CacheKey::CheckpointState {
                    epoch: justified.epoch,
                    root: justified.root,
                },
                justified_state,
            );
            let finalized = store.beacon_finalized_checkpoint();
            update_checkpoints(&mut store, justified, finalized).unwrap();
        }

        // Blocks the store holds but the index does not: what pruning at the
        // finalized anchor leaves behind, and what a stale vote can name.
        let mut outside_index: Vec<Root> = Vec::new();
        if prunes_index {
            for _ in 0..1 + rng.below(3) {
                let root = rng.root();
                store
                    .insert_signed_block(root, fulu_block(anchor_slot, Root::ZERO))
                    .unwrap();
                store.insert_state(root, fulu_state.clone()).unwrap();
                store.delete_live_chain_entries(&[(anchor_slot, root)]);
                outside_index.push(root);
            }
        }

        for validator_index in 0..TREE_VALIDATORS as u64 {
            if rng.chance(1, 6) {
                continue;
            }
            let (root, block_slot) = if !outside_index.is_empty() && rng.chance(1, 4) {
                (
                    outside_index[rng.below(outside_index.len() as u64) as usize],
                    anchor_slot,
                )
            } else if rng.chance(1, 12) {
                (rng.root(), 0)
            } else {
                let pick = rng.below(roots.len() as u64) as usize;
                (roots[pick], slots[pick])
            };
            store.set_latest_message(
                validator_index,
                LatestMessage {
                    epoch: 0,
                    slot: block_slot + rng.below(3),
                    root,
                    payload_present: rng.chance(1, 2),
                },
            );
            if rng.chance(1, 8) {
                store.insert_equivocating_index(validator_index);
            }
        }
        if roots.len() > 1 && rng.chance(2, 3) {
            let pick = 1 + rng.below(roots.len() as u64 - 1) as usize;
            store.set_proposer_boost_root(roots[pick]);
        }

        RandomTree {
            store,
            config,
            roots,
            slots,
            first_gloas_slot,
            justified_moved,
        }
    }

    /// What the differential test saw, so it can insist it was not vacuous.
    #[derive(Default, Debug)]
    struct WalkStats {
        full_heads: usize,
        empty_heads: usize,
        boost_applied: usize,
        boost_withheld: usize,
        previous_slot_decisions: usize,
        pre_fork_weights: usize,
        branches_filtered_out: usize,
        cached_weight_tables: usize,
    }

    /// Whether `root` is `justified` or a block below it in `index`. A root
    /// `index` no longer holds, as finality pruning leaves one, is neither.
    fn descends_from_justified(
        index: &HashMap<Root, (Slot, Root)>,
        root: Root,
        justified: Root,
    ) -> bool {
        let justified_slot = index[&justified].0;
        if !index.contains_key(&root) {
            return false;
        }
        let mut cursor = root;
        while index[&cursor].0 > justified_slot {
            cursor = index[&cursor].1;
            if !index.contains_key(&cursor) {
                return false;
            }
        }
        cursor == justified
    }

    /// Runs the bottom-up walk and both references at `current_slot` and
    /// panics, naming the seed, on any disagreement.
    ///
    /// Node weights are compared only for nodes at or above `walk_bound`, which
    /// can be lower than the finalized slot: the walk weighs nothing below it
    /// (see `compute_node_weights`' bound), so those nodes read as `0` where
    /// the references count their votes. They are also compared only inside
    /// the justified subtree, the nodes the descent compares, since the walk
    /// gives no boost to a boosted block outside it.
    fn check_walk_against_references(
        seed: u64,
        tree: &mut RandomTree,
        current_slot: Slot,
        stats: &mut WalkStats,
    ) {
        let config = tree.config.clone();
        tree.store
            .set_time_ms(current_slot * config.slot_duration_ms)
            .unwrap();
        let store = &tree.store;
        let committees = store.committee_cache();
        let index = store.block_index();
        let walked = get_head_node(store, &config)
            .unwrap_or_else(|err| panic!("seed {seed} slot {current_slot}: walk failed: {err:?}"));

        // The cached weights the walk just read, against the tally they replace,
        // node for node and under the rules the walk used.
        let rules = ForkRules::of(config.fork_at_epoch(compute_epoch_at_slot(current_slot)));
        let cached = cached_node_weights(store, &index, &config, &committees, rules)
            .unwrap_or_else(|err| panic!("seed {seed} slot {current_slot}: cached: {err:?}"));
        let tallied = compute_node_weights(store, &index, &config, &committees, rules)
            .unwrap_or_else(|err| panic!("seed {seed} slot {current_slot}: tally: {err:?}"));
        assert_eq!(
            cached, tallied,
            "seed {seed} slot {current_slot}: cached weights differ from the tally"
        );
        stats.cached_weight_tables += 1;

        let justified = store.beacon_justified_checkpoint().root;
        let bound = walk_bound(store, &index).unwrap();
        let justified_subtree = tree
            .roots
            .iter()
            .filter(|&&root| descends_from_justified(&index, root, justified))
            .count();
        let kept = get_filtered_block_tree(store, &index, &config)
            .unwrap()
            .len();
        if kept < justified_subtree {
            stats.branches_filtered_out += 1;
        }

        if current_slot >= tree.first_gloas_slot {
            let reference = gloas_get_head(store, &config, &committees).unwrap_or_else(|err| {
                panic!("seed {seed} slot {current_slot}: gloas_get_head failed: {err:?}")
            });
            assert_eq!(
                walked, reference,
                "seed {seed} slot {current_slot}: head differs from gloas_get_head"
            );

            // Weights of the nodes the descent compares, the justified subtree:
            // a boost root outside it is skipped by the walk but not by
            // `gloas_get_weight`, which reaches no node inside it either way.
            let weights =
                compute_node_weights(store, &index, &config, &committees, ForkRules::Gloas)
                    .unwrap_or_else(|err| panic!("seed {seed}: weights failed: {err:?}"));
            for (&root, &slot) in tree.roots.iter().zip(&tree.slots) {
                if slot < bound || !descends_from_justified(&index, root, justified) {
                    continue;
                }
                for payload_status in [
                    PayloadStatus::Pending,
                    PayloadStatus::Empty,
                    PayloadStatus::Full,
                ] {
                    let node = ForkChoiceNode {
                        root,
                        payload_status,
                    };
                    let expected = gloas_get_weight(store, node, &config, &committees)
                        .unwrap_or_else(|err| panic!("seed {seed}: reference weight: {err:?}"));
                    assert_eq!(
                        weights.weight(node, slot),
                        expected,
                        "seed {seed} slot {current_slot}: weight of {node:?} differs"
                    );
                    if is_payload_decision_at(slot, payload_status, current_slot) {
                        stats.previous_slot_decisions += 1;
                    }
                }
            }

            match walked.payload_status {
                PayloadStatus::Full => stats.full_heads += 1,
                PayloadStatus::Empty => stats.empty_heads += 1,
                PayloadStatus::Pending => {}
            }
            if !store.proposer_boost_root().is_zero() {
                if should_apply_proposer_boost(store, &config, &committees).unwrap() {
                    stats.boost_applied += 1;
                } else {
                    stats.boost_withheld += 1;
                }
            }
        } else {
            let root = compute_head(store, &index, &config).unwrap();
            assert_eq!(
                walked,
                ForkChoiceNode {
                    root,
                    payload_status: PayloadStatus::Full,
                },
                "seed {seed} slot {current_slot}: head differs from compute_head"
            );

            // Weights too, not only the head. `compute_weights` gives the boost
            // to a chain only down to the justified block, so the comparison
            // covers the blocks at or above it that descend from it.
            let reference = compute_weights(store, &index, &config).unwrap();
            let weights =
                compute_node_weights(store, &index, &config, &committees, ForkRules::PreGloas)
                    .unwrap_or_else(|err| panic!("seed {seed}: weights failed: {err:?}"));
            for (&root, &slot) in tree.roots.iter().zip(&tree.slots) {
                if slot < bound || !descends_from_justified(&index, root, justified) {
                    continue;
                }
                let node = ForkChoiceNode {
                    root,
                    payload_status: PayloadStatus::Pending,
                };
                assert_eq!(
                    weights.weight(node, slot),
                    reference.get(&root).copied().unwrap_or_default(),
                    "seed {seed} slot {current_slot}: weight of {root:?} differs from compute_weights"
                );
                stats.pre_fork_weights += 1;
            }
        }
    }

    /// The walk agrees with the spec-literal references on random trees, for a
    /// current slot before the fork epoch (against `compute_head`, gloas blocks
    /// in the tree read as single full nodes) and after it (against
    /// `gloas_get_head`, and node by node against `gloas_get_weight`).
    #[test]
    fn the_bottom_up_walk_matches_the_spec_literal_references_on_random_trees() {
        let mut stats = WalkStats::default();
        for seed in 0..400 {
            let mut tree = random_tree(seed, Arc::new(InMemoryBackend::new()));
            let max_slot = tree.slots.iter().copied().max().unwrap();
            let first = tree.first_gloas_slot;
            let mut current_slots = vec![
                first - 1,
                max_slot.max(first),
                max_slot.max(first) + 1,
                max_slot.max(first) + 2,
                max_slot.max(first) + 5,
            ];
            if tree.justified_moved {
                // Far enough past every block that a branch whose voting
                // source is stale is dropped from the filtered tree.
                current_slots.push(first + 3 * preset::slots_per_epoch());
            }
            for current_slot in current_slots {
                check_walk_against_references(seed, &mut tree, current_slot, &mut stats);
            }
        }
        assert!(stats.full_heads > 0, "no full head was chosen: {stats:?}");
        assert!(stats.empty_heads > 0, "no empty head was chosen: {stats:?}");
        assert!(
            stats.boost_applied > 0,
            "the boost never applied: {stats:?}"
        );
        assert!(
            stats.boost_withheld > 0,
            "the boost was never withheld: {stats:?}"
        );
        assert!(
            stats.previous_slot_decisions > 0,
            "no previous-slot decision was weighed: {stats:?}"
        );
        assert!(
            stats.pre_fork_weights > 0,
            "no weight was compared before the fork: {stats:?}"
        );
        assert!(
            stats.branches_filtered_out > 0,
            "the block filter never dropped a branch: {stats:?}"
        );
        assert!(
            stats.cached_weight_tables > 0,
            "the cached weights were never compared: {stats:?}"
        );
    }

    /// What [`the_cached_weights_follow_votes_blocks_and_equivocations`] did,
    /// so it can insist it was not vacuous.
    #[derive(Default, Debug)]
    struct FollowStats {
        vote_batches: usize,
        blocks: usize,
        equivocations: usize,
        weighted_tables: usize,
        gloas_steps: usize,
        pre_gloas_steps: usize,
    }

    /// The cached weights follow the store as the node changes it, without a
    /// rebuild: after every vote batch (`update_latest_messages`), block import
    /// (`on_block`'s own insertion sequence) and equivocation
    /// (`insert_equivocating_index`), the cache equals a rebuild from the same
    /// inputs node by node and vote by vote, its weights equal the tally they
    /// replace, and the walk over them still names the spec-literal head. Under
    /// the pre-gloas rules first, then the gloas ones, which the cache switches
    /// to with one rebuild.
    #[test]
    fn the_cached_weights_follow_votes_blocks_and_equivocations() {
        let mut stats = FollowStats::default();
        let gloas_state = test_state::with_validators_at(ForkName::Gloas, TREE_VALIDATORS);
        for seed in 0..150 {
            let mut tree = random_tree(seed, Arc::new(InMemoryBackend::new()));
            let mut rng = TestRng(seed.wrapping_mul(0x5DEE_CE66D) ^ 0xA5A5);
            let config = tree.config.clone();
            let latest = tree
                .slots
                .iter()
                .copied()
                .max()
                .unwrap()
                .max(tree.first_gloas_slot);
            for current_slot in [tree.first_gloas_slot - 1, latest + 1] {
                tree.store
                    .set_time_ms(current_slot * config.slot_duration_ms)
                    .unwrap();
                let rules =
                    ForkRules::of(config.fork_at_epoch(compute_epoch_at_slot(current_slot)));
                // The first read builds the cache for these rules; every check
                // below then sees only what the steps changed incrementally.
                get_head_node(&tree.store, &config)
                    .unwrap_or_else(|err| panic!("seed {seed} slot {current_slot}: {err:?}"));

                for step in 0..10u8 {
                    let action = rng.below(4);
                    if action == 3 && rules == ForkRules::Gloas {
                        // A block, as `on_block` stores one: node, block, state,
                        // link, then the per-block records the walk reads.
                        let parents: Vec<usize> = (0..tree.roots.len())
                            .filter(|&i| tree.slots[i] < current_slot)
                            .collect();
                        let parent = parents[rng.below(parents.len() as u64) as usize];
                        let parent_root = tree.roots[parent];
                        let slot = (tree.slots[parent] + 1 + rng.below(2))
                            .min(current_slot)
                            .max(tree.first_gloas_slot);
                        let parent_hash = match tree.store.get_signed_block(&parent_root).unwrap() {
                            Some(SignedBeaconBlock::Gloas(inner)) if rng.chance(1, 2) => {
                                inner
                                    .message
                                    .body
                                    .signed_execution_payload_bid
                                    .message
                                    .block_hash
                            }
                            _ => ExecutionBlockHash::repeat_byte(0xe0 + rng.below(8) as u8),
                        };
                        let root = rng.root();
                        let block = gloas_block(
                            slot,
                            parent_root,
                            parent_hash,
                            ExecutionBlockHash::repeat_byte(0x40 + step),
                        );
                        let link = derive_payload_link(&tree.store, &block).unwrap();
                        tree.store
                            .insert_fork_choice_node(root, slot, parent_root, link);
                        tree.store.insert_signed_block(root, block).unwrap();
                        tree.store.insert_state(root, gloas_state.clone()).unwrap();
                        tree.store.set_payload_link(root, slot, link);
                        tree.store
                            .set_payload_timeliness_vote(root, vec![None; preset::ptc_size()]);
                        tree.store.set_payload_data_availability_vote(
                            root,
                            vec![None; preset::ptc_size()],
                        );
                        tree.store
                            .set_unrealized_justification(root, slot, Checkpoint::default());
                        if rng.chance(1, 2) {
                            verify_payload(&mut tree.store, root);
                        }
                        tree.roots.push(root);
                        tree.slots.push(slot);
                        stats.blocks += 1;
                    } else if action == 2 {
                        let validator = rng.below(TREE_VALIDATORS as u64);
                        tree.store.insert_equivocating_index(validator);
                        stats.equivocations += 1;
                    } else {
                        let pick = rng.below(tree.roots.len() as u64) as usize;
                        let (root, block_slot) = (tree.roots[pick], tree.slots[pick]);
                        let vote_slot = block_slot + rng.below(3);
                        let validators: Vec<ValidatorIndex> = (0..TREE_VALIDATORS as u64)
                            .filter(|_| rng.chance(1, 2))
                            .collect();
                        let data = AttestationData {
                            slot: vote_slot,
                            index: rng.below(2),
                            beacon_block_root: root,
                            source: Checkpoint::default(),
                            target: Checkpoint {
                                epoch: compute_epoch_at_slot(vote_slot),
                                root,
                            },
                        };
                        update_latest_messages(&mut tree.store, &validators, data, rules);
                        stats.vote_batches += 1;
                    }

                    let store = &tree.store;
                    let context = format!("seed {seed} slot {current_slot} step {step}");
                    let index = store.block_index();
                    store
                        .proto_array_diff_against_rebuild(&index)
                        .unwrap_or_else(|err| panic!("{context}: {err}"));
                    let committees = store.committee_cache();
                    let cached = cached_node_weights(store, &index, &config, &committees, rules)
                        .unwrap_or_else(|err| panic!("{context}: cached: {err:?}"));
                    let tallied = compute_node_weights(store, &index, &config, &committees, rules)
                        .unwrap_or_else(|err| panic!("{context}: tally: {err:?}"));
                    assert_eq!(cached, tallied, "{context}: cached weights differ");
                    if cached.weights.values().any(|&weight| weight != 0) {
                        stats.weighted_tables += 1;
                    }

                    let walked = get_head_node(store, &config)
                        .unwrap_or_else(|err| panic!("{context}: walk: {err:?}"));
                    let reference = match rules {
                        ForkRules::Gloas => gloas_get_head(store, &config, &committees)
                            .unwrap_or_else(|err| panic!("{context}: reference: {err:?}")),
                        ForkRules::PreGloas => ForkChoiceNode {
                            root: compute_head(store, &index, &config)
                                .unwrap_or_else(|err| panic!("{context}: reference: {err:?}")),
                            payload_status: PayloadStatus::Full,
                        },
                    };
                    assert_eq!(walked, reference, "{context}: head differs");
                    match rules {
                        ForkRules::Gloas => stats.gloas_steps += 1,
                        ForkRules::PreGloas => stats.pre_gloas_steps += 1,
                    }
                }
            }
        }
        assert!(stats.vote_batches > 0, "no vote batch: {stats:?}");
        assert!(stats.blocks > 0, "no block import: {stats:?}");
        assert!(stats.equivocations > 0, "no equivocation: {stats:?}");
        assert!(
            stats.weighted_tables > 0,
            "every table was empty: {stats:?}"
        );
        assert!(
            stats.gloas_steps > 0 && stats.pre_gloas_steps > 0,
            "{stats:?}"
        );
    }

    /// The snapshot the chain actor publishes after a head computation holds
    /// every block the walk weighed, parents first, with the cached weights
    /// raw (no proposer boost, which the random trees set), the payload links
    /// fork choice reads, and a FULL node exactly where the payload is
    /// verified. Each publish takes the next version.
    #[test]
    fn the_published_snapshot_carries_the_cached_weights_and_payload_nodes() {
        let mut gloas_blocks = 0;
        for seed in 0..40 {
            let mut tree = random_tree(seed, Arc::new(InMemoryBackend::new()));
            let config = tree.config.clone();
            let latest = tree.slots.iter().copied().max().unwrap();
            let current_slot = latest.max(tree.first_gloas_slot) + 1;
            tree.store
                .set_time_ms(current_slot * config.slot_duration_ms)
                .unwrap();
            let index = tree.store.block_index();
            get_head_node(&tree.store, &config)
                .unwrap_or_else(|err| panic!("seed {seed}: {err:?}"));
            assert!(
                tree.store.publish_fork_choice_snapshot(&index),
                "seed {seed}"
            );
            let snapshot = tree.store.fork_choice_snapshot().unwrap();
            assert_eq!(snapshot.blocks.len(), index.len(), "seed {seed}");

            let balances = justified_balances(&tree.store, &config).unwrap();
            let bound = walk_bound(&tree.store, &index).unwrap();
            let raw = tree
                .store
                .proto_array_weights(&index, &balances, bound, WeightRules::Gloas)
                .unwrap();
            let mut seen = std::collections::HashSet::new();
            for block in &snapshot.blocks {
                if block.parent_retained {
                    assert!(
                        seen.contains(&block.parent_root),
                        "seed {seed}: parents first"
                    );
                }
                seen.insert(block.root);
                assert_eq!(
                    block.link,
                    tree.store.payload_link(&block.root),
                    "seed {seed}"
                );
                if block.slot >= bound {
                    for status in [
                        PayloadStatus::Empty,
                        PayloadStatus::Full,
                        PayloadStatus::Pending,
                    ] {
                        let node = ForkChoiceNode {
                            root: block.root,
                            payload_status: status,
                        };
                        assert_eq!(
                            block.weights[status as usize],
                            raw.get(&node).copied().unwrap_or(0),
                            "seed {seed}: raw weight of {node:?}"
                        );
                    }
                }
                if block.is_gloas() {
                    gloas_blocks += 1;
                    assert_eq!(
                        block.payload_verified,
                        tree.store.has_verified_payload(&block.root),
                        "seed {seed}"
                    );
                    let timeliness = tree.store.payload_timeliness_vote(&block.root).unwrap();
                    let availability = tree
                        .store
                        .payload_data_availability_vote(&block.root)
                        .unwrap();
                    assert_eq!(
                        block.ptc,
                        ethlambda_storage::fork_choice_snapshot::PtcCounts::of(
                            &timeliness,
                            &availability
                        ),
                        "seed {seed}"
                    );
                } else {
                    assert!(!block.payload_verified);
                }
            }
            let version = snapshot.version;
            assert!(tree.store.publish_fork_choice_snapshot(&index));
            assert_eq!(
                tree.store.fork_choice_snapshot().unwrap().version,
                version + 1
            );
        }
        assert!(gloas_blocks > 0, "no gloas block was ever published");
    }

    /// The PTC counts the snapshot reports come from the vote vectors the
    /// fork choice's own writer fills, one entry per seat: a validator seated
    /// twice counts twice.
    #[test]
    fn ptc_counts_count_every_seat_the_writer_fills() {
        let config = Config::active().with_fork_epoch(ForkName::Gloas, 0);
        let root = Root::repeat_byte(0xb1);
        let mut store = payload_attestation_store(root);
        on_payload_attestation_message(
            &mut store,
            &payload_attestation_message(root, 3, 1),
            true,
            &config,
        )
        .unwrap();
        let counts = ethlambda_storage::fork_choice_snapshot::PtcCounts::of(
            &store.payload_timeliness_vote(&root).unwrap(),
            &store.payload_data_availability_vote(&root).unwrap(),
        );
        assert_eq!(counts.attesters, 2, "validator 3 holds seats 2 and 7");
        assert_eq!(counts.payload_present, 2);
        assert_eq!(counts.blob_data_available, 2);
    }

    /// Mainnet-sized timing of the head computation's weights: the tally
    /// (`compute_node_weights`) against the cache (`cached_node_weights`) cold
    /// (a rebuild), warm, and after one committee-sized vote batch. Ignored: a
    /// measurement, not a check. Run with
    /// `cargo test -p ethlambda-state-transition --profile release-fast --lib
    /// -- --ignored --nocapture cached_weights_timing`.
    #[test]
    #[ignore = "benchmark"]
    fn cached_weights_timing() {
        const VALIDATORS: u64 = 1_000_000;
        const CHAIN: u64 = 64;
        const RUNS: u32 = 20;
        use std::time::Instant;

        let root_of = |n: u64| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&n.to_be_bytes());
            Root::from_slice(&bytes)
        };
        let anchor = Root::repeat_byte(0xaa);
        let mut store = store_anchored_at(anchor);
        store.insert_live_chain_entry(0, anchor, Root::ZERO);
        let mut chain = vec![anchor];
        for slot in 1..=CHAIN {
            let root = root_of(slot);
            store.insert_live_chain_entry(slot, root, chain[slot as usize - 1]);
            chain.push(root);
            // A one-block fork off every eighth block.
            if slot % 8 == 0 {
                let fork = root_of(10_000 + slot);
                store.insert_live_chain_entry(slot, fork, chain[slot as usize - 1]);
            }
        }
        let checkpoint = store.beacon_justified_checkpoint();
        let increment = preset::EFFECTIVE_BALANCE_INCREMENT;
        store.insert_justified_balances(Arc::new(JustifiedBalances::new(
            checkpoint,
            vec![32 * increment; VALIDATORS as usize].into(),
            VALIDATORS * 32 * increment,
            vec![32; VALIDATORS as usize].into(),
            Box::default(),
            VALIDATORS * 32 * increment,
        )));
        let config = Config::active();
        store
            .set_time_ms((CHAIN + 1) * config.slot_duration_ms)
            .unwrap();

        // Every validator attests once over the last two epochs, committee by
        // committee: one batch per slot, each slot's validators voting for
        // that slot's block.
        let batch = |slot: u64| -> (Vec<ValidatorIndex>, LatestMessage) {
            let validators = (0..VALIDATORS).filter(|v| v % CHAIN == slot - 1).collect();
            let message = LatestMessage {
                epoch: compute_epoch_at_slot(slot),
                slot,
                root: chain[slot as usize],
                payload_present: false,
            };
            (validators, message)
        };
        for slot in 1..=CHAIN {
            let (validators, message) = batch(slot);
            store.record_latest_messages(&validators, message, |existing| {
                message.epoch > existing.epoch
            });
        }

        let index = store.block_index();
        let committees = store.committee_cache();
        let rules = ForkRules::PreGloas;
        let mean = |f: &mut dyn FnMut()| {
            let start = Instant::now();
            for _ in 0..RUNS {
                f();
            }
            start.elapsed() / RUNS
        };

        let tally = mean(&mut || {
            compute_node_weights(&store, &index, &config, &committees, rules).unwrap();
        });
        let start = Instant::now();
        let cold = cached_node_weights(&store, &index, &config, &committees, rules).unwrap();
        let rebuild = start.elapsed();
        assert_eq!(
            cold,
            compute_node_weights(&store, &index, &config, &committees, rules).unwrap()
        );
        let warm = mean(&mut || {
            cached_node_weights(&store, &index, &config, &committees, rules).unwrap();
        });

        // The next slot's committee moves its votes from the oldest block to
        // the newest: one batch, then the read that refreshes the totals.
        let (validators, mut message) = batch(1);
        message.epoch += 10;
        message.root = chain[CHAIN as usize];
        let start = Instant::now();
        store.record_latest_messages(&validators, message, |existing| {
            message.epoch > existing.epoch
        });
        let write = start.elapsed();
        let start = Instant::now();
        let after = cached_node_weights(&store, &index, &config, &committees, rules).unwrap();
        let refreshed = start.elapsed();
        assert_eq!(
            after,
            compute_node_weights(&store, &index, &config, &committees, rules).unwrap()
        );

        eprintln!(
            "validators {VALIDATORS}, blocks {}, batch {} votes\n\
             tally (compute_node_weights) mean   {tally:?}\n\
             cached, rebuild (first read, one run) {rebuild:?}\n\
             cached, warm read mean              {warm:?}\n\
             one vote batch (record_latest_messages) {write:?}\n\
             cached read after the batch         {refreshed:?}",
            index.len(),
            validators.len(),
        );
    }

    /// The specification's `filter_block_tree`, recursing once per child and
    /// finding a block's children by scanning every block in the store. The
    /// node's version walks an explicit stack and looks the children up in a
    /// parent-to-children map built once per call, so this keeps the
    /// recursive scan as the reference and checks the two agree on every
    /// random tree, at current slots where the filter keeps everything and
    /// where it drops a branch. A leaf's viability is the same question
    /// either way, so the reference asks [`is_viable_leaf`] for it and shares
    /// nothing else with the walk.
    fn filter_block_tree_by_scan(
        store: &Store,
        index: &HashMap<Root, (Slot, Root)>,
        block_root: Root,
        blocks: &mut HashMap<Root, (Slot, Root)>,
        config: &Config,
    ) -> Result<bool> {
        let entry = *index
            .get(&block_root)
            .ok_or(Error::SpecAssert("block_root in store.blocks"))?;
        let children: Vec<Root> = index
            .iter()
            .filter(|&(_, &(_, parent_root))| parent_root == block_root)
            .map(|(&root, _)| root)
            .collect();
        let viable = if children.is_empty() {
            is_viable_leaf(store, index, block_root, config)?
        } else {
            let mut any_viable = false;
            for child in children {
                if filter_block_tree_by_scan(store, index, child, blocks, config)? {
                    any_viable = true;
                }
            }
            any_viable
        };
        if viable {
            blocks.insert(block_root, entry);
        }
        Ok(viable)
    }

    #[test]
    fn the_filtered_tree_matches_the_spec_literal_children_scan_on_random_trees() {
        let mut branches_filtered_out = 0;
        for seed in 0..100 {
            let mut tree = random_tree(seed, Arc::new(InMemoryBackend::new()));
            let config = tree.config.clone();
            let max_slot = tree.slots.iter().copied().max().unwrap();
            let mut current_slots = vec![max_slot + 1];
            if tree.justified_moved {
                current_slots.push(tree.first_gloas_slot + 3 * preset::slots_per_epoch());
            }
            for current_slot in current_slots {
                tree.store
                    .set_time_ms(current_slot * config.slot_duration_ms)
                    .unwrap();
                let index = tree.store.block_index();
                let justified = tree.store.beacon_justified_checkpoint().root;

                let mut by_scan = HashMap::new();
                filter_block_tree_by_scan(&tree.store, &index, justified, &mut by_scan, &config)
                    .unwrap_or_else(|err| panic!("seed {seed}: scan reference: {err:?}"));
                let by_map = get_filtered_block_tree(&tree.store, &index, &config)
                    .unwrap_or_else(|err| panic!("seed {seed}: filtered tree: {err:?}"));

                assert_eq!(
                    by_map, by_scan,
                    "seed {seed} slot {current_slot}: filtered tree differs from the scan"
                );
                let justified_subtree = tree
                    .roots
                    .iter()
                    .filter(|&&root| descends_from_justified(&index, root, justified))
                    .count();
                if by_map.len() < justified_subtree {
                    branches_filtered_out += 1;
                }
            }
        }
        assert!(
            branches_filtered_out > 0,
            "the filter never dropped a branch, so the comparison covered only full trees"
        );
    }

    /// The head walk over a chain as deep as a long finality stall leaves
    /// below the justified block, on a thread with the stack
    /// `std::thread::spawn` gives by default, which is what the chain actor's
    /// thread runs on.
    ///
    /// A filter that recursed once per block overflowed that stack long before
    /// this depth. A stack overflow aborts the whole test binary rather than
    /// failing this test alone, so a run that loses every test at once points
    /// here.
    #[test]
    fn the_head_walk_does_not_overflow_a_default_stack_on_a_stall_deep_chain() {
        const DEPTH: u64 = 20_000;
        // `std::thread`'s documented default, unless `RUST_MIN_STACK` says
        // otherwise. Set explicitly so the environment cannot hide a
        // regression.
        const DEFAULT_THREAD_STACK: usize = 2 * 1024 * 1024;

        let walk = std::thread::Builder::new()
            .name("deep-chain-head-walk".into())
            .stack_size(DEFAULT_THREAD_STACK)
            .spawn(|| {
                let config = Config::active();
                let mut rng = TestRng(DEPTH);
                let anchor_root = rng.root();
                let mut store = store_anchored_at(anchor_root);
                store
                    .insert_signed_block(anchor_root, fulu_block(0, Root::ZERO))
                    .unwrap();
                let anchor_state = test_state::with_validators_at(ForkName::Fulu, TREE_VALIDATORS);
                store.insert_state(anchor_root, anchor_state).unwrap();
                store.set_unrealized_justification(anchor_root, 0, Checkpoint::default());

                // One chain, nothing justified or finalized past the anchor:
                // the justified block is the anchor, so the filter walks the
                // whole chain.
                let mut tip = anchor_root;
                for slot in 1..=DEPTH {
                    let root = rng.root();
                    store
                        .insert_signed_block(root, fulu_block(slot, tip))
                        .unwrap();
                    store.set_unrealized_justification(root, slot, Checkpoint::default());
                    tip = root;
                }
                for validator_index in 0..TREE_VALIDATORS as u64 {
                    let vote = LatestMessage {
                        epoch: 0,
                        slot: DEPTH,
                        root: tip,
                        payload_present: false,
                    };
                    store.set_latest_message(validator_index, vote);
                }
                // Past every block's epoch, so the leaf reads its stored
                // unrealized justification rather than a state.
                let current_slot = DEPTH + 2 * preset::slots_per_epoch();
                store
                    .set_time_ms(current_slot * config.slot_duration_ms)
                    .unwrap();

                let index = store.block_index();
                let filtered = get_filtered_block_tree(&store, &index, &config).unwrap();
                assert_eq!(
                    filtered.len(),
                    index.len(),
                    "with nothing justified past the anchor, every block is viable"
                );
                assert_eq!(get_head_node(&store, &config).unwrap().root, tip);
            })
            .unwrap();
        walk.join().unwrap();
    }

    /// A justified block whose `LiveChain` row is gone, which is what
    /// invalidating it leaves behind, fails the walk on entry with the
    /// specification's `block_root in store.blocks` assertion: the error
    /// `update_head_from_fork_choice` logs before keeping the head it has.
    ///
    /// The child is what makes the entry check the only possible source of
    /// that message. With no child the walk would ask the justified block
    /// itself, as a leaf, whether it is viable, and `get_voting_source`
    /// asserts the same words; with one, skipping the entry check would reach
    /// the child and fail its leaf check on a different assertion instead
    /// (`block_root in store.block_states`, since this store holds no
    /// states).
    #[test]
    fn the_filter_fails_on_entry_when_the_justified_block_is_gone() {
        let config = Config::active();
        let justified_root = Root::repeat_byte(1);
        let child_root = Root::repeat_byte(2);
        let mut store = store_anchored_at(justified_root);
        store
            .insert_signed_block(justified_root, block(0, Root::ZERO))
            .unwrap();
        store
            .insert_signed_block(child_root, block(1, justified_root))
            .unwrap();
        store.delete_live_chain_entries(&[(0, justified_root)]);

        let index = store.block_index();
        assert!(!index.contains_key(&justified_root));
        assert_eq!(index[&child_root], (1, justified_root));
        assert_eq!(
            failed_assertion(get_filtered_block_tree(&store, &index, &config)),
            Some("block_root in store.blocks"),
        );
    }

    /// The payload link derived lazily from the blocks is the specification's
    /// parent payload status.
    ///
    /// `random_tree` writes its blocks straight into the store instead of
    /// importing them, so this covers the derivation only; the fork-choice
    /// fixture harness checks the links `on_block` records.
    #[test]
    fn the_recorded_payload_links_match_the_specifications_parent_status() {
        for seed in 0..100 {
            let tree = random_tree(seed, Arc::new(InMemoryBackend::new()));
            for &root in &tree.roots {
                let block = tree.store.get_signed_block(&root).unwrap().unwrap();
                let link = block_payload_link(&tree.store, root).unwrap().unwrap();
                assert_eq!(link.is_gloas(), !is_pre_gloas(&block), "seed {seed}");
                if root == tree.roots[0] {
                    assert_eq!(link.parent_status(), Some(PayloadStatus::Full));
                } else {
                    assert_eq!(
                        link.parent_status(),
                        Some(get_parent_payload_status(&tree.store, &block).unwrap()),
                        "seed {seed}"
                    );
                }
                assert_eq!(tree.store.payload_link(&root), Some(link), "seed {seed}");
            }
        }
    }

    type StorageError = Box<dyn std::error::Error + Send + Sync>;

    thread_local! {
        /// Block-table reads made by the current thread. Per thread, not
        /// per backend: the store's background state writer reads the same
        /// table from its own thread at times of its choosing, and only the
        /// reads the head computation itself makes are in question.
        static BLOCK_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// A backend that counts reads of the block table, to show the head walk
    /// decodes no block once the payload links are recorded.
    struct CountingBackend {
        inner: InMemoryBackend,
    }

    struct CountingView<'a> {
        inner: Box<dyn ethlambda_storage::StorageReadView + 'a>,
    }

    impl StorageBackend for CountingBackend {
        fn begin_read(
            &self,
        ) -> std::result::Result<Box<dyn ethlambda_storage::StorageReadView + '_>, StorageError>
        {
            Ok(Box::new(CountingView {
                inner: self.inner.begin_read()?,
            }))
        }

        fn begin_write(
            &self,
        ) -> std::result::Result<
            Box<dyn ethlambda_storage::StorageWriteBatch + 'static>,
            StorageError,
        > {
            self.inner.begin_write()
        }
    }

    impl ethlambda_storage::StorageReadView for CountingView<'_> {
        // Counted in `read` rather than `get`: every value read, `get` and
        // `read_with` alike, goes through it.
        fn read(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> std::result::Result<(), StorageError>,
        ) -> std::result::Result<bool, StorageError> {
            if table == ethlambda_storage::Table::BlockHeaders {
                BLOCK_READS.with(|reads| reads.set(reads.get() + 1));
            }
            self.inner.read(table, key, read_fn)
        }

        // Forwarded rather than left to the default, which goes through
        // `read`: an existence check decodes no block, so it is not counted.
        fn contains(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
        ) -> std::result::Result<bool, StorageError> {
            self.inner.contains(table, key)
        }

        fn prefix_iterator(
            &self,
            table: ethlambda_storage::Table,
            prefix: &[u8],
        ) -> std::result::Result<
            Box<
                dyn Iterator<Item = std::result::Result<(Box<[u8]>, Box<[u8]>), StorageError>> + '_,
            >,
            StorageError,
        > {
            self.inner.prefix_iterator(table, prefix)
        }

        fn first_at_or_after(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
        ) -> std::result::Result<Option<ethlambda_storage::StorageEntry>, StorageError> {
            self.inner.first_at_or_after(table, key)
        }
    }

    /// The first head computation after a restart fills the payload links by
    /// decoding each block once; every later one decodes none, however many
    /// votes and blocks it weighs.
    ///
    /// The proposer boost stays set, and the current slot is the one after the
    /// latest block's, so the previous-slot payload decision, the tiebreaker
    /// and `should_extend_payload_with` all run. The one branch that decodes
    /// blocks is the equivocation scan under a weak previous-slot parent,
    /// rare and bounded by the candidates at one slot; a seed whose boost gate
    /// reaches it is left out of the comparison, and the test insists that
    /// enough seeds keep the boost set without reaching it.
    #[test]
    fn the_head_walk_decodes_no_block_once_the_payload_links_are_recorded() {
        let mut checked = 0;
        let mut boosted = 0;
        for seed in 0..40 {
            let backend = Arc::new(CountingBackend {
                inner: InMemoryBackend::new(),
            });
            let mut tree = random_tree(seed, backend);
            let max_slot = tree.slots.iter().copied().max().unwrap();
            let latest = max_slot.max(tree.first_gloas_slot);
            let scans = boost_gate_scans_for_equivocation(&tree);
            for (attempt, current_slot) in [latest + 1, latest + 2].into_iter().enumerate() {
                tree.store
                    .set_time_ms(current_slot * tree.config.slot_duration_ms)
                    .unwrap();

                let before = BLOCK_READS.with(|reads| reads.get());
                let first = get_head_node(&tree.store, &tree.config).unwrap();
                let after_first = BLOCK_READS.with(|reads| reads.get());
                let second = get_head_node(&tree.store, &tree.config).unwrap();
                let after_second = BLOCK_READS.with(|reads| reads.get());
                assert_eq!(first, second);
                if scans {
                    continue;
                }
                assert_eq!(
                    after_second, after_first,
                    "seed {seed} slot {current_slot}: the second head computation read a block"
                );
                if attempt == 0 && after_first > before {
                    checked += 1;
                    if !tree.store.proposer_boost_root().is_zero() {
                        boosted += 1;
                    }
                }
            }
        }
        assert!(checked > 0, "the counter never moved, so it proves nothing");
        assert!(boosted > 0, "no seed kept the boost without the scan");
    }

    /// Moves finality of `tree`'s store to a checkpoint that names its
    /// justified block: the first epoch that starts at or after that block's
    /// slot. Returns the justified checkpoint, whose root is now the finalized
    /// root too.
    fn finalize_at_justified(tree: &mut RandomTree) -> Checkpoint {
        let justified = tree.store.beacon_justified_checkpoint();
        let (justified_slot, _) = tree.store.block_index()[&justified.root];
        let finalized = Checkpoint {
            epoch: justified_slot.div_ceil(preset::slots_per_epoch()),
            root: justified.root,
        };
        let before = tree.store.beacon_finalized_checkpoint();
        update_checkpoints(&mut tree.store, justified, finalized).unwrap();
        assert_ne!(finalized, before);
        justified
    }

    /// Clears a boost root that a live node could not hold: the boosted block
    /// is a current-slot block, so it descends from the finalized block and is
    /// not that block itself.
    fn keep_only_a_live_boost(tree: &mut RandomTree, finalized_root: Root) {
        let boost_root = tree.store.proposer_boost_root();
        let index = tree.store.block_index();
        if boost_root == finalized_root
            || (!boost_root.is_zero()
                && !descends_from_justified(&index, boost_root, finalized_root))
        {
            tree.store.set_proposer_boost_root(Root::ZERO);
        }
    }

    /// The current slots the bounded walk is compared at: before the fork
    /// epoch, just after the latest block, and far enough on for the block
    /// filter to drop stale branches.
    fn comparison_slots(tree: &RandomTree) -> [Slot; 4] {
        let latest = tree
            .slots
            .iter()
            .copied()
            .max()
            .unwrap()
            .max(tree.first_gloas_slot);
        [
            tree.first_gloas_slot - 1,
            latest + 1,
            latest + 2,
            tree.first_gloas_slot + 3 * preset::slots_per_epoch(),
        ]
    }

    /// Once finality has moved, the actor's prune of the payload links below the
    /// finalized block costs the head computation nothing: it weighs only blocks
    /// at or above the bound, so it neither reads the pruned links nor derives
    /// them again by decoding. The bounded walk still names the head, and gives
    /// every node at or above the bound the weight, that the unbounded
    /// references do, with a nonzero bound.
    #[test]
    fn pruning_links_below_the_finalized_block_changes_nothing_the_head_reads() {
        let mut stats = WalkStats::default();
        let mut pruned_some = 0;
        let mut read_nothing = 0;
        for seed in 0..200 {
            let backend = Arc::new(CountingBackend {
                inner: InMemoryBackend::new(),
            });
            let mut tree = random_tree(seed, backend);
            if !tree.justified_moved {
                continue;
            }
            let justified = finalize_at_justified(&mut tree);
            keep_only_a_live_boost(&mut tree, justified.root);
            if boost_gate_scans_for_equivocation(&tree) {
                continue;
            }

            // Every block's link is recorded, as `on_block` would have.
            for &root in &tree.roots {
                block_payload_link(&tree.store, root).unwrap().unwrap();
            }
            let linked = |tree: &RandomTree| {
                tree.roots
                    .iter()
                    .filter(|&&root| tree.store.payload_link(&root).is_some())
                    .count()
            };
            let before_prune = linked(&tree);

            // The actor's own prune.
            let checkpoint = tree.store.latest_finalized().unwrap();
            ensure_payload_link(&tree.store, checkpoint.root).unwrap();
            tree.store
                .prune_beacon_payload_links(checkpoint.slot, checkpoint.root);
            assert!(
                linked(&tree) < before_prune,
                "seed {seed}: nothing was pruned"
            );
            pruned_some += 1;

            let current_slot = comparison_slots(&tree)[2];
            tree.store
                .set_time_ms(current_slot * tree.config.slot_duration_ms)
                .unwrap();
            let before = BLOCK_READS.with(|reads| reads.get());
            get_head_node(&tree.store, &tree.config).unwrap();
            let after = BLOCK_READS.with(|reads| reads.get());
            assert_eq!(after, before, "seed {seed}: a pruned link was read again");
            read_nothing += 1;

            for current_slot in comparison_slots(&tree) {
                check_walk_against_references(seed, &mut tree, current_slot, &mut stats);
            }
        }
        assert!(pruned_some > 0, "no link was pruned, so nothing was tested");
        assert!(read_nothing > 0, "no seed checked that no block was read");
        assert!(
            stats.pre_fork_weights > 0,
            "no weight was compared: {stats:?}"
        );
    }

    /// After a restart no link is recorded. Each cycle of the actor's sequence
    /// (record the finalized root's link, prune, compute the head) derives what
    /// it finds missing once, so the first cycle reads blocks and the next two
    /// read none.
    #[test]
    fn the_actors_prune_cycle_derives_links_once_after_a_restart() {
        let mut derived_first = 0;
        for seed in 0..60 {
            let backend = Arc::new(CountingBackend {
                inner: InMemoryBackend::new(),
            });
            let mut tree = random_tree(seed, backend);
            if !tree.justified_moved {
                continue;
            }
            let justified = finalize_at_justified(&mut tree);
            keep_only_a_live_boost(&mut tree, justified.root);
            if boost_gate_scans_for_equivocation(&tree) {
                continue;
            }
            let current_slot = comparison_slots(&tree)[2];
            tree.store
                .set_time_ms(current_slot * tree.config.slot_duration_ms)
                .unwrap();

            let mut reads_per_cycle = Vec::new();
            for _ in 0..3 {
                let before = BLOCK_READS.with(|reads| reads.get());
                let checkpoint = tree.store.latest_finalized().unwrap();
                ensure_payload_link(&tree.store, checkpoint.root).unwrap();
                tree.store
                    .prune_beacon_payload_links(checkpoint.slot, checkpoint.root);
                get_head_node(&tree.store, &tree.config).unwrap();
                reads_per_cycle.push(BLOCK_READS.with(|reads| reads.get()) - before);
            }
            assert_eq!(
                reads_per_cycle[1..],
                [0, 0],
                "seed {seed}: a later cycle read a block, reads {reads_per_cycle:?}"
            );
            if reads_per_cycle[0] > 0 {
                derived_first += 1;
            }
        }
        assert!(
            derived_first > 0,
            "no seed derived a link after the restart"
        );
    }

    /// Whether the boost gate of `tree`'s store reaches the equivocation scan:
    /// a boosted block whose parent is from the previous slot and weak.
    fn boost_gate_scans_for_equivocation(tree: &RandomTree) -> bool {
        let store = &tree.store;
        let boost_root = store.proposer_boost_root();
        if boost_root.is_zero() {
            return false;
        }
        let index = store.block_index();
        let (slot, parent_root) = index[&boost_root];
        if index[&parent_root].0 + 1 < slot {
            return false;
        }
        let committees = store.committee_cache();
        is_head_weak(store, parent_root, &tree.config, &committees).unwrap()
    }

    /// A gloas block whose parent the store does not hold, the anchor of a
    /// resumed directory, gets its link derived once and then recorded,
    /// although its parent status is unknown.
    #[test]
    fn the_link_of_a_gloas_block_without_its_parent_is_recorded_once() {
        let mut store = empty_store();
        let root = Root::repeat_byte(0xa1);
        let block = gloas_block(
            5,
            Root::repeat_byte(0xee),
            ExecutionBlockHash::repeat_byte(1),
            ExecutionBlockHash::repeat_byte(2),
        );
        store.insert_signed_block(root, block).unwrap();
        assert_eq!(store.payload_link(&root), None);

        let link = block_payload_link(&store, root).unwrap().unwrap();

        assert_eq!(
            link,
            BlockPayloadLink::Gloas {
                parent_status: None
            }
        );
        assert_eq!(store.payload_link(&root), Some(link));
    }

    // ---- epoch precompute ----

    use crate::beacon::block_production::{
        BlockInputs, advance_to_slot, assemble_block, empty_sync_aggregate, payload_inputs,
    };
    use crate::beacon::containers::electra;
    use crate::beacon::helpers::accessors::{
        PubkeyIndexCache, get_beacon_proposer_index, get_domain,
    };
    use crate::beacon::helpers::test_state::{sign_for, with_signing_validators_at};
    use crate::beacon::primitives::Bytes32;
    use ethlambda_types::beacon::containers::deneb::ExecutionPayload;
    use ethlambda_types::beacon::containers::electra::{BeaconBlockBody, ExecutionRequests};

    /// A fulu state at the last slot of epoch 1, the parent of every
    /// epoch-crossing block below.
    fn last_slot_parent() -> BeaconState {
        let mut state = with_signing_validators_at(crate::beacon::ForkName::Fulu, 64);
        let lookahead =
            crate::beacon::helpers::fulu::initialize_proposer_lookahead(&state).expect("lookahead");
        let sync_committee =
            crate::beacon::helpers::altair::get_next_sync_committee(&state).expect("committee");
        let BeaconState::Fulu(inner) = &mut state else {
            unreachable!("built as fulu")
        };
        inner.proposer_lookahead = lookahead.try_into().expect("lookahead length");
        inner.current_sync_committee = sync_committee.clone();
        inner.next_sync_committee = sync_committee;
        let last_slot = 2 * preset::slots_per_epoch() - 1;
        advance_to_slot(&state, last_slot, &Config::mainnet()).expect("advance")
    }

    /// A block at `slot` built on `parent` the way a proposer would, and the
    /// post-state root it commits to.
    fn block_on(parent: &BeaconState, slot: Slot) -> (SignedBeaconBlock, Root) {
        let config = Config::mainnet();
        let advanced = advance_to_slot(parent, slot, &config).expect("advance");
        let proposer = get_beacon_proposer_index(&advanced).expect("proposer");
        let epoch = get_current_epoch(&advanced);
        let domain = get_domain(&advanced, constants::DOMAIN_RANDAO, Some(epoch));
        let randao_reveal: BlsSignature = sign_for(
            proposer as usize,
            compute_signing_root(epoch.hash_tree_root(), domain),
        );
        let payload = payload_inputs(&advanced, &config).expect("payload inputs");
        let inputs = BlockInputs {
            randao_reveal,
            graffiti: Bytes32::ZERO,
            attestations: Vec::new(),
            operations: Default::default(),
            execution_payload: ExecutionPayload {
                parent_hash: payload.parent_hash,
                prev_randao: payload.prev_randao,
                timestamp: payload.timestamp,
                withdrawals: payload.withdrawals.try_into().expect("withdrawals"),
                ..BeaconBlockBody::empty().execution_payload
            },
            blob_kzg_commitments: Vec::new(),
            execution_requests: ExecutionRequests::default(),
            sync_aggregate: empty_sync_aggregate(),
        };
        let message = assemble_block(
            &advanced,
            inputs,
            &config,
            &PubkeyIndexCache::default(),
            crate::beacon::stf::block::BlockProcessingOptions::default(),
        )
        .expect("assemble");
        let state_root = message.state_root;
        let signed = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message,
            signature: BlsSignature::default(),
        });
        (signed, state_root)
    }

    fn post_state_root(
        store: &Store,
        parent: &BeaconState,
        parent_root: Root,
        block: &SignedBeaconBlock,
    ) -> Root {
        let mut state = transition_block(
            store,
            parent,
            parent_root,
            block,
            false,
            &Config::mainnet(),
            &stf::ExecutionEngine::valid(),
            stf::OwnedBlockCaches::default().caches(),
            Default::default(),
        )
        .expect("the block applies");
        state.apply_pending_mutations();
        state.hash_tree_root()
    }

    fn store_with_precompute(parent: &BeaconState, parent_root: Root, epoch: Epoch) -> Store {
        let store = empty_store();
        let precomputed =
            advance_to_epoch_start(parent, epoch, &Config::mainnet()).expect("precompute");
        store.cache_state(
            CacheKey::CheckpointState {
                epoch,
                root: parent_root,
            },
            Arc::new(precomputed),
        );
        store
    }

    /// Resuming from the precomputed state is not a different transition: the
    /// post-state is the one the inline path commits to, for a block on the
    /// boundary and for one past a skipped first slot.
    #[test]
    fn resuming_from_a_precomputed_state_gives_the_inline_post_state() {
        let parent = last_slot_parent();
        let parent_root = Root::repeat_byte(0x42);
        let epoch = 2;
        let first_slot = compute_start_slot_at_epoch(epoch);

        for slot in [first_slot, first_slot + 1, first_slot + 3] {
            let (block, committed) = block_on(&parent, slot);
            let hit_store = store_with_precompute(&parent, parent_root, epoch);
            assert!(
                precomputed_epoch_state(&hit_store, parent.slot(), parent_root, slot).is_some()
            );

            let inline = post_state_root(&empty_store(), &parent, parent_root, &block);
            let resumed = post_state_root(&hit_store, &parent, parent_root, &block);
            assert_eq!(inline, committed, "slot {slot}: inline matches the block");
            assert_eq!(resumed, inline, "slot {slot}: resumed matches inline");
        }
    }

    #[test]
    fn only_an_epoch_crossing_import_looks_for_a_precomputed_state() {
        let parent = last_slot_parent();
        let parent_root = Root::repeat_byte(0x42);
        let store = store_with_precompute(&parent, parent_root, 2);
        let first_slot = compute_start_slot_at_epoch(2);

        // Crosses: parent before the boundary, block at or after it.
        assert!(precomputed_epoch_state(&store, parent.slot(), parent_root, first_slot).is_some());
        // Same epoch as its parent: nothing to resume.
        assert!(precomputed_epoch_state(&store, first_slot, parent_root, first_slot + 1).is_none());
        // A different parent has no entry.
        assert!(
            precomputed_epoch_state(&store, parent.slot(), Root::repeat_byte(1), first_slot)
                .is_none()
        );
    }

    /// The worker's result is what `checkpoint_state` derives for the same
    /// `(epoch, root)`, which is why one cache key can serve both.
    #[test]
    fn the_precompute_equals_checkpoint_state_for_the_same_key() {
        let config = Config::mainnet();
        let parent = last_slot_parent();
        let root = Root::repeat_byte(0x42);
        let mut store = empty_store();
        store
            .insert_signed_block(root, block(parent.slot(), Root::ZERO))
            .expect("insert block");
        store
            .insert_state(root, parent.clone())
            .expect("insert state");
        let epoch = 2;

        let worker = advance_to_epoch_start(&parent, epoch, &config).expect("precompute");
        let derived =
            checkpoint_state(&store, &Checkpoint { epoch, root }, &config).expect("checkpoint");

        assert_eq!(worker.slot(), compute_start_slot_at_epoch(epoch));
        assert_eq!(worker.slot(), derived.slot());
        assert_eq!(worker.hash_tree_root(), derived.hash_tree_root());
    }

    /// A gloas state at the last slot of epoch 1, the parent of the gloas
    /// epoch-crossing cases below.
    fn gloas_last_slot_parent() -> BeaconState {
        let state = test_state::with_validators_at(crate::beacon::ForkName::Gloas, 64);
        let last_slot = 2 * preset::slots_per_epoch() - 1;
        advance_to_slot(&state, last_slot, &Config::mainnet()).expect("advance")
    }

    /// A gloas block's post-state never holds its own payload (the child applies
    /// it inside `process_block`, after `process_slots`), and the store keeps
    /// one state per root, so the precompute starts from exactly the state an
    /// import of a child would. Checked three ways for a gloas parent: the
    /// worker's result is `checkpoint_state`'s for the same key, an import
    /// finds it under that key, and advancing past a skipped first slot from it
    /// gives the state a plain `process_slots` from the parent gives.
    #[test]
    fn a_gloas_precompute_starts_from_the_state_an_import_would() {
        let config = Config::mainnet();
        let parent = gloas_last_slot_parent();
        let root = Root::repeat_byte(0x42);
        let mut store = empty_store();
        store
            .insert_signed_block(root, block(parent.slot(), Root::ZERO))
            .expect("insert block");
        store
            .insert_state(root, parent.clone())
            .expect("insert state");
        let epoch = 2;
        let first_slot = compute_start_slot_at_epoch(epoch);

        let worker = advance_to_epoch_start(&parent, epoch, &config).expect("precompute");
        let derived =
            checkpoint_state(&store, &Checkpoint { epoch, root }, &config).expect("checkpoint");
        assert_eq!(worker.fork_name(), crate::beacon::ForkName::Gloas);
        assert_eq!(worker.hash_tree_root(), derived.hash_tree_root());

        store.cache_state(CacheKey::CheckpointState { epoch, root }, Arc::new(worker));
        let stored = store
            .get_state(&root)
            .expect("get")
            .expect("the parent's own post-state");
        assert!(
            precomputed_epoch_state(&store, stored.slot(), root, first_slot).is_some(),
            "an import of a child of `root` finds the entry"
        );

        for slot in [first_slot + 1, first_slot + 3] {
            let mut resumed = (*precomputed_epoch_state(&store, stored.slot(), root, slot)
                .expect("cached"))
            .clone();
            stf::process_slots(&mut resumed, slot, &config).expect("advance the rest");
            let mut inline = (*stored).clone();
            stf::process_slots(&mut inline, slot, &config).expect("advance inline");
            resumed.apply_pending_mutations();
            inline.apply_pending_mutations();
            assert_eq!(
                resumed.hash_tree_root(),
                inline.hash_tree_root(),
                "slot {slot}"
            );
        }
    }

    /// One real column of a three-blob block, split into two entries whose
    /// lengths disagree and cancel out: two cells and proofs with one
    /// commitment, then one cell and proof with two commitments. Concatenated,
    /// that is the valid column again, so only a per-entry length check can
    /// refuse it, as c-kzg refuses either entry on its own.
    #[test]
    fn a_batch_entry_whose_lengths_disagree_is_refused_even_when_the_totals_match() {
        let index = 5;
        let mut cells = Vec::new();
        let mut commitments = Vec::new();
        let mut proofs = Vec::new();
        for seed in 1..=3u8 {
            // Canonical field elements: the top byte of each is zero.
            let blob: Vec<u8> = (0..c_kzg::BYTES_PER_BLOB)
                .map(|i| if i % 32 == 0 { 0 } else { (i as u8) ^ seed })
                .collect();
            commitments.push(kzg::blob_to_kzg_commitment(&blob).expect("commitment"));
            let (blob_cells, blob_proofs) =
                kzg::compute_cells_and_kzg_proofs(&blob).expect("cells and proofs");
            let cell: fulu::Cell =
                libssz_types::SszVector::try_from(blob_cells[index].to_bytes().to_vec())
                    .expect("exact cell size");
            cells.push(cell);
            proofs.push(blob_proofs[index]);
        }
        let whole = ColumnCells {
            index: index as u64,
            column: &cells,
            commitments: &commitments,
            proofs: &proofs,
        };
        assert!(matches!(verify_column_cells_batch(&[whole]), Ok(true)));

        let short = ColumnCells {
            index: index as u64,
            column: &cells[..2],
            commitments: &commitments[..1],
            proofs: &proofs[..2],
        };
        let long = ColumnCells {
            index: index as u64,
            column: &cells[2..],
            commitments: &commitments[1..],
            proofs: &proofs[2..],
        };
        assert!(verify_column_cells_batch(&[short, long]).is_err());
    }

    // -----------------------------------------------------------------------
    // EIP-8560: temporarily disable attester slashings
    // -----------------------------------------------------------------------

    mod eip_8560 {
        use super::*;
        use crate::beacon::block_production::{
            BlockInputs, Operations, advance_to_slot, assemble_block, empty_sync_aggregate,
            payload_inputs,
        };
        use crate::beacon::gloas_block_production::{
            GloasBlockInputs, assemble_gloas_block, gloas_payload_inputs,
            test_support as gloas_support,
        };
        use crate::beacon::helpers::accessors::{PubkeyIndexCache, get_beacon_proposer_index};
        use crate::beacon::helpers::fulu::initialize_proposer_lookahead;
        use crate::beacon::primitives::Bytes32;
        use crate::beacon::stf::block::BlockProcessingOptions;
        use ethlambda_types::beacon::containers::gloas::ExecutionRequests;

        const EIP_8560_ASSERTION: &str = "EIP-8560: len(block.body.attester_slashings) == 0";

        /// A double vote by `validator`, signed under `state`'s domain for its
        /// current epoch: an attester slashing a block built on `state` may
        /// carry.
        fn double_vote(
            state: &BeaconState,
            validator: ValidatorIndex,
        ) -> electra::AttesterSlashing {
            let epoch = get_current_epoch(state);
            let indexed = |head: u8| {
                let data = AttestationData {
                    slot: state.slot() - 1,
                    index: 0,
                    beacon_block_root: Root::repeat_byte(head),
                    source: state.current_justified_checkpoint(),
                    target: Checkpoint {
                        epoch,
                        root: Root::ZERO,
                    },
                };
                let domain =
                    accessors::get_domain(state, constants::DOMAIN_BEACON_ATTESTER, Some(epoch));
                electra::IndexedAttestation {
                    attesting_indices: vec![validator].try_into().expect("one index"),
                    data,
                    signature: test_state::sign_for(
                        validator as usize,
                        compute_signing_root(data.hash_tree_root(), domain),
                    ),
                }
            };
            electra::AttesterSlashing {
                attestation_1: indexed(1),
                attestation_2: indexed(2),
            }
        }

        /// The proposer's signature over a block with root `block_root`, under
        /// `state`'s domain.
        fn proposer_signature(
            state: &BeaconState,
            proposer: ValidatorIndex,
            block_root: Root,
        ) -> BlsSignature {
            let domain = accessors::get_domain(state, constants::DOMAIN_BEACON_PROPOSER, None);
            test_state::sign_for(proposer as usize, compute_signing_root(block_root, domain))
        }

        /// The state root an anchor block at `state`'s own slot carries: the
        /// state's root with its header's `state_root` left zero, as
        /// `process_slot` will fill it in. Clears that field first, so the
        /// header matches the block once `get_forkchoice_store` fills it.
        fn seal_anchor(state: &mut BeaconState) -> Root {
            assert_eq!(
                state.slot(),
                state.latest_block_header().slot,
                "anchor at its block's slot"
            );
            state.latest_block_header_mut().state_root = Root::ZERO;
            state.hash_tree_root()
        }

        /// A store anchored at `anchor_state` and `anchor_block`, whose header
        /// the state's `latest_block_header` must already describe, with its
        /// clock at the start of `clock_slot`.
        fn anchored_store(
            anchor_state: BeaconState,
            anchor_block: SignedBeaconBlock,
            config: &Config,
            clock_slot: Slot,
        ) -> Store {
            let mut store = get_forkchoice_store(
                Arc::new(InMemoryBackend::new()),
                anchor_state,
                anchor_block,
                config,
            )
            .expect("the anchor pair matches");
            let config = store.config();
            let time_ms = config.genesis_time_ms() + clock_slot * config.slot_duration_ms;
            store.set_time_ms(time_ms).expect("set time");
            store
        }

        /// A gloas store anchored at slot 32 (the gloas block production
        /// fixture's parent state, gloas from epoch 0) with its clock at slot
        /// 33, and a validly signed gloas child at slot 33 on the anchor's
        /// empty branch, carrying a double vote by each of `slashed`.
        fn gloas_child(slashed: &[ValidatorIndex]) -> (Config, Store, SignedBeaconBlock) {
            let config = gloas_support::config();
            let mut anchor_state = gloas_support::parent_state();
            let BeaconState::Gloas(inner) = &anchor_state else {
                unreachable!("the fixture's parent state is gloas");
            };
            let parent_bid = inner.latest_execution_payload_bid.clone();
            let anchor_body = gloas::BeaconBlockBody {
                signed_execution_payload_bid: gloas::SignedExecutionPayloadBid {
                    message: parent_bid,
                    ..Default::default()
                },
                ..Default::default()
            };
            anchor_state.latest_block_header_mut().body_root = anchor_body.hash_tree_root();
            let state_root = seal_anchor(&mut anchor_state);
            let header = anchor_state.latest_block_header().clone();
            let anchor_block = SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
                message: gloas::BeaconBlock {
                    slot: header.slot,
                    proposer_index: header.proposer_index,
                    parent_root: header.parent_root,
                    state_root,
                    body: anchor_body,
                },
                signature: Default::default(),
            });

            let state =
                advance_to_slot(&anchor_state, anchor_state.slot() + 1, &config).expect("advanced");
            let requests = ExecutionRequests::default();
            let inputs = gloas_payload_inputs(
                &state,
                false,
                &requests,
                &config,
                &PubkeyIndexCache::default(),
            )
            .expect("payload inputs");
            let attester_slashings = slashed
                .iter()
                .map(|&validator| double_vote(&state, validator))
                .collect();
            let produced = assemble_gloas_block(
                &state,
                GloasBlockInputs {
                    randao_reveal: gloas_support::randao_reveal(&state),
                    graffiti: Bytes32::ZERO,
                    attestations: Vec::new(),
                    operations: Operations {
                        attester_slashings,
                        ..Default::default()
                    },
                    payload_attestations: Vec::new(),
                    parent_execution_requests: requests,
                    execution_payload: gloas_support::payload_for(&inputs),
                    blob_kzg_commitments: Vec::new(),
                    execution_requests: ExecutionRequests::default(),
                    sync_aggregate: empty_sync_aggregate(),
                },
                &config,
                &PubkeyIndexCache::default(),
                BlockProcessingOptions::default(),
            )
            .expect("a valid gloas block");
            let signature = gloas_support::sign_block(&state, &produced.block);
            let block = SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
                message: produced.block,
                signature,
            });
            let store = anchored_store(anchor_state, anchor_block, &config, block.slot());
            (config, store, block)
        }

        /// A fulu store anchored one epoch in, gloas scheduled from epoch 2,
        /// with its clock at gloas's first slot, and a validly signed fulu
        /// child in epoch 1 carrying a double vote by validator 3: a block from
        /// before the fork, imported after it.
        fn fulu_child_imported_after_the_fork() -> (Config, Store, SignedBeaconBlock) {
            let config = Config::mainnet()
                .with_fork_epoch(ForkName::Fulu, 0)
                .with_fork_epoch(ForkName::Gloas, 2);
            let mut anchor_state = test_state::with_signing_validators_at(ForkName::Fulu, 64);
            let lookahead = initialize_proposer_lookahead(&anchor_state).expect("lookahead");
            let sync_committee =
                crate::beacon::helpers::altair::get_next_sync_committee(&anchor_state)
                    .expect("sync committee");
            let BeaconState::Fulu(inner) = &mut anchor_state else {
                unreachable!("built as fulu");
            };
            inner.proposer_lookahead = lookahead.try_into().expect("lookahead length");
            inner.current_sync_committee = sync_committee.clone();
            inner.next_sync_committee = sync_committee;
            let anchor_body = electra::BeaconBlockBody::empty();
            let slot = anchor_state.slot();
            let header = anchor_state.latest_block_header_mut();
            header.slot = slot;
            header.state_root = Root::ZERO;
            header.body_root = anchor_body.hash_tree_root();
            let state_root = seal_anchor(&mut anchor_state);
            let header = anchor_state.latest_block_header().clone();
            let anchor_block = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
                message: electra::BeaconBlock {
                    slot: header.slot,
                    proposer_index: header.proposer_index,
                    parent_root: header.parent_root,
                    state_root,
                    body: anchor_body,
                },
                signature: Default::default(),
            });

            let state = advance_to_slot(&anchor_state, slot + 1, &config).expect("advanced");
            let payload = payload_inputs(&state, &config).expect("payload inputs");
            let message = assemble_block(
                &state,
                BlockInputs {
                    randao_reveal: {
                        let proposer = get_beacon_proposer_index(&state).expect("proposer");
                        let epoch = get_current_epoch(&state);
                        let domain =
                            accessors::get_domain(&state, constants::DOMAIN_RANDAO, Some(epoch));
                        test_state::sign_for(
                            proposer as usize,
                            compute_signing_root(epoch.hash_tree_root(), domain),
                        )
                    },
                    graffiti: Bytes32::ZERO,
                    attestations: Vec::new(),
                    operations: Operations {
                        attester_slashings: vec![double_vote(&state, 3)],
                        ..Default::default()
                    },
                    execution_payload: deneb::ExecutionPayload {
                        parent_hash: payload.parent_hash,
                        prev_randao: payload.prev_randao,
                        timestamp: payload.timestamp,
                        withdrawals: payload.withdrawals.try_into().expect("withdrawals"),
                        ..electra::BeaconBlockBody::empty().execution_payload
                    },
                    blob_kzg_commitments: Vec::new(),
                    execution_requests: Default::default(),
                    sync_aggregate: empty_sync_aggregate(),
                },
                &config,
                &PubkeyIndexCache::default(),
                BlockProcessingOptions::default(),
            )
            .expect("a valid fulu block");
            let signature =
                proposer_signature(&state, message.proposer_index, message.hash_tree_root());
            let block = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock { message, signature });
            let gloas_start = compute_start_slot_at_epoch(config.gloas_fork_epoch);
            let store = anchored_store(anchor_state, anchor_block, &config, gloas_start);
            (config, store, block)
        }

        fn import(store: &mut Store, block: SignedBeaconBlock, config: &Config) -> Result<()> {
            on_block(
                store,
                block,
                config,
                &DataAvailability::NotRequired,
                &PayloadValidity::NotRequired,
                &CommitteeCache::default(),
            )
        }

        fn speculates(store: &Store, block: &SignedBeaconBlock, config: &Config) -> bool {
            speculate_transition(store, block, config, &CommitteeCache::default()).is_some()
        }

        /// The premise of every test here: the block's slot is gloas's, so
        /// EIP-8560 applies to it while enforcement is on.
        fn assert_subject(store: &Store, block: &SignedBeaconBlock) {
            assert!(store.eip_8560_applies(compute_epoch_at_slot(block.slot())));
        }

        /// A gloas block without attester slashings imports as ever with
        /// enforcement on.
        #[test]
        fn a_gloas_block_without_attester_slashings_imports() {
            let (config, mut store, block) = gloas_child(&[]);
            assert!(store.enforce_eip_8560(), "on by default");
            assert_subject(&store, &block);
            let root = block.message_hash_tree_root();
            assert!(speculates(&store, &block, &config));
            import(&mut store, block, &config).expect("imports");
            assert!(store.has_state(&root).expect("get"));
        }

        /// A gloas block carrying an attester slashing fails `on_block` on
        /// EIP-8560's assertion, before any state is read or transitioned,
        /// leaves nothing behind, and is not speculated on either. Once
        /// enforcement is off, the very block that failed imports: nothing
        /// about the refusal was remembered.
        #[test]
        fn a_gloas_block_carrying_an_attester_slashing_fails_until_enforcement_is_off() {
            let (config, mut store, block) = gloas_child(&[3]);
            assert_subject(&store, &block);
            assert!(block.has_attester_slashings());
            let root = block.message_hash_tree_root();

            assert!(!speculates(&store, &block, &config));
            assert_eq!(
                failed_assertion(import(&mut store, block.clone(), &config)),
                Some(EIP_8560_ASSERTION)
            );
            assert!(!store.has_state(&root).expect("get"));
            assert!(!store.block_index().contains_key(&root));
            assert!(store.equivocating_indices().is_empty());

            store.set_enforce_eip_8560(false);
            assert!(!store.eip_8560_applies(compute_epoch_at_slot(block.slot())));
            assert!(speculates(&store, &block, &config));
            import(&mut store, block, &config).expect("imports with enforcement off");
            assert!(store.has_state(&root).expect("get"));
        }

        /// A block from before `GLOAS_FORK_EPOCH` is never subject to
        /// EIP-8560, whenever it is imported: a fulu block carrying an
        /// attester slashing imports while the store's clock is already in
        /// gloas, where an attester slashing on its own would be ignored.
        #[test]
        fn a_pre_gloas_block_carrying_an_attester_slashing_imports_after_the_fork() {
            let (config, mut store, block) = fulu_child_imported_after_the_fork();
            assert!(block.has_attester_slashings());
            assert!(
                store.eip_8560_applies(get_current_store_epoch(&store, &config)),
                "the premise: the store's clock is past GLOAS_FORK_EPOCH"
            );
            assert!(!store.eip_8560_applies(compute_epoch_at_slot(block.slot())));
            let root = block.message_hash_tree_root();
            assert!(speculates(&store, &block, &config));
            import(&mut store, block, &config).expect("a pre-gloas block imports");
            assert!(store.has_state(&root).expect("get"));
        }
    }

    // -----------------------------------------------------------------------
    // Weak subjectivity checkpoint
    // -----------------------------------------------------------------------

    /// The epoch the weak subjectivity tests hold the chain to: the one after
    /// [`ws_chain_store`]'s anchor epoch, so not finalized by the anchor.
    const WS_EPOCH: Epoch = 2;

    /// [`WS_EPOCH`]'s first slot.
    fn ws_slot() -> Slot {
        WS_EPOCH * preset::slots_per_epoch()
    }

    /// Sets the store's clock to the start of `slot`.
    fn set_clock(store: &mut Store, slot: Slot, config: &Config) {
        store
            .set_time_ms(seconds_to_milliseconds(config.seconds_per_slot * slot))
            .expect("set time");
    }

    /// A one-validator store anchored at epoch 1's first slot, with its clock
    /// at the last slot of [`WS_EPOCH`], plus the anchor's state and root to
    /// build on. Every leaf the tests below build keeps a voting source recent
    /// enough at that clock, so only the weak subjectivity checkpoint can make
    /// one unviable.
    fn ws_chain_store(backend: Arc<dyn StorageBackend>) -> (Config, Store, BeaconState, Root) {
        let config = Config::active();
        let (anchor_state, anchor_block) = anchor_pair_with(1);
        assert_eq!(get_current_epoch(&anchor_state) + 1, WS_EPOCH);
        let anchor_root = anchor_block.message_hash_tree_root();
        let mut store = get_forkchoice_store(backend, anchor_state.clone(), anchor_block, &config)
            .expect("the anchor pair matches");
        set_clock(
            &mut store,
            ws_slot() + preset::slots_per_epoch() - 1,
            &config,
        );
        (config, store, anchor_state, anchor_root)
    }

    /// A validly signed child of `parent_root` at `slot`, built over
    /// `parent_state` (that block's post-state), with its own post-state, the
    /// parent state of the next. The one validator of [`ws_chain_store`]'s
    /// registry proposes every block, so `graffiti` is what tells two children
    /// at one slot apart.
    fn signed_child(
        parent_state: &BeaconState,
        parent_root: Root,
        slot: Slot,
        graffiti: u8,
        config: &Config,
    ) -> (SignedBeaconBlock, BeaconState) {
        let mut probe_state = parent_state.clone();
        stf::process_slots(&mut probe_state, slot, config).expect("process_slots");
        let proposer_index =
            accessors::get_beacon_proposer_index(&probe_state).expect("get_beacon_proposer_index");
        let proposer_key = test_state::secret_key_for(proposer_index as usize);
        let proposer_domain =
            accessors::get_domain(&probe_state, constants::DOMAIN_BEACON_PROPOSER, None);
        let randao_domain = accessors::get_domain(&probe_state, constants::DOMAIN_RANDAO, None);
        let randao_epoch = get_current_epoch(&probe_state);
        let randao_reveal = BlsSignature(
            proposer_key
                .sign(
                    compute_signing_root(randao_epoch.hash_tree_root(), randao_domain).as_slice(),
                    bls::DST,
                    &[],
                )
                .to_bytes(),
        );

        let mut draft = block(slot, parent_root);
        let SignedBeaconBlock::Phase0(inner) = &mut draft else {
            unreachable!("`block` builds a phase0 signed block");
        };
        inner.message.proposer_index = proposer_index;
        inner.message.body.randao_reveal = randao_reveal;
        inner.message.body.graffiti = Root::repeat_byte(graffiti);

        let mut post_state = parent_state.clone();
        stf::state_transition(
            &mut post_state,
            &draft,
            false,
            config,
            &stf::ExecutionEngine::valid(),
            stf::OwnedBlockCaches::default().caches(),
        )
        .expect("the drafted block must transition cleanly");
        let state_root = post_state.hash_tree_root();

        let SignedBeaconBlock::Phase0(inner) = &mut draft else {
            unreachable!("still phase0");
        };
        inner.message.state_root = state_root;
        let signing_root = compute_signing_root(draft.message_hash_tree_root(), proposer_domain);
        let SignedBeaconBlock::Phase0(inner) = &mut draft else {
            unreachable!("still phase0");
        };
        inner.signature = BlsSignature(
            proposer_key
                .sign(signing_root.as_slice(), bls::DST, &[])
                .to_bytes(),
        );
        (draft, post_state)
    }

    /// [`on_block`] with nothing to ask the execution client or the column
    /// sidecars about.
    fn import(store: &mut Store, block: &SignedBeaconBlock, config: &Config) -> Result<()> {
        on_block(
            store,
            block.clone(),
            config,
            &DataAvailability::NotRequired,
            &PayloadValidity::NotRequired,
            &CommitteeCache::default(),
        )
    }

    /// Every row of every table of `backend`, to tell that a call wrote nothing.
    fn every_row(
        backend: &Arc<dyn StorageBackend>,
    ) -> Vec<(ethlambda_storage::Table, ethlambda_storage::StorageEntry)> {
        let view = backend.begin_read().unwrap();
        ethlambda_storage::ALL_TABLES
            .into_iter()
            .flat_map(|table| {
                view.prefix_iterator(table, &[])
                    .unwrap()
                    .map(|entry| (table, entry.unwrap()))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Writes `value` over a row of `table`, or deletes the row for `None`,
    /// behind the store's back.
    fn damage(
        backend: &Arc<dyn StorageBackend>,
        table: ethlambda_storage::Table,
        key: &[u8],
        value: Option<Vec<u8>>,
    ) {
        assert!(
            backend.begin_read().unwrap().contains(table, key).unwrap(),
            "{table:?} has the row to damage"
        );
        let mut batch = backend.begin_write().unwrap();
        match value {
            Some(value) => batch.put_batch(table, vec![(key.to_vec(), value)]).unwrap(),
            None => batch.delete_batch(table, vec![key.to_vec()]).unwrap(),
        }
        batch.commit().unwrap();
    }

    /// The store clock, the head and the checkpoints are metadata rows fork
    /// choice and block import run on. One that does not decode, or is gone,
    /// fails the head, the speculated transition and the import that read it,
    /// with an error rather than a panic. The import reads all six back before
    /// it writes anything, the head and the unrealized pair included, which
    /// only its last steps use: the refused block leaves no row, and imports
    /// once the row is whole.
    #[test]
    fn a_metadata_row_that_does_not_read_fails_the_head_and_the_import() {
        use ethlambda_storage::Table;

        const UNREADABLE: &str = "store.time and store's checkpoints read back";
        let committees = CommitteeCache::default();
        for (row, read_by_the_head) in [
            ("time", true),
            ("head", false),
            ("latest_justified", true),
            ("latest_finalized", true),
            ("beacon_unrealized_justified", false),
            ("beacon_unrealized_finalized", false),
        ] {
            for value in [Some(vec![0xab, 0xcd]), None] {
                let case = format!("{row}: {value:?}");
                let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
                let (config, store, anchor_state, anchor_root) = ws_chain_store(backend.clone());
                // Joins the state writer, so nothing is still being written.
                drop(store);
                let mut store = resume(backend.clone());
                let slot = preset::slots_per_epoch() + 1;
                let (block, _) = signed_child(&anchor_state, anchor_root, slot, 0xa1, &config);
                let root = block.message_hash_tree_root();
                let whole = backend
                    .begin_read()
                    .unwrap()
                    .get(Table::Metadata, row.as_bytes())
                    .unwrap();
                damage(&backend, Table::Metadata, row.as_bytes(), value);
                let before = every_row(&backend);

                let head = get_head_node(&store, &config);
                if read_by_the_head {
                    assert!(
                        matches!(head, Err(Error::SpecAssert(what)) if what == UNREADABLE),
                        "{case}: {head:?}"
                    );
                } else {
                    assert_eq!(head.expect("the head reads neither").root, anchor_root);
                }
                if matches!(row, "time" | "latest_finalized") {
                    assert!(speculate_transition(&store, &block, &config, &committees).is_none());
                }
                let imported = import(&mut store, &block, &config);
                assert!(
                    matches!(imported, Err(Error::SpecAssert(what)) if what == UNREADABLE),
                    "{case}: {imported:?}"
                );
                assert!(!store.has_block(&root), "{case}");
                assert!(!store.has_state(&root).unwrap(), "{case}");
                assert!(every_row(&backend) == before, "{case}: nothing is written");

                let mut batch = backend.begin_write().unwrap();
                let whole = (row.as_bytes().to_vec(), whole.expect("the row was there"));
                batch.put_batch(Table::Metadata, vec![whole]).unwrap();
                batch.commit().unwrap();
                import(&mut store, &block, &config).expect("the row is whole again");
            }
        }
    }

    /// The head is recorded with the canonical index change it brings, found
    /// by walking the block rows of both branches. A row there that does not
    /// decode fails the head computation, rather than panicking, and leaves
    /// the recorded head and the index as they were. The row is damaged after
    /// the directory is reopened, which reads it whole.
    #[test]
    fn a_head_move_over_a_damaged_block_row_leaves_the_head() {
        use ethlambda_storage::Table;

        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let (config, mut store, anchor_state, anchor_root) = ws_chain_store(backend.clone());
        let slot = preset::slots_per_epoch() + 1;
        let (a1, a1_state) = signed_child(&anchor_state, anchor_root, slot, 0xa1, &config);
        let a1_root = a1.message_hash_tree_root();
        let (a2, _) = signed_child(&a1_state, a1_root, slot + 1, 0xa2, &config);
        let (b1, _) = signed_child(&anchor_state, anchor_root, slot, 0xb1, &config);
        let b1_root = b1.message_hash_tree_root();
        for block in [&a1, &a2, &b1] {
            import(&mut store, block, &config).expect("valid");
        }
        let vote_for = |root, slot| LatestMessage {
            epoch: WS_EPOCH,
            slot,
            root,
            payload_present: false,
        };
        store.set_latest_message(0, vote_for(a2.message_hash_tree_root(), slot + 1));
        let head = get_head(&mut store, &config).expect("a head");
        assert_eq!(head, a2.message_hash_tree_root());

        drop(store);
        let mut store = resume(backend.clone());
        store.set_latest_message(0, vote_for(b1_root, slot + 2));
        damage(
            &backend,
            Table::BlockHeaders,
            &a1_root.0,
            Some(vec![0xab, 0xcd]),
        );
        let before = every_row(&backend);
        assert_eq!(
            get_head_node(&store, &config).expect("a head").root,
            b1_root
        );
        let moved = get_head(&mut store, &config);
        assert!(
            matches!(
                moved,
                Err(Error::SpecAssert("store records its head and checkpoints"))
            ),
            "{moved:?}"
        );
        assert_eq!(store.head().unwrap(), head);
        assert!(every_row(&backend) == before, "nothing is written");
    }

    /// An epoch's first tick moves the store's checkpoints up to the
    /// unrealized ones, and has no error to return. An unrealized row that
    /// does not decode leaves them where they were, rather than panicking,
    /// and the clock moves on.
    #[test]
    fn an_epoch_tick_over_a_damaged_checkpoint_row_leaves_the_checkpoints() {
        use ethlambda_storage::Table;

        for row in ["beacon_unrealized_justified", "beacon_unrealized_finalized"] {
            let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
            let (config, mut store, _, anchor_root) = ws_chain_store(backend.clone());
            let pulled_up = Checkpoint {
                epoch: WS_EPOCH,
                root: anchor_root,
            };
            store.set_beacon_unrealized_checkpoints(Some(pulled_up), None);
            let justified = store.beacon_justified_checkpoint();
            assert_ne!(justified, pulled_up);
            damage(&backend, Table::Metadata, row.as_bytes(), Some(vec![0xab]));

            let next_epoch = ws_slot() + preset::slots_per_epoch();
            on_tick(&mut store, config.seconds_per_slot * next_epoch, &config);
            assert_eq!(get_current_slot(&store, &config), next_epoch, "{row}");
            assert_eq!(store.beacon_justified_checkpoint(), justified, "{row}");
        }
    }

    /// Whether a block's payload was timely, available, verified or valid
    /// starts with the block's fork, read off its row after a restart. A row
    /// that does not decode is an error to each question fork choice and gossip
    /// ask, never a panic.
    #[test]
    fn a_payload_question_about_a_damaged_block_is_an_error() {
        use ethlambda_storage::Table;

        let config = Config::active().with_fork_epoch(ForkName::Gloas, 0);
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let (anchor_state, anchor_block) = anchor_pair();
        let slot = anchor_state.slot() + 1;
        let anchor_root = anchor_block.message_hash_tree_root();
        let mut store =
            get_forkchoice_store(backend.clone(), anchor_state.clone(), anchor_block, &config)
                .expect("the pair matches");
        let a = import_unchecked(
            &mut store,
            block(slot, anchor_root),
            post_state_over(&anchor_state, anchor_root),
            &config,
        );
        drop(store);
        let reopened = resume(backend.clone());
        damage(&backend, Table::BlockHeaders, &a.0, Some(vec![0xab, 0xcd]));
        for answer in [
            payload_timeliness(&reopened, a, true),
            payload_data_availability(&reopened, a, true),
            is_payload_verified(&reopened, a),
            is_proposer_equivocation(&reopened, &reopened.block_index(), a),
            is_previous_slot_payload_decision(
                &reopened,
                ForkChoiceNode {
                    root: a,
                    payload_status: PayloadStatus::Full,
                },
                &config,
            ),
            block_payload_status(&reopened, a).map(|status| status == PayloadStatusEnum::Valid),
        ] {
            assert!(
                matches!(
                    answer,
                    Err(Error::SpecAssert("store.blocks[root] reads back"))
                ),
                "{answer:?}"
            );
        }
    }

    /// The rows a write batch put, by table and key.
    type PutRows = Vec<(ethlambda_storage::Table, Vec<u8>)>;

    /// `inner`, recording the rows each write batch commits, to tell what went
    /// to disk together.
    struct RecordedWrites {
        inner: InMemoryBackend,
        committed: Arc<std::sync::Mutex<Vec<PutRows>>>,
    }

    impl RecordedWrites {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: InMemoryBackend::new(),
                committed: Default::default(),
            })
        }

        /// The batches committed so far, each with the rows it put.
        fn committed(&self) -> Vec<PutRows> {
            self.committed.lock().unwrap().clone()
        }
    }

    type BackendResult<T> =
        std::result::Result<T, Box<dyn std::error::Error + Send + Sync + 'static>>;

    impl StorageBackend for RecordedWrites {
        fn begin_read(&self) -> BackendResult<Box<dyn ethlambda_storage::StorageReadView + '_>> {
            self.inner.begin_read()
        }

        fn begin_write(
            &self,
        ) -> BackendResult<Box<dyn ethlambda_storage::StorageWriteBatch + 'static>> {
            Ok(Box::new(RecordedBatch {
                inner: self.inner.begin_write()?,
                put: Vec::new(),
                committed: Arc::clone(&self.committed),
            }))
        }
    }

    struct RecordedBatch {
        inner: Box<dyn ethlambda_storage::StorageWriteBatch>,
        put: PutRows,
        committed: Arc<std::sync::Mutex<Vec<PutRows>>>,
    }

    impl ethlambda_storage::StorageWriteBatch for RecordedBatch {
        fn put_batch(
            &mut self,
            table: ethlambda_storage::Table,
            batch: Vec<(Vec<u8>, Vec<u8>)>,
        ) -> BackendResult<()> {
            self.put
                .extend(batch.iter().map(|(key, _)| (table, key.clone())));
            self.inner.put_batch(table, batch)
        }

        fn delete_batch(
            &mut self,
            table: ethlambda_storage::Table,
            keys: Vec<Vec<u8>>,
        ) -> BackendResult<()> {
            self.inner.delete_batch(table, keys)
        }

        fn delete_range(
            &mut self,
            table: ethlambda_storage::Table,
            from: &[u8],
            to: &[u8],
        ) -> BackendResult<()> {
            self.inner.delete_range(table, from, to)
        }

        fn commit(self: Box<Self>) -> BackendResult<()> {
            self.inner.commit()?;
            self.committed.lock().unwrap().push(self.put);
            Ok(())
        }
    }

    /// The store is created in one batch: the anchor's block, its state, whole,
    /// and every metadata row, the clock and the unrealized checkpoints
    /// included, which used to follow it in batches of their own. So a crash
    /// leaves no directory whose checkpoints name a block or a state that is
    /// not there.
    #[test]
    fn the_anchor_reaches_the_store_in_one_batch() {
        use ethlambda_storage::Table;

        let config = Config::active();
        let (anchor_state, anchor_block) = anchor_pair();
        let anchor_root = anchor_block.message_hash_tree_root();
        let backend = RecordedWrites::new();
        let store = get_forkchoice_store(backend.clone(), anchor_state, anchor_block, &config)
            .expect("the pair matches");
        // Joins the state writer, so nothing is still being written.
        drop(store);

        let committed = backend.committed();
        assert_eq!(committed.len(), 1, "one batch: {committed:?}");
        for row in ["time", "head", "latest_justified", "latest_finalized"]
            .into_iter()
            .chain(["beacon_unrealized_justified", "beacon_unrealized_finalized"])
        {
            assert!(
                committed[0].contains(&(Table::Metadata, row.as_bytes().to_vec())),
                "{row}"
            );
        }
        for table in [Table::BlockHeaders, Table::BeaconUnrealizedJustifications] {
            assert!(committed[0].contains(&(table, anchor_root.0.to_vec())));
        }
        for table in [Table::LiveChain, Table::BlockRoots, Table::States] {
            assert!(
                committed[0].iter().any(|(put, _)| *put == table),
                "{table:?}"
            );
        }
        resume(backend);
    }

    /// A store on an anchor at epoch 1's first slot whose state's own justified
    /// and finalized checkpoints are `claimed`, and a valid child of the anchor
    /// in the same epoch, whose import moves the store to them.
    fn store_and_child_claiming(
        backend: Arc<dyn StorageBackend>,
        claimed: Checkpoint,
    ) -> (Config, Store, SignedBeaconBlock) {
        let config = Config::active();
        let mut state = test_state::with_validators(1);
        *state.current_justified_checkpoint_mut() = claimed;
        *state.finalized_checkpoint_mut() = claimed;
        state.apply_pending_mutations();
        let (anchor_state, anchor_block) = anchor_pair_from(state);
        let anchor_root = anchor_block.message_hash_tree_root();
        let mut store = get_forkchoice_store(backend, anchor_state.clone(), anchor_block, &config)
            .expect("the anchor pair matches");
        let slot = anchor_state.slot() + 1;
        set_clock(&mut store, slot, &config);
        let (child, _) = signed_child(&anchor_state, anchor_root, slot, 0xa1, &config);
        (config, store, child)
    }

    /// Whatever can refuse a block refuses it before any of it is written: a
    /// block that would finalize one this store does not hold, or bring a
    /// checkpoint at an epoch with no first slot, leaves every row as it was,
    /// fork choice without it, and the checkpoints where they were. Both used
    /// to fail the import once the block was stored.
    #[test]
    fn a_refused_import_leaves_no_block_behind() {
        for (case, epoch) in [
            ("finalizes an absent block", WS_EPOCH),
            ("an epoch with no first slot", u64::MAX / 2),
        ] {
            let recorded = RecordedWrites::new();
            let backend: Arc<dyn StorageBackend> = recorded.clone();
            let claimed = Checkpoint {
                epoch,
                root: Root::repeat_byte(0x77),
            };
            let (config, store, child) = store_and_child_claiming(backend.clone(), claimed);
            // Joins the state writer, so nothing is still being written.
            drop(store);
            let mut store = resume(backend.clone());
            let checkpoints = (
                store.beacon_justified_checkpoint(),
                store.beacon_finalized_checkpoint(),
            );
            let before = (recorded.committed().len(), every_row(&backend));

            let imported = import(&mut store, &child, &config);
            assert!(
                matches!(
                    imported,
                    Err(Error::SpecAssert("store records its head and checkpoints"))
                ),
                "{case}: {imported:?}"
            );
            let root = child.message_hash_tree_root();
            assert!(!store.has_block(&root), "{case}");
            assert!(!store.has_state(&root).unwrap(), "{case}");
            assert_eq!(store.unrealized_justification(&root), None, "{case}");
            assert_eq!(store.payload_link(&root), None, "{case}");
            assert_eq!(
                (
                    store.beacon_justified_checkpoint(),
                    store.beacon_finalized_checkpoint(),
                ),
                checkpoints,
                "{case}"
            );
            drop(store);
            assert!(
                (recorded.committed().len(), every_row(&backend)) == before,
                "{case}: no batch is written"
            );
        }
    }

    /// An import writes the checkpoints its block moves in the batch that
    /// stores the block, with the block's unrealized justification, and in no
    /// other: a crash after it leaves none of them behind the block.
    #[test]
    fn an_import_writes_its_checkpoints_with_its_block() {
        use ethlambda_storage::Table;

        let backend = RecordedWrites::new();
        let moved = Checkpoint {
            epoch: WS_EPOCH,
            root: Root::repeat_byte(0x77),
        };
        let (config, mut store, child) = store_and_child_claiming(backend.clone(), moved);
        store
            .insert_signed_block(moved.root, block(1, Root::ZERO))
            .unwrap();
        let before = backend.committed().len();
        import(&mut store, &child, &config).expect("the finalized block is here");
        assert_eq!(store.beacon_justified_checkpoint(), moved);
        assert_eq!(store.beacon_finalized_checkpoint(), moved);
        drop(store);

        let root = child.message_hash_tree_root();
        let committed = backend.committed().split_off(before);
        let checkpoint_rows = [
            "latest_justified",
            "latest_finalized",
            "beacon_unrealized_justified",
            "beacon_unrealized_finalized",
        ]
        .map(|row| (Table::Metadata, row.as_bytes().to_vec()));
        let with_block: Vec<_> = committed
            .iter()
            .filter(|rows| rows.contains(&(Table::BlockHeaders, root.0.to_vec())))
            .collect();
        assert_eq!(with_block.len(), 1);
        for row in &checkpoint_rows {
            let batches = committed.iter().filter(|rows| rows.contains(row)).count();
            assert_eq!(batches, 1, "{row:?} is written once");
            assert!(with_block[0].contains(row), "{row:?} goes with the block");
        }
        assert!(with_block[0].contains(&(Table::BeaconUnrealizedJustifications, root.0.to_vec())));
    }

    /// The checkpoints an import writes at once are the ones the
    /// specification's separate steps would leave: its post-state's applied
    /// first, then, for a block from an earlier epoch, the pulled-up ones over
    /// them, each only ever to a later epoch.
    #[test]
    fn an_import_moves_its_checkpoints_as_its_steps_would_one_by_one() {
        let root = Root::repeat_byte;
        let at = |epoch: Epoch, byte: u8| Checkpoint {
            epoch,
            root: root(byte),
        };
        let epochs = [0, 1, 2, 3];
        for realize in [false, true] {
            for post in epochs.iter().flat_map(|&j| epochs.map(|f| (j, f))) {
                for pulled in epochs.iter().flat_map(|&j| epochs.map(|f| (j, f))) {
                    let post_state = (at(post.0, 0x1), at(post.1, 0x2));
                    let pulled_up = (at(pulled.0, 0x3), at(pulled.1, 0x4));
                    let mut store = store_anchored_at(root(0xa));
                    store
                        .insert_signed_block(root(0xa), block(0, Root::ZERO))
                        .unwrap();
                    for byte in 1..=4 {
                        store
                            .insert_signed_block(root(byte), block(1, root(0xa)))
                            .unwrap();
                    }
                    let moves =
                        imported_checkpoint_moves(&store, post_state, pulled_up, realize).unwrap();

                    update_checkpoints(&mut store, post_state.0, post_state.1).unwrap();
                    update_unrealized_checkpoints(&mut store, pulled_up.0, pulled_up.1).unwrap();
                    if realize {
                        update_checkpoints(&mut store, pulled_up.0, pulled_up.1).unwrap();
                    }
                    let case = format!("post {post:?}, pulled up {pulled:?}, realize {realize}");
                    let start = at(0, 0xa);
                    let zero = Checkpoint::default();
                    for (moved, held, after) in [
                        (moves.justified, start, store.beacon_justified_checkpoint()),
                        (moves.finalized, start, store.beacon_finalized_checkpoint()),
                        (
                            moves.unrealized_justified,
                            zero,
                            store.beacon_unrealized_justified_checkpoint(),
                        ),
                        (
                            moves.unrealized_finalized,
                            zero,
                            store.beacon_unrealized_finalized_checkpoint(),
                        ),
                    ] {
                        assert_eq!(moved.unwrap_or(held), after, "{case}");
                    }
                }
            }
        }
    }

    /// The batches committed since the first `before`, by whether they hold a
    /// state, which the state writer stores in one of its own.
    fn batches_since(backend: &RecordedWrites, before: usize) -> (Vec<PutRows>, Vec<PutRows>) {
        use ethlambda_storage::Table;

        backend
            .committed()
            .split_off(before)
            .into_iter()
            .partition(|rows| {
                !rows
                    .iter()
                    .any(|(table, _)| matches!(table, Table::States | Table::StateDiffs))
            })
    }

    /// A block the execution client has not vouched for goes to disk with its
    /// optimistic marker in one batch, beside its state's: a stop right after it
    /// leaves a directory that reopens with the block `NOT_VALIDATED`, where it
    /// used to reopen with one that read as `VALID`. The next `VALID` clears it.
    #[test]
    fn an_optimistic_import_reaches_the_store_in_one_batch() {
        let backend = RecordedWrites::new();
        let (config, mut store, anchor_state, anchor_root) = ws_chain_store(backend.clone());
        let slot = preset::slots_per_epoch() + 1;
        let (block, _) = signed_child(&anchor_state, anchor_root, slot, 0xa1, &config);
        let root = block.message_hash_tree_root();
        let before = backend.committed().len();
        on_block(
            &mut store,
            block,
            &config,
            &DataAvailability::NotRequired,
            &PayloadValidity::Optimistic,
            &CommitteeCache::default(),
        )
        .expect("valid");
        assert!(store.is_beacon_optimistic(root));
        // Joins the state writer, so nothing is still being written.
        drop(store);

        let (with_block, with_state) = batches_since(&backend, before);
        assert_eq!(
            (with_block.len(), with_state.len()),
            (1, 1),
            "one batch each"
        );
        let marker = [b"beacon_api/v1/execution/".as_slice(), &root.0].concat();
        for row in [
            (ethlambda_storage::Table::BlockHeaders, root.0.to_vec()),
            (ethlambda_storage::Table::Metadata, marker),
        ] {
            assert!(with_block[0].contains(&row), "{row:?}");
        }

        let mut reopened = resume(backend);
        assert!(reopened.is_beacon_optimistic(root));
        assert_eq!(
            reopened.api_execution_verdict(&root).unwrap(),
            Some(ExecutionVerdict::NotValidated)
        );
        assert_eq!(
            block_payload_status(&reopened, root).unwrap(),
            PayloadStatusEnum::Syncing
        );
        mark_validated(&mut reopened, root);
        assert!(!reopened.is_beacon_optimistic(root));
    }

    /// An exact gloas anchor pair, and a signed child one slot later on its
    /// empty payload.
    fn gloas_anchor_and_child() -> (BeaconState, SignedBeaconBlock, SignedBeaconBlock) {
        use crate::beacon::gloas_block_production::test_support as production;

        let config = production::config();
        let mut state = production::parent_state();
        let parent_root = state.latest_block_header().parent_root;
        let mut anchor = gloas_block(
            state.slot(),
            parent_root,
            ExecutionBlockHash::ZERO,
            ExecutionBlockHash::repeat_byte(production::PARENT_BLOCK_HASH),
        );
        let SignedBeaconBlock::Gloas(inner) = &mut anchor else {
            unreachable!("`gloas_block` builds a gloas signed block");
        };
        *state.latest_block_header_mut() = BeaconBlockHeader {
            slot: inner.message.slot,
            proposer_index: inner.message.proposer_index,
            parent_root,
            state_root: Root::ZERO,
            body_root: inner.message.body.hash_tree_root(),
        };
        state.apply_pending_mutations();
        inner.message.state_root = state.hash_tree_root();

        let advanced = advance_to_slot(&state, state.slot() + 1, &config).expect("advance");
        let message = production::produce(&advanced, false, Vec::new())
            .expect("a gloas block")
            .block;
        let domain = accessors::get_domain(&advanced, constants::DOMAIN_BEACON_PROPOSER, None);
        let signing_root = compute_signing_root(message.hash_tree_root(), domain);
        let signature = test_state::sign_for(message.proposer_index as usize, signing_root);
        let child = SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock { message, signature });
        (state, anchor, child)
    }

    /// Fork choice cannot weigh a gloas block whose timeliness is lost, so it
    /// goes to disk with the block: the anchor's, both deadlines met, in the
    /// write that creates the directory, and an import's in the write that stores
    /// the block, one batch each. A stop after either reopens with both.
    #[test]
    fn a_gloas_anchor_and_import_reach_the_store_in_one_batch_each() {
        use ethlambda_storage::Table;

        let config = crate::beacon::gloas_block_production::test_support::config();
        let (state, anchor, child) = gloas_anchor_and_child();
        let (anchor_root, child_root) = (
            anchor.message_hash_tree_root(),
            child.message_hash_tree_root(),
        );
        let backend = RecordedWrites::new();
        let store = get_forkchoice_store(backend.clone(), state, anchor, &config)
            .expect("a gloas anchor pair");
        assert_eq!(store.block_timeliness(&anchor_root), Some([true, true]));
        drop(store);
        let committed = backend.committed();
        assert_eq!(committed.len(), 1, "one batch: {committed:?}");
        for table in [Table::BlockHeaders, Table::BlockTimeliness] {
            assert!(committed[0].contains(&(table, anchor_root.0.to_vec())));
        }

        let mut store = resume(backend.clone());
        assert_eq!(store.block_timeliness(&anchor_root), Some([true, true]));
        // Halfway through the block's slot: past the attestation deadline,
        // before the payload timeliness committee's.
        let slot_ms = store.config().genesis_time_ms() + child.slot() * config.slot_duration_ms;
        store
            .set_time_ms(slot_ms + config.slot_duration_ms / 2)
            .unwrap();
        let before = backend.committed().len();
        import(&mut store, &child, &config).expect("a valid gloas child");
        let timeliness = store.block_timeliness(&child_root);
        assert_eq!(timeliness, Some([false, true]));
        drop(store);
        let (with_block, with_state) = batches_since(&backend, before);
        assert_eq!(
            (with_block.len(), with_state.len()),
            (1, 1),
            "one batch each"
        );
        for table in [Table::BlockHeaders, Table::BlockTimeliness] {
            assert!(with_block[0].contains(&(table, child_root.0.to_vec())));
        }
        assert_eq!(resume(backend).block_timeliness(&child_root), timeliness);
    }

    /// An envelope is recorded under its block's slot. A block this store does
    /// not hold, or whose row does not read back, is an error, and records
    /// nothing: the caller must not take the payload for verified.
    #[test]
    fn an_envelope_whose_block_does_not_read_back_is_not_accepted() {
        use ethlambda_storage::Table;

        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let mut store = store_anchored_at_on(Arc::clone(&backend), Root::repeat_byte(0xa0));
        let block = gloas_block(
            1,
            Root::repeat_byte(0xa0),
            ExecutionBlockHash::ZERO,
            ExecutionBlockHash::ZERO,
        );
        let root = block.message_hash_tree_root();
        let envelope = zero_envelope(root);
        let absent = accept_execution_payload_envelope(&mut store, &envelope);
        assert!(matches!(
            absent,
            Err(Error::SpecAssert(
                "envelope.beacon_block_root in store.blocks"
            ))
        ));

        store.insert_signed_block(root, block).unwrap();
        let view = backend.begin_read().unwrap();
        let whole = view.get(Table::BlockHeaders, &root.0).unwrap();
        drop(view);
        damage(
            &backend,
            Table::BlockHeaders,
            &root.0,
            Some(vec![0xab, 0xcd]),
        );
        let before = every_row(&backend);
        let unreadable = accept_execution_payload_envelope(&mut store, &envelope);
        assert!(matches!(
            unreadable,
            Err(Error::SpecAssert("store.blocks[root] reads back"))
        ));
        assert!(!store.has_verified_payload(&root));
        assert!(every_row(&backend) == before, "nothing is recorded");

        damage(&backend, Table::BlockHeaders, &root.0, whole);
        accept_execution_payload_envelope(&mut store, &envelope).expect("the row is whole");
        assert!(store.has_verified_payload(&root));
    }

    /// A state read back is its block's only if that block's root commits to
    /// it: every byte of a post-state at its block's slot, the state root its
    /// header keeps included. A state in a later slot than its block's is
    /// refused, whatever else it holds, but where it may be an anchor advanced
    /// through empty slots, whose header carries the block's state root and
    /// vouches for the block alone. One before its block's slot is always.
    #[test]
    fn a_state_is_verified_against_the_root_of_its_block() {
        let (mut state, anchor_block) = anchor_pair();
        let root = anchor_block.message_hash_tree_root();
        fn refused(root: Root, state: &BeaconState) -> [bool; 2] {
            [false, true].map(|advanced| verify_post_state(root, state, advanced).is_err())
        }
        assert_eq!(
            refused(root, &state),
            [false; 2],
            "the state root left zero"
        );
        fill_latest_header_state_root(&mut state);
        assert_eq!(
            refused(root, &state),
            [false; 2],
            "the state root filled in"
        );
        assert_eq!(refused(Root::repeat_byte(0x5a), &state), [true; 2]);

        let mut rich = state.clone();
        rich.validator_mut(0).unwrap().effective_balance -= preset::EFFECTIVE_BALANCE_INCREMENT;
        let mut renamed = state.clone();
        renamed.latest_block_header_mut().state_root = Root::repeat_byte(0x5b);
        for damaged in [&rich, &renamed] {
            assert_eq!(refused(root, damaged), [true; 2]);
        }

        // A damaged body under a bumped slot keeps the header, whose root is
        // still the block's.
        let mut bumped = rich.clone();
        *bumped.slot_mut() += 1;
        let reason = verify_post_state(root, &bumped, false).unwrap_err();
        assert!(matches!(
            reason,
            Error::SpecAssert("state.slot == state.latest_block_header.slot")
        ));
        let mut early = state.clone();
        *early.slot_mut() -= 1;
        assert_eq!(refused(root, &early), [true; 2]);

        let mut advanced = state.clone();
        stf::process_slots(&mut advanced, state.slot() + 1, &Config::active()).unwrap();
        assert_eq!(refused(root, &advanced), [true, false]);
        advanced.latest_block_header_mut().state_root = Root::repeat_byte(0x5b);
        assert_eq!(refused(root, &advanced), [true; 2]);
        // Never filled in, under a block that commits to just that header.
        advanced.latest_block_header_mut().state_root = Root::ZERO;
        let unfilled = advanced.latest_block_header().hash_tree_root();
        assert_eq!(refused(unfilled, &advanced), [true; 2]);
    }

    /// Whether `result` is a refusal by one of the weak subjectivity checks,
    /// rather than by anything else a block can fail.
    fn refused_by_weak_subjectivity(result: Result<()>) -> bool {
        matches!(result, Err(Error::SpecAssert(what)) if what.contains("weak_subjectivity"))
    }

    /// Imports every block into a store with no weak subjectivity checkpoint,
    /// so a test's refusals are known to come from the checkpoint alone.
    fn every_block_imports_unheld(blocks: &[&SignedBeaconBlock]) {
        let (config, mut store, _, _) = ws_chain_store(Arc::new(InMemoryBackend::new()));
        for block in blocks {
            import(&mut store, block, &config).expect("valid without a checkpoint");
        }
    }

    /// Syncing up to a weak subjectivity checkpoint past the head (a genesis
    /// start, or a resumed directory behind it): any branch is let in before
    /// the checkpoint's epoch; at its first slot only the checkpoint's block;
    /// after it only that block's descendants, and the head follows them.
    #[test]
    fn a_checkpoint_ahead_of_the_head_holds_import_to_its_block() {
        let (config, mut store, anchor_state, anchor_root) =
            ws_chain_store(Arc::new(InMemoryBackend::new()));
        let spe = preset::slots_per_epoch();
        let ws_slot = ws_slot();

        let (a1, a1_state) = signed_child(&anchor_state, anchor_root, spe + 1, 0xa1, &config);
        let a1_root = a1.message_hash_tree_root();
        let (ws_block, ws_state) = signed_child(&a1_state, a1_root, ws_slot, 0x77, &config);
        let ws_root = ws_block.message_hash_tree_root();
        let (rival, _) = signed_child(&a1_state, a1_root, ws_slot, 0x78, &config);
        let (b1, b1_state) = signed_child(&anchor_state, anchor_root, spe + 2, 0xb1, &config);
        let b1_root = b1.message_hash_tree_root();
        let (off_chain, _) = signed_child(&b1_state, b1_root, ws_slot + 1, 0xb2, &config);
        let (on_chain, _) = signed_child(&ws_state, ws_root, ws_slot + 1, 0xc1, &config);
        every_block_imports_unheld(&[&a1, &b1, &rival, &ws_block, &off_chain, &on_chain]);

        store.set_weak_subjectivity_checkpoint(Checkpoint {
            epoch: WS_EPOCH,
            root: ws_root,
        });
        import(&mut store, &a1, &config).expect("a block before the checkpoint's epoch");
        import(&mut store, &b1, &config).expect("another branch before it");

        let committees = CommitteeCache::default();
        assert!(speculate_transition(&store, &rival, &config, &committees).is_none());
        assert!(refused_by_weak_subjectivity(import(
            &mut store, &rival, &config
        )));
        import(&mut store, &ws_block, &config).expect("the checkpoint's own block");

        assert!(speculate_transition(&store, &off_chain, &config, &committees).is_none());
        assert!(refused_by_weak_subjectivity(import(
            &mut store, &off_chain, &config
        )));
        import(&mut store, &on_chain, &config).expect("a child of the checkpoint's block");

        assert_eq!(
            get_head(&mut store, &config).expect("a head"),
            on_chain.message_hash_tree_root(),
            "b1, a leaf before the checkpoint's slot off its block, is not viable"
        );
    }

    /// The checkpoint's block before an empty first slot of its epoch: a block
    /// between it and that slot, building on it, would become the epoch's
    /// checkpoint block in its place, so it is refused; so is any block at
    /// the first slot itself. A child after the slot is let in, a block in
    /// the same slots on another branch is let in but never viable, and a
    /// child of that branch after the slot is refused.
    #[test]
    fn a_checkpoint_before_an_empty_first_slot_refuses_the_gap() {
        let (config, mut store, anchor_state, anchor_root) =
            ws_chain_store(Arc::new(InMemoryBackend::new()));
        let spe = preset::slots_per_epoch();
        let ws_slot = ws_slot();

        let (ws_block, ws_state) =
            signed_child(&anchor_state, anchor_root, ws_slot - 2, 0x77, &config);
        let ws_root = ws_block.message_hash_tree_root();
        let (gap, _) = signed_child(&ws_state, ws_root, ws_slot - 1, 0x91, &config);
        let (first_slot, _) = signed_child(&ws_state, ws_root, ws_slot, 0x92, &config);
        let (child, _) = signed_child(&ws_state, ws_root, ws_slot + 1, 0xc1, &config);
        let (b1, b1_state) = signed_child(&anchor_state, anchor_root, spe + 1, 0xb1, &config);
        let b1_root = b1.message_hash_tree_root();
        let (late_rival, _) = signed_child(&b1_state, b1_root, ws_slot - 1, 0xb2, &config);
        let (off_chain, _) = signed_child(&b1_state, b1_root, ws_slot + 1, 0xb3, &config);
        every_block_imports_unheld(&[
            &ws_block,
            &gap,
            &first_slot,
            &child,
            &b1,
            &late_rival,
            &off_chain,
        ]);

        store.set_weak_subjectivity_checkpoint(Checkpoint {
            epoch: WS_EPOCH,
            root: ws_root,
        });
        import(&mut store, &ws_block, &config).expect("the checkpoint's own block");
        import(&mut store, &b1, &config).expect("another branch before it");
        import(&mut store, &late_rival, &config).expect("that branch, inside the gap's slots");
        for refused in [&gap, &first_slot, &off_chain] {
            assert!(
                refused_by_weak_subjectivity(import(&mut store, refused, &config)),
                "slot {}",
                refused.slot()
            );
        }
        import(&mut store, &child, &config).expect("a child after the empty slot");

        assert_eq!(
            get_head(&mut store, &config).expect("a head"),
            child.message_hash_tree_root()
        );
    }

    /// A resumed directory whose unfinalized blocks hold two branches at the
    /// checkpoint's epoch, the other one heavier: once the store is held to
    /// the checkpoint, the head never goes to the other branch, nor to a
    /// heavier leaf before the checkpoint's slot, a block on the other branch
    /// is refused, and the checkpoint's branch goes on growing.
    #[test]
    fn a_resumed_store_never_reorgs_off_the_checkpoint() {
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let (config, mut store, anchor_state, anchor_root) = ws_chain_store(backend.clone());
        let spe = preset::slots_per_epoch();
        let ws_slot = ws_slot();

        let (a1, a1_state) = signed_child(&anchor_state, anchor_root, spe + 1, 0xa1, &config);
        let a1_root = a1.message_hash_tree_root();
        let (ws_block, ws_state) = signed_child(&a1_state, a1_root, ws_slot, 0x77, &config);
        let ws_root = ws_block.message_hash_tree_root();
        let (a2, a2_state) = signed_child(&ws_state, ws_root, ws_slot + 1, 0xa2, &config);
        let a2_root = a2.message_hash_tree_root();
        let (b1, b1_state) = signed_child(&anchor_state, anchor_root, spe + 2, 0xb1, &config);
        let b1_root = b1.message_hash_tree_root();
        let (rival, rival_state) = signed_child(&b1_state, b1_root, ws_slot, 0x78, &config);
        let rival_root = rival.message_hash_tree_root();
        let (b2, b2_state) = signed_child(&rival_state, rival_root, ws_slot + 2, 0xb2, &config);
        let b2_root = b2.message_hash_tree_root();
        let (early, _) = signed_child(&anchor_state, anchor_root, spe + 3, 0xe1, &config);
        let early_root = early.message_hash_tree_root();
        for block in [&a1, &ws_block, &a2, &b1, &rival, &b2, &early] {
            import(&mut store, block, &config).expect("valid before the checkpoint is set");
        }
        let vote_for = |root| LatestMessage {
            epoch: WS_EPOCH,
            slot: ws_slot + 2,
            root,
            payload_present: false,
        };
        store.set_latest_message(0, vote_for(b2_root));
        assert_eq!(get_head(&mut store, &config).expect("a head"), b2_root);

        drop(store);
        let mut resumed = resume(backend);
        set_clock(&mut resumed, ws_slot + spe - 1, &config);
        resumed.set_latest_message(0, vote_for(b2_root));
        resumed.set_weak_subjectivity_checkpoint(Checkpoint {
            epoch: WS_EPOCH,
            root: ws_root,
        });
        assert_eq!(
            get_head(&mut resumed, &config).expect("a head"),
            a2_root,
            "the heavier branch is off the checkpoint"
        );
        resumed.set_latest_message(0, vote_for(early_root));
        assert_eq!(
            get_head(&mut resumed, &config).expect("a head"),
            a2_root,
            "a leaf before the checkpoint's slot cannot reach it"
        );

        let (b3, _) = signed_child(&b2_state, b2_root, ws_slot + 3, 0xb3, &config);
        let (a3, _) = signed_child(&a2_state, a2_root, ws_slot + 3, 0xa3, &config);
        let committees = CommitteeCache::default();
        assert!(speculate_transition(&resumed, &b3, &config, &committees).is_none());
        assert!(refused_by_weak_subjectivity(import(
            &mut resumed,
            &b3,
            &config
        )));
        import(&mut resumed, &a3, &config).expect("the checkpoint's branch grows");
        assert_eq!(
            get_head(&mut resumed, &config).expect("a head"),
            a3.message_hash_tree_root()
        );
    }

    /// Once finality passes the checkpoint's epoch, `LiveChain` no longer
    /// reaches back to it, and finality holds the chain to the checkpoint:
    /// the head and block import go on without walking there.
    #[test]
    fn finality_past_the_checkpoint_takes_over_from_it() {
        let (config, mut store, anchor_state, anchor_root) =
            ws_chain_store(Arc::new(InMemoryBackend::new()));
        let spe = preset::slots_per_epoch();
        let ws_slot = ws_slot();
        set_clock(&mut store, ws_slot + spe + spe / 2, &config);

        let (a1, a1_state) = signed_child(&anchor_state, anchor_root, spe + 1, 0xa1, &config);
        let a1_root = a1.message_hash_tree_root();
        let (ws_block, ws_state) = signed_child(&a1_state, a1_root, ws_slot, 0x77, &config);
        let ws_root = ws_block.message_hash_tree_root();
        let (next_first, next_state) =
            signed_child(&ws_state, ws_root, ws_slot + spe, 0xc1, &config);
        let next_root = next_first.message_hash_tree_root();
        let (child, _) = signed_child(&next_state, next_root, ws_slot + spe + 1, 0xc2, &config);

        store.set_weak_subjectivity_checkpoint(Checkpoint {
            epoch: WS_EPOCH,
            root: ws_root,
        });
        for block in [&a1, &ws_block, &next_first] {
            import(&mut store, block, &config).expect("on the checkpoint's chain");
        }
        let finalized = Checkpoint {
            epoch: WS_EPOCH + 1,
            root: next_root,
        };
        update_checkpoints(&mut store, finalized, finalized).unwrap();
        assert_eq!(store.beacon_finalized_checkpoint(), finalized);
        assert!(
            !store.block_index().contains_key(&ws_root),
            "pruned below the finalized block"
        );

        get_head(&mut store, &config).expect("a head past the checkpoint's epoch");
        import(&mut store, &child, &config).expect("a block past the checkpoint's epoch");
        get_head(&mut store, &config).expect("a head after it");
    }

    /// Whether `result` is a head refused by the weak subjectivity
    /// checkpoint, rather than one found or refused by anything else.
    fn head_refused_by_weak_subjectivity<T>(result: Result<T>) -> bool {
        matches!(result, Err(Error::SpecAssert(what)) if what.contains("weak_subjectivity"))
    }

    /// With no viable leaf every head computation falls back to the
    /// justified root: [`walk_head`], under the pre-gloas rules and gloas's
    /// (which reports a gloas root's EMPTY node), and the references
    /// [`compute_head`] and [`gloas_get_head`]. While the weak subjectivity
    /// checkpoint holds the chain that root must be on its chain too, or the
    /// head is an error, never a root the checkpoint contradicts, and the
    /// store keeps the head it had: a justified root before the checkpoint's
    /// slot on another branch than its block, or one at that slot that is
    /// not its block. Without the checkpoint each of those roots is the
    /// head. A justified root on the chain is still the head when nothing
    /// below it is viable: the checkpoint's block, or an ancestor of it.
    #[test]
    fn with_no_viable_leaf_the_justified_root_must_be_on_the_checkpoint_chain() {
        let spe = preset::slots_per_epoch();
        // a at slot 0; children of a: w, the checkpoint's block at epoch 1's
        // first slot, k, another block at that slot, and j at slot 1.
        let (a, w, j, k) = (
            Root::repeat_byte(0xa0),
            Root::repeat_byte(0x77),
            Root::repeat_byte(0xb1),
            Root::repeat_byte(0xb2),
        );
        let ws = Checkpoint { epoch: 1, root: w };
        for gloas in [false, true] {
            let (config, fork) = if gloas {
                let config = Config::active().with_fork_epoch(ForkName::Gloas, 0);
                (config, ForkName::Gloas)
            } else {
                (Config::active(), ForkName::Fulu)
            };
            let rules = if gloas { "gloas" } else { "pre-gloas" };
            let block_at = |slot: Slot, parent_root: Root| {
                if gloas {
                    // Every child names a parent block hash other than its
                    // parent's, so it builds on the parent's EMPTY node.
                    let parent_hash = ExecutionBlockHash::repeat_byte(0xee);
                    gloas_block(slot, parent_root, parent_hash, ExecutionBlockHash::ZERO)
                } else {
                    fulu_block(slot, parent_root)
                }
            };
            // Justified at `justified`'s epoch 1, finalized at genesis, the
            // clock at epoch 3. With `stale_w`, w's voting source is two
            // epochs too old for it to be viable whatever the checkpoint.
            let store_justified_at = |justified: Root, held: bool, stale_w: bool| {
                let mut store = store_anchored_at(a);
                let state = test_state::with_validators_at(fork, 1);
                for (root, slot, parent_root) in
                    [(a, 0, Root::ZERO), (w, spe, a), (j, 1, a), (k, spe, a)]
                {
                    store
                        .insert_signed_block(root, block_at(slot, parent_root))
                        .unwrap();
                    store.insert_state(root, state.clone()).unwrap();
                }
                if stale_w {
                    let source = Checkpoint { epoch: 0, root: a };
                    store.set_unrealized_justification(w, spe, source);
                }
                store
                    .set_time_ms(3 * spe * config.slot_duration_ms)
                    .unwrap();
                let justified = Checkpoint {
                    epoch: 1,
                    root: justified,
                };
                update_checkpoints(&mut store, justified, Checkpoint { epoch: 0, root: a })
                    .unwrap();
                cache_boundary_balances(&store, justified, &state);
                if held {
                    store.set_weak_subjectivity_checkpoint(ws);
                }
                store
            };

            // j before the checkpoint's slot off w, k at it: no leaf below
            // either is viable under the checkpoint.
            for justified in [j, k] {
                let mut store = store_justified_at(justified, true, false);
                let index = store.block_index();
                let committees = CommitteeCache::default();
                assert!(
                    head_refused_by_weak_subjectivity(get_head_node(&store, &config)),
                    "{rules}: {justified:?}"
                );
                assert!(head_refused_by_weak_subjectivity(compute_head(
                    &store, &index, &config
                )));
                assert!(head_refused_by_weak_subjectivity(gloas_get_head(
                    &store,
                    &config,
                    &committees
                )));
                assert!(head_refused_by_weak_subjectivity(get_head(
                    &mut store, &config
                )));
                assert_eq!(store.head().unwrap(), a, "{rules}: the head stays");

                let unheld = store_justified_at(justified, false, false);
                let node = get_head_node(&unheld, &config).expect("a head without the checkpoint");
                assert_eq!(node.root, justified, "{rules}");
            }

            // w itself, or a, its ancestor, with nothing viable below.
            for justified in [w, a] {
                let mut store = store_justified_at(justified, true, true);
                let index = store.block_index();
                let committees = CommitteeCache::default();
                let node = get_head_node(&store, &config).expect("a head on the chain");
                assert_eq!(node.root, justified, "{rules}");
                assert_eq!(
                    compute_head(&store, &index, &config).expect("a head on the chain"),
                    justified
                );
                let node = gloas_get_head(&store, &config, &committees).expect("a head");
                assert_eq!(node.root, justified, "{rules}");
                assert_eq!(get_head(&mut store, &config).expect("a head"), justified);
            }
        }
    }
}
