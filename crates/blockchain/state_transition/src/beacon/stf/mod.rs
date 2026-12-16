//! The beacon state transition function.
//!
//! Applying a block is two stages. First the state is advanced to the block's
//! slot, one slot at a time, running epoch processing at each epoch boundary
//! crossed. Then the block's own contents are applied. Both stages can fail, and
//! a failure at any point means the block is invalid.
//!
//! # Failure is the normal case
//!
//! The specification expresses invalidity by letting an `assert` fail or an index
//! go out of range, and says that a `uint64` overflow or underflow is invalid
//! too. Here every one of those is a [`crate::beacon::Error`] returned through `?`, so
//! nothing panics on a hostile block. That is why balance arithmetic goes through
//! checked operations rather than `+` and `-`: in release builds Rust wraps
//! silently, which would turn an invalid block into a corrupted state.
//!
//! # Mutation in place, and what that costs the caller
//!
//! The spec mutates the state in place and so does this, which means a state
//! passed to [`state_transition`] is left partly modified when a block turns out
//! to be invalid. Callers that need to keep the pre-state must clone it first,
//! which is what the fixture runners do. The alternative, threading a fresh state
//! through every function, would depart from the spec's structure everywhere
//! without making anything safer.
//!
//! # Dispatching on the block's fork, not a shared body type
//!
//! [`containers::BeaconState`] and [`containers::SignedBeaconBlock`] are enums
//! over per-fork structs, so every entry point here has to decide, at some
//! point, which fork's rules apply. [`block::process_block`] makes that
//! decision once, by matching [`containers::SignedBeaconBlock`]'s variant, and
//! hands each fork's own concrete `BeaconBlock` to a function written just for
//! it: [`block::process_block_phase0`], [`block::process_block_altair`], and a
//! stub per later fork in this module's [`bellatrix`], [`capella`], [`deneb`],
//! [`electra`], and [`fulu`] siblings.
//!
//! Deliberately absent from that list is any shared `BeaconBlockBody` enum, a
//! `BeaconBlockBodyRef`, or a trait over bodies. Such a type would have to grow
//! a method (or a match arm) per fork-specific field or operation list, which
//! defeats the point of dispatching once: a caller of `body.attester_slashings()`
//! would still have to know which fork it is dealing with to make sense of what
//! comes back, since electra's attester slashings are not phase0's. What
//! actually lets one function serve every fork is narrower and cheaper than any
//! of that: [`block::process_block_header`], [`block::process_randao`], and
//! [`block::process_eth1_data`] take the handful of fields they each read
//! directly, rather than a whole body, so nothing about validating a header
//! cares whether the body it came from also carries a sync aggregate or an
//! execution payload. A shared step earns its genericity by needing less, not
//! by being handed a bigger abstraction to see through.
//!
//! [`state_transition`] adds one check the specification itself has no
//! occasion to make: that the block's fork actually matches the state's. See
//! its own documentation for why that check belongs there and not inside
//! [`block::process_block`].

pub mod altair;
pub mod bellatrix;
pub mod block;
pub mod capella;
pub mod deneb;
pub mod eip8483;
pub mod electra;
pub mod epoch;
pub mod fulu;
pub mod gloas;
pub mod heze;
pub mod operations;
pub mod pq;
pub mod signatures;

use crate::beacon::containers;
use crate::beacon::containers::{BeaconState, phase0};
use crate::beacon::error::{Error, Result, verify};
use crate::beacon::fork::ForkName;
use crate::beacon::helpers::accessors::{
    ActiveBalanceCache, CommitteeCache, PubkeyIndexCache, get_domain,
};
use crate::beacon::helpers::misc::compute_signing_root;
use crate::beacon::lean_state_unreachable;
use crate::beacon::preset;
use crate::beacon::primitives::{BlsSignature, HashTreeRoot as _, Root, Slot, ValidatorIndex};
use crate::beacon::{bls, config::Config, constants};
use crate::metrics::{StfPhase, observe_stf_phase, timed};
use std::time::{Duration, Instant};

/// What the execution layer would answer for a block's payload.
///
/// The specification models this as a call out to an execution client:
/// `notify_new_payload` and the rest of `verify_and_notify_new_payload`, present
/// from bellatrix on. Nothing in this module speaks to a real execution client,
/// and the fixture suites that exercise this path supply the answer directly as
/// a boolean in `execution.yaml` rather than a payload to actually validate, so
/// the whole interface collapses to that one value.
#[derive(Debug, Clone, Copy)]
pub struct ExecutionEngine {
    pub execution_valid: bool,
}

impl ExecutionEngine {
    /// An engine that accepts every payload it is asked about.
    pub fn valid() -> Self {
        ExecutionEngine {
            execution_valid: true,
        }
    }

    /// An engine that rejects every payload it is asked about.
    pub fn invalid() -> Self {
        ExecutionEngine {
            execution_valid: false,
        }
    }
}

/// The tables block processing reads through instead of recomputing per
/// block: committees, the total active balance, and pubkey to index. Borrowed
/// together, so a block-processing entry point takes one argument for all of
/// them, and a new table is a field here rather than a parameter on every
/// fork's `process_block`.
///
/// Which tables a caller passes is its own decision: the chain actor's fork
/// choice passes the `Store`'s shared ones, so every import reuses what earlier
/// ones built; a caller with no `Store` holds an [`OwnedBlockCaches`]. Every
/// table is sound to share across forks (each is keyed or verified per state;
/// see each type), so mixing shared and fresh ones is a cost decision only.
#[derive(Debug, Clone, Copy)]
pub struct BlockCaches<'a> {
    pub committees: &'a CommitteeCache,
    pub active_balances: &'a ActiveBalanceCache,
    pub pubkey_indices: &'a PubkeyIndexCache,
}

/// A fresh set of the tables [`BlockCaches`] borrows, for a caller with no
/// `Store` (a spec runner, a unit test, the era replay) to hold for as long
/// as its work lasts.
#[derive(Debug, Default)]
pub struct OwnedBlockCaches {
    pub committees: CommitteeCache,
    pub active_balances: ActiveBalanceCache,
    pub pubkey_indices: PubkeyIndexCache,
}

impl OwnedBlockCaches {
    /// Borrows every table.
    pub fn caches(&self) -> BlockCaches<'_> {
        BlockCaches {
            committees: &self.committees,
            active_balances: &self.active_balances,
            pubkey_indices: &self.pubkey_indices,
        }
    }
}

/// Applies a signed block to the state.
///
/// With `validate_result` set, the proposer's signature and the block's committed
/// `state_root` are both checked. The fixture suites that feed in blocks the
/// proposer never really signed clear it, which is also what a block producer
/// building on a state it already trusts would do.
///
/// Checks the block's fork against the state's own before doing anything else,
/// which is a check the specification never has occasion to write: its
/// `BeaconState` and `BeaconBlock` are already one fork's own types, so a
/// mismatch between them cannot even be expressed there. Here it can be, since
/// both are enums, so this module has to enforce by hand an invariant the
/// specification gets for free. The check belongs in this function rather than
/// in [`block::process_block`] because a mismatch would not reliably fail
/// inside that dispatcher for the reason a reader would expect: most of what an
/// earlier fork's block shares with a later one (the header, the RANDAO reveal,
/// the eth1 vote, and every operation through deneb's shape) reads and writes
/// only the state's fork-invariant fields, so it runs to completion regardless
/// of which variant `state` actually is. A phase0-shaped block applied to an
/// altair state, for instance, would simply never reach `process_sync_aggregate`,
/// since a phase0 body has no such field to read, silently skipping a step the
/// specification requires instead of failing on it. Rejecting the mismatch
/// before any of that runs is what keeps the failure legible: "wrong fork," not
/// some unrelated-looking assertion three steps later.
pub fn state_transition(
    state: &mut BeaconState,
    signed_block: &containers::SignedBeaconBlock,
    validate_result: bool,
    config: &Config,
    engine: &ExecutionEngine,
    caches: BlockCaches<'_>,
) -> Result<()> {
    state_transition_with_options(
        state,
        signed_block,
        validate_result,
        config,
        engine,
        caches,
        block::BlockProcessingOptions::default(),
    )
}

/// [`state_transition`] with explicit [`block::BlockProcessingOptions`], for
/// the caller that collects the block's target-balance delta.
#[allow(clippy::too_many_arguments)]
pub fn state_transition_with_options(
    state: &mut BeaconState,
    signed_block: &containers::SignedBeaconBlock,
    validate_result: bool,
    config: &Config,
    engine: &ExecutionEngine,
    caches: BlockCaches<'_>,
    options: block::BlockProcessingOptions,
) -> Result<()> {
    process_slots(state, signed_block.slot(), config)?;
    apply_block_with_options(
        state,
        signed_block,
        validate_result,
        config,
        engine,
        caches,
        options,
    )
}

/// [`state_transition`] from the point where `state` is already at the block's
/// own slot: everything after `process_slots`.
///
/// For a caller that advanced the state itself (fork choice resuming from a
/// precomputed epoch-boundary state). `process_slots` rejects a target equal to
/// the current slot, so such a state cannot go through [`state_transition`]
/// when the block sits exactly on the boundary. A state at the wrong slot is
/// still refused: the block header check in `process_block` compares the
/// block's slot with the state's.
pub fn apply_block(
    state: &mut BeaconState,
    signed_block: &containers::SignedBeaconBlock,
    validate_result: bool,
    config: &Config,
    engine: &ExecutionEngine,
    caches: BlockCaches<'_>,
) -> Result<()> {
    apply_block_with_options(
        state,
        signed_block,
        validate_result,
        config,
        engine,
        caches,
        block::BlockProcessingOptions::default(),
    )
}

/// [`apply_block`] with explicit [`block::BlockProcessingOptions`].
#[allow(clippy::too_many_arguments)]
pub fn apply_block_with_options(
    state: &mut BeaconState,
    signed_block: &containers::SignedBeaconBlock,
    validate_result: bool,
    config: &Config,
    engine: &ExecutionEngine,
    caches: BlockCaches<'_>,
    options: block::BlockProcessingOptions,
) -> Result<()> {
    // After `process_slots`, never before it. A block proposed at the first slot
    // of a fork's activation epoch is the *post*-fork shape while the state
    // arriving here is still the pre-fork one, which is exactly the case a fork
    // transition consists of. `process_slots` is what upgrades the state, so
    // checking first would reject every legitimate fork-boundary block and make
    // crossing a fork impossible.
    verify(
        signed_block.fork_name() == state.fork_name(),
        "the block's fork matches the state's",
    )?;

    // The proposer's signature on its own, before the body runs, rather than in
    // the body's batch: a block nobody but its sender signed then costs one
    // pairing to reject instead of a whole body's processing. Gossip checked it
    // already (`precheck_block`), but a block fetched by request arrives here
    // unchecked. `process_block` batches the body's own signatures and checks
    // them before returning, so before the state root below is computed (and
    // the ones that slash, exit, redirect or feed the RANDAO mix before they
    // write; see `signatures`).
    if validate_result {
        let signature_valid = timed(StfPhase::BlockSignature, || {
            verify_block_signature(state, signed_block)
        });
        verify(signature_valid, "block signature")?;
    }

    block::process_block(state, signed_block, config, engine, caches, options)?;

    // As in `process_slot`: the post-state's root, checked below and needed
    // again in the next slot, is then computed on the state's own nodes. The
    // flush and the hash are one phase: the flush is what makes the hash run
    // on, and cache into, those nodes, and a caller that does not validate
    // pays the flush alone without ever naming it, so it is not worth a series
    // of its own.
    if validate_result {
        let state_root_matches = timed(StfPhase::StateRoot, || {
            state.apply_pending_mutations();
            signed_block.state_root() == state.hash_tree_root()
        });
        verify(
            state_root_matches,
            "block state root matches the post-state",
        )?;
    } else {
        state.apply_pending_mutations();
    }

    Ok(())
}

/// Whether the block carries its proposer's signature.
///
/// Checked on its own, never batched: [`apply_block`] runs it before the body
/// so that a block its proposer never signed costs one pairing to reject.
pub fn verify_block_signature(
    state: &BeaconState,
    signed_block: &containers::SignedBeaconBlock,
) -> bool {
    // [Modified in PQ] An XMSS signature at the slot's proposer leaf.
    if let containers::SignedBeaconBlock::Pq(signed) = signed_block {
        return pq::verify_block_signature(state, signed);
    }
    verify_proposer_signature(
        state,
        signed_block.proposer_index(),
        signed_block.message_hash_tree_root(),
        &signed_block.signature(),
    )
}

/// Whether `signature` is `proposer_index`'s over the block whose root is
/// `block_root`, under `state`'s proposer domain.
///
/// A blinded block has the root of its full block, so one check serves
/// both.
pub fn verify_proposer_signature(
    state: &BeaconState,
    proposer_index: ValidatorIndex,
    block_root: Root,
    signature: &BlsSignature,
) -> bool {
    proposer_signature_set(state, proposer_index, block_root, signature)
        .is_some_and(|set| set.verify())
}

/// [`verify_proposer_signature`]'s check, resolved but not yet run. `None` is
/// a proposer index outside the registry, or a key or signature that does not
/// validate.
fn proposer_signature_set(
    state: &BeaconState,
    proposer_index: ValidatorIndex,
    block_root: Root,
    signature: &BlsSignature,
) -> Option<bls::SignatureSet> {
    let proposer = state.validator(proposer_index).ok()?;
    let domain = get_domain(state, constants::DOMAIN_BEACON_PROPOSER, None);
    let signing_root = compute_signing_root(block_root, domain);
    let proposer = bls::IndexedPubkey {
        index: proposer_index,
        pubkey: proposer.pubkey,
    };
    bls::SignatureSet::single(&proposer, signing_root, signature)
}

/// Advances the state to `slot`, running epoch processing at each boundary and
/// upgrading the state's shape at each fork boundary crossed.
///
/// Rejects a slot at or before the current one, so this can only ever move
/// forward.
pub fn process_slots(state: &mut BeaconState, slot: Slot, config: &Config) -> Result<()> {
    verify(state.slot() < slot, "target slot is after the current slot")?;

    // The epoch work is timed on its own and taken out of this call's total,
    // so the two phases add up to the call instead of the second containing
    // the first.
    let started = Instant::now();
    let mut epoch_work = Duration::ZERO;

    while state.slot() < slot {
        process_slot(state)?;
        // Epoch processing runs on the last slot of an epoch, before the counter
        // moves into the next one.
        if (state.slot() + 1).is_multiple_of(preset::slots_per_epoch()) {
            let epoch_started = Instant::now();
            epoch::process_epoch(state, config)?;
            let elapsed = epoch_started.elapsed();
            observe_stf_phase(StfPhase::ProcessEpoch, elapsed);
            epoch_work += elapsed;
        }
        *state.slot_mut() += 1;
        upgrade_at_fork_boundary(state, config)?;
    }

    // Epoch processing above can leave writes buffered past the last
    // `process_slot`'s own flush (it runs before, not after, that step). A
    // state returned here without a block on top, such as a checkpoint state
    // built for attestation targets or an empty-slot pre-state, would
    // otherwise be cloned and cached with the whole epoch's writes still
    // pending.
    state.apply_pending_mutations();

    // Only a call that got this far is observed: a rejected target slot or a
    // failed epoch leaves no state worth attributing time to.
    observe_stf_phase(
        StfPhase::ProcessSlots,
        started.elapsed().saturating_sub(epoch_work),
    );

    Ok(())
}

/// Replaces the state with the next fork's shape if the slot just reached is the
/// first slot of that fork's activation epoch.
///
/// The specification does not list this as a step of `process_slots`. Each fork's
/// `fork.md` instead describes it as an "irregular state change" made when
/// `state.slot % SLOTS_PER_EPOCH == 0` and the resulting epoch equals that fork's
/// activation epoch, leaving where to put it to the implementation. Here is the
/// only place that works: it has to happen after the slot counter advances and
/// before anything reads the state again, and `process_slots` is the one function
/// every path into a new slot goes through.
///
/// Without this, nothing can cross a fork. Every per-fork state transition in the
/// crate could be perfectly correct and the chain would still stop dead at the
/// first activation epoch, because the state would keep the old fork's shape while
/// blocks arrived in the new one.
///
/// The loop, rather than a single check, is for a configuration that activates
/// two forks at the same epoch. The fixture suites do exactly that: a `transition`
/// case moves one fork's activation epoch, and nothing stops it landing on
/// another's. Upgrading one fork per slot would silently leave the state a fork
/// behind.
fn upgrade_at_fork_boundary(state: &mut BeaconState, config: &Config) -> Result<()> {
    if !state.slot().is_multiple_of(preset::slots_per_epoch()) {
        return Ok(());
    }
    let epoch = state.slot() / preset::slots_per_epoch();

    while let Some(next) = upgrade_targets(state.fork_name())
        .iter()
        .copied()
        .find(|next| config.fork_epoch(*next) == epoch)
    {
        // Bound the borrow of `state` to this statement, since the assignment
        // needs it back mutably.
        let upgraded = crate::beacon::upgrade::upgrade_state(state, next, config)?;
        *state = upgraded;
    }

    Ok(())
}

/// The forks a state of `fork` upgrades into, each at its own activation
/// epoch.
///
/// One line through gloas, which then has two successors: heze, and the
/// EIP-8483 feature fork that PQ builds on. [`ForkName::next`] walks
/// [`ForkName::ALL`], whose order puts heze before EIP-8483, so it would take
/// a gloas state only to heze and a heze state on to EIP-8483, which it does
/// not upgrade into. A schedule names one of the two (the other's epoch stays
/// `FAR_FUTURE_EPOCH`); were both at one epoch, heze would be taken.
fn upgrade_targets(fork: ForkName) -> &'static [ForkName] {
    match fork {
        ForkName::Phase0 => &[ForkName::Altair],
        ForkName::Altair => &[ForkName::Bellatrix],
        ForkName::Bellatrix => &[ForkName::Capella],
        ForkName::Capella => &[ForkName::Deneb],
        ForkName::Deneb => &[ForkName::Electra],
        ForkName::Electra => &[ForkName::Fulu],
        ForkName::Fulu => &[ForkName::Gloas],
        ForkName::Gloas => &[ForkName::Heze, ForkName::Eip8483],
        ForkName::Eip8483 => &[ForkName::Pq],
        ForkName::Heze | ForkName::Pq => &[],
        ForkName::Lean => crate::beacon::lean_fork_unreachable("upgrade_targets"),
    }
}

/// Records the outgoing slot's state and block roots.
///
/// The `latest_block_header.state_root` fixup is the resolution of a
/// circularity: a block commits to the root of the state that results from
/// applying it, so the header stored while processing that block cannot yet know
/// it. It is left zero and filled in here, one slot later, which is the first
/// moment the value exists.
///
/// A caller that already knows the root may perform that fixup early, writing
/// it into the field itself; [`BeaconState::compute_state_root`] then hands it
/// back instead of merkleizing a mainnet-sized registry a second time per
/// import. The value is the one this would have computed, so the state comes
/// out the same either way.
pub fn process_slot(state: &mut BeaconState) -> Result<()> {
    // Fold buffered registry writes into their trees first, so the root below
    // is computed on, and cached in, the state's own nodes rather than on a
    // throwaway copy.
    state.apply_pending_mutations();
    let previous_state_root = state.compute_state_root();
    let position = state.slot() as usize % preset::slots_per_historical_root();
    state.state_roots_mut()[position] = previous_state_root;

    if state.latest_block_header().state_root.is_zero() {
        state.latest_block_header_mut().state_root = previous_state_root;
    }

    let previous_block_root = state.latest_block_header().hash_tree_root();
    state.block_roots_mut()[position] = previous_block_root;

    // [New in Gloas:EIP7732] Unset `slot + 1`'s payload availability bit:
    // that next slot has not built (or revealed) a payload yet, so nothing
    // has attested to one being available for it.
    // `process_parent_execution_payload` sets the bit back once a payload
    // for that slot is actually revealed by the following block.
    match state {
        BeaconState::Phase0(_)
        | BeaconState::Altair(_)
        | BeaconState::Bellatrix(_)
        | BeaconState::Capella(_)
        | BeaconState::Deneb(_)
        | BeaconState::Electra(_)
        | BeaconState::Fulu(_) => {}
        // Heze, EIP-8483 and PQ do not modify `process_slot`, so the bit is
        // unset as in gloas.
        BeaconState::Gloas(_)
        | BeaconState::Heze(_)
        | BeaconState::Eip8483(_)
        | BeaconState::Pq(_) => {
            let inner = state
                .gloas_family_mut()
                .expect("a gloas-family state has the gloas-family fields");
            unset_next_payload_availability(*inner.slot, inner.execution_payload_availability)?
        }
        BeaconState::Lean(_) => lean_state_unreachable("process_slot"),
    }

    Ok(())
}

/// Unsets the payload availability bit of the slot after `slot`: see
/// [`process_slot`], the one caller.
fn unset_next_payload_availability(
    slot: Slot,
    availability: &mut crate::beacon::containers::gloas::ExecutionPayloadAvailability,
) -> Result<()> {
    let next_slot = slot
        .checked_add(1)
        .ok_or(Error::ArithmeticOverflow("process_slot: slot + 1"))?;
    let next_position = (next_slot % preset::slots_per_historical_root() as u64) as usize;
    availability
        .set(next_position, false)
        .expect("next_position is in [0, SLOTS_PER_HISTORICAL_ROOT)");
    Ok(())
}

/// The phase0 state, or an error naming the function that needs one.
///
/// Functions whose body is specific to phase0's state shape start here rather
/// than matching inline, so the fork check reads the same in each of them.
pub(crate) fn phase0_state<'a>(
    state: &'a mut BeaconState,
    function: &'static str,
) -> Result<&'a mut phase0::BeaconState> {
    match state {
        BeaconState::Phase0(state) => Ok(state),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

/// The phase0 state, immutably.
pub(crate) fn phase0_state_ref<'a>(
    state: &'a BeaconState,
    function: &'static str,
) -> Result<&'a phase0::BeaconState> {
    match state {
        BeaconState::Phase0(state) => Ok(state),
        other => Err(Error::UnsupportedForFork {
            function,
            fork: other.fork_name(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::fork::ForkName;
    use crate::beacon::helpers::test_state;
    use crate::beacon::primitives::Root;

    #[test]
    fn process_slot_unsets_next_slots_payload_availability_on_gloas() {
        let mut state = test_state::with_validators_at(ForkName::Gloas, 4);
        let position = state.slot() as usize % preset::slots_per_historical_root();
        let next_position = (position + 1) % preset::slots_per_historical_root();
        let other_position = (next_position + 1) % preset::slots_per_historical_root();
        let BeaconState::Gloas(inner) = &mut state else {
            panic!("with_validators_at(Gloas) returns a gloas state");
        };
        // Every bit starts `false` (`Default::default()`); set both so the
        // test can tell "process_slot cleared it" from "it was already
        // clear".
        inner
            .execution_payload_availability
            .set(next_position, true)
            .unwrap();
        inner
            .execution_payload_availability
            .set(other_position, true)
            .unwrap();

        // Taken from a clone before `process_slot` runs, so it still carries
        // `next_position`'s bit `true`. `state_roots[position]` must cache
        // exactly this root: if the implementation cleared the bit before
        // caching that root instead of after, the cached root would reflect
        // the bit already `false`, and the comparison below would catch it.
        let expected_root = state.clone().hash_tree_root();

        process_slot(&mut state).unwrap();

        assert_eq!(state.state_roots()[position], expected_root);

        let BeaconState::Gloas(inner) = &state else {
            panic!("process_slot does not change the state's fork");
        };
        assert_eq!(
            inner.execution_payload_availability.get(next_position),
            Some(false)
        );
        // Only `slot + 1`'s bit is touched; every other bit is left alone.
        assert_eq!(
            inner.execution_payload_availability.get(other_position),
            Some(true)
        );
    }

    /// `next_position` wraps from `SLOTS_PER_HISTORICAL_ROOT - 1` back to
    /// `0`, the same ring-buffer indexing `state_roots`/`block_roots` already
    /// rely on.
    #[test]
    fn process_slot_wraps_the_payload_availability_index_at_the_end_of_the_window() {
        let mut state = test_state::with_validators_at(ForkName::Gloas, 4);
        *state.slot_mut() = preset::slots_per_historical_root() as Slot - 1;
        let BeaconState::Gloas(inner) = &mut state else {
            panic!("with_validators_at(Gloas) returns a gloas state");
        };
        inner.execution_payload_availability.set(0, true).unwrap();

        process_slot(&mut state).unwrap();

        let BeaconState::Gloas(inner) = &state else {
            panic!("process_slot does not change the state's fork");
        };
        assert_eq!(inner.execution_payload_availability.get(0), Some(false));
    }

    /// `process_slots` crosses gloas's successors one fork at a time, in
    /// order: with both boundaries at one epoch the loop upgrades twice, PQ
    /// from the EIP-8483 state, and with them an epoch apart the state spends
    /// that epoch as EIP-8483's.
    #[test]
    fn process_slots_upgrades_gloas_through_eip8483_to_pq() {
        // Enough validators for every slot's committee to have members, which
        // the PTC and aggregation committees sample from.
        let gloas = test_state::with_validators_at(ForkName::Gloas, 64);
        // The test state starts in epoch 1, so the boundaries come after it.
        let next = gloas.slot() / preset::slots_per_epoch() + 1;
        let config = |eip8483, pq| {
            Config::mainnet()
                .with_fork_epoch(ForkName::Gloas, 0)
                .with_fork_epoch(ForkName::Eip8483, eip8483)
                .with_fork_epoch(ForkName::Pq, pq)
        };
        let epoch_start = |epoch| epoch * preset::slots_per_epoch();

        let together = config(next, next);
        let mut state = gloas.clone();
        process_slots(&mut state, epoch_start(next) - 1, &together).unwrap();
        assert_eq!(state.fork_name(), ForkName::Gloas, "not before the epoch");
        process_slots(&mut state, epoch_start(next), &together).unwrap();
        assert_eq!(state.fork_name(), ForkName::Pq);
        assert_eq!(
            state.fork().previous_version,
            together.fork_version(ForkName::Eip8483),
            "PQ upgraded from the EIP-8483 state, not from gloas's"
        );

        let apart = config(next, next + 1);
        let mut state = gloas;
        process_slots(&mut state, epoch_start(next), &apart).unwrap();
        assert_eq!(state.fork_name(), ForkName::Eip8483);
        process_slots(&mut state, epoch_start(next + 1), &apart).unwrap();
        assert_eq!(state.fork_name(), ForkName::Pq);
    }

    #[test]
    fn process_slot_leaves_no_buffered_registry_writes() {
        let mut state = test_state::with_validators(4);
        *state.balance_mut(0).unwrap() += 1;
        state.validator_mut(1).unwrap().effective_balance -= 1;
        assert!(state.has_pending_mutations());

        process_slot(&mut state).unwrap();

        assert!(!state.registry_has_pending_updates());
        // Its own two roots writes stay buffered until the next flush, which
        // the following slot (or `process_slots`' last step) performs.
        assert!(state.state_roots().has_pending_updates());
        assert!(state.block_roots().has_pending_updates());
    }

    /// Epoch processing (`process_rewards_and_penalties` here) writes every
    /// validator's balance through `increase_balance`/`decrease_balance`
    /// after the last `process_slot`'s own flush has already run, so without
    /// `process_slots`' own flush at the end, a state handed back after
    /// crossing an epoch boundary carries the whole epoch's balance writes
    /// still buffered.
    #[test]
    fn process_slots_across_an_epoch_boundary_leaves_no_buffered_writes() {
        let mut state = test_state::with_validators(4);
        let config = Config::mainnet();
        let target_slot = state.slot() + preset::slots_per_epoch();

        process_slots(&mut state, target_slot, &config).unwrap();

        assert!(!state.has_pending_mutations());
    }

    /// The epoch work is observed once per boundary and under its own label,
    /// and the plain slot work once per call, so the two never double count.
    /// Which context they land in follows the thread's guard, which is what
    /// keeps the precompute worker's `process_epoch` out of an import's.
    #[test]
    fn process_slots_observes_epoch_work_apart_from_slot_work() {
        use crate::metrics::{import_context, take_observation_log};

        let config = Config::mainnet();
        let mut state = test_state::with_validators(4);
        let two_epochs = state.slot() + 2 * preset::slots_per_epoch();

        take_observation_log();
        process_slots(&mut state, two_epochs, &config).unwrap();
        assert_eq!(
            take_observation_log(),
            [
                ("other", StfPhase::ProcessEpoch),
                ("other", StfPhase::ProcessEpoch),
                ("other", StfPhase::ProcessSlots),
            ]
        );

        let _import = import_context();
        let one_slot = state.slot() + 1;
        process_slots(&mut state, one_slot, &config).unwrap();
        assert_eq!(
            take_observation_log(),
            [("import", StfPhase::ProcessSlots)],
            "a call that crosses no boundary runs no epoch work"
        );
    }

    #[test]
    fn process_slots_flushes_the_roots_it_wrote_in_its_last_slot() {
        for fork in BEACON_FORKS {
            let mut state = test_state::with_validators_at(fork, 4);
            let target_slot = state.slot() + 1;

            process_slots(&mut state, target_slot, &Config::mainnet()).unwrap();

            assert!(!state.has_pending_mutations(), "{fork:?}");
        }
    }

    /// Every beacon fork: heze, and the two built on gloas, included.
    const BEACON_FORKS: [ForkName; 11] = ForkName::ALL;

    /// Writes one element of the field a case names, or answers `false` if the
    /// fork does not have it.
    type Write = fn(&mut BeaconState) -> bool;

    fn push_historical_summary(state: &mut BeaconState) -> bool {
        let summary = containers::HistoricalSummary::default();
        match state {
            BeaconState::Capella(s) => s.historical_summaries.push(summary).unwrap(),
            BeaconState::Deneb(s) => s.historical_summaries.push(summary).unwrap(),
            BeaconState::Electra(s) => s.historical_summaries.push(summary).unwrap(),
            BeaconState::Fulu(s) => s.historical_summaries.push(summary).unwrap(),
            BeaconState::Gloas(s) => s.historical_summaries.push(summary).unwrap(),
            BeaconState::Heze(s) => s.historical_summaries.push(summary).unwrap(),
            BeaconState::Eip8483(s) => s.historical_summaries.push(summary).unwrap(),
            BeaconState::Pq(s) => s.historical_summaries.push(summary).unwrap(),
            _ => return false,
        }
        true
    }

    /// One write to every tree-backed field of every fork: the flush and the
    /// pending check must both see all of them, since both come from one
    /// field list.
    #[test]
    fn every_tree_field_of_every_fork_is_flushed_and_checked() {
        let cases: [(&str, Write); 11] = [
            ("validators", |s| {
                s.validator_mut(0).unwrap().effective_balance -= 1;
                true
            }),
            ("balances", |s| {
                *s.balance_mut(0).unwrap() += 1;
                true
            }),
            ("block_roots", |s| {
                s.block_roots_mut()[0] = Root::repeat_byte(1);
                true
            }),
            ("state_roots", |s| {
                s.state_roots_mut()[0] = Root::repeat_byte(1);
                true
            }),
            ("historical_roots", |s| {
                s.historical_roots_mut().push(Root::repeat_byte(1)).unwrap();
                true
            }),
            // Heze has no vote list (EIP-8015), so there is nothing to write.
            ("eth1_data_votes", |s| match s.eth1_data_votes_mut() {
                Ok(votes) => {
                    votes.push(Default::default()).unwrap();
                    true
                }
                Err(_) => false,
            }),
            ("randao_mixes", |s| {
                s.randao_mixes_mut()[0] = Root::repeat_byte(1);
                true
            }),
            ("slashings", |s| {
                s.slashings_mut()[0] += 1;
                true
            }),
            // Gloas, heze, and the forks built on gloas keep their scores in a
            // flat progressive list that buffers nothing, so a write there
            // leaves nothing pending.
            ("inactivity_scores", |s| {
                let buffered = s.gloas_family().is_none();
                match s.inactivity_score_mut(0) {
                    Ok(score) => {
                        *score += 1;
                        buffered
                    }
                    Err(_) => false,
                }
            }),
            ("historical_summaries", push_historical_summary),
            // A read-only pass writes nothing and must leave nothing pending.
            ("none", |_| false),
        ];

        for fork in BEACON_FORKS {
            let mut state = test_state::with_validators_at(fork, 4);
            assert!(!state.has_pending_mutations(), "{fork:?} starts flushed");

            for (name, write) in cases {
                let wrote = write(&mut state);
                assert_eq!(state.has_pending_mutations(), wrote, "{fork:?} {name}");
                state.apply_pending_mutations();
                assert!(!state.has_pending_mutations(), "{fork:?} {name} flushed");
            }
        }
    }

    fn unsupported_at_heze<T: core::fmt::Debug>(result: Result<T>, function: &str) {
        match result {
            Err(Error::UnsupportedForFork {
                function: named,
                fork: ForkName::Heze,
            }) => assert_eq!(named, function),
            other => panic!("expected {function} to be unsupported at heze, got {other:?}"),
        }
    }

    /// EIP-8015: the four eth1 bridge fields are gone from a heze state, and
    /// the accessors say so by name instead of handing out a placeholder.
    #[test]
    fn a_heze_state_has_no_eth1_fields() {
        let mut heze = test_state::with_validators_at(ForkName::Heze, 4);
        unsupported_at_heze(heze.eth1_data().cloned(), "BeaconState::eth1_data");
        unsupported_at_heze(
            heze.eth1_data_votes().map(|votes| votes.len()),
            "BeaconState::eth1_data_votes",
        );
        unsupported_at_heze(heze.eth1_deposit_index(), "BeaconState::eth1_deposit_index");
        unsupported_at_heze(
            heze.eth1_deposit_index_mut().map(|index| *index),
            "BeaconState::eth1_deposit_index_mut",
        );

        let gloas = test_state::with_validators_at(ForkName::Gloas, 4);
        assert!(gloas.eth1_data().is_ok());
        assert!(gloas.eth1_data_votes().is_ok());
        assert_eq!(gloas.eth1_deposit_index().unwrap(), 0);
    }

    /// A heze state encodes, decodes and merkleizes as its own container: the
    /// same fields as the gloas state it was built from give different bytes
    /// and a different root.
    #[test]
    fn a_heze_state_round_trips_and_is_not_a_gloas_state() {
        let heze = test_state::with_validators_at(ForkName::Heze, 4);
        let gloas = test_state::with_validators_at(ForkName::Gloas, 4);
        assert_eq!(heze.fork_name(), ForkName::Heze);

        let bytes = heze.to_ssz();
        let decoded = BeaconState::from_ssz(ForkName::Heze, &bytes).expect("decodes");
        assert_eq!(decoded, heze);
        assert_eq!(decoded.hash_tree_root(), heze.hash_tree_root());

        assert_ne!(bytes, gloas.to_ssz());
        assert_ne!(heze.hash_tree_root(), gloas.hash_tree_root());
        // Sharing trees with a state of the same fork must not need the
        // vote list a heze state does not have.
        let mut rebased = decoded.clone();
        rebased.rebase_on(&heze);
        assert_eq!(rebased, heze);
    }

    /// One view serves the fields gloas introduced on both forks' states, and
    /// a write through it lands in the state it came from.
    #[test]
    fn the_gloas_family_view_serves_gloas_and_heze() {
        for fork in [ForkName::Gloas, ForkName::Heze] {
            let mut state = test_state::with_validators_at(fork, 4);
            let hash = Root::repeat_byte(7);
            {
                let family = state.gloas_family_mut().expect("in the family");
                assert_eq!(family.fork, fork);
                *family.latest_block_hash = hash;
                *family.next_withdrawal_builder_index = 3;
            }
            let family = state.gloas_family().expect("in the family");
            assert_eq!(family.fork, fork);
            assert_eq!(*family.latest_block_hash, hash);
            assert_eq!(*family.next_withdrawal_builder_index, 3);
            assert_eq!(*family.slot, state.slot());
            assert!(family.builders.is_empty());
        }
        let fulu = test_state::with_validators_at(ForkName::Fulu, 4);
        assert!(fulu.gloas_family().is_none());
    }

    /// Heze does not modify `process_slot`, so the next slot's payload
    /// availability bit is unset as on gloas.
    #[test]
    fn process_slot_unsets_next_slots_payload_availability_on_heze() {
        let mut state = test_state::with_validators_at(ForkName::Heze, 4);
        let position = state.slot() as usize % preset::slots_per_historical_root();
        let next_position = (position + 1) % preset::slots_per_historical_root();
        let BeaconState::Heze(inner) = &mut state else {
            panic!("with_validators_at(Heze) returns a heze state");
        };
        inner
            .execution_payload_availability
            .set(next_position, true)
            .unwrap();

        process_slot(&mut state).unwrap();

        let BeaconState::Heze(inner) = &state else {
            panic!("process_slot does not change the state's fork");
        };
        assert_eq!(
            inner.execution_payload_availability.get(next_position),
            Some(false)
        );
    }
}
